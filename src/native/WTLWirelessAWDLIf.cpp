// SPDX-License-Identifier: ISC
// WTLWirelessAWDLIf: native IO80211AWDLProtocol virtual interface ("awdl0") for WTLWirelessNative on macOS 26 Tahoe.
#include "WTLWirelessAWDLIf.hpp"
#include "WTLWirelessNative.hpp"
#include "IO80211ManagementBuffer.h"
#include "MtkNativeTrace.hpp"
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <string.h>

#define super IO80211AWDLProtocol
OSDefineMetaClassAndStructors(WTLWirelessAWDLIf, IO80211AWDLProtocol)

// Exported Tahoe IO80211Family symbols for monitorAWDLDataMode RX/TX counter updates
// (vtable-verified before writing, matching ForbiddenItlwm AirportItlwmV2.cpp).
extern "C" void *wtlSkywalkGetPeerManager(void *iface) __asm__("__ZN23IO80211SkywalkInterface14getPeerManagerEv");
extern const uintptr_t wtlAwdlPeerManagerVtable[] __asm__("__ZTV22IO80211AWDLPeerManager");

namespace {
constexpr uint32_t kAwdlTxPoolPackets = 1024;
constexpr uint32_t kAwdlRxPoolPackets = 512;
constexpr uint32_t kAwdlBufferSize = 2048;
constexpr uint32_t kAwdlQueueCap = 256;

// Apple 802.11 channel flags
constexpr uint32_t kChanFlag20MHz = 0x0002;
constexpr uint32_t kChanFlag2GHz  = 0x0008;
constexpr uint32_t kChanFlag5GHz  = 0x0010;

// 72-byte ManagementMetadata for IO80211VirtualInterface::bpfTapInput(..., type=12, ...)
struct AwdlMgmtMetadata {
    uint8_t peer[6];
    uint8_t reserved[6];
    uint32_t version;
    uint32_t channel;
    uint32_t channelFlags;
    uint8_t tail[20];
    int32_t rssi;
    uint8_t tail2[24];
};
static_assert(sizeof(AwdlMgmtMetadata) == 72, "AWDL ManagementMetadata size");
static_assert(offsetof(AwdlMgmtMetadata, version) == 12, "AWDL ManagementMetadata version offset");
static_assert(offsetof(AwdlMgmtMetadata, rssi) == 0x2c, "AWDL ManagementMetadata rssi offset");

template <typename T>
inline void put(uint8_t *b, size_t off, T v) { memcpy(b + off, &v, sizeof(v)); }
template <typename T>
inline T get(const uint8_t *b, size_t off) { T v; memcpy(&v, b + off, sizeof(v)); return v; }
inline void put16le(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32le(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
inline uint16_t get16le(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
inline uint32_t get32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
inline uint64_t awdlNowUs() {
    uint64_t nowAbs = 0, nowNs = 0;
    clock_get_uptime(&nowAbs);
    absolutetime_to_nanoseconds(nowAbs, &nowNs);
    return nowNs / 1000ULL;
}
inline uint8_t globalOperatingClass20(uint8_t ch) {
    if (ch >= 1 && ch <= 13) return 81;
    if (ch >= 36 && ch <= 48) return 115;
    if (ch >= 149 && ch <= 161) return 124;
    if (ch == 165) return 125;
    return 0;
}
inline bool awdlAllow80MHz() {
    static int cached = -1;
    if (cached < 0) {
        int v = 0;
        bool force20 = PE_parse_boot_argn("-mtkawdl20", &v, sizeof(v)) ||
                       (PE_parse_boot_argn("mtkawdl20", &v, sizeof(v)) && v != 0);
        cached = force20 ? 0 : 1;
    }
    return cached != 0;
}
inline uint8_t globalOperatingClassAwdl(uint8_t ch, bool allow80) {
    if (allow80 && ((ch >= 149 && ch <= 161) || (ch >= 36 && ch <= 48))) return 128;
    return globalOperatingClass20(ch);
}
inline void rel(OSObject *o) { if (o) o->release(); }

// Trim trailing zero bytes on AWDL Action frames if TLV walk ends cleanly before zeros.
uint32_t trimAwdlActionZeros(const uint8_t *f, uint32_t len) {
    if (len <= 40) return len;
    uint32_t off = 40, end = 40;
    while (off + 3 <= len) {
        uint16_t tl = get16le(f + off + 1);
        if (tl > len - off - 3) break;
        if (f[off] != 0 || tl != 0) end = off + 3 + tl;
        off += 3 + tl;
    }
    if (off == len) return len;
    if (end <= 40) return len;
    for (uint32_t i = end; i < len; i++) {
        if (f[i] != 0) return len;
    }
    return end;
}

void formatHex16(const uint8_t *p, uint32_t len, char out[48]) {
    uint32_t n = len < 16 ? len : 16;
    size_t k = 0;
    for (uint32_t i = 0; i < n && k + 3 < 48; i++) {
        k += snprintf(out + k, 48 - k, "%02x", p[i]);
    }
    out[k] = 0;
}
} // namespace

// ---- Core callbacks (core work loop gate held) ------------------------------

void WTLWirelessAWDLIf::cbRxAction(void *ctx, const uint8_t *frame, uint32_t len, uint8_t channel, int8_t rssi) {
    auto *self = static_cast<WTLWirelessAWDLIf *>(ctx);
    if (!self || !self->rxLock || !self->rxActRing || !frame || len < 40 || len > sizeof(RxActSlot::bytes)) return;
    IOLockLock(self->rxLock);
    uint32_t next = (self->rxActHead + 1) % kRxActRing;
    if (next != self->rxActTail) {
        RxActSlot &s = self->rxActRing[self->rxActHead];
        s.len = (uint16_t)len;
        s.ch = channel;
        s.rssi = rssi;
        memcpy(s.bytes, frame, len);
        self->rxActHead = next;
    } else {
        self->mgmtDrop++;
    }
    IOLockUnlock(self->rxLock);
}

void WTLWirelessAWDLIf::cbRxData(void *ctx, const uint8_t *frame, uint32_t len, uint8_t channel, int8_t rssi) {
    auto *self = static_cast<WTLWirelessAWDLIf *>(ctx);
    if (!self || !self->rxLock || !self->rxDataRing || !frame || len < 40 || len > sizeof(RxDataSlot::bytes)) return;
    IOLockLock(self->rxLock);
    uint32_t next = (self->rxDataHead + 1) % kRxDataRing;
    if (next != self->rxDataTail) {
        RxDataSlot &s = self->rxDataRing[self->rxDataHead];
        s.len = (uint16_t)len;
        s.ch = channel;
        s.rssi = rssi;
        memcpy(s.bytes, frame, len);
        self->rxDataHead = next;
    } else {
        self->rxDataDrop++;
    }
    IOLockUnlock(self->rxLock);
}

// ---- Gated calls into MT7925 core -------------------------------------------

IOReturn WTLWirelessAWDLIf::gatedPushConfig(OSObject *owner, void *cfg, void *, void *, void *) {
    auto *self = static_cast<WTLWirelessAWDLIf *>(owner);
    if (!self || !self->awdlOps || !self->core || !cfg) return kIOReturnError;
    self->awdlOps->set_config(self->core, static_cast<const mtk_awdl_config *>(cfg));
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::gatedTxAction(OSObject *owner, void *buf, void *len, void *ch, void *) {
    auto *self = static_cast<WTLWirelessAWDLIf *>(owner);
    if (!self || !self->awdlOps || !self->core || !buf) return kIOReturnError;
    self->awdlOps->tx_action(self->core, static_cast<const uint8_t *>(buf), (uint32_t)(uintptr_t)len, (uint8_t)(uintptr_t)ch);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::gatedTxData(OSObject *owner, void *buf, void *len, void *ch, void *resOut) {
    auto *self = static_cast<WTLWirelessAWDLIf *>(owner);
    int rc = MTK_TX_DROPPED;
    if (self && self->awdlOps && self->core && buf) {
        rc = self->awdlOps->tx_data(self->core, static_cast<const uint8_t *>(buf), (uint32_t)(uintptr_t)len, (uint8_t)(uintptr_t)ch);
    }
    if (resOut) *static_cast<int *>(resOut) = rc;
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::gatedTxDataBatch(OSObject *owner, void *items, void *count, void *, void *) {
    auto *self = static_cast<WTLWirelessAWDLIf *>(owner);
    auto *arr = static_cast<mtk_awdl_tx_item *>(items);
    uint32_t n = (uint32_t)(uintptr_t)count;
    if (!self || !self->awdlOps || !self->core || !arr || !n) return kIOReturnError;
    if (self->awdlOps->size >= sizeof(mtk_awdl_ops) && self->awdlOps->tx_data_batch) {
        self->awdlOps->tx_data_batch(self->core, arr, n);
    } else {
        for (uint32_t i = 0; i < n; i++) {
            arr[i].rc = self->awdlOps->tx_data(self->core, arr[i].frame, arr[i].len, arr[i].channel);
        }
    }
    return kIOReturnSuccess;
}

void WTLWirelessAWDLIf::pushCoreConfig() {
    if (!coreBound || !awdlOps || !core || !coreLoop) return;
    mtk_awdl_config cfg = {};
    cfg.enabled = syncEnabled ? 1u : 0u;
    memcpy(cfg.local_addr, localAddr, 6);
    memcpy(cfg.bssid, bssid, 6);
    cfg.master_ch = (uint8_t)(masterCh & 0xff);
    cfg.sec_master_ch = (uint8_t)(secMasterCh & 0xff);
    cfg.presence_mode = (uint8_t)(presenceMode & 0xff);
    coreLoop->runAction(gatedPushConfig, this, &cfg);
}

// ---- Skywalk TX / RX --------------------------------------------------------

// Compute RFC 8200 IPv6 Layer-4 checksum (UDP=17, TCP=6, ICMPv6=58) in-place on an IPv6 packet
// so packets are always valid on the air even if BSD PARTIAL_CSUM offload left a partial sum.
static void fixIpv6L4Checksum(uint8_t *ip, uint32_t ipLen) {
    if (!ip || ipLen < 48 || (ip[0] >> 4) != 6) return;
    uint32_t payLen = ((uint32_t)ip[4] << 8) | ip[5];
    if (payLen + 40 > ipLen) return;
    uint8_t nh = ip[6];
    uint32_t csumOff = 0;
    if (nh == 17 && payLen >= 8) csumOff = 6;       // UDP
    else if (nh == 6 && payLen >= 20) csumOff = 16; // TCP
    else if (nh == 58 && payLen >= 4) csumOff = 2;  // ICMPv6
    else return;
    uint8_t *l4 = ip + 40;
    l4[csumOff] = 0;
    l4[csumOff + 1] = 0;
    uint32_t sum = 0;
    auto addBytes = [&sum](const uint8_t *b, uint32_t n) {
        for (uint32_t i = 0; i < n; i += 2) {
            sum += ((uint32_t)b[i] << 8) | (i + 1 < n ? (uint32_t)b[i + 1] : 0u);
        }
    };
    addBytes(ip + 8, 32);       // src + dst IPv6 addresses
    sum += payLen;              // upper-layer packet length
    sum += nh;                  // next header
    addBytes(l4, payLen);
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    uint16_t res = (uint16_t)(~sum & 0xffffu);
    if (nh == 17 && res == 0) res = 0xffffu; // RFC 8200: UDP checksum 0 is transmitted as 0xffff
    l4[csumOff] = (uint8_t)(res >> 8);
    l4[csumOff + 1] = (uint8_t)(res & 0xff);
}

uint32_t WTLWirelessAWDLIf::txSubAction(OSObject *owner, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *pkts, uint32_t count, void *) {
    auto *self = OSDynamicCast(WTLWirelessAWDLIf, owner);
    if (!self || !pkts || !count) return 0;
    self->txSubCount += count;
    if (!self->syncEnabled || !self->coreBound || !self->awdlOps || !self->coreLoop || !self->txBatchBuf) {
        // Never return 0 permanently on Skywalk TxSubmissionQueue (legacyDequeue stops retrying on 0):
        // drop and complete offered packets cleanly while AWDL is not ready.
        uint32_t used = 0;
        for (; used < count && self->pendingTxCount < kPendingTxMax; used++) {
            if (!pkts[used]) break;
            self->txDataDropped++;
            self->pendingTx[self->pendingTxCount++] = pkts[used];
        }
        return used;
    }

    uint8_t ch = (self->secMasterCh > 14) ? (uint8_t)(self->secMasterCh & 0xff)
                                          : (self->masterCh ? (uint8_t)(self->masterCh & 0xff) : 149);
    uint32_t used = 0;
    uint32_t batchCount = 0;
    auto flushBatch = [&]() {
        if (!batchCount) return;
        self->coreLoop->runAction(gatedTxDataBatch, self, self->txBatchItems, (void *)(uintptr_t)batchCount);
        for (uint32_t i = 0; i < batchCount; i++) {
            if (self->txBatchItems[i].rc == MTK_TX_OK) self->txDataSent++;
            else self->txDataDropped++;
        }
        batchCount = 0;
    };

    for (; used < count && self->pendingTxCount < kPendingTxMax; used++) {
        IOSkywalkPacket *p = pkts[used];
        if (!p) break;
        bool single = p->getPacketBufferCount() == 1;
        uint32_t len = p->getDataLength();
        uint32_t size = single ? p->getBufferSize() : 0;
        uint16_t off = single ? p->getDataOffset() : 0;
        const uint8_t *base = single ? static_cast<const uint8_t *>(p->getDataVirtualAddress()) : nullptr;
        if (!base || len < 14 + 40 || len > 1514 || off > size || len > size - off) {
            self->txDataDropped++;
            self->pendingTx[self->pendingTxCount++] = p;
            continue;
        }
        const uint8_t *eth = base + off;
        // AWDL carries IPv6 (0x86dd) frames
        if (eth[12] != 0x86 || eth[13] != 0xdd || ((eth[14] >> 4) != 6)) {
            self->txDataDropped++;
            self->pendingTx[self->pendingTxCount++] = p;
            continue;
        }
        bool isUnicast = (eth[0] & 1) == 0;
        uint32_t macHdrLen = isUnicast ? 26u : 24u;
        uint32_t ipLen = len - 14;
        if (macHdrLen + 16 + ipLen > 1600) {
            self->txDataDropped++;
            self->pendingTx[self->pendingTxCount++] = p;
            continue;
        }
        uint8_t *f = self->txBatchBuf + batchCount * 1600u;
        bzero(f, macHdrLen);
        f[0] = isUnicast ? 0x88 : 0x08;                 // QoS Data (TID 0, VHT/HT MCS) for unicast; non-QoS 0x08 for multicast mDNS
        f[1] = 0x00;                                    // ToDS=0, FromDS=0, Unprotected
        memcpy(f + 4, eth, 6);                          // DA
        memcpy(f + 10, self->localAddr, 6);             // SA
        memcpy(f + 16, self->bssid, 6);                 // BSSID 00:25:00:ff:94:73
        uint16_t seq = self->dataSeq++;
        put16le(f + 22, (uint16_t)((seq & 0x0fff) << 4));
        // 16-byte AWDL LLC/SNAP + AWDL Data Header (aa aa 03 00 17 f2 08 00 | minExt presence seqLo seqHi 00 00 86 dd)
        static const uint8_t kAwdlPrefix[8] = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00};
        uint8_t *p16 = f + macHdrLen;
        memcpy(p16, kAwdlPrefix, 8);
        p16[8] = 3;
        p16[9] = self->presenceMode ? (uint8_t)self->presenceMode : 4;
        put16le(p16 + 10, seq);
        p16[12] = 0;
        p16[13] = 0;
        p16[14] = 0x86;
        p16[15] = 0xdd;
        memcpy(p16 + 16, eth + 14, ipLen);
        fixIpv6L4Checksum(p16 + 16, ipLen);

        mtk_awdl_tx_item &it = self->txBatchItems[batchCount++];
        it.frame = f;
        it.len = macHdrLen + 16 + ipLen;
        it.channel = ch;
        it.rc = MTK_TX_DROPPED;
        self->pendingTx[self->pendingTxCount++] = p;
        if (batchCount >= kTxBatchMax) {
            flushBatch();
            self->completeTx();
        }
    }
    flushBatch();
    if (self->pendingTxCount) self->completeTx();
    // Deliver any iPhone QUIC ACKs just pulled by core pollRx() without waiting 1 ms for awdlTimer!
    if (self->rxDataHead != self->rxDataTail) self->drainRxData();
    return used;
}

uint32_t WTLWirelessAWDLIf::rxSubAction(OSObject *, IOSkywalkRxSubmissionQueue *, IOSkywalkPacket *const *, uint32_t, void *) {
    return 0;
}

void WTLWirelessAWDLIf::completeTx() {
    if (!pendingTxCount || !txComp) return;
    if (txComp->enqueuePackets(pendingTx, pendingTxCount, 0) == kIOReturnSuccess) {
        txDataCompleted += pendingTxCount;
        pendingTxCount = 0;
        return;
    }
    uint32_t done = 0;
    while (done < pendingTxCount) {
        if (txComp->enqueuePackets(&pendingTx[done], 1, 0) != kIOReturnSuccess) break;
        done++;
    }
    if (!done) return;
    pendingTxCount -= done;
    if (pendingTxCount) memmove(pendingTx, pendingTx + done, pendingTxCount * sizeof(pendingTx[0]));
    txDataCompleted += done;
}

static bool awdlReadSui(const uint8_t *f, uint32_t len, uint16_t *sui) {
    if (!f || !sui || len < 40) return false;
    uint32_t off = 40;
    while (len - off >= 3) {
        uint32_t n = (uint32_t)f[off + 1] | ((uint32_t)f[off + 2] << 8);
        if (n > len - off - 3) return false;
        if (f[off] == 6 && n >= 5) {
            *sui = (uint16_t)(f[off + 6] | ((uint16_t)f[off + 7] << 8));
            return true;
        }
        off += 3 + n;
    }
    return false;
}

void WTLWirelessAWDLIf::drainRxAction() {
    if (!rxLock || !rxActRing || !ctl) return;
    IO80211BufferPool *pool = itlGetMgmtFramePool(ctl);
    if (!pool) return;

    for (uint32_t n = 0; n < kRxActRing; n++) {
        RxActSlot s;
        IOLockLock(rxLock);
        bool ready = rxActHead != rxActTail;
        if (ready) {
            s = rxActRing[rxActTail];
            rxActTail = (rxActTail + 1) % kRxActRing;
        }
        IOLockUnlock(rxLock);
        if (!ready) break;

        uint32_t flen = trimAwdlActionZeros(s.bytes, s.len);
        if (flen < 40 || s.bytes[0] != 0xd0 || s.bytes[24] != 0x7f) { mgmtDrop++; continue; }
        // Track peer's TLV 0x04 AW clock (exact downCounterTU + awSeq) and TLV 24 (Election v2)
        // so our AW_START events & outgoing PSF/MIF frames lock to the iPhone's exact EAW phase and election!
        uint64_t rxNowUs = awdlNowUs();
        if (flen >= 43 + 31 && s.bytes[40] == 0x04) {
            uint16_t tlen = get16le(s.bytes + 41);
            if (tlen >= 31 && 43u + tlen <= flen) {
                const uint8_t *sp = s.bytes + 43;
                uint16_t downTu = get16le(sp + 1);
                uint16_t awPerTu = get16le(sp + 5);
                uint16_t awSeq = get16le(sp + 29);
                if (awPerTu < 4 || awPerTu > 128) awPerTu = 16;
                peerAwSeq = awSeq;
                peerAnchorEaw = awSeq / 4u;
                peerEawUs = (uint64_t)awPerTu * 4ULL * 1024ULL;
                peerEawEndUs = rxNowUs + (uint64_t)downTu * 1024ULL;
                peerClockUs = rxNowUs;
                memcpy(peerAddr, s.bytes + 10, 6);
                hasPeerClock = true;
            }
        }
        for (uint32_t toff = 40; flen - toff >= 3;) {
            uint32_t tl = get16le(s.bytes + toff + 1);
            if (tl > flen - toff - 3) break;
            if (s.bytes[toff] == 24 && tl >= 40) {
                const uint8_t *ev2 = s.bytes + toff + 3;
                memcpy(peerElecMaster, ev2, 6);
                memcpy(peerElecSync, ev2 + 6, 6);
                peerElecMasterCounter = get32le(ev2 + 12);
                peerElecHeight = get32le(ev2 + 16);
                peerElecMasterMetric = get32le(ev2 + 20);
                memcpy(peerAddr, s.bytes + 10, 6);
                peerElecUs = rxNowUs;
                hasPeerElec = true;
                break;
            }
            toff += 3 + tl;
        }
        // PeerServiceCache (AWDLServiceMerge.hpp): peers spread TLV 0x02 Bonjour records across frames,
        // while IO80211Family only ingests them for ~4 frames per SUI change. Cache & merge per SUI!
        const uint8_t *submitFrame = s.bytes;
        uint32_t submitLen = flen;
        uint16_t frameSui = 0;
        if (svcCache && svcMergeBuf && awdlReadSui(s.bytes, flen, &frameSui)) {
            const uint8_t *from = s.bytes + 10;
            if (!svcCache->valid || memcmp(svcCache->peer, from, 6) != 0 || svcCache->sui != frameSui) {
                svcCache->valid = true;
                memcpy(svcCache->peer, from, 6);
                svcCache->sui = frameSui;
                svcCache->records = 0;
                svcCache->used = 0;
            }
            // Note any new TLV 0x02 entries in this frame
            uint32_t off = 40;
            while (flen - off >= 3) {
                uint32_t tl = (uint32_t)s.bytes[off + 1] | ((uint32_t)s.bytes[off + 2] << 8);
                if (tl > flen - off - 3) break;
                if (s.bytes[off] == 2) {
                    uint32_t entryLen = 3 + tl;
                    bool exists = false;
                    for (uint32_t i = 0; i < svcCache->records; i++) {
                        if (svcCache->lengths[i] == entryLen &&
                            memcmp(svcCache->bytes + svcCache->offsets[i], s.bytes + off, entryLen) == 0) {
                            exists = true;
                            break;
                        }
                    }
                    if (!exists && svcCache->records < kSvcRecMax && svcCache->used + entryLen <= kSvcCacheBytes) {
                        svcCache->offsets[svcCache->records] = (uint16_t)svcCache->used;
                        svcCache->lengths[svcCache->records] = (uint16_t)entryLen;
                        memcpy(svcCache->bytes + svcCache->used, s.bytes + off, entryLen);
                        svcCache->used += entryLen;
                        svcCache->records++;
                    }
                }
                off += 3 + tl;
            }
            // Merge any cached TLV 0x02 entries missing from this frame (if frame parses cleanly to end)
            if (off == flen && svcCache->records > 0) {
                bool have[kSvcRecMax] = {};
                uint32_t present = 0;
                uint32_t scan = 40;
                while (flen - scan >= 3) {
                    uint32_t tl = (uint32_t)s.bytes[scan + 1] | ((uint32_t)s.bytes[scan + 2] << 8);
                    if (tl > flen - scan - 3) break;
                    if (s.bytes[scan] == 2) {
                        present++;
                        for (uint32_t i = 0; i < svcCache->records; i++) {
                            if (svcCache->lengths[i] == 3 + tl &&
                                memcmp(svcCache->bytes + svcCache->offsets[i], s.bytes + scan, 3 + tl) == 0) {
                                have[i] = true;
                            }
                        }
                    }
                    scan += 3 + tl;
                }
                uint32_t extra = 0, addCnt = 0;
                for (uint32_t i = 0; i < svcCache->records; i++) {
                    if (!have[i]) { extra += svcCache->lengths[i]; addCnt++; }
                }
                if (addCnt > 0 && present + addCnt <= 96 && flen + extra <= 1500) {
                    memcpy(svcMergeBuf, s.bytes, flen);
                    uint32_t w = flen;
                    for (uint32_t i = 0; i < svcCache->records; i++) {
                        if (!have[i]) {
                            memcpy(svcMergeBuf + w, svcCache->bytes + svcCache->offsets[i], svcCache->lengths[i]);
                            w += svcCache->lengths[i];
                        }
                    }
                    submitFrame = svcMergeBuf;
                    submitLen = w;
                    svcMerges++;
                }
            }
        }

        uint32_t bodyLen = submitLen - 24;
        IO80211Buffer *buf = pool->getBuffer();
        if (!buf) { mgmtDrop++; break; }
        void *dst = buf->getBytesNoCopy();
        if (!dst || bodyLen > buf->getCapacity()) {
            buf->returnBuffer();
            mgmtDrop++;
            continue;
        }
        memcpy(dst, submitFrame + 24, bodyLen);
        buf->setLength(bodyLen);

        AwdlMgmtMetadata meta = {};
        memcpy(meta.peer, s.bytes + 10, 6);
        meta.version = 1;
        meta.channel = s.ch ? s.ch : (masterCh ? masterCh : 149);
        meta.channelFlags = (meta.channel > 14) ? (kChanFlag5GHz | kChanFlag20MHz) : (kChanFlag2GHz | kChanFlag20MHz);
        meta.rssi = (s.rssi != -127) ? (int32_t)s.rssi : -50;
        itlSubmitMgmtFrame(this, buf, 12, &meta, sizeof(meta));
        mgmtSubmitted++;
    }
}

void WTLWirelessAWDLIf::drainRxData() {
    if (!rxLock || !rxDataRing || !rxPool || !rxComp) return;
    static const uint8_t kOuterLlc[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
    static const uint8_t kAwdlLlc[8]  = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00};
    static constexpr uint32_t kRxBatchMax = 64;
    IOSkywalkPacket *rxBatch[kRxBatchMax];
    uint32_t rxBatchN = 0;

    auto flushRxBatch = [&]() {
        if (!rxBatchN) return;
        if (rxComp->enqueuePackets(rxBatch, rxBatchN, 0) == kIOReturnSuccess) {
            rxDataDelivered += rxBatchN;
            rxBatchN = 0;
            return;
        }
        for (uint32_t i = 0; i < rxBatchN; i++) {
            if (rxComp->enqueuePackets(&rxBatch[i], 1, 0) == kIOReturnSuccess) {
                rxDataDelivered++;
            } else {
                rxPool->deallocatePacket(rxBatch[i]);
                rxDataDrop++;
            }
        }
        rxBatchN = 0;
    };

    for (uint32_t n = 0; n < kRxDataRing; n++) {
        RxDataSlot s;
        IOLockLock(rxLock);
        bool ready = rxDataHead != rxDataTail;
        if (ready) {
            s = rxDataRing[rxDataTail];
            rxDataTail = (rxDataTail + 1) % kRxDataRing;
        }
        IOLockUnlock(rxLock);
        if (!ready) break;

        const uint8_t *f = s.bytes;
        uint32_t flen = s.len;
        auto noteDrop = [&](const char *why, IOReturn rc) {
            rxDataDrop++;
            if (rxDataDrop <= 6) {
                char hex[96] = {};
                uint32_t dumpN = flen < 44 ? flen : 44;
                size_t k = 0;
                for (uint32_t i = 0; i < dumpN && k + 3 < sizeof(hex); i++) {
                    k += (size_t)snprintf(hex + k, sizeof(hex) - k, "%02x", f[i]);
                }
                char info[160];
                snprintf(info, sizeof(info), "step=%s rc=0x%x len=%u hex=%s", why, (unsigned)rc, flen, hex);
                setProperty("MtkAwdlRxDropInfo", info);
                IOLog("WTLWirelessAWDL: rxDataDrop %s\n", info);
            }
        };
        if (flen < 40 || (f[0] != 0x08 && f[0] != 0x88) || (f[1] & 0xc7)) { noteDrop("hdr", 0); continue; }
        uint32_t hdr = (f[0] == 0x88) ? 26u : 24u;
        if (hdr == 26 && (f[24] & 0x80)) { noteDrop("amsdu", 0); continue; }
        if (flen < hdr + 16) { noteDrop("short", 0); continue; }
        const uint8_t *pay = f + hdr;
        uint32_t payLen = flen - hdr;
        // Strip optional outer LLC length wrapper (seen on larger peer AWDL data frames)
        if (payLen >= 24 && memcmp(pay, kOuterLlc, 6) == 0) {
            uint32_t innerLen = ((uint32_t)pay[6] << 8) | pay[7];
            if (innerLen != payLen - 8) { noteDrop("outerLen", 0); continue; }
            pay += 8;
            payLen -= 8;
        }
        if (payLen < 16 + 40 || memcmp(pay, kAwdlLlc, 8) != 0 || pay[14] != 0x86 || pay[15] != 0xdd) {
            noteDrop("llc", 0);
            continue;
        }
        const uint8_t *ip = pay + 16;
        uint32_t ipLen = payLen - 16;
        if ((ip[0] >> 4) != 6 || ipLen > 1500) { noteDrop("ipv6", 0); continue; }
        uint32_t ethLen = 14 + ipLen;

        IOSkywalkPacket *p = nullptr;
        const char *failStep = "alloc";
        IOReturn r = rxPool->allocatePacket(1, &p, 1);
        if (r == kIOReturnSuccess && p) {
            failStep = "prepare";
            r = p->prepareWithQueue(nullptr, 0, 0);
            uint8_t *dst = (r == kIOReturnSuccess && p->getPacketBufferCount() == 1)
                               ? static_cast<uint8_t *>(p->getDataVirtualAddress())
                               : nullptr;
            if (r == kIOReturnSuccess && (!dst || p->getBufferSize() < ethLen)) { failStep = "buf"; r = kIOReturnNoSpace; }
            if (r == kIOReturnSuccess) {
                memcpy(dst, f + 4, 6);                  // DA
                memcpy(dst + 6, f + 10, 6);             // SA
                dst[12] = 0x86;
                dst[13] = 0xdd;
                memcpy(dst + 14, ip, ipLen);
                failStep = "setlen";
                r = p->setDataOffsetAndLength(0, ethLen);
            }
            if (r == kIOReturnSuccess) {
                failStep = "meta";
                auto *np = static_cast<IOSkywalkNetworkPacket *>(p);
                r = np->setHeadroom(0);
                if (r == kIOReturnSuccess) r = np->setLinkHeaderLength(14);
                bool bcast = (f[4] & f[5] & f[6] & f[7] & f[8] & f[9]) == 0xff;
                if (r == kIOReturnSuccess && bcast) r = np->setIsLinkBroadcast(true);
                else if (r == kIOReturnSuccess && (f[4] & 1)) r = np->setIsLinkMulticast(true);
                if (r == kIOReturnSuccess) r = np->setRxChecksumInfo(0, 0);
            }
            if (r == kIOReturnSuccess) {
                rxBatch[rxBatchN++] = p;
                if (rxBatchN >= kRxBatchMax) flushRxBatch();
            } else {
                rxPool->deallocatePacket(p);
                noteDrop(failStep, r);
            }
        } else {
            noteDrop(failStep, r);
        }
    }
    flushRxBatch();
}

uint32_t WTLWirelessAWDLIf::buildActionFrame(bool isMif, uint8_t *out, uint32_t cap) {
    const uint8_t *src = (isMif && miLen >= 16) ? miBody : syncTemplate;
    uint32_t srcLen = (isMif && miLen >= 16) ? miLen : syncTemplateLen;
    if (!srcLen || !out) return 0;

    uint64_t nowUs64 = awdlNowUs();
    uint32_t nowUs = (uint32_t)nowUs64;
    uint16_t seq = (uint16_t)((actSeq++ & 0x0fff) << 4);

    if (src[0] == 0xd0 && srcLen >= 40 && srcLen <= cap) {
        // Full 802.11 Action frame already present
        memcpy(out, src, srcLen);
        memcpy(out + 10, localAddr, 6);
        memcpy(out + 16, bssid, 6);
        put16le(out + 22, seq);
        put32le(out + 32, nowUs);
        put32le(out + 36, nowUs);
        return srcLen;
    }
    if (srcLen >= 16 && src[0] == 0x7f && src[1] == 0x00 && src[2] == 0x17 && src[3] == 0xf2 && src[4] == 0x08) {
        // Action body starting at Category 0x7f
        if (24 + srcLen > cap) return 0;
        bzero(out, 24);
        out[0] = 0xd0;
        memset(out + 4, 0xff, 6);
        memcpy(out + 10, localAddr, 6);
        memcpy(out + 16, bssid, 6);
        put16le(out + 22, seq);
        memcpy(out + 24, src, srcLen);
        put32le(out + 32, nowUs);
        put32le(out + 36, nowUs);
        return 24 + srcLen;
    }

    // Raw AWDL static TLV stream (confirmed on Tahoe 25G422: syncTemplate starts with TLV 0x06,
    // miBody starts with TLV 0x18). Build full iPhone-compatible PSF/MIF Action frame matching
    // ForbiddenItlwm AWDLPeerProbe.hpp + AWDLLocalSchedule.hpp:
    //   24B 802.11 + 16B AWDL header
    //   + 76B TLV 0x04 (Sync Params)
    //   + 24B TLV 0x05 (Election Params v1)
    //   + 44B TLV 0x12 (Channel Sequence v2 with IEEE 802.11 global operating classes)
    //   + filtered native TLVs from src (with TLV 24 updated to agree with election, stripping dup 4/5/18)
    //   + 12B TLV 0x07 (Data Path / HT Capabilities, if not already in src)
    constexpr uint32_t kSyncTlvValLen = 73;
    constexpr uint32_t kSyncTlvTotal = 3 + kSyncTlvValLen;  // 76
    constexpr uint32_t kElec1TlvTotal = 24;                 // 3 + 21
    constexpr uint32_t kChan2TlvTotal = 44;                 // 3 + 41
    constexpr uint32_t kRatesTlvTotal = 12;                 // 3 + 9
    constexpr uint32_t kPrefixTotal = 40 + kSyncTlvTotal + kElec1TlvTotal + kChan2TlvTotal;
    if (kPrefixTotal + kRatesTlvTotal > cap) return 0;

    // 1. Locate selfMetric / selfCounter from TLV 24 in src (or fallback to miBody / ioctl values)
    auto findTlv24 = [](const uint8_t *buf, uint32_t len, uint32_t *offOut, uint32_t *valLenOut) -> bool {
        for (uint32_t o = 0; o + 3 <= len;) {
            uint32_t tl = get16le(buf + o + 1);
            if (tl > len - o - 3) return false;
            if (buf[o] == 24 && tl >= 40) {
                if (offOut) *offOut = o;
                if (valLenOut) *valLenOut = tl;
                return true;
            }
            o += 3 + tl;
        }
        return false;
    };
    uint32_t srcTlv24Off = 0, srcTlv24Len = 0;
    bool srcHasTlv24 = findTlv24(src, srcLen, &srcTlv24Off, &srcTlv24Len);
    uint32_t miTlv24Off = 0, miTlv24Len = 0;
    bool miHasTlv24 = (!srcHasTlv24 && miLen >= 43) ? findTlv24(miBody, miLen, &miTlv24Off, &miTlv24Len) : false;

    uint32_t selfMetric = electionMetric ? electionMetric : 510;
    uint32_t selfCounter = 0;
    if (srcHasTlv24) {
        selfMetric = get32le(src + srcTlv24Off + 3 + 24);
        selfCounter = get32le(src + srcTlv24Off + 3 + 36);
    } else if (miHasTlv24) {
        selfMetric = get32le(miBody + miTlv24Off + 3 + 24);
        selfCounter = get32le(miBody + miTlv24Off + 3 + 36);
    }

    // 2. Determine active election state (prefer macOS ELECTION_PARAMS, fallback to live peer TLV 24)
    uint8_t topMaster[6];
    uint8_t syncAddr[6];
    uint32_t height = 0;
    uint32_t masterMetric = selfMetric;
    uint32_t masterCounter = selfCounter;
    memcpy(topMaster, localAddr, 6);
    memcpy(syncAddr, localAddr, 6);

    bool peerFresh = hasPeerClock && (nowUs64 >= peerClockUs) && ((nowUs64 - peerClockUs) < 3000000ULL);
    bool peerElecFresh = hasPeerElec && (nowUs64 >= peerElecUs) && ((nowUs64 - peerElecUs) < 3000000ULL);
    bool macFresh = macElecValid && (nowUs64 >= macElecUs) && ((nowUs64 - macElecUs) < 10000000ULL);
    bool following = false;

    if (macFresh && macElecHop > 0) {
        following = true;
        memcpy(topMaster, macElecRoot, 6);
        if (macElecHaveParent && (nowUs64 >= macElecParentUs) && ((nowUs64 - macElecParentUs) < 10000000ULL)) {
            memcpy(syncAddr, macElecParent, 6);
        } else if (peerFresh) {
            memcpy(syncAddr, peerAddr, 6);
        } else {
            memcpy(syncAddr, macElecRoot, 6);
        }
        height = macElecHop;
        masterMetric = macElecRootMetric;
        masterCounter = peerElecFresh ? peerElecMasterCounter : selfCounter;
    } else if (peerElecFresh && memcmp(peerElecMaster, localAddr, 6) != 0 &&
               (peerElecMasterCounter > selfCounter ||
                (peerElecMasterCounter == selfCounter &&
                 (peerElecMasterMetric > selfMetric ||
                  (peerElecMasterMetric == selfMetric && memcmp(peerElecMaster, localAddr, 6) > 0))))) {
        following = true;
        memcpy(topMaster, peerElecMaster, 6);
        memcpy(syncAddr, peerAddr, 6);
        height = peerElecHeight + 1;
        masterMetric = peerElecMasterMetric;
        masterCounter = peerElecMasterCounter;
    }

    // 3. Compute exact EAW phase & AW sequence synced to peer clock when following (or own clock when master)
    uint32_t eaw = 0, phaseTu = 0;
    uint16_t awCounter = 0;
    if (peerFresh) {
        int64_t d = (int64_t)nowUs64 - (int64_t)peerEawEndUs;
        int64_t e = (int64_t)(peerEawUs ? peerEawUs : 65536ULL);
        int64_t k = d >= 0 ? (d / e) : -((-d + e - 1) / e);
        uint64_t intoUs = (uint64_t)(d - k * e);
        eaw = (uint32_t)((int64_t)peerAnchorEaw + 1 + k);
        phaseTu = (uint32_t)(intoUs / 1024ULL);
        if (phaseTu >= 64) phaseTu = 63;
        awCounter = (uint16_t)((eaw * 4u + phaseTu / 16u) & 0xffffu);
    } else {
        eaw = (uint32_t)(nowUs64 / 65536ULL);
        phaseTu = (uint32_t)((nowUs64 % 65536ULL) / 1024ULL);
        awCounter = (uint16_t)((eaw * 4u + phaseTu / 16u) & 0xffffu);
    }

    // 4. Write 802.11 + AWDL Action header
    bzero(out, kPrefixTotal);
    out[0] = 0xd0;
    memset(out + 4, 0xff, 6);
    memcpy(out + 10, localAddr, 6);
    memcpy(out + 16, bssid, 6);
    put16le(out + 22, seq);
    out[24] = 0x7f;
    out[25] = 0x00;
    out[26] = 0x17;
    out[27] = 0xf2;
    out[28] = 0x08;
    out[29] = 0x10;
    out[30] = isMif ? 3 : 0;
    put32le(out + 32, nowUs);
    put32le(out + 36, nowUs);

    // 5. TLV 0x04: 73-byte Synchronization Parameters
    uint8_t mch = (uint8_t)(secMasterCh > 14 ? secMasterCh : (masterCh > 14 ? masterCh : 149));
    uint8_t nch = (uint8_t)(masterCh >= 1 && masterCh <= 13 ? masterCh : 6);
    uint8_t *sync = out + 40;
    sync[0] = 0x04;
    put16le(sync + 1, kSyncTlvValLen);
    uint8_t *sp = sync + 3;
    sp[0] = mch;                                            // nextChannel (5 GHz social ch 149)
    put16le(sp + 1, (uint16_t)(64 - phaseTu));              // txDownCounter
    sp[3] = mch;                                            // masterChannel
    sp[4] = 0;                                              // guardTime
    put16le(sp + 5, 16);                                    // awPeriod (16 TU)
    put16le(sp + 7, 110);                                   // afPeriod (110 TU)
    put16le(sp + 9, 0x1800);                                // flags
    put16le(sp + 11, 16);                                   // extensionLength
    put16le(sp + 13, 16);                                   // commonLength
    put16le(sp + 15, phaseTu < 16 ? (uint16_t)(16 - phaseTu) : 0); // remainingAW
    sp[17] = 3;                                             // minExtension
    sp[18] = 3;                                             // multicastExtension
    sp[19] = 3;                                             // unicastExtension
    sp[20] = 3;                                             // actionExtension
    memcpy(sp + 21, topMaster, 6);                          // masterAddress
    sp[27] = presenceMode ? (uint8_t)presenceMode : 4;      // presenceMode
    sp[28] = 0;                                             // reserved
    put16le(sp + 29, awCounter);                            // awSeq
    put16le(sp + 31, 0);                                    // apBeaconAlignmentDelta
    sp[33] = 15;                                            // chanSeqLen - 1 (16 slots)
    sp[34] = 1;                                             // encoding (legacy 2B slots)
    sp[35] = 0;                                             // dupCount
    sp[36] = 3;                                             // stepCount
    sp[37] = 0xff;                                          // fillChannel low
    sp[38] = 0xff;                                          // fillChannel high
    uint8_t slots[16];
    for (unsigned i = 0; i < 16; i++) {
        // Apple-aligned 16-slot schedule: slot 8 = ch 6 (2.4 GHz), slots 0..7 & 9..15 = ch 149 (80 MHz Class 128)!
        // Matches iPhone Low Power ([40,0,149,...,6,0,149,...]) AND High Power ([149x6,40,40,6,149x5,40,40]) 100%!
        uint8_t ch = (i == 8) ? nch : mch;
        slots[i] = ch;
        sp[39 + 2 * i] = (ch <= 14) ? 0x2b : 0x1b;
        sp[40 + 2 * i] = ch;
    }
    sp[71] = 0;
    sp[72] = 0;

    // 6. TLV 0x05: 21-byte Election Parameters v1 (mandatory for iPhone peer acceptance!)
    uint8_t *e1 = out + 40 + kSyncTlvTotal;
    e1[0] = 5;
    put16le(e1 + 1, 21);
    e1[3 + 3] = (uint8_t)(height > 0xff ? 0xff : height);
    memcpy(e1 + 3 + 5, topMaster, 6);
    put32le(e1 + 3 + 11, masterMetric);
    put32le(e1 + 3 + 15, selfMetric);

    // 7. TLV 0x12 (18): 41-byte Channel Sequence v2 with global operating classes (mandatory for iPhone!)
    uint8_t *c2 = e1 + kElec1TlvTotal;
    c2[0] = 18;
    put16le(c2 + 1, 41);
    static const uint8_t kC2Hdr[6] = {15, 3, 0, 3, 0xff, 0xff};
    memcpy(c2 + 3, kC2Hdr, 6);
    const bool allow80 = awdlAllow80MHz();
    for (unsigned i = 0; i < 16; i++) {
        c2[9 + 2 * i] = slots[i];
        c2[10 + 2 * i] = globalOperatingClassAwdl(slots[i], allow80);
    }

    // 8. Copy remaining native TLVs from src (strip duplicate 4/5/18; update TLV 24 in-place)
    uint32_t w = kPrefixTotal;
    bool hasNativeRates = false;
    bool wroteTlv24 = false;
    bool parsedAll = true;
    uint32_t off = 0;
    while (off < srcLen) {
        if (srcLen - off < 3) { parsedAll = false; break; }
        uint32_t tl = get16le(src + off + 1);
        if (tl > srcLen - off - 3) { parsedAll = false; break; }
        uint8_t type = src[off];
        if (type != 4 && type != 5 && type != 18) {
            if (w + 3 + tl > cap) { parsedAll = false; break; }
            memcpy(out + w, src + off, 3 + tl);
            if (type == 7) hasNativeRates = true;
            if (type == 24 && tl >= 40) {
                uint8_t *v = out + w + 3;
                memcpy(v, topMaster, 6);
                memcpy(v + 6, syncAddr, 6);
                put32le(v + 12, masterCounter);
                put32le(v + 16, height);
                put32le(v + 20, masterMetric);
                wroteTlv24 = true;
            }
            w += 3 + tl;
        }
        off += 3 + tl;
    }
    if (!parsedAll) {
        // Fallback: copy raw src if TLV stream wasn't cleanly bounded
        if (kPrefixTotal + srcLen > cap) return 0;
        memcpy(out + kPrefixTotal, src, srcLen);
        w = kPrefixTotal + srcLen;
    } else if (!wroteTlv24 && miHasTlv24 && (w + 3 + miTlv24Len <= cap)) {
        // Ensure PSF also carries TLV 24 if syncTemplate omitted it
        memcpy(out + w, miBody + miTlv24Off, 3 + miTlv24Len);
        uint8_t *v = out + w + 3;
        memcpy(v, topMaster, 6);
        memcpy(v + 6, syncAddr, 6);
        put32le(v + 12, masterCounter);
        put32le(v + 16, height);
        put32le(v + 20, masterMetric);
        w += 3 + miTlv24Len;
    }

    // 9. TLV 0x07: 9-byte Data Path / HT Capabilities (2-stream HT MCS 0-15, q[3+3]=0x00)
    if (!hasNativeRates && w + kRatesTlvTotal <= cap) {
        uint8_t *q = out + w;
        bzero(q, kRatesTlvTotal);
        q[0] = 7;
        put16le(q + 1, 9);
        q[3 + 2] = 0x6f;
        q[3 + 4] = 0x1b;
        q[3 + 5] = 0xff;
        q[3 + 6] = 0xff;
        w += kRatesTlvTotal;
    }

    // Publish one-shot + periodic TLV summary for diagnostics (verifies TLV 4, 5, 18, 24, 2, 7 on wire)
    bool &logged = isMif ? txActLoggedMif : txActLoggedPsf;
    if (!logged || (txActSent % 64) == (isMif ? 1u : 0u)) {
        logged = true;
        char tags[128] = {};
        size_t tk = 0;
        for (uint32_t o = 40; o + 3 <= w && tk + 8 < sizeof(tags);) {
            uint32_t tl = get16le(out + o + 1);
            if (tl > w - o - 3) break;
            tk += (size_t)snprintf(tags + tk, sizeof(tags) - tk, "%s%u", tk ? "," : "", (unsigned)out[o]);
            o += 3 + tl;
        }
        char info[192];
        snprintf(info, sizeof(info), "len=%u %s h=%u m=%02x:%02x:%02x:%02x:%02x:%02x tlvs=[%s]",
                 w, following ? "follow" : "self", height,
                 topMaster[0], topMaster[1], topMaster[2], topMaster[3], topMaster[4], topMaster[5], tags);
        setProperty(isMif ? "MtkAwdlTxActMif" : "MtkAwdlTxActPsf", info);
    }

    return w;
}

void WTLWirelessAWDLIf::postAwStartIfDue() {
    if (!syncEnabled) return;
    uint64_t nowUs = awdlNowUs();
    bool peerFresh = hasPeerClock && (nowUs >= peerClockUs) && ((nowUs - peerClockUs) < 3000000ULL);
    uint32_t eaw = 0;
    if (peerFresh) {
        int64_t d = (int64_t)nowUs - (int64_t)peerEawEndUs;
        int64_t e = (int64_t)(peerEawUs ? peerEawUs : 65536ULL);
        int64_t k = d >= 0 ? (d / e) : -((-d + e - 1) / e);
        eaw = (uint32_t)((int64_t)peerAnchorEaw + 1 + k);
    } else {
        eaw = (uint32_t)(nowUs / 65536ULL);
    }
    if (eaw == lastPostedEaw) return;
    lastPostedEaw = eaw;

    // 36-byte APPLE80211_M_AWDL_AVAILABILITY_WINDOW_START (41) matching ForbiddenItlwm itlAWDLAwStart
    uint8_t ev[36] = {};
    uint16_t seq = (uint16_t)((eaw * 4u) & 0xffffu);
    put16le(ev + 0, seq);
    bool macFresh = macElecValid && (nowUs >= macElecUs) && ((nowUs - macElecUs) < 10000000ULL);
    const uint8_t *topMaster = (macFresh && macElecHop > 0)
                                   ? macElecRoot
                                   : ((hasPeerElec && peerFresh) ? peerElecMaster : localAddr);
    const uint8_t *syncParent = (macFresh && macElecHop > 0 && macElecHaveParent)
                                    ? macElecParent
                                    : (peerFresh ? peerAddr : topMaster);
    memcpy(ev + 0x08, syncParent, 6);
    memcpy(ev + 0x0e, topMaster, 6);
    uint32_t ts = (uint32_t)nowUs;
    ev[0x14] = (uint8_t)(ts >> 24);
    ev[0x15] = (uint8_t)(ts >> 16);
    ev[0x16] = (uint8_t)(ts >> 8);
    ev[0x17] = (uint8_t)ts;
    uint32_t ch = (secMasterCh > 14) ? secMasterCh : (masterCh > 14 ? masterCh : 149);
    if ((eaw % 4u) == 3u && masterCh >= 1 && masterCh <= 13) ch = masterCh;
    uint32_t flags = 0x2u | (ch <= 14u ? 0x8u : 0x10u);
    put32le(ev + 0x18, 1);          // version
    put32le(ev + 0x1c, ch);
    put32le(ev + 0x20, flags);
    postMessage(41, ev, sizeof(ev), false);
    awStartPosted++;
}

void WTLWirelessAWDLIf::sendPeriodicAction() {
    if (!syncEnabled || !coreBound || !awdlOps || !coreLoop || !actFrameBuf) return;
    bool isMif = (miLen >= 16) && ((txActSent & 1) == 1);
    uint32_t flen = buildActionFrame(isMif, actFrameBuf, 1536);
    if (flen < 40) return;
    coreLoop->runAction(gatedTxAction, this, actFrameBuf, (void *)(uintptr_t)flen, (void *)(uintptr_t)0);
    txActSent++;
}

void WTLWirelessAWDLIf::timerFired(OSObject *owner, IOTimerEventSource *) {
    auto *self = OSDynamicCast(WTLWirelessAWDLIf, owner);
    if (self) self->onTick();
}

void WTLWirelessAWDLIf::bumpPeerManagerDataStats() {
    if (pmStatsOff || !registered) return;
    uint32_t rxDelta = rxDataDelivered >= pmStatsLastRx ? (rxDataDelivered - pmStatsLastRx) : 0;
    uint32_t txDelta = txDataSent >= pmStatsLastTx ? (txDataSent - pmStatsLastTx) : 0;
    pmStatsLastRx = rxDataDelivered;
    pmStatsLastTx = txDataSent;
    if (!rxDelta && !txDelta) return;
    auto *pm = static_cast<uint8_t *>(wtlSkywalkGetPeerManager(static_cast<IO80211SkywalkInterface *>(this)));
    if (!pm || reinterpret_cast<uintptr_t>(pm) < 0xffffff8000000000ULL) return;
    if (*reinterpret_cast<const uintptr_t *>(pm) != reinterpret_cast<uintptr_t>(wtlAwdlPeerManagerVtable + 2)) {
        pmStatsOff = true;
        setProperty("MtkAwdlPmStats", "off-vtable");
        return;
    }
    uint8_t *state = *reinterpret_cast<uint8_t **>(pm + 0x18);
    if (!state || reinterpret_cast<uintptr_t>(state) < 0xffffff8000000000ULL) return;
    // Tahoe 26.7.x IO80211AWDLPeerManager state offsets: RX +0x79c, TX +0x7b0
    if (rxDelta) __atomic_fetch_add(reinterpret_cast<uint32_t *>(state + 0x79c), rxDelta, __ATOMIC_RELAXED);
    if (txDelta) __atomic_fetch_add(reinterpret_cast<uint32_t *>(state + 0x7b0), txDelta, __ATOMIC_RELAXED);
}

void WTLWirelessAWDLIf::onTick() {
    tickCount++;
    uint32_t prevTx = txDataSent, prevRx = rxDataDelivered;
    completeTx();
    drainRxAction();
    drainRxData();
    if (txDataSent != prevTx || rxDataDelivered != prevRx || pendingTxCount != 0) lastActiveTick = tickCount;
    bool fast = lastActiveTick && (tickCount - lastActiveTick) < 500;
    if (awdlTimer) awdlTimer->setTimeoutMS(fast ? 1 : 16);
    bumpPeerManagerDataStats();
    postAwStartIfDue();
    uint32_t actDiv = fast ? 96 : 6;
    if (syncEnabled && (tickCount % actDiv) == 0) {
        sendPeriodicAction();
    }
    uint32_t pubDiv = fast ? 960 : 60;
    if ((tickCount % pubDiv) == 0) {
        char s[192];
        snprintf(s, sizeof(s), "mgmtSub %u mgmtDrop %u svc %u/%u awStart %u txAct %u txData %u/%u comp %u rxData %u drop %u",
                 mgmtSubmitted, mgmtDrop, svcCache ? svcCache->records : 0u, svcMerges,
                 awStartPosted, txActSent, txDataSent, txDataDropped, txDataCompleted, rxDataDelivered, rxDataDrop);
        setProperty("MtkAwdlNative", s);
        if ((tickCount % 300) == 0 && syncEnabled) {
            IOLog("WTLWirelessAWDLNative: %s (tplLen=%u miLen=%u)\n", s, syncTemplateLen, miLen);
        }
    }
}

void WTLWirelessAWDLIf::noteIoctl(const char *name) {
    ioctlCount++;
    if (ioctlCount <= 32 || (ioctlCount & 31) == 0) {
        setProperty("MtkAwdlIoctlCount", (uint64_t)ioctlCount, 32);
        setProperty("MtkAwdlLastIoctl", name);
    }
}

// ---- Lifecycle --------------------------------------------------------------

IOReturn WTLWirelessAWDLIf::initializeNetwork(WTLWirelessNative *controller, IOWorkLoop *workLoop, const ether_addr &address) {
    if (!controller || !workLoop || nativeStarted)
        return kIOReturnBadArgument;
    ctl = controller;
    awdlOps = controller->coreAwdlOps();
    core = controller->coreHandle();
    coreLoop = controller->coreLoop();
    if (coreLoop) coreLoop->retain();
    memcpy(localAddr, &address, sizeof(localAddr));

    auto stage = [this](const char *s) {
        IOLog("WTLWirelessAWDL: stage=%s\n", s);
        setProperty("MtkAwdlStage", s);
        if (ctl) ctl->setProperty("MtkAwdlStage", s);
    };

    stage("starting");
    if (!super::start(controller)) {
        stage("start-failed");
        return kIOReturnError;
    }
    nativeStarted = true;
    queueLoop = workLoop;
    queueLoop->retain();

    rxLock = IOLockAlloc();
    rxActRing = static_cast<RxActSlot *>(IOMallocZero(sizeof(RxActSlot) * kRxActRing));
    rxDataRing = static_cast<RxDataSlot *>(IOMallocZero(sizeof(RxDataSlot) * kRxDataRing));
    actFrameBuf = static_cast<uint8_t *>(IOMallocZero(1536));
    txBatchBuf = static_cast<uint8_t *>(IOMallocZero(kTxBatchMax * 1600));
    svcMergeBuf = static_cast<uint8_t *>(IOMallocZero(1600));
    svcCache = static_cast<SvcCache *>(IOMallocZero(sizeof(SvcCache)));
    if (!rxLock || !rxActRing || !rxDataRing || !actFrameBuf || !txBatchBuf || !svcMergeBuf || !svcCache) {
        stage("alloc-failed");
        stop(controller);
        return kIOReturnNoMemory;
    }

    stage("allocating-pools");
    IOSkywalkPacketBufferPool::PoolOptions txOpt = {};
    txOpt.packets0 = txOpt.packets1 = kAwdlTxPoolPackets;
    txOpt.bufferSize = kAwdlBufferSize;
    txOpt.one = 1;
    txOpt.zero = 0;
    txOpt.flags = 1;

    IOSkywalkPacketBufferPool::PoolOptions rxOpt = {};
    rxOpt.packets0 = rxOpt.packets1 = kAwdlRxPoolPackets;
    rxOpt.bufferSize = kAwdlBufferSize;
    rxOpt.one = 1;
    rxOpt.zero = 0;
    rxOpt.flags = 1;

    // packetType = 1 (IOSkywalkNetworkPacket) matching WTLWirelessNativeIf so allocatePacket(1, &p, 1) succeeds.
    txPool = IOSkywalkPacketBufferPool::withName("wtl-awdl-tx", this, 1, &txOpt);
    rxPool = IOSkywalkPacketBufferPool::withName("wtl-awdl-rx", this, 1, &rxOpt);
    if (!txPool || !rxPool) {
        stage("pool-failed");
        stop(controller);
        return kIOReturnNoMemory;
    }

    stage("allocating-queues");
    txSub  = IOSkywalkTxSubmissionQueue::withPool(txPool, kAwdlQueueCap, 0, this, txSubAction, nullptr, 0);
    txComp = IOSkywalkTxCompletionQueue::withPool(txPool, kAwdlQueueCap, 0, this, nullptr, nullptr, 0);
    rxSub  = IOSkywalkRxSubmissionQueue::withPool(rxPool, kAwdlQueueCap, 1, 0, this, rxSubAction, nullptr, 0);
    rxComp = IOSkywalkRxCompletionQueue::withPool(rxPool, kAwdlQueueCap, 0, this, nullptr, nullptr, 0);
    IOSkywalkPacketQueue *queues[4] = {txSub, txComp, rxSub, rxComp};
    for (int i = 0; i < 4; i++) {
        if (!queues[i]) {
            stage("queue-failed");
            stop(controller);
            return kIOReturnNoMemory;
        }
    }

    stage("adding-queues");
    for (int i = 0; i < 4; i++) {
        IOReturn r = queueLoop->addEventSource(queues[i]);
        if (r != kIOReturnSuccess) {
            stage("add-queue-failed");
            stop(controller);
            return r;
        }
        addedQueues++;
    }

    awdlTimer = IOTimerEventSource::timerEventSource(this, timerFired);
    if (!awdlTimer || queueLoop->addEventSource(awdlTimer) != kIOReturnSuccess) {
        stage("timer-failed");
        stop(controller);
        return kIOReturnNoMemory;
    }

    uint8_t regBlock[0x130];
    bzero(regBlock, sizeof(regBlock));
    auto *info = (IOSkywalkEthernetInterface::RegistrationInfo *)regBlock;
    if (!initRegistrationInfo(info, 1, sizeof(regBlock))) {
        stage("init-reginfo-failed");
        stop(controller);
        return kIOReturnBadArgument;
    }
    uint8_t *b = regBlock;
    put<uint32_t>(b, 0x0c, 3);
    put<uint32_t>(b, 0x14, 2);
    put<uint32_t>(b, 0x24, 0x80);
    put<uint32_t>(b, 0x28, 0x80);
    const char *prefix = "awdl";
    put<const char *>(b, 0x30, prefix);
    put<uint32_t>(b, 0x38, 0);
    put<uint16_t>(b, 0x3c, 0x40);
    put<uint32_t>(b, 0x40, 4);
    put<uint32_t>(b, 0x48, 1428);
    put<uint32_t>(b, 0x4c, 1428);
    memcpy(b + 0x108, &address, sizeof(address));

    stage("registering");
    IOReturn rr = registerEthernetInterface(info, queues, 4, txPool, rxPool, 0);
    if (rr != kIOReturnSuccess) {
        setProperty("MtkAwdlRegErr", (uint64_t)(uint32_t)rr, 32);
        stage("register-failed");
        stop(controller);
        return rr;
    }
    registered = true;
    for (int i = 0; i < 4; i++) queues[i]->enable();

    if (awdlOps && core) {
        mtk_awdl_callbacks cb = {};
        cb.version = MTK_CORE_AWDL_VER;
        cb.size = sizeof(cb);
        cb.ctx = this;
        cb.rx_action = cbRxAction;
        cb.rx_data = cbRxData;
        if (awdlOps->set_callbacks(core, &cb) == 0) {
            coreBound = true;
            pushCoreConfig();
        }
    }

    setRunningState(false);
    awdlTimer->setTimeoutMS(20);
    stage("registered");
    registerService();
    nativeTrace(ctl, "awdl: awdl0 registered (%02x:%02x:%02x:%02x:%02x:%02x) coreBound=%u",
                localAddr[0], localAddr[1], localAddr[2], localAddr[3], localAddr[4], localAddr[5], coreBound);
    return kIOReturnSuccess;
}

void WTLWirelessAWDLIf::releaseNetworkResources() {
    if (coreBound && awdlOps && core) {
        awdlOps->set_callbacks(core, nullptr);
        coreBound = false;
    }
    if (awdlTimer) {
        awdlTimer->cancelTimeout();
        if (queueLoop) queueLoop->removeEventSource(awdlTimer);
        awdlTimer->release();
        awdlTimer = nullptr;
    }
    completeTx();
    IOSkywalkPacketQueue *queues[4] = {txSub, txComp, rxSub, rxComp};
    if (registered) {
        deregisterEthernetInterface(0);
        registered = false;
    }
    if (queueLoop) {
        for (uint32_t i = 0; i < addedQueues && i < 4; i++) {
            if (queues[i]) {
                queues[i]->disable();
                queueLoop->removeEventSource(queues[i]);
            }
        }
    }
    addedQueues = 0;
    rel(txSub);  txSub = nullptr;
    rel(txComp); txComp = nullptr;
    rel(rxSub);  rxSub = nullptr;
    rel(rxComp); rxComp = nullptr;
    rel(txPool); txPool = nullptr;
    rel(rxPool); rxPool = nullptr;
    rel(queueLoop); queueLoop = nullptr;
    rel(coreLoop);  coreLoop = nullptr;
    if (rxActRing) { IOFree(rxActRing, sizeof(RxActSlot) * kRxActRing); rxActRing = nullptr; }
    if (rxDataRing) { IOFree(rxDataRing, sizeof(RxDataSlot) * kRxDataRing); rxDataRing = nullptr; }
    if (actFrameBuf) { IOFree(actFrameBuf, 1536); actFrameBuf = nullptr; }
    if (txBatchBuf) { IOFree(txBatchBuf, kTxBatchMax * 1600); txBatchBuf = nullptr; }
    if (svcMergeBuf) { IOFree(svcMergeBuf, 1600); svcMergeBuf = nullptr; }
    if (svcCache) { IOFree(svcCache, sizeof(SvcCache)); svcCache = nullptr; }
    if (rxLock) { IOLockFree(rxLock); rxLock = nullptr; }
}

void WTLWirelessAWDLIf::stop(IOService *provider) {
    releaseNetworkResources();
    if (nativeStarted) {
        nativeStarted = false;
        super::stop(provider);
    }
}

void WTLWirelessAWDLIf::free() {
    releaseNetworkResources();
    super::free();
}

IOReturn WTLWirelessAWDLIf::setMacAddress(ether_addr &addr) {
    memcpy(localAddr, &addr, sizeof(localAddr));
    pushCoreConfig();
    noteIoctl("setMacAddress");
    return kIOReturnSuccess;
}

// ---- Getters ----------------------------------------------------------------

IOReturn WTLWirelessAWDLIf::getSSID(apple80211_ssid_data *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getCHANNEL(apple80211_channel_data *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getBSSID(apple80211_bssid_data *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getSTATE(apple80211_state_data *) { return kIOReturnUnsupported; }

IOReturn WTLWirelessAWDLIf::getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) {
    if (!d || !hasSyncParams) return kIOReturnUnsupported;
    memcpy(d, syncParams, 52);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, 0);
    put<uint32_t>(b, 8, syncEnabled);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *d) {
    if (!d || !hasExtParams) return kIOReturnUnsupported;
    memcpy(d, extParams, 20);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_ELECTION_ID(apple80211_awdl_election_id *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, electionId);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, electionMetric);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) {
    if (!d || !hasChanSeq) return kIOReturnUnsupported;
    memcpy(d, chanSeq, sizeof(chanSeq));
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *) { return kIOReturnUnsupported; }

IOReturn WTLWirelessAWDLIf::getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, masterCh);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, syncState);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) {
    if (!d || !hasRssiThresh) return kIOReturnUnsupported;
    memcpy(d, rssiThresh, 20);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, presenceMode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getAWDL_DEVICE_CAPABILITIES(apple80211_awdl_device_capabilities *) { return kIOReturnUnsupported; }

IOReturn WTLWirelessAWDLIf::getAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, secMasterCh);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, afTxMode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getAWDL_MIN_RATE(apple80211_awdl_min_rate *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getAWDL_ENCRYPTION_TYPE(apple80211_encrypt *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getAWDL_DEV_STATS(apple80211_awdl_dev_stats *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::getAWDL_CCA(apple80211_awdl_cca *) { return kIOReturnUnsupported; }

IOReturn WTLWirelessAWDLIf::getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(apple80211_awdl_cap *d) {
    if (!d) return kIOReturnBadArgument;
    uint8_t *b = (uint8_t *)d;
    put<uint32_t>(b, 0, 1);
    put<uint32_t>(b, 4, 0);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::getLLW_PARAMS(apple80211_llw_params *) { return kIOReturnUnsupported; }

// ---- Setters ----------------------------------------------------------------

IOReturn WTLWirelessAWDLIf::setSSID(apple80211_ssid_data *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setCHANNEL(apple80211_channel_data *) { return kIOReturnUnsupported; }

IOReturn WTLWirelessAWDLIf::setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) {
    if (!d) return kIOReturnBadArgument;
    memcpy(syncParams, d, 52);
    hasSyncParams = true;
    noteIoctl("setAWDL_SYNC_PARAMS");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) {
    if (!d) return kIOReturnBadArgument;
    uint32_t en = get<uint32_t>((const uint8_t *)d, 8);
    if (en != syncEnabled) {
        syncEnabled = en;
        setProperty("MtkAwdlSyncEnabled", (uint64_t)syncEnabled, 32);
        if (registered) setRunningState(syncEnabled != 0);
        pushCoreConfig();
    }
    noteIoctl("setAWDL_SYNC_ENABLED");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *d) {
    if (!d) return kIOReturnBadArgument;
    memcpy(extParams, d, 20);
    hasExtParams = true;
    noteIoctl("setAWDL_EXTENSION_PARAMS");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_ELECTION_ID(apple80211_awdl_election_id *d) {
    if (!d) return kIOReturnBadArgument;
    electionId = get<uint32_t>((const uint8_t *)d, 4);
    noteIoctl("setAWDL_ELECTION_ID");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_BSSID(apple80211_awdl_bssid *d) {
    if (!d) return kIOReturnBadArgument;
    memcpy(bssid, (const uint8_t *)d + 4, 6);
    pushCoreConfig();
    noteIoctl("setAWDL_BSSID");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) {
    if (!d) return kIOReturnBadArgument;
    electionMetric = get<uint32_t>((const uint8_t *)d, 4);
    noteIoctl("setAWDL_ELECTION_METRIC");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) {
    if (!d) return kIOReturnBadArgument;
    memcpy(chanSeq, d, sizeof(chanSeq));
    hasChanSeq = true;
    setProperty("MtkAwdlSeqLen", (uint64_t)chanSeq[5], 32);
    noteIoctl("setAWDL_CHAN_SEQ");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) {
    if (!d) return kIOReturnBadArgument;
    masterCh = get<uint32_t>((const uint8_t *)d, 4);
    setProperty("MtkAwdlMasterCh", (uint64_t)masterCh, 32);
    pushCoreConfig();
    noteIoctl("setAWDL_MASTER_CHANNEL");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) {
    if (!d) return kIOReturnBadArgument;
    syncState = get<uint32_t>((const uint8_t *)d, 4);
    setProperty("MtkAwdlSyncState", (uint64_t)syncState, 32);
    noteIoctl("setAWDL_SYNC_STATE");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) {
    if (!d) return kIOReturnBadArgument;
    memcpy(rssiThresh, d, 20);
    hasRssiThresh = true;
    noteIoctl("setAWDL_RSSI_THRESH");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) {
    if (!d) return kIOReturnBadArgument;
    presenceMode = get<uint32_t>((const uint8_t *)d, 4);
    setProperty("MtkAwdlPresenceMode", (uint64_t)presenceMode, 32);
    pushCoreConfig();
    noteIoctl("setAWDL_PRESENCE_MODE");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setPEER_CACHE_CONTROL(apple80211_peer_cache_control *) {
    noteIoctl("setPEER_CACHE_CONTROL");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *) {
    noteIoctl("setAWDL_OOB_REQUEST");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template *d) {
    if (!d) return kIOReturnBadArgument;
    const uint8_t *b = (const uint8_t *)d;
    uint32_t len = get<uint32_t>(b, 4);
    const uint8_t *ptr = get<const uint8_t *>(b, 8);
    if ((uintptr_t)ptr >= 0xffffff8000000000ULL && len > 0 && len <= sizeof(syncTemplate)) {
        memcpy(syncTemplate, ptr, len);
        syncTemplateLen = len;
        setProperty("MtkAwdlTemplateLen", (uint64_t)len, 32);
        char hex[48];
        formatHex16(syncTemplate, len, hex);
        setProperty("MtkAwdlTplHex", hex);
        IOLog("WTLWirelessAWDL: syncTemplate len=%u hex=%s\n", len, hex);
    }
    noteIoctl("setAWDL_SYNC_FRAME_TEMPLATE");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) {
    if (d) {
        const uint8_t *b = (const uint8_t *)d;
        // Tahoe IO80211AWDLPeerManager::programChipWithNewMaster layout (AWDLElection.hpp):
        // +0x08 u32 version(1), +0x14 u8 hopCount, +0x16 root[6], +0x1c u32 rootMetric, +0x20 u32 selfMetric
        if (get32le(b + 0x08) == 1) {
            macElecHop = b[0x14];
            memcpy(macElecRoot, b + 0x16, 6);
            macElecRootMetric = get32le(b + 0x1c);
            macElecSelfMetric = get32le(b + 0x20);
            macElecUs = awdlNowUs();
            macElecValid = true;
            char info[96];
            snprintf(info, sizeof(info), "hop=%u root=%02x:%02x:%02x:%02x:%02x:%02x rm=%u sm=%u",
                     (unsigned)macElecHop,
                     macElecRoot[0], macElecRoot[1], macElecRoot[2], macElecRoot[3], macElecRoot[4], macElecRoot[5],
                     macElecRootMetric, macElecSelfMetric);
            setProperty("MtkAwdlElecParams", info);
        }
    }
    noteIoctl("setAWDL_ELECTION_PARAMS");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration *) {
    noteIoctl("setAWDL_PEER_TRAFFIC_REG");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) {
    if (!d) return kIOReturnBadArgument;
    secMasterCh = get<uint32_t>((const uint8_t *)d, 4);
    setProperty("MtkAwdlSecMasterCh", (uint64_t)secMasterCh, 32);
    pushCoreConfig();
    noteIoctl("setAWDL_SEC_MASTER_CH");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) {
    if (!d) return kIOReturnBadArgument;
    afTxMode = get<uint32_t>((const uint8_t *)d, 4);
    noteIoctl("setAWDL_AF_TX_MODE");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_MIN_RATE(apple80211_awdl_min_rate *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setAWDL_ENCRYPTION_KEYS(apple80211_key *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setAWDL_ENCRYPTION_TYPE(apple80211_encrypt *) { return kIOReturnUnsupported; }

IOReturn WTLWirelessAWDLIf::setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *d) {
    if (d) {
        const uint8_t *b = (const uint8_t *)d;
        // Tahoe 25G241/25G422 native layout: uint16_t MI length at +0x28, kernel pointer at +0x30
        uint16_t len = get<uint16_t>(b, 0x28);
        const uint8_t *ptr = get<const uint8_t *>(b, 0x30);
        if ((uintptr_t)ptr >= 0xffffff8000000000ULL && len > 0 && len <= sizeof(miBody)) {
            memcpy(miBody, ptr, len);
            miLen = len;
            setProperty("MtkAwdlMiLen", (uint64_t)len, 32);
            char hex[48];
            formatHex16(miBody, len, hex);
            setProperty("MtkAwdlMiHex", hex);
            IOLog("WTLWirelessAWDL: miBody len=%u hex=%s\n", (unsigned)len, hex);
        }
    }
    noteIoctl("setAWDL_OOB_AUTO_REQUEST");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *) { return kIOReturnUnsupported; }

IOReturn WTLWirelessAWDLIf::setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add *d) {
    if (d) {
        const uint8_t *b = (const uint8_t *)d;
        // Tahoe IO80211AWDLPeerManager: parent peer MAC at +0x26 (AWDLElection.hpp)
        bool nonZero = false;
        for (int i = 0; i < 6; i++) nonZero |= b[0x26 + i] != 0;
        if (nonZero && !(b[0x26] & 1)) {
            memcpy(macElecParent, b + 0x26, 6);
            macElecParentUs = awdlNowUs();
            macElecHaveParent = true;
        }
    }
    noteIoctl("setAWDL_ADVERTISERS");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAWDLIf::setAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setAWDL_DFSP_UCSA_CONFIG(apple80211_awdl_dfsp_ucsa_config *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setCOMPANION_SKYWALK_IF_CREATE(apple80211_companion_skywalk_if_create *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setAWDL_OOB_SEC_PAYLOAD_REQUEST(apple80211_awdl_af_sec_payload_request *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setLLW_PARAMS(apple80211_llw_params *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setTX_RATE(apple80211_tx_rate *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setP2P_COEX_PROTECTION(apple80211_p2p_coex_protection *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setPSF_DWELL(apple80211_awdl_psf_dwell_params *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setAWDL_CONFIG(apple80211_awdl_config_request *) { return kIOReturnUnsupported; }
IOReturn WTLWirelessAWDLIf::setAWDL_RTG_PEER_STATS_CONFIG(apple80211_rtg_peer_stats_cfg *) { return kIOReturnUnsupported; }
