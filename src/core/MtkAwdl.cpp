// SPDX-License-Identifier: ISC
// MtkAwdl.cpp: MT7925 AWDL radio engine (ROC TDM channel sharing, RX filter relaxation, raw 802.11 Action/Data TX/RX).
#include "WTLWireless.hpp"
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <string.h>

namespace {
constexpr uint16_t AWDL_SN_MASK = 0xfff;
inline bool awdlSnLess(uint16_t a, uint16_t b) { return ((a - b) & AWDL_SN_MASK) > 0x800; }
inline uint16_t awdlSnInc(uint16_t a) { return (a + 1) & AWDL_SN_MASK; }
inline uint16_t awdlSnSub(uint16_t a, uint16_t b) { return (a - b) & AWDL_SN_MASK; }
constexpr uint8_t UNI_DEV_INFO_UPDATE = 0x01;
constexpr uint8_t UNI_BSS_INFO_UPDATE = 0x02;
constexpr uint8_t UNI_STA_REC_UPDATE = 0x03;
constexpr uint8_t UNI_EDCA_UPDATE = 0x04;
constexpr uint8_t UNI_BAND_CONFIG = 0x08;
constexpr uint8_t UNI_SNIFFER = 0x24;
constexpr uint8_t UNI_ROC = 0x27;
constexpr uint8_t BSS_IDX = 0;
constexpr uint8_t AWDL_BSS_IDX = 1;
constexpr uint8_t AWDL_OMAC_IDX = 1;
constexpr uint16_t BMC_WCID = 19;
constexpr uint16_t AWDL_BMC_WCID = 18;
constexpr uint16_t AWDL_PEER_WCID = 2;
constexpr uint32_t WTBL_UPDATE = 0x820d4380;
constexpr uint32_t WTBLON_TOP_WDUCR = 0x820d4370;
constexpr uint32_t WTBL_LMAC_BASE = 0x820d8000;
constexpr uint8_t LMAC_WMM1_AC_BE = 5;            // MT7925 WMM1 AC_BE hardware queue (4*1 + 1)
constexpr uint8_t Q_IDX_MGMT = 0x10;
constexpr uint8_t RATE_IDX_OFDM6 = 18;
constexpr uint8_t RATE_IDX_OFDM12 = 20;
constexpr uint32_t DMA_CTL_LAST_SEC0 = 1u << 30;
constexpr uint32_t AWDL_ROC_DWELL_MS = 85;
constexpr uint32_t AWDL_ROC_PERIOD_MS = 220;
constexpr uint32_t AWDL_ROC_GRANT_TIMEOUT_MS = 450;
constexpr uint8_t MT7925_ROC_REQ_ROC = 1;           // 1=ROC (off-channel scan/probe)
constexpr uint8_t MT7925_ROC_REQ_GO_START_BSS = 3;  // 3=GO_START_BSS (creates CNM MCC channel context!)
constexpr uint32_t CONNECTION_P2P_GC = 0x20001;
constexpr uint32_t CONNECTION_P2P_GO = 0x20002;
constexpr uint32_t CONNECTION_IBSS_ADHOC = 0x40004; // STA_TYPE_ADHOC (1<<2) | NETWORK_IBSS (1<<18): native ToDS=0/FromDS=0!
constexpr uint32_t CONNECTION_INFRA_BC = 0x10020;
// True Linux mac80211 FIF flags for UNI_BAND_CONFIG_SET_MAC80211_RX_FILTER:
// BIT(1)=ALLMULTI, BIT(4)=BCN_PRBRESP_PROMISC, BIT(6)=OTHER_BSS, BIT(8)=PROBE_REQ
// (Omit BIT(2)=FCSFAIL to avoid corrupt frames and BIT(5)=CONTROL to avoid ACK/CTS spam)
constexpr uint32_t FIF_BASE = (1u << 31) | (1u << 6);                                          // FILTER_ENABLE | FIF_OTHER_BSS
constexpr uint32_t FIF_AWDL = FIF_BASE | (1u << 1) | (1u << 4) | (1u << 8);                    // + ALLMULTI | BCN_PRBRESP_PROMISC | PROBE_REQ

inline uint32_t rmacBase(int b) { return b ? 0x820f5000 : 0x820e5000; }
inline uint32_t le32(const uint8_t *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }
inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

inline bool validAwdlChannel(uint8_t ch) {
    return (ch >= 1 && ch <= 13) || (ch >= 36 && ch <= 165);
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
inline bool awdlWantMcc() {
    static int cached = -1;
    if (cached < 0) {
        int v = 0;
        bool en = PE_parse_boot_argn("-mtkawdlmcc", &v, sizeof(v)) ||
                  (PE_parse_boot_argn("mtkawdlmcc", &v, sizeof(v)) && v != 0);
        cached = en ? 1 : 0;
    }
    return cached != 0;
}
inline bool awdlAllowTxBa() {
    static int cached = -1;
    if (cached < 0) {
        int v = 0;
        bool dis = PE_parse_boot_argn("-mtkawdlnotxba", &v, sizeof(v)) ||
                   (PE_parse_boot_argn("mtkawdlnotxba", &v, sizeof(v)) && v != 0);
        cached = dis ? 0 : 1;
    }
    return cached != 0;
}
inline bool awdlAllowRxBa() {
    static int cached = -1;
    if (cached < 0) {
        int v = 0;
        bool dis = PE_parse_boot_argn("-mtkawdlnorxba", &v, sizeof(v)) ||
                   (PE_parse_boot_argn("mtkawdlnorxba", &v, sizeof(v)) && v != 0);
        cached = dis ? 0 : 1;
    }
    return cached != 0;
}
inline int awdlFixedRateMcs() {
    static int cached = -2;
    if (cached == -2) {
        int v = 0;
        if (PE_parse_boot_argn("mtkawdlfr", &v, sizeof(v)) && v >= 0 && v <= 9) cached = v;
        else if (PE_parse_boot_argn("-mtkawdlfr", &v, sizeof(v))) cached = 7;
        else cached = -1;
    }
    return cached;
}
inline bool awdlAllowWtblSeed() {
    static int cached = -1;
    if (cached < 0) {
        int v = 0;
        bool dis = PE_parse_boot_argn("-mtkawdlnowtbl", &v, sizeof(v)) ||
                   (PE_parse_boot_argn("mtkawdlnowtbl", &v, sizeof(v)) && v != 0);
        cached = dis ? 0 : 1;
    }
    return cached != 0;
}
inline bool awdlForceBss0() {
    static int cached = -1;
    if (cached < 0) {
        int v = 0;
        bool en = PE_parse_boot_argn("-mtkawdlbss0", &v, sizeof(v)) ||
                  (PE_parse_boot_argn("mtkawdlbss0", &v, sizeof(v)) && v != 0);
        cached = en ? 1 : 0;
    }
    return cached != 0;
}
inline void awdlChanParams(uint8_t ch, bool allow80, uint8_t &center, uint8_t &bw, uint8_t &sco) {
    if (allow80 && ch >= 149 && ch <= 161) {
        center = 155;
        bw = 2; // CMD_CBW_80MHZ
        sco = (((ch - 149) & 7) == 0) ? 1 : 3; // 1=SCA (149/157), 3=SCB (153/161)
    } else if (allow80 && ch >= 36 && ch <= 48) {
        center = 42;
        bw = 2; // CMD_CBW_80MHZ
        sco = (((ch - 36) & 7) == 0) ? 1 : 3; // 1=SCA (36/44), 3=SCB (40/48)
    } else {
        center = ch;
        bw = 0; // CMD_CBW_20MHZ
        sco = 0;
    }
}
inline uint64_t awdlCoreNowUs() {
    uint64_t absT = 0, ns = 0;
    clock_get_uptime(&absT);
    absolutetime_to_nanoseconds(absT, &ns);
    return ns / 1000ULL;
}
} // namespace

const mtk_awdl_ops WTLWireless::kAwdlOps = {
    MTK_CORE_AWDL_VER,
    sizeof(mtk_awdl_ops),
    &WTLWireless::opAwdlSetCallbacks,
    &WTLWireless::opAwdlSetConfig,
    &WTLWireless::opAwdlTxAction,
    &WTLWireless::opAwdlTxData,
    &WTLWireless::opAwdlTxDataBatch,
};

int WTLWireless::opAwdlSetCallbacks(void *core, const mtk_awdl_callbacks *cb) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!self || !self->workLoop) return -1;
    if (cb && (cb->version != MTK_CORE_AWDL_VER || cb->size < sizeof(mtk_awdl_callbacks))) return -1;
    return self->workLoop->runAction(&WTLWireless::gatedAwdlSetCallbacks, self, (void *)cb) == kIOReturnSuccess ? 0 : -1;
}

IOReturn WTLWireless::gatedAwdlSetCallbacks(OSObject *owner, void *arg, void *, void *, void *) {
    WTLWireless *self = static_cast<WTLWireless *>(owner);
    const mtk_awdl_callbacks *cb = static_cast<const mtk_awdl_callbacks *>(arg);
    if (cb) {
        memcpy(&self->awdlCb, cb, sizeof(self->awdlCb));
    } else {
        bzero(&self->awdlCb, sizeof(self->awdlCb));
        self->awdlCfg.enabled = 0;
        self->awdlSetRxFilter(false);
    }
    return kIOReturnSuccess;
}

int WTLWireless::opAwdlSetConfig(void *core, const mtk_awdl_config *cfg) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!self || !cfg) return -1;
    bool wasEnabled = self->awdlCfg.enabled != 0;
    bool addrChanged = memcmp(self->awdlCfg.local_addr, cfg->local_addr, 6) != 0 ||
                       memcmp(self->awdlCfg.bssid, cfg->bssid, 6) != 0;
    memcpy(&self->awdlCfg, cfg, sizeof(self->awdlCfg));
    bool nowEnabled = self->awdlCfg.enabled != 0;
    if (nowEnabled != wasEnabled || (nowEnabled && addrChanged)) {
        self->awdlVifPending = true;
    }
    if (nowEnabled != wasEnabled) {
        self->awdlSetRxFilter(nowEnabled);
        if (!nowEnabled) {
            self->awdlRocPending = false;
            self->awdlRocActive = false;
            self->awdlRocJustGranted = false;
            self->awdlSniffPending = false;
            self->awdlActReady = false;
            self->awdlTxHead = self->awdlTxTail = 0;
            self->awdlBurst.reset();
        }
    }
    return 0;
}

int WTLWireless::opAwdlTxAction(void *core, const uint8_t *frame, uint32_t len, uint8_t channel) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!self || !frame || len < 40 || len > sizeof(self->awdlActBuf)) return -1;
    memcpy(self->awdlActBuf, frame, len);
    self->awdlActLen = len;
    self->awdlActCh = channel;
    self->awdlActReady = true;
    // ONLY transmit immediately if we are actually on an AWDL ROC window with TX enabled (sniffer OFF)
    // OR our associated AP home channel happens to be an AWDL social channel (6/44/149).
    // Never transmit AWDL Action frames on a non-AWDL home AP channel (e.g. ch 42)!
    bool onAwdlRoc = (self->awdlMccState == 2 && !self->awdlSnifferOn) ||
                     (self->awdlRocActive && !self->awdlSnifferOn && (channel == 0 || channel == self->awdlRocCh));
    bool onSocialHome = !self->awdlRocActive && self->linkUp &&
                        (self->tgtCh == 149 || self->tgtCh == 6 || self->tgtCh == 44) &&
                        (channel == 0 || channel == self->tgtCh);
    if (onAwdlRoc || onSocialHome) {
        if (self->awdlTxRaw(self->awdlActBuf, self->awdlActLen, true)) {
            self->awdlActReady = false;
        }
    }
    return 0;
}

int WTLWireless::awdlEnqueueOrTxData(const uint8_t *frame, uint32_t len, uint8_t channel, bool kick, bool *fastQueued,
                                     uint32_t maxInflight) {
    if (!frame || len < 40 || len > sizeof(AwdlTxPkt::buf)) {
        awdlTxDropCount++;
        return MTK_TX_DROPPED;
    }
    if (!awdlCfg.enabled || fwDead) {
        awdlTxDropCount++;
        return MTK_TX_DROPPED;
    }
    bool isUnicast = (frame[4] & 1) == 0;
    if (isUnicast) {
        awdlLastTxDataTick = ticks;
        awdlBurst.noteUnicast(ticks);
        // If unicast destination is a new peer MAC, schedule STA_REC_UPDATE (WCID=2) on next tick
        if (!awdlPeerStaActive || memcmp(awdlPeerStaMac, frame + 4, 6) != 0) {
            memcpy(awdlWantPeerMac, frame + 4, 6);
            awdlPeerStaPending = true;
        }
    }
    uint8_t defCh = (awdlCfg.sec_master_ch > 14 && validAwdlChannel(awdlCfg.sec_master_ch))
                        ? awdlCfg.sec_master_ch
                        : awdlCfg.master_ch;
    uint8_t wantCh = validAwdlChannel(channel) ? channel : defCh;
    bool fastOk = false;
    bool homeFast = false;
    uint32_t effCap = maxInflight ? maxInflight : txInflightMax;
    int32_t rocRemMs = awdlRocActive ? (int32_t)(awdlRocEndAt - ticks) : 0;
    // Strict FIFO invariant: NEVER let a new unicast packet jump ahead of older packets waiting in awdlTxQ!
    bool queueEmpty = (awdlTxTail == awdlTxHead);
    if (queueEmpty && mtkAwdlFastPathAllowed(isUnicast, awdlMccState)) {
        if (isUnicast) {
            bool bulkActive = awdlBurst.isBulkActive(ticks);
            uint64_t nowUs = (awdlRocActive && bulkActive) ? awdlCoreNowUs() : 0;
            bool schedFresh = bulkActive && awdlRocActive && awdlPeerSchedValid && nowUs >= awdlPeerHeardUs &&
                              (nowUs - awdlPeerHeardUs) < kMtkAwdlPeerSchedFreshUs && awdlPeerEawUs != 0;
            uint64_t peerRemUs = schedFresh ? mtkAwdlPeerChanRemUs(awdlPeerSchedValid, nowUs, awdlPeerHeardUs,
                                                                   awdlPeerEndUs, awdlPeerEawUs, awdlPeerAnchorEaw,
                                                                   awdlPeerSlots, awdlRocCh)
                                            : 0ULL;
            bool peerOnRoc = !bulkActive || !schedFresh || (peerRemUs > kMtkAwdlPeerSlotGuardUs);
            fastOk = mtkAwdlUnicastFastPathOk(awdlSnifferOn, awdlMccState, awdlRocActive, awdlRocTxDone,
                                              awdlRocCh, rocRemMs, schedFresh, peerOnRoc, linkUp, tgtCh, wantCh);
            if (fastOk && bulkActive && awdlRocActive && awdlMccState != 2) {
                uint64_t rocRemUs = (rocRemMs > 0) ? (uint64_t)rocRemMs * 1000ULL : 0ULL;
                uint64_t effRemUs = schedFresh ? (peerRemUs < rocRemUs ? peerRemUs : rocRemUs) : rocRemUs;
                uint32_t tierCap = mtkAwdlTierInflightCap(effRemUs, txInflightMax);
                if (tierCap < effCap) effCap = tierCap;
                if (effCap == 0) fastOk = false;
            }
            if (!fastOk && awdlRocActive && awdlRocTxDone && !awdlSnifferOn) {
                if (rocRemMs <= kMtkAwdlRocTxGuardMs) awdlTailHold++;
                else if (schedFresh && !peerOnRoc) awdlSlotPause++;
            }
            homeFast = fastOk && awdlMccState != 2 && !awdlRocActive;
        } else {
            // Multicast fast path is only allowed in HW MCC (mtkAwdlFastPathAllowed); ROC/home-ch multicast
            // always goes through awdlTxQ + MtkAwdlMcast guard & +12 ms retry ring.
            fastOk = (awdlMccState == 2 && !awdlSnifferOn);
        }
    }
    if (fastOk && txInFlight < effCap && awdlTxRaw(frame, len, false, kick)) {
        if (homeFast) awdlHomeFastTx++;
        if (fastQueued) *fastQueued = true;
        return MTK_TX_OK;
    }
    if (!awdlTxQ) {
        awdlTxQ = (AwdlTxPkt *)IOMallocZero(sizeof(AwdlTxPkt) * kAwdlTxQ);
        if (!awdlTxQ) {
            awdlTxDropCount++;
            return MTK_TX_DROPPED;
        }
    }
    uint32_t next = (awdlTxHead + 1) % kAwdlTxQ;
    if (next == awdlTxTail) {
        awdlTxDropCount++;
        return MTK_TX_STALL;
    }
    AwdlTxPkt &slot = awdlTxQ[awdlTxHead];
    slot.len = (uint16_t)len;
    slot.ch = wantCh;
    memcpy(slot.buf, frame, len);
    awdlTxHead = next;
    return MTK_TX_OK;
}

int WTLWireless::opAwdlTxData(void *core, const uint8_t *frame, uint32_t len, uint8_t channel) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!self) return MTK_TX_DROPPED;
    return self->awdlEnqueueOrTxData(frame, len, channel, true, nullptr);
}

uint32_t WTLWireless::opAwdlTxDataBatch(void *core, mtk_awdl_tx_item *items, uint32_t count) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!self || !items || !count) return 0;
    self->awdlBatchCalls++;
    // Reclaim completed TX-free tokens and pull incoming iPhone QUIC ACKs immediately on the gate
    // BEFORE draining awdlTxQ / queuing new frames so FIFO order is preserved with zero latency!
    if (!self->fwDead && (self->txInFlight >= 32u || self->awdlTxTail != self->awdlTxHead || (self->awdlBatchCalls & 3u) == 0)) {
        self->pollRx();
        if (self->rxQueued && self->fe.rx_flush) {
            self->fe.rx_flush(self->fe.ctx);
            self->rxQueued = false;
        }
    }
    bool needKick = false;
    uint32_t tierCap = self->txInflightMax;
    // If awdlTxQ holds older frames (e.g. from peer ch-40 gap or prior cap), drain them FIRST in strict FIFO order!
    if (!self->fwDead && self->awdlCfg.enabled && !self->awdlSnifferOn && self->awdlTxTail != self->awdlTxHead) {
        if (self->awdlMccState == 2) {
            if (self->txInFlight < tierCap) {
                uint32_t sent = self->awdlDrainTxQ(tierCap - self->txInFlight, 65, self->awdlRocCh ? self->awdlRocCh : 149,
                                                   false, true, false, tierCap);
                if (sent > 0) { needKick = true; self->awdlTxQDrainInline++; }
            }
        } else if (self->awdlRocActive && self->awdlRocTxDone) {
            int32_t remMs = (int32_t)(self->awdlRocEndAt - self->ticks);
            bool bulkActive = self->awdlBurst.isBulkActive(self->ticks);
            if (bulkActive) {
                uint64_t nowUs = awdlCoreNowUs();
                bool schedFresh = self->awdlPeerSchedValid && nowUs >= self->awdlPeerHeardUs &&
                                  (nowUs - self->awdlPeerHeardUs) < kMtkAwdlPeerSchedFreshUs && self->awdlPeerEawUs != 0;
                uint64_t peerRemUs = schedFresh ? mtkAwdlPeerChanRemUs(self->awdlPeerSchedValid, nowUs, self->awdlPeerHeardUs,
                                                                       self->awdlPeerEndUs, self->awdlPeerEawUs, self->awdlPeerAnchorEaw,
                                                                       self->awdlPeerSlots, self->awdlRocCh)
                                                : 0ULL;
                uint64_t rocRemUs = (remMs > 0) ? (uint64_t)remMs * 1000ULL : 0ULL;
                uint64_t effRemUs = schedFresh ? (peerRemUs < rocRemUs ? peerRemUs : rocRemUs) : rocRemUs;
                tierCap = mtkAwdlTierInflightCap(effRemUs, self->txInflightMax);
            }
            if (tierCap > 0 && self->txInFlight < tierCap) {
                uint32_t sent = self->awdlDrainTxQ(tierCap - self->txInFlight, remMs, self->awdlRocCh,
                                                   true, true, false, tierCap);
                if (sent > 0) { needKick = true; self->awdlTxQDrainInline++; }
            }
        }
    }
    uint32_t ok = 0;
    for (uint32_t i = 0; i < count; i++) {
        bool fq = false;
        items[i].rc = self->awdlEnqueueOrTxData(items[i].frame, items[i].len, items[i].channel, false, &fq, tierCap);
        if (fq) needKick = true;
        if (items[i].rc == MTK_TX_OK) ok++;
    }
    if (needKick) self->txKick();
    return ok;
}

// Apply RX filter via official UNI_BAND_CONFIG_SET_MAC80211_RX_FILTER MCU command, then clear
// MT_WF_RFCR_DROP_OTHER_UC (BIT 18) on band 0 so unicast MIF / AWDL Data to awdl0's MAC pass.
void WTLWireless::awdlSetRxFilter(bool enable) {
    if (fwDead || inDispatch) {
        awdlFilterPending = true;
        return;
    }
    uint8_t flt[72] = {};
    put16(flt + 4, 0x0c);                       // UNI_BAND_CONFIG_SET_MAC80211_RX_FILTER
    put16(flt + 6, 68);
    put32(flt + 12, enable ? FIF_AWDL : FIF_BASE);
    if (uniCmd(UNI_BAND_CONFIG, flt, sizeof(flt), false, nullptr, 0, nullptr) == 0) {
        awdlFilterRelaxed = enable;
        awdlFilterPending = false;
        if (mmio && chipConfirmed) {
            if (enable) rmw(rmacBase(0), 1u << 18, 0);
            awdlRfcrVal = rr(rmacBase(0));
        }
    }
}

// Toggle MT7925 firmware sniffer mode (MCU_UNI_CMD_SNIFFER = 0x24, UNI_SNIFFER_ENABLE = 0)
// strictly during off-channel AWDL ROC windows so raw 0xd0 AWDL Action frames bypass WM MCU
// management filtering without disrupting en0 STA operation on the AP home channel.
void WTLWireless::awdlSetSniffer(bool enable) {
    if (fwDead || inDispatch) return;
    if (awdlSnifferOn == enable) return;
    uint8_t snf[12] = {};
    snf[0] = 0;                 // band_idx 0
    put16(snf + 4, 0);          // UNI_SNIFFER_ENABLE
    put16(snf + 6, 8);          // len = 8
    snf[8] = enable ? 1 : 0;
    awdlSnifferRc = uniCmd(UNI_SNIFFER, snf, sizeof(snf), false, nullptr, 0, nullptr);
    if (awdlSnifferRc == 0) {
        awdlSnifferOn = enable;
        if (enable) awdlSnifferCount++;
    } else if (!enable) {
        awdlSnifferOn = false;
    }
}

// Register / unregister a dedicated MT7925 VIF (OMAC_IDX=1, BSS_IDX=1) with awdl0's MAC and
// BSSID 00:25:00:ff:94:73 so the WM MCU forwards AWDL 0xd0 Action frames to the host!
void WTLWireless::awdlUpdateVif() {
    if (fwDead || inDispatch) return;
    bool want = awdlCfg.enabled != 0;
    if (want) {
        bool nonZeroMac = false, nonZeroBssid = false;
        for (int i = 0; i < 6; i++) {
            nonZeroMac |= awdlCfg.local_addr[i] != 0;
            nonZeroBssid |= awdlCfg.bssid[i] != 0;
        }
        if (!nonZeroMac || !nonZeroBssid) return;
        if (awdlVifActive &&
            memcmp(awdlVifMac, awdlCfg.local_addr, 6) == 0 &&
            memcmp(awdlVifBssid, awdlCfg.bssid, 6) == 0) {
            awdlVifPending = false;
            return;
        }
    } else {
        if (awdlSnifferOn) awdlSetSniffer(false);
        awdlStopMcc();
        for (uint8_t tid = 0; tid < 8; tid++) awdlRxBaStop(tid);
        awdlPeerStaActive = false;
        awdlPeerStaPending = false;
        awdlRaFixActive = false;
        awdlRaFixMcs = 0;
        awdlTxBaState = 0;
        awdlTxBaRetries = 0;
        awdlTxBaDelbas = 0;
        awdlBaQHead = awdlBaQTail = 0;
        if (!awdlVifActive) {
            awdlVifPending = false;
            return;
        }
    }

    uint8_t dev[16] = {};
    dev[0] = AWDL_OMAC_IDX;
    dev[1] = bandIdx();
    put16(dev + 4, 0);                          // DEV_INFO_ACTIVE
    put16(dev + 6, 12);
    dev[8] = want ? 1 : 0;
    dev[9] = 0;
    memcpy(dev + 10, want ? awdlCfg.local_addr : awdlVifMac, 6);
    awdlVifDevRc = uniCmd(UNI_DEV_INFO_UPDATE, dev, sizeof(dev), false, nullptr, 0, nullptr);

    const bool useMcc = awdlWantMcc();
    const bool forceBss0 = awdlForceBss0();
    if (forceBss0 && !useMcc) {
        awdlRocUseBss0 = true;
        awdlUseWmm1 = false;
    }

    auto sendVifBss = [&](uint32_t connType, bool withRlm) -> int {
        uint8_t msg[4 + 32 + 8 + 16 + 8 + 20 + 20 + 16] = {};
        msg[0] = AWDL_BSS_IDX;
        uint8_t *p = msg + 4;
        // UNI_BSS_INFO_BASIC (tag 0, len 32)
        put16(p + 0, 0); put16(p + 2, 32);
        p[4] = want ? 1 : 0;                        // active
        p[5] = AWDL_OMAC_IDX;                       // omac_idx (1)
        p[6] = AWDL_BSS_IDX;                        // hw_bss_idx (1)
        p[7] = bandIdx();                           // band_idx (0xff on MT7925)
        put32(p + 8, connType);                     // IBSS_ADHOC (ToDS=0/FromDS=0!) / P2P_GO / INFRA_STA
        p[12] = useMcc ? 1 : (want ? 0 : 1);        // conn_state: 0 = connected
        p[13] = (forceBss0 && !useMcc) ? 0 : AWDL_BSS_IDX; // wmm_idx = 1 (dedicated WMM1 AC_BE queue!)
        memcpy(p + 14, want ? awdlCfg.bssid : awdlVifBssid, 6);
        put16(p + 20, AWDL_BMC_WCID);               // bmc_tx_wlan_idx (18)
        put16(p + 22, 100);                         // bcn_interval
        p[24] = 1;                                  // dtim_period
        p[25] = 0x01 | 0x10 | 0x20;                 // Pure 5 GHz A | AN | AC (enables VHT 80 MHz RA!)
        put16(p + 26, (connType == 0x10001u) ? AWDL_PEER_WCID : AWDL_BMC_WCID); // sta_idx = WCID 2 on INFRA_STA (matches MtkJoin.cpp!)
        put16(p + 28, 3);                           // nonht_basic_phy (OFDM)
        p[31] = AWDL_BSS_IDX;                       // link_idx = 1 (Connac3)
        p += 32;
        // UNI_BSS_INFO_SEC (tag 16, len 8): OPEN
        put16(p + 0, 16); put16(p + 2, 8);
        p[4] = 0; p[5] = 1; p[6] = 0;
        p += 8;
        // UNI_BSS_INFO_RATE (tag 11, len 16)
        put16(p + 0, 11); put16(p + 2, 16);
        put16(p + 6, (1 << 6) | (1 << 8) | (1 << 10)); // OFDM 6/12/24
        p[13] = RATE_IDX_OFDM6;
        p[14] = RATE_IDX_OFDM6;
        p += 16;
        // UNI_BSS_INFO_QBSS (tag 15, len 8)
        put16(p + 0, 15); put16(p + 2, 8);
        p[4] = 1;
        p += 8;
        // UNI_BSS_INFO_MLD (tag 26, len 20)
        put16(p + 0, 26); put16(p + 2, 20);
        p[4] = 0xff;
        p[5] = AWDL_BSS_IDX + 32;
        memcpy(p + 6, want ? awdlCfg.local_addr : awdlVifMac, 6);
        p[12] = 0xff; p[13] = 0xff;
        p += 20;
        // UNI_BSS_INFO_IFS_TIME (tag 23, len 20)
        put16(p + 0, 23); put16(p + 2, 20);
        p[4] = 1;
        put16(p + 8, 9);
        p += 20;
        size_t totalLen = (size_t)(p - msg);
        if (withRlm && want) {
            uint8_t rlmCh = 149, rlmCenter = 149, rlmBw = 0, rlmSco = 0;
            awdlChanParams(rlmCh, awdlAllow80MHz() && !awdlForce20Runtime, rlmCenter, rlmBw, rlmSco);
            put16(p + 0, 2); put16(p + 2, 16);      // UNI_BSS_INFO_RLM
            p[4] = rlmCh;
            p[5] = rlmCenter;
            p[7] = rlmBw;
            p[8] = 2; p[9] = 2;
            p[10] = rlmBw ? 4 : 0;
            p[11] = rlmSco;
            p[12] = 2;
            totalLen += 16;
        }
        return uniCmd(UNI_BSS_INFO_UPDATE, msg, (uint32_t)totalLen, false, nullptr, 0, nullptr);
    };

    if (useMcc) {
        awdlIbssMode = false;
        awdlVifBssRc = sendVifBss(CONNECTION_P2P_GO, false);
    } else if (forceBss0) {
        awdlIbssMode = false;
        awdlVifBssRc = sendVifBss(0x10001u, false);
    } else {
        // Default: CONNECTION_IBSS_ADHOC on BSS1 + WMM1 (qIdx=5) + 80 MHz RLM (proven 8.70 MB/s 64-frame RX A-MPDU!).
        // One-shot GO_START_BSS CNM context init in awdlService() binds 80 MHz RLM so HW RA unlocks VHT 80 MHz TX too!
        awdlVifBssRc = sendVifBss(CONNECTION_IBSS_ADHOC, true);
        if (awdlVifBssRc == 0) {
            awdlIbssMode = true;
        } else {
            awdlIbssMode = false;
            awdlVifBssRc = sendVifBss(0x10001u, true);
        }
    }

    if (awdlVifDevRc == 0 && awdlVifBssRc == 0) {
        awdlVifActive = want;
        if (want) {
            memcpy(awdlVifMac, awdlCfg.local_addr, 6);
            memcpy(awdlVifBssid, awdlCfg.bssid, 6);
            if (!forceBss0 || useMcc) {
                // Configure WMM1 EDCA (BK/BE/VI/VO) on BSS_IDX=1 using exact 12-byte struct edca layout!
                static const uint8_t aifs[4] = {2, 2, 3, 7}, ecwMin[4] = {2, 3, 4, 4}, ecwMax[4] = {3, 4, 10, 10};
                static const uint16_t txop[4] = {47, 94, 0, 0};
                uint8_t edcaMsg[4 + 4 * 12] = {};
                edcaMsg[0] = AWDL_BSS_IDX;
                for (int ac = 0; ac < 4; ac++) {
                    uint8_t *e = edcaMsg + 4 + ac * 12;
                    put16(e + 0, 0);                // UNI_EDCA_AC_PARM
                    put16(e + 2, 12);               // sizeof(struct edca) == 12
                    e[4] = (uint8_t)ac;             // ac 0..3
                    e[5] = 0x0f;                    // WMM_PARAM_SET_ALL
                    e[6] = ecwMin[ac];
                    e[7] = ecwMax[ac];
                    put16(e + 8, txop[ac]);
                    e[10] = aifs[ac];
                }
                awdlVifEdcaRc = uniCmd(UNI_EDCA_UPDATE, edcaMsg, sizeof(edcaMsg), false, nullptr, 0, nullptr);

                // Install BMC WTBL record (WCID=18) on BSS_IDX=1 for broadcast Action & multicast mDNS frames
                uint8_t bmc[8 + 20 + 16 + 28] = {};
                bmc[0] = AWDL_BSS_IDX;
                bmc[1] = AWDL_BMC_WCID & 0xff;
                bmc[4] = 1;
                bmc[5] = 0x0e;                      // muar_idx = 0x0e for BMC WTBL record
                bmc[6] = AWDL_BMC_WCID >> 8;
                uint8_t *bp = bmc + 8;
                put16(bp + 0, 0); put16(bp + 2, 20); // STA_REC_BASIC
                put32(bp + 4, CONNECTION_INFRA_BC);
                bp[8] = 1;                          // CONN_STATE_CONNECT
                put16(bp + 18, 3);                  // EXTRA_INFO_VER | NEW
                bp += 20;
                put16(bp + 0, 7); put16(bp + 2, 16); // STA_REC_STATE (NONE=0)
                bp += 16;
                put16(bp + 0, 0x20); put16(bp + 2, 28); // STA_REC_MLD
                put16(bp + 10, AWDL_BMC_WCID); put16(bp + 14, AWDL_BMC_WCID);
                bp[16] = 1; put16(bp + 20, AWDL_BMC_WCID); bp[22] = AWDL_BSS_IDX;
                awdlMccBmcRc = uniCmd(UNI_STA_REC_UPDATE, bmc, sizeof(bmc), false, nullptr, 0, nullptr);
            } else {
                awdlVifEdcaRc = 0;
            }
            if (fwLogCtrl) IOLog("WTLWirelessAWDL: vif1 ibss=%u mcc=%u dev=%d bss=%d edca=%d bmc=%d\n",
                                 awdlIbssMode ? 1u : 0u, useMcc ? 1u : 0u, awdlVifDevRc, awdlVifBssRc, awdlVifEdcaRc, awdlMccBmcRc);
            if (mmio && chipConfirmed) {
                // Initialize WTBL admission counters for AWDL BMC (18) and peer (2) WCIDs
                static const uint16_t awcids[2] = {AWDL_BMC_WCID, AWDL_PEER_WCID};
                for (int i = 0; i < 2; i++) {
                    rmw(WTBL_UPDATE, 0xfff | (1u << 14), awcids[i] | (1u << 14));
                    pollMsec(WTBL_UPDATE, 1u << 31, 0, 20, 1);
                }
            }
        }
    } else if (!want) {
        awdlVifActive = false;
        awdlVif1Conn = false;
    }
    awdlVifPending = false;
}

// Called from MtkNet.cpp:reload() after chip reset + hwInit(true): firmware wiped OMAC1/BSS1/WCID2/WCID18,
// so clear all stale host-side AWDL hardware state and re-arm VIF/filter setup once en0 rejoins cleanly.
void WTLWireless::awdlResetAfterReload() {
    for (uint8_t tid = 0; tid < 8; tid++) awdlRxBaStop(tid);
    awdlRxBaBlocked = false;
    awdlTxBaState = 0;
    awdlTxBaRetries = 0;
    awdlTxBaDelbas = 0;
    awdlBaQHead = awdlBaQTail = 0;
    awdlVifActive = false;
    awdlVif1Conn = false;
    awdlMccState = 0;
    awdlMccFails = 0;
    awdlPeerStaActive = false;
    awdlPeerStaPending = false;
    awdlWtblSeeded = false;
    awdlWtblFallback = false;
    awdlRaFixActive = false;
    awdlRaFixMcs = 0;
    awdlSnifferOn = false;
    awdlSniffPending = false;
    awdlSniffOffAt = 0;
    awdlRocPending = false;
    awdlRocActive = false;
    awdlRocJustGranted = false;
    awdlRocTxDone = false;
    awdlRocDeferCounted = false;
    awdlMcastRetry.clear();
    awdlFilterRelaxed = false;
    awdlTxHead = awdlTxTail = 0;
    awdlBurst.reset();
    awdlActReady = false;
    awdlVifPending = (awdlCfg.enabled != 0);
    awdlFilterPending = (awdlCfg.enabled != 0);
    awdlRocNextAt = ticks + 3000;
}

void WTLWireless::awdlStopMcc() {
    if (awdlMccState != 2 || fwDead || inDispatch) {
        if (awdlMccState == 1) awdlMccState = 0;
        return;
    }
    uint8_t pmDis[4 + 4] = {};
    pmDis[0] = AWDL_BSS_IDX;
    put16(pmDis + 4, 27);                       // UNI_BSS_INFO_PM_DISABLE
    put16(pmDis + 6, 4);
    uniCmd(UNI_BSS_INFO_UPDATE, pmDis, sizeof(pmDis), false, nullptr, 0, nullptr);

    uint8_t bssOff[4 + 32] = {};
    bssOff[0] = AWDL_BSS_IDX;
    uint8_t *b = bssOff + 4;
    put16(b + 0, 0); put16(b + 2, 32);
    b[4] = 0; b[5] = AWDL_OMAC_IDX; b[6] = AWDL_BSS_IDX; b[7] = bandIdx();
    put32(b + 8, CONNECTION_P2P_GO);
    b[12] = 1; b[13] = AWDL_BSS_IDX;
    put16(b + 20, AWDL_BMC_WCID); put16(b + 26, AWDL_BMC_WCID); b[31] = AWDL_BSS_IDX;
    uniCmd(UNI_BSS_INFO_UPDATE, bssOff, sizeof(bssOff), false, nullptr, 0, nullptr);
    awdlVif1Conn = false;
    awdlMccState = 0;
}

// Per Linux mt7925_start_ap (main.c:2257-2309): called WHILE MT7925_ROC_REQ_GO_START_BSS (3) is granted.
// Sends full UNI_BSS_INFO_UPDATE (P2P_GO conn_state=0 + RLM ch 149) + mt7925_mcu_set_bss_pm (PM_DISABLE + BCNFT)
// + BMC STA_REC_UPDATE, then immediately aborts GO_START_BSS so MT7925 hardware MCC takes over!
void WTLWireless::awdlActivateBss1(uint8_t ch) {
    if (fwDead || inDispatch || !awdlVifActive || awdlRocUseBss0) return;
    uint8_t msg[4 + 32 + 8 + 16 + 8 + 20 + 20 + 16] = {};
    msg[0] = AWDL_BSS_IDX;
    uint8_t *p = msg + 4;
    // UNI_BSS_INFO_BASIC (tag 0, len 32)
    put16(p + 0, 0); put16(p + 2, 32);
    p[4] = 1;                                   // active
    p[5] = AWDL_OMAC_IDX;                       // omac_idx = 1
    p[6] = AWDL_BSS_IDX;                        // hw_bss_idx = 1
    p[7] = bandIdx();                           // band_idx = 0xff
    put32(p + 8, CONNECTION_P2P_GO);            // CONNECTION_P2P_GO (0x20002)
    p[12] = 0;                                  // conn_state = 0 (CONNECTED)
    p[13] = AWDL_BSS_IDX;                       // wmm_idx = 1
    memcpy(p + 14, awdlVifBssid, 6);
    put16(p + 20, AWDL_BMC_WCID);               // bmc_tx_wlan_idx = 18
    put16(p + 22, 100);                         // bcn_interval
    p[24] = 1;                                  // dtim_period
    p[25] = 0x01 | 0x10 | 0x20;                 // A | AN | AC (5 GHz)
    put16(p + 26, AWDL_BMC_WCID);               // sta_idx = 18
    put16(p + 28, 3);                           // nonht_basic_phy = OFDM
    p[31] = AWDL_BSS_IDX;                       // link_idx = 1
    p += 32;
    // UNI_BSS_INFO_SEC (tag 16, len 8): OPEN
    put16(p + 0, 16); put16(p + 2, 8);
    p[4] = 0; p[5] = 1; p[6] = 0;
    p += 8;
    // UNI_BSS_INFO_RATE (tag 11, len 16)
    put16(p + 0, 11); put16(p + 2, 16);
    put16(p + 6, (1 << 6) | (1 << 8) | (1 << 10)); // OFDM 6/12/24
    p[13] = RATE_IDX_OFDM6;
    p[14] = RATE_IDX_OFDM6;
    p += 16;
    // UNI_BSS_INFO_QBSS (tag 15, len 8)
    put16(p + 0, 15); put16(p + 2, 8);
    p[4] = 1;
    p += 8;
    // UNI_BSS_INFO_MLD (tag 26, len 20)
    put16(p + 0, 26); put16(p + 2, 20);
    p[4] = 0xff;
    p[5] = AWDL_BSS_IDX + 32;
    memcpy(p + 6, awdlVifMac, 6);
    p[12] = 0xff; p[13] = 0xff;
    p += 20;
    // UNI_BSS_INFO_IFS_TIME (tag 23, len 20)
    put16(p + 0, 23); put16(p + 2, 20);
    p[4] = 1;
    put16(p + 8, 9);
    p += 20;
    // UNI_BSS_INFO_RLM (tag 2, len 16): 80 MHz VHT 2x2 (or 20 MHz with -mtkawdl20 / runtime fallback) on ch (default 149)
    uint8_t rlmCh = (ch > 14) ? ch : 149;
    uint8_t rlmCenter = rlmCh, rlmBw = 0, rlmSco = 0;
    awdlChanParams(rlmCh, awdlAllow80MHz() && !awdlForce20Runtime, rlmCenter, rlmBw, rlmSco);
    put16(p + 0, 2); put16(p + 2, 16);
    p[4] = rlmCh;                               // control_channel
    p[5] = rlmCenter;                           // center_chan (155 for ch 149 @ 80 MHz)
    p[7] = rlmBw;                               // bw: 2=80 MHz, 0=20 MHz
    p[8] = 2; p[9] = 2;                         // tx/rx streams = 2
    p[10] = rlmBw ? 4 : 0;                      // ht_op_info: 40 MHz allowed
    p[11] = rlmSco;                             // sco: 1=SCA, 3=SCB
    p[12] = 2;                                  // band = 5 GHz
    awdlVif1ConnRc = uniCmd(UNI_BSS_INFO_UPDATE, msg, sizeof(msg), false, nullptr, 0, nullptr);

    // mt7925_mcu_set_bss_pm(dev, link_conf, true): PM_DISABLE (tag 27) then BCNFT (tag 22)
    uint8_t pmDis[4 + 4] = {};
    pmDis[0] = AWDL_BSS_IDX;
    put16(pmDis + 4, 27); put16(pmDis + 6, 4);  // UNI_BSS_INFO_PM_DISABLE
    awdlMccPmRc = uniCmd(UNI_BSS_INFO_UPDATE, pmDis, sizeof(pmDis), false, nullptr, 0, nullptr);
    if (awdlMccPmRc == 0) {
        uint8_t bcnft[4 + 12] = {};
        bcnft[0] = AWDL_BSS_IDX;
        put16(bcnft + 4, 22); put16(bcnft + 6, 12); // UNI_BSS_INFO_BCNFT
        put16(bcnft + 8, 100);                  // bcn_interval
        bcnft[10] = 1;                          // dtim_period
        awdlMccPmRc = uniCmd(UNI_BSS_INFO_UPDATE, bcnft, sizeof(bcnft), false, nullptr, 0, nullptr);
    }

    // mt7925_mcu_sta_update(dev, NULL, vif, &mvif->sta.deflink, true, MT76_STA_INFO_STATE_NONE, NULL)
    uint8_t bmc[8 + 20 + 16 + 28] = {};
    bmc[0] = AWDL_BSS_IDX;
    bmc[1] = AWDL_BMC_WCID & 0xff;
    bmc[4] = 1;
    bmc[5] = 0x0e;                              // muar_idx = 0x0e for BMC WTBL record
    bmc[6] = AWDL_BMC_WCID >> 8;
    uint8_t *bp = bmc + 8;
    put16(bp + 0, 0); put16(bp + 2, 20);        // STA_REC_BASIC
    put32(bp + 4, CONNECTION_INFRA_BC);
    bp[8] = 1;                                  // CONN_STATE_CONNECT
    put16(bp + 18, 3);                          // EXTRA_INFO_VER | NEW
    bp += 20;
    put16(bp + 0, 7); put16(bp + 2, 16);        // STA_REC_STATE (NONE=0)
    bp += 16;
    put16(bp + 0, 0x20); put16(bp + 2, 28);     // STA_REC_MLD
    put16(bp + 10, AWDL_BMC_WCID); put16(bp + 14, AWDL_BMC_WCID);
    bp[16] = 1; put16(bp + 20, AWDL_BMC_WCID); bp[22] = AWDL_BSS_IDX;
    awdlMccBmcRc = uniCmd(UNI_STA_REC_UPDATE, bmc, sizeof(bmc), false, nullptr, 0, nullptr);

    // CRITICAL (mt7925/main.c:2306): FW asserts if host never aborts the granted GO_START_BSS ROC!
    awdlRocAbort();

    if (awdlVif1ConnRc == 0 && awdlMccPmRc == 0) {
        awdlVif1Conn = true;
        awdlMccState = 2;
        if (mmio && chipConfirmed) {
            rmw(rmacBase(0), 1u << 18, 1u << 1); // DROP_OTHER_UC=0, DROP_FCSFAIL=1
            awdlRfcrVal = rr(rmacBase(0));
        }
    } else {
        awdlMccFails++;
        awdlMccState = (awdlMccFails >= 2) ? 3 : 0;
    }
}

// Bind BSS_IDX=1's primary sta_idx to AWDL_PEER_WCID (2) so both ToDS=0/FromDS=0 RX A-MPDU
// and STA_REC_UPDATE NONE->ASSOC VHT80 RA initialization see the active peer WCID + 80 MHz RLM.
void WTLWireless::awdlBindPeerBss() {
    if (fwDead || inDispatch || !awdlVifActive || awdlRocUseBss0) return;
    uint8_t msg[4 + 32 + 16] = {};
    msg[0] = AWDL_BSS_IDX;
    uint8_t *p = msg + 4;
    put16(p + 0, 0); put16(p + 2, 32);              // UNI_BSS_INFO_BASIC
    p[4] = 1;                                       // active
    p[5] = AWDL_OMAC_IDX;                           // omac_idx (1)
    p[6] = AWDL_BSS_IDX;                            // hw_bss_idx (1)
    p[7] = bandIdx();                               // band_idx (0xff)
    put32(p + 8, awdlIbssMode ? CONNECTION_IBSS_ADHOC : 0x10001u);
    p[12] = 0;                                      // conn_state = CONNECTED
    p[13] = AWDL_BSS_IDX;                           // wmm_idx = 1
    memcpy(p + 14, awdlVifBssid, 6);
    put16(p + 20, AWDL_BMC_WCID);                   // bmc_tx_wlan_idx = 18
    put16(p + 22, 100);                             // bcn_interval
    p[24] = 1;                                      // dtim_period
    p[25] = 0x01 | 0x10 | 0x20;                     // A | AN | AC (5 GHz)
    put16(p + 26, AWDL_PEER_WCID);                  // sta_idx = WCID 2 (active peer!)
    put16(p + 28, 3);                               // nonht_basic_phy (OFDM)
    p[31] = AWDL_BSS_IDX;                           // link_idx = 1
    p += 32;
    uint8_t rlmCh = 149, rlmCenter = 149, rlmBw = 0, rlmSco = 0;
    awdlChanParams(rlmCh, awdlAllow80MHz() && !awdlForce20Runtime, rlmCenter, rlmBw, rlmSco);
    put16(p + 0, 2); put16(p + 2, 16);              // UNI_BSS_INFO_RLM
    p[4] = rlmCh;
    p[5] = rlmCenter;
    p[7] = rlmBw;
    p[8] = 2; p[9] = 2;
    p[10] = rlmBw ? 4 : 0;
    p[11] = rlmSco;
    p[12] = 2;
    awdlPeerBssRc = uniCmd(UNI_BSS_INFO_UPDATE, msg, sizeof(msg), false, nullptr, 0, nullptr);
}

// Seed WCID=2 LWTBL DW6 (LDPC+SGI), DW9 (FCAP=2 80 MHz), and DW10..DW13 (8-step VHT 2x2 MCS 9..1x1 MCS 0 fallback ladder,
// verified verbatim from en0's live WCID=1 LWTBL on MT7925) only when firmware leaves WCID=2 stuck at OFDM.
void WTLWireless::awdlSeedPeerWtblVht() {
    if (!mmio || !chipConfirmed || !awdlPeerStaActive || awdlForce20Runtime || awdlWtblFallback) return;
    if (!awdlAllowWtblSeed()) return;
    wr(WTBLON_TOP_WDUCR, 0); // Group 0 covers WCID 0..127
    auto wAddr = [](uint8_t dw) -> uint32_t {
        return WTBL_LMAC_BASE | (((uint32_t)AWDL_PEER_WCID & 0x7fu) << 8) | (((uint32_t)dw & 0x3fu) << 2);
    };
    uint32_t dw6 = rr(wAddr(6));
    // Set LDPC_HT (bit 10), LDPC_VHT (bit 11), SGI20/40/80 (bits 12..14) = 0x7c00 (matching live en0 w1=0x00557c05)
    wr(wAddr(6), dw6 | 0x7c00u);
    if (awdlAllow80MHz()) {
        // Set FCAP = 2 (80 MHz, bits 21:20 = 0x00200000, verified verbatim from live en0 w1 DW9=0x002000xx)
        uint32_t dw9 = rr(wAddr(9));
        wr(wAddr(9), (dw9 & ~(3u << 20)) | (2u << 20));
    }
    // Exact 8-step VHT 2x2 -> 1x1 hardware fallback ladder from live en0 w1 LWTBL:
    // RATE1=0x0509 (VHT 2x2 MCS9), RATE2=0x0507 (MCS7), RATE3=0x0505, RATE4=0x0504,
    // RATE5=0x0503, RATE6=0x0102 (1x1 MCS2), RATE7=0x0101, RATE8=0x0100 (1x1 MCS0)
    wr(wAddr(10), 0x05070509u);
    wr(wAddr(11), 0x05040505u);
    wr(wAddr(12), 0x01020503u);
    wr(wAddr(13), 0x01000101u);
    awdlWtbl9After = rr(wAddr(9));
    awdlWtblAfter = rr(wAddr(10));
    awdlWtblSeeded = ((awdlWtblAfter & 0x03c0u) >= 0x0080u);
}

void WTLWireless::awdlEnsureWtblSeeded(bool countRevert) {
    if (!awdlWtblSeeded || awdlForce20Runtime || awdlWtblFallback || !mmio || !chipConfirmed) return;
    wr(WTBLON_TOP_WDUCR, 0);
    uint32_t curDw10 = rr(WTBL_LMAC_BASE | (((uint32_t)AWDL_PEER_WCID & 0x7fu) << 8) | (10u << 2));
    uint32_t curDw9 = rr(WTBL_LMAC_BASE | (((uint32_t)AWDL_PEER_WCID & 0x7fu) << 8) | (9u << 2));
    bool needRate = (curDw10 & 0x03c0u) < 0x0080u;
    bool needBw = awdlAllow80MHz() && (((awdlWtbl9After >> 20) & 3u) == 2u) && (((curDw9 >> 20) & 3u) < 2u);
    if (needRate || needBw) {
        if (countRevert) {
            if (needRate) awdlWtblReverts++;
            if (needBw) awdlWtbl9Reverts++;
        }
        awdlSeedPeerWtblVht();
    }
}

// Install / update a real WTBL station record (WCID=2, muar_idx=OMAC_IDX=1) for the active AWDL peer
// using the exact 2-step NONE(newly=true) -> awdlBindPeerBss() -> ASSOC(newly=false) sequence from
// MtkJoin.cpp & Linux mt7925_mcu_sta_update so MT7925 Connac3 firmware initializes VHT 80 MHz 2x2 RA.
void WTLWireless::awdlUpdatePeerSta() {
    if (fwDead || inDispatch || !awdlVifActive) return;
    bool nonZero = false;
    for (int i = 0; i < 6; i++) nonZero |= awdlWantPeerMac[i] != 0;
    if (!nonZero || (awdlWantPeerMac[0] & 1)) { awdlPeerStaPending = false; return; }
    uint8_t staBss = (awdlVifActive && !awdlRocUseBss0) ? AWDL_BSS_IDX : BSS_IDX;
    bool needInit = !awdlPeerStaActive || memcmp(awdlPeerStaMac, awdlWantPeerMac, 6) != 0;
    uint32_t staConn = (awdlMccState == 2) ? CONNECTION_P2P_GC : 0x10002u;
    uint8_t staBw = (awdlAllow80MHz() && !awdlForce20Runtime) ? 2 : 0;

    auto sendPeerSta = [&](uint8_t state, bool newly) -> int {
        uint8_t msg[8 + 20 + 12 + 8 + 16 + 16 + 16 + 28 + 8] = {};
        msg[0] = staBss;
        msg[1] = AWDL_PEER_WCID & 0xff;
        msg[4] = 1;                             // is_tlv_append
        msg[5] = AWDL_OMAC_IDX;                 // muar_idx = OMAC_IDX 1 (awdl0 MAC for hardware ACK!)
        msg[6] = AWDL_PEER_WCID >> 8;
        uint8_t *p = msg + 8;
        // STA_REC_BASIC (tag 0, len 20)
        put16(p + 0, 0); put16(p + 2, 20);
        put32(p + 4, staConn);
        p[8] = 2;                               // CONN_STATE_PORT_SECURE
        p[9] = 1;                               // QoS 0x88 data
        put16(p + 10, state ? 1 : 0);           // aid
        memcpy(p + 12, awdlWantPeerMac, 6);
        put16(p + 18, newly ? 3 : 1);           // EXTRA_INFO_VER | NEW only on state=0 creation!
        p += 20;
        // STA_REC_PHY (tag 0x15, len 12)
        put16(p + 0, 0x15); put16(p + 2, 12);
        put16(p + 4, 0x0150);                   // OFDM 6/12/24 basic
        p[6] = state ? (uint8_t)((1u << 3) | (1u << 4) | (1u << 5)) : (uint8_t)(1u << 3);
        if (state) {
            p[7] = 0x13;                        // AMPDU param: max 64K (3), spacing 2us (4<<2)
            p[10] = 7;                          // VHT max_ampdu_len exponent
        }
        p += 12;
        if (state) {
            // STA_REC_HT (tag 9, len 8)
            put16(p + 0, 9); put16(p + 2, 8);
            put16(p + 4, staBw ? 0x016f : 0x012d);
            p += 8;
            // STA_REC_VHT (tag 10, len 16)
            put16(p + 0, 10); put16(p + 2, 16);
            put32(p + 4, 0x038001b2);
            put16(p + 8, 0xfffa);               // 2-stream MCS 0..9
            put16(p + 10, 0xfffa);
            p += 16;
        }
        // STA_REC_RA (tag 1, len 16): RA_LEGACY_OFDM = 0xff << 6 = 0x3fc0
        put16(p + 0, 1); put16(p + 2, 16);
        put16(p + 4, 0x3fc0);
        if (state) {
            p[6] = 0xff;                        // HT MCS 0..7
            p[7] = 0xff;                        // HT MCS 8..15
        }
        p += 16;
        // STA_REC_STATE (tag 7, len 16)
        put16(p + 0, 7); put16(p + 2, 16);
        p[4] = state;
        if (state) p[12] = (uint8_t)(staBw | (2u << 4)); // vht_opmode: 80 MHz (or 20 MHz) | 2 streams
        p += 16;
        if (state) {
            // STA_REC_MLD (tag 0x20, len 28): REQUIRED on MT7925 Connac3 for any unicast WCID!
            put16(p + 0, 0x20); put16(p + 2, 28);
            memcpy(p + 4, awdlWantPeerMac, 6);
            put16(p + 10, AWDL_PEER_WCID);
            put16(p + 14, AWDL_PEER_WCID);
            p[16] = 1;
            put16(p + 20, AWDL_PEER_WCID);
            p[22] = staBss;
            p += 28;
        }
        // STA_REC_HDR_TRANS (tag 0x2b, len 8): disable RX header translation (keep raw 802.11!)
        put16(p + 0, 0x2b); put16(p + 2, 8);
        p[4] = 0; p[5] = 0; p[6] = 1;           // from_ds=0, to_ds=0, dis_rx_hdr_tran=1
        p += 8;
        return uniCmd(UNI_STA_REC_UPDATE, msg, (uint32_t)(p - msg), false, nullptr, 0, nullptr);
    };

    if (needInit) {
        (void)sendPeerSta(0, true);
    }
    awdlPeerStaRc = sendPeerSta(2, false);
    if (fwLogCtrl) IOLog("WTLWirelessAWDL: peerSta bss=%u wcid=%u init=%u rc=%d\n",
                         staBss, AWDL_PEER_WCID, needInit ? 1u : 0u, awdlPeerStaRc);
    if (awdlPeerStaRc == 0) {
        awdlPeerStaActive = true;
        memcpy(awdlPeerStaMac, awdlWantPeerMac, 6);
        if (mmio && chipConfirmed) {
            rmw(WTBL_UPDATE, 0xfff | (1u << 14), AWDL_PEER_WCID | (1u << 14));
            pollMsec(WTBL_UPDATE, 1u << 31, 0, 20, 1);
            wr(WTBLON_TOP_WDUCR, 0);
            awdlWtblBefore = rr(WTBL_LMAC_BASE | (((uint32_t)AWDL_PEER_WCID & 0x7fu) << 8) | (10u << 2));
            awdlWtblAfter = awdlWtblBefore;
            awdlWtblSeeded = false;
            if ((awdlWtblBefore & 0x03c0u) < 0x0080u) {
                awdlSeedPeerWtblVht();
            }
        }
        int frMcs = awdlFixedRateMcs();
        if (staBss == AWDL_BSS_IDX && frMcs >= 0) {
            awdlSetPeerFixedRate(true, (uint8_t)frMcs);
        }
    }
    awdlPeerStaPending = false;
}

// Optional opt-in fixed-rate override (-mtkawdlfr / mtkawdlfr=<0..9>). Default is MT7925 HW auto-RA
// matching en0 (MtkJoin.cpp never sends STA_REC_RA_UPDATE, which uses a Connac2 25-byte TLV).
int WTLWireless::awdlSetPeerFixedRate(bool fixed, uint8_t mcs) {
    if (fwDead || inDispatch || !awdlVifActive || awdlRocUseBss0 || !awdlPeerStaActive) return -1;
    uint8_t msg[8 + 28] = {};
    msg[0] = AWDL_BSS_IDX;
    msg[1] = AWDL_PEER_WCID & 0xff;
    msg[4] = 1;                             // is_tlv_append
    msg[5] = AWDL_OMAC_IDX;                 // muar_idx = 1
    msg[6] = AWDL_PEER_WCID >> 8;
    uint8_t *t = msg + 8;
    put16(t + 0, 3);                        // STA_REC_RA_UPDATE
    put16(t + 2, 28);                       // 4-byte aligned length
    put32(t + 4, fixed ? 3u : 20u);         // RATE_PARAM_FIXED (3) / RATE_PARAM_AUTO (20)
    if (fixed) {
        uint8_t bw = (awdlAllow80MHz() && !awdlForce20Runtime) ? 2u : 0u;
        t[9] = bw;                          // op_vht_chan_width
        t[10] = 1;                          // op_vht_rx_nss (2 streams = nss - 1)
        t[12] = 4;                          // phy.type = MT_PHY_TYPE_VHT
        t[13] = 0;                          // phy.flag
        t[14] = 0;                          // phy.stbc
        t[15] = 1;                          // phy.sgi (Short GI)
        t[16] = bw;                         // phy.bw = CMD_CBW_80MHZ
        t[17] = 1;                          // phy.ldpc
        t[18] = mcs;                        // phy.mcs
        t[19] = 2;                          // phy.nss (2 streams)
        t[20] = 0;                          // phy.he_ltf
        t[23] = 1;                          // is_5g
    }
    int rc = uniCmd(UNI_STA_REC_UPDATE, msg, sizeof(msg), false, nullptr, 0, nullptr);
    awdlRaFixRc = rc;
    awdlRaFixActive = (fixed && rc == 0);
    awdlRaFixMcs = awdlRaFixActive ? mcs : 0;
    awdlRaFixTxsStart = awdlTxsPeerCount;
    awdlRaFixErrStart = awdlTxsPeerAckErr;
    if (fwLogCtrl) IOLog("WTLWirelessAWDL: peerFixedRate fixed=%u mcs=%u rc=%d\n", fixed ? 1u : 0u, mcs, rc);
    return rc;
}

void WTLWireless::awdlRocNoteGrant(uint8_t tok, uint8_t status) {
    if (!awdlRocPending || tok != awdlRocTok) return;
    awdlRocPending = false;
    if (status == 0) {
        awdlRocGrants++;
        awdlRocActive = true;
        awdlRocJustGranted = true;
        awdlRocTxDone = false;
        uint32_t lat = (ticks >= awdlRocReqAt) ? (ticks - awdlRocReqAt) : 0;
        if (lat <= 300) {
            uint32_t want = lat + 6;
            if (want < 10) want = 10;
            if (want > 200) want = 200;
            awdlRocLeadMs = (awdlRocGrants <= 2) ? want : ((awdlRocLeadMs * 3 + want) / 4);
        }
        uint32_t dur = awdlRocDurMs > 10 ? (awdlRocDurMs - 5) : awdlRocDurMs;
        awdlRocEndAt = ticks + dur;
    } else {
        awdlRocFails++;
        awdlRocActive = false;
    }
}

bool WTLWireless::awdlHandleRxAction(const uint8_t *f, uint32_t flen, int8_t rssi) {
    if (!awdlCfg.enabled || flen < 40) return false;
    if (f[24] != 0x7f || f[25] != 0x00 || f[26] != 0x17 || f[27] != 0xf2 || f[28] != 0x08) return false;
    if (memcmp(f + 16, awdlCfg.bssid, 6) != 0) return false;
    // Ignore our own echoed frames
    if (memcmp(f + 10, awdlCfg.local_addr, 6) == 0) return true;
    awdlRxActCount++;
    memcpy(awdlLastPeer, f + 10, 6);
    awdlLastRssi = rssi;
    if (!awdlPeerStaActive && !(f[10] & 1)) {
        memcpy(awdlWantPeerMac, f + 10, 6);
        awdlPeerStaPending = true;
    }
    // Parse peer TLV 4 (Sync clock) + TLV 18 (16-slot Channel Sequence v2) for aligned ROC scheduling!
    bool haveSync = false, haveSeq18 = false, haveSeq4 = false;
    uint16_t downTu = 0, awPerTu = 16, awCnt = 0;
    uint8_t chs18[16] = {}, chs4[16] = {};
    for (uint32_t o = 40; flen - o >= 3;) {
        uint32_t tl = le16(f + o + 1);
        if (tl > flen - o - 3) break;
        const uint8_t *v = f + o + 3;
        if (f[o] == 4 && tl >= 31) {
            downTu = le16(v + 1);
            awPerTu = le16(v + 5);
            awCnt = le16(v + 29);
            if (awPerTu >= 8 && awPerTu <= 64 && downTu <= (uint32_t)awPerTu * 4u) {
                haveSync = true;
                if (tl >= 71 && v[33] == 15) {
                    for (unsigned k = 0; k < 16; k++) {
                        uint8_t c = v[40 + 2 * k];
                        chs4[k] = validAwdlChannel(c) ? c : 0;
                    }
                    haveSeq4 = true;
                }
            }
        } else if (f[o] == 18 && tl >= 38 && v[0] == 15 && (v[1] == 1 || v[1] == 3)) {
            bool ok = true;
            for (unsigned k = 0; k < 16; k++) {
                uint8_t b0 = v[6 + 2 * k], b1 = v[7 + 2 * k];
                if (b0 == 0xff && b1 == 0xff) { chs18[k] = 0; continue; }
                uint8_t c = (v[1] == 1) ? b1 : b0;
                if (c != 0 && !validAwdlChannel(c)) { ok = false; break; }
                chs18[k] = c;
            }
            if (ok) haveSeq18 = true;
        }
        o += 3 + tl;
    }
    if (haveSync && (haveSeq18 || haveSeq4)) {
        uint64_t nowUs = awdlCoreNowUs();
        awdlPeerEawUs = (uint64_t)awPerTu * 4ULL * 1024ULL;
        awdlPeerEndUs = nowUs + (uint64_t)downTu * 1024ULL;
        awdlPeerAnchorEaw = awCnt / 4u;
        memcpy(awdlPeerSlots, haveSeq18 ? chs18 : chs4, 16);
        awdlPeerHeardUs = nowUs;
        awdlPeerSchedValid = true;
    }
    uint8_t ch = awdlRocActive ? awdlRocCh : (linkUp ? tgtCh : awdlCfg.master_ch);
    if (!ch) ch = 149;
    if (awdlCb.rx_action) awdlCb.rx_action(awdlCb.ctx, f, flen, ch, rssi);
    return true;
}

bool WTLWireless::awdlHandleRxData(const uint8_t *f, uint32_t flen, int8_t rssi) {
    if (!awdlCfg.enabled || flen < 40) return false;
    if (memcmp(f + 16, awdlCfg.bssid, 6) != 0) return false;
    // Ignore our own echoed frames
    if (memcmp(f + 10, awdlCfg.local_addr, 6) == 0) return true;
    awdlRxDataCount++;
    memcpy(awdlLastPeer, f + 10, 6);
    awdlLastRssi = rssi;
    if (!(f[4] & 1)) {
        awdlLastTxDataTick = ticks;
        awdlBurst.noteUnicast(ticks); // Enter bulk 80 MHz ROC mode on RX-heavy AirDrop too (>=32 unicast/500 ms)!
    }
    uint8_t ch = awdlRocActive ? awdlRocCh : (linkUp ? tgtCh : awdlCfg.master_ch);
    if (!ch) ch = 149;

    // If an RX Block Ack session is active for this peer + TID, reorder by 802.11 sequence number (mt76 agg-rx.c)
    if (awdlRxBaTidMask && f[0] == 0x88 && flen <= 1600 &&
        awdlPeerStaActive && memcmp(f + 10, awdlPeerStaMac, 6) == 0) {
        uint8_t tid = f[24] & 0xf;
        if (tid < 8 && awdlRxBa[tid].active && awdlRxBa[tid].slots) {
            AwdlRxTid &t = awdlRxBa[tid];
            uint16_t seq = le16(f + 22) >> 4;
            if (!t.started) {
                t.started = true;
                if (awdlSnLess(seq, t.head)) t.head = seq;
            }
            if (awdlSnLess(seq, t.head)) {
                awdlRxBaDups++;
                return true;
            }
            uint16_t diff = awdlSnSub(seq, t.head);
            if (diff >= t.size) {
                uint16_t newHead = (uint16_t)((seq - t.size + 1) & AWDL_SN_MASK);
                while (awdlSnLess(t.head, newHead)) {
                    uint32_t idx = t.head % t.size;
                    t.head = awdlSnInc(t.head);
                    AwdlBaSlot &s = t.slots[idx];
                    if (s.len) {
                        uint16_t slen = s.len; s.len = 0;
                        if (t.nframes) t.nframes--;
                        if (awdlCb.rx_data) awdlCb.rx_data(awdlCb.ctx, s.buf, slen, s.ch, s.rssi);
                    }
                }
                awdlRxBaReleaseHead(tid);
            }
            if (seq == t.head) {
                t.head = awdlSnInc(t.head);
                if (awdlCb.rx_data) awdlCb.rx_data(awdlCb.ctx, f, flen, ch, rssi);
                awdlRxBaReleaseHead(tid);
                return true;
            }
            uint32_t idx = seq % t.size;
            AwdlBaSlot &s = t.slots[idx];
            if (s.len) { awdlRxBaDups++; return true; }
            memcpy(s.buf, f, flen);
            s.len = (uint16_t)flen;
            s.ch = ch;
            s.rssi = rssi;
            s.at = ticks;
            t.nframes++;
            return true;
        }
    }

    if (awdlCb.rx_data) awdlCb.rx_data(awdlCb.ctx, f, flen, ch, rssi);
    return true;
}

void WTLWireless::awdlBaQueue(const uint8_t *f, uint32_t flen) {
    uint8_t next = (uint8_t)((awdlBaQHead + 1) % 8);
    if (next == awdlBaQTail) return;
    BaEvt &e = awdlBaQ[awdlBaQHead];
    e.len = flen < sizeof(e.f) ? flen : (uint32_t)sizeof(e.f);
    memcpy(e.f, f, e.len);
    awdlBaQHead = next;
}

int WTLWireless::awdlStaBa(uint8_t tid, uint16_t ssn, uint16_t win, bool tx, bool enable) {
    uint8_t staBss = (awdlVifActive && !awdlRocUseBss0) ? AWDL_BSS_IDX : BSS_IDX;
    uint8_t msg[8 + 16] = {};
    msg[0] = staBss;
    msg[1] = AWDL_PEER_WCID & 0xff;
    msg[4] = 1;                             // is_tlv_append
    msg[5] = AWDL_OMAC_IDX;                 // muar_idx = 1
    msg[6] = AWDL_PEER_WCID >> 8;
    uint8_t *t = msg + 8;
    put16(t + 0, 6);                        // STA_REC_BA
    put16(t + 2, 16);
    t[4] = tid;
    t[5] = tx ? 1 : 2;                      // 1 = originator (TX), 2 = recipient (RX)
    t[6] = 0;                               // amsdu
    t[7] = enable ? (uint8_t)(1u << tid) : 0;
    put16(t + 8, ssn);
    put16(t + 10, win);
    return uniCmd(UNI_STA_REC_UPDATE, msg, sizeof(msg), false, nullptr, 0, nullptr);
}

void WTLWireless::awdlRxBaStop(uint8_t tid) {
    if (tid >= 8) return;
    AwdlRxTid &t = awdlRxBa[tid];
    if (t.slots && t.active) {
        for (uint32_t i = 0; i < kAwdlBaWin; i++) {
            AwdlBaSlot &s = t.slots[i];
            if (s.len) {
                uint16_t slen = s.len; s.len = 0;
                if (awdlCb.rx_data) awdlCb.rx_data(awdlCb.ctx, s.buf, slen, s.ch, s.rssi);
            }
        }
    }
    t.nframes = 0;
    t.active = false;
    t.started = false;
    awdlRxBaTidMask &= (uint8_t)~(1u << tid);
}

void WTLWireless::awdlRxBaStart(uint8_t tid, uint16_t ssn, uint16_t win) {
    if (tid >= 8) return;
    awdlRxBaStop(tid);
    AwdlRxTid &t = awdlRxBa[tid];
    if (!t.slots) {
        t.slots = (AwdlBaSlot *)IOMalloc(sizeof(AwdlBaSlot) * kAwdlBaWin);
        if (!t.slots) return;
        bzero(t.slots, sizeof(AwdlBaSlot) * kAwdlBaWin);
    }
    t.head = ssn;
    t.size = (win && win <= kAwdlBaWin) ? win : (uint16_t)kAwdlBaWin;
    t.nframes = 0;
    t.started = false;
    t.active = true;
    awdlRxBaTidMask |= (uint8_t)(1u << tid);
}

void WTLWireless::awdlRxBaReleaseHead(uint8_t tid) {
    if (tid >= 8) return;
    AwdlRxTid &t = awdlRxBa[tid];
    if (!t.slots || !t.active) return;
    while (t.nframes) {
        uint32_t idx = t.head % t.size;
        AwdlBaSlot &s = t.slots[idx];
        if (!s.len) break;
        t.head = awdlSnInc(t.head);
        uint16_t slen = s.len; s.len = 0;
        t.nframes--;
        if (awdlCb.rx_data) awdlCb.rx_data(awdlCb.ctx, s.buf, slen, s.ch, s.rssi);
    }
}

void WTLWireless::awdlRxBaCheckTimeout() {
    if (!awdlRxBaTidMask) return;
    for (uint8_t tid = 0; tid < 8; tid++) {
        AwdlRxTid &t = awdlRxBa[tid];
        if (!t.active || !t.nframes || !t.slots) continue;
        for (uint16_t i = 0; i < t.size; i++) {
            uint16_t sn = (uint16_t)((t.head + i) & AWDL_SN_MASK);
            AwdlBaSlot &s = t.slots[sn % t.size];
            if (!s.len) continue;
            if ((int32_t)(ticks - s.at) < 12) break;
            awdlRxBaTimeouts++;
            t.head = sn;
            awdlRxBaReleaseHead(tid);
            break;
        }
    }
}

void WTLWireless::awdlHandleRxBar(const uint8_t *f, uint32_t flen) {
    if (!awdlRxBaTidMask || flen < 20) return;
    uint16_t barCtrl = le16(f + 16), ssn = le16(f + 18) >> 4;
    uint8_t tid = (barCtrl >> 12) & 0xf;
    if (tid >= 8) return;
    AwdlRxTid &t = awdlRxBa[tid];
    if (!t.active || !t.slots) return;
    awdlRxBaBars++;
    if (!awdlSnLess(t.head, ssn)) return;
    while (awdlSnLess(t.head, ssn)) {
        uint32_t idx = t.head % t.size;
        t.head = awdlSnInc(t.head);
        AwdlBaSlot &s = t.slots[idx];
        if (s.len) {
            uint16_t slen = s.len; s.len = 0;
            if (t.nframes) t.nframes--;
            if (awdlCb.rx_data) awdlCb.rx_data(awdlCb.ctx, s.buf, slen, s.ch, s.rssi);
        }
    }
    awdlRxBaReleaseHead(tid);
}

void WTLWireless::awdlTxBaRequest() {
    // Only negotiate TX Block-Ack when using a real WMM AC_BE data queue (LMAC_WMM1_AC_BE), never on Q_IDX_MGMT!
    if (!awdlAllowTxBa() || !awdlUseWmm1 || !awdlVifActive || awdlRocUseBss0 || !awdlPeerStaActive || !txSlotReady(false)) return;
    if (awdlMccState != 2 && (!awdlRocActive || awdlSnifferOn)) return;
    uint8_t r[24 + 9] = {};
    r[0] = 0xd0;                            // Action
    memcpy(r + 4, awdlPeerStaMac, 6);
    memcpy(r + 10, awdlCfg.local_addr, 6);
    memcpy(r + 16, awdlCfg.bssid, 6);
    r[24] = 3;                              // Category: Block Ack
    r[25] = 0;                              // ADDBA Request
    awdlTxBaDialog = (uint8_t)(awdlTxBaDialog + 1);
    if (!awdlTxBaDialog) awdlTxBaDialog = 1;
    r[26] = awdlTxBaDialog;
    put16(r + 27, (uint16_t)(0x2 | (0 << 2) | (kAwdlBaWin << 6))); // immediate policy, TID 0, win 64
    put16(r + 29, 0);                       // timeout
    awdlTxBaSsn = awdlTxsPeerLast[1] ? (uint16_t)(((awdlTxsPeerLast[1] >> 20) + 1) & AWDL_SN_MASK) : 0;
    put16(r + 31, (uint16_t)(awdlTxBaSsn << 4));
    memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, r, sizeof(r));
    txQueue(sizeof(r), LMAC_WMM1_AC_BE, 0, 13, RATE_IDX_OFDM6, false, true, 24, 2, false, AWDL_PEER_WCID, AWDL_OMAC_IDX);
    awdlTxBaState = 1;
    awdlTxBaRetries++;
    awdlTxBaNextTick = ticks + 2000;
}

void WTLWireless::awdlBaService() {
    // Live TXS adaptive step-down for STA_REC_RA_UPDATE fixed VHT rate (protects weaker RSSI / range)
    if (awdlRaFixActive && awdlPeerStaActive && (awdlTxsPeerCount - awdlRaFixTxsStart) >= 16u) {
        uint32_t errDelta = awdlTxsPeerAckErr - awdlRaFixErrStart;
        awdlRaFixTxsStart = awdlTxsPeerCount;
        awdlRaFixErrStart = awdlTxsPeerAckErr;
        if (errDelta >= 6u) {
            if (awdlRaFixMcs >= 7u) awdlSetPeerFixedRate(true, 5);
            else if (awdlRaFixMcs >= 5u) awdlSetPeerFixedRate(true, 3);
            else awdlSetPeerFixedRate(false, 0);
        }
    }

    // RX BA safety watchdog: measure BARs strictly since the CURRENT session started (never cumulative!),
    // so a healthy 8.7+ MB/s 64-frame RX A-MPDU session is never falsely killed across multiple transfers!
    uint32_t barsSince = awdlRxBaBars - awdlRxBaBarsAtStart;
    if (awdlRxBaTidMask && !awdlRxBaBlocked && barsSince >= 32u) {
        uint32_t rxSince = awdlRxDataCount - awdlRxBaRxAtStart;
        if (rxSince < barsSince * 8u) {
            awdlRxBaBlocked = true;
            IOLog("WTLWirelessAWDL: RX BA BAR watchdog triggered (bars=%u rx=%u), disabling RX BA\n",
                  barsSince, rxSince);
            for (uint8_t tid = 0; tid < 8; tid++) {
                if (!(awdlRxBaTidMask & (1u << tid))) continue;
                awdlRxBaStop(tid);
                awdlStaBa(tid, 0, 0, false, false);
                if (txSlotReady(false)) {
                    uint8_t d[24 + 6] = {};
                    d[0] = 0xd0;
                    memcpy(d + 4, awdlPeerStaMac, 6);
                    memcpy(d + 10, awdlCfg.local_addr, 6);
                    memcpy(d + 16, awdlCfg.bssid, 6);
                    d[24] = 3; d[25] = 2;                   // DELBA
                    put16(d + 26, (uint16_t)((uint16_t)tid << 12)); // initiator=0 (we are recipient)
                    put16(d + 28, 37);
                    memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, d, sizeof(d));
                    txQueue(sizeof(d), Q_IDX_MGMT, 0, 13, RATE_IDX_OFDM6, false, true, 24, 0, false, AWDL_PEER_WCID, AWDL_OMAC_IDX);
                }
            }
        }
    }

    while (awdlBaQTail != awdlBaQHead) {
        BaEvt &e = awdlBaQ[awdlBaQTail];
        const uint8_t *f = e.f;
        uint32_t flen = e.len;
        awdlBaQTail = (uint8_t)((awdlBaQTail + 1) % 8);
        if (flen < 28 || f[24] != 3 || !awdlPeerStaActive) continue;
        uint8_t action = f[25];
        if (action == 0 && flen >= 33) {                    // Peer ADDBA Request (RX BA)
            uint8_t dialog = f[26];
            uint16_t param = le16(f + 27);
            uint16_t ssn = le16(f + 31) >> 4;
            uint8_t tid = (param >> 2) & 0xf;
            uint16_t win = param >> 6;
            if (!win || win > kAwdlBaWin) win = (uint16_t)kAwdlBaWin;
            bool accept = awdlAllowRxBa() && !awdlRxBaBlocked && !awdlRocUseBss0 && (param & 2) && tid < 8;
            uint16_t status = accept ? 0 : 37;              // 37 = request declined
            if (accept) {
                awdlRxBaStart(tid, ssn, win);
                awdlRxBaLastRc = awdlStaBa(tid, ssn, win, false, true);
                if (awdlRxBaLastRc != 0) {
                    awdlRxBaStop(tid);
                    status = 37;
                } else {
                    awdlRxBaSessions++;
                    awdlRxBaRxAtStart = awdlRxDataCount;
                    awdlRxBaBarsAtStart = awdlRxBaBars;
                    IOLog("WTLWirelessAWDL: RX Block-Ack active (tid=%u win=%u ssn=%u)\n", tid, win, ssn);
                }
            }
            if (txSlotReady(false)) {
                uint8_t r[24 + 9] = {};
                r[0] = 0xd0;
                memcpy(r + 4, f + 10, 6);
                memcpy(r + 10, awdlCfg.local_addr, 6);
                memcpy(r + 16, awdlCfg.bssid, 6);
                r[24] = 3; r[25] = 1; r[26] = dialog;       // ADDBA Response
                put16(r + 27, status);
                put16(r + 29, status == 0 ? (uint16_t)(0x2 | ((uint16_t)tid << 2) | (win << 6)) : param);
                put16(r + 31, 0);
                memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, r, sizeof(r));
                txQueue(sizeof(r), Q_IDX_MGMT, 0, 13, RATE_IDX_OFDM6, false, true, 24, 0, false, AWDL_PEER_WCID, AWDL_OMAC_IDX);
            }
        } else if (action == 1 && flen >= 33) {             // Peer ADDBA Response (TX BA!)
            uint16_t status = le16(f + 27), param = le16(f + 29);
            awdlTxBaStatus = status;
            if (awdlTxBaState != 1 || f[26] != awdlTxBaDialog) continue;
            if (status != 0) {
                awdlTxBaState = 3;
                continue;
            }
            uint16_t win = param >> 6;
            if (!win || win > kAwdlBaWin) win = (uint16_t)kAwdlBaWin;
            awdlTxBaLastRc = awdlStaBa(0, awdlTxBaSsn, win, true, true);
            awdlTxBaState = (awdlTxBaLastRc == 0) ? 2 : 3;
            if (awdlTxBaLastRc == 0) {
                awdlTxBaWin = win;
                awdlTxBaSessions++;
                awdlTxBaStartTick = ticks;
                IOLog("WTLWirelessAWDL: TX Block-Ack active on WMM1 (win=%u ssn=%u)\n", win, awdlTxBaSsn);
            }
        } else if (action == 2 && flen >= 28) {             // DELBA
            uint16_t param = le16(f + 26);
            uint8_t tid = (param >> 12) & 0xf;
            bool peerWasOrig = (param & (1u << 11)) != 0;
            if (peerWasOrig && tid < 8) {
                awdlRxBaStop(tid);
                awdlStaBa(tid, 0, 0, false, false);
            } else if (!peerWasOrig && tid == 0) {
                awdlStaBa(0, 0, 0, true, false);
                // Only count rapid DELBA (< 3 s after setup) as a rejection; normal idle teardown DELBA
                // between transfers simply resets state so subsequent transfers renegotiate 64-frame A-MPDU!
                bool rapidReject = awdlTxBaStartTick && (uint32_t)(ticks - awdlTxBaStartTick) < 3000u;
                if (rapidReject) awdlTxBaDelbas++;
                if (awdlTxBaDelbas >= 3) {
                    awdlTxBaState = 3;
                } else {
                    awdlTxBaState = 0;
                    awdlTxBaRetries = 0;
                    awdlTxBaNextTick = ticks + (rapidReject ? 5000u : 200u);
                }
            }
        }
    }
}

// Scan raw RX buffer (both rxData and rxMcu PKT_TYPE_NORMAL_MCU!) for an AWDL Action frame
// (FC 0xd0, BSSID 00:25:00:ff:94:73, Category 0x7f, OUI 00:17:f2 08).
bool WTLWireless::awdlScanRxAction(const uint8_t *p, uint32_t len) {
    if (!awdlCfg.enabled || len < 32 + 40) return false;
    uint32_t rxd0 = le32(p), rxd1 = le32(p + 4), rxd2 = le32(p + 8);
    uint32_t total = rxd0 & 0xffff;
    if (total >= 72 && total < len) len = total;
    uint32_t off = rxFrameOffset(rxd1, rxd2);
    auto matchAt = [&](uint32_t o) -> bool {
        if (o + 40 > len) return false;
        const uint8_t *f = p + o;
        return f[0] == 0xd0 &&
               f[24] == 0x7f && f[25] == 0x00 && f[26] == 0x17 && f[27] == 0xf2 && f[28] == 0x08 &&
               memcmp(f + 16, awdlCfg.bssid, 6) == 0;
    };
    if (!matchAt(off)) {
        bool found = false;
        uint32_t maxOff = len - 40;
        if (maxOff > 256) maxOff = 256;
        for (uint32_t o = 32; o <= maxOff; o++) {
            if (matchAt(o)) { off = o; found = true; break; }
        }
        if (!found) {
            // Diagnostic probe: detect ANY non-Data frame carrying the AWDL BSSID anywhere in RXD+header
            uint32_t scanEnd = len > 6 ? (len - 6) : 0;
            if (scanEnd > 256) scanEnd = 256;
            for (uint32_t o = 48; o <= scanEnd; o++) {
                if (p[o] == awdlCfg.bssid[0] && memcmp(p + o, awdlCfg.bssid, 6) == 0) {
                    uint8_t fc0 = p[o - 16];
                    if ((fc0 & 0x0c) != 0x08) { // not a regular Data frame
                        awdlRxBssidHits++;
                        awdlRxProbeRxd0 = rxd0;
                        awdlRxProbeFc = le16(p + o - 16);
                        awdlRxProbeOff = (uint16_t)(o - 16);
                        awdlRxProbeLen = (uint16_t)len;
                    }
                    break;
                }
            }
            return false;
        }
    }
    return awdlHandleRxAction(p + off, len - off, rxRssi(p, len, rxd1));
}

// Called from dispatchRx when en0 is NOT associated so AWDL still receives frames without Wi-Fi association.
void WTLWireless::awdlRxRaw(const uint8_t *p, uint32_t len) {
    if (!awdlCfg.enabled || !(rxCtrl & DMA_CTL_LAST_SEC0) || len < 32 + 40) return;
    uint32_t rxd0 = le32(p), rxd1 = le32(p + 4), rxd2 = le32(p + 8), rxd3 = le32(p + 12);
    uint32_t total = rxd0 & 0xffff;
    if (total && total < len) len = total;
    if ((rxd2 & ((1u << 23) | (1u << 24) | (1u << 7))) || (rxd3 & (1u << 24))) return;
    uint32_t off = rxFrameOffset(rxd1, rxd2);
    if (off + 40 > len) return;
    const uint8_t *f = p + off;
    uint32_t flen = len - off;
    uint16_t fc = le16(f);
    uint8_t type = (fc >> 2) & 3, sub = (fc >> 4) & 0xf;
    if (type == 0 && sub == 13) {
        awdlHandleRxAction(f, flen, rxRssi(p, len, rxd1));
    } else if (type == 2 && (f[1] & 3) == 0 && !(sub & 4)) {
        awdlHandleRxData(f, flen, rxRssi(p, len, rxd1));
    }
}

int WTLWireless::awdlRocAcquire(uint8_t ch, uint32_t durMs) {
    uint8_t req[4 + 24] = {};
    uint8_t *t = req + 4;
    uint8_t rocBss = (awdlVifActive && !awdlRocUseBss0) ? AWDL_BSS_IDX : BSS_IDX;
    awdlRocTok = (awdlRocTok >= 0xfe || awdlRocTok < 0x80) ? 0x80 : (uint8_t)(awdlRocTok + 1);
    uint8_t rocCenter = ch, rocBw = 0, rocSco = 0;
    awdlChanParams(ch, awdlAllow80MHz() && !awdlForce20Runtime, rocCenter, rocBw, rocSco);
    // CRITICAL (mt7925.h:66): UNI_ROC_ACQUIRE uses FW ENUM_CHANNEL_WIDTH_T, NOT CMD_CBW_*!
    // MT7925_CW_20_40MHZ = 0, MT7925_CW_80MHZ = 1 (passing 2 requests illegal 160 MHz on ch 149!).
    uint8_t rocCw = (rocBw == 2) ? 1u : 0u;
    put16(t, 0);                            // UNI_ROC_ACQUIRE
    put16(t + 2, 24);
    t[4] = rocBss;
    t[5] = awdlRocTok;
    t[6] = ch;                              // control_channel
    t[7] = rocSco;                          // sco: 1=SCA, 3=SCB
    t[8] = ch > 14 ? 2 : 1;                 // 2 = 5 GHz, 1 = 2.4 GHz
    t[9] = rocCw;                           // bw: MT7925_CW_80MHZ (1) or MT7925_CW_20_40MHZ (0)
    t[10] = rocCenter;                      // center_chan
    t[12] = rocCw;                          // bw_from_ap
    t[13] = rocCenter;                      // center_chan_from_ap
    t[15] = (awdlMccState == 1) ? MT7925_ROC_REQ_GO_START_BSS : MT7925_ROC_REQ_ROC;
    put32(t + 16, durMs);
    t[20] = 0xff;
    awdlRocPending = true;
    awdlRocCh = ch;
    awdlRocDurMs = durMs;
    awdlRocReqAt = ticks;
    awdlLastRocTick = ticks;
    awdlRocReqs++;
    int rc = uniCmd(UNI_ROC, req, sizeof(req), false, nullptr, 0, nullptr);
    if (awdlRocLogCount < 16) {
        size_t cur = strlen(awdlRocLog);
        if (cur + 32 < sizeof(awdlRocLog)) {
            snprintf(awdlRocLog + cur, sizeof(awdlRocLog) - cur, "R(b%u,c%u,t%02x,r%d,@%u) ",
                     rocBss, ch, awdlRocTok, rc, ticks);
            awdlRocLogCount++;
            setProperty("MtkAwdlRocLog", awdlRocLog);
        }
    }
    if (rc != 0) {
        awdlRocPending = false;
        awdlRocFails++;
    }
    return rc;
}

void WTLWireless::awdlRocAbort() {
    if (awdlSnifferOn) awdlSetSniffer(false);
    uint8_t req[4 + 12] = {};
    uint8_t *t = req + 4;
    uint8_t rocBss = (awdlVifActive && !awdlRocUseBss0) ? AWDL_BSS_IDX : BSS_IDX;
    put16(t, 1);                                // UNI_ROC_ABORT
    put16(t + 2, 12);
    t[4] = rocBss;
    t[5] = awdlRocTok;
    t[6] = 0xff;
    uniCmd(UNI_ROC, req, sizeof(req), false, nullptr, 0, nullptr);
    awdlRocPending = false;
    awdlRocActive = false;
    awdlRocJustGranted = false;
    awdlRocTxDone = false;
    awdlRocDeferCounted = false;
    awdlSniffPending = false;
    awdlSniffOffAt = 0;
    awdlMcastRetry.clear();
    bool da = (awdlTxTail != awdlTxHead) || awdlBurst.isBulkActive(ticks);
    uint64_t nowUs = awdlCoreNowUs();
    bool peerFresh = awdlPeerSchedValid && nowUs >= awdlPeerHeardUs && (nowUs - awdlPeerHeardUs) < 3000000ULL;
    // Keep en0 home-channel airtime >80% when idle (220 ms gap); wake immediately (1 ms) during active AirDrop!
    awdlRocNextAt = ticks + (da ? 1u : (peerFresh ? 60u : AWDL_ROC_PERIOD_MS));
    awdlLastRocTick = ticks;
}

bool WTLWireless::awdlTxRaw(const uint8_t *f, uint32_t flen, bool isAction, bool kick) {
    if (!f || flen < 24 || flen > 1900 || fwDead) return false;
    if (!txSlotReady(false)) return false;
    memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, f, flen);
    bool mcast = (f[4] & 1) != 0;
    uint8_t omac = awdlVifActive ? AWDL_OMAC_IDX : 0;
    uint16_t bmcWcid = (awdlVifActive && !awdlRocUseBss0) ? AWDL_BMC_WCID : BMC_WCID;
    if (isAction) {
        txQueue(flen, Q_IDX_MGMT, 0, 13, RATE_IDX_OFDM6, true, (awdlTxActCount & 7) == 0, 24, 0, false, bmcWcid, omac, kick);
        awdlTxActCount++;
    } else {
        bool usePeerWcid = !mcast && awdlPeerStaActive && memcmp(f + 4, awdlPeerStaMac, 6) == 0;
        bool isQos = (f[0] == 0x88);
        uint32_t hdrLen = isQos ? 26u : 24u;
        uint8_t stype = isQos ? 8u : 0u;
        uint16_t wcid = usePeerWcid ? AWDL_PEER_WCID : bmcWcid;
        bool noAck = !usePeerWcid; // BMC_WCID has no peer MAC for ACK match; only require ACK on real peer WCID=2
        // When BSS_IDX=1 owns the ROC, unicast data goes through dedicated WMM1 AC_BE (qIdx=5) for HW TX A-MPDU!
        // Auto-fallback to Q_IDX_MGMT if WMM1 fails to drain during ROC.
        if (awdlUseWmm1 && awdlTxUniCount >= 16u && awdlTxsPeerCount == 0) {
            awdlUseWmm1 = false;
            IOLog("WTLWirelessAWDL: WMM1 AC_BE produced 0 TXS after 16 unicast frames, falling back to Q_IDX_MGMT\n");
        }
        uint8_t qIdx = (usePeerWcid && awdlUseWmm1 && awdlVifActive && !awdlRocUseBss0) ? LMAC_WMM1_AC_BE : Q_IDX_MGMT;
        uint8_t rate = usePeerWcid ? 0 : RATE_IDX_OFDM6;
        // Sample TXS on first 32 unicast packets (for instant rate/fallback detection) then 1 in 512 so TXD3_BA_DISABLE rarely splits 64-frame A-MPDU bursts.
        bool wantStatus = !usePeerWcid || awdlTxUniCount < 32u || ((awdlTxUniCount & 511u) == 0);
        txQueue(flen, qIdx, 2, stype, rate, noAck, wantStatus, hdrLen, 0, false, wcid, omac, kick);
        awdlTxDataCount++;
        if (usePeerWcid) awdlTxUniCount++;
    }
    return true;
}

bool WTLWireless::awdlTxQHasSendable(int32_t remMs, uint8_t curCh, bool peerCanTx) const {
    if (!awdlTxQ) return false;
    uint32_t idx = awdlTxTail;
    while (idx != awdlTxHead) {
        const AwdlTxPkt &pkt = awdlTxQ[idx];
        bool isMcast = mtkAwdlIsMcastFrame(pkt.buf, pkt.len);
        if (!isMcast) {
            if (peerCanTx && remMs > kMtkAwdlRocTxGuardMs) return true;
        } else if (peerCanTx && mtkAwdlMcastCanTxInRoc(remMs, pkt.ch, curCh, awdlPeerSchedValid)) {
            return true;
        }
        idx = (idx + 1) % kAwdlTxQ;
    }
    return false;
}

uint32_t WTLWireless::awdlDrainTxQ(uint32_t budget, int32_t remMs, uint8_t curCh, bool inRoc, bool peerCanTx,
                                   bool kick, uint32_t maxInflight) {
    if (!awdlTxQ) return 0;
    uint32_t queued = (awdlTxHead + kAwdlTxQ - awdlTxTail) % kAwdlTxQ;
    uint32_t scan = queued < budget ? queued : budget;
    uint32_t sent = 0;
    bool deferredAny = false;
    uint32_t effCap = maxInflight ? maxInflight : txInflightMax;
    while (scan-- && awdlTxTail != awdlTxHead) {
        if (txInFlight >= effCap) break;
        AwdlTxPkt &pkt = awdlTxQ[awdlTxTail];
        bool isMcast = mtkAwdlIsMcastFrame(pkt.buf, pkt.len);
        if (inRoc && !peerCanTx) {
            awdlSlotPause++;
            break;
        }
        if (inRoc && !isMcast && remMs <= kMtkAwdlRocTxGuardMs) {
            awdlTailHold++;
            break;
        }
        if (inRoc && isMcast && !mtkAwdlMcastCanTxInRoc(remMs, pkt.ch, curCh, awdlPeerSchedValid)) {
            deferredAny = true;
            uint32_t curQueued = (awdlTxHead + kAwdlTxQ - awdlTxTail) % kAwdlTxQ;
            if (curQueued <= 1u) break;
            uint32_t nextHead = (awdlTxHead + 1u) % kAwdlTxQ;
            if (nextHead != awdlTxTail) {
                awdlTxQ[awdlTxHead] = pkt;
                awdlTxHead = nextHead;
                awdlTxTail = (awdlTxTail + 1u) % kAwdlTxQ;
                continue;
            }
        }
        if (!awdlTxRaw(pkt.buf, pkt.len, false, false)) break;
        if (isMcast) {
            awdlMcastTxCount++;
            awdlMcastRetry.arm(pkt.buf, pkt.len, curCh, ticks);
        }
        awdlTxTail = (awdlTxTail + 1u) % kAwdlTxQ;
        sent++;
    }
    if (sent > 0 && kick) txKick();
    if (deferredAny && !awdlRocDeferCounted) {
        awdlRocDeferCounted = true;
        awdlMcastDeferCount++;
    }
    return sent;
}

void WTLWireless::awdlService() {
    if (awdlFilterPending) {
        awdlSetRxFilter(awdlCfg.enabled != 0);
    }
    if (awdlVifPending) {
        awdlUpdateVif();
    }
    if (awdlPeerStaPending && awdlVifActive) {
        awdlUpdatePeerSta();
    }
    awdlBaService();
    awdlRxBaCheckTimeout();
    if (!awdlCfg.enabled || fwDead) {
        if (awdlMccState == 1 || awdlMccState == 2) awdlStopMcc();
        if (awdlRocActive || awdlRocPending) awdlRocAbort();
        return;
    }
    // Never interrupt an active Wi-Fi scan or in-progress/disconnected Wi-Fi join.
    if (scanRunning || !linkUp || !portOpen || joinState != 5) {
        if (awdlMccState == 1 || awdlMccState == 2) awdlStopMcc();
        if (awdlRocActive || awdlRocPending) awdlRocAbort();
        return;
    }

    // -------------------------------------------------------------------------
    // Optional MT7925 Hardware MCC Mode (opt-in via -mtkawdlmcc; default uses proven peer-slot-aligned 80 MHz ROC!)
    // -------------------------------------------------------------------------
    if (awdlWantMcc() && awdlVifActive && !awdlRocUseBss0 && awdlMccState == 0 && !awdlRocPending && !awdlRocActive) {
        awdlMccState = 1;
        int rc = awdlRocAcquire(149, 200);
        if (rc != 0) {
            awdlMccFails++;
            awdlMccState = (awdlMccFails >= 2) ? 3 : 0;
            awdlRocNextAt = ticks + 2000;
        }
        return;
    }
    if (awdlMccState == 1) {
        if (awdlRocActive && awdlRocJustGranted) {
            awdlRocJustGranted = false;
            awdlActivateBss1(149); // Activates BSS1 MCC + PM + BMC and immediately aborts GO_START_BSS ROC!
            return;
        }
        if (!awdlRocPending || (int32_t)(ticks - awdlRocReqAt) >= 800) {
            if (awdlRocPending || awdlRocActive) awdlRocAbort();
            awdlMccFails++;
            awdlMccState = (awdlMccFails >= 2) ? 3 : 0;
            awdlRocNextAt = ticks + 2000;
        }
        return;
    }
    if (awdlMccState == 2) {
        // Hardware MCC is running between BSS0 (home AP) and BSS1 (ch 149): zero host ROC overhead!
        // WM MCU only forwards broadcast 0xd0 Vendor Action frames (PSF/MIF) while UNI_SNIFFER==1.
        // Idle: 180 ms sniffer ON / 120 ms OFF for instant discovery.
        // Active transfer: sniffer OFF continuously (brief 80 ms pulse every 1.5 s when TX queue is empty).
        bool da = awdlBurst.isBulkActive(ticks);
        if (awdlTxQ && awdlTxTail != awdlTxHead) {
            if (awdlSnifferOn) awdlSetSniffer(false);
            uint32_t budget = 256, sent = 0;
            while (budget-- && awdlTxTail != awdlTxHead) {
                AwdlTxPkt &pkt = awdlTxQ[awdlTxTail];
                if (!awdlTxRaw(pkt.buf, pkt.len, false, false)) break;
                awdlTxTail = (awdlTxTail + 1) % kAwdlTxQ;
                sent++;
            }
            if (sent > 0) txKick();
            return;
        }
        uint32_t phase = da ? (ticks % 1500u) : (ticks % 300u);
        bool wantSniff = da ? (phase < 80u) : (phase < 180u);
        if (wantSniff) {
            if (!awdlSnifferOn) {
                awdlSetSniffer(true);
                if (mmio && chipConfirmed) {
                    rmw(rmacBase(0), 1u << 18, 1u << 1);
                    awdlRfcrVal = rr(rmacBase(0));
                }
            }
        } else {
            if (awdlSnifferOn) awdlSetSniffer(false);
            if (awdlActReady && awdlActLen >= 40) {
                if (awdlTxRaw(awdlActBuf, awdlActLen, true)) awdlActReady = false;
            }
        }
        return;
    }

    // Expire pending ROC grant if firmware didn't answer in time.
    if (awdlRocPending && (int32_t)(ticks - awdlRocReqAt) >= (int32_t)AWDL_ROC_GRANT_TIMEOUT_MS) {
        awdlRocAbort();
        awdlRocFails++;
        if (awdlVifActive && !awdlRocUseBss0 && awdlRocGrants == 0 && awdlRocFails >= 3) {
            awdlRocUseBss0 = true;
            if (awdlPeerStaActive) awdlPeerStaPending = true; // Re-bind WCID=2 to BSS_IDX=0 on fallback
            if (fwLogCtrl) IOLog("WTLWirelessAWDL: BSS1 ROC timed out 3x, falling back to BSS0\n");
        }
        awdlRocNextAt = ticks + 2000;
        return;
    }

    // Explicitly abort ROC when dwell ends so MT7925 immediately returns to the AP home channel.
    if (awdlRocActive && (int32_t)(ticks - awdlRocEndAt) >= 0) {
        awdlRocAbort();
        return;
    }

    uint64_t nowUs = awdlCoreNowUs();
    bool dataActive = awdlBurst.isBulkActive(ticks);
    if (dataActive && (int32_t)(ticks - awdlWtblCheckTick) >= 100) {
        awdlWtblCheckTick = ticks;
        awdlEnsureWtblSeeded(true);
    }

    // Transmit queued AWDL Action + Data frames while on an AWDL ROC window.
    // During active AirDrop (`dataActive`), we hold a continuous 1500 ms ch-149 ROC and gate TX in real time
    // to the peer's exact ch-149 slots with 2-tier tapering (`tierCap`) + zero-inflight home yield!
    if (awdlRocActive) {
        int32_t remMs = (int32_t)(awdlRocEndAt - ticks);
        bool schedFresh = awdlPeerSchedValid && nowUs >= awdlPeerHeardUs &&
                          (nowUs - awdlPeerHeardUs) < kMtkAwdlPeerSchedFreshUs && awdlPeerEawUs != 0;
        bool peerRawOnCh = false;
        uint64_t peerRemUs = schedFresh ? mtkAwdlPeerChanRemUs(awdlPeerSchedValid, nowUs, awdlPeerHeardUs,
                                                               awdlPeerEndUs, awdlPeerEawUs, awdlPeerAnchorEaw,
                                                               awdlPeerSlots, awdlRocCh, &peerRawOnCh)
                                        : 0ULL;
        bool peerOnRoc = !dataActive || !schedFresh || (peerRemUs > kMtkAwdlPeerSlotGuardUs);
        uint64_t rocRemUs = (remMs > 0) ? (uint64_t)remMs * 1000ULL : 0ULL;
        uint64_t effRemUs = (dataActive && schedFresh) ? (peerRemUs < rocRemUs ? peerRemUs : rocRemUs) : rocRemUs;
        uint32_t tierCap = dataActive ? mtkAwdlTierInflightCap(effRemUs, txInflightMax) : txInflightMax;
        if (awdlRocJustGranted) {
            awdlRocJustGranted = false;
            awdlRocTxDone = false;
            awdlRocDeferCounted = false;
            awdlSniffPending = false;
            awdlSniffOffAt = 0;
            awdlMcastRetry.clear();
            if (awdlSnifferOn) awdlSetSniffer(false);
            if (dataActive) awdlEnsureWtblSeeded(true);
            if (mmio && chipConfirmed) {
                rmw(rmacBase(0), 1u << 18, 1u << 1); // DROP_OTHER_UC=0, DROP_FCSFAIL=1
                awdlRfcrVal = rr(rmacBase(0));
            }
            if (!dataActive && !awdlPeerSchedValid && awdlTxTail == awdlTxHead && ((awdlSniffCycle++ & 1u) == 1u)) {
                awdlRocTxDone = true;
                awdlSetSniffer(true);
                if (mmio && chipConfirmed) {
                    rmw(rmacBase(0), 1u << 18, 1u << 1);
                    awdlRfcrVal = rr(rmacBase(0));
                }
                return;
            }
        }
        // Yield a continuous Data ROC cleanly back to en0 home channel ONLY once AWDL hardware WMM1 has drained
        // (`awdlTxInFlight == 0`) or peer has left ch 149, on either a long off-channel gap (>= leadMs + 50 ms)
        // or near the end of our 1500 ms ROC window so en0 refreshes at ZERO missed ch-149 slots!
        uint64_t nextGapUs = (!peerOnRoc && schedFresh)
                                 ? mtkAwdlPeerNextGapUs(awdlPeerSchedValid, nowUs, awdlPeerHeardUs, awdlPeerEndUs,
                                                        awdlPeerEawUs, awdlPeerAnchorEaw, awdlPeerSlots, awdlRocCh)
                                 : 0ULL;
        if (awdlRocTxDone && mtkAwdlShouldYieldRocForHome(dataActive, remMs, schedFresh, peerOnRoc, awdlTxInFlight,
                                                          peerRawOnCh, nextGapUs, awdlRocLeadMs)) {
            awdlYieldHome++;
            awdlRocAbort();
            return;
        }
        if (!awdlRocTxDone) {
            if (awdlPeerTxReadyUs && nowUs < awdlPeerTxReadyUs) return;
            awdlRocTxDone = true;
            bool sentAny = false;
            if (peerOnRoc && awdlActReady && awdlActLen >= 40) {
                if (awdlTxRaw(awdlActBuf, awdlActLen, true)) {
                    awdlActReady = false;
                    awdlLastActTxTick = ticks;
                    sentAny = true;
                }
            }
            // Negotiate TX Block-Ack (64-frame VHT A-MPDU) once unicast traffic starts flowing!
            if (peerOnRoc && awdlAllowTxBa() && awdlPeerStaActive && awdlTxUniCount >= 32 && awdlTxBaRetries < 4 &&
                (awdlTxBaState == 0 || (awdlTxBaState == 1 && (int32_t)(ticks - awdlTxBaNextTick) >= 0))) {
                awdlTxBaRequest();
            }
            if (tierCap > 0 && awdlDrainTxQ(384, remMs, awdlRocCh, true, peerOnRoc, true, tierCap) > 0) sentAny = true;
            // During active AirDrop (`dataActive`), NEVER toggle UNI_SNIFFER while peer schedule is fresh:
            // live testing proved rxAct flows continuously with sniffer OFF, whereas UNI_SNIFFER=1 disrupts A-MPDU ACKs!
            uint64_t heardAgeUs = (nowUs >= awdlPeerHeardUs) ? (nowUs - awdlPeerHeardUs) : kMtkAwdlPeerSchedFreshUs;
            bool wantSniff = !dataActive || (!schedFresh) || (heardAgeUs >= 2200000ULL && awdlTxInFlight == 0);
            if (wantSniff) {
                if (sentAny) {
                    awdlSniffPending = true;
                    awdlSniffArmAt = ticks + (awdlMcastRetry.hasPending() ? 22u : 10u);
                } else {
                    awdlSetSniffer(true);
                    awdlLastSniffTick = ticks;
                    awdlSniffOffAt = dataActive ? (ticks + 20) : 0;
                    if (mmio && chipConfirmed) {
                        rmw(rmacBase(0), 1u << 18, 1u << 1);
                        awdlRfcrVal = rr(rmacBase(0));
                    }
                }
            }
            return;
        }
        if (awdlSnifferOn && awdlSniffOffAt && (int32_t)(ticks - awdlSniffOffAt) >= 0) {
            awdlSniffOffAt = 0;
            awdlSetSniffer(false);
            if (mmio && chipConfirmed) {
                rmw(rmacBase(0), 1u << 18, 1u << 1);
                awdlRfcrVal = rr(rmacBase(0));
            }
        }
        // Keep peer clock & Data-mode schedule fresh during long continuous ROCs: send fresh PSF/MIF when peer is on ch 149!
        if (dataActive && peerOnRoc && !awdlSnifferOn && remMs > kMtkAwdlRocTxGuardMs &&
            awdlActReady && awdlActLen >= 40 && (int32_t)(ticks - awdlLastActTxTick) >= 60) {
            if (awdlTxRaw(awdlActBuf, awdlActLen, true)) {
                awdlActReady = false;
                awdlLastActTxTick = ticks;
            }
        }
        // Emergency sniffer fallback ONLY if peer has been completely silent for >= 2.2 s AND WMM1 is idle!
        if (dataActive && peerOnRoc && !awdlSnifferOn && !awdlSniffPending && awdlTxInFlight == 0 &&
            (int32_t)(ticks - awdlLastSniffTick) >= 1000) {
            uint64_t heardAgeUs = (nowUs >= awdlPeerHeardUs) ? (nowUs - awdlPeerHeardUs) : kMtkAwdlPeerSchedFreshUs;
            if (!schedFresh || heardAgeUs >= 2200000ULL) {
                awdlSniffPending = true;
                awdlSniffArmAt = ticks + 15u;
            }
        }
        if (awdlMcastRetry.hasDue(ticks) && peerOnRoc) {
            if (awdlSnifferOn) awdlSetSniffer(false);
            int idx;
            while ((idx = awdlMcastRetry.findDue(ticks)) >= 0) {
                const MtkAwdlMcastRetrySlot &slot = awdlMcastRetry.slots[idx];
                if (!awdlTxRaw(slot.buf, slot.len, false)) break;
                awdlMcastRetry.consume(idx);
                awdlMcastRetryCount++;
            }
            if (!dataActive && !awdlMcastRetry.hasPending() && !awdlSniffPending) {
                awdlSniffPending = true;
                awdlSniffArmAt = ticks + 8u;
            }
        }
        if (awdlTxTail != awdlTxHead && tierCap > 0 && awdlTxQHasSendable(remMs, awdlRocCh, peerOnRoc)) {
            awdlSniffPending = false;
            awdlSniffOffAt = 0;
            if (awdlSnifferOn) awdlSetSniffer(false);
            if (awdlDrainTxQ(384, remMs, awdlRocCh, true, peerOnRoc, true, tierCap) > 0 && awdlMcastRetry.hasPending() && !dataActive) {
                awdlSniffPending = true;
                awdlSniffArmAt = ticks + 22u;
            }
        } else {
            if (awdlTxTail != awdlTxHead && peerOnRoc && !awdlRocDeferCounted) {
                awdlRocDeferCounted = true;
                awdlMcastDeferCount++;
            }
            if (awdlSniffPending && (int32_t)(ticks - awdlSniffArmAt) >= 0) {
                awdlSniffPending = false;
                awdlSetSniffer(true);
                awdlLastSniffTick = ticks;
                awdlSniffOffAt = dataActive ? (ticks + 20) : 0;
                if (mmio && chipConfirmed) {
                    rmw(rmacBase(0), 1u << 18, 1u << 1);
                    awdlRfcrVal = rr(rmacBase(0));
                }
            }
        }
        return;
    }

    if (awdlRocPending) return;
    // Service due home-channel multicast retries (e.g. when STA is associated on ch 149) before ROC throttle!
    if (linkUp && awdlMcastRetry.hasPending()) {
        awdlMcastRetry.clearChannelMismatch(tgtCh);
        int idx;
        while ((idx = awdlMcastRetry.findDue(ticks)) >= 0) {
            const MtkAwdlMcastRetrySlot &slot = awdlMcastRetry.slots[idx];
            if (!awdlTxRaw(slot.buf, slot.len, false)) break;
            awdlMcastRetry.consume(idx);
            awdlMcastRetryCount++;
        }
    }
    if ((int32_t)(ticks - awdlRocNextAt) < 0) return;

    // Peer-slot-aligned ROC scheduling: wake up 6 ms before the peer's exact active EAW slot
    // (e.g. slots 2 and 10 on ch 149 in iPhone Low Power mode, or multi-slot runs in Active mode!)
    // Never defer a peer-aligned slot: Low Power peers are only awake ~12.5% of the time (leaving ~85% airtime for en0),
    // and delaying by even 100 ms misses the peer's 65 ms slot completely!
    if (awdlPeerSchedValid && nowUs >= awdlPeerHeardUs && (nowUs - awdlPeerHeardUs) < 3000000ULL && awdlPeerEawUs) {
        int64_t d = (int64_t)nowUs - (int64_t)awdlPeerEndUs;
        int64_t e = (int64_t)awdlPeerEawUs;
        int64_t k = d >= 0 ? (d / e) : -((-d + e - 1) / e);
        uint32_t curEaw = (uint32_t)((int64_t)awdlPeerAnchorEaw + 1 + k);
        uint64_t intoUs = (uint64_t)(d - k * e);

        bool peerHas5g = false;
        for (unsigned i = 0; i < 16; i++) {
            if (awdlPeerSlots[i] > 14 && validAwdlChannel(awdlPeerSlots[i])) peerHas5g = true;
        }
        bool needData = (awdlTxTail != awdlTxHead) || dataActive;

        uint32_t leadMs = (awdlVifActive && !awdlRocUseBss0) ? awdlRocLeadMs : 16u;
        int64_t leadUs = (int64_t)leadMs * 1000LL;
        // During active transfer, never skip slot 0 on a 128 ms gap just because remaining lead < leadUs - 25 ms!
        int64_t minLeadUs = dataActive ? 0LL : ((leadUs > 25000LL) ? (leadUs - 25000LL) : 0LL);

        for (unsigned off = 0; off < 16; off++) {
            uint8_t ch = awdlPeerSlots[(curEaw + off) & 15u];
            if (!validAwdlChannel(ch)) continue;
            if (needData && peerHas5g && ch <= 14) continue;
            bool onHomeCh = linkUp && tgtCh == ch;
            int64_t effMinLeadUs = onHomeCh ? 0LL : minLeadUs;
            if (off == 0 && (intoUs > (awdlPeerEawUs * 2ULL) / 3ULL || effMinLeadUs > 0)) continue;

            uint64_t slotStartUs = (nowUs - intoUs) + (uint64_t)off * awdlPeerEawUs;
            int64_t untilStartUs = (off == 0) ? 0 : ((int64_t)slotStartUs - (int64_t)nowUs);
            if (untilStartUs < effMinLeadUs) continue;
            if (untilStartUs > leadUs + 8000LL) {
                // Stay on home AP until we are leadMs before the peer's active slot!
                return;
            }
            unsigned maxRun = dataActive ? 7u : 2u;
            unsigned run = 1u;
            while (run < maxRun && awdlPeerSlots[(curEaw + off + run) & 15u] == ch) run++;
            uint64_t slotDwellUs = (off == 0) ? (awdlPeerEawUs - intoUs) : awdlPeerEawUs;
            uint32_t dwellMs = mtkAwdlRocDwellMs(dataActive, slotDwellUs, run, awdlPeerEawUs);

            if (onHomeCh) {
                // During active bulk AirDrop, look ahead for the next 5 GHz off-channel run (e.g. ch 149) so we
                // pre-acquire ROC `leadMs` (~122 ms) early; idle discovery stays 100% pure baseline 08a7f78!
                if (dataActive) {
                    uint8_t nextCh = 0;
                    unsigned nextOff = 0, nextRun = 0;
                    uint64_t nextStartUs = 0, nextEndUs = 0;
                    if (mtkAwdlFindLookaheadOffCh(curEaw, nowUs, intoUs, awdlPeerEawUs, awdlPeerSlots, tgtCh, leadUs,
                                                  nextCh, nextOff, nextRun, nextStartUs, nextEndUs)) {
                        uint32_t nextDwell = mtkAwdlRocDwellMs(true, awdlPeerEawUs, nextRun, awdlPeerEawUs);
                        awdlPeerTxReadyUs = nextStartUs + 2000ULL;
                        awdlPeerRunEndUs = 0;
                        awdlPreReq++;
                        awdlAlignHits++;
                        int rc = awdlRocAcquire(nextCh, nextDwell);
                        if (rc != 0) awdlRocNextAt = ticks + 10000;
                        return;
                    }
                }
                // Already on peer's channel: wait until peer's EAW slot actually starts (0 ms lead time)!
                if (untilStartUs > 0) return;
                if (awdlActReady && awdlActLen >= 40 && awdlTxRaw(awdlActBuf, awdlActLen, true)) awdlActReady = false;
                // Only drain BSS1 (RLM=149) data directly on home channel when home AP IS on ch 149 (or idle discovery).
                uint8_t bss1Ch = (awdlCfg.sec_master_ch > 14) ? awdlCfg.sec_master_ch : 149u;
                if (!dataActive || ch == bss1Ch || !awdlVifActive || awdlRocUseBss0) {
                    uint32_t homeBudget = 32, homeNextMs = 50;
                    mtkAwdlHomeChBurstParams(dataActive, homeBudget, homeNextMs);
                    awdlDrainTxQ(homeBudget, 65, ch, false, true);
                    awdlRocNextAt = ticks + homeNextMs;
                } else {
                    awdlRocNextAt = ticks + 2u;
                }
                return;
            }

            awdlPeerTxReadyUs = (off == 0) ? nowUs : (slotStartUs + 2000ULL);
            awdlPeerRunEndUs = 0ULL; // Never clamp idle/data ROCs on grant jitter (keeps >=26 ms mcast discovery intact!)
            awdlAlignHits++;
            int rc = awdlRocAcquire(ch, dwellMs);
            if (rc != 0) {
                awdlRocNextAt = ticks + 10000;
            }
            return;
        }
    }

    // Fallback unaligned discovery scan (when no peer schedule has been heard in the last 3 s).
    // Yield briefly only if en0 has a genuinely heavy TX burst in flight (bounded to <=450 ms).
    if (!dataActive && awdlTxTail == awdlTxHead && txInFlight >= 16 &&
        awdlLastRocTick && (int32_t)(ticks - awdlLastRocTick) < 450) {
        awdlRocNextAt = ticks + 80;
        return;
    }
    awdlPeerTxReadyUs = 0;
    awdlPeerRunEndUs = 0;
    uint8_t ch5 = 149, ch2 = 6;
    if (awdlCfg.master_ch > 14 && validAwdlChannel(awdlCfg.master_ch)) ch5 = awdlCfg.master_ch;
    else if (awdlCfg.sec_master_ch > 14 && validAwdlChannel(awdlCfg.sec_master_ch)) ch5 = awdlCfg.sec_master_ch;
    if (awdlCfg.master_ch >= 1 && awdlCfg.master_ch <= 13) ch2 = awdlCfg.master_ch;
    else if (awdlCfg.sec_master_ch >= 1 && awdlCfg.sec_master_ch <= 13) ch2 = awdlCfg.sec_master_ch;

    uint32_t slot = awdlSlotIdx++ % 5;
    uint8_t nextCh = (slot == 4) ? ch2 : ch5;
    if (awdlTxQ && awdlTxTail != awdlTxHead && validAwdlChannel(awdlTxQ[awdlTxTail].ch)) {
        nextCh = awdlTxQ[awdlTxTail].ch;
    }

    // If our associated Wi-Fi home channel IS the wanted AWDL channel, transmit directly without off-channel ROC.
    if (linkUp && tgtCh == nextCh) {
        if (awdlActReady && awdlActLen >= 40 && awdlTxRaw(awdlActBuf, awdlActLen, true)) awdlActReady = false;
        awdlDrainTxQ(8, 65, nextCh, false);
        awdlRocNextAt = ticks + 80;
        return;
    }

    // Circuit breaker: if ROC fails repeatedly, back off for 10 s so Wi-Fi/BT are never disrupted.
    int rc = awdlRocAcquire(nextCh, AWDL_ROC_DWELL_MS);
    if (rc != 0) {
        awdlRocNextAt = ticks + 10000;
    } else {
        awdlRocNextAt = ticks + AWDL_ROC_PERIOD_MS;
    }
}

void WTLWireless::publishAwdl() {
    if (!awdlCfg.enabled && !awdlRocReqs && !awdlRxActCount && !awdlTxActCount) return;
    char s[256];
    uint8_t curBss = (awdlVifActive && !awdlRocUseBss0) ? AWDL_BSS_IDX : BSS_IDX;
    snprintf(s, sizeof(s),
             "en %u ch %u/%u bw %u bss %u(ib%u,q%u) fr %d(m%u) mcc %u(%d/%d/%d) vif %u(%d/%d/%d) sta %u(%d) snf %u(%d) roc %u/%u fail %u txAct %u txData %u(u%u) rxAct %u(any %u) rxData %u drop %u rfcr 0x%x peer %02x:%02x:%02x:%02x:%02x:%02x rssi %d",
             awdlCfg.enabled, awdlCfg.master_ch, awdlCfg.sec_master_ch,
             (awdlAllow80MHz() && !awdlForce20Runtime) ? 80u : 20u,
             curBss, awdlIbssMode ? 1u : 0u, (awdlUseWmm1 && !awdlRocUseBss0) ? 5u : 16u,
             awdlRaFixRc, (unsigned)awdlRaFixMcs,
             (unsigned)awdlMccState, awdlVif1ConnRc, awdlMccPmRc, awdlMccBmcRc,
             awdlVifActive ? 1u : 0u, awdlVifDevRc, awdlVifBssRc, awdlVifEdcaRc,
             awdlPeerStaActive ? 1u : 0u, awdlPeerStaRc,
             awdlSnifferCount, awdlSnifferRc,
             awdlRocReqs, awdlRocGrants, awdlRocFails,
             awdlTxActCount, awdlTxDataCount, awdlTxUniCount, awdlRxActCount, awdlRxActAny, awdlRxDataCount, awdlTxDropCount,
             awdlRfcrVal,
             awdlLastPeer[0], awdlLastPeer[1], awdlLastPeer[2], awdlLastPeer[3], awdlLastPeer[4], awdlLastPeer[5],
             (int)awdlLastRssi);
    setProperty("MtkAwdlCore", s);
    if (awdlPeerSchedValid) {
        char ps[128];
        snprintf(ps, sizeof(ps), "align %u [%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u]",
                 awdlAlignHits,
                 awdlPeerSlots[0], awdlPeerSlots[1], awdlPeerSlots[2], awdlPeerSlots[3],
                 awdlPeerSlots[4], awdlPeerSlots[5], awdlPeerSlots[6], awdlPeerSlots[7],
                 awdlPeerSlots[8], awdlPeerSlots[9], awdlPeerSlots[10], awdlPeerSlots[11],
                 awdlPeerSlots[12], awdlPeerSlots[13], awdlPeerSlots[14], awdlPeerSlots[15]);
        setProperty("MtkAwdlPeerSched", ps);
    }
    if (awdlTxsCount || awdlTxsLast[0]) {
        char tx[160];
        snprintf(tx, sizeof(tx), "n %u ackerr %u wcid %u tries %u errbits %u w0 %08x w1 %08x w2 %08x w5 %08x",
                 awdlTxsCount, awdlTxsAckErr, (awdlTxsLast[2] >> 16) & 0xfff,
                 (awdlTxsLast[5] >> 25) & 0x1f, (awdlTxsLast[0] >> 16) & 7,
                 awdlTxsLast[0], awdlTxsLast[1], awdlTxsLast[2], awdlTxsLast[5]);
        setProperty("MtkAwdlTxs", tx);
    }
    if (awdlTxsPeerCount) {
        uint32_t rate = awdlTxsPeerLast[0] & 0x3fff;
        char ptx[200];
        snprintf(ptx, sizeof(ptx),
                 "n %u ackerr %u mode %u mcs %u nss %u bw %u tries %u vht %u ht %u ofdm %u bw80 %u w0 %08x w5 %08x",
                 awdlTxsPeerCount, awdlTxsPeerAckErr,
                 (rate >> 6) & 0xf, rate & 0x3f, ((rate >> 10) & 0xf) + 1,
                 (awdlTxsPeerLast[0] >> 29) & 7, (awdlTxsPeerLast[5] >> 25) & 0x1f,
                 awdlTxsPeerVht, awdlTxsPeerHt, awdlTxsPeerOfdm, awdlTxsPeerBw80,
                 awdlTxsPeerLast[0], awdlTxsPeerLast[5]);
        setProperty("MtkAwdlPeerTxs", ptx);
    }
    if (awdlHomeFastTx || awdlBatchCalls || awdlPeerStaActive) {
        char pf[256];
        snprintf(pf, sizeof(pf),
                 "homeFast %u batches %u inD %u pre %u clamp %u thold %u spause %u yield %u fail %u/%u peerBss %d wtblB %08x wtblA %08x w9 %08x seed %u rev %u/%u",
                 awdlHomeFastTx, awdlBatchCalls, awdlTxQDrainInline, awdlPreReq, awdlRocClamped, awdlTailHold,
                 awdlSlotPause, awdlYieldHome, awdlTxFailed, en0TxFailed, awdlPeerBssRc, awdlWtblBefore,
                 awdlWtblAfter, awdlWtbl9After, awdlWtblSeeded ? 1u : 0u, awdlWtblReverts, awdlWtbl9Reverts);
        setProperty("MtkAwdlPerf", pf);
    }
    if (mmio && chipConfirmed && (linkUp || awdlPeerStaActive)) {
        wr(WTBLON_TOP_WDUCR, 0); // Group 0 covers WCID 0..127 (en0=1, awdl0=2)
        auto rdDw = [this](uint16_t wcid, uint8_t dw) -> uint32_t {
            return rr(WTBL_LMAC_BASE | (((uint32_t)wcid & 0x7fu) << 8) | (((uint32_t)dw & 0x3fu) << 2));
        };
        char wt[220];
        snprintf(wt, sizeof(wt),
                 "w1[%08x %08x %08x %08x %08x %08x] w2[%08x %08x %08x %08x %08x %08x]",
                 rdDw(1, 5), rdDw(1, 6), rdDw(1, 10), rdDw(1, 11), rdDw(1, 12), rdDw(1, 13),
                 rdDw(2, 5), rdDw(2, 6), rdDw(2, 10), rdDw(2, 11), rdDw(2, 12), rdDw(2, 13));
        setProperty("MtkAwdlWtbl", wt);
        char wt2[220];
        snprintf(wt2, sizeof(wt2),
                 "w1[%08x %08x %08x %08x %08x %08x] w2[%08x %08x %08x %08x %08x %08x]",
                 rdDw(1, 2), rdDw(1, 3), rdDw(1, 4), rdDw(1, 7), rdDw(1, 8), rdDw(1, 9),
                 rdDw(2, 2), rdDw(2, 3), rdDw(2, 4), rdDw(2, 7), rdDw(2, 8), rdDw(2, 9));
        setProperty("MtkAwdlWtbl2", wt2);
    }
    if (awdlRxBaSessions || awdlTxBaSessions || awdlTxBaState) {
        char ba[128];
        snprintf(ba, sizeof(ba), "rx %u(tids 0x%02x rc %d bar %u dup %u to %u) tx %u(st %u sta %u rc %d win %u)",
                 awdlRxBaSessions, awdlRxBaTidMask, awdlRxBaLastRc, awdlRxBaBars, awdlRxBaDups, awdlRxBaTimeouts,
                 awdlTxBaSessions, awdlTxBaState, awdlTxBaStatus, awdlTxBaLastRc, awdlTxBaWin);
        setProperty("MtkAwdlBa", ba);
    }
    if (awdlMcastTxCount || awdlMcastRetryCount || awdlMcastDeferCount) {
        char mc[96];
        snprintf(mc, sizeof(mc), "tx %u retry %u defer %u", awdlMcastTxCount, awdlMcastRetryCount, awdlMcastDeferCount);
        setProperty("MtkAwdlMcast", mc);
    }
    if (awdlRxBssidHits) {
        char pr[96];
        snprintf(pr, sizeof(pr), "hits %u rxd0 0x%08x fc 0x%04x off %u len %u",
                 awdlRxBssidHits, awdlRxProbeRxd0, awdlRxProbeFc, awdlRxProbeOff, awdlRxProbeLen);
        setProperty("MtkAwdlRxProbe", pr);
    }
    if (ticks % 5000 == 0) {
        IOLog("WTLWirelessAWDLCore: %s (link=%u join=%u txQ=%u txF=%u rxF=%u)\n",
              s, linkUp ? 1 : 0, joinState, txQueued, txFreed, rxFrames);
    }
}
