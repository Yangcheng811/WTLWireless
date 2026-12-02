// SPDX-License-Identifier: ISC
// MtkAwdl.cpp: MT7925 AWDL radio engine (ROC TDM channel sharing, RX filter relaxation, raw 802.11 Action/Data TX/RX).
#include "WTLWireless.hpp"
#include <kern/clock.h>
#include <string.h>

namespace {
constexpr uint8_t UNI_DEV_INFO_UPDATE = 0x01;
constexpr uint8_t UNI_BSS_INFO_UPDATE = 0x02;
constexpr uint8_t UNI_STA_REC_UPDATE = 0x03;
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
constexpr uint8_t Q_IDX_MGMT = 0x10;
constexpr uint8_t RATE_IDX_OFDM6 = 18;
constexpr uint8_t RATE_IDX_OFDM12 = 20;
constexpr uint32_t DMA_CTL_LAST_SEC0 = 1u << 30;
constexpr uint32_t AWDL_ROC_DWELL_MS = 100;
constexpr uint32_t AWDL_ROC_PERIOD_MS = 180;
constexpr uint32_t AWDL_ROC_GRANT_TIMEOUT_MS = 80;
constexpr uint8_t MT7925_ROC_REQ_ROC = 1;       // Linux mt7925.h: 0=JOIN (disrupts STA!), 1=ROC (off-channel P2P/AWDL)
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
    bool onAwdlRoc = self->awdlRocActive && !self->awdlSnifferOn && (channel == 0 || channel == self->awdlRocCh);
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

int WTLWireless::opAwdlTxData(void *core, const uint8_t *frame, uint32_t len, uint8_t channel) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!self || !frame || len < 40 || len > sizeof(AwdlTxPkt::buf)) {
        if (self) self->awdlTxDropCount++;
        return MTK_TX_DROPPED;
    }
    if (!self->awdlCfg.enabled || self->fwDead) {
        self->awdlTxDropCount++;
        return MTK_TX_DROPPED;
    }
    bool isUnicast = (frame[4] & 1) == 0;
    if (isUnicast) {
        self->awdlLastTxDataTick = self->ticks;
        // If unicast destination is a new peer MAC, schedule STA_REC_UPDATE (WCID=2) on next tick
        if (!self->awdlPeerStaActive || memcmp(self->awdlPeerStaMac, frame + 4, 6) != 0) {
            memcpy(self->awdlWantPeerMac, frame + 4, 6);
            self->awdlPeerStaPending = true;
        }
    }
    // Fast path: if already on target AWDL channel AND sniffer is OFF (full TX+ACK mode), transmit immediately.
    uint8_t defCh = (self->awdlCfg.sec_master_ch > 14 && validAwdlChannel(self->awdlCfg.sec_master_ch))
                        ? self->awdlCfg.sec_master_ch
                        : self->awdlCfg.master_ch;
    uint8_t wantCh = validAwdlChannel(channel) ? channel : defCh;
    uint8_t curCh = self->awdlRocActive ? self->awdlRocCh : (self->linkUp ? self->tgtCh : 0);
    if (curCh && !self->awdlSnifferOn && (!self->awdlRocActive || self->awdlRocTxDone) &&
        (wantCh == 0 || curCh == wantCh)) {
        if (self->awdlTxRaw(frame, len, false)) return MTK_TX_OK;
    }
    uint32_t next = (self->awdlTxHead + 1) % kAwdlTxQ;
    if (next == self->awdlTxTail) {
        self->awdlTxDropCount++;
        return MTK_TX_STALL;
    }
    AwdlTxPkt &slot = self->awdlTxQ[self->awdlTxHead];
    slot.len = (uint16_t)len;
    slot.ch = wantCh;
    memcpy(slot.buf, frame, len);
    self->awdlTxHead = next;
    return MTK_TX_OK;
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
    } else if (!awdlVifActive) {
        awdlVifPending = false;
        return;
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

    uint8_t bssb[4 + 32 + 20] = {};
    bssb[0] = AWDL_BSS_IDX;
    uint8_t *b = bssb + 4;
    put16(b + 0, 0);                            // UNI_BSS_INFO_BASIC
    put16(b + 2, 32);
    b[4] = want ? 1 : 0;                        // active
    b[5] = AWDL_OMAC_IDX;                       // omac_idx
    b[6] = AWDL_BSS_IDX;                        // hw_bss_idx
    b[7] = bandIdx();                           // band_idx (0xff on MT7925)
    put32(b + 8, 0x10001);                      // CONNECTION_INFRA_STA
    b[12] = want ? 0 : 1;                       // conn_state: 0 = connected (accept mgmt/action for this BSSID)
    b[13] = 0;                                  // wmm_idx
    memcpy(b + 14, want ? awdlCfg.bssid : awdlVifBssid, 6);
    put16(b + 20, AWDL_BMC_WCID);               // bmc_tx_wlan_idx
    put16(b + 22, 100);                         // bcn_interval
    b[24] = 1;                                  // dtim_period
    b[25] = 0x01 | 0x02 | 0x04;                 // A | B | G
    put16(b + 26, AWDL_BMC_WCID);               // sta_idx
    put16(b + 28, 3);                           // nonht_basic_phy (OFDM)
    uint8_t *ml = b + 32;
    put16(ml + 0, 26);                          // UNI_BSS_INFO_MLD (required on MT7925 Wi-Fi 7 fw!)
    put16(ml + 2, 20);
    ml[4] = 0xff;
    ml[5] = AWDL_BSS_IDX + 32;
    memcpy(ml + 6, want ? awdlCfg.local_addr : awdlVifMac, 6);
    ml[12] = 0xff;
    ml[13] = 0xff;
    awdlVifBssRc = uniCmd(UNI_BSS_INFO_UPDATE, bssb, sizeof(bssb), false, nullptr, 0, nullptr);

    if (awdlVifDevRc == 0 && awdlVifBssRc == 0) {
        awdlVifActive = want;
        if (want) {
            memcpy(awdlVifMac, awdlCfg.local_addr, 6);
            memcpy(awdlVifBssid, awdlCfg.bssid, 6);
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
    }
    awdlVifPending = false;
}

// Install / update a real WTBL station record (WCID=2, BSS_IDX=1, muar_idx=OMAC_IDX=1) for the
// active AWDL peer so MT7925 hardware matches 802.11 ACKs on unicast AWDL TX and sends SIFS ACKs!
void WTLWireless::awdlUpdatePeerSta() {
    if (fwDead || inDispatch || !awdlVifActive) return;
    bool nonZero = false;
    for (int i = 0; i < 6; i++) nonZero |= awdlWantPeerMac[i] != 0;
    if (!nonZero || (awdlWantPeerMac[0] & 1)) { awdlPeerStaPending = false; return; }
    if (awdlPeerStaActive && memcmp(awdlPeerStaMac, awdlWantPeerMac, 6) == 0) {
        awdlPeerStaPending = false;
        return;
    }
    bool newly = !awdlPeerStaActive;
    uint8_t msg[8 + 20 + 12 + 16 + 16 + 28 + 8] = {};
    msg[0] = BSS_IDX;                       // Attach peer WCID=2 to BSS_IDX=0 (which owns the active ROC grant!)
    msg[1] = AWDL_PEER_WCID & 0xff;
    msg[4] = 1;                             // is_tlv_append
    msg[5] = AWDL_OMAC_IDX;                 // muar_idx = OMAC_IDX 1 (awdl0 MAC for hardware ACK!)
    msg[6] = AWDL_PEER_WCID >> 8;
    uint8_t *p = msg + 8;
    // STA_REC_BASIC (tag 0, len 20)
    put16(p + 0, 0); put16(p + 2, 20);
    put32(p + 4, 0x10002);                  // CONNECTION_INFRA_AP
    p[8] = 2;                               // CONN_STATE_PORT_SECURE
    p[9] = 0;                               // non-QoS 0x08 data
    put16(p + 10, 1);                       // aid
    memcpy(p + 12, awdlWantPeerMac, 6);
    put16(p + 18, newly ? 3 : 1);           // EXTRA_INFO_VER | NEW
    p += 20;
    // STA_REC_PHY (tag 0x15, len 12)
    put16(p + 0, 0x15); put16(p + 2, 12);
    put16(p + 4, 0x0150);                   // OFDM 6/12/24 basic
    p[6] = (1u << 3);                       // PHY_TYPE_BIT_OFDM
    p += 12;
    // STA_REC_RA (tag 1, len 16)
    put16(p + 0, 1); put16(p + 2, 16);
    put16(p + 4, 0x0ff0);                   // RA_LEGACY_OFDM 6..54
    p += 16;
    // STA_REC_STATE (tag 7, len 16)
    put16(p + 0, 7); put16(p + 2, 16);
    p[4] = 2;                               // associated
    p += 16;
    // STA_REC_MLD (tag 0x20, len 28): REQUIRED on MT7925 Connac3 for any unicast WCID!
    put16(p + 0, 0x20); put16(p + 2, 28);
    memcpy(p + 4, awdlWantPeerMac, 6);
    put16(p + 10, AWDL_PEER_WCID);
    put16(p + 14, AWDL_PEER_WCID);
    p[16] = 1;
    put16(p + 20, AWDL_PEER_WCID);
    p[22] = BSS_IDX;
    p += 28;
    // STA_REC_HDR_TRANS (tag 0x2b, len 8): disable RX header translation (keep raw 802.11!)
    put16(p + 0, 0x2b); put16(p + 2, 8);
    p[4] = 0; p[5] = 0; p[6] = 1;           // from_ds=0, to_ds=0, dis_rx_hdr_tran=1
    awdlPeerStaRc = uniCmd(UNI_STA_REC_UPDATE, msg, sizeof(msg), false, nullptr, 0, nullptr);
    if (awdlPeerStaRc == 0) {
        awdlPeerStaActive = true;
        memcpy(awdlPeerStaMac, awdlWantPeerMac, 6);
        if (mmio && chipConfirmed) {
            rmw(WTBL_UPDATE, 0xfff | (1u << 14), AWDL_PEER_WCID | (1u << 14));
            pollMsec(WTBL_UPDATE, 1u << 31, 0, 20, 1);
        }
    }
    awdlPeerStaPending = false;
}

void WTLWireless::awdlRocNoteGrant(uint8_t tok, uint8_t status) {
    if (!awdlRocPending || tok != awdlRocTok) return;
    awdlRocPending = false;
    if (status == 0) {
        awdlRocGrants++;
        awdlRocActive = true;
        awdlRocJustGranted = true;
        awdlRocTxDone = false;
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
    uint8_t ch = awdlRocActive ? awdlRocCh : (linkUp ? tgtCh : awdlCfg.master_ch);
    if (!ch) ch = 149;
    if (awdlCb.rx_data) awdlCb.rx_data(awdlCb.ctx, f, flen, ch, rssi);
    return true;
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
    awdlRocTok = (awdlRocTok >= 0xfe || awdlRocTok < 0x80) ? 0x80 : (uint8_t)(awdlRocTok + 1);
    put16(t, 0);                            // UNI_ROC_ACQUIRE
    put16(t + 2, 24);
    t[4] = BSS_IDX;
    t[5] = awdlRocTok;
    t[6] = ch;
    t[8] = ch > 14 ? 2 : 1;                 // 2 = 5 GHz, 1 = 2.4 GHz
    t[10] = ch;
    t[13] = ch;
    t[15] = MT7925_ROC_REQ_ROC;             // 1 = off-channel ROC (NOT 0 = JOIN!)
    put32(t + 16, durMs);
    t[20] = 0xff;
    awdlRocPending = true;
    awdlRocCh = ch;
    awdlRocDurMs = durMs;
    awdlRocReqAt = ticks;
    awdlRocReqs++;
    int rc = uniCmd(UNI_ROC, req, sizeof(req), false, nullptr, 0, nullptr);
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
    put16(t, 1);                                // UNI_ROC_ABORT
    put16(t + 2, 12);
    t[4] = BSS_IDX;
    t[5] = awdlRocTok;
    t[6] = 0xff;
    uniCmd(UNI_ROC, req, sizeof(req), false, nullptr, 0, nullptr);
    awdlRocPending = false;
    awdlRocActive = false;
    awdlRocJustGranted = false;
    awdlRocTxDone = false;
    awdlSniffPending = false;
    awdlMcastRetryPending = false;
}

bool WTLWireless::awdlTxRaw(const uint8_t *f, uint32_t flen, bool isAction) {
    if (!f || flen < 24 || flen > 1900 || fwDead) return false;
    if (!txSlotReady(false)) return false;
    memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, f, flen);
    bool mcast = (f[4] & 1) != 0;
    uint8_t omac = awdlVifActive ? AWDL_OMAC_IDX : 0;
    // CRITICAL: Always use Q_IDX_MGMT (0x10 = MT_LMAC_ALTX0) for off-channel ROC TX!
    // LMAC_AC_BE (1) is paused during off-channel ROC and drained on the AP home channel instead of ch 149.
    if (isAction) {
        txQueue(flen, Q_IDX_MGMT, 0, 13, RATE_IDX_OFDM6, true, (awdlTxActCount & 7) == 0, 24, 0, false, BMC_WCID, omac);
        awdlTxActCount++;
    } else {
        bool usePeerWcid = !mcast && awdlPeerStaActive && memcmp(f + 4, awdlPeerStaMac, 6) == 0;
        uint16_t wcid = usePeerWcid ? AWDL_PEER_WCID : BMC_WCID;
        bool noAck = !usePeerWcid; // BMC_WCID has no peer MAC for ACK match; only require ACK on real peer WCID=2
        uint8_t rate = mcast ? RATE_IDX_OFDM6 : RATE_IDX_OFDM12;
        txQueue(flen, Q_IDX_MGMT, 2, 0, rate, noAck, true, 24, 0, false, wcid, omac);
        awdlTxDataCount++;
    }
    return true;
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
    if (!awdlCfg.enabled || fwDead) {
        if (awdlRocActive || awdlRocPending) awdlRocAbort();
        return;
    }
    // Never interrupt an active Wi-Fi scan or in-progress/disconnected Wi-Fi join.
    if (scanRunning || !linkUp || !portOpen || joinState != 5) {
        if (awdlRocActive || awdlRocPending) awdlRocAbort();
        return;
    }

    // Expire pending ROC grant if firmware didn't answer in time.
    if (awdlRocPending && (int32_t)(ticks - awdlRocReqAt) >= (int32_t)AWDL_ROC_GRANT_TIMEOUT_MS) {
        awdlRocAbort();
        awdlRocFails++;
        if (awdlVifActive && !awdlRocUseBss0 && awdlRocGrants == 0 && awdlRocFails >= 3) {
            awdlRocUseBss0 = true;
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
    bool dataActive = awdlLastTxDataTick && (int32_t)(ticks - awdlLastTxDataTick) < 2500;

    // Transmit queued AWDL Action + Data frames while on an AWDL ROC window.
    // CRITICAL: Wait until awdlPeerTxReadyUs (peer's exact EAW start + 2 ms!) before firing Action + Data
    // with UNI_SNIFFER == 0, retransmit multicast (mDNS) once 12 ms later inside the same AW, then arm
    // UNI_SNIFFER = 1 after TX finishes so we catch peer PSF/MIF frames without aborting our TX!
    if (awdlRocActive) {
        if (awdlRocJustGranted) {
            awdlRocJustGranted = false;
            awdlRocTxDone = false;
            awdlSniffPending = false;
            awdlMcastRetryPending = false;
            if (awdlSnifferOn) awdlSetSniffer(false);
            if (mmio && chipConfirmed) {
                rmw(rmacBase(0), 1u << 18, 1u << 1); // DROP_OTHER_UC=0, DROP_FCSFAIL=1
                awdlRfcrVal = rr(rmacBase(0));
            }
            // Idle alternating pure-listen window: arm sniffer immediately before AW start to catch
            // the peer's earliest t=0 ms PSF/MIF Action frames!
            if (!dataActive && awdlTxTail == awdlTxHead && ((awdlSniffCycle++ & 1u) == 1u)) {
                awdlRocTxDone = true;
                awdlSetSniffer(true);
                if (mmio && chipConfirmed) {
                    rmw(rmacBase(0), 1u << 18, 1u << 1);
                    awdlRfcrVal = rr(rmacBase(0));
                }
                return;
            }
        }
        if (!awdlRocTxDone) {
            if (awdlPeerTxReadyUs && nowUs < awdlPeerTxReadyUs) return;
            awdlRocTxDone = true;
            bool sentAny = false;
            if (awdlActReady && awdlActLen >= 40) {
                if (awdlTxRaw(awdlActBuf, awdlActLen, true)) { awdlActReady = false; sentAny = true; }
            }
            uint32_t budget = 32;
            while (budget-- && awdlTxTail != awdlTxHead) {
                AwdlTxPkt &pkt = awdlTxQ[awdlTxTail];
                if (!awdlTxRaw(pkt.buf, pkt.len, false)) break;
                if ((pkt.buf[4] & 1) && pkt.len <= sizeof(awdlMcastRetryBuf)) {
                    memcpy(awdlMcastRetryBuf, pkt.buf, pkt.len);
                    awdlMcastRetryLen = pkt.len;
                    awdlMcastRetryPending = true;
                    awdlMcastRetryAt = ticks + 12;
                }
                awdlTxTail = (awdlTxTail + 1) % kAwdlTxQ;
                sentAny = true;
            }
            bool wantSniff = !dataActive || ((awdlDataWinIdx++ % 3) == 0);
            if (wantSniff) {
                if (sentAny) {
                    // Wait for over-the-air TX (+ optional 12 ms multicast retry) before arming sniffer
                    awdlSniffPending = true;
                    awdlSniffArmAt = ticks + (awdlMcastRetryPending ? 22 : 10);
                } else {
                    awdlSetSniffer(true);
                    if (mmio && chipConfirmed) {
                        rmw(rmacBase(0), 1u << 18, 1u << 1);
                        awdlRfcrVal = rr(rmacBase(0));
                    }
                }
            }
            return;
        }
        if (awdlMcastRetryPending && (int32_t)(ticks - awdlMcastRetryAt) >= 0) {
            awdlMcastRetryPending = false;
            if (awdlSnifferOn) awdlSetSniffer(false);
            if (awdlMcastRetryLen >= 40) awdlTxRaw(awdlMcastRetryBuf, awdlMcastRetryLen, false);
        }
        if (awdlTxTail != awdlTxHead) {
            awdlSniffPending = false;
            if (awdlSnifferOn) awdlSetSniffer(false);
            uint32_t budget = 32;
            while (budget-- && awdlTxTail != awdlTxHead) {
                AwdlTxPkt &pkt = awdlTxQ[awdlTxTail];
                if (!awdlTxRaw(pkt.buf, pkt.len, false)) break;
                awdlTxTail = (awdlTxTail + 1) % kAwdlTxQ;
            }
        } else if (awdlSniffPending && (int32_t)(ticks - awdlSniffArmAt) >= 0) {
            awdlSniffPending = false;
            awdlSetSniffer(true);
            if (mmio && chipConfirmed) {
                rmw(rmacBase(0), 1u << 18, 1u << 1);
                awdlRfcrVal = rr(rmacBase(0));
            }
        }
        return;
    }

    if (awdlRocPending) return;
    if ((int32_t)(ticks - awdlRocNextAt) < 0) return;

    // Peer-slot-aligned ROC scheduling: wake up 6 ms before the peer's exact active EAW slot
    // (e.g. slots 2 and 10 on ch 149 in iPhone Low Power mode, or multi-slot runs in Active mode!)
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

        for (unsigned off = 0; off < 16; off++) {
            uint8_t ch = awdlPeerSlots[(curEaw + off) & 15u];
            if (!validAwdlChannel(ch)) continue;
            if (needData && peerHas5g && ch <= 14) continue;
            if (off == 0 && intoUs > (awdlPeerEawUs * 2ULL) / 3ULL) continue;

            uint64_t slotStartUs = (nowUs - intoUs) + (uint64_t)off * awdlPeerEawUs;
            int64_t untilStartUs = (off == 0) ? 0 : ((int64_t)slotStartUs - (int64_t)nowUs);
            if (untilStartUs > 10000) {
                // Stay on home AP ch 42 until we are within ~10 ms of the peer's active slot!
                return;
            }
            unsigned maxRun = dataActive ? 3u : 2u;
            unsigned run = 1u;
            while (run < maxRun && awdlPeerSlots[(curEaw + off + run) & 15u] == ch) run++;
            uint64_t remainSlotUs = (off == 0) ? (awdlPeerEawUs - intoUs) : ((uint64_t)untilStartUs + awdlPeerEawUs);
            uint32_t dwellMs = (uint32_t)((remainSlotUs + (uint64_t)(run - 1u) * awdlPeerEawUs + 6000ULL) / 1000ULL);
            uint32_t maxDwell = dataActive ? 190u : 140u;
            if (dwellMs < 75u) dwellMs = 75u;
            if (dwellMs > maxDwell) dwellMs = maxDwell;

            if (linkUp && tgtCh == ch) {
                if (awdlActReady && awdlActLen >= 40 && awdlTxRaw(awdlActBuf, awdlActLen, true)) awdlActReady = false;
                uint32_t budget = 16;
                while (budget-- && awdlTxTail != awdlTxHead) {
                    AwdlTxPkt &pkt = awdlTxQ[awdlTxTail];
                    if (!awdlTxRaw(pkt.buf, pkt.len, false)) break;
                    awdlTxTail = (awdlTxTail + 1) % kAwdlTxQ;
                }
                awdlRocNextAt = ticks + 50;
                return;
            }

            awdlPeerTxReadyUs = (off == 0) ? nowUs : (slotStartUs + 2000ULL);
            awdlAlignHits++;
            int rc = awdlRocAcquire(ch, dwellMs);
            if (rc != 0) {
                awdlRocNextAt = ticks + 10000;
            } else {
                // Leave 30-45 ms on home AP after each aligned ROC so en0 Wi-Fi never stalls
                awdlRocNextAt = ticks + dwellMs + (dataActive ? 30u : 45u);
            }
            return;
        }
    }

    // Fallback unaligned discovery scan (when no peer schedule has been heard in the last 3 s).
    awdlPeerTxReadyUs = 0;
    uint8_t ch5 = 149, ch2 = 6;
    if (awdlCfg.master_ch > 14 && validAwdlChannel(awdlCfg.master_ch)) ch5 = awdlCfg.master_ch;
    else if (awdlCfg.sec_master_ch > 14 && validAwdlChannel(awdlCfg.sec_master_ch)) ch5 = awdlCfg.sec_master_ch;
    if (awdlCfg.master_ch >= 1 && awdlCfg.master_ch <= 13) ch2 = awdlCfg.master_ch;
    else if (awdlCfg.sec_master_ch >= 1 && awdlCfg.sec_master_ch <= 13) ch2 = awdlCfg.sec_master_ch;

    uint32_t slot = awdlSlotIdx++ % 5;
    uint8_t nextCh = (slot == 4) ? ch2 : ch5;
    if (awdlTxTail != awdlTxHead && validAwdlChannel(awdlTxQ[awdlTxTail].ch)) {
        nextCh = awdlTxQ[awdlTxTail].ch;
    }

    // If our associated Wi-Fi home channel IS the wanted AWDL channel, transmit directly without off-channel ROC.
    if (linkUp && tgtCh == nextCh) {
        if (awdlActReady && awdlActLen >= 40 && awdlTxRaw(awdlActBuf, awdlActLen, true)) awdlActReady = false;
        uint32_t budget = 8;
        while (budget-- && awdlTxTail != awdlTxHead) {
            AwdlTxPkt &pkt = awdlTxQ[awdlTxTail];
            if (!awdlTxRaw(pkt.buf, pkt.len, false)) break;
            awdlTxTail = (awdlTxTail + 1) % kAwdlTxQ;
        }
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
    char s[224];
    snprintf(s, sizeof(s),
             "en %u ch %u/%u vif %u sta %u(%d) snf %u(%d) roc %u/%u fail %u txAct %u txData %u rxAct %u(any %u) rxData %u drop %u rfcr 0x%x peer %02x:%02x:%02x:%02x:%02x:%02x rssi %d",
             awdlCfg.enabled, awdlCfg.master_ch, awdlCfg.sec_master_ch,
             awdlVifActive ? 1u : 0u, awdlPeerStaActive ? 1u : 0u, awdlPeerStaRc,
             awdlSnifferCount, awdlSnifferRc,
             awdlRocReqs, awdlRocGrants, awdlRocFails,
             awdlTxActCount, awdlTxDataCount, awdlRxActCount, awdlRxActAny, awdlRxDataCount, awdlTxDropCount,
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
