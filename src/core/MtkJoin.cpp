// <wtl> project: wtlwireless | file: src/core/MtkJoin.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC AND BSD-3-Clause-Clear
// W5: join a network (open-system authentication + association), open or WPA2-PSK.
// The command sequence and the BSS_INFO / STA_REC / ROC / EDCA layouts follow itlmt7925
// (github.com/thanhnndev/ga403wm-hackintosh, kexts/itlmt7925/itlmt7925_m3.cpp: m3Run1, m3Bss, m3Edca, m3Sta,
// m3Roc, m3Tx, m3Auth, m3Assoc, m3ParseAp, m3HwPrep, m3Key; Copyright (c) 2026 thanhnndev and contributors,
// BSD-3-Clause-Clear). Tag values were checked against Linux mt76 v6.18 (mt76_connac_mcu.h: UNI_BSS_INFO_*,
// STA_REC_*, MCU_UNI_CMD_EDCA_UPDATE; mt7925/mcu.h sta_rec_sec_uni, mt7925/mcu.c mt7925_mcu_sta_key_tlv and
// mt7925_mcu_bss_sec_tlv; Copyright (C) MediaTek Inc., ISC).
// W8 (HT/VHT) follows Linux only: mt7925/mcu.c sta_ht_tlv, sta_vht_tlv, sta_phy_tlv, sta_state_v2_tlv,
// sta_rate_ctrl_tlv, bss_rlm_tlv, and mt76_connac_get_phy_mode(_v2); the caps mirror mt7925/init.c.
// 0.9.0 (W1): the one-shot joinStage / authAssoc became a join machine driven from the tick (joinStart,
// joinService: ROC, auth, assoc, 4-way handshake, up) and a connection manager (cmService) that picks the
// wanted network (ops table v2 / user client) or an allow-listed open one from the BSS cache. The RX path
// never issues firmware commands; everything here runs on the tick or the bring-up thread.

#include "WTLWireless.hpp"
#include "MtkCrypto.h"
#include <pexpert/pexpert.h>

namespace {
constexpr uint8_t UNI_BSS_INFO_UPDATE = 0x02, UNI_STA_REC_UPDATE = 0x03, UNI_EDCA_UPDATE = 0x04, UNI_ROC = 0x27;
constexpr uint16_t BSS_IDX = 0, AP_WCID = 1, BMC_WCID = 19;   // BMC = MT792x_WTBL_RESERVED - bss idx
constexpr uint8_t RATE_IDX_OFDM6 = 18;                        // fixed-rate table: 14 + 4 (OFDM 6 Mb/s)
constexpr uint32_t WTBL_UPDATE = 0x820d4380, WTBL_ITCR = 0x820d43b0, WTBL_ITDR0 = 0x820d43b8, WTBL_ITDR1 = 0x820d43bc;
constexpr uint16_t STA_REC_KEY_V3 = 0x27;                     // struct sta_rec_sec_uni
constexpr uint8_t CIPHER_NONE = 0, CIPHER_TKIP = 2, CIPHER_CCMP = 4, CIPHER_BIP_CMAC_128 = 6;   // CONNAC3_CIPHER_*
constexpr uint8_t SEC_MODE_OPEN = 0, SEC_MODE_WPA2_PSK = 7;            // mt7925.h MODE_*
constexpr uint32_t JOIN_PHASE_TICKS = 150, JOIN_SAE_PHASE_TICKS = 300, JOIN_ROC_TICKS = 1000, JOIN_HANDSHAKE_TICKS = 10000;
constexpr int JOIN_TRIES = 4;
constexpr uint32_t CM_PERIOD_TICKS = 100, CM_IDLE_RESCAN_TICKS = 15000, CM_WANT_RESCAN_TICKS = 5000,
                   CM_WANT_RESCAN_SLOW_TICKS = 15000, CM_WANT_FALLBACK_TICKS = 30000, CM_USER_SCAN_GRACE_TICKS = 10000,
                   CM_BOOT_GRACE_TICKS = 20000, CM_ONFALLBACK_RESCAN_TICKS = 30000, CM_BACKOFF_MAX_TICKS = 60000;
constexpr uint16_t REASON_LEAVING = 3;

// printable copy of an SSID for properties and log lines
void safeSsid(const char *in, uint8_t len, char out[33]) {
    int n = len > 32 ? 32 : len;
    for (int i = 0; i < n; i++) {
        char c = in[i];
        out[i] = (c >= 0x20 && c <= 0x7e && c != ';' && c != '/') ? c : '?';
    }
    out[n] = 0;
}

inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

// Secondary channel offset (1 = SCA, 3 = SCB, 0 = none) matching IEEE 802.11 / mt7925
inline uint8_t chanSco(uint8_t ch, uint8_t bw, uint8_t htOp) {
    if (bw == 0) return 0;
    if (bw == 1) return (htOp & 3) == 1 ? 1 : (htOp & 3) == 3 ? 3 : 0;
    if (ch >= 149 && ch <= 161) return (((ch - 149) & 7) == 0) ? 1 : 3;
    if (ch >= 36 && ch <= 144) return (((ch - 36) & 7) == 0) ? 1 : 3;
    return 0;
}

// MCU message: fixed header (4 bytes for BSS_INFO, 8 for STA_REC, tlv count at offset 2) + TLVs
struct Msg {
    uint8_t b[512];
    uint16_t n;
    void init(uint16_t hdr) { bzero(b, sizeof(b)); n = hdr; }
    uint8_t *tlv(uint16_t tag, uint16_t len) {
        uint8_t *p = b + n;
        put16(p, tag);
        put16(p + 2, len);
        n += len;
        put16(b + 2, (uint16_t)(le16(b + 2) + 1));
        return p;
    }
};

const char *resultName(uint32_t r) {
    static const char *names[] = {"ok", "pending", "network not found", "security mismatch", "no ROC grant",
                                  "auth timeout", "auth rejected", "assoc timeout", "assoc rejected",
                                  "handshake timeout", "wrong key", "key install failed", "AP left", "cancelled",
                                  "RSN element mismatch"};
    return r < sizeof(names) / sizeof(names[0]) ? names[r] : "?";
}
} // namespace

// While waiting for an auth / assoc response: a management frame from the AP to us with fc byte 0 == wantFc
void WTLWireless::noteMgmt(const uint8_t *p, uint32_t len) {
    if (!wantFc || mgmtLen || len < 32 + 24) return;
    for (uint32_t off = 32; off + 24 <= len && off < 224; off++) {
        if (p[off] != wantFc) continue;
        if (memcmp(p + off + 4, mac, 6) != 0 || memcmp(p + off + 10, tgtBssid, 6) != 0) continue;
        uint32_t n = len - off;
        if (n > sizeof(mgmt)) n = sizeof(mgmt);
        memcpy(mgmt, p + off, n);
        mgmtLen = n;
        return;
    }
}

void WTLWireless::parseAp() {
    static const uint8_t r5g[8] = {12, 18, 24, 36, 48, 72, 96, 108};   // 500 kb/s units, mac80211 5 GHz indices
    apSupp = apBasic = 0;
    for (const uint8_t *ie = tgtIe, *end = tgtIe + tgtIeLen; ie + 2 <= end && ie + 2 + ie[1] <= end; ie += 2 + ie[1]) {
        if (ie[0] != 1 && ie[0] != 50) continue;
        for (int i = 0; i < ie[1]; i++)
            for (int k = 0; k < 8; k++)
                if ((ie[2 + i] & 0x7f) == r5g[k]) {
                    apSupp |= (uint8_t)(1u << k);
                    if (ie[2 + i] & 0x80) apBasic |= (uint8_t)(1u << k);
                }
    }
    apHt = apVht = false;
    uint8_t vhtWidth = 0;
    for (const uint8_t *ie = tgtIe, *end = tgtIe + tgtIeLen; ie + 2 <= end && ie + 2 + ie[1] <= end; ie += 2 + ie[1]) {
        const uint8_t *b = ie + 2;
        if (ie[0] == 45 && ie[1] >= 26) {               // HT Capabilities
            apHt = true;
            apHtCap = le16(b);
            apAmpdu = b[2];
            memcpy(apRxMcs, b + 3, 10);
        } else if (ie[0] == 61 && ie[1] >= 2) {         // HT Operation
            apHtOp = b[1];
        } else if (ie[0] == 191 && ie[1] >= 12) {       // VHT Capabilities
            apVht = true;
            apVhtCap = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
            apVhtRx = le16(b + 4);
            apVhtTx = le16(b + 8);
        } else if (ie[0] == 192 && ie[1] >= 3) {        // VHT Operation
            vhtWidth = b[0];
        }
    }
    if (tgtCh <= 14) apVht = false;
    apNss = (apRxMcs[1] || (apVht && ((apVhtRx >> 2) & 3) != 3)) ? 2 : 1;
    chBw = 0;
    chCenter = tgtCh;
    if (apHt && (apHtOp & 4) && (apHtOp & 3)) {        // 40 MHz: secondary above (1) or below (3)
        chBw = 1;
        chCenter = (apHtOp & 3) == 1 ? tgtCh + 2 : tgtCh - 2;
    }
    if (apVht && vhtWidth >= 1 && tgtCh > 14) {         // 80 MHz (160 is used as 80)
        chBw = 2;
        chCenter = tgtCh >= 149 ? 155 : (uint8_t)(36 + ((tgtCh - 36) / 16) * 16 + 6);
    }
    if (chBw > maxBw) {
        chBw = maxBw;
        chCenter = tgtCh;
        if (chBw == 1 && (apHtOp & 3)) chCenter = (apHtOp & 3) == 1 ? tgtCh + 2 : tgtCh - 2;
        else chBw = 0;
    }
}

int WTLWireless::bssInfo(bool enable) {
    Msg m;
    m.init(4);
    m.b[0] = BSS_IDX;
    uint8_t *b = m.tlv(0, 32);                  // UNI_BSS_INFO_BASIC
    b[4] = 1;                                   // active
    // band_idx: 0xff, MT7927 the band of the channel context (devBand, set in joinStart)
    b[7] = bandIdx();
    put32(b + 8, 0x10001);                      // CONNECTION_INFRA_STA
    b[12] = enable ? 0 : 1;                     // conn_state
    memcpy(b + 14, tgtBssid, 6);
    put16(b + 20, BMC_WCID);
    put16(b + 22, tgtBcnInt ? tgtBcnInt : 100);
    b[24] = 1;                                  // dtim_period
    b[25] = tgtCh > 14 ? (uint8_t)(0x01 | (htActive ? 0x10 : 0) | (vhtActive ? 0x20 : 0))     // A | AN | AC
                       : (uint8_t)(0x02 | 0x04 | (htActive ? 0x08 : 0));                      // B | G | GN
    put16(b + 26, AP_WCID);
    put16(b + 28, tgtCh > 14 ? 3 : 1);          // nonht_basic_phy: OFDM / ERP
    uint8_t *s = m.tlv(16, 8);                  // UNI_BSS_INFO_SEC (mt7925_mcu_bss_sec_tlv): mode, status, cipher
    if (secCipher == CIPHER_CCMP) { s[4] = SEC_MODE_WPA2_PSK; s[5] = 6; s[6] = CIPHER_CCMP; }
    else { s[4] = SEC_MODE_OPEN; s[5] = 1; s[6] = CIPHER_NONE; }
    uint8_t *r = m.tlv(11, 16);                 // UNI_BSS_INFO_RATE
    put16(r + 6, (1 << 6) | (1 << 8) | (1 << 10));   // OFDM basic rates 6/12/24
    r[13] = RATE_IDX_OFDM6;                     // bc_fixed_rate
    r[14] = RATE_IDX_OFDM6;                     // mc_fixed_rate
    uint8_t *q = m.tlv(15, 8);                  // UNI_BSS_INFO_QBSS
    q[4] = 1;
    uint8_t *ml = m.tlv(26, 20);                // UNI_BSS_INFO_MLD
    ml[4] = 0xff;
    ml[5] = BSS_IDX + 32;
    memcpy(ml + 6, mac, 6);
    ml[12] = 0xff;
    ml[13] = 0xff;
    uint8_t *f = m.tlv(23, 20);                 // UNI_BSS_INFO_IFS_TIME
    f[4] = 1;
    put16(f + 8, 9);
    if (enable) {
        uint8_t *rl = m.tlv(2, 16);             // UNI_BSS_INFO_RLM (mt7925_mcu_bss_rlm_tlv)
        uint8_t bw = htActive ? chBw : 0, center = bw ? chCenter : tgtCh;
        rl[4] = tgtCh;
        rl[5] = center;
        rl[7] = bw;
        rl[8] = rl[9] = htActive ? 2 : 1;      // tx / rx streams (antenna mask 0x3)
        rl[10] = bw ? 4 : 0;                    // ht_op_info: 40 MHz allowed
        rl[11] = chanSco(tgtCh, bw, apHtOp);    // sco: SCA (1) / SCB (3) / none (0)
        rl[12] = tgtCh > 14 ? 2 : 1;
    }
    int rc = uniCmd(UNI_BSS_INFO_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
    edca();
    return rc;
}

// EDCA_UPDATE (mt7925_mcu_set_tx): station defaults, overridden by the AP's WMM parameter element
int WTLWireless::edca() {
    uint8_t aifs[4] = {2, 2, 3, 7}, ecwMin[4] = {2, 3, 4, 4}, ecwMax[4] = {3, 4, 10, 10};
    uint16_t txop[4] = {47, 94, 0, 0};
    static const uint8_t aciToAc[4] = {2, 3, 1, 0};
    for (const uint8_t *e = tgtIe, *end = tgtIe + tgtIeLen; e + 2 <= end && e + 2 + e[1] <= end; e += 2 + e[1]) {
        if (e[0] != 0xdd || e[1] < 24 || e[2] != 0x00 || e[3] != 0x50 || e[4] != 0xf2 || e[5] != 2 || e[6] != 1) continue;
        const uint8_t *r = e + 10;
        for (int i = 0; i < 4; i++, r += 4) {
            uint8_t ac = aciToAc[(r[0] >> 5) & 3];
            aifs[ac] = (r[0] & 0xf) < 2 ? 2 : (r[0] & 0xf);
            ecwMin[ac] = (r[1] & 0xf) ? (r[1] & 0xf) : 5;
            ecwMax[ac] = (r[1] >> 4) ? (r[1] >> 4) : 10;
            txop[ac] = le16(r + 2);
        }
        break;
    }
    uint8_t req[4 + 4 * 12] = {};
    req[0] = BSS_IDX;
    for (int ac = 0; ac < 4; ac++) {
        uint8_t *t = req + 4 + ac * 12;
        put16(t, 0);
        put16(t + 2, 12);
        t[4] = (uint8_t)ac;
        t[5] = 0xf;
        t[6] = ecwMin[ac];
        t[7] = ecwMax[ac];
        put16(t + 8, txop[ac]);
        t[10] = aifs[ac];
    }
    return uniCmd(UNI_EDCA_UPDATE, req, sizeof(req), false, nullptr, 0, nullptr);
}

// STA_REC_UPDATE for the AP; state 0 none, 2 associated. conn_state is PORT_SECURE from the first record on,
// as Linux (mt76_connac_mcu_sta_cmd, enable) and itlmt7925 send it: the data port is gated on the host.
int WTLWireless::staRec(uint8_t state, bool newly, uint16_t aidArg) {
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = AP_WCID & 0xff;
    m.b[4] = 1;                                 // is_tlv_append
    m.b[6] = AP_WCID >> 8;
    uint8_t *b = m.tlv(0, 20);                  // STA_REC_BASIC
    put32(b + 4, 0x10002);                      // CONNECTION_INFRA_AP
    b[8] = 2;                                   // CONN_STATE_PORT_SECURE
    b[9] = 1;                                   // qos
    put16(b + 10, aidArg);
    memcpy(b + 12, tgtBssid, 6);
    put16(b + 18, newly ? 3 : 1);               // EXTRA_INFO_VER | NEW
    bool ht = state && htActive, vht = state && vhtActive;
    uint8_t *p = m.tlv(0x15, 12);               // STA_REC_PHY
    put16(p + 4, apBasic);
    p[6] = (uint8_t)((1u << 3) | (ht ? 1u << 4 : 0) | (vht ? 1u << 5 : 0));   // PHY_TYPE_BIT_OFDM | HT | VHT
    if (ht) {
        uint8_t af = apAmpdu & 3, mm = (apAmpdu >> 2) & 7;
        if (vht && ((apVhtCap >> 23) & 7) > af) af = (apVhtCap >> 23) & 7;
        p[7] = (uint8_t)((af & 3) | (mm << 2)); // ampdu: factor | density
        p[10] = af;                             // max_ampdu_len
    }
    // Linux mt7925_mcu_sta_cmd order: BASIC, PHY, HT, VHT, ..., RA, STATE, MLD, HDR_TRANS
    if (ht) {
        uint8_t *h = m.tlv(9, 8);               // STA_REC_HT: the AP's HT capability info, limited to ours
        put16(h + 4, (uint16_t)(apHtCap & (0x0001 | (chBw ? 0x0002 : 0) | 0x000c | 0x0020 | (chBw ? 0x0040 : 0) |
                                           0x0080 | 0x0300)));
    }
    if (vht) {
        uint8_t *v = m.tlv(10, 16);             // STA_REC_VHT
        put32(v + 4, apVhtCap & (0x3 | 0x10 | 0x20 | 0x80 | 0x700 | (7u << 23)));
        put16(v + 8, (uint16_t)(apVhtRx | 0xfff0));       // streams 3-8 not supported
        put16(v + 10, (uint16_t)(apVhtTx | 0xfff0));
    }
    uint8_t *ra = m.tlv(1, 16);                 // STA_REC_RA
    put16(ra + 4, (uint16_t)(apSupp << 6));     // RA_LEGACY_OFDM
    if (ht) { ra[6] = apRxMcs[0]; ra[7] = apNss > 1 ? apRxMcs[1] : 0; }   // HT MCS the AP can receive
    uint8_t *st = m.tlv(7, 16);                 // STA_REC_STATE (v2)
    st[4] = state;
    if (vht) st[12] = (uint8_t)(chBw | (apNss << 4));                      // vht_opmode: bandwidth | rx_nss
    if (state) {
        uint8_t *ml = m.tlv(0x20, 28);          // STA_REC_MLD
        memcpy(ml + 4, tgtBssid, 6);
        put16(ml + 10, AP_WCID);
        put16(ml + 14, AP_WCID);
        ml[16] = 1;
        put16(ml + 20, AP_WCID);
        ml[22] = BSS_IDX;
    }
    uint8_t *h = m.tlv(0x2b, 8);                // STA_REC_HDR_TRANS: from_ds 0, to_ds 1, no RX header translation
    h[5] = 1;
    h[6] = 1;
    return uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
}

// The disable form of the station record (mt76_connac_mcu_sta_basic_tlv with enable = false): conn_state
// DISCONNECT, extra info VER only. Sent when we leave or lose the AP, before the next joinStart adds a new record.
int WTLWireless::staRemove() {
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = AP_WCID & 0xff;
    m.b[4] = 1;
    m.b[6] = AP_WCID >> 8;
    uint8_t *b = m.tlv(0, 20);                  // STA_REC_BASIC
    put32(b + 4, 0x10002);
    b[8] = 0;                                   // CONN_STATE_DISCONNECT
    b[9] = 1;
    put16(b + 10, 0);
    memcpy(b + 12, tgtBssid, 6);
    put16(b + 18, 1);                           // EXTRA_INFO_VER
    return uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
}

// STA_REC_BA (mt7925_mcu_sta_ba): tid, ba_type (1 originator, 2 recipient), amsdu, ba_en = enable << tid,
// ssn, winsize
int WTLWireless::staBa(uint8_t tid, uint16_t ssn, uint16_t win, bool tx, bool enable) {
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = AP_WCID & 0xff;
    m.b[4] = 1;
    m.b[6] = AP_WCID >> 8;
    uint8_t *t = m.tlv(6, 16);
    t[4] = tid;
    t[5] = tx ? 1 : 2;
    t[6] = 0;
    t[7] = enable ? (uint8_t)(1u << tid) : 0;
    put16(t + 8, ssn);
    put16(t + 10, win);
    return uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
}

// STA_REC_KEY_V3 (struct sta_rec_sec_uni, mt7925_mcu_sta_key_tlv): the pairwise key on the AP's record
// (WCID 1, muar_idx 0), the group key on the broadcast record (WCID 19, muar_idx 0xe, as Linux installs it on
// the interface's own WCID). 16 bytes = CCMP, 32 bytes = TKIP with the two MIC halves swapped for a station.
int WTLWireless::staKey(bool pairwise, uint8_t keyId, const uint8_t *key, uint8_t keyLen, bool add) {
    if (keyLen != 16 && keyLen != 32) return -1;
    uint16_t wcid = pairwise ? AP_WCID : BMC_WCID;
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = wcid & 0xff;
    m.b[4] = 1;                                 // is_tlv_append
    m.b[5] = pairwise ? 0 : 0x0e;               // muar_idx: omac 0 for a station, 0xe for the broadcast record
    m.b[6] = wcid >> 8;
    uint8_t *k = m.tlv(STA_REC_KEY_V3, 68);
    k[4] = add ? 1 : 0;                         // add
    k[5] = pairwise ? 1 : 0;                    // tx_key
    k[6] = pairwise ? 1 : 0;                    // key_type
    k[7] = 0;                                   // is_authenticator
    memcpy(k + 8, tgtBssid, 6);                 // peer_addr
    k[14] = BSS_IDX;
    k[15] = keyLen == 32 ? CIPHER_TKIP : CIPHER_CCMP;
    k[16] = keyId;
    k[17] = keyLen;
    k[18] = (uint8_t)wcid;
    k[19] = 1;                                  // mgmt_prot
    if (add) {
        memcpy(k + 20, key, keyLen);
        if (keyLen == 32) {                     // Rx/Tx MIC keys are swapped (mt7925_mcu_sta_key_tlv)
            memcpy(k + 20 + 16, key + 24, 8);
            memcpy(k + 20 + 24, key + 16, 8);
        }
    }                                           // key_rsc stays zero, as in Linux
    int rc = uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
    mtk_zero(m.b, sizeof(m.b));
    return rc;
}

// MT7925 STA_REC_KEY_V3 BIP-CMAC-128 batch update (mt7925_mcu_sta_key_tlv):
// installs the 16-byte IGTK paired with the 16-byte CCMP GTK (32 bytes total, key_id = GTK's key index) on BMC_WCID.
int WTLWireless::staBipKey(uint8_t gtkKeyId, const uint8_t gtk[16], const uint8_t igtk[16], bool add) {
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = BMC_WCID & 0xff;
    m.b[4] = 1;                                 // is_tlv_append
    m.b[5] = 0x0e;                              // muar_idx for broadcast record
    m.b[6] = BMC_WCID >> 8;
    uint8_t *k = m.tlv(STA_REC_KEY_V3, 68);
    k[4] = add ? 1 : 0;                         // add
    k[5] = 0;                                   // tx_key
    k[6] = 0;                                   // key_type (group)
    k[7] = 0;                                   // is_authenticator
    memcpy(k + 8, tgtBssid, 6);                 // peer_addr
    k[14] = BSS_IDX;
    k[15] = CIPHER_BIP_CMAC_128;                // CONNAC3_CIPHER_BIP_CMAC_128 = 6
    k[16] = gtkKeyId;                           // paired CCMP GTK key index
    k[17] = 32;                                 // 16B CCMP GTK + 16B BIP-CMAC-128 IGTK
    k[18] = (uint8_t)BMC_WCID;
    k[19] = 1;                                  // mgmt_prot
    if (add) {
        memcpy(k + 20, gtk, 16);
        memcpy(k + 36, igtk, 16);
    }
    int rc = uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
    mtk_zero(m.b, sizeof(m.b));
    return rc;
}

int WTLWireless::roc(bool acquire) {
    uint8_t req[4 + 24] = {};
    uint8_t *t = req + 4;
    if (acquire) {
        rocGrant = false;
        rocStatus = 0xff;
        rocTok++;
        uint8_t bw = (joinHtPass && apHt) ? chBw : 0;
        uint8_t center = bw ? chCenter : tgtCh;
        uint8_t sco = chanSco(tgtCh, bw, apHtOp);
        // UNI_ROC_ACQUIRE uses FW ENUM_CHANNEL_WIDTH_T: 0 = 20/40 MHz, 1 = 80 MHz
        uint8_t rocCw = (bw == 2) ? 1u : 0u;
        put16(t, 0);                            // UNI_ROC_ACQUIRE
        put16(t + 2, 24);
        t[4] = BSS_IDX;
        t[5] = rocTok;
        t[6] = tgtCh;
        t[7] = sco;
        t[8] = tgtCh > 14 ? 2 : 1;
        t[9] = rocCw;
        t[10] = center;
        t[12] = rocCw;
        t[13] = center;
        t[15] = 0;                              // reqtype JOIN
        put32(t + 16, 5000);
        t[20] = 0xff;
        return uniCmd(UNI_ROC, req, sizeof(req), false, nullptr, 0, nullptr);
    }
    put16(t, 1);                                // UNI_ROC_ABORT
    put16(t + 2, 12);
    t[4] = BSS_IDX;
    t[5] = rocTok;
    t[6] = 0xff;
    return uniCmd(UNI_ROC, req, 4 + 12, false, nullptr, 0, nullptr);
}

// Fixed-rate table (idx 14..25: CCK 1/2/5.5/11, OFDM 6..54) and WTBL admission counters (m3HwPrep)
void WTLWireless::hwPrep() {
    static const uint16_t rates[12] = {0, 1, 2, 3, (1 << 6) | 11, (1 << 6) | 15, (1 << 6) | 10, (1 << 6) | 14,
                                       (1 << 6) | 9, (1 << 6) | 13, (1 << 6) | 8, (1 << 6) | 12};
    for (int i = 0; i < 12; i++) {
        wr(WTBL_ITDR0, rates[i]);
        wr(WTBL_ITDR1, 1u << 6);
        wr(WTBL_ITCR, (1u << 16) | (1u << 31) | (uint32_t)(14 + i));
    }
    static const uint16_t wcids[2] = {BMC_WCID, AP_WCID};
    for (int i = 0; i < 2; i++) {
        rmw(WTBL_UPDATE, 0xfff | (1u << 14), wcids[i] | (1u << 14));
        pollMsec(WTBL_UPDATE, 1u << 31, 0, 50, 1);
    }
}

// Association request body: capability (ESS | short slot, Privacy for WPA2), listen interval 10, SSID, rates,
// the RSN element for a WPA2-PSK target (after the rates, before HT Capabilities: 802.11 element order), and with
// ht the HT and VHT capabilities of the MT7925 (mt7925/init.c, 2 streams, no beamforming, no A-MSDU above
// 3839 bytes) plus the WMM information element.
uint8_t *WTLWireless::assocIes(uint8_t *p, bool ht) {
    uint16_t cap = tgtCh > 14 ? 0x0401 : 0x0421;
    if (tgtRsn) cap |= 0x0010;                  // Privacy
    put16(p, cap); p += 2;
    put16(p, 10); p += 2;
    uint8_t sl = tgtSsidLen;
    *p++ = 0; *p++ = sl; memcpy(p, tgtSsid, sl); p += sl;
    static const uint8_t rates5[8] = {0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
    static const uint8_t rates2[8] = {0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24};
    static const uint8_t ext2[4] = {0x30, 0x48, 0x60, 0x6c};
    *p++ = 1; *p++ = 8; memcpy(p, tgtCh > 14 ? rates5 : rates2, 8); p += 8;
    if (tgtCh <= 14) { *p++ = 50; *p++ = 4; memcpy(p, ext2, 4); p += 4; }
    if (tgtRsn) {
        if (tgtSae)         p += mtk_rsn_ie_sae(p, tgtGroup);
        else if (tgtPsk256) p += mtk_rsn_ie_psk256(p, tgtGroup);
        else                p += tgtUsePmf26 ? mtk_rsn_ie_psk_pmf(p, tgtGroup) : mtk_rsn_ie_psk(p, tgtGroup);
        if (tgtH2e)         p += mtk_rsnxe_h2e(p);   // RSNXE right after RSN IE (matches ForbiddenItlwm & MtkSec)
    }
    static const uint8_t appleDevIe[9] = {0xdd, 0x07, 0x00, 0x17, 0xf2, 0x0a, 0x00, 0x01, 0x04};
    if (!ht) {
        if (feMode == MTK_FE_NATIVE) { memcpy(p, appleDevIe, sizeof(appleDevIe)); p += sizeof(appleDevIe); }
        return p;
    }
    *p++ = 45; *p++ = 26;                       // HT Capabilities
    uint8_t *h = p;
    bzero(h, 26);
    put16(h, 0x0001 | 0x0002 | 0x000c | 0x0020 | 0x0040 | 0x0100);  // LDPC, 20/40, SM PS off, SGI20/40, RX STBC 1
    h[2] = 0x03;                                // A-MPDU: 64 KB, no density restriction
    h[3] = 0xff; h[4] = 0xff;                   // RX MCS 0-15
    h[15] = 0x01;                               // TX MCS set defined
    p += 26;
    if (apVht) {
        *p++ = 191; *p++ = 12;                  // VHT Capabilities
        put32(p, 0x10 | 0x20 | 0x80 | 0x100 | (7u << 23));                // RXLDPC, SGI80, TX STBC, RX STBC 1, A-MPDU 1 MB
        put16(p + 4, 0xfffa);                   // RX MCS 0-9, 2 streams
        put16(p + 6, 0);
        put16(p + 8, 0xfffa);                   // TX MCS 0-9, 2 streams
        put16(p + 10, 0);
        p += 12;
    }
    static const uint8_t wmm[9] = {0xdd, 0x07, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00};   // WMM information
    memcpy(p, wmm, 9);
    p += 9;
    if (feMode == MTK_FE_NATIVE) {
        // Apple Device IE (WCLWnmAgent::addAppleDeviceIE): required by iOS SoftAP in hidden Instant Hotspot mode
        memcpy(p, appleDevIe, sizeof(appleDevIe));
        p += sizeof(appleDevIe);
    }
    return p;
}

// ---------------------------------------------------------------- join machine (tick)

void WTLWireless::mgmtHeader(uint8_t *f, uint8_t fc0) {
    bzero(f, 24);
    f[0] = fc0;
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
}

// Open-system authentication (alg 0, seq 1) or WPA3-SAE Commit/Confirm (alg 3, body in saeTxBody).
// The response is caught by noteMgmt (wantFc 0xb0).
void WTLWireless::sendAuth() {
    uint8_t f[24 + MTK_SAE_MAX_BODY];
    mgmtHeader(f, 0xb0);
    uint32_t flen = 30;
    if (tgtSae && saeTxLen >= 6 && saeTxLen <= MTK_SAE_MAX_BODY) {
        memcpy(f + 24, saeTxBody, saeTxLen);
        flen = 24u + saeTxLen;
    } else {
        put16(f + 24, 0); put16(f + 26, 1); put16(f + 28, 0);
    }
    mgmtLen = 0;
    wantFc = 0xb0;
    if (txMgmt(f, flen, 11)) authTx++;
    joinTries++;
    joinPhaseEnd = ticks + (tgtSae ? JOIN_SAE_PHASE_TICKS : JOIN_PHASE_TICKS);
}

// Association request (HT/VHT + WMM on the first pass when the AP offers HT, legacy on the second)
void WTLWireless::sendAssoc() {
    uint8_t f[320];
    mgmtHeader(f, 0x00);
    uint8_t *p = assocIes(f + 24, joinHtPass);
    mgmtLen = 0;
    wantFc = 0x10;
    if (txMgmt(f, (uint32_t)(p - f), 0)) assocTx++;
    joinTries++;
    joinPhaseEnd = ticks + JOIN_PHASE_TICKS;
}

// Start joining the cached BSS idx: copy it into tgt*, prepare the firmware records, ask for the channel
bool WTLWireless::joinStart(int idx) {
    if (idx < 0 || idx >= nBss || fwDead || joinState != 0) return false;
    const MtkBss &b = bss[idx];
    memcpy(tgtBssid, b.bssid, 6);
    tgtCh = b.ch;
    tgtCap = b.cap;
    tgtBcnInt = b.bcnInt;
    tgtRssi = b.rssi;
    tgtSsidLen = b.ssidLen;
    memcpy(tgtSsid, b.ssid, sizeof(tgtSsid));
    tgtIeLen = b.ieLen > sizeof(tgtIe) ? (uint32_t)sizeof(tgtIe) : b.ieLen;
    memcpy(tgtIe, b.ie, tgtIeLen);
    tgtRsn = b.sec == MTK_SEC_RSN;
    tgtGroup = b.group;
    tgtSae = tgtRsn && wantHasPass && (b.akm & MTK_AKM_SAE) &&
             (wantAkmHint == MTK_AKM_SAE || !(b.akm & MTK_AKM_PSK) || (b.flags & MTK_BSS_MFPR));
    tgtH2e = tgtSae && ((b.rsnxe & 0x20) != 0);
    tgtPsk256 = tgtRsn && !tgtSae && (b.akm & MTK_AKM_PSK256) &&
                (wantAkmHint == MTK_AKM_PSK256 || !(b.akm & MTK_AKM_PSK));
    uint32_t pmf26 = 1;
    PE_parse_boot_argn("mtkpmf26", &pmf26, sizeof(pmf26));
    tgtUsePmf26 = tgtRsn && !tgtSae && !tgtPsk256 && pmf26 != 0 && (b.flags & MTK_BSS_MFPC) && (b.akm & MTK_AKM_SAE);
    mtk_sae_clear(&sae);
    mtk_zero(saePmk, sizeof(saePmk));
    mtk_zero(saeTxBody, sizeof(saeTxBody));
    saeTxLen = 0;
    saeLastRc = 0;
    if (tgtSae) {
        if (mtk_sae_start(&sae, wantPass, wantPassLen, (const uint8_t *)tgtSsid, tgtSsidLen, mac, tgtBssid,
                          tgtH2e ? 1 : 0, &WTLWireless::secRandom, this) != 0) {
            setProperty("MtkW5Sae", "start_failed");
            return false;
        }
        saeTxLen = (uint16_t)mtk_sae_build_commit(&sae, saeTxBody, sizeof(saeTxBody));
        if (!saeTxLen) { mtk_sae_clear(&sae); return false; }
        char sp[96];
        snprintf(sp, sizeof(sp), "h2e=%u st=%d rxst=%u rc=0 c=%u cf=%u tok=%u",
                 tgtH2e ? 1u : 0u, sae.state, sae.last_rx_status, sae.commits_built, sae.confirms_built, sae.tokens_seen);
        setProperty("MtkW5Sae", sp);
    } else if (tgtRsn && wantHasPass && !wantHasPmk) {
        mtk_wpa_pmk(wantPass, wantPassLen, (const uint8_t *)tgtSsid, tgtSsidLen, saePmk);
    }
    tgtRsnIeLen = 0;
    const uint8_t *rsnxeIe = nullptr;
    uint16_t rsnxeLen = 0;
    for (const uint8_t *ie = tgtIe, *end = tgtIe + tgtIeLen; ie + 2 <= end && ie + 2 + ie[1] <= end; ie += 2 + ie[1]) {
        if (ie[0] == 48 && !tgtRsnIeLen && (uint32_t)ie[1] + 2 <= sizeof(tgtRsnIe)) {
            tgtRsnIeLen = (uint16_t)(ie[1] + 2);
            memcpy(tgtRsnIe, ie, tgtRsnIeLen);
        } else if (ie[0] == 244 && !rsnxeIe) {
            rsnxeIe = ie;
            rsnxeLen = (uint16_t)(ie[1] + 2);
        }
    }
    {
        static const char hex[] = "0123456789abcdef";
        char rsnHex[128];
        size_t pos = 0;
        uint16_t showLen = tgtRsnIeLen > 48 ? 48 : tgtRsnIeLen;
        for (uint16_t i = 0; i < showLen && pos + 2 < sizeof(rsnHex); i++) {
            rsnHex[pos++] = hex[tgtRsnIe[i] >> 4];
            rsnHex[pos++] = hex[tgtRsnIe[i] & 0xf];
        }
        rsnHex[pos] = 0;
        char rsnProp[180];
        snprintf(rsnProp, sizeof(rsnProp), "len=%u akm=0x%x fl=0x%x pmf26=%u %s",
                 tgtRsnIeLen, b.akm, b.flags, tgtUsePmf26 ? 1u : 0u, tgtRsnIeLen ? rsnHex : "none");
        setProperty("MtkW5TargetRsn", rsnProp);

        char xeHex[64];
        if (rsnxeIe && rsnxeLen) {
            size_t xp = 0;
            uint16_t xShow = rsnxeLen > 24 ? 24 : rsnxeLen;
            for (uint16_t i = 0; i < xShow && xp + 2 < sizeof(xeHex); i++) {
                xeHex[xp++] = hex[rsnxeIe[i] >> 4];
                xeHex[xp++] = hex[rsnxeIe[i] & 0xf];
            }
            xeHex[xp] = 0;
        } else {
            strlcpy(xeHex, "none", sizeof(xeHex));
        }
        setProperty("MtkW5TargetRsnxe", xeHex);
    }
    secCipher = CIPHER_NONE;                     // the association runs with the open values; the keys change it
    tgtFound = true;
    memcpy(cmLastBssid, tgtBssid, 6);
    htActive = vhtActive = false;
    aid = 0;
    wantFc = 0;
    mgmtLen = 0;
    parseAp();
    hwPrep();
    if (chip->quirks & MTK_Q_BAND_IDX) {        // mt7927_reconfig_band on every channel context assign: DEV_INFO off, new band, on
        devInfo(false);
        devBand = tgtCh > 14 ? 1 : 0;
        devInfo(true);
    }
    joinHtPass = htOn && apHt;
    setNum("MtkW5ApRates", (uint32_t)apSupp << 8 | apBasic);
    setNum("MtkW5BssAdd", (uint32_t)bssInfo(false));
    setNum("MtkW5StaNone", (uint32_t)staRec(0, true, 0));
    setNum("MtkW5Roc", (uint32_t)roc(true));
    rocHeld = true;
    joinTries = 0;
    joinState = 1;
    joinDeadline = ticks + JOIN_ROC_TICKS;
    joins++;
    char shown[33];
    safeSsid(tgtSsid, tgtSsidLen, shown);
    setProperty("MtkTargetSsid", shown);
    char t[96];
    snprintf(t, sizeof(t), "W5 joining %s (ch %u, %s, rssi %d)", shown, tgtCh,
             tgtSae ? (tgtH2e ? "wpa3-sae-h2e" : "wpa3-sae") : tgtPsk256 ? "wpa2-sha256" : tgtRsn ? "wpa2" : "open", tgtRssi);
    step(t);
    return true;
}

// One step of the join per tick. Every state has a deadline; auth and assoc resend up to JOIN_TRIES times.
void WTLWireless::joinService() {
    switch (joinState) {
    case 1:                                     // waiting for the channel (ROC grant event 0x27)
        if (rocGrant) {
            if (rocStatus != 0) { joinFail(MTK_JOIN_ROC); return; }
            joinState = 2;
            joinTries = 0;
            sendAuth();
            return;
        }
        if ((int32_t)(ticks - joinDeadline) >= 0) joinFail(MTK_JOIN_ROC);
        return;
    case 2: {                                   // authentication (Open or WPA3-SAE Commit/Confirm)
        if (mgmtLen) {
            uint8_t rx[512];
            uint32_t rxLen = mgmtLen > sizeof(rx) ? (uint32_t)sizeof(rx) : mgmtLen;
            memcpy(rx, mgmt, rxLen);
            mgmtLen = 0;
            uint16_t alg = rxLen >= 26 ? le16(rx + 24) : 0;
            uint16_t seq = rxLen >= 28 ? le16(rx + 26) : 0;
            uint16_t st  = rxLen >= 30 ? le16(rx + 28) : 0;
            setNum("MtkW5AuthResp", (uint32_t)alg << 16 | (uint32_t)seq << 8 | st);
            if (!tgtSae) {
                wantFc = 0;
                if (alg == 0 && seq == 2 && st == 0) { joinState = 3; joinTries = 0; sendAssoc(); }
                else joinFail(MTK_JOIN_AUTH_REJECT);
                return;
            }
            uint8_t reply[MTK_SAE_MAX_BODY];
            size_t replyLen = 0;
            int rc = rxLen >= 30 ? mtk_sae_rx_auth(&sae, rx + 24, rxLen - 24, reply, sizeof(reply), &replyLen)
                                 : MTK_SAE_ERR_BAD_FRAME;
            saeLastRc = rc;
            {
                char sp[96];
                snprintf(sp, sizeof(sp), "h2e=%u st=%d rxst=%u rc=%d c=%u cf=%u tok=%u",
                         tgtH2e ? 1u : 0u, sae.state, sae.last_rx_status, rc, sae.commits_built, sae.confirms_built, sae.tokens_seen);
                setProperty("MtkW5Sae", sp);
            }
            if (rc == MTK_SAE_DROP) {
                return;
            } else if (rc == MTK_SAE_RESEND_COMMIT || rc == MTK_SAE_SEND_CONFIRM) {
                memcpy(saeTxBody, reply, replyLen);
                saeTxLen = (uint16_t)replyLen;
                mtk_zero(reply, sizeof(reply));
                joinTries = 0;
                sendAuth();
                return;
            } else if (rc == MTK_SAE_OK_DONE) {
                wantFc = 0;
                memcpy(saePmk, sae.pmk, 32);
                joinState = 3;
                joinTries = 0;
                sendAssoc();
                return;
            }
            wantFc = 0;
            joinFail(rc == MTK_SAE_ERR_CONFIRM ? MTK_JOIN_WRONG_KEY : MTK_JOIN_AUTH_REJECT);
            return;
        }
        if ((int32_t)(ticks - joinPhaseEnd) >= 0) {
            if (joinTries < JOIN_TRIES) {
                if (tgtSae && sae.state == MTK_SAE_CONFIRMED)
                    saeTxLen = (uint16_t)mtk_sae_build_confirm(&sae, saeTxBody, sizeof(saeTxBody));
                sendAuth();
            } else {
                joinFail(MTK_JOIN_AUTH_TIMEOUT);
            }
        }
        return;
    }
    case 3: {                                   // association
        if (mgmtLen) {
            uint16_t st = le16(mgmt + 26), a = (uint16_t)(le16(mgmt + 28) & 0x3fff);
            mgmtLen = 0;
            wantFc = 0;
            if (joinHtPass) setNum("MtkW8AssocHtStatus", st);
            setNum("MtkW5AssocStatus", st);
            if (st) {
                if (joinHtPass) { joinHtPass = false; joinTries = 0; sendAssoc(); return; }   // legacy retry
                joinFail(MTK_JOIN_ASSOC_REJECT);
                return;
            }
            aid = a;
            htActive = joinHtPass;
            vhtActive = joinHtPass && apVht;
            setNum("MtkW5Aid", aid);
            setNum("MtkW5AuthTx", authTx);
            setNum("MtkW5AssocTx", assocTx);
            {
                static const char *bwName[3] = {"20", "40", "80"};
                char mode[64];
                snprintf(mode, sizeof(mode), "%s, %u MHz, %u stream%s", vhtActive ? "VHT" : htActive ? "HT" : "legacy 11a/g",
                         htActive ? (chBw == 2 ? 80 : chBw == 1 ? 40 : 20) : 20, htActive ? apNss : 1, htActive && apNss > 1 ? "s" : "");
                setProperty("MtkW8Mode", mode);
                char ap[96];
                snprintf(ap, sizeof(ap), "ht %d cap %04x ampdu %02x mcs %02x%02x op %02x vht %d cap %08x rx %04x tx %04x bw %s ctr %u",
                         apHt, apHtCap, apAmpdu, apRxMcs[0], apRxMcs[1], apHtOp, apVht, apVhtCap, apVhtRx, apVhtTx, bwName[chBw], chCenter);
                setProperty("MtkW8Ap", ap);
            }
            setNum("MtkW5BssUp", (uint32_t)bssInfo(true));
            setNum("MtkW5StaAssoc", (uint32_t)staRec(2, false, aid));
            if (!tgtRsn) { roc(false); rocHeld = false; }   // WPA2: joinUp releases it (mt76 fddc43d)
            linkUp = true;
            joinedOnce = true;
            lastTxTick = ticks;
            if (tgtRsn) {
                secStart();
                joinState = 4;
                joinDeadline = ticks + JOIN_HANDSHAKE_TICKS;
                step("W5 associated, 4-way handshake");
            } else {
                joinUp();
            }
            return;
        }
        if ((int32_t)(ticks - joinPhaseEnd) >= 0) {
            if (joinTries < JOIN_TRIES) sendAssoc();
            else if (joinHtPass) { joinHtPass = false; joinTries = 0; sendAssoc(); }   // no answer to the HT request: legacy, as 0.8.0
            else joinFail(MTK_JOIN_ASSOC_TIMEOUT);
        }
        return;
    }
    case 4:                                     // 4-way handshake: secService drives it, this is the deadline
        if ((int32_t)(ticks - joinDeadline) >= 0) joinFail(supp.m2 ? MTK_JOIN_WRONG_KEY : MTK_JOIN_HANDSHAKE_TIMEOUT);
        return;
    default:
        return;
    }
}

// The port is open: tell the front end and the manager
void WTLWireless::joinUp() {
    // held across the 4-way handshake: releasing it right after association made the chip miss message 3
    if (rocHeld) { roc(false); rocHeld = false; }
    portOpen = true;
    joinState = 5;
    linkUpAt = ticks;
    lastResult = MTK_JOIN_OK;
    rejoinPending = false;
    cmResult(MTK_JOIN_OK);
    reportLink();
    char shown[33], s[96];
    safeSsid(tgtSsid, tgtSsidLen, shown);
    snprintf(s, sizeof(s), "W5 pass: associated to %s (ch %u, aid %u, %s)", shown, tgtCh, aid,
             tgtSae ? "wpa3-sae, keys installed" : tgtRsn ? "wpa2, keys installed" : "open");
    step(s);
}

void WTLWireless::joinFail(uint32_t result) {
    joinTeardown(linkUp ? REASON_LEAVING : 0);
    if (result == MTK_JOIN_AUTH_TIMEOUT || result == MTK_JOIN_ASSOC_TIMEOUT) {
        // Evict unreachable BSSID immediately (e.g. hotspot switched band/channel) so retries pick the live BSS
        for (int i = 0; i < nBss; i++) {
            if (!memcmp(bss[i].bssid, tgtBssid, 6)) {
                if (i != nBss - 1) bss[i] = bss[nBss - 1];
                nBss--;
                break;
            }
        }
    }
    lastResult = result;
    joinFailures++;
    cmResult(result);
    char s[80];
    snprintf(s, sizeof(s), "W5 fail: %s (%u)", resultName(result), result);
    step(s);
}

// Leave the AP: deauthenticate when asked (reason != 0 and still associated), forget keys and sessions, remove
// the firmware records (best effort), back to idle. Never called from the RX path (the tick does it).
void WTLWireless::joinTeardown(uint16_t reason) {
    uint8_t prev = joinState;
    if (reason && linkUp) {
        uint8_t f[26];
        mgmtHeader(f, 0xc0);
        put16(f + 24, reason);
        txMgmt(f, 26, 12, 0x10, 0, pmfActive());
    }
    bool hadPtk = ptkInstalled, hadGtk = supp.gtk_installed != 0;
    uint8_t oldGtkId = gtkId;
    uint8_t oldGtkLen = (supp.gtk_len == 32) ? 32 : 16;
    // state first: the firmware commands below poll the RX ring, and a second deauth seen there must not re-arm
    linkUp = false;
    portOpen = false;
    joinState = 0;
    secReset();
    for (uint8_t t = 0; t < 8; t++) rxBaStop(t);
    freePkts(amsduHead);
    amsduHead = amsduTail = nullptr;
    txBaState = 0;
    baQHead = baQTail = 0;
    if (rocHeld) { roc(false); rocHeld = false; }
    wantFc = 0;
    mgmtLen = 0;
    secCipher = CIPHER_NONE;
    if (prev) {
        if (hadPtk) staKey(true, 0, nullptr, 16, false);
        if (hadGtk) staKey(false, oldGtkId, nullptr, oldGtkLen, false);
        staRemove();                            // joinStart added the record, whatever state the join reached
        bssInfo(false);
    }
    deauthPending = false;
    reportLink();
}

// ---------------------------------------------------------------- connection manager (tick, every 100 ms)

// Best cached BSS for the wanted network that we can join with what we have; -1 when none. Sets lastResult to
// NOT_FOUND (SSID not seen) or SECURITY (seen, but not joinable with / without the key given).
int WTLWireless::cmPick() {
    bool bssidSet = false;
    for (int i = 0; i < 6; i++) if (wantBssid[i]) bssidSet = true;
    int best = -1, bestScore = 0;
    int anyBest = -1, anyBestScore = 0;
    bool seen = false;
    for (int i = 0; i < nBss; i++) {
        const MtkBss &b = bss[i];
        if (b.ssidLen != wantSsidLen || memcmp(b.ssid, wantSsid, wantSsidLen)) continue;
        bool bssidMatch = !bssidSet || !memcmp(b.bssid, wantBssid, 6);
        if (bssidMatch) seen = true;
        if (!bssJoinable(b, wantHasPmk, wantHasPass)) continue;
        if (wantAkmHint == MTK_AKM_SAE && !(b.akm & MTK_AKM_SAE)) continue;
        int s = bssScore(b);
        if (bssidMatch) {
            if (best < 0 || s > bestScore) { best = i; bestScore = s; }
        } else if (anyBest < 0 || s > anyBestScore) {
            anyBest = i; anyBestScore = s;
        }
    }
    if (best < 0 && anyBest >= 0) return anyBest;
    if (best < 0) lastResult = seen ? MTK_JOIN_SECURITY : MTK_JOIN_NOT_FOUND;
    return best;
}

// Best open BSS whose SSID is exactly one of MtkAutoOpenSsids; after a failure, not the same BSS again when
// another candidate exists
int WTLWireless::cmPickOpen() {
    int best = -1, bestScore = 0, alt = -1, altScore = 0;
    for (int i = 0; i < nBss; i++) {
        const MtkBss &b = bss[i];
        if (!bssJoinable(b, false)) continue;
        bool listed = false;
        for (int k = 0; k < nAutoOpenSsids && !listed; k++) {
            size_t pl = strlen(autoOpenSsids[k]);
            if (pl && pl == b.ssidLen && !memcmp(b.ssid, autoOpenSsids[k], pl)) listed = true;
        }
        if (!listed) continue;
        int s = bssScore(b);
        if (best < 0 || s > bestScore) { best = i; bestScore = s; }
        if (memcmp(b.bssid, cmLastBssid, 6) && (alt < 0 || s > altScore)) { alt = i; altScore = s; }
    }
    if (cmFails && alt >= 0) return alt;
    return best;
}

// Best BSS of a saved MtkAutoNetworks entry that we can join with its PMK; *net = which entry
int WTLWireless::cmPickSaved(int *net) {
    int best = -1, bestScore = 0;
    for (int i = 0; i < nBss; i++) {
        const MtkBss &b = bss[i];
        if (!bssJoinable(b, true)) continue;
        for (int k = 0; k < nAutoNets; k++) {
            if (b.ssidLen != autoNets[k].ssidLen || memcmp(b.ssid, autoNets[k].ssid, b.ssidLen)) continue;
            int s = bssScore(b);
            if (best < 0 || s > bestScore) { best = i; bestScore = s; *net = k; }
        }
    }
    return best;
}

// Outcome of a join: reset or grow the backoff (5, 10, 20, 40, 60 s), tell a v2 front end
void WTLWireless::cmResult(uint32_t result) {
    lastResult = result;
    if (result == MTK_JOIN_OK) {
        cmFails = 0;
        if (feJoinResult && fe.ctx) feJoinResult(fe.ctx, (int)result, tgtBssid);
        return;
    }
    cmFails++;
    uint32_t shift = cmFails > 4 ? 4 : cmFails - 1;
    uint32_t delay = 5000u << shift;
    if (delay > CM_BACKOFF_MAX_TICKS) delay = CM_BACKOFF_MAX_TICKS;
    rejoinAt = ticks + delay;
    if (feJoinResult && fe.ctx) feJoinResult(fe.ctx, (int)result, tgtBssid);
}

void WTLWireless::cmService() {
    // requests from the user client / ops table: the teardown runs here, never on the caller's thread
    if (disconnectPending) {
        disconnectPending = false;
        if (joinState) joinTeardown(REASON_LEAVING);
        lastResult = MTK_JOIN_CANCELLED;
        rejoinPending = false;
        onFallback = false;
        step("W5 disconnected (user request), idle");
    }
    if (switchPending) {
        switchPending = false;
        if (joinState) joinTeardown(REASON_LEAVING);
        rejoinPending = false;
        onFallback = false;
    }
    if (fwDead) return;
    if (!cmKick && (int32_t)(ticks - cmNextAt) < 0) return;
    cmKick = false;
    cmNextAt = ticks + CM_PERIOD_TICKS;
    cmRuns++;
    if (scanRunning) return;
    if (joinState == 5) {
        // on the open fallback while a network is wanted: look for it after every scan, rescan every 30 s
        if (wantActive && onFallback) {
            if ((int32_t)(scanFinishedAt - cmLastPickAt) > 0) {
                cmLastPickAt = ticks;
                int idx = cmPick();
                if (idx >= 0) {
                    joinTeardown(REASON_LEAVING);
                    onFallback = false;
                    joinStart(idx);
                    return;
                }
            }
            if (ticks - cmLastScanAt >= CM_ONFALLBACK_RESCAN_TICKS) scanWanted = true;
        }
        return;
    }
    if (joinState != 0) return;
    if (!scanEverDone) { scanWanted = true; return; }
    if ((int32_t)(ticks - rejoinAt) < 0) return;                 // backoff after a failure or a loss
    bool userScanRecent = userScanDoneAt && ticks - userScanDoneAt < CM_USER_SCAN_GRACE_TICKS;
    bool bootGrace = !firstScanDoneAt || ticks - firstScanDoneAt < CM_BOOT_GRACE_TICKS;   // the daemon goes first
    if (wantActive) {
        int idx = cmPick();
        if (idx >= 0) {
            wantMissingSince = 0;
            if (rejoinPending) { rejoins++; rejoinPending = false; }
            onFallback = false;
            joinStart(idx);
            return;
        }
        if (!wantMissingSince) wantMissingSince = ticks;
        uint32_t rescan = ticks - wantMissingSince < CM_WANT_FALLBACK_TICKS ? CM_WANT_RESCAN_TICKS : CM_WANT_RESCAN_SLOW_TICKS;
        if (ticks - cmLastScanAt >= rescan) { scanWanted = true; return; }
        if (!autoOpen || ticks - wantMissingSince < CM_WANT_FALLBACK_TICKS) return;
    }
    if (autoOpen && !userScanPending && !userScanRecent && !bootGrace) {
        // a saved WPA2 network becomes the wanted one, as if it had been joined through the user client
        int net = -1;
        if (!wantActive && cmPickSaved(&net) >= 0) {
            mtk_join_params p = {};
            p.version = MTK_USER_API_VERSION;
            p.ssid_len = autoNets[net].ssidLen;
            memcpy(p.ssid, autoNets[net].ssid, p.ssid_len);
            p.key_type = MTK_KEY_PMK;
            memcpy(p.pmk, autoNets[net].pmk, 32);
            coreJoin(&p);
            mtk_zero(&p, sizeof(p));
            step("W5 saved network in range (MtkAutoNetworks), joining");
            return;
        }
        int idx = cmPickOpen();
        if (idx >= 0) {
            if (rejoinPending) { rejoins++; rejoinPending = false; }
            onFallback = true;
            joinStart(idx);
            return;
        }
    }
    if (ticks - cmLastScanAt >= CM_IDLE_RESCAN_TICKS) scanWanted = true;
}

// ---------------------------------------------------------------- core entry points (gate held)

// These only set flags and copy data; the tick does the firmware work, so the caller never sleeps in uniCmd.
int WTLWireless::coreScan() {
    if (fwDead || !timer) return -2;
    if (joinState != 0 && joinState != 5 && scanEverDone) return -3;
    scanProbeSsidLen = 0;
    scanProbeChan = 0;
    scanProbeChanCount = 0;
    scanWanted = true;
    userScanPending = true;
    return 0;
}

int WTLWireless::coreScanSsid(const uint8_t *ssid, uint8_t ssidLen, uint8_t channel) {
    if (fwDead || !timer) return -2;
    if (joinState != 0 && joinState != 5 && (!ssid || !ssidLen) && !channel && scanEverDone) return -3;
    if (ssid && ssidLen > 0 && ssidLen <= 32) {
        bzero(scanProbeSsid, sizeof(scanProbeSsid));
        memcpy(scanProbeSsid, ssid, ssidLen);
        scanProbeSsidLen = ssidLen;
    } else {
        scanProbeSsidLen = 0;
    }
    scanProbeChan = channel;
    scanProbeChanCount = 0;
    scanWanted = true;
    userScanPending = true;
    return 0;
}

int WTLWireless::coreScanEx(const mtk_scan_params *p) {
    if (!p || p->size < sizeof(mtk_scan_params) || p->ssid_len > 32 || p->n_channels > sizeof(scanProbeChans)) return -1;
    if (fwDead || !timer) return -2;
    if (joinState != 0 && joinState != 5 && !p->ssid_len && !p->n_channels && scanEverDone) return -3;
    if (p->ssid_len > 0) {
        bzero(scanProbeSsid, sizeof(scanProbeSsid));
        memcpy(scanProbeSsid, p->ssid, p->ssid_len);
        scanProbeSsidLen = p->ssid_len;
    } else {
        scanProbeSsidLen = 0;
    }
    scanProbeChan = 0;
    scanProbeChanCount = p->n_channels;
    if (p->n_channels > 0) memcpy(scanProbeChans, p->channels, p->n_channels);
    scanWanted = true;
    userScanPending = true;
    return 0;
}

int WTLWireless::coreJoinEx(const mtk_join_params_ex *p) {
    if (!p || p->size < sizeof(mtk_join_params_ex) || p->ssid_len < 1 || p->ssid_len > 32) return -1;
    if (p->key_type != MTK_KEY_NONE && p->key_type != MTK_KEY_PMK && p->key_type != MTK_KEY_PASSPHRASE) return -1;
    if (p->key_type == MTK_KEY_PASSPHRASE && (p->pass_len < 1 || p->pass_len > 63)) return -1;
    if (fwDead || !timer) return -2;
    bool hasPmk = p->key_type == MTK_KEY_PMK;
    bool hasPass = p->key_type == MTK_KEY_PASSPHRASE;
    bool bssidGiven = false;
    for (int i = 0; i < 6; i++) if (p->bssid[i]) bssidGiven = true;
    // already associated to exactly that network (not the fallback), with the same credentials and BSSID if given
    bool same = wantActive && !onFallback && joinState == 5 && tgtSsidLen == p->ssid_len &&
                !memcmp(tgtSsid, p->ssid, p->ssid_len) && wantHasPmk == hasPmk && wantHasPass == hasPass &&
                wantAkmHint == p->akm_hint &&
                (!hasPmk || mtk_ct_equal(wantPmk, p->pmk, 32)) &&
                (!hasPass || (wantPassLen == p->pass_len && mtk_ct_equal(wantPass, p->pass, p->pass_len))) &&
                (!bssidGiven || !memcmp(tgtBssid, p->bssid, 6));
    if (same) return 0;
    // a join turns the open fallback back on after a disconnect, unless the native front end owns the joins
    autoOpen = autoAllowed() && !(feMode == MTK_FE_NATIVE && !(feModeFlags & MTK_FE_KEEP_AUTOOPEN));
    wantActive = true;
    wantHasPmk = hasPmk;
    wantHasPass = hasPass;
    wantAkmHint = p->akm_hint;
    wantSsidLen = p->ssid_len;
    bzero(wantSsid, sizeof(wantSsid));
    memcpy(wantSsid, p->ssid, p->ssid_len);
    memcpy(wantBssid, p->bssid, 6);
    if (hasPmk) memcpy(wantPmk, p->pmk, 32);
    else mtk_zero(wantPmk, sizeof(wantPmk));
    if (hasPass) {
        mtk_zero(wantPass, sizeof(wantPass));
        memcpy(wantPass, p->pass, p->pass_len);
        wantPassLen = p->pass_len;
    } else {
        mtk_zero(wantPass, sizeof(wantPass));
        wantPassLen = 0;
    }
    wantMissingSince = 0;
    cmFails = 0;
    rejoinAt = ticks;
    rejoinPending = false;
    disconnectPending = false;
    lastResult = MTK_JOIN_PENDING;
    if (joinState) switchPending = true;
    cmKick = true;
    return 0;
}

int WTLWireless::coreJoin(const mtk_join_params *p) {
    if (!p || p->version != MTK_USER_API_VERSION) return -1;
    mtk_join_params_ex ex;
    bzero(&ex, sizeof(ex));
    ex.size = sizeof(ex);
    ex.ssid_len = p->ssid_len;
    ex.key_type = p->key_type;
    memcpy(ex.bssid, p->bssid, 6);
    memcpy(ex.ssid, p->ssid, 32);
    memcpy(ex.pmk, p->pmk, 32);
    int rc = coreJoinEx(&ex);
    mtk_zero(&ex, sizeof(ex));
    return rc;
}

int WTLWireless::coreDisconnect() {
    disconnectPending = true;
    wantActive = false;
    wantHasPmk = false;
    wantHasPass = false;
    wantPassLen = 0;
    wantAkmHint = 0;
    mtk_zero(wantPmk, sizeof(wantPmk));
    mtk_zero(wantPass, sizeof(wantPass));
    autoOpen = false;
    cmKick = true;
    return 0;
}

void WTLWireless::coreStatus(mtk_status *out) {
    bzero(out, sizeof(*out));
    out->version = MTK_USER_API_VERSION;
    if (joinState == 5) out->state = MTK_ST_CONNECTED;
    else if (joinState == 4) out->state = MTK_ST_HANDSHAKE;
    else if (joinState) out->state = MTK_ST_JOINING;
    else if (scanRunning) out->state = MTK_ST_SCANNING;
    else if (wantActive || autoOpen) out->state = MTK_ST_WAITING;
    else out->state = MTK_ST_IDLE;
    out->link_up = linkUp;
    out->port_open = portOpen;
    out->security = tgtRsn ? MTK_SEC_RSN : MTK_SEC_OPEN;
    out->scanning = scanRunning;
    out->auto_open = autoOpen;
    out->want_active = wantActive;
    out->front_end = (uint8_t)feMode;
    if (joinState || joinedOnce) {
        out->channel = tgtCh;
        memcpy(out->bssid, tgtBssid, 6);
        out->rssi = tgtRssi;
        out->ssid_len = tgtSsidLen;
        memcpy(out->ssid, tgtSsid, sizeof(out->ssid));
    } else {
        out->rssi = -127;
    }
    out->last_result = lastResult;
    out->bss_count = (uint32_t)nBss;
    out->scans = scans;
    out->joins = joins;
    out->join_failures = joinFailures;
    out->rejoins = rejoins;
    out->m1 = supp.m1; out->m2 = supp.m2; out->m3 = supp.m3; out->m4 = supp.m4;
    out->g1 = supp.g1; out->g2 = supp.g2;
    out->bad_mic = supp.bad_mic;
    out->eapol_replays = supp.replays;
    out->rx_pn_replays = rxPnReplays;
    out->rx_no_pn = rxNoPn;
    out->speed = (linkUp && portOpen) ? 54000000ULL : 0;
}

// Copy up to max cache entries, best first
uint32_t WTLWireless::coreResults(mtk_scan_result *out, uint32_t max) {
    bool used[MTK_BSS_CACHE] = {};
    uint32_t n = 0;
    while (n < max && (int)n < nBss) {
        int best = -1, bestScore = 0;
        for (int i = 0; i < nBss; i++) {
            if (used[i]) continue;
            int s = bssScore(bss[i]);
            if (best < 0 || s > bestScore) { best = i; bestScore = s; }
        }
        if (best < 0) break;
        used[best] = true;
        const MtkBss &b = bss[best];
        mtk_scan_result &r = out[n++];
        bzero(&r, sizeof(r));
        memcpy(r.bssid, b.bssid, 6);
        r.ssid_len = b.ssidLen;
        r.channel = b.ch;
        memcpy(r.ssid, b.ssid, sizeof(r.ssid));
        r.rssi = b.rssi;
        r.security = b.sec;
        r.akm = b.akm;
        r.pairwise = b.pairwise;
        r.group = b.group;
        r.flags = b.flags;
        if (joinState && !memcmp(b.bssid, tgtBssid, 6)) r.flags |= MTK_BSS_CURRENT;
        r.age_ms = ticks - b.lastSeen;
    }
    return n;
}

// The cached BSS at index in best-first order (as coreResults), with its elements
int WTLWireless::coreGetBss(uint32_t index, mtk_bss_info *out) {
    if (!out || (int)index >= nBss) return -1;
    bool used[MTK_BSS_CACHE] = {};
    int best = -1;
    for (uint32_t n = 0; n <= index; n++) {
        best = -1;
        int bestScore = 0;
        for (int i = 0; i < nBss; i++) {
            if (used[i]) continue;
            int s = bssScore(bss[i]);
            if (best < 0 || s > bestScore) { best = i; bestScore = s; }
        }
        if (best < 0) return -1;
        used[best] = true;
    }
    const MtkBss &b = bss[best];
    bzero(out, sizeof(*out));
    memcpy(out->bssid, b.bssid, 6);
    out->channel = b.ch;
    out->rssi = b.rssi;
    out->ssid_len = b.ssidLen;
    memcpy(out->ssid, b.ssid, 32);
    out->security = b.sec;
    out->akm = b.akm;
    out->pairwise = b.pairwise;
    out->group = b.group;
    out->flags = b.flags;
    if (joinState && !memcmp(b.bssid, tgtBssid, 6)) out->flags |= MTK_BSS_CURRENT;
    out->probe_resp = b.probe;
    out->capability = b.cap;
    out->beacon_interval = b.bcnInt;
    out->ie_len = b.ieLen > MTK_BSS_IE_MAX ? MTK_BSS_IE_MAX : b.ieLen;
    memcpy(out->ie, b.ie, out->ie_len);
    out->age_ms = ticks - b.lastSeen;
    return 0;
}

// The user client's calls land here through workLoop->runAction (MtkUserClient.cpp)
IOReturn WTLWireless::gatedUserCall(OSObject *owner, void *sel, void *in, void *out, void *outSize) {
    WTLWireless *self = OSDynamicCast(WTLWireless, owner);
    if (!self) return kIOReturnBadArgument;
    uint32_t selector = (uint32_t)(uintptr_t)sel;
    uint32_t *osz = static_cast<uint32_t *>(outSize);
    switch (selector) {
    case kMtkUcScan:
        return self->coreScan() == 0 ? kIOReturnSuccess : kIOReturnNotReady;
    case kMtkUcResults: {
        if (!out || !osz) return kIOReturnBadArgument;
        uint32_t max = *osz / (uint32_t)sizeof(mtk_scan_result);
        uint32_t n = self->coreResults(static_cast<mtk_scan_result *>(out), max);
        *osz = n * (uint32_t)sizeof(mtk_scan_result);
        return kIOReturnSuccess;
    }
    case kMtkUcJoin: {
        // the native front end owns the joins (macOS manages networks): the tool only reports
        if (self->feMode == MTK_FE_NATIVE && !(self->feModeFlags & MTK_FE_KEEP_AUTOOPEN)) return kIOReturnBusy;
        int r = self->coreJoin(static_cast<const mtk_join_params *>(in));
        return r == 0 ? kIOReturnSuccess : r == -1 ? kIOReturnBadArgument : kIOReturnNotReady;
    }
    case kMtkUcDisconnect:
        if (self->feMode == MTK_FE_NATIVE && !(self->feModeFlags & MTK_FE_KEEP_AUTOOPEN)) return kIOReturnBusy;
        return self->coreDisconnect() == 0 ? kIOReturnSuccess : kIOReturnNotReady;
    case kMtkUcStatus:
        if (!out || !osz || *osz < sizeof(mtk_status)) return kIOReturnBadArgument;
        self->coreStatus(static_cast<mtk_status *>(out));
        *osz = sizeof(mtk_status);
        return kIOReturnSuccess;
    case kMtkUcTune: {
        const uint32_t *kv = static_cast<const uint32_t *>(in);
        if (!kv || kv[1] > 1000) return kIOReturnBadArgument;
        if (kv[0] == MTK_TUNE_TX_INFLIGHT_BA) self->txCapBa = kv[1] ? (kv[1] < 8 ? 8 : kv[1]) : 128;
        else if (kv[0] == MTK_TUNE_TX_INFLIGHT) self->txCapNoBa = kv[1] ? (kv[1] < 8 ? 8 : kv[1]) : 32;
        else if (kv[0] == MTK_TUNE_STALL_SEC) { self->super.stall_ms = kv[1] * 1000; self->setNum("MtkStallSec", kv[1]); return kIOReturnSuccess; }
        else if (kv[0] == MTK_TUNE_STALL_TEST) { self->stallFreezeRx = kv[1] != 0; return kIOReturnSuccess; }
        else return kIOReturnBadArgument;
        char s[64];
        snprintf(s, sizeof(s), "ba %u noba %u", self->txCapBa, self->txCapNoBa);
        self->setProperty("MtkW6TxInflightCaps", s);
        return kIOReturnSuccess;
    }
    default:
        return kIOReturnUnsupported;
    }
}
