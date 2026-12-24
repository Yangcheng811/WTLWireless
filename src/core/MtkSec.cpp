// <wtl> project: wtlwireless | file: src/core/MtkSec.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W2: WPA2-PSK glue between the data path and the supplicant in MtkSupp.c.
// EAPOL frames from the AP are queued by rxFrame (MtkNet.cpp) and fed to mtk_supp_rx from the tick
// (secService). The supplicant's callbacks never poll the rings or issue firmware commands: txEapol only queues
// a frame, and the key callbacks only stash the keys. secInstallService then installs them from the tick in the
// order Linux mt7925 and itlmt7925 use: message 4 on air (its TX-free seen, 100 ms bound), BSS_INFO with the
// WPA2 security values (mt7925_mcu_bss_sec_tlv, what Linux sends at its first set_key), the pairwise key, the
// group key, then the port opens and en1 reports link up.

#include "WTLWireless.hpp"
#include "MtkCrypto.h"
#include <sys/random.h>

namespace {
constexpr uint8_t LMAC_AC_BE = 1;
constexpr uint8_t RATE_IDX_OFDM6 = 18;
constexpr uint8_t CIPHER_CCMP = 4;
constexpr uint32_t M4_FREE_WAIT_TICKS = 100;
const uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
} // namespace

void WTLWireless::secReset() {
    mtk_supp_clear(&supp);
    mtk_sae_clear(&sae);
    mtk_zero(saePmk, sizeof(saePmk));
    mtk_zero(saeTxBody, sizeof(saeTxBody));
    saeTxLen = 0;
    suppActive = false;
    ptkInstalled = false;
    pendingTkSet = pendingGtkSet = pendingIgtkSet = igtkInstalled = false;
    mtk_zero(pendingTk, sizeof(pendingTk));
    mtk_zero(pendingGtk, sizeof(pendingGtk));
    mtk_zero(installedGtk, sizeof(installedGtk));
    mtk_zero(pendingIgtk, sizeof(pendingIgtk));
    mtk_zero(installedIgtk, sizeof(installedIgtk));
    pendingGtkLen = pendingGtkId = installedGtkLen = pendingIgtkId = installedIgtkId = 0;
    eapolSlot = -1;
    eapolQHead = eapolQTail = 0;
}

// Associated to a WPA2/WPA3 RSN network: arm the supplicant with the PMK, our RSN (and RSNXE for SAE H2E) element
// as sent in the association request, and the AP's RSN element (from its beacon, for the message 3 check).
// The EAPOL queue is left alone: message 1 may already be waiting in it.
void WTLWireless::secStart() {
    mtk_supp_ops ops = {this, &WTLWireless::secSendEapol, &WTLWireless::secInstallPtk, &WTLWireless::secInstallGtk,
                        &WTLWireless::secRandom, &WTLWireless::secInstallIgtk};
    uint8_t own[64];
    size_t ownLen = 0;
    uint8_t akm = MTK_AKM_PSK;
    if (tgtSae) {
        ownLen = mtk_rsn_ie_sae(own, tgtGroup);
        if (tgtH2e) ownLen += mtk_rsnxe_h2e(own + ownLen);
        akm = MTK_AKM_SAE;
    } else if (tgtPsk256) {
        ownLen = mtk_rsn_ie_psk256(own, tgtGroup);
        akm = MTK_AKM_PSK256;
    } else {
        ownLen = tgtUsePmf26 ? mtk_rsn_ie_psk_pmf(own, tgtGroup) : mtk_rsn_ie_psk(own, tgtGroup);
    }
    const uint8_t *pmkPtr = (tgtSae || (wantHasPass && !wantHasPmk)) ? saePmk : wantPmk;
    mtk_supp_init_ex(&supp, &ops, pmkPtr, tgtBssid, mac, own, ownLen, tgtRsnIe, tgtRsnIeLen, akm);
    suppActive = true;
    ptkInstalled = false;
    portOpen = false;
    pendingTkSet = pendingGtkSet = pendingIgtkSet = igtkInstalled = false;
    installedGtkLen = 0;
    eapolSlot = -1;
}

// From rxFrame: one EAPOL frame (version byte first) from the AP, protected or not
void WTLWireless::secQueueEapol(const uint8_t *p, uint32_t len) {
    if (len < 4 || len > MTK_EAPOL_MAX) { eapolQDropped++; return; }
    uint8_t next = (uint8_t)((eapolQHead + 1) % 4);
    if (next == eapolQTail) { eapolQDropped++; return; }
    EapolEvt &e = eapolQ[eapolQHead];
    e.len = (uint16_t)len;
    memcpy(e.f, p, len);
    eapolQHead = next;
}

// Tick: feed the supplicant, then install whatever keys it handed over
void WTLWireless::secService() {
    while (eapolQTail != eapolQHead) {
        if (!suppActive) {
            if (joinState == 3) break;          // message 1 ahead of the association response: keep it for secStart
            EapolEvt &d = eapolQ[eapolQTail];
            eapolQTail = (uint8_t)((eapolQTail + 1) % 4);
            mtk_zero(d.f, d.len);
            eapolQDropped++;
            continue;
        }
        EapolEvt &e = eapolQ[eapolQTail];
        eapolQTail = (uint8_t)((eapolQTail + 1) % 4);
        uint8_t eVer = e.f[0], eType = e.f[1], eDesc = e.len >= 5 ? e.f[4] : 0;
        uint16_t eInfo = e.len >= 7 ? (uint16_t)((uint16_t)e.f[5] << 8 | e.f[6]) : 0;
        uint16_t eLen = e.len;
        int r = mtk_supp_rx(&supp, e.f, e.len);
        mtk_zero(e.f, e.len);
        {
            char ep[96];
            snprintf(ep, sizeof(ep), "ver=%u type=%u desc=%u info=0x%04x len=%u rc=%d rx=%u",
                     eVer, eType, eDesc, eInfo, eLen, r, rxEapol);
            setProperty("MtkW2LastEapol", ep);
        }
        if (r == MTK_SUPP_ERR_IE) {
            // the RSN element in message 3 is not the beacon's: a downgrade attempt or a misconfigured AP
            joinTeardown(17);                           // reason 17: information element differs
            lastResult = MTK_JOIN_RSN_MISMATCH;
            joinFailures++;
            cmResult(lastResult);
            step("W5 fail: RSN element in message 3 differs from the beacon");
            return;
        }
    }
    if (!suppActive) return;
    if (pendingTkSet || pendingGtkSet || pendingIgtkSet) {
        if (!secInstallService()) return;
    }
    if (joinState == 4 && ptkInstalled && supp.state == MTK_SUPP_DONE && !pendingTkSet && !pendingGtkSet && !pendingIgtkSet) joinUp();
}

// Install the pending keys once the last EAPOL frame we sent (message 4, or a protected message 4 on a PTK
// rekey, or group message 2) has left the card, so the frame cannot go out under the new key. Returns false
// while still waiting or after a failure (joinFail was called).
bool WTLWireless::secInstallService() {
    if (eapolSlot >= 0) {
        if (txBusy[eapolSlot] && ticks - eapolSentAt < M4_FREE_WAIT_TICKS) return false;
        eapolSlot = -1;
    }
    if (pendingTkSet) {
        if (secCipher != CIPHER_CCMP) {
            secCipher = CIPHER_CCMP;
            int rb = bssInfo(true);
            setNum("MtkW2BssSec", (uint32_t)rb);
            if (rb) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        }
        int rk = staKey(true, 0, pendingTk, 16, true);
        setNum("MtkW2PtkInstall", (uint32_t)rk);
        mtk_zero(pendingTk, sizeof(pendingTk));
        pendingTkSet = false;
        if (rk) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        for (int i = 0; i < 8; i++) rxPn[i] = 0;                 // new pairwise key: replay counters restart
        ptkInstalled = true;
        secInstalls++;
    }
    if (pendingGtkSet) {
        int rg = staKey(false, pendingGtkId, pendingGtk, pendingGtkLen, true);
        setNum("MtkW2GtkInstall", (uint32_t)rg);
        gtkId = pendingGtkId;
        if (!rg && pendingGtkLen == 16) {
            memcpy(installedGtk, pendingGtk, 16);
            installedGtkLen = 16;
            if (igtkInstalled && !pendingIgtkSet) {              // GTK rotated: re-pair existing IGTK on BMC_WCID
                memcpy(pendingIgtk, installedIgtk, 16);
                pendingIgtkId = installedIgtkId;
                pendingIgtkSet = true;
            }
        } else {
            mtk_zero(installedGtk, sizeof(installedGtk));
            installedGtkLen = 0;
        }
        mtk_zero(pendingGtk, sizeof(pendingGtk));
        pendingGtkSet = false;
        if (rg) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        uint64_t rsc = 0;                                         // Key RSC: the group PN the AP has reached
        for (int i = 5; i >= 0; i--) rsc = rsc << 8 | pendingGtkRsc[i];
        for (int i = 8; i < 16; i++) rxPn[i] = rsc;
        secInstalls++;
    }
    if (pendingIgtkSet) {
        int ri = 0;
        if (installedGtkLen == 16) {
            ri = staBipKey(gtkId, installedGtk, pendingIgtk, true);
            setNum("MtkW2IgtkInstall", (uint32_t)ri);
            if (!ri) {
                memcpy(installedIgtk, pendingIgtk, 16);
                installedIgtkId = pendingIgtkId;
                igtkInstalled = true;
                secInstalls++;
            }
        }
        mtk_zero(pendingIgtk, sizeof(pendingIgtk));
        pendingIgtkSet = false;
        if (ri) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
    }
    return true;
}

// CCMP replay check at delivery (after the block-ack reorder), as mt76_check_ccmp_pn: a PN not above the last one
// accepted on that key and TID is a replay. slot -1 = not a protected CCMP frame, nothing to check.
bool WTLWireless::pnAccept(int slot, uint64_t pn) {
    if (slot < 0) return true;
    if (pn <= rxPn[slot]) { rxPnReplays++; return false; }
    rxPn[slot] = pn;
    return true;
}

// One EAPOL frame to the AP as 802.11 data (QoS TID 0 when WMM was negotiated): LLC/SNAP 0x888E, fixed OFDM 6 Mb/s
// (what mac80211's USE_MINRATE gives EAPOL), TX status on, block ack off. protect = the hardware encrypts it with
// the installed PTK (FC Protected and TXD3 PROTECT_FRAME). Never polls; remembers the slot so a key install can
// wait until the frame has left.
bool WTLWireless::txEapol(const uint8_t *eapol, uint32_t len, bool protect) {
    if (!linkUp || len + 34 > 1900) return false;
    if (!txSlotReady(true)) return false;
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bool qos = htActive;
    uint32_t h = qos ? 26 : 24;
    f[0] = qos ? 0x88 : 0x08;                   // QoS data / data
    f[1] = (uint8_t)(0x01 | (protect ? 0x40 : 0));   // ToDS, Protected
    f[2] = f[3] = 0;
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
    f[22] = f[23] = 0;
    if (qos) f[24] = f[25] = 0;
    memcpy(f + h, kSnap, 6);
    f[h + 6] = 0x88;
    f[h + 7] = 0x8e;
    memcpy(f + h + 8, eapol, len);
    uint16_t slot = txData.head;
    txQueue(h + 8 + len, LMAC_AC_BE, 2, qos ? 8 : 0, RATE_IDX_OFDM6, false, true, h, 0, protect);
    txEapolCount++;
    eapolSlot = slot;
    eapolSentAt = ticks;
    return true;
}

// ---------------------------------------------------------------- supplicant callbacks (inside mtk_supp_rx)

int WTLWireless::secSendEapol(void *ctx, const uint8_t *f, size_t n, int protect) {
    return static_cast<WTLWireless *>(ctx)->txEapol(f, (uint32_t)n, protect != 0) ? 0 : -1;
}

int WTLWireless::secInstallPtk(void *ctx, const uint8_t tk[16]) {
    WTLWireless *self = static_cast<WTLWireless *>(ctx);
    memcpy(self->pendingTk, tk, 16);
    self->pendingTkSet = true;
    return 0;
}

int WTLWireless::secInstallGtk(void *ctx, int keyid, const uint8_t *gtk, size_t gtklen, const uint8_t rsc[8]) {
    WTLWireless *self = static_cast<WTLWireless *>(ctx);
    if (gtklen != 16 && gtklen != 32) return -1;
    memcpy(self->pendingGtk, gtk, gtklen);
    memcpy(self->pendingGtkRsc, rsc, 8);        // seeds the group replay counters at install time
    self->pendingGtkLen = (uint8_t)gtklen;
    self->pendingGtkId = (uint8_t)keyid;
    self->pendingGtkSet = true;
    return 0;
}

int WTLWireless::secInstallIgtk(void *ctx, int keyid, const uint8_t *igtk, size_t igtklen, const uint8_t *) {
    WTLWireless *self = static_cast<WTLWireless *>(ctx);
    if (igtklen != 16 || (keyid != 4 && keyid != 5)) return -1;
    memcpy(self->pendingIgtk, igtk, 16);
    self->pendingIgtkId = (uint8_t)keyid;
    self->pendingIgtkSet = true;
    return 0;
}

void WTLWireless::secRandom(void *, uint8_t *buf, size_t n) {
    read_random(buf, (u_int)n);
}
