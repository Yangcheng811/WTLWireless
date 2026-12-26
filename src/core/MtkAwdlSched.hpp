// SPDX-License-Identifier: ISC
// MtkAwdlSched.hpp: Pure scheduling helpers for AWDL high-throughput TX (continuous Data ROC + peer-slot TX gating).
#pragma once
#include <stdint.h>

static constexpr uint64_t kMtkAwdlPeerSchedFreshUs = 3000000ULL;
static constexpr uint64_t kMtkAwdlPeerSlotStartGuardUs = 1500ULL; // wait 1.5 ms after peer switches onto ch 149 (PLL retune)
static constexpr uint64_t kMtkAwdlPeerSlotGuardUs = 6000ULL;      // hard-stop new TX 6 ms before peer hops off ch 149
static constexpr uint64_t kMtkAwdlPeerSlotTaperUs = 18000ULL;     // taper in-flight cap to 64 frames in final 6..18 ms so WMM1 drains clean
static constexpr uint32_t kMtkAwdlTaperInflightCap = 64u;
static constexpr int32_t kMtkAwdlRocTxGuardMs = 6;                // hard-stop new TX 6 ms before UNI_ROC_ABORT
static constexpr uint32_t kMtkAwdlDataRocDwellMs = 1500u;         // continuous ch 149 dwell during active AirDrop (avoids 122 ms switch penalty)
static constexpr uint32_t kMtkAwdlYieldWindowMs = 450;             // yield ROC to en0 cleanly when peer hops off ch 149 with <=450 ms left
static constexpr uint32_t kMtkAwdlBulkWindowMs = 1000u;            // 1 s entry window for unicast frames
static constexpr uint32_t kMtkAwdlBulkThreshold = 8u;              // >= 8 unicast frames enters bulk mode (ignores 1-5 discovery pings)
static constexpr uint32_t kMtkAwdlBulkHoldMs = 2500u;              // hold bulk mode for full 2.5 s after ANY unicast frame (never drops mid-transfer!)

// Enter bulk AirDrop mode once >= 8 unicast frames arrive within 1 s, then stay active for a full 2.5 s
// on every unicast TX/RX frame (matching Stage 7's 33 MB/s behavior without toggling mid-transfer or on 1-pkt discovery).
struct MtkAwdlBurstDetector {
    uint32_t winStartMs = 0;
    uint32_t winCount = 0;
    uint32_t lastBulkMs = 0;
    bool everBulk = false;

    void reset() {
        winStartMs = 0;
        winCount = 0;
        lastBulkMs = 0;
        everBulk = false;
    }

    void noteUnicast(uint32_t nowMs) {
        if (isBulkActive(nowMs)) {
            lastBulkMs = nowMs;
            return;
        }
        if (winCount == 0 || (uint32_t)(nowMs - winStartMs) >= kMtkAwdlBulkWindowMs) {
            winStartMs = nowMs;
            winCount = 1;
            return;
        }
        if (++winCount >= kMtkAwdlBulkThreshold) {
            lastBulkMs = nowMs;
            everBulk = true;
            winStartMs = nowMs;
            winCount = 0;
        }
    }

    bool isBulkActive(uint32_t nowMs) const {
        return everBulk && (uint32_t)(nowMs - lastBulkMs) < kMtkAwdlBulkHoldMs;
    }
};

// Compute remaining contiguous microseconds the locked peer 16-slot EAW schedule places the peer on `ch`.
// Returns 0 if peer is off `ch`, schedule is stale, or peer just switched onto `ch` within `startGuardUs`.
// Sets `*rawOnChOut = true` whenever the peer's current slot IS `ch` (even during start/end guards).
inline uint64_t mtkAwdlPeerChanRemUs(bool schedValid, uint64_t nowUs, uint64_t heardUs, uint64_t endUs,
                                     uint64_t eawUs, uint32_t anchorEaw, const uint8_t slots[16],
                                     uint8_t ch, bool *rawOnChOut = nullptr,
                                     uint64_t startGuardUs = kMtkAwdlPeerSlotStartGuardUs) {
    if (rawOnChOut) *rawOnChOut = false;
    if (!schedValid || !slots || ch == 0 || eawUs == 0) return 0;
    if (nowUs < heardUs || (nowUs - heardUs) >= kMtkAwdlPeerSchedFreshUs) return 0;
    int64_t d = (int64_t)nowUs - (int64_t)endUs;
    int64_t e = (int64_t)eawUs;
    int64_t k = d >= 0 ? (d / e) : -((-d + e - 1) / e);
    uint32_t curEaw = (uint32_t)((int64_t)anchorEaw + 1 + k);
    uint64_t intoUs = (uint64_t)(d - k * e);
    if (slots[curEaw & 15u] != ch) return 0;
    if (rawOnChOut) *rawOnChOut = true;
    // If peer just hopped onto `ch` from another channel, wait `startGuardUs` for peer PLL retune.
    if (startGuardUs > 0 && slots[(curEaw - 1u) & 15u] != ch && intoUs < startGuardUs) return 0;
    uint64_t remUs = eawUs - intoUs;
    for (unsigned off = 1; off < 16; off++) {
        if (slots[(curEaw + off) & 15u] != ch) break;
        remUs += eawUs;
    }
    return remUs;
}

// Return true if the locked peer 16-slot EAW schedule currently places the peer on `ch`
// with at least `guardUs` remaining in this contiguous run on `ch`.
inline bool mtkAwdlPeerOnChannelNow(bool schedValid, uint64_t nowUs, uint64_t heardUs, uint64_t endUs,
                                    uint64_t eawUs, uint32_t anchorEaw, const uint8_t slots[16],
                                    uint8_t ch, uint64_t guardUs = kMtkAwdlPeerSlotGuardUs) {
    return mtkAwdlPeerChanRemUs(schedValid, nowUs, heardUs, endUs, eawUs, anchorEaw, slots, ch) > guardUs;
}

// 2-tier drain-safe in-flight cap for unicast AWDL TX inside a ROC window:
// - > 18 ms left: full burst (`fullCap`, e.g. 384 frames = 6 back-to-back 64-frame A-MPDUs)
// - 6..18 ms left: taper to 64 frames so hardware WMM1 drains cleanly without losing airtime
// - <= 6 ms left: hard stop (0) so txInFlight reaches 0 before peer hops off ch 149 or UNI_ROC_ABORT fires
inline uint32_t mtkAwdlTierInflightCap(uint64_t effRemUs, uint32_t fullCap) {
    if (effRemUs <= kMtkAwdlPeerSlotGuardUs) return 0;
    if (effRemUs <= kMtkAwdlPeerSlotTaperUs) {
        return fullCap < kMtkAwdlTaperInflightCap ? fullCap : kMtkAwdlTaperInflightCap;
    }
    return fullCap;
}

// Count how many slots in the peer's 16-slot schedule use a given 5 GHz channel (e.g. 149).
inline uint8_t mtkAwdlPeerChannelSlotCount(const uint8_t slots[16], uint8_t ch) {
    if (!slots || ch == 0) return 0;
    uint8_t n = 0;
    for (unsigned i = 0; i < 16; i++) {
        if (slots[i] == ch) n++;
    }
    return n;
}

// Decide whether a unicast data frame may take the immediate TX fast path (bypassing awdlTxQ).
// During a continuous ch-149 ROC, if we have a fresh peer schedule we ONLY transmit while the peer
// is actually on `rocCh` (> 5 ms left in its run) AND > 6 ms before UNI_ROC_ABORT.
inline bool mtkAwdlUnicastFastPathOk(bool snifferOn, uint8_t mccState, bool rocActive, bool rocTxDone,
                                     uint8_t rocCh, int32_t rocRemMs, bool peerSchedFresh, bool peerOnRocChNow,
                                     bool linkUp, uint8_t tgtCh, uint8_t wantCh) {
    if (snifferOn) return false;
    if (mccState == 2u) return true;
    if (rocActive) {
        if (!rocTxDone || rocCh == 0 || rocRemMs <= kMtkAwdlRocTxGuardMs) return false;
        if (peerSchedFresh && !peerOnRocChNow) return false;
        return wantCh == 0 || rocCh == wantCh || rocCh > 14u;
    }
    if (linkUp && tgtCh != 0 && wantCh != 0 && tgtCh == wantCh) {
        return true;
    }
    return false;
}

// Compute microseconds until the peer NEXT enters `ch` once it leaves its current `ch` run (or from now if off `ch`).
// Returns 0 if `ch` is not present or schedule is invalid/stale.
inline uint64_t mtkAwdlPeerNextGapUs(bool schedValid, uint64_t nowUs, uint64_t heardUs, uint64_t endUs,
                                     uint64_t eawUs, uint32_t anchorEaw, const uint8_t slots[16], uint8_t ch) {
    if (!schedValid || !slots || ch == 0 || eawUs == 0) return 0;
    if (nowUs < heardUs || (nowUs - heardUs) >= kMtkAwdlPeerSchedFreshUs) return 0;
    int64_t d = (int64_t)nowUs - (int64_t)endUs;
    int64_t e = (int64_t)eawUs;
    int64_t k = d >= 0 ? (d / e) : -((-d + e - 1) / e);
    uint32_t curEaw = (uint32_t)((int64_t)anchorEaw + 1 + k);
    uint64_t intoUs = (uint64_t)(d - k * e);
    // If still in tail of `ch`, advance to the first off-`ch` slot right after this run.
    unsigned off = 0;
    if (slots[curEaw & 15u] == ch) {
        while (off < 16 && slots[(curEaw + off) & 15u] == ch) off++;
        if (off >= 16) return 0; // peer stays on `ch` for all 16 slots
        uint64_t gap = 0;
        for (unsigned j = off; j < 16; j++) {
            if (slots[(curEaw + j) & 15u] == ch) break;
            gap += eawUs;
        }
        return gap;
    }
    // Already off `ch`: time remaining until the next `ch` slot.
    uint64_t gap = eawUs - intoUs;
    for (unsigned j = 1; j < 16; j++) {
        if (slots[(curEaw + j) & 15u] == ch) return gap;
        gap += eawUs;
    }
    return 0;
}

// Decide whether a continuous active-transfer ROC should yield early back to en0 home channel:
// wait until peer leaves ch 149 (or enters the <=6 ms stop guard AND awdlTxInFlight has drained to 0!)
// AND either (a) we are near the end of our 1500 ms ROC window, OR (b) the peer's upcoming off-channel gap
// is long enough (`>= leadMs + 50 ms`, e.g. 196 ms [40,40,6] Data gap or 458 ms Idle gap) that en0 can refresh
// AND pre-acquire ch 149 before the peer returns at ZERO missed ch-149 slots!
inline bool mtkAwdlShouldYieldRocForHome(bool dataActive, int32_t rocRemMs, bool peerSchedFresh, bool peerOnRocChNow,
                                         uint32_t awdlInFlight = 0, bool peerRawOnCh = false,
                                         uint64_t nextGapUs = 0, uint32_t rocLeadMs = 122u) {
    if (!dataActive || !peerSchedFresh || peerOnRocChNow) return false;
    uint64_t minGapUs = (uint64_t)(rocLeadMs + 50u) * 1000ULL;
    bool wantYield = (rocRemMs <= (int32_t)kMtkAwdlYieldWindowMs) || (nextGapUs >= minGapUs);
    if (!wantYield) return false;
    if (awdlInFlight == 0 || !peerRawOnCh || rocRemMs <= 2) return true;
    return false;
}

// Compute drain budget and next-service interval when serving peer EAW slots on our associated AP's home channel.
inline void mtkAwdlHomeChBurstParams(bool dataActive, uint32_t &budgetOut, uint32_t &nextDelayMsOut) {
    if (dataActive) {
        budgetOut = 256u;
        nextDelayMsOut = 1u;
    } else {
        budgetOut = 32u;
        nextDelayMsOut = 50u;
    }
}

// Compute ROC dwell time in milliseconds.
// Active AirDrop uses a continuous 1500 ms ch-149 ROC (with real-time peer-slot TX gating);
// idle discovery uses the proven baseline 08a7f78 75-140 ms dwell.
inline uint32_t mtkAwdlRocDwellMs(bool dataActive, uint64_t slotDwellUs, unsigned run, uint64_t eawUs) {
    if (dataActive) return kMtkAwdlDataRocDwellMs;
    if (run == 0) run = 1;
    uint32_t dwellMs = (uint32_t)((slotDwellUs + (uint64_t)(run - 1u) * eawUs + 16000ULL) / 1000ULL);
    if (dwellMs < 75u) dwellMs = 75u;
    if (dwellMs > 140u) dwellMs = 140u;
    return dwellMs;
}

// Clamp granted ROC dwell time for short idle/discovery ROCs (peerRunEndUs > 0).
// Continuous Data ROCs pass peerRunEndUs == 0 and keep full dwell (`reqDurMs - 5`).
inline uint32_t mtkAwdlClampRocDwellMs(uint32_t reqDurMs, uint64_t nowUs, uint64_t peerRunEndUs, bool *clampedOut = nullptr) {
    uint32_t baseDur = reqDurMs > 10u ? (reqDurMs - 5u) : reqDurMs;
    if (clampedOut) *clampedOut = false;
    if (peerRunEndUs == 0) return baseDur;
    if (peerRunEndUs <= nowUs + 10000ULL) {
        if (clampedOut) *clampedOut = true;
        return 0u;
    }
    uint32_t peerRemMs = (uint32_t)((peerRunEndUs - nowUs) / 1000ULL);
    uint32_t safeRem = peerRemMs > 3u ? (peerRemMs - 3u) : 0u;
    if (safeRem < baseDur) {
        if (clampedOut) *clampedOut = true;
        return safeRem;
    }
    return baseDur;
}

// While currently on the AP home channel (e.g. ch 40) during active AirDrop, look ahead `1..6` slots
// for the next 5 GHz off-channel AWDL run (e.g. ch 149) starting within `leadUs + 8000` us so we can
// pre-request UNI_ROC_ACQUIRE early and absorb MT7925's ~120 ms grant latency!
inline bool mtkAwdlFindLookaheadOffCh(uint32_t curEaw, uint64_t nowUs, uint64_t intoUs, uint64_t eawUs,
                                      const uint8_t slots[16], uint8_t homeCh, int64_t leadUs,
                                      uint8_t &nextChOut, unsigned &offOut, unsigned &runOut,
                                      uint64_t &startUsOut, uint64_t &endUsOut) {
    if (!slots || eawUs == 0) return false;
    for (unsigned j = 1; j <= 6; j++) {
        uint8_t nch = slots[(curEaw + j) & 15u];
        if (nch <= 14 || nch == homeCh || nch > 165) continue;
        uint64_t startUs = (nowUs - intoUs) + (uint64_t)j * eawUs;
        int64_t untilUs = (int64_t)startUs - (int64_t)nowUs;
        if (untilUs < 0 || untilUs > leadUs + 8000LL) return false;
        unsigned run = 1u;
        while (run < 7u && slots[(curEaw + j + run) & 15u] == nch) run++;
        nextChOut = nch;
        offOut = j;
        runOut = run;
        startUsOut = startUs;
        endUsOut = startUs + (uint64_t)run * eawUs;
        return true;
    }
    return false;
}
