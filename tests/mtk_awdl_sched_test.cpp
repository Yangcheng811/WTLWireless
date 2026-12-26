// SPDX-License-Identifier: ISC
// Host unit tests for MtkAwdlSched.hpp (continuous Data ROC + peer-slot TX gating + home yield + lookahead).
#include "../src/core/MtkAwdlSched.hpp"
#include <assert.h>
#include <stdio.h>

int main() {
    // Real iPhone 16-slot schedule observed during Mac -> iPhone AirDrop while Mac is on ch 40:
    // [149,149,149,149,149,149,40,40,6,149,149,149,149,149,40,40]
    const uint8_t sched[16] = {149, 149, 149, 149, 149, 149, 40, 40, 6, 149, 149, 149, 149, 149, 40, 40};
    const uint8_t idleSched[16] = {40, 40, 149, 0, 0, 0, 0, 40, 6, 40, 149, 40, 0, 0, 0, 40};
    const uint64_t eawUs = 65536ULL;
    const uint64_t baseEndUs = 1000000ULL; // anchorEaw = 5 ends at t=1,000,000 us -> slot 6 starts at t=1,000,000 us

    // 1. Peer channel slot counting, 2.5 ms start guard on channel switch, and 6 ms end guard:
    assert(mtkAwdlPeerChannelSlotCount(sched, 149) == 11);
    assert(mtkAwdlPeerChannelSlotCount(idleSched, 149) == 2);
    // Slot 6 just switched from ch 149 (slot 5) -> ch 40: first 1.5 ms is start-guarded (remUs=0, rawOnCh=true)!
    bool rawOnCh = false;
    assert(mtkAwdlPeerChanRemUs(true, baseEndUs + 1000, baseEndUs, baseEndUs, eawUs, 5, sched, 40, &rawOnCh) == 0 && rawOnCh);
    assert(!mtkAwdlPeerOnChannelNow(true, baseEndUs + 1000, baseEndUs, baseEndUs, eawUs, 5, sched, 40));
    // After 1.5 ms start guard (at +2 ms): full remaining run (2*65536 - 2000 = 129072 us)!
    assert(mtkAwdlPeerChanRemUs(true, baseEndUs + 2000, baseEndUs, baseEndUs, eawUs, 5, sched, 40, &rawOnCh) == 2 * eawUs - 2000 && rawOnCh);
    assert(mtkAwdlPeerOnChannelNow(true, baseEndUs + 2000, baseEndUs, baseEndUs, eawUs, 5, sched, 40));
    // Slot 7 continues ch 40 (prev slot 6 was ALSO ch 40): NO start guard at boundary!
    assert(mtkAwdlPeerOnChannelNow(true, baseEndUs + eawUs + 500, baseEndUs, baseEndUs, eawUs, 5, sched, 40));
    assert(!mtkAwdlPeerOnChannelNow(true, baseEndUs + 3000, baseEndUs, baseEndUs, eawUs, 5, sched, 149));
    // Tail of slot 7 (5 ms left <= 6 ms guard): paused!
    assert(!mtkAwdlPeerOnChannelNow(true, baseEndUs + 2 * eawUs - 5000, baseEndUs, baseEndUs, eawUs, 5, sched, 40));
    assert(mtkAwdlPeerOnChannelNow(true, baseEndUs + 2 * eawUs - 7000, baseEndUs, baseEndUs, eawUs, 5, sched, 40));
    // Stale schedule (>= 3 s old): false
    assert(!mtkAwdlPeerOnChannelNow(true, baseEndUs + kMtkAwdlPeerSchedFreshUs, baseEndUs, baseEndUs, eawUs, 5, sched, 40));

    // 1b. 2-tier drain-safe in-flight cap (384 -> 64 -> 0):
    assert(mtkAwdlTierInflightCap(25000ULL, 384u) == 384u);
    assert(mtkAwdlTierInflightCap(18000ULL, 384u) == 64u);
    assert(mtkAwdlTierInflightCap(7000ULL, 384u) == 64u);
    assert(mtkAwdlTierInflightCap(7000ULL, 32u) == 32u);
    assert(mtkAwdlTierInflightCap(6000ULL, 384u) == 0u);
    assert(mtkAwdlTierInflightCap(0ULL, 384u) == 0u);

    // 2. Unicast fast-path gating (peer-slot gating + 6 ms ROC tail guard + strict same-channel home check):
    assert(!mtkAwdlUnicastFastPathOk(true, 2, false, true, 149, 500, true, true, true, 40, 149));
    assert(mtkAwdlUnicastFastPathOk(false, 2, false, false, 0, 0, false, false, true, 40, 149));
    assert(!mtkAwdlUnicastFastPathOk(false, 0, true, false, 149, 500, true, true, true, 40, 149));
    // Active ROC, peer on ch 149, remMs=7 (> 6 ms guard): ALLOWED!
    assert(mtkAwdlUnicastFastPathOk(false, 0, true, true, 149, 7, true, true, true, 40, 149));
    // Active ROC, peer hopped off ch 149 to ch 40 (peerOnRocChNow=false): PAUSED cleanly into awdlTxQ!
    assert(!mtkAwdlUnicastFastPathOk(false, 0, true, true, 149, 500, true, false, true, 40, 149));
    // Active ROC, stale peer schedule (peerSchedFresh=false): allowed if remMs > 6
    assert(mtkAwdlUnicastFastPathOk(false, 0, true, true, 149, 500, false, false, true, 40, 149));
    // ROC tail guard (<= 6 ms left): PAUSED!
    assert(!mtkAwdlUnicastFastPathOk(false, 0, true, true, 149, 6, true, true, true, 40, 149));
    // Home channel ch 40 != wantCh 149: BLOCKED!
    assert(!mtkAwdlUnicastFastPathOk(false, 0, false, false, 0, 0, true, false, true, 40, 149));
    // Home channel ch 149 == wantCh 149: ALLOWED!
    assert(mtkAwdlUnicastFastPathOk(false, 0, false, false, 0, 0, true, true, true, 149, 149));

    // 3. Gap-aware zero-inflight home yield:
    // At end of slot 5 (ch 149), next gap is [40,40,6] = 3 slots = 196608 us (>= 122+50 ms) -> YIELD even with 800 ms left!
    uint64_t longGap = mtkAwdlPeerNextGapUs(true, baseEndUs - 2000, baseEndUs - 10000, baseEndUs, eawUs, 5, sched, 149);
    assert(longGap == 3 * eawUs);
    // At end of slot 13 (ch 149), next gap is [40,40] = 2 slots = 131072 us (< 122+50 ms) -> HOLD ROC when remMs=800!
    uint64_t shortGap = mtkAwdlPeerNextGapUs(true, baseEndUs + 8 * eawUs - 2000, baseEndUs, baseEndUs, eawUs, 5, sched, 149);
    assert(shortGap == 2 * eawUs);
    assert(!mtkAwdlShouldYieldRocForHome(true, 800, true, false, 0, false, shortGap, 122));  // short 131 ms gap, 800 ms left -> HOLD!
    assert(mtkAwdlShouldYieldRocForHome(true, 800, true, false, 0, false, longGap, 122));    // long 196 ms gap -> YIELD cleanly!
    assert(!mtkAwdlShouldYieldRocForHome(true, 800, true, false, 32, true, longGap, 122));   // long gap, but 32 AWDL pkts in flight -> WAIT!
    assert(mtkAwdlShouldYieldRocForHome(true, 800, true, false, 0, true, longGap, 122));     // long gap + awdlInFlight==0 -> YIELD!
    assert(!mtkAwdlShouldYieldRocForHome(true, 300, true, true, 0, true, longGap, 122));     // peer still on ch 149 -> DO NOT interrupt!
    assert(mtkAwdlShouldYieldRocForHome(true, 300, true, false, 0, true, shortGap, 122));    // near end of 1500 ms ROC -> YIELD!
    assert(!mtkAwdlShouldYieldRocForHome(false, 100, true, false, 0, false, longGap, 122));  // idle ROC -> normal timer handles it

    // 4. ROC dwell sizing (continuous 1500 ms for active Data, baseline 75-140 ms for idle discovery):
    assert(mtkAwdlRocDwellMs(true, eawUs, 1, eawUs) == kMtkAwdlDataRocDwellMs);
    assert(mtkAwdlRocDwellMs(true, eawUs, 6, eawUs) == kMtkAwdlDataRocDwellMs);
    assert(mtkAwdlRocDwellMs(false, eawUs, 1, eawUs) == 81u);
    assert(mtkAwdlRocDwellMs(false, eawUs, 2, eawUs) == 140u);

    // 5. Lookahead off-channel pre-acquire during ch 40 home slots (leadUs = 122 ms):
    uint8_t nextCh = 0;
    unsigned nextOff = 0, nextRun = 0;
    uint64_t startUs = 0, endUs = 0;
    assert(!mtkAwdlFindLookaheadOffCh(6, 1010000ULL, 10000ULL, eawUs, sched, 40, 122000LL,
                                      nextCh, nextOff, nextRun, startUs, endUs));
    assert(mtkAwdlFindLookaheadOffCh(7, 1075536ULL, 10000ULL, eawUs, sched, 40, 122000LL,
                                     nextCh, nextOff, nextRun, startUs, endUs));
    assert(nextCh == 149 && nextOff == 2 && nextRun == 5);
    assert(mtkAwdlFindLookaheadOffCh(14, 2005000ULL, 5000ULL, eawUs, sched, 40, 122000LL,
                                     nextCh, nextOff, nextRun, startUs, endUs));
    assert(nextCh == 149 && nextOff == 2 && nextRun == 6);

    // 6. Bulk burst detector: 1-5 discovery pings stay in discovery; >=8 unicast enters bulk and stays active
    // for 2.5 s on every unicast frame so bulk mode NEVER drops mid-transfer!
    MtkAwdlBurstDetector bd;
    assert(!bd.isBulkActive(1000));
    for (uint32_t i = 0; i < 5; i++) bd.noteUnicast(1000 + i * 20);
    assert(!bd.isBulkActive(1100));
    // Window expires after 1000 ms without hitting 8 -> stays in discovery!
    for (uint32_t i = 0; i < 5; i++) bd.noteUnicast(2100 + i * 20);
    assert(!bd.isBulkActive(2200));
    // 8 unicast frames in <1 s -> enters bulk mode immediately!
    for (uint32_t i = 0; i < 8; i++) bd.noteUnicast(3000 + i);
    assert(bd.isBulkActive(3007));
    // Single unicast frame 2000 ms later extends hold by another 2.5 s (never drops mid-transfer!)
    bd.noteUnicast(5000);
    assert(bd.isBulkActive(7400));
    // 2.5 s of full silence -> returns cleanly to discovery mode!
    assert(!bd.isBulkActive(7500));

    puts("mtk_awdl_sched_test: all assertions passed");
    return 0;
}
