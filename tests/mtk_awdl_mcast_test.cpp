// SPDX-License-Identifier: ISC
// Host unit tests for AWDL multicast TX tail-guard & multi-slot retry ring (MtkAwdlMcast.hpp).
#include "../src/core/MtkAwdlMcast.hpp"
#include <stdio.h>
#include <stdlib.h>

static int gFails = 0;

static void check(bool cond, const char *name) {
    if (cond) {
        printf("ok   %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        gFails++;
    }
}

static void makeFrame(uint8_t *buf, uint16_t len, bool mcast, uint8_t tag) {
    memset(buf, 0, len);
    buf[0] = 0x88;
    buf[4] = mcast ? 0x33 : 0xd2; // IPv6 mcast 33:33:00:00:00:fb vs unicast
    buf[5] = mcast ? 0x33 : 0x97;
    buf[39] = tag;
}

int main() {
    uint8_t mc[128], uc[128];
    makeFrame(mc, sizeof(mc), true, 0xA1);
    makeFrame(uc, sizeof(uc), false, 0xB2);

    // 1. Frame classification & fast-path gating
    check(mtkAwdlIsMcastFrame(mc, sizeof(mc)), "mcast frame detected");
    check(!mtkAwdlIsMcastFrame(uc, sizeof(uc)), "unicast frame not mcast");
    check(!mtkAwdlIsMcastFrame(mc, 39), "short frame rejected");
    check(mtkAwdlFastPathAllowed(true, 0), "unicast fast path allowed in ROC mode");
    check(!mtkAwdlFastPathAllowed(false, 0), "mcast fast path disabled in ROC mode");
    check(mtkAwdlFastPathAllowed(false, 2), "mcast fast path allowed in MCC mode");

    // 2. ROC tail-guard & unaligned channel guard
    check(mtkAwdlMcastCanTxInRoc(65, 149, 149, true), "mcast allowed at EAW start (65 ms left)");
    check(mtkAwdlMcastCanTxInRoc(26, 149, 149, true), "mcast allowed at exact 26 ms boundary");
    check(!mtkAwdlMcastCanTxInRoc(25, 149, 149, true), "mcast deferred at 25 ms tail");
    check(!mtkAwdlMcastCanTxInRoc(10, 149, 149, true), "mcast deferred inside post-EAW padding");
    check(!mtkAwdlMcastCanTxInRoc(-1, 149, 149, true), "mcast deferred when ROC expired");
    check(!mtkAwdlMcastCanTxInRoc(60, 149, 6, false), "5G mcast deferred on unaligned 2.4G scan");
    check(mtkAwdlMcastCanTxInRoc(60, 149, 6, true), "mcast allowed on peer-aligned ch 6 slot");

    // 3. Multi-slot retry ring: 3 back-to-back mDNS frames all preserved and popped in due order
    MtkAwdlMcastRetryRing ring;
    uint8_t f1[128], f2[128], f3[128];
    makeFrame(f1, sizeof(f1), true, 1);
    makeFrame(f2, sizeof(f2), true, 2);
    makeFrame(f3, sizeof(f3), true, 3);

    check(!ring.arm(uc, sizeof(uc), 149, 1000), "unicast rejected by retry ring");
    check(ring.arm(f1, sizeof(f1), 149, 1000), "arm f1 at t=1000");
    check(ring.arm(f2, sizeof(f2), 149, 1002), "arm f2 at t=1002");
    check(ring.arm(f3, sizeof(f3), 149, 1005), "arm f3 at t=1005");
    check(ring.hasPending(), "ring has pending");
    check(!ring.hasDue(1011), "none due at t=1011");

    int idx = ring.findDue(1012);
    check(idx >= 0 && ring.slots[idx].buf[39] == 1, "f1 due at t=1012");
    ring.consume(idx);
    check(!ring.hasDue(1013), "f2 not due yet at t=1013");

    idx = ring.findDue(1020);
    check(idx >= 0 && ring.slots[idx].buf[39] == 2, "earliest due (f2) returned first at t=1020");
    ring.consume(idx);
    idx = ring.findDue(1020);
    check(idx >= 0 && ring.slots[idx].buf[39] == 3, "f3 returned second at t=1020");
    ring.consume(idx);
    check(!ring.hasPending(), "ring empty after consuming all 3");

    // 4. Tick wraparound safety (uint32_t overflow across 0xffffffff -> 0)
    check(ring.arm(f1, sizeof(f1), 149, 0xfffffffau), "arm across uint32 wrap");
    check(!ring.hasDue(0xffffffffu), "not due before wrap");
    check(!ring.hasDue(5u), "not due at t=5");
    idx = ring.findDue(6u);
    check(idx >= 0 && ring.slots[idx].buf[39] == 1, "due at t=6 after uint32 wrap");
    ring.consume(idx);

    // 5. Channel mismatch cleanup on home-channel switch
    check(ring.arm(f1, sizeof(f1), 149, 2000), "arm ch 149");
    check(ring.arm(f2, sizeof(f2), 44, 2000), "arm ch 44");
    ring.clearChannelMismatch(149);
    idx = ring.findDue(2020);
    check(idx >= 0 && ring.slots[idx].buf[39] == 1, "ch 149 preserved after channel filter");
    ring.consume(idx);
    check(!ring.hasPending(), "ch 44 cleared on channel mismatch");

    // 6. Capacity overwrite safety (>4 frames)
    for (uint8_t i = 1; i <= 6; i++) {
        makeFrame(mc, sizeof(mc), true, i);
        ring.arm(mc, sizeof(mc), 149, 3000 + i);
    }
    int count = 0;
    while ((idx = ring.findDue(3100)) >= 0) {
        ring.consume(idx);
        count++;
    }
    check(count == (int)kMtkAwdlMcastRetryCap, "capacity capped cleanly at 4");

    return gFails ? 1 : 0;
}
