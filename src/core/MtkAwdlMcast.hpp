// SPDX-License-Identifier: ISC
// MtkAwdlMcast.hpp: Pure helpers for AWDL no-ACK multicast TX tail-guard & multi-slot retry.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// Minimum remaining ROC dwell (ms) to send a no-ACK multicast frame (e.g. mDNS ff02::fb)
// plus its +12 ms in-window retry before the peer's EAW ends (ROC dwell includes ~11..16 ms
// post-EAW padding after the peer hops off channel).
static constexpr uint32_t kMtkAwdlMcastRetryDelayMs = 12u;
static constexpr uint32_t kMtkAwdlMcastTailGuardMs = 26u;
static constexpr uint32_t kMtkAwdlMcastRetryCap = 4u;
static constexpr uint16_t kMtkAwdlMcastMaxFrame = 1600u;

inline bool mtkAwdlIsMcastFrame(const uint8_t *frame, uint32_t len) {
    return frame != nullptr && len >= 40u && (frame[4] & 1u) != 0u;
}

// Fast-path immediate TX in opAwdlTxData() is safe for unicast (ACKed) or hardware MCC.
// Multicast in ROC / home-channel TDM mode routes through awdlTxQ + awdlService() so it
// respects peer EAW timing, ROC tail-guard, and +12 ms retry.
inline bool mtkAwdlFastPathAllowed(bool isUnicast, uint8_t mccState) {
    return isUnicast || mccState == 2u;
}

inline bool mtkAwdlMcastCanTxInRoc(int32_t remMs, uint8_t pktCh, uint8_t rocCh, bool peerSchedValid) {
    if (remMs < (int32_t)kMtkAwdlMcastTailGuardMs) return false;
    // Without a locked peer schedule, avoid burning a 5 GHz mDNS frame on an unaligned 2.4 GHz slot.
    if (!peerSchedValid && pktCh > 14u && rocCh <= 14u) return false;
    return true;
}

struct MtkAwdlMcastRetrySlot {
    bool pending = false;
    uint32_t dueAt = 0;
    uint16_t len = 0;
    uint8_t ch = 0;
    uint8_t buf[kMtkAwdlMcastMaxFrame] = {};
};

struct MtkAwdlMcastRetryRing {
    MtkAwdlMcastRetrySlot slots[kMtkAwdlMcastRetryCap] = {};
    uint32_t nextOverwrite = 0;

    void clear() {
        for (uint32_t i = 0; i < kMtkAwdlMcastRetryCap; i++) slots[i].pending = false;
        nextOverwrite = 0;
    }

    bool arm(const uint8_t *frame, uint16_t len, uint8_t ch, uint32_t nowTicks) {
        if (!mtkAwdlIsMcastFrame(frame, len) || len > kMtkAwdlMcastMaxFrame) return false;
        uint32_t idx = kMtkAwdlMcastRetryCap;
        for (uint32_t i = 0; i < kMtkAwdlMcastRetryCap; i++) {
            if (!slots[i].pending) {
                idx = i;
                break;
            }
        }
        if (idx == kMtkAwdlMcastRetryCap) {
            idx = nextOverwrite++ % kMtkAwdlMcastRetryCap;
        }
        MtkAwdlMcastRetrySlot &s = slots[idx];
        s.pending = true;
        s.dueAt = nowTicks + kMtkAwdlMcastRetryDelayMs;
        s.len = len;
        s.ch = ch;
        memcpy(s.buf, frame, len);
        return true;
    }

    bool hasPending() const {
        for (uint32_t i = 0; i < kMtkAwdlMcastRetryCap; i++) {
            if (slots[i].pending) return true;
        }
        return false;
    }

    int findDue(uint32_t nowTicks) const {
        int best = -1;
        for (uint32_t i = 0; i < kMtkAwdlMcastRetryCap; i++) {
            if (!slots[i].pending) continue;
            if ((int32_t)(nowTicks - slots[i].dueAt) < 0) continue;
            if (best < 0 || (int32_t)(slots[i].dueAt - slots[best].dueAt) < 0) best = (int)i;
        }
        return best;
    }

    bool hasDue(uint32_t nowTicks) const {
        return findDue(nowTicks) >= 0;
    }

    void consume(int idx) {
        if (idx >= 0 && (uint32_t)idx < kMtkAwdlMcastRetryCap) slots[idx].pending = false;
    }

    void clearChannelMismatch(uint8_t curCh) {
        for (uint32_t i = 0; i < kMtkAwdlMcastRetryCap; i++) {
            if (slots[i].pending && slots[i].ch != curCh) slots[i].pending = false;
        }
    }
};
