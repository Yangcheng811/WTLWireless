// SPDX-License-Identifier: ISC
// MtkBtAltMac.hpp: Pure helpers for MediaTek MT7925 RAM-only Bluetooth BD_ADDR offset (HCI 0x1009 / 0xFC1A).
// Mirrors Linux drivers/bluetooth/btmtk.c::btmtk_set_bdaddr (0xFC1A, 6-byte LE bdaddr_t, volatile RAM only).
#pragma once
#include <stdint.h>
#include <string.h>

static constexpr uint16_t kMtkHciOpReadBdAddr = 0x1009u;
static constexpr uint16_t kMtkHciOpSetBdAddr = 0xFC1Au; // MediaTek vendor HCI: RAM-only BD_ADDR override (never writes eFuse/OTP)
static constexpr uint8_t kMtkHciEvCmdComplete = 0x0Eu;

enum MtkBtAltMacAction : uint8_t {
    MTK_BT_ALTMAC_SKIP = 0,
    MTK_BT_ALTMAC_APPLY = 1,
    MTK_BT_ALTMAC_ALREADY = 2,
    MTK_BT_ALTMAC_INVALID = 3,
};

inline bool mtkBtIsValidBdAddr(const uint8_t addr[6]) {
    if (!addr) return false;
    bool allZero = true, allFF = true;
    for (int i = 0; i < 6; i++) {
        if (addr[i] != 0x00u) allZero = false;
        if (addr[i] != 0xFFu) allFF = false;
    }
    return !allZero && !allFF;
}

// Resolve boot-arg offset delta:
//   - mtkbtaltmac=<n>: explicit integer override (0 disables even if -mtkbtaltmac is also present; 1..255 enables)
//   - -mtkbtaltmac: boolean flag, defaults to +1 on LAP LSB (e.g. AC:F2:3C:A0:F5:50 -> AC:F2:3C:A0:F5:51)
inline uint8_t mtkBtResolveAltMacDelta(bool hasFlag, bool hasVal, int32_t val) {
    if (hasVal) {
        if (val <= 0 || val > 255) return 0u;
        return (uint8_t)val;
    }
    return hasFlag ? 1u : 0u;
}

// Offset only the LAP least-significant byte (addr[0] in HCI little-endian wire order) modulo 256 so the
// OUI (addr[5..3]), unicast bit (addr[5] & 1), and non-LSB bytes stay untouched.
inline bool mtkBtComputeAltBdAddr(const uint8_t orig[6], uint8_t delta, uint8_t out[6]) {
    if (!mtkBtIsValidBdAddr(orig) || !out || delta == 0u) return false;
    memcpy(out, orig, 6);
    out[0] = (uint8_t)(orig[0] + delta);
    return mtkBtIsValidBdAddr(out);
}

// Format HCI little-endian BD_ADDR (addr[5] = MSB .. addr[0] = LSB) as "XX:XX:XX:XX:XX:XX".
inline void mtkBtFormatBdAddr(const uint8_t addr[6], char out[18]) {
    if (!addr || !out) return;
    static constexpr char kHex[] = "0123456789ABCDEF";
    char *p = out;
    for (int i = 5; i >= 0; i--) {
        *p++ = kHex[(addr[i] >> 4) & 0xFu];
        *p++ = kHex[addr[i] & 0xFu];
        if (i > 0) *p++ = ':';
    }
    *p = '\0';
}

inline uint16_t mtkBtBuildReadBdAddrCmd(uint8_t out[3]) {
    out[0] = (uint8_t)(kMtkHciOpReadBdAddr & 0xFFu);
    out[1] = (uint8_t)(kMtkHciOpReadBdAddr >> 8);
    out[2] = 0u;
    return 3u;
}

inline uint16_t mtkBtBuildSetBdAddrCmd(const uint8_t addr[6], uint8_t out[9]) {
    out[0] = (uint8_t)(kMtkHciOpSetBdAddr & 0xFFu);
    out[1] = (uint8_t)(kMtkHciOpSetBdAddr >> 8);
    out[2] = 6u;
    memcpy(out + 3, addr, 6);
    return 9u;
}

inline bool mtkBtParseCmdCompleteStatus(const uint8_t *ev, uint32_t evLen, uint16_t wantOpcode, uint8_t *statusOut) {
    if (!ev || evLen < 6u) return false;
    if (ev[0] != kMtkHciEvCmdComplete || ev[1] < 4u) return false;
    uint16_t op = (uint16_t)(ev[3] | ((uint16_t)ev[4] << 8));
    if (op != wantOpcode) return false;
    if (statusOut) *statusOut = ev[5];
    return ev[5] == 0u;
}

inline bool mtkBtParseReadBdAddrResp(const uint8_t *ev, uint32_t evLen, uint8_t *statusOut, uint8_t addrOut[6]) {
    if (!mtkBtParseCmdCompleteStatus(ev, evLen, kMtkHciOpReadBdAddr, statusOut)) return false;
    if (evLen < 12u || ev[1] < 10u || !addrOut) return false;
    memcpy(addrOut, ev + 6, 6);
    return mtkBtIsValidBdAddr(addrOut);
}

// Idempotent decision across same-boot re-enumeration or warm-path probes:
// if cur already equals cachedOrig + delta, report ALREADY instead of adding delta a second time.
inline MtkBtAltMacAction mtkBtDecideAltMac(const uint8_t cur[6], bool haveCachedOrig, const uint8_t cachedOrig[6],
                                           uint8_t delta, uint8_t origOut[6], uint8_t targetOut[6]) {
    if (delta == 0u) return MTK_BT_ALTMAC_SKIP;
    if (!mtkBtIsValidBdAddr(cur) || !origOut || !targetOut) return MTK_BT_ALTMAC_INVALID;
    if (haveCachedOrig && mtkBtIsValidBdAddr(cachedOrig)) {
        uint8_t expected[6] = {};
        if (mtkBtComputeAltBdAddr(cachedOrig, delta, expected) && memcmp(cur, expected, 6) == 0) {
            memcpy(origOut, cachedOrig, 6);
            memcpy(targetOut, expected, 6);
            return MTK_BT_ALTMAC_ALREADY;
        }
    }
    memcpy(origOut, cur, 6);
    if (!mtkBtComputeAltBdAddr(cur, delta, targetOut)) return MTK_BT_ALTMAC_INVALID;
    return MTK_BT_ALTMAC_APPLY;
}
