// SPDX-License-Identifier: ISC
// Host unit tests for MT7925 RAM-only Bluetooth BD_ADDR offset helpers (MtkBtAltMac.hpp).
#include "../src/bt/MtkBtAltMac.hpp"
#include <stdio.h>
#include <string.h>

static int gFails = 0;

static void check(bool cond, const char *name) {
    if (cond) {
        printf("ok   %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        gFails++;
    }
}

int main() {
    // 1. Boot-arg resolution
    check(mtkBtResolveAltMacDelta(false, false, 0) == 0, "disabled by default");
    check(mtkBtResolveAltMacDelta(true, false, 0) == 1, "-mtkbtaltmac defaults to +1");
    check(mtkBtResolveAltMacDelta(false, true, 3) == 3, "mtkbtaltmac=3 sets delta 3");
    check(mtkBtResolveAltMacDelta(true, true, 0) == 0, "mtkbtaltmac=0 overrides -mtkbtaltmac");
    check(mtkBtResolveAltMacDelta(true, true, -1) == 0, "negative delta safely disables");
    check(mtkBtResolveAltMacDelta(true, true, 256) == 0, "out-of-range delta safely disables");
    check(mtkBtResolveAltMacDelta(false, true, 255) == 255, "max valid delta 255");

    // 2. BD_ADDR validation & formatting (AC:F2:3C:A0:F5:50 in HCI little-endian wire order)
    const uint8_t factory[6] = {0x50, 0xF5, 0xA0, 0x3C, 0xF2, 0xAC};
    const uint8_t zero[6] = {0, 0, 0, 0, 0, 0};
    const uint8_t bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    check(mtkBtIsValidBdAddr(factory), "factory addr valid");
    check(!mtkBtIsValidBdAddr(zero), "all-zero rejected");
    check(!mtkBtIsValidBdAddr(bcast), "all-FF rejected");

    char s[18] = {};
    mtkBtFormatBdAddr(factory, s);
    check(strcmp(s, "AC:F2:3C:A0:F5:50") == 0, "format LE bdaddr as AC:F2:3C:A0:F5:50");

    // 3. Offset computation (LAP LSB only, no carry into upper bytes or OUI)
    uint8_t alt[6] = {};
    check(mtkBtComputeAltBdAddr(factory, 1, alt), "compute +1");
    mtkBtFormatBdAddr(alt, s);
    check(strcmp(s, "AC:F2:3C:A0:F5:51") == 0, "AC:F2:3C:A0:F5:50 + 1 == AC:F2:3C:A0:F5:51");
    check(memcmp(alt + 1, factory + 1, 5) == 0, "upper 5 bytes / OUI untouched");

    const uint8_t wrapIn[6] = {0xFF, 0xF5, 0xA0, 0x3C, 0xF2, 0xAC};
    check(mtkBtComputeAltBdAddr(wrapIn, 1, alt), "wrap 0xFF + 1 without carry");
    mtkBtFormatBdAddr(alt, s);
    check(strcmp(s, "AC:F2:3C:A0:F5:00") == 0, "wrap keeps upper bytes intact");

    const uint8_t almostFF[6] = {0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    check(!mtkBtComputeAltBdAddr(almostFF, 1, alt), "reject offset that yields FF:FF:FF:FF:FF:FF");
    check(!mtkBtComputeAltBdAddr(factory, 0, alt), "reject delta 0");

    // 4. HCI command builders & response parsers
    uint8_t rdCmd[3] = {};
    check(mtkBtBuildReadBdAddrCmd(rdCmd) == 3 && rdCmd[0] == 0x09 && rdCmd[1] == 0x10 && rdCmd[2] == 0x00,
          "Read_BD_ADDR command wire bytes");

    const uint8_t expectAlt[6] = {0x51, 0xF5, 0xA0, 0x3C, 0xF2, 0xAC};
    uint8_t wrCmd[9] = {};
    check(mtkBtBuildSetBdAddrCmd(expectAlt, wrCmd) == 9 &&
              wrCmd[0] == 0x1A && wrCmd[1] == 0xFC && wrCmd[2] == 0x06 &&
              memcmp(wrCmd + 3, expectAlt, 6) == 0,
          "MTK 0xFC1A command wire bytes (LE payload)");

    const uint8_t rdEvOk[12] = {0x0E, 0x0A, 0x01, 0x09, 0x10, 0x00, 0x50, 0xF5, 0xA0, 0x3C, 0xF2, 0xAC};
    uint8_t st = 0xFF, parsed[6] = {};
    check(mtkBtParseReadBdAddrResp(rdEvOk, sizeof(rdEvOk), &st, parsed) && st == 0 && memcmp(parsed, factory, 6) == 0,
          "parse valid Read_BD_ADDR Command Complete");

    const uint8_t rdEvErr[12] = {0x0E, 0x0A, 0x01, 0x09, 0x10, 0x0C, 0x50, 0xF5, 0xA0, 0x3C, 0xF2, 0xAC};
    check(!mtkBtParseReadBdAddrResp(rdEvErr, sizeof(rdEvErr), &st, parsed) && st == 0x0C,
          "reject non-zero Read_BD_ADDR status");

    const uint8_t rdEvShort[10] = {0x0E, 0x08, 0x01, 0x09, 0x10, 0x00, 0x50, 0xF5, 0xA0, 0x3C};
    check(!mtkBtParseReadBdAddrResp(rdEvShort, sizeof(rdEvShort), &st, parsed), "reject truncated Read_BD_ADDR event");

    const uint8_t wrEvOk[6] = {0x0E, 0x04, 0x01, 0x1A, 0xFC, 0x00};
    check(mtkBtParseCmdCompleteStatus(wrEvOk, sizeof(wrEvOk), kMtkHciOpSetBdAddr, &st) && st == 0,
          "parse 0xFC1A Command Complete OK");

    const uint8_t wrEvBadOp[6] = {0x0E, 0x04, 0x01, 0x01, 0x10, 0x00};
    check(!mtkBtParseCmdCompleteStatus(wrEvBadOp, sizeof(wrEvBadOp), kMtkHciOpSetBdAddr, &st),
          "reject mismatched opcode");

    // 5. Idempotent decision across same-boot re-enumeration / warm-path probes
    uint8_t origOut[6] = {}, targetOut[6] = {};
    check(mtkBtDecideAltMac(factory, false, nullptr, 0, origOut, targetOut) == MTK_BT_ALTMAC_SKIP,
          "delta 0 -> SKIP");
    check(mtkBtDecideAltMac(factory, false, nullptr, 1, origOut, targetOut) == MTK_BT_ALTMAC_APPLY &&
              memcmp(origOut, factory, 6) == 0 && memcmp(targetOut, expectAlt, 6) == 0,
          "first apply: factory -> factory+1");
    check(mtkBtDecideAltMac(expectAlt, true, factory, 1, origOut, targetOut) == MTK_BT_ALTMAC_ALREADY &&
              memcmp(origOut, factory, 6) == 0 && memcmp(targetOut, expectAlt, 6) == 0,
          "re-enum with already-offset addr -> ALREADY (no +2 drift)");
    check(mtkBtDecideAltMac(factory, true, factory, 1, origOut, targetOut) == MTK_BT_ALTMAC_APPLY &&
              memcmp(targetOut, expectAlt, 6) == 0,
          "re-enum after chip reset back to factory -> APPLY again");
    check(mtkBtDecideAltMac(zero, false, nullptr, 1, origOut, targetOut) == MTK_BT_ALTMAC_INVALID,
          "invalid cur addr -> INVALID");

    return gFails ? 1 : 0;
}
