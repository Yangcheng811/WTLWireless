// <wtl> project: wtlwireless | file: src/native/MtkNativeAbi.hpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// The runtime ABI guard. This kext subclasses private classes of IO80211Family and IOSkywalkFamily with headers generated
// from one build's kernel collection (abi/<build>/), so it checks the running kernel before engaging:
//   1. Exact XNU allow-list match (MtkNativeAbi.Builds): if the running kernel's version string contains an entry's Xnu tag,
//      every class size recorded for that entry must equal OSMetaClass::getClassSize() of the live class.
//   2. Same-generation Darwin fallback (default; disable via boot-arg mtknativeabi=strict): if no exact Xnu tag matches
//      (e.g. a minor macOS 26.x security update), require the same Darwin major generation ("Darwin Kernel Version 25." for
//      Tahoe, "Darwin Kernel Version 24." for Sequoia) and verify EVERY recorded class size against live
//      OSMetaClass::getClassSize() (newest entry first). Any class-size mismatch or cross-major kernel safely declines, and
//      the core starts its Ethernet front end instead without risking a kernel panic.
#pragma once
#ifndef MTK_NATIVE_ABI_HOST_TEST
#include <IOKit/IOService.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/version.h>
#include <libkern/libkern.h>
#endif
#include <string.h>

#if defined(MTK_ABI_SEQUOIA)
#define MTK_NATIVE_DARWIN_PREFIX "Darwin Kernel Version 24."
#else
#define MTK_NATIVE_DARWIN_PREFIX "Darwin Kernel Version 25."
#endif

// the kernel's string.h has no strstr
inline bool mtkNativeContains(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    size_t n = strlen(needle);
    if (!n) return false;
    for (const char *p = hay; *p; p++)
        if (!strncmp(p, needle, n)) return true;
    return false;
}

struct MtkNativeAbiResult {
    bool ok;
    bool generalized;   // true when accepted via same-generation Darwin + live class-size verification
    char build[20];     // matching allow-list entry (e.g. "25G429", or "25G429+" on fallback)
    char why[160];      // failure reason, or fallback summary when generalized
};

template <typename SizeOf>
inline bool mtkNativeVerifySizes(OSDictionary *sizes, const char *buildName, SizeOf &sizeOf, char *err, size_t errCap) {
    if (!sizes || !sizes->getCount()) {
        snprintf(err, errCap, "%s: empty class size table", buildName);
        return false;
    }
    OSCollectionIterator *it = OSCollectionIterator::withCollection(sizes);
    if (!it) {
        snprintf(err, errCap, "no memory");
        return false;
    }
    while (OSSymbol *key = OSDynamicCast(OSSymbol, it->getNextObject())) {
        OSNumber *want = OSDynamicCast(OSNumber, sizes->getObject(key));
        unsigned have = sizeOf(key->getCStringNoCopy());
        if (!want || !have || have != want->unsigned32BitValue()) {
            snprintf(err, errCap, "%s: class size %u, %s expects %u", key->getCStringNoCopy(), have,
                     buildName, want ? want->unsigned32BitValue() : 0u);
            it->release();
            return false;
        }
    }
    it->release();
    return true;
}

// Pure on purpose (no registry reads inside): host tests feed it fake inputs. sizeOf returns 0 for a class that does not exist.
template <typename SizeOf>
inline MtkNativeAbiResult mtkNativeAbiCheck(const char *kernelVersion, OSDictionary *abi, SizeOf sizeOf,
                                            bool strict = false,
                                            const char *darwinPrefix = MTK_NATIVE_DARWIN_PREFIX) {
    MtkNativeAbiResult r = {};
    if (!kernelVersion) kernelVersion = "";
    OSArray *builds = abi ? OSDynamicCast(OSArray, abi->getObject("Builds")) : nullptr;
    if (!builds || !builds->getCount()) {
        snprintf(r.why, sizeof(r.why), "no allow-listed build in MtkNativeAbi");
        return r;
    }
    // Pass 1: exact Xnu tag match.
    for (unsigned i = 0; i < builds->getCount(); i++) {
        OSDictionary *b = OSDynamicCast(OSDictionary, builds->getObject(i));
        OSString *xnu = b ? OSDynamicCast(OSString, b->getObject("Xnu")) : nullptr;
        OSString *name = b ? OSDynamicCast(OSString, b->getObject("Build")) : nullptr;
        OSDictionary *sizes = b ? OSDynamicCast(OSDictionary, b->getObject("Sizes")) : nullptr;
        if (!xnu || !name || !sizes || !xnu->getLength() || !mtkNativeContains(kernelVersion, xnu->getCStringNoCopy())) continue;
        strlcpy(r.build, name->getCStringNoCopy(), sizeof(r.build));
        if (!mtkNativeVerifySizes(sizes, r.build, sizeOf, r.why, sizeof(r.why))) return r;
        r.ok = true;
        return r;
    }
    // "Darwin Kernel Version 25.6.0: ...; root:xnu-12377.161.15.700.19~2/RELEASE_X86_64": keep the xnu tag for the log
    const char *tag = kernelVersion;
    while (*tag && strncmp(tag, "xnu-", 4)) tag++;
    const char *label = *tag ? tag : kernelVersion;
    if (strict) {
        snprintf(r.why, sizeof(r.why), "kernel %s is not in the allow-list (strict)", label);
        return r;
    }
    // Pass 2: same-generation Darwin fallback, guarded by live OSMetaClass::getClassSize() across all tracked classes.
    if (!darwinPrefix || !mtkNativeContains(kernelVersion, darwinPrefix)) {
        snprintf(r.why, sizeof(r.why), "kernel %s does not match %s", label, darwinPrefix ? darwinPrefix : "");
        return r;
    }
    char firstErr[160] = {};
    for (unsigned i = builds->getCount(); i > 0; i--) {
        OSDictionary *b = OSDynamicCast(OSDictionary, builds->getObject(i - 1));
        OSString *name = b ? OSDynamicCast(OSString, b->getObject("Build")) : nullptr;
        OSDictionary *sizes = b ? OSDynamicCast(OSDictionary, b->getObject("Sizes")) : nullptr;
        if (!name || !sizes || !sizes->getCount()) continue;
        char err[160] = {};
        if (mtkNativeVerifySizes(sizes, name->getCStringNoCopy(), sizeOf, err, sizeof(err))) {
            snprintf(r.build, sizeof(r.build), "%s+", name->getCStringNoCopy());
            snprintf(r.why, sizeof(r.why), "generalized %s matched all %u live class sizes of %s",
                     label, sizes->getCount(), name->getCStringNoCopy());
            r.ok = true;
            r.generalized = true;
            return r;
        }
        if (!firstErr[0]) strlcpy(firstErr, err, sizeof(firstErr));
    }
    if (firstErr[0]) {
        strlcpy(r.why, firstErr, sizeof(r.why));
    } else {
        snprintf(r.why, sizeof(r.why), "kernel %s has no valid build sizes in MtkNativeAbi", label);
    }
    return r;
}

#ifndef MTK_NATIVE_ABI_HOST_TEST
// The live lookup: a class that is not registered reads as size 0.
inline unsigned mtkNativeClassSize(const char *name) {
    const OSSymbol *sym = OSSymbol::withCString(name);
    if (!sym) return 0;
    const OSMetaClass *mc = OSMetaClass::getMetaClassWithName(sym);
    sym->release();
    return mc ? mc->getClassSize() : 0;
}
#endif
