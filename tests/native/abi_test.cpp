// <wtl> project: wtlwireless | file: tests/native/abi_test.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Host unit tests for src/native/MtkNativeAbi.hpp using minimal libkern OSContainer mocks.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

// Minimal libkern OSObject / container mocks so MtkNativeAbi.hpp compiles directly on host.
struct OSObject {
    virtual ~OSObject() = default;
    virtual void release() {}
};

struct OSString : OSObject {
    std::string val;
    explicit OSString(const char *s) : val(s ? s : "") {}
    unsigned getLength() const { return (unsigned)val.size(); }
    const char *getCStringNoCopy() const { return val.c_str(); }
};

struct OSSymbol : OSString {
    explicit OSSymbol(const char *s) : OSString(s) {}
};

struct OSNumber : OSObject {
    unsigned val;
    explicit OSNumber(unsigned v) : val(v) {}
    unsigned unsigned32BitValue() const { return val; }
};

struct OSArray : OSObject {
    std::vector<OSObject *> items;
    unsigned getCount() const { return (unsigned)items.size(); }
    OSObject *getObject(unsigned i) const { return i < items.size() ? items[i] : nullptr; }
    void add(OSObject *o) { items.push_back(o); }
};

struct OSDictionary : OSObject {
    std::vector<std::pair<OSSymbol *, OSObject *>> entries;
    unsigned getCount() const { return (unsigned)entries.size(); }
    void set(OSSymbol *k, OSObject *v) { entries.emplace_back(k, v); }
    OSObject *getObject(const char *key) const {
        for (const auto &e : entries)
            if (!strcmp(e.first->getCStringNoCopy(), key)) return e.second;
        return nullptr;
    }
    OSObject *getObject(const OSSymbol *key) const { return key ? getObject(key->getCStringNoCopy()) : nullptr; }
};

struct OSCollectionIterator : OSObject {
    const OSDictionary *dict;
    size_t idx = 0;
    explicit OSCollectionIterator(const OSDictionary *d) : dict(d) {}
    static OSCollectionIterator *withCollection(const OSDictionary *d) { return new OSCollectionIterator(d); }
    OSObject *getNextObject() { return idx < dict->entries.size() ? dict->entries[idx++].first : nullptr; }
    void release() override { delete this; }
};

#define OSDynamicCast(type, obj) dynamic_cast<type *>(obj)
#define MTK_NATIVE_ABI_HOST_TEST 1
#include "../../src/native/MtkNativeAbi.hpp"

struct SizeEntry {
    const char *name;
    unsigned size;
};

static const SizeEntry kTahoeSizes[] = {
    {"IO80211CommandGate", 24},
    {"IO80211Controller", 296},
    {"IO80211InfraInterface", 304},
    {"IO80211InfraProtocol", 304},
    {"IO80211SkywalkInterface", 296},
    {"IO80211WorkQueue", 80},
    {"IOSkywalkEthernetInterface", 288},
    {"IOSkywalkInterface", 176},
    {"IOSkywalkNetworkInterface", 224},
    {"IOSkywalkPacketBufferPool", 192},
    {"IOSkywalkPacketQueue", 216},
    {"IOSkywalkRxCompletionQueue", 312},
    {"IOSkywalkRxSubmissionQueue", 336},
    {"IOSkywalkTxCompletionQueue", 312},
    {"IOSkywalkTxSubmissionQueue", 360},
};

struct AbiFixture {
    std::vector<OSObject *> owned;
    OSDictionary *abi = nullptr;

    template <typename T, typename... Args>
    T *make(Args &&...args) {
        T *p = new T(std::forward<Args>(args)...);
        owned.push_back(p);
        return p;
    }

    OSDictionary *makeBuild(const char *buildName, const char *xnuTag, const SizeEntry *sizes, size_t nSizes) {
        auto *b = make<OSDictionary>();
        b->set(make<OSSymbol>("Build"), make<OSString>(buildName));
        b->set(make<OSSymbol>("Xnu"), make<OSString>(xnuTag));
        auto *sz = make<OSDictionary>();
        for (size_t i = 0; i < nSizes; i++) sz->set(make<OSSymbol>(sizes[i].name), make<OSNumber>(sizes[i].size));
        b->set(make<OSSymbol>("Sizes"), sz);
        return b;
    }

    ~AbiFixture() {
        for (OSObject *p : owned) delete p;
    }
};

static unsigned tahoeSizeLookup(const char *name) {
    for (const auto &e : kTahoeSizes)
        if (!strcmp(e.name, name)) return e.size;
    return 0;
}

int main() {
    AbiFixture f;
    f.abi = f.make<OSDictionary>();
    auto *builds = f.make<OSArray>();
    builds->add(f.makeBuild("25G416", "xnu-12377.161.15.702.13~1", kTahoeSizes, sizeof(kTahoeSizes) / sizeof(kTahoeSizes[0])));
    builds->add(f.makeBuild("25G429", "xnu-12377.161.15.702.20~3", kTahoeSizes, sizeof(kTahoeSizes) / sizeof(kTahoeSizes[0])));
    f.abi->set(f.make<OSSymbol>("Builds"), builds);

    const char *k2674 = "Darwin Kernel Version 25.6.0: Thu Dec 10 00:00:00 PST 2026; root:xnu-12377.161.15.702.20~3/RELEASE_X86_64";
    const char *k2675 = "Darwin Kernel Version 25.6.0: Tue Dec 22 00:00:00 PST 2026; root:xnu-12377.161.15.703.11~1/RELEASE_X86_64";
    const char *kMac27 = "Darwin Kernel Version 26.0.0: Mon Jun 01 00:00:00 PDT 2027; root:xnu-13000.0.0~1/RELEASE_X86_64";
    const char *kSeq15 = "Darwin Kernel Version 24.6.0: Mon Nov 10 00:00:00 PST 2025; root:xnu-11417.140.69~1/RELEASE_X86_64";

    // 1. Exact XNU hit -> ok, not generalized, exact build name.
    {
        auto r = mtkNativeAbiCheck(k2674, f.abi, tahoeSizeLookup);
        assert(r.ok && !r.generalized);
        assert(!strcmp(r.build, "25G429"));
    }

    // 2. Exact XNU hit with a mutated class size -> safely rejected (does not bypass via fallback).
    {
        auto broken = [](const char *name) -> unsigned {
            if (!strcmp(name, "IO80211Controller")) return 312;
            return tahoeSizeLookup(name);
        };
        auto r = mtkNativeAbiCheck(k2674, f.abi, broken);
        assert(!r.ok);
        assert(strstr(r.why, "IO80211Controller") != nullptr);
    }

    // 3. Unknown Darwin 25.x (e.g. macOS 26.7.5) with all live class sizes matching -> accepted, newest build marked with '+'.
    {
        auto r = mtkNativeAbiCheck(k2675, f.abi, tahoeSizeLookup);
        assert(r.ok && r.generalized);
        assert(!strcmp(r.build, "25G429+"));
        assert(strstr(r.why, "25G429") != nullptr);
    }

    // 4. Unknown Darwin 25.x with ANY single class size mismatch or missing class -> safely rejected.
    {
        auto mutated = [](const char *name) -> unsigned {
            if (!strcmp(name, "IOSkywalkTxSubmissionQueue")) return 368;
            return tahoeSizeLookup(name);
        };
        auto r = mtkNativeAbiCheck(k2675, f.abi, mutated);
        assert(!r.ok);
        assert(strstr(r.why, "IOSkywalkTxSubmissionQueue") != nullptr);

        auto missing = [](const char *name) -> unsigned {
            if (!strcmp(name, "IO80211WorkQueue")) return 0;
            return tahoeSizeLookup(name);
        };
        auto r2 = mtkNativeAbiCheck(k2675, f.abi, missing);
        assert(!r2.ok);
        assert(strstr(r2.why, "IO80211WorkQueue") != nullptr);
    }

    // 5. Cross-major Darwin versions (Darwin 26.x or Darwin 24.x on a Tahoe kext) -> safely rejected even if sizes match.
    {
        auto r26 = mtkNativeAbiCheck(kMac27, f.abi, tahoeSizeLookup);
        assert(!r26.ok);
        assert(strstr(r26.why, "Darwin Kernel Version 25.") != nullptr);

        auto r24 = mtkNativeAbiCheck(kSeq15, f.abi, tahoeSizeLookup);
        assert(!r24.ok);
        assert(strstr(r24.why, "Darwin Kernel Version 25.") != nullptr);

        // Sequoia build (Darwin 24. prefix) accepts unknown Darwin 24.x when sizes match, and rejects Darwin 25.x.
        auto rSeqOk = mtkNativeAbiCheck(kSeq15, f.abi, tahoeSizeLookup, false, "Darwin Kernel Version 24.");
        assert(rSeqOk.ok && rSeqOk.generalized && !strcmp(rSeqOk.build, "25G429+"));
        auto rSeqRej = mtkNativeAbiCheck(k2675, f.abi, tahoeSizeLookup, false, "Darwin Kernel Version 24.");
        assert(!rSeqRej.ok);
    }

    // 6. Strict mode (mtknativeabi=strict) rejects unknown XNU even on Darwin 25.x with matching sizes.
    {
        auto rStrict = mtkNativeAbiCheck(k2675, f.abi, tahoeSizeLookup, true);
        assert(!rStrict.ok);
        assert(strstr(rStrict.why, "strict") != nullptr);

        // Strict mode still accepts an exact XNU hit.
        auto rStrictExact = mtkNativeAbiCheck(k2674, f.abi, tahoeSizeLookup, true);
        assert(rStrictExact.ok && !rStrictExact.generalized && !strcmp(rStrictExact.build, "25G429"));
    }

    // 7. Empty Sizes dictionary never vacuously passes.
    {
        AbiFixture empty;
        empty.abi = empty.make<OSDictionary>();
        auto *eb = empty.make<OSArray>();
        eb->add(empty.makeBuild("25G999", "xnu-99999~1", nullptr, 0));
        empty.abi->set(empty.make<OSSymbol>("Builds"), eb);
        auto r = mtkNativeAbiCheck(k2675, empty.abi, tahoeSizeLookup);
        assert(!r.ok);
    }

    puts("abi_test: all 7 MtkNativeAbi guard scenarios passed");
    return 0;
}
