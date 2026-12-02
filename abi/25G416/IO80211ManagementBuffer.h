// Tahoe 25G416/25G422 ABI views of native-owned management buffer objects.
// Never instantiate or derive from these partial declarations.
#pragma once
#include <libkern/c++/OSObject.h>
#include <stddef.h>
#include <stdint.h>

class IO80211Buffer : public OSObject {
    IO80211Buffer();
public:
    virtual void returnBuffer();                         // 0x118
    virtual void zero();
    virtual bool isZero() const;
    virtual size_t getLength() const;
    virtual void setLength(size_t);
    virtual size_t getCapacity() const;                  // 0x140
private:
    virtual void _cursor() __asm__("__ZN13IO80211Buffer9getCursorEv");
    virtual void _constCursor() __asm__("__ZNK13IO80211Buffer9getCursorEv");
public:
    virtual void *getBytesNoCopy();                      // 0x158
};

class IO80211BufferPool : public OSObject {
    IO80211BufferPool();
public:
    virtual IO80211Buffer *getBuffer();                  // 0x118
};

class IO80211Controller;
class IO80211VirtualInterface;

extern "C" IO80211BufferPool *itlGetMgmtFramePool(IO80211Controller *)
    __asm__("__ZN17IO80211Controller16getMgmtFramePoolEv");

// Consumes the pool-buffer lease on every path (returns buffer or transfers to peer manager).
extern "C" void itlSubmitMgmtFrame(IO80211VirtualInterface *, IO80211Buffer *, unsigned int, void *, unsigned long)
    __asm__("__ZN23IO80211VirtualInterface11bpfTapInputEP13IO80211BufferjPvm");
