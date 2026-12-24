// <wtl> project: wtlwireless | file: src/core/MtkP256.c | author: watchthelight </wtl>
// SPDX-License-Identifier: MIT
//
// Constant-time i31 arithmetic and NIST P-256 (secp256r1 / Group 19) elliptic curve operations.
// Ported from BearSSL (Copyright (c) 2016-2017 Thomas Pornin <pornin@bolet.org>, MIT License)
// with OpenBSD SAE extensions (decode_cmp, invert, simplified SWU, Hunting-and-Pecking).

#include "MtkP256.h"
#include "MtkCrypto.h"
#include <string.h>

const uint8_t mtk_p256_prime[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

const uint8_t mtk_p256_order[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
};

// ---------------------------------------------------------------- constant-time helpers

static inline uint32_t ct_not(uint32_t ctl) { return ctl ^ 1u; }
static inline uint32_t ct_mux(uint32_t ctl, uint32_t x, uint32_t y) { return y ^ (-ctl & (x ^ y)); }
static inline uint32_t ct_eq(uint32_t x, uint32_t y) { uint32_t q = x ^ y; return ct_not((q | -q) >> 31); }
static inline uint32_t ct_neq(uint32_t x, uint32_t y) { uint32_t q = x ^ y; return (q | -q) >> 31; }
static inline uint32_t ct_gt(uint32_t x, uint32_t y) {
    uint32_t z = y - x;
    return (z ^ ((x ^ y) & (x ^ z))) >> 31;
}
#define CT_GE(x, y) ct_not(ct_gt((y), (x)))
#define CT_LT(x, y) ct_gt((y), (x))

static inline int32_t ct_cmp(uint32_t x, uint32_t y) {
    return (int32_t)ct_gt(x, y) | -(int32_t)ct_gt(y, x);
}

// Pure unsigned arithmetic right shift: zero strict-aliasing or signed-shift UB.
#define ARSH(x, n)  (((uint32_t)(x) >> (n)) | ((-((uint32_t)(x) >> 31)) << (32 - (n))))
#define ARSHW(x, n) (((uint64_t)(x) >> (n)) | ((-((uint64_t)(x) >> 63)) << (64 - (n))))
#define MUL31(x, y) ((uint64_t)(x) * (uint64_t)(y))

static inline void br_ccopy(uint32_t ctl, void *dst, const void *src, size_t len) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (len-- > 0) {
        uint32_t x = *s++;
        uint32_t y = *d;
        *d++ = (uint8_t)ct_mux(ctl, x, y);
    }
}

void mtk_p256_ct_copy(uint32_t ctl, void *dst, const void *src, size_t len) {
    br_ccopy(ctl, dst, src, len);
}

// ---------------------------------------------------------------- i31 big integers

static inline uint32_t bit_length32(uint32_t x) {
    uint32_t k = ct_neq(x, 0), c;
    c = ct_gt(x, 0xFFFFu); x = ct_mux(c, x >> 16, x); k += c << 4;
    c = ct_gt(x, 0x00FFu); x = ct_mux(c, x >>  8, x); k += c << 3;
    c = ct_gt(x, 0x000Fu); x = ct_mux(c, x >>  4, x); k += c << 2;
    c = ct_gt(x, 0x0003u); x = ct_mux(c, x >>  2, x); k += c << 1;
    k += ct_gt(x, 0x0001u);
    return k;
}

static uint32_t i31_bit_length(const uint32_t *x, size_t xlen) {
    uint32_t tw = 0, twk = 0;
    while (xlen-- > 0) {
        uint32_t c = ct_eq(tw, 0);
        uint32_t w = x[xlen];
        tw = ct_mux(c, w, tw);
        twk = ct_mux(c, (uint32_t)xlen, twk);
    }
    return (twk << 5) + bit_length32(tw);
}

void mtk_i31_zero(uint32_t *x, uint32_t bit_len) {
    *x++ = bit_len;
    memset(x, 0, ((bit_len + 31u) >> 5) * sizeof(*x));
}

void mtk_i31_decode(uint32_t *x, const void *src, size_t len) {
    const uint8_t *buf = (const uint8_t *)src;
    size_t u = len, v = 1;
    uint32_t acc = 0;
    int acc_len = 0;
    while (u-- > 0) {
        uint32_t b = buf[u];
        acc |= (b << acc_len);
        acc_len += 8;
        if (acc_len >= 31) {
            x[v++] = acc & 0x7FFFFFFFu;
            acc_len -= 31;
            acc = b >> (8 - acc_len);
        }
    }
    if (acc_len != 0) x[v++] = acc;
    x[0] = i31_bit_length(x + 1, v - 1);
}

static inline void enc32be(void *dst, uint32_t x) {
    uint8_t *buf = (uint8_t *)dst;
    buf[0] = (uint8_t)(x >> 24);
    buf[1] = (uint8_t)(x >> 16);
    buf[2] = (uint8_t)(x >> 8);
    buf[3] = (uint8_t)x;
}

void mtk_i31_encode(void *dst, size_t len, const uint32_t *x) {
    size_t xlen = (x[0] + 31u) >> 5;
    if (xlen == 0) {
        memset(dst, 0, len);
        return;
    }
    uint8_t *buf = (uint8_t *)dst + len;
    size_t k = 1;
    uint32_t acc = 0;
    int acc_len = 0;
    while (len != 0) {
        uint32_t w = (k <= xlen) ? x[k] : 0;
        k++;
        if (acc_len == 0) {
            acc = w;
            acc_len = 31;
        } else {
            uint32_t z = acc | (w << acc_len);
            acc_len--;
            acc = w >> (31 - acc_len);
            if (len >= 4) {
                buf -= 4;
                len -= 4;
                enc32be(buf, z);
            } else {
                switch (len) {
                case 3: buf[-3] = (uint8_t)(z >> 16); /* fall through */
                case 2: buf[-2] = (uint8_t)(z >> 8);  /* fall through */
                case 1: buf[-1] = (uint8_t)z; break;
                }
                return;
            }
        }
    }
}

uint32_t mtk_i31_iszero(const uint32_t *x) {
    uint32_t z = 0;
    for (size_t u = (x[0] + 31u) >> 5; u > 0; u--) z |= x[u];
    return ~(z | -z) >> 31;
}

uint32_t mtk_i31_add(uint32_t *a, const uint32_t *b, uint32_t ctl) {
    uint32_t cc = 0;
    size_t m = (a[0] + 63u) >> 5;
    for (size_t u = 1; u < m; u++) {
        uint32_t aw = a[u], bw = b[u];
        uint32_t naw = aw + bw + cc;
        cc = naw >> 31;
        a[u] = ct_mux(ctl, naw & 0x7FFFFFFFu, aw);
    }
    return cc;
}

uint32_t mtk_i31_sub(uint32_t *a, const uint32_t *b, uint32_t ctl) {
    uint32_t cc = 0;
    size_t m = (a[0] + 63u) >> 5;
    for (size_t u = 1; u < m; u++) {
        uint32_t aw = a[u], bw = b[u];
        uint32_t naw = aw - bw - cc;
        cc = naw >> 31;
        a[u] = ct_mux(ctl, naw & 0x7FFFFFFFu, aw);
    }
    return cc;
}

static uint32_t br_divrem(uint32_t hi, uint32_t lo, uint32_t d, uint32_t *r) {
    uint32_t q = 0;
    uint32_t ch = ct_eq(hi, d);
    hi = ct_mux(ch, 0, hi);
    for (int k = 31; k > 0; k--) {
        int j = 32 - k;
        uint32_t w = (hi << j) | (lo >> k);
        uint32_t ctl = CT_GE(w, d) | (hi >> k);
        uint32_t hi2 = (w - d) >> j;
        uint32_t lo2 = lo - (d << k);
        hi = ct_mux(ctl, hi2, hi);
        lo = ct_mux(ctl, lo2, lo);
        q |= ctl << k;
    }
    uint32_t cf = CT_GE(lo, d) | hi;
    q |= cf;
    *r = ct_mux(cf, lo - d, lo);
    return q;
}

static inline uint32_t br_rem(uint32_t hi, uint32_t lo, uint32_t d) {
    uint32_t r;
    br_divrem(hi, lo, d, &r);
    return r;
}

static inline uint32_t br_div(uint32_t hi, uint32_t lo, uint32_t d) {
    uint32_t r;
    return br_divrem(hi, lo, d, &r);
}

static void i31_muladd_small(uint32_t *x, uint32_t z, const uint32_t *m) {
    uint32_t m_bitlen = m[0];
    if (m_bitlen == 0) return;
    if (m_bitlen <= 31) {
        uint32_t hi = x[1] >> 1;
        uint32_t lo = (x[1] << 31) | z;
        x[1] = br_rem(hi, lo, m[1]);
        return;
    }
    size_t mlen = (m_bitlen + 31u) >> 5;
    unsigned mblr = (unsigned)m_bitlen & 31u;
    uint32_t hi = x[mlen], a0, a1, b0;
    if (mblr == 0) {
        a0 = x[mlen];
        memmove(x + 2, x + 1, (mlen - 1) * sizeof(*x));
        x[1] = z;
        a1 = x[mlen];
        b0 = m[mlen];
    } else {
        a0 = ((x[mlen] << (31 - mblr)) | (x[mlen - 1] >> mblr)) & 0x7FFFFFFFu;
        memmove(x + 2, x + 1, (mlen - 1) * sizeof(*x));
        x[1] = z;
        a1 = ((x[mlen] << (31 - mblr)) | (x[mlen - 1] >> mblr)) & 0x7FFFFFFFu;
        b0 = ((m[mlen] << (31 - mblr)) | (m[mlen - 1] >> mblr)) & 0x7FFFFFFFu;
    }
    uint32_t g = br_div(a0 >> 1, a1 | (a0 << 31), b0);
    uint32_t q = ct_mux(ct_eq(a0, b0), 0x7FFFFFFFu, ct_mux(ct_eq(g, 0), 0, g - 1));
    uint32_t cc = 0, tb = 1;
    for (size_t u = 1; u <= mlen; u++) {
        uint32_t mw = m[u];
        uint64_t zl = MUL31(mw, q) + cc;
        cc = (uint32_t)(zl >> 31);
        uint32_t zw = (uint32_t)zl & 0x7FFFFFFFu;
        uint32_t xw = x[u];
        uint32_t nxw = xw - zw;
        cc += nxw >> 31;
        nxw &= 0x7FFFFFFFu;
        x[u] = nxw;
        tb = ct_mux(ct_eq(nxw, mw), tb, ct_gt(nxw, mw));
    }
    uint32_t over = ct_gt(cc, hi);
    uint32_t under = ~over & (tb | CT_LT(cc, hi));
    mtk_i31_add(x, m, over);
    mtk_i31_sub(x, m, under);
}

void mtk_i31_reduce(uint32_t *x, const uint32_t *a, const uint32_t *m) {
    uint32_t m_bitlen = m[0];
    size_t mlen = (m_bitlen + 31u) >> 5;
    x[0] = m_bitlen;
    if (m_bitlen == 0) return;

    uint32_t a_bitlen = a[0];
    size_t alen = (a_bitlen + 31u) >> 5;
    if (a_bitlen < m_bitlen) {
        memcpy(x + 1, a + 1, alen * sizeof(*a));
        for (size_t u = alen; u < mlen; u++) x[u + 1] = 0;
        return;
    }
    memcpy(x + 1, a + 2 + (alen - mlen), (mlen - 1) * sizeof(*a));
    x[mlen] = 0;
    for (size_t u = 1 + alen - mlen; u > 0; u--) i31_muladd_small(x, a[u], m);
}

int mtk_i31_decode_cmp(const void *src, size_t len, const uint32_t *m) {
    const uint8_t *buf = (const uint8_t *)src;
    size_t mlen = (m[0] + 31u) >> 5;
    size_t tlen = (mlen << 2);
    if (tlen < len) tlen = len;
    tlen += 4;
    uint32_t r = 0, acc = 0;
    size_t v = 1;
    int acc_len = 0;
    for (size_t u = 0; u < tlen; u++) {
        uint32_t b = (u < len) ? buf[len - 1 - u] : 0;
        acc |= (b << acc_len);
        acc_len += 8;
        if (acc_len >= 31) {
            uint32_t xw = acc & 0x7FFFFFFFu;
            acc_len -= 31;
            acc = b >> (8 - acc_len);
            if (v <= mlen) {
                uint32_t cc = (uint32_t)ct_cmp(xw, m[v]);
                r = ct_mux(ct_eq(cc, 0), r, cc);
            } else {
                r = ct_mux(ct_eq(xw, 0), r, 1);
            }
            v++;
        }
    }
    return (r == 0xFFFFFFFFu) ? -1 : (int)r;
}

// ---------------------------------------------------------------- P-256 field arithmetic (F256)

static uint32_t be8_to_le30(uint32_t *dst, const uint8_t *src, size_t len) {
    uint32_t acc = 0;
    int acc_len = 0;
    while (len-- > 0) {
        uint32_t b = src[len];
        if (acc_len < 22) {
            acc |= b << acc_len;
            acc_len += 8;
        } else {
            *dst++ = (acc | (b << acc_len)) & 0x3FFFFFFFu;
            acc = b >> (30 - acc_len);
            acc_len -= 22;
        }
    }
    return acc;
}

static void le30_to_be8(uint8_t *dst, size_t len, const uint32_t *src) {
    uint32_t acc = 0;
    int acc_len = 0;
    while (len-- > 0) {
        if (acc_len < 8) {
            uint32_t w = *src++;
            dst[len] = (uint8_t)(acc | (w << acc_len));
            acc = w >> (8 - acc_len);
            acc_len += 22;
        } else {
            dst[len] = (uint8_t)acc;
            acc >>= 8;
            acc_len -= 8;
        }
    }
}

static void mul9(uint32_t *d, const uint32_t *a, const uint32_t *b) {
    uint64_t t[17], cc = 0;
    t[ 0] = MUL31(a[0], b[0]);
    t[ 1] = MUL31(a[0], b[1]) + MUL31(a[1], b[0]);
    t[ 2] = MUL31(a[0], b[2]) + MUL31(a[1], b[1]) + MUL31(a[2], b[0]);
    t[ 3] = MUL31(a[0], b[3]) + MUL31(a[1], b[2]) + MUL31(a[2], b[1]) + MUL31(a[3], b[0]);
    t[ 4] = MUL31(a[0], b[4]) + MUL31(a[1], b[3]) + MUL31(a[2], b[2]) + MUL31(a[3], b[1]) + MUL31(a[4], b[0]);
    t[ 5] = MUL31(a[0], b[5]) + MUL31(a[1], b[4]) + MUL31(a[2], b[3]) + MUL31(a[3], b[2]) + MUL31(a[4], b[1]) + MUL31(a[5], b[0]);
    t[ 6] = MUL31(a[0], b[6]) + MUL31(a[1], b[5]) + MUL31(a[2], b[4]) + MUL31(a[3], b[3]) + MUL31(a[4], b[2]) + MUL31(a[5], b[1]) + MUL31(a[6], b[0]);
    t[ 7] = MUL31(a[0], b[7]) + MUL31(a[1], b[6]) + MUL31(a[2], b[5]) + MUL31(a[3], b[4]) + MUL31(a[4], b[3]) + MUL31(a[5], b[2]) + MUL31(a[6], b[1]) + MUL31(a[7], b[0]);
    t[ 8] = MUL31(a[0], b[8]) + MUL31(a[1], b[7]) + MUL31(a[2], b[6]) + MUL31(a[3], b[5]) + MUL31(a[4], b[4]) + MUL31(a[5], b[3]) + MUL31(a[6], b[2]) + MUL31(a[7], b[1]) + MUL31(a[8], b[0]);
    t[ 9] = MUL31(a[1], b[8]) + MUL31(a[2], b[7]) + MUL31(a[3], b[6]) + MUL31(a[4], b[5]) + MUL31(a[5], b[4]) + MUL31(a[6], b[3]) + MUL31(a[7], b[2]) + MUL31(a[8], b[1]);
    t[10] = MUL31(a[2], b[8]) + MUL31(a[3], b[7]) + MUL31(a[4], b[6]) + MUL31(a[5], b[5]) + MUL31(a[6], b[4]) + MUL31(a[7], b[3]) + MUL31(a[8], b[2]);
    t[11] = MUL31(a[3], b[8]) + MUL31(a[4], b[7]) + MUL31(a[5], b[6]) + MUL31(a[6], b[5]) + MUL31(a[7], b[4]) + MUL31(a[8], b[3]);
    t[12] = MUL31(a[4], b[8]) + MUL31(a[5], b[7]) + MUL31(a[6], b[6]) + MUL31(a[7], b[5]) + MUL31(a[8], b[4]);
    t[13] = MUL31(a[5], b[8]) + MUL31(a[6], b[7]) + MUL31(a[7], b[6]) + MUL31(a[8], b[5]);
    t[14] = MUL31(a[6], b[8]) + MUL31(a[7], b[7]) + MUL31(a[8], b[6]);
    t[15] = MUL31(a[7], b[8]) + MUL31(a[8], b[7]);
    t[16] = MUL31(a[8], b[8]);
    for (int i = 0; i < 17; i++) {
        uint64_t w = t[i] + cc;
        d[i] = (uint32_t)w & 0x3FFFFFFFu;
        cc = w >> 30;
    }
    d[17] = (uint32_t)cc;
}

static void square9(uint32_t *d, const uint32_t *a) {
    uint64_t t[17], cc = 0;
    t[ 0] = MUL31(a[0], a[0]);
    t[ 1] = ((MUL31(a[0], a[1])) << 1);
    t[ 2] = MUL31(a[1], a[1]) + ((MUL31(a[0], a[2])) << 1);
    t[ 3] = ((MUL31(a[0], a[3]) + MUL31(a[1], a[2])) << 1);
    t[ 4] = MUL31(a[2], a[2]) + ((MUL31(a[0], a[4]) + MUL31(a[1], a[3])) << 1);
    t[ 5] = ((MUL31(a[0], a[5]) + MUL31(a[1], a[4]) + MUL31(a[2], a[3])) << 1);
    t[ 6] = MUL31(a[3], a[3]) + ((MUL31(a[0], a[6]) + MUL31(a[1], a[5]) + MUL31(a[2], a[4])) << 1);
    t[ 7] = ((MUL31(a[0], a[7]) + MUL31(a[1], a[6]) + MUL31(a[2], a[5]) + MUL31(a[3], a[4])) << 1);
    t[ 8] = MUL31(a[4], a[4]) + ((MUL31(a[0], a[8]) + MUL31(a[1], a[7]) + MUL31(a[2], a[6]) + MUL31(a[3], a[5])) << 1);
    t[ 9] = ((MUL31(a[1], a[8]) + MUL31(a[2], a[7]) + MUL31(a[3], a[6]) + MUL31(a[4], a[5])) << 1);
    t[10] = MUL31(a[5], a[5]) + ((MUL31(a[2], a[8]) + MUL31(a[3], a[7]) + MUL31(a[4], a[6])) << 1);
    t[11] = ((MUL31(a[3], a[8]) + MUL31(a[4], a[7]) + MUL31(a[5], a[6])) << 1);
    t[12] = MUL31(a[6], a[6]) + ((MUL31(a[4], a[8]) + MUL31(a[5], a[7])) << 1);
    t[13] = ((MUL31(a[5], a[8]) + MUL31(a[6], a[7])) << 1);
    t[14] = MUL31(a[7], a[7]) + ((MUL31(a[6], a[8])) << 1);
    t[15] = ((MUL31(a[7], a[8])) << 1);
    t[16] = MUL31(a[8], a[8]);
    for (int i = 0; i < 17; i++) {
        uint64_t w = t[i] + cc;
        d[i] = (uint32_t)w & 0x3FFFFFFFu;
        cc = w >> 30;
    }
    d[17] = (uint32_t)cc;
}

static const uint32_t F256[9] = {
    0x3FFFFFFFu, 0x3FFFFFFFu, 0x3FFFFFFFu, 0x0000003Fu, 0x00000000u,
    0x00000000u, 0x00001000u, 0x3FFFC000u, 0x0000FFFFu
};

static const uint32_t P256_B[9] = {
    0x27D2604Bu, 0x2F38F0F8u, 0x053B0F63u, 0x0741AC33u, 0x1886BC65u,
    0x2EF555DAu, 0x293E7B3Eu, 0x0D762A8Eu, 0x00005AC6u
};

static void add_f256(uint32_t *d, const uint32_t *a, const uint32_t *b) {
    uint32_t w = 0, cc = 0;
    for (int i = 0; i < 9; i++) {
        w = a[i] + b[i] + cc;
        d[i] = w & 0x3FFFFFFFu;
        cc = w >> 30;
    }
    w >>= 16;
    d[8] &= 0xFFFFu;
    d[3] -= w << 6;
    d[6] -= w << 12;
    d[7] += w << 14;
    cc = w;
    for (int i = 0; i < 9; i++) {
        w = d[i] + cc;
        d[i] = w & 0x3FFFFFFFu;
        cc = ARSH(w, 30);
    }
}

static void sub_f256(uint32_t *d, const uint32_t *a, const uint32_t *b) {
    uint32_t w, cc;
    w = a[0] - b[0] - 0x00002u;                  d[0] = w & 0x3FFFFFFFu;
    w = a[1] - b[1] + ARSH(w, 30);               d[1] = w & 0x3FFFFFFFu;
    w = a[2] - b[2] + ARSH(w, 30);               d[2] = w & 0x3FFFFFFFu;
    w = a[3] - b[3] + ARSH(w, 30) + 0x00080u;    d[3] = w & 0x3FFFFFFFu;
    w = a[4] - b[4] + ARSH(w, 30);               d[4] = w & 0x3FFFFFFFu;
    w = a[5] - b[5] + ARSH(w, 30);               d[5] = w & 0x3FFFFFFFu;
    w = a[6] - b[6] + ARSH(w, 30) + 0x02000u;    d[6] = w & 0x3FFFFFFFu;
    w = a[7] - b[7] + ARSH(w, 30) - 0x08000u;    d[7] = w & 0x3FFFFFFFu;
    w = a[8] - b[8] + ARSH(w, 30) + 0x20000u;    d[8] = w & 0xFFFFu;
    w >>= 16;
    d[8] &= 0xFFFFu;
    d[3] -= w << 6;
    d[6] -= w << 12;
    d[7] += w << 14;
    cc = w;
    for (int i = 0; i < 9; i++) {
        w = d[i] + cc;
        d[i] = w & 0x3FFFFFFFu;
        cc = ARSH(w, 30);
    }
}

static void reduce_product_f256(uint32_t *d, const uint32_t t[18]) {
    uint64_t s[18], cc = 0, x = 0;
    for (int i = 0; i < 18; i++) s[i] = t[i];
    for (int i = 17; i >= 9; i--) {
        uint64_t y = s[i];
        s[i - 1] += ARSHW(y, 2);
        s[i - 2] += (y << 28) & 0x3FFFFFFFu;
        s[i - 2] -= ARSHW(y, 4);
        s[i - 3] -= (y << 26) & 0x3FFFFFFFu;
        s[i - 5] -= ARSHW(y, 10);
        s[i - 6] -= (y << 20) & 0x3FFFFFFFu;
        s[i - 8] += ARSHW(y, 16);
        s[i - 9] += (y << 14) & 0x3FFFFFFFu;
    }
    for (int i = 0; i < 9; i++) {
        x = s[i] + cc;
        d[i] = (uint32_t)x & 0x3FFFFFFFu;
        cc = ARSHW(x, 30);
    }
    cc = ARSHW(x, 16);
    d[8] &= 0xFFFFu;
    uint32_t z = (uint32_t)cc;
    d[3] -= z << 6;
    d[6] -= (z << 12) & 0x3FFFFFFFu;
    d[7] -= ARSH(z, 18);
    d[7] += (z << 14) & 0x3FFFFFFFu;
    d[8] += ARSH(z, 16);
    uint32_t c = z >> 31;
    d[0] -= c;
    d[3] += c << 6;
    d[6] += c << 12;
    d[7] -= c << 14;
    d[8] += c << 16;
    for (int i = 0; i < 9; i++) {
        uint32_t w = d[i] + z;
        d[i] = w & 0x3FFFFFFFu;
        z = ARSH(w, 30);
    }
}

static void mul_f256(uint32_t *d, const uint32_t *a, const uint32_t *b) {
    uint32_t t[18];
    mul9(t, a, b);
    reduce_product_f256(d, t);
}

static void square_f256(uint32_t *d, const uint32_t *a) {
    uint32_t t[18];
    square9(t, a);
    reduce_product_f256(d, t);
}

static uint32_t reduce_final_f256(uint32_t *d) {
    uint32_t t[9], cc = 0;
    for (int i = 0; i < 9; i++) {
        uint32_t w = d[i] - F256[i] - cc;
        cc = w >> 31;
        t[i] = w & 0x3FFFFFFFu;
    }
    cc ^= 1u;
    br_ccopy(cc, d, t, sizeof(t));
    return cc;
}

static void pow_f256(uint32_t *d, const uint32_t *a, const uint8_t exponent[32]) {
    uint32_t r[9] = {1}, product[9];
    for (unsigned i = 0; i < 256; i++) {
        square_f256(r, r);
        mul_f256(product, r, a);
        br_ccopy((uint32_t)((exponent[i >> 3] >> (7 - (i & 7))) & 1u), r, product, sizeof(r));
    }
    reduce_final_f256(r);
    memcpy(d, r, sizeof(r));
    mtk_zero(r, sizeof(r));
    mtk_zero(product, sizeof(product));
}

int mtk_p256_sswu(uint8_t point[65], const uint8_t u_value[48]) {
    static const uint8_t inv_exp[32] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd
    };
    static const uint8_t qr_exp[32] = {
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
        0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    static const uint8_t sqrt_exp[32] = {
        0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    uint32_t decoded[15], modulus[10], reduced[10];
    uint32_t u[9], u2[9], z[9] = {0}, a[9] = {0}, b[9], zero[9] = {0}, one[9] = {1};
    uint32_t inv[9], x1a[9], x1b[9], x1[9], x2[9];
    uint32_t t[9], m[9], gx1[9], gx2[9], v[9], x[9], y[9], tmp[9];
    uint8_t ubin[32], xbin[32], ybin[32];

    if (!point || !u_value) return 0;

    mtk_i31_decode(modulus, mtk_p256_prime, 32);
    mtk_i31_decode(decoded, u_value, 48);
    decoded[0] = ((384u / 31u) << 5) + (384u % 31u);
    mtk_i31_reduce(reduced, decoded, modulus);
    mtk_i31_encode(ubin, sizeof(ubin), reduced);
    u[8] = be8_to_le30(u, ubin, sizeof(ubin));
    reduce_final_f256(u);

    for (int i = 0; i < 9; i++) b[i] = P256_B[i];
    // A = -3, Z = -10 for NIST P-256 simplified SWU.
    a[0] = 3; sub_f256(a, zero, a); reduce_final_f256(a);
    z[0] = 10; sub_f256(z, zero, z); reduce_final_f256(z);

    square_f256(u2, u);
    mul_f256(m, z, u2);
    square_f256(t, m);
    add_f256(m, m, t);
    reduce_final_f256(m);
    uint32_t is_zero = 0;
    for (int i = 0; i < 9; i++) is_zero |= m[i];
    is_zero = ~(is_zero | -is_zero) >> 31;

    pow_f256(inv, m, inv_exp);
    mul_f256(t, z, a);
    reduce_final_f256(t);
    pow_f256(tmp, t, inv_exp);
    mul_f256(x1a, b, tmp);
    reduce_final_f256(x1a);

    pow_f256(tmp, a, inv_exp);
    mul_f256(x1b, b, tmp);
    sub_f256(x1b, zero, x1b);
    add_f256(t, inv, one);
    mul_f256(x1b, x1b, t);
    reduce_final_f256(x1b);
    memcpy(x1, x1b, sizeof(x1));
    br_ccopy(is_zero, x1, x1a, sizeof(x1));

    square_f256(t, x1);
    mul_f256(t, t, x1);
    mul_f256(tmp, a, x1);
    add_f256(gx1, t, tmp);
    add_f256(gx1, gx1, b);
    reduce_final_f256(gx1);

    mul_f256(x2, z, u2);
    mul_f256(x2, x2, x1);
    reduce_final_f256(x2);
    square_f256(t, x2);
    mul_f256(t, t, x2);
    mul_f256(tmp, a, x2);
    add_f256(gx2, t, tmp);
    add_f256(gx2, gx2, b);
    reduce_final_f256(gx2);

    pow_f256(v, gx1, qr_exp);
    uint32_t is_one = v[0] ^ 1u;
    for (int i = 1; i < 9; i++) is_one |= v[i];
    is_one = ~(is_one | -is_one) >> 31;
    is_zero = 0;
    for (int i = 0; i < 9; i++) is_zero |= v[i];
    is_zero = ~(is_zero | -is_zero) >> 31;
    uint32_t is_qr = is_one | is_zero;

    memcpy(v, gx2, sizeof(v));
    br_ccopy(is_qr, v, gx1, sizeof(v));
    memcpy(x, x2, sizeof(x));
    br_ccopy(is_qr, x, x1, sizeof(x));
    pow_f256(y, v, sqrt_exp);
    reduce_final_f256(y);
    uint32_t flip = (y[0] & 1u) ^ (ubin[31] & 1u);
    sub_f256(tmp, zero, y);
    br_ccopy(flip, y, tmp, sizeof(y));
    reduce_final_f256(x);
    reduce_final_f256(y);
    le30_to_be8(xbin, sizeof(xbin), x);
    le30_to_be8(ybin, sizeof(ybin), y);
    point[0] = 0x04;
    memcpy(point + 1, xbin, 32);
    memcpy(point + 33, ybin, 32);

    mtk_zero(decoded, sizeof(decoded)); mtk_zero(reduced, sizeof(reduced));
    mtk_zero(u, sizeof(u)); mtk_zero(u2, sizeof(u2)); mtk_zero(inv, sizeof(inv));
    mtk_zero(x1a, sizeof(x1a)); mtk_zero(x1b, sizeof(x1b)); mtk_zero(x1, sizeof(x1));
    mtk_zero(x2, sizeof(x2)); mtk_zero(t, sizeof(t)); mtk_zero(m, sizeof(m));
    mtk_zero(gx1, sizeof(gx1)); mtk_zero(gx2, sizeof(gx2)); mtk_zero(v, sizeof(v));
    mtk_zero(x, sizeof(x)); mtk_zero(y, sizeof(y)); mtk_zero(tmp, sizeof(tmp));
    mtk_zero(ubin, sizeof(ubin)); mtk_zero(xbin, sizeof(xbin)); mtk_zero(ybin, sizeof(ybin));
    return 1;
}

uint32_t mtk_p256_hnp_point(uint8_t point[65], const uint8_t x_value[32], unsigned y_odd) {
    static const uint8_t sqrt_exp[32] = {
        0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const uint32_t zero[9] = {0};
    uint32_t x[9], a[9] = {0}, b[9], gx[9], y[9], check[9], tmp[9];
    uint8_t xbin[32], ybin[32];

    if (!point || !x_value) return 0;
    x[8] = be8_to_le30(x, x_value, 32);
    reduce_final_f256(x);
    le30_to_be8(xbin, sizeof(xbin), x);
    uint32_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint32_t)(xbin[i] ^ x_value[i]);
    uint32_t canonical = ~(diff | -diff) >> 31;

    a[0] = 3; sub_f256(a, zero, a); reduce_final_f256(a);
    for (int i = 0; i < 9; i++) b[i] = P256_B[i];
    square_f256(tmp, x);
    mul_f256(gx, tmp, x);
    mul_f256(tmp, a, x);
    add_f256(gx, gx, tmp);
    add_f256(gx, gx, b);
    reduce_final_f256(gx);
    pow_f256(y, gx, sqrt_exp);
    square_f256(check, y);
    reduce_final_f256(check);
    diff = 0;
    for (int i = 0; i < 9; i++) diff |= check[i] ^ gx[i];
    uint32_t valid = canonical & (~(diff | -diff) >> 31);
    uint32_t flip = (y[0] & 1u) ^ (y_odd & 1u);
    sub_f256(tmp, zero, y);
    br_ccopy(flip, y, tmp, sizeof(y));
    reduce_final_f256(y);
    le30_to_be8(ybin, sizeof(ybin), y);
    point[0] = 0x04;
    memcpy(point + 1, xbin, 32);
    memcpy(point + 33, ybin, 32);

    mtk_zero(x, sizeof(x)); mtk_zero(a, sizeof(a)); mtk_zero(gx, sizeof(gx));
    mtk_zero(y, sizeof(y)); mtk_zero(check, sizeof(check)); mtk_zero(tmp, sizeof(tmp));
    mtk_zero(xbin, sizeof(xbin)); mtk_zero(ybin, sizeof(ybin));
    return valid;
}

// ---------------------------------------------------------------- Jacobian curve arithmetic

typedef struct {
    uint32_t x[9];
    uint32_t y[9];
    uint32_t z[9];
} p256_jacobian;

static void p256_to_affine(p256_jacobian *P) {
    uint32_t t1[9], t2[9];
    memcpy(t1, P->z, sizeof(P->z));
    for (int i = 0; i < 30; i++) {
        square_f256(t1, t1);
        mul_f256(t1, t1, P->z);
    }
    memcpy(t2, P->z, sizeof(P->z));
    for (int i = 1; i < 256; i++) {
        square_f256(t2, t2);
        switch (i) {
        case 31: case 190: case 221: case 252:
            mul_f256(t2, t2, t1);
            break;
        case 63: case 253: case 255:
            mul_f256(t2, t2, P->z);
            break;
        }
    }
    mul_f256(t1, t2, t2);
    mul_f256(P->x, t1, P->x);
    mul_f256(t1, t1, t2);
    mul_f256(P->y, t1, P->y);
    reduce_final_f256(P->x);
    reduce_final_f256(P->y);
    mul_f256(P->z, P->z, t2);
    reduce_final_f256(P->z);
}

static void p256_double(p256_jacobian *Q) {
    uint32_t t1[9], t2[9], t3[9], t4[9];
    square_f256(t1, Q->z);
    add_f256(t2, Q->x, t1);
    sub_f256(t1, Q->x, t1);
    mul_f256(t3, t1, t2);
    add_f256(t1, t3, t3);
    add_f256(t1, t3, t1);
    square_f256(t3, Q->y);
    add_f256(t3, t3, t3);
    mul_f256(t2, Q->x, t3);
    add_f256(t2, t2, t2);
    square_f256(Q->x, t1);
    sub_f256(Q->x, Q->x, t2);
    sub_f256(Q->x, Q->x, t2);
    mul_f256(t4, Q->y, Q->z);
    add_f256(Q->z, t4, t4);
    sub_f256(t2, t2, Q->x);
    mul_f256(Q->y, t1, t2);
    square_f256(t4, t3);
    add_f256(t4, t4, t4);
    sub_f256(Q->y, Q->y, t4);
}

static uint32_t p256_add(p256_jacobian *P1, const p256_jacobian *P2) {
    uint32_t t1[9], t2[9], t3[9], t4[9], t5[9], t6[9], t7[9];
    square_f256(t3, P2->z);
    mul_f256(t1, P1->x, t3);
    mul_f256(t4, P2->z, t3);
    mul_f256(t3, P1->y, t4);

    square_f256(t4, P1->z);
    mul_f256(t2, P2->x, t4);
    mul_f256(t5, P1->z, t4);
    mul_f256(t4, P2->y, t5);

    sub_f256(t2, t2, t1);
    sub_f256(t4, t4, t3);
    reduce_final_f256(t4);
    uint32_t ret = 0;
    for (int i = 0; i < 9; i++) ret |= t4[i];
    ret = (ret | -ret) >> 31;

    square_f256(t7, t2);
    mul_f256(t6, t1, t7);
    mul_f256(t5, t7, t2);

    square_f256(P1->x, t4);
    sub_f256(P1->x, P1->x, t5);
    sub_f256(P1->x, P1->x, t6);
    sub_f256(P1->x, P1->x, t6);

    sub_f256(t6, t6, P1->x);
    mul_f256(P1->y, t4, t6);
    mul_f256(t1, t5, t3);
    sub_f256(P1->y, P1->y, t1);

    mul_f256(t1, P1->z, P2->z);
    mul_f256(P1->z, t1, t2);
    return ret;
}

static uint32_t p256_add_mixed(p256_jacobian *P1, const p256_jacobian *P2) {
    uint32_t t1[9], t2[9], t3[9], t4[9], t5[9], t6[9], t7[9];
    memcpy(t1, P1->x, sizeof(t1));
    memcpy(t3, P1->y, sizeof(t3));

    square_f256(t4, P1->z);
    mul_f256(t2, P2->x, t4);
    mul_f256(t5, P1->z, t4);
    mul_f256(t4, P2->y, t5);

    sub_f256(t2, t2, t1);
    sub_f256(t4, t4, t3);
    reduce_final_f256(t4);
    uint32_t ret = 0;
    for (int i = 0; i < 9; i++) ret |= t4[i];
    ret = (ret | -ret) >> 31;

    square_f256(t7, t2);
    mul_f256(t6, t1, t7);
    mul_f256(t5, t7, t2);

    square_f256(P1->x, t4);
    sub_f256(P1->x, P1->x, t5);
    sub_f256(P1->x, P1->x, t6);
    sub_f256(P1->x, P1->x, t6);

    sub_f256(t6, t6, P1->x);
    mul_f256(P1->y, t4, t6);
    mul_f256(t1, t5, t3);
    sub_f256(P1->y, P1->y, t1);

    mul_f256(P1->z, P1->z, t2);
    return ret;
}

static uint32_t p256_decode(p256_jacobian *P, const uint8_t buf[65]) {
    uint32_t tx[9], ty[9], t1[9], t2[9];
    uint32_t bad = ct_neq(buf[0], 0x04);
    tx[8] = be8_to_le30(tx, buf + 1, 32);
    ty[8] = be8_to_le30(ty, buf + 33, 32);
    bad |= reduce_final_f256(tx);
    bad |= reduce_final_f256(ty);

    square_f256(t1, tx);
    mul_f256(t1, tx, t1);
    square_f256(t2, ty);
    sub_f256(t1, t1, tx);
    sub_f256(t1, t1, tx);
    sub_f256(t1, t1, tx);
    add_f256(t1, t1, P256_B);
    sub_f256(t1, t1, t2);
    reduce_final_f256(t1);
    for (int i = 0; i < 9; i++) bad |= t1[i];

    memcpy(P->x, tx, sizeof(tx));
    memcpy(P->y, ty, sizeof(ty));
    memset(P->z, 0, sizeof(P->z));
    P->z[0] = 1;
    return ct_eq(bad, 0);
}

static void p256_encode(uint8_t buf[65], const p256_jacobian *P) {
    buf[0] = 0x04;
    le30_to_be8(buf + 1, 32, P->x);
    le30_to_be8(buf + 33, 32, P->y);
}

static uint32_t p256_is_infinity(const p256_jacobian *P) {
    uint32_t z = 0;
    for (int i = 0; i < 9; i++) z |= P->z[i];
    return ct_eq(z, 0);
}

static void p256_mul(p256_jacobian *P, const uint8_t *x, size_t xlen) {
    p256_jacobian P2 = *P, P3 = *P, Q, T, U;
    p256_double(&P2);
    p256_add(&P3, &P2);
    memset(&Q, 0, sizeof(Q));
    uint32_t qz = 1;
    while (xlen-- > 0) {
        for (int k = 6; k >= 0; k -= 2) {
            p256_double(&Q);
            p256_double(&Q);
            T = *P;
            U = Q;
            uint32_t bits = (*x >> k) & 3u;
            uint32_t bnz = ct_neq(bits, 0);
            br_ccopy(ct_eq(bits, 2), &T, &P2, sizeof(T));
            br_ccopy(ct_eq(bits, 3), &T, &P3, sizeof(T));
            p256_add(&U, &T);
            br_ccopy(bnz & qz, &Q, &T, sizeof(Q));
            br_ccopy(bnz & ~qz, &Q, &U, sizeof(Q));
            qz &= ~bnz;
        }
        x++;
    }
    *P = Q;
    mtk_zero(&P2, sizeof(P2)); mtk_zero(&P3, sizeof(P3));
    mtk_zero(&Q, sizeof(Q)); mtk_zero(&T, sizeof(T)); mtk_zero(&U, sizeof(U));
}

static const uint32_t Gwin[15][18] = {
    { 0x1898C296, 0x1284E517, 0x1EB33A0F, 0x00DF604B, 0x2440F277, 0x339B958E, 0x04247F8B, 0x347CB84B, 0x00006B17,
      0x37BF51F5, 0x2ED901A0, 0x3315ECEC, 0x338CD5DA, 0x0F9E162B, 0x1FAD29F0, 0x27F9B8EE, 0x10B8BF86, 0x00004FE3 },
    { 0x07669978, 0x182D23F1, 0x3F21B35A, 0x225A789D, 0x351AC3C0, 0x08E00C12, 0x34F7E8A5, 0x1EC62340, 0x00007CF2,
      0x227873D1, 0x3812DE74, 0x0E982299, 0x1F6B798F, 0x3430DBBA, 0x366B1A7D, 0x2D040293, 0x154436E3, 0x00000777 },
    { 0x06E7FD6C, 0x2D05986F, 0x3ADA985F, 0x31ADC87B, 0x0BF165E6, 0x1FBE5475, 0x30A44C8F, 0x3934698C, 0x00005ECB,
      0x227D5032, 0x29E6C49E, 0x04FB83D9, 0x0AAC0D8E, 0x24A2ECD8, 0x2C1B3869, 0x0FF7E374, 0x19031266, 0x00008734 },
    { 0x2B030852, 0x024C0911, 0x05596EF5, 0x07F8B6DE, 0x262BD003, 0x3779967B, 0x08FBBA02, 0x128D4CB4, 0x0000E253,
      0x184ED8C6, 0x310B08FC, 0x30EE0055, 0x3F25B0FC, 0x062D764E, 0x3FB97F6A, 0x33CC719D, 0x15D69318, 0x0000E0F1 },
    { 0x03D033ED, 0x05552837, 0x35BE5242, 0x2320BF47, 0x268FDFEF, 0x13215821, 0x140D2D78, 0x02DE9454, 0x00005159,
      0x3DA16DA4, 0x0742ED13, 0x0D80888D, 0x004BC035, 0x0A79260D, 0x06FCDAFE, 0x2727D8AE, 0x1F6A2412, 0x0000E0C1 },
    { 0x3C2291A9, 0x1AC2ABA4, 0x3B215B4C, 0x131D037A, 0x17DDE302, 0x0C90B2E2, 0x0602C92D, 0x05CA9DA9, 0x0000B01A,
      0x0FC77FE2, 0x35F1214E, 0x07E16BDF, 0x003DDC07, 0x2703791C, 0x3038B7EE, 0x3DAD56FE, 0x041D0C8D, 0x0000E85C },
    { 0x3187B2A3, 0x0018A1C0, 0x00FEF5B3, 0x3E7E2E2A, 0x01FB607E, 0x2CC199F0, 0x37B4625B, 0x0EDBE82F, 0x00008E53,
      0x01F400B4, 0x15786A1B, 0x3041B21C, 0x31CD8CF2, 0x35900053, 0x1A7E0E9B, 0x318366D0, 0x076F780C, 0x000073EB },
    { 0x1B6FB393, 0x13767707, 0x3CE97DBB, 0x348E2603, 0x354CADC1, 0x09D0B4EA, 0x1B053404, 0x1DE76FBA, 0x000062D9,
      0x0F09957E, 0x295029A8, 0x3E76A78D, 0x3B547DAE, 0x27CEE0A2, 0x0575DC45, 0x1D8244FF, 0x332F647A, 0x0000AD5A },
    { 0x10949EE0, 0x1E7A292E, 0x06DF8B3D, 0x02B2E30B, 0x31F8729E, 0x24E35475, 0x30B71878, 0x35EDBFB7, 0x0000EA68,
      0x0DD048FA, 0x21688929, 0x0DE823FE, 0x1C53FAA9, 0x0EA0C84D, 0x052A592A, 0x1FCE7870, 0x11325CB2, 0x00002A27 },
    { 0x04C5723F, 0x30D81A50, 0x048306E4, 0x329B11C7, 0x223FB545, 0x085347A8, 0x2993E591, 0x1B5ACA8E, 0x0000CEF6,
      0x04AF0773, 0x28D2EEA9, 0x2751EEEC, 0x037B4A7F, 0x3B4C1059, 0x08F37674, 0x2AE906E1, 0x18A88A6A, 0x00008786 },
    { 0x34BC21D1, 0x0CCE474D, 0x15048BF4, 0x1D0BB409, 0x021CDA16, 0x20DE76C3, 0x34C59063, 0x04EDE20E, 0x00003ED1,
      0x282A3740, 0x0BE3BBF3, 0x29889DAE, 0x03413697, 0x34C68A09, 0x210EBE93, 0x0C8A224C, 0x0826B331, 0x00009099 },
    { 0x0624E3C4, 0x140317BA, 0x2F82C99D, 0x260C0A2C, 0x25D55179, 0x194DCC83, 0x3D95E462, 0x356F6A05, 0x0000741D,
      0x0D4481D3, 0x2657FC8B, 0x1BA5CA71, 0x3AE44B0D, 0x07B1548E, 0x0E0D5522, 0x05FDC567, 0x2D1AA70E, 0x00000770 },
    { 0x06072C01, 0x23857675, 0x1EAD58A9, 0x0B8A12D9, 0x1EE2FC79, 0x0177CB61, 0x0495A618, 0x20DEB82B, 0x0000177C,
      0x2FC7BFD8, 0x310EEF8B, 0x1FB4DF39, 0x3B8530E8, 0x0F4E7226, 0x0246B6D0, 0x2A558A24, 0x163353AF, 0x000063BB },
    { 0x24D2920B, 0x1C249DCC, 0x2069C5E5, 0x09AB2F9E, 0x36DF3CF1, 0x1991FD0C, 0x062B97A7, 0x1E80070E, 0x000054E7,
      0x20D0B375, 0x2E9F20BD, 0x35090081, 0x1C7A9DDC, 0x22E7C371, 0x087E3016, 0x03175421, 0x3C6ECA7D, 0x0000F599 },
    { 0x259B9D5F, 0x0D9A318F, 0x23A0EF16, 0x00EBE4B7, 0x088265AE, 0x2CDE2666, 0x2BAE7ADF, 0x1371A5C6, 0x0000F045,
      0x0D034F36, 0x1F967378, 0x1B5FA3F4, 0x0EC8739D, 0x1643E62A, 0x1653947E, 0x22D1F4E6, 0x0FB8D64B, 0x0000B5B9 }
};

static void lookup_Gwin(p256_jacobian *T, uint32_t idx) {
    uint32_t xy[18];
    memset(xy, 0, sizeof(xy));
    for (uint32_t k = 0; k < 15; k++) {
        uint32_t m = -ct_eq(idx, k + 1);
        for (size_t u = 0; u < 18; u++) xy[u] |= m & Gwin[k][u];
    }
    memcpy(T->x, &xy[0], sizeof(T->x));
    memcpy(T->y, &xy[9], sizeof(T->y));
    memset(T->z, 0, sizeof(T->z));
    T->z[0] = 1;
}

static void p256_mulgen(p256_jacobian *P, const uint8_t *x, size_t xlen) {
    p256_jacobian Q;
    memset(&Q, 0, sizeof(Q));
    uint32_t qz = 1;
    while (xlen-- > 0) {
        unsigned bx = *x++;
        for (int k = 0; k < 2; k++) {
            p256_jacobian T, U;
            p256_double(&Q); p256_double(&Q); p256_double(&Q); p256_double(&Q);
            uint32_t bits = (bx >> 4) & 0x0Fu;
            uint32_t bnz = ct_neq(bits, 0);
            lookup_Gwin(&T, bits);
            U = Q;
            p256_add_mixed(&U, &T);
            br_ccopy(bnz & qz, &Q, &T, sizeof(Q));
            br_ccopy(bnz & ~qz, &Q, &U, sizeof(Q));
            qz &= ~bnz;
            bx <<= 4;
        }
    }
    *P = Q;
    mtk_zero(&Q, sizeof(Q));
}

// ---------------------------------------------------------------- public point API

uint32_t mtk_p256_point_valid(const uint8_t point[65]) {
    p256_jacobian P;
    uint32_t r = p256_decode(&P, point);
    mtk_zero(&P, sizeof(P));
    return r;
}

uint32_t mtk_p256_invert(uint8_t point[65]) {
    p256_jacobian P;
    uint32_t r = p256_decode(&P, point);
    sub_f256(P.y, F256, P.y);
    reduce_final_f256(P.y);
    p256_encode(point, &P);
    mtk_zero(&P, sizeof(P));
    return r;
}

uint32_t mtk_p256_mul(uint8_t point[65], const uint8_t *x, size_t xlen) {
    p256_jacobian P;
    uint32_t r = p256_decode(&P, point);
    p256_mul(&P, x, xlen);
    p256_to_affine(&P);
    r &= ct_not(p256_is_infinity(&P));
    p256_encode(point, &P);
    mtk_zero(&P, sizeof(P));
    return r;
}

uint32_t mtk_p256_muladd(uint8_t A[65], const uint8_t *B, const uint8_t *x, size_t xlen,
                         const uint8_t *y, size_t ylen) {
    p256_jacobian P, Q;
    uint32_t r = p256_decode(&P, A);
    p256_mul(&P, x, xlen);
    if (!B) {
        p256_mulgen(&Q, y, ylen);
    } else {
        r &= p256_decode(&Q, B);
        p256_mul(&Q, y, ylen);
    }
    uint32_t t = p256_add(&P, &Q);
    reduce_final_f256(P.z);
    uint32_t z = p256_is_infinity(&P);
    p256_double(&Q);
    br_ccopy(z & ~t, &P, &Q, sizeof(Q));
    p256_to_affine(&P);
    r &= ct_not(p256_is_infinity(&P));
    r &= ~(z & t);
    p256_encode(A, &P);
    mtk_zero(&P, sizeof(P));
    mtk_zero(&Q, sizeof(Q));
    return r;
}
