// <wtl> project: wtlwireless | file: src/core/MtkP256.h | author: watchthelight </wtl>
// SPDX-License-Identifier: MIT
//
// Constant-time big integer ('i31') and NIST P-256 (secp256r1 / IEEE 802.11 Group 19) elliptic curve
// primitives for WPA3-SAE (both H2E simplified SWU and Hunting-and-Pecking), with zero OS dependencies.
//
// Ported from BearSSL (Copyright (c) 2016-2017 Thomas Pornin <pornin@bolet.org>, MIT License) with
// OpenBSD net80211/SAE extensions (prime, invert, decode_cmp, simplified SWU, HnP point builder).
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
// associated documentation files (the "Software"), to deal in the Software without restriction, including
// without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to
// the following conditions:
// The above copyright notice and this permission notice shall be included in all copies or substantial
// portions of the Software.
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
// LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.

#ifndef MTK_P256_H
#define MTK_P256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// NIST P-256 (Group 19) prime p and subgroup order r in 32-byte big-endian unsigned form.
extern const uint8_t mtk_p256_prime[32];
extern const uint8_t mtk_p256_order[32];

// ---------------------------------------------------------------- i31 big integer helpers
// Encoded bit length for a 256-bit integer (and 257-bit sum).
#define MTK_I31_WORDS256  10   // 1 header word + 9 words * 31 bits = 279 bits
#define MTK_I31_BITS256   (((256u / 31u) << 5) + (256u % 31u))
#define MTK_I31_BITS257   (MTK_I31_BITS256 + 1u)

uint32_t mtk_i31_iszero(const uint32_t *x);
uint32_t mtk_i31_add(uint32_t *a, const uint32_t *b, uint32_t ctl);
uint32_t mtk_i31_sub(uint32_t *a, const uint32_t *b, uint32_t ctl);
void     mtk_i31_zero(uint32_t *x, uint32_t bit_len);
void     mtk_i31_decode(uint32_t *x, const void *src, size_t len);
void     mtk_i31_encode(void *dst, size_t len, const uint32_t *x);
void     mtk_i31_reduce(uint32_t *x, const uint32_t *a, const uint32_t *m);
// Compare unsigned big-endian src[0..len-1] against i31 integer m; returns -1, 0, or 1.
int      mtk_i31_decode_cmp(const void *src, size_t len, const uint32_t *m);

// ---------------------------------------------------------------- P-256 point operations
// All points use 65-byte uncompressed SEC1 format: 0x04 || X[32] || Y[32].
// Return 1 on success, 0 on invalid point / infinity.

// Validate that point[65] is on P-256 (0x04 prefix, X < p, Y < p, Y^2 == X^3 - 3X + B mod p).
uint32_t mtk_p256_point_valid(const uint8_t point[65]);
// Negate a curve point in place: (X, Y) -> (X, p - Y).
uint32_t mtk_p256_invert(uint8_t point[65]);
// Scalar multiplication in place: point = x * point (x is big-endian, 0 < x < r).
uint32_t mtk_p256_mul(uint8_t point[65], const uint8_t *x, size_t xlen);
// Linear combination in place: A = x * A + y * B (or y * G if B == NULL).
uint32_t mtk_p256_muladd(uint8_t A[65], const uint8_t *B, const uint8_t *x, size_t xlen,
                         const uint8_t *y, size_t ylen);
// SAE H2E: map a 48-byte uniform field element to a P-256 point via simplified SWU (Z = -10).
int      mtk_p256_sswu(uint8_t point[65], const uint8_t u_value[48]);
// SAE Hunting-and-Pecking: build a P-256 point from a 32-byte big-endian x candidate and y parity (0/1).
// Returns 1 if x < p and x^3 - 3x + B is a quadratic residue mod p, else 0.
uint32_t mtk_p256_hnp_point(uint8_t point[65], const uint8_t x_value[32], unsigned y_odd);
// Constant-time conditional copy: copies src -> dst iff ctl == 1.
void     mtk_p256_ct_copy(uint32_t ctl, void *dst, const void *src, size_t len);

#ifdef __cplusplus
}
#endif

#endif
