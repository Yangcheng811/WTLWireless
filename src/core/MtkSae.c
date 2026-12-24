// <wtl> project: wtlwireless | file: src/core/MtkSae.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
//
// IEEE 802.11-2020 WPA3-SAE (Group 19, NIST P-256) STA state machine: H2E + Hunting-and-Pecking.

#include "MtkSae.h"
#include "MtkCrypto.h"
#include "MtkP256.h"
#include <string.h>

static inline uint16_t le16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8)); }
static inline void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

static void sort_macs(const uint8_t a[6], const uint8_t b[6], const uint8_t **hi, const uint8_t **lo) {
    if (memcmp(a, b, 6) > 0) { *hi = a; *lo = b; }
    else                     { *hi = b; *lo = a; }
}

// ---------------------------------------------------------------- PWE derivation

// H2E: IEEE 802.11-2020 12.4.4.2.3 (Group 19: SHA-256, L = 48, SSWU with Z = -10)
static int derive_pwe_h2e(uint8_t pwe[65], const uint8_t *pass, size_t pass_len,
                          const uint8_t *ssid, size_t ssid_len,
                          const uint8_t spa[6], const uint8_t aa[6]) {
    static const uint8_t info1[] = "SAE Hash to Element u1 P1";
    static const uint8_t info2[] = "SAE Hash to Element u2 P2";
    uint8_t seed[32], u1[48], u2[48], p1[65], p2[65], one_be[32];
    uint8_t zero_salt[32], macs[12], hash[32], val_be[32];
    uint32_t one[MTK_I31_WORDS256], r[MTK_I31_WORDS256], val[MTK_I31_WORDS256], t[MTK_I31_WORDS256];
    int rc = -1;

    mtk_hkdf_sha256_extract(ssid, ssid_len, pass, pass_len, seed);
    if (mtk_hkdf_sha256_expand(seed, info1, sizeof(info1) - 1, u1, sizeof(u1)) != 0 ||
        mtk_hkdf_sha256_expand(seed, info2, sizeof(info2) - 1, u2, sizeof(u2)) != 0)
        goto done;
    if (!mtk_p256_sswu(p1, u1) || !mtk_p256_sswu(p2, u2))
        goto done;

    memset(one_be, 0, sizeof(one_be));
    one_be[31] = 1;
    // PT = P1 + P2
    if (!mtk_p256_muladd(p1, p2, one_be, 32, one_be, 32))
        goto done;

    // val = HMAC-SHA256(0^32, max(MAC) || min(MAC)) mod (r - 1) + 1
    const uint8_t *hi, *lo;
    sort_macs(spa, aa, &hi, &lo);
    memcpy(macs, hi, 6);
    memcpy(macs + 6, lo, 6);
    memset(zero_salt, 0, sizeof(zero_salt));
    mtk_hmac_sha256(zero_salt, sizeof(zero_salt), macs, sizeof(macs), NULL, 0, hash);

    mtk_i31_zero(one, MTK_I31_BITS256);
    one[1] = 1;
    mtk_i31_decode(r, mtk_p256_order, 32);
    mtk_i31_sub(r, one, 1);                      // r - 1
    mtk_i31_decode(val, hash, 32);
    val[0] = MTK_I31_BITS256;
    mtk_i31_reduce(t, val, r);                   // val mod (r - 1)
    mtk_i31_add(t, one, 1);                      // + 1
    mtk_i31_encode(val_be, sizeof(val_be), t);

    // PWE = val * PT
    if (!mtk_p256_mul(p1, val_be, 32))
        goto done;
    memcpy(pwe, p1, 65);
    rc = 0;

done:
    mtk_zero(seed, sizeof(seed)); mtk_zero(u1, sizeof(u1)); mtk_zero(u2, sizeof(u2));
    mtk_zero(p1, sizeof(p1)); mtk_zero(p2, sizeof(p2)); mtk_zero(hash, sizeof(hash));
    mtk_zero(val_be, sizeof(val_be)); mtk_zero(val, sizeof(val)); mtk_zero(t, sizeof(t));
    mtk_zero(r, sizeof(r));
    return rc;
}

// Hunting-and-Pecking: IEEE 802.11-2020 12.4.4.2.2 (constant-time 40 iterations)
static int derive_pwe_hnp(uint8_t pwe[65], const uint8_t *pass, size_t pass_len,
                          const uint8_t spa[6], const uint8_t aa[6]) {
    const uint8_t *hi, *lo;
    uint8_t macs[12], pwd_seed[32], pwd_val[32], cand[65], best[65];
    uint32_t found = 0;

    sort_macs(spa, aa, &hi, &lo);
    memcpy(macs, hi, 6);
    memcpy(macs + 6, lo, 6);
    memset(best, 0, sizeof(best));

    for (unsigned ctr = 1; ctr <= 40; ctr++) {
        uint8_t c = (uint8_t)ctr;
        mtk_hmac_sha256(macs, sizeof(macs), pass, pass_len, &c, 1, pwd_seed);
        mtk_kdf_sha256(pwd_seed, sizeof(pwd_seed), "SAE Hunting and Pecking",
                       mtk_p256_prime, 32, pwd_val, 32);
        uint32_t valid = mtk_p256_hnp_point(cand, pwd_val, (unsigned)(pwd_seed[31] & 1u));
        uint32_t take = valid & (found ^ 1u);
        mtk_p256_ct_copy(take, best, cand, sizeof(best));
        found |= valid;
    }

    int rc = found ? 0 : -1;
    if (found) memcpy(pwe, best, 65);
    mtk_zero(pwd_seed, sizeof(pwd_seed)); mtk_zero(pwd_val, sizeof(pwd_val));
    mtk_zero(cand, sizeof(cand)); mtk_zero(best, sizeof(best));
    return rc;
}

// ---------------------------------------------------------------- scalar/commit/key derivation

// Pick uniform random scalar in (1, r) via rejection sampling.
static int sample_scalar(uint32_t out[MTK_I31_WORDS256], const uint32_t one[MTK_I31_WORDS256],
                         const uint32_t r[MTK_I31_WORDS256], mtk_sae_random_fn rng, void *rng_ctx) {
    uint8_t bin[32];
    for (int tries = 0; tries < 64; tries++) {
        rng(rng_ctx, bin, sizeof(bin));
        if (mtk_i31_decode_cmp(bin, sizeof(bin), one) == 1 &&
            mtk_i31_decode_cmp(bin, sizeof(bin), r) == -1) {
            mtk_i31_decode(out, bin, sizeof(bin));
            out[0] = MTK_I31_BITS256;
            mtk_zero(bin, sizeof(bin));
            return 0;
        }
    }
    mtk_zero(bin, sizeof(bin));
    return -1;
}

static int derive_commit_values(struct mtk_sae *s, mtk_sae_random_fn rng, void *rng_ctx) {
    uint32_t one[MTK_I31_WORDS256], r[MTK_I31_WORDS256];
    uint32_t rnd[MTK_I31_WORDS256], mask[MTK_I31_WORDS256], sum[MTK_I31_WORDS256], sc[MTK_I31_WORDS256];
    uint8_t mask_be[32], sc_be[32], pt[65];
    int rc = -1;

    mtk_i31_zero(one, MTK_I31_BITS256);
    one[1] = 1;
    mtk_i31_decode(r, mtk_p256_order, 32);

    if (sample_scalar(rnd, one, r, rng, rng_ctx) != 0) goto done;

    // Pick mask in (1, r) such that scalar = (rnd + mask) mod r > 1.
    int ok = 0;
    for (int tries = 0; tries < 64; tries++) {
        if (sample_scalar(mask, one, r, rng, rng_ctx) != 0) goto done;
        rnd[0] = mask[0] = MTK_I31_BITS257;
        memcpy(sum, rnd, sizeof(sum));
        mtk_i31_add(sum, mask, 1);
        rnd[0] = mask[0] = MTK_I31_BITS256;
        mtk_i31_reduce(sc, sum, r);
        mtk_i31_encode(sc_be, sizeof(sc_be), sc);
        if (mtk_i31_decode_cmp(sc_be, sizeof(sc_be), one) == 1) {
            ok = 1;
            break;
        }
    }
    if (!ok) goto done;

    mtk_i31_encode(s->rand, 32, rnd);
    memcpy(s->own_scalar, sc_be, 32);
    mtk_i31_encode(mask_be, 32, mask);

    // own_elem = -(mask * PWE)
    memcpy(pt, s->pwe, 65);
    if (!mtk_p256_mul(pt, mask_be, 32) || !mtk_p256_invert(pt)) goto done;
    memcpy(s->own_elem, pt + 1, 64);
    rc = 0;

done:
    mtk_zero(rnd, sizeof(rnd)); mtk_zero(mask, sizeof(mask));
    mtk_zero(sum, sizeof(sum)); mtk_zero(sc, sizeof(sc));
    mtk_zero(mask_be, sizeof(mask_be)); mtk_zero(sc_be, sizeof(sc_be));
    mtk_zero(pt, sizeof(pt));
    return rc;
}

static int derive_keys(struct mtk_sae *s) {
    uint8_t pt_a[65], pt_b[65], one_be[32];
    uint8_t k_x[32], salt[32], keyseed[32], ctx_be[32], keys[64];
    uint32_t r[MTK_I31_WORDS256], os[MTK_I31_WORDS256], ps[MTK_I31_WORDS256], sum[MTK_I31_WORDS256], ctx[MTK_I31_WORDS256];
    int rc = -1;

    memset(one_be, 0, sizeof(one_be));
    one_be[31] = 1;

    // K = rand * (peer_scalar * PWE + peer_elem)
    memcpy(pt_a, s->pwe, 65);
    if (!mtk_p256_mul(pt_a, s->peer_scalar, 32)) goto done;

    pt_b[0] = 0x04;
    memcpy(pt_b + 1, s->peer_elem, 64);
    if (!mtk_p256_muladd(pt_a, pt_b, one_be, 32, one_be, 32)) goto done;
    if (!mtk_p256_mul(pt_a, s->rand, 32)) goto done;
    if (!mtk_p256_point_valid(pt_a)) goto done;

    memcpy(k_x, pt_a + 1, 32);

    // context = (own_scalar + peer_scalar) mod r; PMKID = context[0..15]
    mtk_i31_decode(r, mtk_p256_order, 32);
    mtk_i31_decode(os, s->own_scalar, 32); os[0] = MTK_I31_BITS257;
    mtk_i31_decode(ps, s->peer_scalar, 32); ps[0] = MTK_I31_BITS257;
    memcpy(sum, os, sizeof(sum));
    mtk_i31_add(sum, ps, 1);
    mtk_i31_reduce(ctx, sum, r);
    mtk_i31_encode(ctx_be, sizeof(ctx_be), ctx);
    memcpy(s->pmkid, ctx_be, 16);

    // salt = 0^32 (no rejected groups since we only offer mandatory Group 19)
    memset(salt, 0, sizeof(salt));
    mtk_hmac_sha256(salt, sizeof(salt), k_x, sizeof(k_x), NULL, 0, keyseed);
    mtk_kdf_sha256(keyseed, sizeof(keyseed), "SAE KCK and PMK", ctx_be, sizeof(ctx_be), keys, sizeof(keys));
    memcpy(s->kck, keys, 32);
    memcpy(s->pmk, keys + 32, 32);
    rc = 0;

done:
    mtk_zero(pt_a, sizeof(pt_a)); mtk_zero(pt_b, sizeof(pt_b));
    mtk_zero(k_x, sizeof(k_x)); mtk_zero(keyseed, sizeof(keyseed));
    mtk_zero(ctx_be, sizeof(ctx_be)); mtk_zero(keys, sizeof(keys));
    mtk_zero(os, sizeof(os)); mtk_zero(ps, sizeof(ps)); mtk_zero(sum, sizeof(sum)); mtk_zero(ctx, sizeof(ctx));
    return rc;
}

static void compute_confirm(const uint8_t kck[32], const uint8_t send_confirm_le[2],
                            const uint8_t s1[32], const uint8_t e1[64],
                            const uint8_t s2[32], const uint8_t e2[64], uint8_t out[32]) {
    mtk_hmac_sha256_ctx c;
    mtk_hmac_sha256_init(&c, kck, 32);
    mtk_hmac_sha256_update(&c, send_confirm_le, 2);
    mtk_hmac_sha256_update(&c, s1, 32);
    mtk_hmac_sha256_update(&c, e1, 64);
    mtk_hmac_sha256_update(&c, s2, 32);
    mtk_hmac_sha256_update(&c, e2, 64);
    mtk_hmac_sha256_final(&c, out);
}

// ---------------------------------------------------------------- public state machine

int mtk_sae_start(struct mtk_sae *s, const uint8_t *pass, size_t pass_len,
                  const uint8_t *ssid, size_t ssid_len,
                  const uint8_t spa[6], const uint8_t aa[6], int h2e,
                  mtk_sae_random_fn rng, void *rng_ctx) {
    mtk_zero(s, sizeof(*s));
    if (!pass || pass_len == 0 || pass_len > 63 || !rng) return -1;
    if (h2e && (!ssid || ssid_len == 0 || ssid_len > 32)) return -1;

    s->h2e = h2e ? 1 : 0;
    int rc = s->h2e ? derive_pwe_h2e(s->pwe, pass, pass_len, ssid, ssid_len, spa, aa)
                    : derive_pwe_hnp(s->pwe, pass, pass_len, spa, aa);
    if (rc != 0 || derive_commit_values(s, rng, rng_ctx) != 0) {
        mtk_zero(s, sizeof(*s));
        s->state = MTK_SAE_FAILED;
        return -1;
    }
    s->state = MTK_SAE_COMMITTED;
    return 0;
}

size_t mtk_sae_build_commit(struct mtk_sae *s, uint8_t *body, size_t max_len) {
    if (s->state != MTK_SAE_COMMITTED) return 0;
    size_t extra = 0;
    if (s->token_len > 0) extra = s->h2e ? (3u + s->token_len) : s->token_len;
    size_t need = 6u + 2u + 32u + 64u + extra;
    if (need > max_len) return 0;

    uint8_t *p = body;
    put_le16(p, MTK_SAE_ALG);                                        p += 2;
    put_le16(p, 1u);                                                 p += 2; // seq = 1 (Commit)
    put_le16(p, s->h2e ? MTK_SAE_STATUS_H2E : MTK_SAE_STATUS_OK);   p += 2;
    put_le16(p, MTK_SAE_GROUP_P256);                                 p += 2;
    if (s->token_len > 0 && !s->h2e) {
        memcpy(p, s->token, s->token_len);
        p += s->token_len;
    }
    memcpy(p, s->own_scalar, 32);                                    p += 32;
    memcpy(p, s->own_elem, 64);                                      p += 64;
    if (s->token_len > 0 && s->h2e) {
        // IEEE 802.11-2020 9.4.2.240 Anti-Clogging Token Container element: ID=255, Len=1+N, Ext=93
        *p++ = 0xff;
        *p++ = (uint8_t)(1u + s->token_len);
        *p++ = 93u;
        memcpy(p, s->token, s->token_len);
        p += s->token_len;
    }
    s->commits_built++;
    return (size_t)(p - body);
}

size_t mtk_sae_build_confirm(struct mtk_sae *s, uint8_t *body, size_t max_len) {
    if (s->state != MTK_SAE_CONFIRMED || max_len < 40u) return 0;
    if (s->send_confirm < 0xffffu) s->send_confirm++;
    uint8_t sc_le[2];
    put_le16(sc_le, s->send_confirm);

    put_le16(body + 0, MTK_SAE_ALG);
    put_le16(body + 2, 2u);                 // seq = 2 (Confirm)
    put_le16(body + 4, MTK_SAE_STATUS_OK);
    body[6] = sc_le[0];
    body[7] = sc_le[1];
    compute_confirm(s->kck, sc_le, s->own_scalar, s->own_elem, s->peer_scalar, s->peer_elem, body + 8);
    s->confirms_built++;
    return 40u;
}

static int parse_token(struct mtk_sae *s, const uint8_t *p, size_t rem) {
    if (rem == 0) return -1;
    if (s->h2e) {
        // Scan trailing IEs for Anti-Clogging Token Container (ID=255, Ext=93).
        const uint8_t *end = p + rem;
        while (p + 2 <= end) {
            uint8_t id = p[0], elen = p[1];
            if (p + 2 + elen > end) return -1;
            if (id == 0xff && elen >= 2 && p[2] == 93u) {
                size_t tlen = (size_t)elen - 1u;
                if (tlen > MTK_SAE_MAX_TOKEN) return -1;
                memcpy(s->token, p + 3, tlen);
                s->token_len = tlen;
                return 0;
            }
            p += 2 + elen;
        }
        return -1;
    }
    // H&P: raw token bytes follow the 2-byte group field.
    if (rem > MTK_SAE_MAX_TOKEN) return -1;
    memcpy(s->token, p, rem);
    s->token_len = rem;
    return 0;
}

int mtk_sae_rx_auth(struct mtk_sae *s, const uint8_t *body, size_t len,
                    uint8_t *reply, size_t reply_max, size_t *reply_len) {
    if (reply_len) *reply_len = 0;
    if (s->state != MTK_SAE_COMMITTED && s->state != MTK_SAE_CONFIRMED) return MTK_SAE_DROP;
    if (!body || len < 6u) return MTK_SAE_ERR_BAD_FRAME;

    uint16_t alg = le16(body + 0);
    uint16_t seq = le16(body + 2);
    uint16_t st  = le16(body + 4);
    if (alg != MTK_SAE_ALG) return MTK_SAE_DROP;
    s->last_rx_status = st;

    if (seq == 1u) {
        if (st == MTK_SAE_STATUS_TOKEN) {
            if (s->state != MTK_SAE_COMMITTED || len < 8u) return MTK_SAE_ERR_BAD_FRAME;
            if (le16(body + 6) != MTK_SAE_GROUP_P256) return MTK_SAE_ERR_GROUP;
            if (parse_token(s, body + 8, len - 8u) != 0) return MTK_SAE_ERR_BAD_FRAME;
            s->tokens_seen++;
            size_t n = mtk_sae_build_commit(s, reply, reply_max);
            if (!n) return MTK_SAE_ERR_BAD_FRAME;
            if (reply_len) *reply_len = n;
            return MTK_SAE_RESEND_COMMIT;
        }
        uint16_t want_st = s->h2e ? MTK_SAE_STATUS_H2E : MTK_SAE_STATUS_OK;
        if (st != want_st) return MTK_SAE_ERR_STATUS;
        if (len < 6u + 2u + 32u + 64u) return MTK_SAE_ERR_BAD_FRAME;
        if (le16(body + 6) != MTK_SAE_GROUP_P256) return MTK_SAE_ERR_GROUP;

        const uint8_t *ps = body + 8;
        const uint8_t *pe = body + 40;

        // Retransmitted peer Commit while waiting for Confirm: re-send Confirm if identical.
        if (s->state == MTK_SAE_CONFIRMED) {
            if (s->peer_commit_seen && mtk_ct_equal(ps, s->peer_scalar, 32) &&
                mtk_ct_equal(pe, s->peer_elem, 64)) {
                size_t n = mtk_sae_build_confirm(s, reply, reply_max);
                if (!n) return MTK_SAE_ERR_BAD_FRAME;
                if (reply_len) *reply_len = n;
                return MTK_SAE_SEND_CONFIRM;
            }
            return MTK_SAE_DROP;
        }

        // Reflection check (IEEE 802.11-2020 12.4.8.6.4).
        if (mtk_ct_equal(ps, s->own_scalar, 32) && mtk_ct_equal(pe, s->own_elem, 64))
            return MTK_SAE_ERR_COMMIT;

        // Validate 1 < peer_scalar < r and peer_elem on P-256.
        uint32_t one[MTK_I31_WORDS256], r[MTK_I31_WORDS256];
        mtk_i31_zero(one, MTK_I31_BITS256); one[1] = 1;
        mtk_i31_decode(r, mtk_p256_order, 32);
        uint8_t pt[65];
        pt[0] = 0x04;
        memcpy(pt + 1, pe, 64);
        int ok = (mtk_i31_decode_cmp(ps, 32, one) == 1) &&
                 (mtk_i31_decode_cmp(ps, 32, r) == -1) &&
                 (mtk_p256_point_valid(pt) == 1u);
        mtk_zero(pt, sizeof(pt));
        if (!ok) return MTK_SAE_ERR_COMMIT;

        memcpy(s->peer_scalar, ps, 32);
        memcpy(s->peer_elem, pe, 64);
        s->peer_commit_seen = 1;

        if (derive_keys(s) != 0) return MTK_SAE_ERR_COMMIT;
        s->state = MTK_SAE_CONFIRMED;
        size_t n = mtk_sae_build_confirm(s, reply, reply_max);
        if (!n) return MTK_SAE_ERR_BAD_FRAME;
        if (reply_len) *reply_len = n;
        return MTK_SAE_SEND_CONFIRM;
    }

    if (seq == 2u) {
        if (s->state != MTK_SAE_CONFIRMED) return MTK_SAE_DROP;
        if (st != MTK_SAE_STATUS_OK) return MTK_SAE_ERR_STATUS;
        if (len < 40u) return MTK_SAE_ERR_BAD_FRAME;
        uint8_t expected[32];
        compute_confirm(s->kck, body + 6, s->peer_scalar, s->peer_elem, s->own_scalar, s->own_elem, expected);
        int ok = mtk_ct_equal(expected, body + 8, 32);
        mtk_zero(expected, sizeof(expected));
        if (!ok) return MTK_SAE_ERR_CONFIRM;
        s->state = MTK_SAE_ACCEPTED;
        return MTK_SAE_OK_DONE;
    }

    return MTK_SAE_DROP;
}

void mtk_sae_clear(struct mtk_sae *s) {
    mtk_zero(s, sizeof(*s));
}
