// <wtl> project: wtlwireless | file: src/core/MtkSae.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
//
// IEEE 802.11-2020 WPA3-SAE (Simultaneous Authentication of Equals) STA state machine for Group 19
// (NIST P-256), supporting both Hash-to-Element (H2E, status 126) and Hunting-and-Pecking (status 0),
// plus Anti-Clogging Token (status 76) in both modes. Pure C11, zero OS calls, zero heap allocations.

#ifndef MTK_SAE_H
#define MTK_SAE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MTK_SAE_ALG             3u      // IEEE 802.11 Authentication Algorithm = SAE
#define MTK_SAE_GROUP_P256      19u     // IANA Group 19: NIST P-256 (secp256r1)
#define MTK_SAE_STATUS_OK       0u
#define MTK_SAE_STATUS_TOKEN    76u     // ANTI_CLOGGING_TOKEN_REQUIRED
#define MTK_SAE_STATUS_H2E      126u    // SAE_HASH_TO_ELEMENT
#define MTK_SAE_MAX_TOKEN       64u
#define MTK_SAE_MAX_BODY        256u    // Max SAE Auth frame body (6 + 2 + 32 + 64 + token IE)

enum mtk_sae_state {
    MTK_SAE_IDLE = 0,
    MTK_SAE_COMMITTED,          // Commit sent; waiting for peer Commit (or status=76 token)
    MTK_SAE_CONFIRMED,          // Peer Commit verified, our Confirm sent; waiting for peer Confirm
    MTK_SAE_ACCEPTED,           // Peer Confirm verified; pmk[32] and pmkid[16] ready
    MTK_SAE_FAILED
};

// Return codes for mtk_sae_rx_auth
enum {
    MTK_SAE_DROP = 0,           // Ignored / not an SAE frame / unexpected seq
    MTK_SAE_RESEND_COMMIT = 1,  // Anti-clogging token received; reply holds updated Commit body
    MTK_SAE_SEND_CONFIRM = 2,   // Peer Commit verified; reply holds Confirm body
    MTK_SAE_OK_DONE = 3,        // Peer Confirm verified; PMK ready
    MTK_SAE_ERR_BAD_FRAME = -1,
    MTK_SAE_ERR_STATUS = -2,    // AP rejected auth (non-zero/non-H2E/non-token status)
    MTK_SAE_ERR_GROUP = -3,     // AP offered/requested group != 19
    MTK_SAE_ERR_COMMIT = -4,    // Invalid peer scalar/element, reflection, or infinity K
    MTK_SAE_ERR_CONFIRM = -5,   // Peer Confirm MAC mismatch
};

typedef void (*mtk_sae_random_fn)(void *ctx, uint8_t *buf, size_t n);

struct mtk_sae {
    int      state;
    int      h2e;               // 1 = H2E (status 126), 0 = Hunting-and-Pecking (status 0)
    uint16_t send_confirm;
    uint16_t last_rx_status;
    uint8_t  pwe[65];           // 0x04 || X[32] || Y[32]
    uint8_t  rand[32];          // private random scalar (1 < rand < r)
    uint8_t  own_scalar[32];    // (rand + mask) mod r
    uint8_t  own_elem[64];      // X[32] || Y[32] of -(mask * PWE)
    uint8_t  peer_scalar[32];
    uint8_t  peer_elem[64];
    int      peer_commit_seen;
    uint8_t  token[MTK_SAE_MAX_TOKEN];
    size_t   token_len;
    uint8_t  kck[32];
    uint8_t  pmk[32];
    uint8_t  pmkid[16];
    uint32_t commits_built;
    uint32_t confirms_built;
    uint32_t tokens_seen;
};

// Initialize SAE state, derive PWE (H2E or Hunting-and-Pecking), and generate Commit scalar + element.
// Returns 0 on success, -1 on invalid input or crypto error.
int mtk_sae_start(struct mtk_sae *s, const uint8_t *pass, size_t pass_len,
                  const uint8_t *ssid, size_t ssid_len,
                  const uint8_t spa[6], const uint8_t aa[6], int h2e,
                  mtk_sae_random_fn rng, void *rng_ctx);

// Build the Authentication frame body (starting at Auth Algorithm LE16 = 3) for SAE Commit.
// Includes Anti-Clogging Token (raw before scalar for H&P; Container IE 255/93 after element for H2E) if set.
// Returns body length (> 0) on success, 0 on error.
size_t mtk_sae_build_commit(struct mtk_sae *s, uint8_t *body, size_t max_len);

// Build the Authentication frame body (starting at Auth Algorithm LE16 = 3) for SAE Confirm.
// Increments s->send_confirm (capped at 0xffff per spec) and writes 40 bytes. Returns 40 or 0 on error.
size_t mtk_sae_build_confirm(struct mtk_sae *s, uint8_t *body, size_t max_len);

// Process one received Authentication frame body (bytes after the 24-byte 802.11 header, starting at Auth Alg).
// When returning MTK_SAE_RESEND_COMMIT or MTK_SAE_SEND_CONFIRM, writes the outgoing Auth body into reply[0..*reply_len-1].
int mtk_sae_rx_auth(struct mtk_sae *s, const uint8_t *body, size_t len,
                    uint8_t *reply, size_t reply_max, size_t *reply_len);

// Zeroize all secrets (PWE, rand, KCK, PMK, scalars, tokens).
void mtk_sae_clear(struct mtk_sae *s);

#ifdef __cplusplus
}
#endif

#endif
