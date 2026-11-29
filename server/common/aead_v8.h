/*
 * aead_v8.h - Role-aware AEAD profile for a bidirectional IoT channel.
 *
 * The API intentionally exposes different functions for downlink and uplink:
 *   downlink : nonce-respecting GCTR-3, then SuperSonic* (verify first)
 *   uplink   : SuperSonic* SIV, then GCTR-3' (nonce-misuse resistant)
 *
 * A 16-byte prefix is reconstructed locally and authenticated; it is not
 * transmitted by this layer:
 *
 *     record-or-challenge[8] || adlen[4] || message-length[4]
 *
 * Session, epoch, direction, construction profile, suite, and key purpose are
 * bound into the per-epoch KDF labels.  Optional associated data is included
 * byte-for-byte whenever adlen is non-zero.  Protocol metadata not covered by
 * the prefix MUST be passed as AD if its integrity matters.
 */
#ifndef AEAD_V8_H
#define AEAD_V8_H

#include <stddef.h>
#include <stdint.h>

#include "gctr3.h"
#include "supersonic_bk_star.h"

#define AEAD_V8_SUITE_BK        0x01u
#define AEAD_V8_VERSION         0x08u
#define AEAD_V8_PREFIX_LEN      16u
#define AEAD_V8_KEY_LEN         16u
#define AEAD_V8_DOWN_TAG_LEN    16u
#define AEAD_V8_UP_SIV_LEN      32u
#define AEAD_V8_UROB_TAG_LEN    48u

enum {
    AEAD_V8_K_DOWN_ENC = 0,
    AEAD_V8_K_DOWN_MAC,
    AEAD_V8_K_DOWN_IV,
    AEAD_V8_K_UP_ENC,
    AEAD_V8_K_UP_MAC,
    AEAD_V8_K_UR_DOWN_ENC,
    AEAD_V8_K_UR_DOWN_MAC,
    AEAD_V8_K_UR_DOWN_OUT,
    AEAD_V8_K_UR_UP_ENC,
    AEAD_V8_K_UR_UP_MAC,
    AEAD_V8_K_UR_UP_OUT,
    AEAD_V8_K_COUNT
};

typedef struct {
    /* Root is retained only so a new session/epoch can be installed without
     * the caller retaining or resupplying the master key. */
    supersonic256_bk_star_ctx_t root;
    uint8_t k[AEAD_V8_K_COUNT][AEAD_V8_KEY_LEN];

    supersonic256_bk_star_ctx_t down_mac;
    supersonic256_bk_star_ctx_t down_iv;
    supersonic256_bk_star_ctx_t up_mac;
    supersonic256_bk_star_ctx_t ur_down_mac;
    supersonic256_bk_star_ctx_t ur_down_outer;
    supersonic256_bk_star_ctx_t ur_up_mac;
    supersonic256_bk_star_ctx_t ur_up_outer;

    uint8_t n_epoch[GCTR3_N];
    uint64_t session;
    uint64_t epoch;
    uint8_t epoch_valid;
} aead_bk_v8_ctx_t;

/* Master-key setup, then session/epoch setup.  Neither belongs inside the
 * steady-state per-message benchmark. */
int aead_bk_v8_precompute(const uint8_t key[AEAD_V8_KEY_LEN],
                          aead_bk_v8_ctx_t *ctx);
int aead_bk_v8_set_epoch(aead_bk_v8_ctx_t *ctx,
                         uint64_t session, uint64_t epoch);

/* Downlink.  record must be unique for the installed session/epoch. */
int aead_bk_v8_down_seal(const aead_bk_v8_ctx_t *ctx, uint64_t record,
                         const uint8_t *ad, uint32_t adlen,
                         const uint8_t *pt, uint32_t len,
                         uint8_t *ct,
                         uint8_t tag[AEAD_V8_DOWN_TAG_LEN]);
int aead_bk_v8_down_open(const aead_bk_v8_ctx_t *ctx, uint64_t record,
                         const uint8_t *ad, uint32_t adlen,
                         const uint8_t *ct, uint32_t len,
                         const uint8_t tag[AEAD_V8_DOWN_TAG_LEN],
                         uint8_t *pt);

/* Uplink SIV.  challenge may repeat without catastrophic nonce-reuse failure;
 * replay/freshness acceptance is still the enclosing protocol's job. */
int aead_bk_v8_up_seal(const aead_bk_v8_ctx_t *ctx, uint64_t challenge,
                       const uint8_t *ad, uint32_t adlen,
                       const uint8_t *pt, uint32_t len,
                       uint8_t *ct, uint8_t siv[AEAD_V8_UP_SIV_LEN]);
int aead_bk_v8_up_open(const aead_bk_v8_ctx_t *ctx, uint64_t challenge,
                       const uint8_t *ad, uint32_t adlen,
                       const uint8_t *ct, uint32_t len,
                       const uint8_t siv[AEAD_V8_UP_SIV_LEN],
                       uint8_t *pt);

/* Three-pass comparison: SIV, then an independent outer ciphertext MAC.
 * Direction-specific entry points prevent accidental cross-role key use. */
int aead_bk_v8_urob_down_seal(
    const aead_bk_v8_ctx_t *ctx, uint64_t record,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *pt, uint32_t len,
    uint8_t *ct, uint8_t tag[AEAD_V8_UROB_TAG_LEN]);
int aead_bk_v8_urob_down_open(
    const aead_bk_v8_ctx_t *ctx, uint64_t record,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_V8_UROB_TAG_LEN], uint8_t *pt);
int aead_bk_v8_urob_up_seal(
    const aead_bk_v8_ctx_t *ctx, uint64_t challenge,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *pt, uint32_t len,
    uint8_t *ct, uint8_t tag[AEAD_V8_UROB_TAG_LEN]);
int aead_bk_v8_urob_up_open(
    const aead_bk_v8_ctx_t *ctx, uint64_t challenge,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_V8_UROB_TAG_LEN], uint8_t *pt);

#endif /* AEAD_V8_H */
