/* Compact ForkSKINNY+SKINNY instantiation of the role-aware AEAD API. */
#ifndef AEAD_FS_V8_H
#define AEAD_FS_V8_H

#include <stddef.h>
#include <stdint.h>

#include "gctr3.h"
#include "supersonic_fs_star.h"

#define AEAD_FS_V8_SUITE        0x02u
#define AEAD_FS_V8_VERSION      0x08u
#define AEAD_FS_V8_PREFIX_LEN   16u
#define AEAD_FS_V8_KEY_LEN      16u
#define AEAD_FS_V8_DOWN_TAG_LEN 16u
#define AEAD_FS_V8_UP_SIV_LEN   32u
#define AEAD_FS_V8_UROB_TAG_LEN 48u

enum {
    AEAD_FS_V8_K_DOWN_ENC = 0,
    AEAD_FS_V8_K_DOWN_MAC,
    AEAD_FS_V8_K_DOWN_IV,
    AEAD_FS_V8_K_UP_ENC,
    AEAD_FS_V8_K_UP_MAC,
    AEAD_FS_V8_K_UR_DOWN_ENC,
    AEAD_FS_V8_K_UR_DOWN_MAC,
    AEAD_FS_V8_K_UR_DOWN_OUT,
    AEAD_FS_V8_K_UR_UP_ENC,
    AEAD_FS_V8_K_UR_UP_MAC,
    AEAD_FS_V8_K_UR_UP_OUT,
    AEAD_FS_V8_K_COUNT
};

typedef struct {
    supersonic256_star_ctx_t root;
    uint8_t k[AEAD_FS_V8_K_COUNT][AEAD_FS_V8_KEY_LEN];

    gctr3_fs_ctx_t down_enc;
    gctr3_fs_ctx_t up_enc;
    gctr3_fs_ctx_t ur_down_enc;
    gctr3_fs_ctx_t ur_up_enc;

    supersonic256_star_ctx_t down_mac;
    supersonic256_star_ctx_t down_iv;
    supersonic256_star_ctx_t up_mac;
    supersonic256_star_ctx_t ur_down_mac;
    supersonic256_star_ctx_t ur_down_outer;
    supersonic256_star_ctx_t ur_up_mac;
    supersonic256_star_ctx_t ur_up_outer;

    uint8_t n_epoch[GCTR3_N];
    uint64_t session;
    uint64_t epoch;
    uint8_t epoch_valid;
} aead_fs_v8_ctx_t;

int aead_fs_v8_precompute(const uint8_t key[AEAD_FS_V8_KEY_LEN],
                          aead_fs_v8_ctx_t *ctx);
int aead_fs_v8_set_epoch(aead_fs_v8_ctx_t *ctx,
                         uint64_t session, uint64_t epoch);

int aead_fs_v8_down_seal(const aead_fs_v8_ctx_t *ctx, uint64_t record,
                         const uint8_t *ad, uint32_t adlen,
                         const uint8_t *pt, uint32_t len,
                         uint8_t *ct,
                         uint8_t tag[AEAD_FS_V8_DOWN_TAG_LEN]);
int aead_fs_v8_down_open(const aead_fs_v8_ctx_t *ctx, uint64_t record,
                         const uint8_t *ad, uint32_t adlen,
                         const uint8_t *ct, uint32_t len,
                         const uint8_t tag[AEAD_FS_V8_DOWN_TAG_LEN],
                         uint8_t *pt);

int aead_fs_v8_up_seal(const aead_fs_v8_ctx_t *ctx, uint64_t challenge,
                       const uint8_t *ad, uint32_t adlen,
                       const uint8_t *pt, uint32_t len,
                       uint8_t *ct, uint8_t siv[AEAD_FS_V8_UP_SIV_LEN]);
int aead_fs_v8_up_open(const aead_fs_v8_ctx_t *ctx, uint64_t challenge,
                       const uint8_t *ad, uint32_t adlen,
                       const uint8_t *ct, uint32_t len,
                       const uint8_t siv[AEAD_FS_V8_UP_SIV_LEN],
                       uint8_t *pt);

int aead_fs_v8_urob_down_seal(
    const aead_fs_v8_ctx_t *ctx, uint64_t record,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *pt, uint32_t len,
    uint8_t *ct, uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN]);
int aead_fs_v8_urob_down_open(
    const aead_fs_v8_ctx_t *ctx, uint64_t record,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN], uint8_t *pt);
int aead_fs_v8_urob_up_seal(
    const aead_fs_v8_ctx_t *ctx, uint64_t challenge,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *pt, uint32_t len,
    uint8_t *ct, uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN]);
int aead_fs_v8_urob_up_open(
    const aead_fs_v8_ctx_t *ctx, uint64_t challenge,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN], uint8_t *pt);

#endif
