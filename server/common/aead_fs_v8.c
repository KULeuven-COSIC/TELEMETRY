#include "aead_fs_v8.h"

#include <string.h>

enum {
    FS_V8_DIR_DOWN = 1,
    FS_V8_DIR_UP = 2,
    FS_V8_PROFILE_DOWN = 1,
    FS_V8_PROFILE_UP = 2,
    FS_V8_PROFILE_UROB = 3,
    FS_V8_PURPOSE_ENC = 1,
    FS_V8_PURPOSE_MAC = 2,
    FS_V8_PURPOSE_IV = 3,
    FS_V8_PURPOSE_OUTER = 4
};

typedef struct {
    uint8_t direction, profile, purpose;
} fs_v8_key_label_t;

static const fs_v8_key_label_t fs_v8_labels[AEAD_FS_V8_K_COUNT] = {
    {FS_V8_DIR_DOWN, FS_V8_PROFILE_DOWN, FS_V8_PURPOSE_ENC},
    {FS_V8_DIR_DOWN, FS_V8_PROFILE_DOWN, FS_V8_PURPOSE_MAC},
    {FS_V8_DIR_DOWN, FS_V8_PROFILE_DOWN, FS_V8_PURPOSE_IV},
    {FS_V8_DIR_UP,   FS_V8_PROFILE_UP,   FS_V8_PURPOSE_ENC},
    {FS_V8_DIR_UP,   FS_V8_PROFILE_UP,   FS_V8_PURPOSE_MAC},
    {FS_V8_DIR_DOWN, FS_V8_PROFILE_UROB, FS_V8_PURPOSE_ENC},
    {FS_V8_DIR_DOWN, FS_V8_PROFILE_UROB, FS_V8_PURPOSE_MAC},
    {FS_V8_DIR_DOWN, FS_V8_PROFILE_UROB, FS_V8_PURPOSE_OUTER},
    {FS_V8_DIR_UP,   FS_V8_PROFILE_UROB, FS_V8_PURPOSE_ENC},
    {FS_V8_DIR_UP,   FS_V8_PROFILE_UROB, FS_V8_PURPOSE_MAC},
    {FS_V8_DIR_UP,   FS_V8_PROFILE_UROB, FS_V8_PURPOSE_OUTER}
};

static void fs_be64(uint8_t out[8], uint64_t value)
{
    unsigned i;
    for (i = 0u; i < 8u; ++i)
        out[i] = (uint8_t)(value >> (56u - 8u * i));
}

static void fs_be32(uint8_t out[4], uint32_t value)
{
    unsigned i;
    for (i = 0u; i < 4u; ++i)
        out[i] = (uint8_t)(value >> (24u - 8u * i));
}

static void fs_prefix(uint8_t out[AEAD_FS_V8_PREFIX_LEN], uint64_t record,
                      uint32_t adlen, uint32_t mlen)
{
    fs_be64(out, record);
    fs_be32(out + 8, adlen);
    fs_be32(out + 12, mlen);
}

static void fs_wipe(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- != 0u)
        *p++ = 0u;
}

static int fs_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0u;
    size_t i;
    for (i = 0u; i < len; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static int fs_ready(const aead_fs_v8_ctx_t *ctx)
{
    return ctx != NULL && ctx->epoch_valid != 0u;
}

static int fs_buffers(const uint8_t *ad, uint32_t adlen,
                      const uint8_t *in, uint32_t len,
                      const uint8_t *out)
{
    if (adlen != 0u && ad == NULL)
        return 0;
    return len == 0u || (in != NULL && out != NULL);
}

static int fs_mac3(const supersonic256_star_ctx_t *mac,
                   uint64_t record, const uint8_t *ad, uint32_t adlen,
                   const uint8_t *payload, uint32_t len,
                   uint8_t tag[AEAD_FS_V8_UP_SIV_LEN])
{
    uint8_t prefix[AEAD_FS_V8_PREFIX_LEN];
    const supersonic_fs_iov_t iov[3] = {
        {prefix, AEAD_FS_V8_PREFIX_LEN}, {ad, adlen}, {payload, len}
    };
    fs_prefix(prefix, record, adlen, len);
    return supersonic_256_star_compute_iov(mac, tag, tag + GCTR3_N, iov, 3u);
}

static int fs_mac4(const supersonic256_star_ctx_t *mac,
                   uint64_t record,
                   const uint8_t inner[AEAD_FS_V8_UP_SIV_LEN],
                   const uint8_t *ad, uint32_t adlen,
                   const uint8_t *payload, uint32_t len,
                   uint8_t tag[AEAD_FS_V8_UP_SIV_LEN])
{
    uint8_t prefix[AEAD_FS_V8_PREFIX_LEN];
    const supersonic_fs_iov_t iov[4] = {
        {prefix, AEAD_FS_V8_PREFIX_LEN},
        {inner, AEAD_FS_V8_UP_SIV_LEN},
        {ad, adlen}, {payload, len}
    };
    fs_prefix(prefix, record, adlen, len);
    return supersonic_256_star_compute_iov(mac, tag, tag + GCTR3_N, iov, 4u);
}

static void fs_kdf_label(uint8_t label[32], const fs_v8_key_label_t *kind,
                         uint64_t session, uint64_t epoch)
{
    memset(label, 0, 32u);
    memcpy(label, "BFROST", 6u);
    label[6] = AEAD_FS_V8_SUITE;
    label[7] = AEAD_FS_V8_VERSION;
    label[8] = kind->direction;
    label[9] = kind->profile;
    label[10] = kind->purpose;
    label[11] = 0x01u;
    fs_be64(label + 12, session);
    fs_be64(label + 20, epoch);
    memcpy(label + 28, "KDF1", 4u);
}

int aead_fs_v8_precompute(const uint8_t key[AEAD_FS_V8_KEY_LEN],
                          aead_fs_v8_ctx_t *ctx)
{
    if (key == NULL || ctx == NULL)
        return 0;
    memset(ctx, 0, sizeof(*ctx));
    supersonic_256_star_precompute(key, &ctx->root);
    return 1;
}

int aead_fs_v8_set_epoch(aead_fs_v8_ctx_t *ctx,
                         uint64_t session, uint64_t epoch)
{
    uint8_t label[32], out[32], iv_label[16];
    uint32_t i;
    if (ctx == NULL)
        return 0;
    ctx->epoch_valid = 0u;
    for (i = 0u; i < AEAD_FS_V8_K_COUNT; ++i) {
        fs_kdf_label(label, &fs_v8_labels[i], session, epoch);
        supersonic_256_star_compute(&ctx->root, out, out + 16,
                                    label, sizeof(label));
        memcpy(ctx->k[i], out, AEAD_FS_V8_KEY_LEN);
    }

    gctr3_fs_precompute(ctx->k[AEAD_FS_V8_K_DOWN_ENC], &ctx->down_enc);
    gctr3_fs_precompute(ctx->k[AEAD_FS_V8_K_UP_ENC], &ctx->up_enc);
    gctr3_fs_precompute(ctx->k[AEAD_FS_V8_K_UR_DOWN_ENC], &ctx->ur_down_enc);
    gctr3_fs_precompute(ctx->k[AEAD_FS_V8_K_UR_UP_ENC], &ctx->ur_up_enc);
    supersonic_256_star_precompute(ctx->k[AEAD_FS_V8_K_DOWN_MAC],
                                  &ctx->down_mac);
    supersonic_256_star_precompute(ctx->k[AEAD_FS_V8_K_DOWN_IV],
                                  &ctx->down_iv);
    supersonic_256_star_precompute(ctx->k[AEAD_FS_V8_K_UP_MAC],
                                  &ctx->up_mac);
    supersonic_256_star_precompute(ctx->k[AEAD_FS_V8_K_UR_DOWN_MAC],
                                  &ctx->ur_down_mac);
    supersonic_256_star_precompute(ctx->k[AEAD_FS_V8_K_UR_DOWN_OUT],
                                  &ctx->ur_down_outer);
    supersonic_256_star_precompute(ctx->k[AEAD_FS_V8_K_UR_UP_MAC],
                                  &ctx->ur_up_mac);
    supersonic_256_star_precompute(ctx->k[AEAD_FS_V8_K_UR_UP_OUT],
                                  &ctx->ur_up_outer);

    memset(iv_label, 0, sizeof(iv_label));
    memcpy(iv_label, "BFROST|IVBASE", 13u);
    supersonic_256_star_compute(&ctx->down_iv, out, out + 16,
                                iv_label, sizeof(iv_label));
    memcpy(ctx->n_epoch, out, GCTR3_N);
    ctx->session = session;
    ctx->epoch = epoch;
    ctx->epoch_valid = 1u;
    fs_wipe(label, sizeof(label));
    fs_wipe(out, sizeof(out));
    fs_wipe(iv_label, sizeof(iv_label));
    return 1;
}

/*
 * GCTR-3 downlink binding.
 *
 * GCTR-3's j-th call is  keystream_j = E(key, tweak_j, X)  with
 *
 *     tweak_j = R xor <j>_128        X = a single block input, fixed per message
 *
 * so the per-RECORD value must occupy the BLOCK-INPUT position and the
 * per-EPOCH value the tweak-base position:
 *
 *     tweak_j = N_epoch xor <j>_128        X = <record>_128
 *
 * This assignment provides distinct inputs for distinct record/block pairs
 * within an epoch. Keep the assignment consistent in seal and open.
 *
 * <record>_128 is the 64-bit record number right-aligned in the 128-bit block
 * with the top 8 bytes zero, matching the fs_be64(buf + 8, record) convention
 * already used for the MAC prefix.  Seal and open build it identically.
 */
static void fs_record_block(uint8_t out[GCTR3_N], uint64_t record)
{
    memset(out, 0, GCTR3_N);
    fs_be64(out + 8, record);
}

int aead_fs_v8_down_seal(const aead_fs_v8_ctx_t *ctx, uint64_t record,
                         const uint8_t *ad, uint32_t adlen,
                         const uint8_t *pt, uint32_t len, uint8_t *ct,
                         uint8_t tag[AEAD_FS_V8_DOWN_TAG_LEN])
{
    uint8_t X[GCTR3_N], full[AEAD_FS_V8_UP_SIV_LEN];
    if (!fs_ready(ctx) || tag == NULL || !fs_buffers(ad, adlen, pt, len, ct))
        return 0;
    fs_record_block(X, record);
    gctr3_fs_encrypt_online(&ctx->down_enc, ctx->n_epoch, X, pt, len, ct);
    if (!fs_mac3(&ctx->down_mac, record, ad, adlen, ct, len, full)) {
        if (ct != NULL) fs_wipe(ct, len);
        return 0;
    }
    memcpy(tag, full, AEAD_FS_V8_DOWN_TAG_LEN);
    fs_wipe(full, sizeof(full));
    return 1;
}

int aead_fs_v8_down_open(const aead_fs_v8_ctx_t *ctx, uint64_t record,
                         const uint8_t *ad, uint32_t adlen,
                         const uint8_t *ct, uint32_t len,
                         const uint8_t tag[AEAD_FS_V8_DOWN_TAG_LEN], uint8_t *pt)
{
    uint8_t X[GCTR3_N], full[AEAD_FS_V8_UP_SIV_LEN];
    if (!fs_ready(ctx) || tag == NULL || !fs_buffers(ad, adlen, ct, len, pt)) {
        if (pt != NULL) fs_wipe(pt, len);
        return 0;
    }
    if (!fs_mac3(&ctx->down_mac, record, ad, adlen, ct, len, full) ||
        !fs_equal(full, tag, AEAD_FS_V8_DOWN_TAG_LEN)) {
        if (pt != NULL) fs_wipe(pt, len);
        fs_wipe(full, sizeof(full));
        return 0;
    }
    fs_record_block(X, record);
    gctr3_fs_encrypt_online(&ctx->down_enc, ctx->n_epoch, X, ct, len, pt);
    fs_wipe(full, sizeof(full));
    return 1;
}

int aead_fs_v8_up_seal(const aead_fs_v8_ctx_t *ctx, uint64_t challenge,
                       const uint8_t *ad, uint32_t adlen,
                       const uint8_t *pt, uint32_t len,
                       uint8_t *ct, uint8_t siv[AEAD_FS_V8_UP_SIV_LEN])
{
    if (!fs_ready(ctx) || siv == NULL || !fs_buffers(ad, adlen, pt, len, ct))
        return 0;
    if (!fs_mac3(&ctx->up_mac, challenge, ad, adlen, pt, len, siv))
        return 0;
    gctr3_fs_prime_online(&ctx->up_enc, siv, pt, len, ct);
    return 1;
}

int aead_fs_v8_up_open(const aead_fs_v8_ctx_t *ctx, uint64_t challenge,
                       const uint8_t *ad, uint32_t adlen,
                       const uint8_t *ct, uint32_t len,
                       const uint8_t siv[AEAD_FS_V8_UP_SIV_LEN], uint8_t *pt)
{
    uint8_t expected[AEAD_FS_V8_UP_SIV_LEN];
    if (!fs_ready(ctx) || siv == NULL || !fs_buffers(ad, adlen, ct, len, pt)) {
        if (pt != NULL) fs_wipe(pt, len);
        return 0;
    }
    gctr3_fs_prime_online(&ctx->up_enc, siv, ct, len, pt);
    if (!fs_mac3(&ctx->up_mac, challenge, ad, adlen, pt, len, expected) ||
        !fs_equal(expected, siv, AEAD_FS_V8_UP_SIV_LEN)) {
        if (pt != NULL) fs_wipe(pt, len);
        fs_wipe(expected, sizeof(expected));
        return 0;
    }
    fs_wipe(expected, sizeof(expected));
    return 1;
}

static int fs_urob_seal(const aead_fs_v8_ctx_t *ctx, uint64_t record,
                        const uint8_t *ad, uint32_t adlen,
                        const uint8_t *pt, uint32_t len,
                        uint8_t *ct, uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN],
                        const gctr3_fs_ctx_t *enc,
                        const supersonic256_star_ctx_t *inner,
                        const supersonic256_star_ctx_t *outer)
{
    uint8_t full[AEAD_FS_V8_UP_SIV_LEN];
    if (!fs_ready(ctx) || tag == NULL || !fs_buffers(ad, adlen, pt, len, ct))
        return 0;
    if (!fs_mac3(inner, record, ad, adlen, pt, len, tag))
        return 0;
    gctr3_fs_prime_online(enc, tag, pt, len, ct);
    if (!fs_mac4(outer, record, tag, ad, adlen, ct, len, full)) {
        if (ct != NULL) fs_wipe(ct, len);
        return 0;
    }
    memcpy(tag + AEAD_FS_V8_UP_SIV_LEN, full, AEAD_FS_V8_DOWN_TAG_LEN);
    fs_wipe(full, sizeof(full));
    return 1;
}

static int fs_urob_open(const aead_fs_v8_ctx_t *ctx, uint64_t record,
                        const uint8_t *ad, uint32_t adlen,
                        const uint8_t *ct, uint32_t len,
                        const uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN], uint8_t *pt,
                        const gctr3_fs_ctx_t *enc,
                        const supersonic256_star_ctx_t *inner,
                        const supersonic256_star_ctx_t *outer)
{
    uint8_t outer_expected[AEAD_FS_V8_UP_SIV_LEN];
    uint8_t inner_expected[AEAD_FS_V8_UP_SIV_LEN];
    if (!fs_ready(ctx) || tag == NULL || !fs_buffers(ad, adlen, ct, len, pt)) {
        if (pt != NULL) fs_wipe(pt, len);
        return 0;
    }
    if (!fs_mac4(outer, record, tag, ad, adlen, ct, len, outer_expected) ||
        !fs_equal(outer_expected, tag + AEAD_FS_V8_UP_SIV_LEN,
                  AEAD_FS_V8_DOWN_TAG_LEN)) {
        if (pt != NULL) fs_wipe(pt, len);
        fs_wipe(outer_expected, sizeof(outer_expected));
        return 0;
    }
    gctr3_fs_prime_online(enc, tag, ct, len, pt);
    if (!fs_mac3(inner, record, ad, adlen, pt, len, inner_expected) ||
        !fs_equal(inner_expected, tag, AEAD_FS_V8_UP_SIV_LEN)) {
        if (pt != NULL) fs_wipe(pt, len);
        fs_wipe(outer_expected, sizeof(outer_expected));
        fs_wipe(inner_expected, sizeof(inner_expected));
        return 0;
    }
    fs_wipe(outer_expected, sizeof(outer_expected));
    fs_wipe(inner_expected, sizeof(inner_expected));
    return 1;
}

int aead_fs_v8_urob_down_seal(
    const aead_fs_v8_ctx_t *ctx, uint64_t record, const uint8_t *ad,
    uint32_t adlen, const uint8_t *pt, uint32_t len, uint8_t *ct,
    uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN])
{
    return fs_urob_seal(ctx, record, ad, adlen, pt, len, ct, tag,
                        ctx != NULL ? &ctx->ur_down_enc : NULL,
                        ctx != NULL ? &ctx->ur_down_mac : NULL,
                        ctx != NULL ? &ctx->ur_down_outer : NULL);
}

int aead_fs_v8_urob_down_open(
    const aead_fs_v8_ctx_t *ctx, uint64_t record, const uint8_t *ad,
    uint32_t adlen, const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN], uint8_t *pt)
{
    return fs_urob_open(ctx, record, ad, adlen, ct, len, tag, pt,
                        ctx != NULL ? &ctx->ur_down_enc : NULL,
                        ctx != NULL ? &ctx->ur_down_mac : NULL,
                        ctx != NULL ? &ctx->ur_down_outer : NULL);
}

int aead_fs_v8_urob_up_seal(
    const aead_fs_v8_ctx_t *ctx, uint64_t challenge, const uint8_t *ad,
    uint32_t adlen, const uint8_t *pt, uint32_t len, uint8_t *ct,
    uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN])
{
    return fs_urob_seal(ctx, challenge, ad, adlen, pt, len, ct, tag,
                        ctx != NULL ? &ctx->ur_up_enc : NULL,
                        ctx != NULL ? &ctx->ur_up_mac : NULL,
                        ctx != NULL ? &ctx->ur_up_outer : NULL);
}

int aead_fs_v8_urob_up_open(
    const aead_fs_v8_ctx_t *ctx, uint64_t challenge, const uint8_t *ad,
    uint32_t adlen, const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_FS_V8_UROB_TAG_LEN], uint8_t *pt)
{
    return fs_urob_open(ctx, challenge, ad, adlen, ct, len, tag, pt,
                        ctx != NULL ? &ctx->ur_up_enc : NULL,
                        ctx != NULL ? &ctx->ur_up_mac : NULL,
                        ctx != NULL ? &ctx->ur_up_outer : NULL);
}
