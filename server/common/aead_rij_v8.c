/* Rijndael-256 instantiation of the role-aware AEAD API.
 * See aead_rij_v8.h for the design notes and how it maps onto FS/BK. */
#include "aead_rij_v8.h"

#include <string.h>

enum {
    RIJ_V8_DIR_DOWN = 1,
    RIJ_V8_DIR_UP = 2,
    RIJ_V8_PROFILE_DOWN = 1,
    RIJ_V8_PROFILE_UP = 2,
    RIJ_V8_PROFILE_UROB = 3,
    RIJ_V8_PURPOSE_ENC = 1,
    RIJ_V8_PURPOSE_MAC = 2,
    RIJ_V8_PURPOSE_IV = 3,
    RIJ_V8_PURPOSE_OUTER = 4
};

typedef struct {
    uint8_t direction, profile, purpose;
} rij_v8_key_label_t;

/* Same label table as FS/BK: only the suite byte in the KDF input differs, so
 * the three suites derive independent keys from the same root material. */
static const rij_v8_key_label_t rij_v8_labels[AEAD_RIJ_V8_K_COUNT] = {
    {RIJ_V8_DIR_DOWN, RIJ_V8_PROFILE_DOWN, RIJ_V8_PURPOSE_ENC},
    {RIJ_V8_DIR_DOWN, RIJ_V8_PROFILE_DOWN, RIJ_V8_PURPOSE_MAC},
    {RIJ_V8_DIR_DOWN, RIJ_V8_PROFILE_DOWN, RIJ_V8_PURPOSE_IV},
    {RIJ_V8_DIR_UP,   RIJ_V8_PROFILE_UP,   RIJ_V8_PURPOSE_ENC},
    {RIJ_V8_DIR_UP,   RIJ_V8_PROFILE_UP,   RIJ_V8_PURPOSE_MAC},
    {RIJ_V8_DIR_DOWN, RIJ_V8_PROFILE_UROB, RIJ_V8_PURPOSE_ENC},
    {RIJ_V8_DIR_DOWN, RIJ_V8_PROFILE_UROB, RIJ_V8_PURPOSE_MAC},
    {RIJ_V8_DIR_DOWN, RIJ_V8_PROFILE_UROB, RIJ_V8_PURPOSE_OUTER},
    {RIJ_V8_DIR_UP,   RIJ_V8_PROFILE_UROB, RIJ_V8_PURPOSE_ENC},
    {RIJ_V8_DIR_UP,   RIJ_V8_PROFILE_UROB, RIJ_V8_PURPOSE_MAC},
    {RIJ_V8_DIR_UP,   RIJ_V8_PROFILE_UROB, RIJ_V8_PURPOSE_OUTER}
};

#define RIJ_V8_BLK AEAD_RIJ_V8_BLOCK_LEN

/* Block-call counter for the CMAC/CTR side. GCM block calls are counted
 * separately by the gcm module (g_rijndael256_block_calls). */
uint32_t g_rij_v8_blk = 0u;

static void rij_enc(const rijndael256_ctx_t *ks,
                    const uint8_t in[RIJ_V8_BLK], uint8_t out[RIJ_V8_BLK])
{
    rijndael256_encrypt(ks, in, out);
    g_rij_v8_blk++;
}

/* helpers */

static void rij_be64(uint8_t out[8], uint64_t value)
{
    unsigned i;
    for (i = 0u; i < 8u; ++i)
        out[i] = (uint8_t)(value >> (56u - 8u * i));
}

static void rij_be32(uint8_t out[4], uint32_t value)
{
    unsigned i;
    for (i = 0u; i < 4u; ++i)
        out[i] = (uint8_t)(value >> (24u - 8u * i));
}

static void rij_prefix(uint8_t out[AEAD_RIJ_V8_PREFIX_LEN], uint64_t record,
                       uint32_t adlen, uint32_t mlen)
{
    rij_be64(out, record);
    rij_be32(out + 8, adlen);
    rij_be32(out + 12, mlen);
}

/* Same volatile byte loop as fs_wipe/aead_wipe -- kept identical so the
 * forgery-rejection cost is comparable across suites. */
static void rij_wipe(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- != 0u)
        *p++ = 0u;
}

static int rij_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0u;
    size_t i;
    for (i = 0u; i < len; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static int rij_ready(const aead_rij_v8_ctx_t *ctx)
{
    return ctx != NULL && ctx->epoch_valid != 0u;
}

static int rij_buffers(const uint8_t *ad, uint32_t adlen,
                       const uint8_t *in, uint32_t len,
                       const uint8_t *out)
{
    if (adlen != 0u && ad == NULL)
        return 0;
    return len == 0u || (in != NULL && out != NULL);
}

/* CMAC/OMAC1 on Rijndael */

/* Multiply by x in GF(2^256), poly x^256 + x^10 + x^5 + x^2 + 1 (Rb = 0x425).
 * Same field as the wide-GCM hash, and the same routine the v5 SIV uses. */
static void rij_dbl(uint8_t b[RIJ_V8_BLK])
{
    int msb = b[0] >> 7;
    /* unsigned: RIJ_V8_BLK is an unsigned constant, so a signed index made
     * this a -Wsign-compare warning under -Wall -Wextra.  No behaviour change,
     * the range is 0..30. */
    unsigned i;
    for (i = 0u; i < RIJ_V8_BLK - 1u; ++i)
        b[i] = (uint8_t)((b[i] << 1) | (b[i + 1] >> 7));
    b[RIJ_V8_BLK - 1] = (uint8_t)(b[RIJ_V8_BLK - 1] << 1);
    if (msb) { b[RIJ_V8_BLK - 2] ^= 0x04u; b[RIJ_V8_BLK - 1] ^= 0x25u; }
}

static void rij_mac_init(aead_rij_v8_mac_t *m,
                         const uint8_t key[AEAD_RIJ_V8_KEY_LEN])
{
    uint8_t L[RIJ_V8_BLK];
    memset(L, 0, sizeof(L));
    rijndael256_set_key(&m->ks, key);
    rij_enc(&m->ks, L, L);
    memcpy(m->sub1, L, RIJ_V8_BLK); rij_dbl(m->sub1);
    memcpy(m->sub2, m->sub1, RIJ_V8_BLK); rij_dbl(m->sub2);
    rij_wipe(L, sizeof(L));
}

typedef struct { const uint8_t *p; size_t len; } rij_v8_iov_t;

/* CMAC over the concatenation of the iov segments, without materialising it.
 * The V8 prefix carries record/adlen/mlen, so segment boundaries are already
 * unambiguous and no S2V doubling is needed on top. */
static void rij_mac_iov(const aead_rij_v8_mac_t *m,
                        const rij_v8_iov_t *iov, unsigned n,
                        uint8_t out[RIJ_V8_BLK])
{
    uint8_t X[RIJ_V8_BLK], blk[RIJ_V8_BLK];
    size_t total = 0u, consumed = 0u, fill = 0u;
    unsigned i;
    /* unsigned, as for rij_dbl above: RIJ_V8_BLK is unsigned. */
    unsigned j;

    memset(X, 0, sizeof(X));
    for (i = 0u; i < n; ++i)
        total += iov[i].len;

    for (i = 0u; i < n; ++i) {
        const uint8_t *p = iov[i].p;
        size_t rem = iov[i].len;
        while (rem != 0u) {
            size_t take = RIJ_V8_BLK - fill;
            if (take > rem) take = rem;
            memcpy(blk + fill, p, take);
            fill += take; p += take; rem -= take; consumed += take;
            /* only fold a full block once we know it is not the last one */
            if (fill == RIJ_V8_BLK && consumed < total) {
                for (j = 0u; j < RIJ_V8_BLK; ++j) X[j] ^= blk[j];
                rij_enc(&m->ks, X, X);
                fill = 0u;
            }
        }
    }

    if (fill == RIJ_V8_BLK) {                    /* complete final block */
        for (j = 0u; j < RIJ_V8_BLK; ++j) blk[j] ^= m->sub1[j];
    } else {                                     /* pad, then K2 */
        memset(blk + fill, 0, RIJ_V8_BLK - fill);
        blk[fill] = 0x80u;
        for (j = 0u; j < RIJ_V8_BLK; ++j) blk[j] ^= m->sub2[j];
    }
    for (j = 0u; j < RIJ_V8_BLK; ++j) X[j] ^= blk[j];
    rij_enc(&m->ks, X, out);

    rij_wipe(X, sizeof(X));
    rij_wipe(blk, sizeof(blk));
}

static void rij_mac3(const aead_rij_v8_mac_t *m, uint64_t record,
                     const uint8_t *ad, uint32_t adlen,
                     const uint8_t *payload, uint32_t len,
                     uint8_t tag[AEAD_RIJ_V8_UP_SIV_LEN])
{
    uint8_t prefix[AEAD_RIJ_V8_PREFIX_LEN];
    rij_v8_iov_t iov[3];
    rij_prefix(prefix, record, adlen, len);
    iov[0].p = prefix; iov[0].len = AEAD_RIJ_V8_PREFIX_LEN;
    iov[1].p = ad;     iov[1].len = adlen;
    iov[2].p = payload; iov[2].len = len;
    rij_mac_iov(m, iov, 3u, tag);
}

static void rij_mac4(const aead_rij_v8_mac_t *m, uint64_t record,
                     const uint8_t inner[AEAD_RIJ_V8_UP_SIV_LEN],
                     const uint8_t *ad, uint32_t adlen,
                     const uint8_t *payload, uint32_t len,
                     uint8_t tag[AEAD_RIJ_V8_UP_SIV_LEN])
{
    uint8_t prefix[AEAD_RIJ_V8_PREFIX_LEN];
    rij_v8_iov_t iov[4];
    rij_prefix(prefix, record, adlen, len);
    iov[0].p = prefix; iov[0].len = AEAD_RIJ_V8_PREFIX_LEN;
    iov[1].p = inner;  iov[1].len = AEAD_RIJ_V8_UP_SIV_LEN;
    iov[2].p = ad;     iov[2].len = adlen;
    iov[3].p = payload; iov[3].len = len;
    rij_mac_iov(m, iov, 4u, tag);
}

/* CTR */

/* CTR keyed by the 32-byte SIV used as the initial counter block. Two bits are
 * cleared exactly as RFC 5297 does, leaving counter headroom so incrementing
 * the block cannot walk into the synthetic-IV bits. */
static void rij_ctr(const rijndael256_ctx_t *ks,
                    const uint8_t nonce[RIJ_V8_BLK],
                    const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t ctr[RIJ_V8_BLK], stream[RIJ_V8_BLK];
    size_t off = 0u;
    int i;

    memcpy(ctr, nonce, RIJ_V8_BLK);
    ctr[24] &= 0x7fu;
    ctr[28] &= 0x7fu;

    while (off < len) {
        size_t bl = (len - off) > RIJ_V8_BLK ? (size_t)RIJ_V8_BLK : (len - off);
        size_t j;
        rij_enc(ks, ctr, stream);
        for (j = 0u; j < bl; ++j)
            out[off + j] = (uint8_t)(in[off + j] ^ stream[j]);
        off += bl;
        for (i = RIJ_V8_BLK - 1; i >= 0; --i) { if (++ctr[i]) break; }
    }
    rij_wipe(ctr, sizeof(ctr));
    rij_wipe(stream, sizeof(stream));
}

/* KDF */

static void rij_kdf_label(uint8_t label[32], const rij_v8_key_label_t *kind,
                          uint64_t session, uint64_t epoch)
{
    memset(label, 0, 32u);
    memcpy(label, "BFROST", 6u);
    label[6] = AEAD_RIJ_V8_SUITE;
    label[7] = AEAD_RIJ_V8_VERSION;
    label[8] = kind->direction;
    label[9] = kind->profile;
    label[10] = kind->purpose;
    label[11] = 0x01u;
    rij_be64(label + 12, session);
    rij_be64(label + 20, epoch);
    memcpy(label + 28, "KDF1", 4u);
}

int aead_rij_v8_precompute(const uint8_t key[AEAD_RIJ_V8_KEY_LEN],
                           aead_rij_v8_ctx_t *ctx)
{
    if (key == NULL || ctx == NULL)
        return 0;
    memset(ctx, 0, sizeof(*ctx));
    rij_mac_init(&ctx->root, key);
    return 1;
}

int aead_rij_v8_set_epoch(aead_rij_v8_ctx_t *ctx,
                          uint64_t session, uint64_t epoch)
{
    uint8_t label[32], out[RIJ_V8_BLK], iv_label[16];
    uint32_t i;
    rij_v8_iov_t one;

    if (ctx == NULL)
        return 0;
    ctx->epoch_valid = 0u;

    for (i = 0u; i < AEAD_RIJ_V8_K_COUNT; ++i) {
        rij_kdf_label(label, &rij_v8_labels[i], session, epoch);
        one.p = label; one.len = sizeof(label);
        rij_mac_iov(&ctx->root, &one, 1u, out);
        memcpy(ctx->k[i], out, AEAD_RIJ_V8_KEY_LEN);
    }

    /* K_DOWN_MAC is intentionally not turned into a context: wide GCM
     * authenticates internally. It is still derived above so that the epoch
     * setup cost matches FS/BK. */
    if (!rijndael256_gcm_precompute(ctx->k[AEAD_RIJ_V8_K_DOWN_ENC],
                                    &ctx->down_gcm))
        return 0;
    rijndael256_set_key(&ctx->up_enc,      ctx->k[AEAD_RIJ_V8_K_UP_ENC]);
    rijndael256_set_key(&ctx->ur_down_enc, ctx->k[AEAD_RIJ_V8_K_UR_DOWN_ENC]);
    rijndael256_set_key(&ctx->ur_up_enc,   ctx->k[AEAD_RIJ_V8_K_UR_UP_ENC]);

    rij_mac_init(&ctx->down_iv,      ctx->k[AEAD_RIJ_V8_K_DOWN_IV]);
    rij_mac_init(&ctx->up_mac,       ctx->k[AEAD_RIJ_V8_K_UP_MAC]);
    rij_mac_init(&ctx->ur_down_mac,  ctx->k[AEAD_RIJ_V8_K_UR_DOWN_MAC]);
    rij_mac_init(&ctx->ur_down_outer, ctx->k[AEAD_RIJ_V8_K_UR_DOWN_OUT]);
    rij_mac_init(&ctx->ur_up_mac,    ctx->k[AEAD_RIJ_V8_K_UR_UP_MAC]);
    rij_mac_init(&ctx->ur_up_outer,  ctx->k[AEAD_RIJ_V8_K_UR_UP_OUT]);

    memset(iv_label, 0, sizeof(iv_label));
    memcpy(iv_label, "BFROST|IVBASE", 13u);
    one.p = iv_label; one.len = sizeof(iv_label);
    rij_mac_iov(&ctx->down_iv, &one, 1u, out);
    memcpy(ctx->n_epoch, out, AEAD_RIJ_V8_N_EPOCH_LEN);

    ctx->session = session;
    ctx->epoch = epoch;
    ctx->epoch_valid = 1u;

    rij_wipe(label, sizeof(label));
    rij_wipe(out, sizeof(out));
    rij_wipe(iv_label, sizeof(iv_label));
    return 1;
}

/* IV = n_epoch[0..3] || be64(record). See the header for why this is enough. */
static void rij_v8_iv(const aead_rij_v8_ctx_t *ctx, uint64_t record,
                      uint8_t iv[AEAD_RIJ_V8_IV_LEN])
{
    memcpy(iv, ctx->n_epoch, 4u);
    rij_be64(iv + 4, record);
}

/* downlink: EtM, wide GCM */

int aead_rij_v8_down_seal(const aead_rij_v8_ctx_t *ctx, uint64_t record,
                          const uint8_t *ad, uint32_t adlen,
                          const uint8_t *pt, uint32_t len, uint8_t *ct,
                          uint8_t tag[AEAD_RIJ_V8_DOWN_TAG_LEN])
{
    uint8_t iv[AEAD_RIJ_V8_IV_LEN];
    if (!rij_ready(ctx) || tag == NULL || !rij_buffers(ad, adlen, pt, len, ct))
        return 0;
    rij_v8_iv(ctx, record, iv);
    if (!rijndael256_gcm_ctr_crypt_online(&ctx->down_gcm, iv, pt, len, ct))
        return 0;
    if (!rijndael256_gcm_auth_online(&ctx->down_gcm, iv, ad, adlen,
                                     ct, len, tag)) {
        if (ct != NULL) rij_wipe(ct, len);
        return 0;
    }
    return 1;
}

int aead_rij_v8_down_open(const aead_rij_v8_ctx_t *ctx, uint64_t record,
                          const uint8_t *ad, uint32_t adlen,
                          const uint8_t *ct, uint32_t len,
                          const uint8_t tag[AEAD_RIJ_V8_DOWN_TAG_LEN],
                          uint8_t *pt)
{
    uint8_t iv[AEAD_RIJ_V8_IV_LEN];
    if (!rij_ready(ctx) || tag == NULL || !rij_buffers(ad, adlen, ct, len, pt)) {
        if (pt != NULL) rij_wipe(pt, len);
        return 0;
    }
    rij_v8_iv(ctx, record, iv);
    /* Verify-then-Dec: no plaintext is produced on a forgery. */
    if (!rijndael256_gcm_verify_online(&ctx->down_gcm, iv, ad, adlen,
                                       ct, len, tag)) {
        if (pt != NULL) rij_wipe(pt, len);
        return 0;
    }
    if (!rijndael256_gcm_ctr_crypt_online(&ctx->down_gcm, iv, ct, len, pt)) {
        if (pt != NULL) rij_wipe(pt, len);
        return 0;
    }
    return 1;
}

/* uplink: SIV (MtE) */

int aead_rij_v8_up_seal(const aead_rij_v8_ctx_t *ctx, uint64_t challenge,
                        const uint8_t *ad, uint32_t adlen,
                        const uint8_t *pt, uint32_t len,
                        uint8_t *ct, uint8_t siv[AEAD_RIJ_V8_UP_SIV_LEN])
{
    if (!rij_ready(ctx) || siv == NULL || !rij_buffers(ad, adlen, pt, len, ct))
        return 0;
    rij_mac3(&ctx->up_mac, challenge, ad, adlen, pt, len, siv);
    rij_ctr(&ctx->up_enc, siv, pt, len, ct);
    return 1;
}

int aead_rij_v8_up_open(const aead_rij_v8_ctx_t *ctx, uint64_t challenge,
                        const uint8_t *ad, uint32_t adlen,
                        const uint8_t *ct, uint32_t len,
                        const uint8_t siv[AEAD_RIJ_V8_UP_SIV_LEN], uint8_t *pt)
{
    uint8_t expected[AEAD_RIJ_V8_UP_SIV_LEN];
    if (!rij_ready(ctx) || siv == NULL || !rij_buffers(ad, adlen, ct, len, pt)) {
        if (pt != NULL) rij_wipe(pt, len);
        return 0;
    }
    /* Dec-then-Verify: the SIV is the counter, so decryption must complete
     * before the tag can be recomputed -- hence the wipe below. */
    rij_ctr(&ctx->up_enc, siv, ct, len, pt);
    rij_mac3(&ctx->up_mac, challenge, ad, adlen, pt, len, expected);
    if (!rij_equal(expected, siv, AEAD_RIJ_V8_UP_SIV_LEN)) {
        if (pt != NULL) rij_wipe(pt, len);
        rij_wipe(expected, sizeof(expected));
        return 0;
    }
    rij_wipe(expected, sizeof(expected));
    return 1;
}

/* UROB */

static int rij_urob_seal(const aead_rij_v8_ctx_t *ctx, uint64_t record,
                         const uint8_t *ad, uint32_t adlen,
                         const uint8_t *pt, uint32_t len,
                         uint8_t *ct, uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN],
                         const rijndael256_ctx_t *enc,
                         const aead_rij_v8_mac_t *inner,
                         const aead_rij_v8_mac_t *outer)
{
    uint8_t full[AEAD_RIJ_V8_UP_SIV_LEN];
    if (!rij_ready(ctx) || tag == NULL || !rij_buffers(ad, adlen, pt, len, ct))
        return 0;
    rij_mac3(inner, record, ad, adlen, pt, len, tag);
    rij_ctr(enc, tag, pt, len, ct);
    rij_mac4(outer, record, tag, ad, adlen, ct, len, full);
    memcpy(tag + AEAD_RIJ_V8_UP_SIV_LEN, full, AEAD_RIJ_V8_DOWN_TAG_LEN);
    rij_wipe(full, sizeof(full));
    return 1;
}

static int rij_urob_open(const aead_rij_v8_ctx_t *ctx, uint64_t record,
                         const uint8_t *ad, uint32_t adlen,
                         const uint8_t *ct, uint32_t len,
                         const uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN],
                         uint8_t *pt,
                         const rijndael256_ctx_t *enc,
                         const aead_rij_v8_mac_t *inner,
                         const aead_rij_v8_mac_t *outer)
{
    uint8_t outer_expected[AEAD_RIJ_V8_UP_SIV_LEN];
    uint8_t inner_expected[AEAD_RIJ_V8_UP_SIV_LEN];
    if (!rij_ready(ctx) || tag == NULL || !rij_buffers(ad, adlen, ct, len, pt)) {
        if (pt != NULL) rij_wipe(pt, len);
        return 0;
    }
    /* outer layer first: a forged outer tag costs no decryption at all */
    rij_mac4(outer, record, tag, ad, adlen, ct, len, outer_expected);
    if (!rij_equal(outer_expected, tag + AEAD_RIJ_V8_UP_SIV_LEN,
                   AEAD_RIJ_V8_DOWN_TAG_LEN)) {
        if (pt != NULL) rij_wipe(pt, len);
        rij_wipe(outer_expected, sizeof(outer_expected));
        return 0;
    }
    rij_ctr(enc, tag, ct, len, pt);
    rij_mac3(inner, record, ad, adlen, pt, len, inner_expected);
    if (!rij_equal(inner_expected, tag, AEAD_RIJ_V8_UP_SIV_LEN)) {
        if (pt != NULL) rij_wipe(pt, len);
        rij_wipe(outer_expected, sizeof(outer_expected));
        rij_wipe(inner_expected, sizeof(inner_expected));
        return 0;
    }
    rij_wipe(outer_expected, sizeof(outer_expected));
    rij_wipe(inner_expected, sizeof(inner_expected));
    return 1;
}

int aead_rij_v8_urob_down_seal(
    const aead_rij_v8_ctx_t *ctx, uint64_t record, const uint8_t *ad,
    uint32_t adlen, const uint8_t *pt, uint32_t len, uint8_t *ct,
    uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN])
{
    if (ctx == NULL) return 0;
    return rij_urob_seal(ctx, record, ad, adlen, pt, len, ct, tag,
                         &ctx->ur_down_enc, &ctx->ur_down_mac,
                         &ctx->ur_down_outer);
}

int aead_rij_v8_urob_down_open(
    const aead_rij_v8_ctx_t *ctx, uint64_t record, const uint8_t *ad,
    uint32_t adlen, const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN], uint8_t *pt)
{
    if (ctx == NULL) { if (pt != NULL) rij_wipe(pt, len); return 0; }
    return rij_urob_open(ctx, record, ad, adlen, ct, len, tag, pt,
                         &ctx->ur_down_enc, &ctx->ur_down_mac,
                         &ctx->ur_down_outer);
}

int aead_rij_v8_urob_up_seal(
    const aead_rij_v8_ctx_t *ctx, uint64_t challenge, const uint8_t *ad,
    uint32_t adlen, const uint8_t *pt, uint32_t len, uint8_t *ct,
    uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN])
{
    if (ctx == NULL) return 0;
    return rij_urob_seal(ctx, challenge, ad, adlen, pt, len, ct, tag,
                         &ctx->ur_up_enc, &ctx->ur_up_mac, &ctx->ur_up_outer);
}

int aead_rij_v8_urob_up_open(
    const aead_rij_v8_ctx_t *ctx, uint64_t challenge, const uint8_t *ad,
    uint32_t adlen, const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN], uint8_t *pt)
{
    if (ctx == NULL) { if (pt != NULL) rij_wipe(pt, len); return 0; }
    return rij_urob_open(ctx, challenge, ad, adlen, ct, len, tag, pt,
                         &ctx->ur_up_enc, &ctx->ur_up_mac, &ctx->ur_up_outer);
}
