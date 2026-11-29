/* Rijndael-256 instantiation of the role-aware AEAD API.
 *
 * Mirrors aead_fs_v8.h / aead_v8.h so the three suites produce the same rows.
 * The V8 *profile* is primitive-independent -- same KDF labels, same 11
 * subkeys, same record||adlen||mlen prefix, same EtM-down / SIV-up / two-layer
 * UROB shapes, same wipe-on-every-failure discipline. Only the primitives
 * differ, and Rijndael-256 has no forkcipher, so:
 *
 *   FS / BK                          Rijndael-256
 *   GCTR-3 encrypt + Supersonic* MAC wide GCM (authenticates internally)
 *   GCTR-3' with SIV as nonce        CTR with the SIV as counter block
 *   supersonic_256_star (32-B MAC)   CMAC/OMAC1 on Rijndael-256 (32-B MAC)
 *
 * Consequences, all deliberate:
 *
 *   - KEYS ARE 32 BYTES, not 16: that is Rijndael-256's native key size, and
 *     the CMAC output is 32 bytes, so a subkey falls straight out of the KDF.
 *
 *   - K_DOWN_MAC IS DERIVED BUT UNUSED. Wide GCM authenticates internally, so
 *     the downlink needs no separate MAC key. The key is still derived so that
 *     set_epoch does the same 11 KDF invocations as FS/BK and the "epoch setup"
 *     row stays comparable across suites.
 *
 *   - THE DOWNLINK BINDS `record` VIA THE GCM IV, not via a MAC prefix. GCM
 *     mixes the IV into the tag through E(J0), so the record is authenticated;
 *     prepending the V8 prefix to the AAD as FS does would be redundant and
 *     would cost a copy. IV = n_epoch[0..3] || be64(record): V8 re-derives
 *     K_DOWN_ENC per (session, epoch), so uniqueness is only required per
 *     record within an epoch, and the four epoch bytes are defence in depth
 *     against a context reused across epochs.
 *
 * Tag sizes are identical to FS/BK (16 / 32 / 48) so the table columns align.
 *
 * The wide-GCM construction is an experimental research baseline, not
 * NIST SP 800-38D GCM -- see rijndael_256_gcm.h.
 */
#ifndef AEAD_RIJ_V8_H
#define AEAD_RIJ_V8_H

#include <stddef.h>
#include <stdint.h>

#include "rijndael256.h"
#include "rijndael_256_gcm.h"

#define AEAD_RIJ_V8_SUITE        0x03u   /* BK = 0x01, FS = 0x02 */
#define AEAD_RIJ_V8_VERSION      0x08u
#define AEAD_RIJ_V8_PREFIX_LEN   16u
#define AEAD_RIJ_V8_KEY_LEN      32u     /* Rijndael-256 native key size */
#define AEAD_RIJ_V8_DOWN_TAG_LEN 16u
#define AEAD_RIJ_V8_UP_SIV_LEN   32u
#define AEAD_RIJ_V8_UROB_TAG_LEN 48u
#define AEAD_RIJ_V8_IV_LEN       12u     /* wide-GCM nonce */
#define AEAD_RIJ_V8_N_EPOCH_LEN  16u
#define AEAD_RIJ_V8_BLOCK_LEN    32u

enum {
    AEAD_RIJ_V8_K_DOWN_ENC = 0,
    AEAD_RIJ_V8_K_DOWN_MAC,          /* derived, unused: GCM authenticates */
    AEAD_RIJ_V8_K_DOWN_IV,
    AEAD_RIJ_V8_K_UP_ENC,
    AEAD_RIJ_V8_K_UP_MAC,
    AEAD_RIJ_V8_K_UR_DOWN_ENC,
    AEAD_RIJ_V8_K_UR_DOWN_MAC,
    AEAD_RIJ_V8_K_UR_DOWN_OUT,
    AEAD_RIJ_V8_K_UR_UP_ENC,
    AEAD_RIJ_V8_K_UR_UP_MAC,
    AEAD_RIJ_V8_K_UR_UP_OUT,
    AEAD_RIJ_V8_K_COUNT
};

/* CMAC/OMAC1 state: key schedule plus the two doubling subkeys. */
typedef struct {
    rijndael256_ctx_t ks;
    uint8_t sub1[AEAD_RIJ_V8_BLOCK_LEN];
    uint8_t sub2[AEAD_RIJ_V8_BLOCK_LEN];
} aead_rij_v8_mac_t;

typedef struct {
    aead_rij_v8_mac_t root;
    uint8_t k[AEAD_RIJ_V8_K_COUNT][AEAD_RIJ_V8_KEY_LEN];

    rijndael256_gcm_ctx_t down_gcm;          /* downlink: wide GCM      */
    rijndael256_ctx_t     up_enc;            /* uplink CTR              */
    rijndael256_ctx_t     ur_down_enc;
    rijndael256_ctx_t     ur_up_enc;

    aead_rij_v8_mac_t down_iv;               /* derives n_epoch         */
    aead_rij_v8_mac_t up_mac;
    aead_rij_v8_mac_t ur_down_mac;
    aead_rij_v8_mac_t ur_down_outer;
    aead_rij_v8_mac_t ur_up_mac;
    aead_rij_v8_mac_t ur_up_outer;

    uint8_t n_epoch[AEAD_RIJ_V8_N_EPOCH_LEN];
    uint64_t session;
    uint64_t epoch;
    uint8_t epoch_valid;
} aead_rij_v8_ctx_t;

int aead_rij_v8_precompute(const uint8_t key[AEAD_RIJ_V8_KEY_LEN],
                           aead_rij_v8_ctx_t *ctx);
int aead_rij_v8_set_epoch(aead_rij_v8_ctx_t *ctx,
                          uint64_t session, uint64_t epoch);

int aead_rij_v8_down_seal(const aead_rij_v8_ctx_t *ctx, uint64_t record,
                          const uint8_t *ad, uint32_t adlen,
                          const uint8_t *pt, uint32_t len,
                          uint8_t *ct,
                          uint8_t tag[AEAD_RIJ_V8_DOWN_TAG_LEN]);
int aead_rij_v8_down_open(const aead_rij_v8_ctx_t *ctx, uint64_t record,
                          const uint8_t *ad, uint32_t adlen,
                          const uint8_t *ct, uint32_t len,
                          const uint8_t tag[AEAD_RIJ_V8_DOWN_TAG_LEN],
                          uint8_t *pt);

int aead_rij_v8_up_seal(const aead_rij_v8_ctx_t *ctx, uint64_t challenge,
                        const uint8_t *ad, uint32_t adlen,
                        const uint8_t *pt, uint32_t len,
                        uint8_t *ct, uint8_t siv[AEAD_RIJ_V8_UP_SIV_LEN]);
int aead_rij_v8_up_open(const aead_rij_v8_ctx_t *ctx, uint64_t challenge,
                        const uint8_t *ad, uint32_t adlen,
                        const uint8_t *ct, uint32_t len,
                        const uint8_t siv[AEAD_RIJ_V8_UP_SIV_LEN],
                        uint8_t *pt);

int aead_rij_v8_urob_down_seal(
    const aead_rij_v8_ctx_t *ctx, uint64_t record,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *pt, uint32_t len,
    uint8_t *ct, uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN]);
int aead_rij_v8_urob_down_open(
    const aead_rij_v8_ctx_t *ctx, uint64_t record,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN], uint8_t *pt);
int aead_rij_v8_urob_up_seal(
    const aead_rij_v8_ctx_t *ctx, uint64_t challenge,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *pt, uint32_t len,
    uint8_t *ct, uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN]);
int aead_rij_v8_urob_up_open(
    const aead_rij_v8_ctx_t *ctx, uint64_t challenge,
    const uint8_t *ad, uint32_t adlen,
    const uint8_t *ct, uint32_t len,
    const uint8_t tag[AEAD_RIJ_V8_UROB_TAG_LEN], uint8_t *pt);

#endif /* AEAD_RIJ_V8_H */
