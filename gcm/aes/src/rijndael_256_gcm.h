#ifndef RIJNDAEL_256_GCM_H
#define RIJNDAEL_256_GCM_H

#include <stddef.h>
#include <stdint.h>
#include "rijndael256.h"

/*
 * Experimental Rijndael-256 wide-block GCM-like reference construction.
 *
 * This is NOT the NIST GCM specified by SP 800-38D: standard GCM is defined
 * only for a 128-bit block cipher.  It is also not a claim of compatibility
 * with any future NIST "wGCM" specification.  The construction here fixes:
 *
 *   - Rijndael-256/256 (256-bit key and 256-bit block),
 *   - a 96-bit nonce,
 *   - a 32-bit big-endian counter in the final four block bytes,
 *   - polynomial x^256 + x^10 + x^5 + x^2 + 1 for the hash field,
 *   - a 128-bit authentication tag.
 *
 * Keep it labelled as an experimental wide-data research baseline in papers
 * and reports.  The fixed-size nonce API intentionally has no iv_len argument;
 * callers cannot accidentally copy an attacker-controlled length into a
 * 32-byte counter buffer.
 */

#define RIJNDAEL256_GCM_NONCE_LEN  12U
#define RIJNDAEL256_GCM_TAG_LEN    16U
#define RIJNDAEL256_KEY_LEN        32U
#define RIJNDAEL256_BLOCK_LEN      32U

typedef struct {
    rijndael256_ctx_t cipher;
    uint8_t H[RIJNDAEL256_BLOCK_LEN];
} rijndael256_gcm_ctx_t;

extern uint32_t g_rijndael256_block_calls;

void rijndael256_gcm_counters_reset(void);
uint32_t rijndael256_gcm_get_block_calls(void);

/*
 * Returns 1 if the lengths are representable by the encoded 64-bit bit-length
 * fields and text_len fits the 32-bit counter space, otherwise returns 0.
 * Exposed so a benchmark can test the rejection boundary without allocating a
 * multi-gigabyte buffer.
 */
int rijndael256_gcm_lengths_valid(size_t aad_len, size_t text_len);

/* All operations return 1 on success and 0 on invalid input/length. */
int rijndael256_gcm_ctr_crypt(const uint8_t key[RIJNDAEL256_KEY_LEN],
                              const uint8_t iv[RIJNDAEL256_GCM_NONCE_LEN],
                              const uint8_t *in, size_t len,
                              uint8_t *out);

int rijndael256_gcm_ctr_crypt_online(const rijndael256_gcm_ctx_t *ctx,
                                     const uint8_t iv[RIJNDAEL256_GCM_NONCE_LEN],
                                     const uint8_t *in, size_t len,
                                     uint8_t *out);

int rijndael256_gcm_auth(const uint8_t key[RIJNDAEL256_KEY_LEN],
                         const uint8_t iv[RIJNDAEL256_GCM_NONCE_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ct, size_t ct_len,
                         uint8_t tag[RIJNDAEL256_GCM_TAG_LEN]);

int rijndael256_gcm_verify(const uint8_t key[RIJNDAEL256_KEY_LEN],
                           const uint8_t iv[RIJNDAEL256_GCM_NONCE_LEN],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t tag[RIJNDAEL256_GCM_TAG_LEN]);

int rijndael256_gcm_encrypt_auth(const uint8_t key[RIJNDAEL256_KEY_LEN],
                                 const uint8_t iv[RIJNDAEL256_GCM_NONCE_LEN],
                                 const uint8_t *aad, size_t aad_len,
                                 const uint8_t *pt, size_t pt_len,
                                 uint8_t *ct,
                                 uint8_t tag[RIJNDAEL256_GCM_TAG_LEN]);

int rijndael256_gcm_decrypt_verify(const uint8_t key[RIJNDAEL256_KEY_LEN],
                                   const uint8_t iv[RIJNDAEL256_GCM_NONCE_LEN],
                                   const uint8_t *aad, size_t aad_len,
                                   const uint8_t *ct, size_t ct_len,
                                   const uint8_t tag[RIJNDAEL256_GCM_TAG_LEN],
                                   uint8_t *pt);

/* Split API: precompute the key schedule and hash key once per key. */
int rijndael256_gcm_precompute(const uint8_t key[RIJNDAEL256_KEY_LEN],
                               rijndael256_gcm_ctx_t *ctx);

int rijndael256_gcm_auth_online(const rijndael256_gcm_ctx_t *ctx,
                                const uint8_t iv[RIJNDAEL256_GCM_NONCE_LEN],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ct, size_t ct_len,
                                uint8_t tag[RIJNDAEL256_GCM_TAG_LEN]);

int rijndael256_gcm_verify_online(const rijndael256_gcm_ctx_t *ctx,
                                  const uint8_t iv[RIJNDAEL256_GCM_NONCE_LEN],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ct, size_t ct_len,
                                  const uint8_t tag[RIJNDAEL256_GCM_TAG_LEN]);

#endif
