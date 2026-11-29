#ifndef GCTR3_H
#define GCTR3_H

#include <stddef.h>
#include <stdint.h>
#include "internal-forkskinny.h"

#define GCTR3_N           16u
#define GCTR3_TWO_N       32u
#define GCTR3_KEY_LEN     16u
#define GCTR3_BK_BRANCHES  8u   /* Butterknife max branches */

/* GCTR-3 / ForkSkinny */
void gctr_3_forkskinny(const uint8_t key[GCTR3_KEY_LEN],
                       const uint8_t R[GCTR3_N],
                       const uint8_t N[GCTR3_N],
                       const uint8_t *in, size_t len,
                       uint8_t *out);

void gctr_3_forkskinny_iv(const uint8_t key[GCTR3_KEY_LEN],
                          const uint8_t iv[GCTR3_TWO_N],
                          const uint8_t *in, size_t len,
                          uint8_t *out);

/* GCTR-3 / Butterknife */
void gctr_3_butterknife(const uint8_t key[GCTR3_KEY_LEN],
                        const uint8_t R[GCTR3_N],
                        const uint8_t N[GCTR3_N],
                        const uint8_t *in, size_t len,
                        uint8_t *out,
                        uint8_t num_branches);

void gctr_3_butterknife_iv(const uint8_t key[GCTR3_KEY_LEN],
                           const uint8_t iv[GCTR3_TWO_N],
                           const uint8_t *in, size_t len,
                           uint8_t *out,
                           uint8_t num_branches);

void gctr_3_butterknife_iv_full(const uint8_t key[GCTR3_KEY_LEN],
                                const uint8_t iv[GCTR3_TWO_N],
                                const uint8_t *in, size_t len,
                                uint8_t *out);

/* GCTR-3' / ForkSkinny */
void gctr_3_prime(const uint8_t *key,
                  const uint8_t tag[GCTR3_TWO_N],
                  const uint8_t *in, size_t len,
                  uint8_t *out);

/* GCTR-3' / Butterknife */
void gctr_3_prime_butterknife(const uint8_t key[GCTR3_KEY_LEN],
                              const uint8_t tag[GCTR3_TWO_N],
                              const uint8_t *in, size_t len,
                              uint8_t *out);

void gctr_3_prime_butterknife_rn(const uint8_t key[GCTR3_KEY_LEN],
                                 const uint8_t R[GCTR3_N],
                                 const uint8_t N[GCTR3_N],
                                 const uint8_t *in, size_t len,
                                 uint8_t *out);

/* GCTR-3 / ForkSkinny (online: key TK precomputed once, tweak computed per block) */
typedef struct {
    forkskinny_128_256_tweakey_schedule_t tks2;  /* TK2 from key, 75 rounds */
} gctr3_fs_ctx_t;

void gctr3_fs_precompute(const uint8_t key[GCTR3_KEY_LEN], gctr3_fs_ctx_t *ctx);

void gctr3_fs_encrypt_online(const gctr3_fs_ctx_t *ctx,
                              const uint8_t R[GCTR3_N],
                              const uint8_t N[GCTR3_N],
                              const uint8_t *in, size_t len,
                              uint8_t *out);

/* GCTR-3' / ForkSkinny, online form of gctr_3_prime().
 *
 * Same keystream as gctr_3_prime(key, tag, ...) -- GCTR-3' differs from GCTR-3
 * only by the two domain-separation bits on the per-block tweak, and the
 * key-dependent half (TK2) is identical, so it reuses gctr3_fs_ctx_t. Without
 * this, the SIV direction re-derived the ForkSkinny tweakey schedule inside its
 * per-block loop while the GCM direction did not, which made "with/without
 * precompute" mean different things in the two directions. */
void gctr3_fs_prime_online(const gctr3_fs_ctx_t *ctx,
                           const uint8_t tag[GCTR3_TWO_N],
                           const uint8_t *in, size_t len,
                           uint8_t *out);

#endif
