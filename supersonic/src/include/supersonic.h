#ifndef SUPERSONIC_H
#define SUPERSONIC_H

#include <stdint.h>
#include "sonics_ref.h"

typedef struct {
    uint8_t K_prime[SONICS_256_K_SIZE];
    uint8_t mask[SONICS_256_N_SIZE];
} supersonic256_ctx_t;

void supersonic_384_forkskinny(const uint8_t key[16],
                               uint8_t out_left[16], uint8_t out_right[16],
                               const uint8_t *message, const uint32_t mlen);

void supersonic_256_forkskinny(const uint8_t key[16],
                               uint8_t out_left[16], uint8_t out_right[16],
                               const uint8_t *message, const uint32_t mlen);

void supersonic_192_forkskinny(const uint8_t key[16],
                               uint8_t out_left[8], uint8_t out_right[8],
                               const uint8_t *message, const uint32_t mlen);

void supersonic_256_butterknife(const uint8_t key[16],
                                uint8_t out_left[16], uint8_t out_right[16],
                                const uint8_t *message, const uint32_t mlen);

/* Split API: precompute K'/mask once, then compute per message */
void supersonic_256_bk_precompute(const uint8_t key[16], supersonic256_ctx_t *ctx);
void supersonic_256_bk_compute(const supersonic256_ctx_t *ctx,
                                uint8_t out_left[16], uint8_t out_right[16],
                                const uint8_t *message, uint32_t mlen);

void supersonic_256_fs_precompute(const uint8_t key[16], supersonic256_ctx_t *ctx);
void supersonic_256_fs_compute(const supersonic256_ctx_t *ctx,
                                uint8_t out_left[16], uint8_t out_right[16],
                                const uint8_t *message, uint32_t mlen);

/* butterknife variant call counters */
void supersonic_bk_reset_counters(void);
void supersonic_bk_get_counters(uint32_t *oneleg, uint32_t *twoleg);

#endif
