#ifndef SUPERSONIC_FS_STAR_H
#define SUPERSONIC_FS_STAR_H

#include <stdint.h>
#include "sonics_ref.h"

typedef struct {
    uint8_t K_prime[SONICS_256_K_SIZE];
    uint8_t mask[SONICS_256_N_SIZE];
} supersonic256_star_ctx_t;

/* Read-only scatter/gather input, interpreted as bytewise concatenation. */
typedef struct {
    const uint8_t *base;
    uint32_t len;
} supersonic_fs_iov_t;

/* Split API: precompute K'/mask once, then call online per message */
void supersonic_256_star_precompute(const uint8_t key[16],
                                    supersonic256_star_ctx_t *ctx);

void supersonic_256_star_compute(const supersonic256_star_ctx_t *ctx,
                                uint8_t out_left[16], uint8_t out_right[16],
                                const uint8_t *message, uint32_t mlen);

/* Returns 1 on success, or 0 for invalid input/length overflow. */
int supersonic_256_star_compute_iov(
    const supersonic256_star_ctx_t *ctx,
    uint8_t out_left[16], uint8_t out_right[16],
    const supersonic_fs_iov_t *iov, uint32_t iovcnt);

void supersonic_256_star(const uint8_t key[16],
                         uint8_t out_left[16], uint8_t out_right[16],
                         const uint8_t *message, const uint32_t mlen);

void supersonic_384_star(const uint8_t key[16],
                         uint8_t out_left[16], uint8_t out_right[16],
                         const uint8_t *message, const uint32_t mlen);

void supersonic_192_star(const uint8_t key[16],
                         uint8_t out_left[8], uint8_t out_right[8],
                         const uint8_t *message, const uint32_t mlen);

/* Call counters */
void supersonic_fs_star_reset_counters(void);
void supersonic_fs256_star_get_counters(uint32_t *oneleg, uint32_t *twoleg);
void supersonic_fs384_star_get_counters(uint32_t *oneleg, uint32_t *twoleg);

#endif
