#ifndef SUPERSONIC_BUTTERKNIFE_STAR_H
#define SUPERSONIC_BUTTERKNIFE_STAR_H

#include <stdint.h>
#include "sonics_ref.h"

typedef struct {
    uint8_t K_prime[SONICS_256_K_SIZE];
    uint8_t mask[SONICS_256_N_SIZE];
} supersonic256_bk_star_ctx_t;

/*
 * Read-only scatter/gather input for the precomputed SuperSonic* MAC.
 * The segments are interpreted exactly as their bytewise concatenation.
 * This lets the AEAD layer authenticate an implicit protocol transcript,
 * optional associated data, and a potentially large message without either
 * transmitting the transcript or allocating a message-sized scratch buffer.
 */
typedef struct {
    const uint8_t *base;
    uint32_t len;
} supersonic_bk_iov_t;

void supersonic_256_butterknife_deoxys(const uint8_t key[16],
                                       uint8_t out_left[16],
                                       uint8_t out_right[16],
                                       const uint8_t *message,
                                       uint32_t mlen);

void supersonic_256_butterknife_skinny(const uint8_t key[16],
                                       uint8_t out_left[16],
                                       uint8_t out_right[16],
                                       const uint8_t *message,
                                       uint32_t mlen);

void supersonic_256_butterknife_deoxys_opt(const uint8_t key[16],
                                           uint8_t out_left[16],
                                           uint8_t out_right[16],
                                           const uint8_t *message,
                                           uint32_t mlen);

/* Split API: precompute BK(K)->K',mask once, then online per message */
void supersonic_256_bk_deoxys_precompute(const uint8_t key[16],
                                          supersonic256_bk_star_ctx_t *ctx);
void supersonic_256_bk_deoxys_compute(const supersonic256_bk_star_ctx_t *ctx,
                                      uint8_t out_left[16], uint8_t out_right[16],
                                      const uint8_t *message, uint32_t mlen);

void supersonic_256_bk_deoxys_opt_precompute(const uint8_t key[16],
                                              supersonic256_bk_star_ctx_t *ctx);
void supersonic_256_bk_deoxys_opt_compute(const supersonic256_bk_star_ctx_t *ctx,
                                          uint8_t out_left[16], uint8_t out_right[16],
                                          const uint8_t *message, uint32_t mlen);

/* Returns 1 on success and 0 for an invalid vector or length overflow. */
int supersonic_256_bk_deoxys_opt_compute_iov(
    const supersonic256_bk_star_ctx_t *ctx,
    uint8_t out_left[16], uint8_t out_right[16],
    const supersonic_bk_iov_t *iov, uint32_t iovcnt);

void supersonic_256_bk_skinny_precompute(const uint8_t key[16],
                                          supersonic256_bk_star_ctx_t *ctx);
void supersonic_256_bk_skinny_compute(const supersonic256_bk_star_ctx_t *ctx,
                                      uint8_t out_left[16], uint8_t out_right[16],
                                      const uint8_t *message, uint32_t mlen);

/* Call counters */
void supersonic_bk_deoxys_reset_counters(void);
void supersonic_bk_deoxys_get_counters(uint32_t *oneleg, uint32_t *twoleg);
void supersonic_bk_deoxys_opt_reset_counters(void);
void supersonic_bk_deoxys_opt_get_counters(uint32_t *oneleg, uint32_t *twoleg);
void supersonic_bk_skinny_reset_counters(void);
void supersonic_bk_skinny_get_counters(uint32_t *oneleg, uint32_t *twoleg);

#endif
