#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include "butterknife.h"
#include "include/sonics_ref.h"
#include "include/supersonic_fs_star.h"
#include "internal-forkskinny.h"
#include "skinny.h"

#define SUPERSONIC_STAR_256_ROUNDS 48u
#define SUPERSONIC_STAR_192_ROUNDS 40u

/* Call counters (reset via supersonic_fs_star_reset_counters) */
static uint32_t cnt_256_1leg;
static uint32_t cnt_256_2leg;
static uint32_t cnt_384_1leg;
static uint32_t cnt_384_2leg;

void supersonic_fs_star_reset_counters(void)
{
    cnt_256_1leg = cnt_256_2leg = 0;
    cnt_384_1leg = cnt_384_2leg = 0;
}

void supersonic_fs256_star_get_counters(uint32_t *oneleg, uint32_t *twoleg)
{
    *oneleg = cnt_256_1leg;
    *twoleg = cnt_256_2leg;
}

void supersonic_fs384_star_get_counters(uint32_t *oneleg, uint32_t *twoleg)
{
    *oneleg = cnt_384_1leg;
    *twoleg = cnt_384_2leg;
}

static void arrXOR(uint8_t *out, const uint8_t *right, uint16_t len)
{
    for (uint8_t i = 0; i < len; ++i) {
        out[i] ^= right[i];
    }
}

/* Double Function in GF(2^128).
 *
 * out[0] is the MOST significant byte, so doubling (multiply by x modulo
 * x^128 + x^7 + x^2 + x + 1) must take the overflow bit from out[0] and fold
 * 0x87 into the LEAST significant byte, out[15].  Reading the carry from
 * out[15] and folding into out[0] (as this did) instead throws the top bit
 * away: the map becomes 2-to-1 with kernel {0, 2^127} and is nilpotent with
 * L^128 = 0, so the SuperSonic m-chain loses one bit of state per block and
 * collapses to zero after 128 blocks. */
static void arrDOUBLE_128(uint8_t out[16])
{
    uint8_t tmp;

    tmp = (out[0] >> 7) & 1;
    for (uint8_t i = 0; i < 15; ++i) {
        out[i] = (out[i] << 1) | ((out[i + 1] >> 7) & 1);
    }
    out[15] = out[15] << 1;
    out[15] ^= 0x87 * tmp;
}

/* Double Function in GF(2^64), reduction x^64 + x^4 + x^3 + x + 1.
 * Same carry-end correction as arrDOUBLE_128 above. */
static void arrDOUBLE_64(uint8_t out[8])
{
    uint8_t tmp;

    tmp = (out[0] >> 7) & 1;
    for (uint8_t i = 0; i < 7; ++i) {
        out[i] = (out[i] << 1) | ((out[i + 1] >> 7) & 1);
    }
    out[7] = out[7] << 1;
    out[7] ^= 0x1b * tmp;
}

static void skinny_128_256_oneleg_star(uint8_t out[16],
                                       const uint8_t input[16],
                                       const uint8_t key_part[16],
                                       const uint8_t tweak_part[16])
{
    skinny_128_256_tweakey_schedule_t tks1, tks2;
    skinny_128_256_state_t state;
    uint8_t tk[32];

    memcpy(tk, key_part, 16);
    memcpy(tk + 16, tweak_part, 16);

    skinny_128_256_init_tks(&tks1, &tks2, tk, SUPERSONIC_STAR_256_ROUNDS);

    state.S[0] = le_load_word32(input);
    state.S[1] = le_load_word32(input + 4);
    state.S[2] = le_load_word32(input + 8);
    state.S[3] = le_load_word32(input + 12);

    skinny_128_256_rounds(&state, &tks1, &tks2, 0, SUPERSONIC_STAR_256_ROUNDS);
    cnt_256_1leg++;

    le_store_word32(out,      state.S[0]);
    le_store_word32(out + 4,  state.S[1]);
    le_store_word32(out + 8,  state.S[2]);
    le_store_word32(out + 12, state.S[3]);
}

static void skinny_64_192_oneleg_star(uint8_t out[8],
                                      const uint8_t input[8],
                                      const uint8_t key_part[16],
                                      const uint8_t tweak_part[8])
{
    static skinny_64_192_tweakey_schedule_t tks1, tks2;
    skinny_64_192_state_t state;

    skinny_64_192_init_keypart(&tks1, key_part, SUPERSONIC_STAR_192_ROUNDS);
    skinny_64_192_init_tweakpart(&tks2, tweak_part, SUPERSONIC_STAR_192_ROUNDS);

    state.S[0] = le_load_word16(input);
    state.S[1] = le_load_word16(input + 2);
    state.S[2] = le_load_word16(input + 4);
    state.S[3] = le_load_word16(input + 6);

    skinny_64_192_rounds_wtks2(&state, &tks1, &tks2, 0, SUPERSONIC_STAR_192_ROUNDS);

    le_store_word16(out,     state.S[0]);
    le_store_word16(out + 2, state.S[1]);
    le_store_word16(out + 4, state.S[2]);
    le_store_word16(out + 6, state.S[3]);
}

static void supersonic_384_round_fork(Sonics_384_struct_t *Sonic,
                                      SonicChains *Chains,
                                      uint8_t buffer[SONICS_384_K_SIZE + SONICS_384_T_SIZE + 1],
                                      uint16_t Nr)
{
    arrXOR(Chains->kt, Sonic->P + SONICS_384_N_SIZE, SONICS_384_K_SIZE);
    arrXOR(Sonic->P, Sonic->mask, SONICS_384_N_SIZE);
    arrXOR(Sonic->P + SONICS_384_N_SIZE, Sonic->K_prime, SONICS_384_K_SIZE);

    Sonic->P[SONICS_384_P_SIZE - 1] = (uint8_t)((Nr + 1) & 0xff);
    Sonic->P[SONICS_384_P_SIZE]     = (uint8_t)(((Nr + 1) & 0x0f00) >> 4);

    forkskinny_128_384_init_tks_part(
        Sonic->fs_tks1,
        Sonic->P + SONICS_384_N_SIZE,
        FORKSKINNY_128_384_ROUNDS_BEFORE + FORKSKINNY_128_384_ROUNDS_AFTER, 0
    );
    forkskinny_128_384_init_tks_part(
        Sonic->fs_tks2,
        Sonic->P + SONICS_384_N_SIZE + SONICS_384_K_SIZE,
        FORKSKINNY_128_384_ROUNDS_BEFORE + FORKSKINNY_128_384_ROUNDS_AFTER, 1
    );
    forkskinny_128_384_init_tks_part(
        Sonic->fs_tks3,
        Sonic->P + SONICS_384_N_SIZE + SONICS_384_K_SIZE * 2,
        FORKSKINNY_128_384_ROUNDS_BEFORE + FORKSKINNY_128_384_ROUNDS_AFTER, 2
    );
    forkskinny_128_384_encrypt_with_tks(Sonic->fs_tks1, Sonic->fs_tks2, Sonic->fs_tks3, 0, buffer, Sonic->P);
    cnt_384_1leg++;

    arrXOR(Chains->m, buffer, SONICS_384_N_SIZE);
    arrDOUBLE_128(Chains->m);
    arrXOR(buffer, Sonic->P + SONICS_384_N_SIZE + SONICS_384_K_SIZE, SONICS_384_T_SIZE);
    arrXOR(Chains->kt + SONICS_384_K_SIZE, buffer, SONICS_384_T_SIZE);
}

static void supersonic_256_round_star(Sonics_256_struct_t *Sonic,
                                      SonicChains *Chains,
                                      uint8_t buffer[SONICS_256_N_SIZE],
                                      uint16_t Nr)
{
    arrXOR(Chains->kt, Sonic->P + SONICS_256_N_SIZE, SONICS_256_K_SIZE);
    arrXOR(Sonic->P, Sonic->mask, SONICS_256_N_SIZE);
    arrXOR(Sonic->P + SONICS_256_N_SIZE, Sonic->K_prime, SONICS_256_K_SIZE);

    Sonic->P[SONICS_256_P_SIZE - 1] = (uint8_t)((Nr + 1) & 0xff);
    Sonic->P[SONICS_256_P_SIZE]     = (uint8_t)(((Nr + 1) & 0x0f00) >> 4);

    skinny_128_256_oneleg_star(
        buffer,
        Sonic->P,
        Sonic->P + SONICS_256_N_SIZE,
        Sonic->P + SONICS_256_N_SIZE + SONICS_256_K_SIZE
    );

    arrXOR(Chains->m, buffer, SONICS_256_N_SIZE);
    arrDOUBLE_128(Chains->m);
    arrXOR(buffer, Sonic->P + SONICS_256_N_SIZE + SONICS_256_K_SIZE, SONICS_256_T_SIZE);
    arrXOR(Chains->kt + SONICS_256_K_SIZE, buffer, SONICS_256_T_SIZE);
}

static void supersonic_192_round_star(Sonics_192_struct_t *Sonic,
                                      SonicChains *Chains,
                                      uint8_t buffer[SONICS_192_N_SIZE],
                                      uint16_t Nr)
{
    arrXOR(Chains->kt, Sonic->P + SONICS_192_N_SIZE, SONICS_192_K_SIZE);
    arrXOR(Sonic->P, Sonic->mask, SONICS_192_N_SIZE);
    arrXOR(Sonic->P + SONICS_192_N_SIZE, Sonic->K_prime, SONICS_192_K_SIZE);

    Sonic->P[SONICS_192_P_SIZE - 1] = (uint8_t)((Nr + 1) & 0xff);
    Sonic->P[SONICS_192_P_SIZE]     = (uint8_t)(((Nr + 1) & 0x0f00) >> 4);

    skinny_64_192_oneleg_star(
        buffer,
        Sonic->P,
        Sonic->P + SONICS_192_N_SIZE,
        Sonic->P + SONICS_192_N_SIZE + SONICS_192_K_SIZE
    );

    arrXOR(Chains->m, buffer, SONICS_192_N_SIZE);
    arrDOUBLE_64(Chains->m);
    arrXOR(buffer, Sonic->P + SONICS_192_N_SIZE + SONICS_192_K_SIZE, SONICS_192_T_SIZE);
    arrXOR(Chains->kt + SONICS_192_K_SIZE, buffer, SONICS_192_T_SIZE);
}

void supersonic_384_star(const uint8_t key[16],
                         uint8_t out_left[16], uint8_t out_right[16],
                         const uint8_t *message, const uint32_t mlen)
{
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_384_K_SIZE], mask[SONICS_384_N_SIZE];
    uint8_t buffer[SONICS_384_K_SIZE + SONICS_384_T_SIZE + 1];
    static forkskinny_128_384_tweakey_schedule_t tks1, tks2, tks3;
    SonicChains Chains;
    Sonics_384_struct_t Sonic;

    res  = mlen % (SONICS_384_P_SIZE - 1);
    /* Rounds are numbered 1..blocks in the 12 counter bits of the tweak, so
     * refuse anything that would wrap past SONICS_MAX_ROUNDS.  Computing
     * blocks in 32 bits also removes the uint16_t underflow that mlen == 0
     * used to cause here (numP became 65535). */
    blocks = (mlen == 0u) ? 1u :
             ((mlen - 1u) / (SONICS_384_P_SIZE - 1u)) + 1u;
    if (blocks > SONICS_MAX_ROUNDS) {
        memset(out_left,  0, SONICS_384_N_SIZE);
        memset(out_right, 0, SONICS_384_N_SIZE);
        return;
    }
    numP = (uint16_t)(blocks - 1u);

    Sonic.fs_tks1 = &tks1;
    Sonic.fs_tks2 = &tks2;
    Sonic.fs_tks3 = &tks3;
    Sonic.K_prime = K_prime;
    Sonic.mask = mask;
    memset(Sonic.P, 0, SONICS_384_P_SIZE + 1);
    memset(Chains.m, 0, SONICS_384_N_SIZE);
    memset(Chains.kt, 0, SONICS_384_K_SIZE + SONICS_384_T_SIZE + 1);
    memset(buffer, 0, sizeof(buffer));

    forkskinny_128_384_init_tks_part(
        Sonic.fs_tks1, key,
        FORKSKINNY_128_384_ROUNDS_BEFORE + 2 * FORKSKINNY_128_384_ROUNDS_AFTER, 0
    );
    forkskinny_128_384_init_tks_part(
        Sonic.fs_tks2, Sonic.P,
        FORKSKINNY_128_384_ROUNDS_BEFORE + 2 * FORKSKINNY_128_384_ROUNDS_AFTER, 1
    );
    forkskinny_128_384_init_tks_part(
        Sonic.fs_tks3, Sonic.P,
        FORKSKINNY_128_384_ROUNDS_BEFORE + 2 * FORKSKINNY_128_384_ROUNDS_AFTER, 2
    );
    forkskinny_128_384_encrypt_with_tks(
        Sonic.fs_tks1, Sonic.fs_tks2, Sonic.fs_tks3,
        Sonic.K_prime, Sonic.mask, Sonic.P
    );
    cnt_384_2leg++;

    for (i = 0; i < numP; ++i) {
        memcpy(Sonic.P, message + (SONICS_384_P_SIZE - 1) * i, (SONICS_384_P_SIZE - 1));
        supersonic_384_round_fork(&Sonic, &Chains, buffer, i);
    }

    memset(Sonic.P, 0, SONICS_384_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;   /* nothing to copy in */
    } else {
        memcpy(Sonic.P, message + numP * (SONICS_384_P_SIZE - 1),
               (SONICS_384_P_SIZE - 1) * (res == 0) + res);
        if (res != 0)
            Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_384_round_fork(&Sonic, &Chains, buffer, numP);

    Chains.kt[SONICS_384_K_SIZE + SONICS_384_T_SIZE] =
        0b01 + (0b10 * ((res > 0) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_384_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask, SONICS_384_N_SIZE);

    forkskinny_128_384_init_tks_part(
        Sonic.fs_tks1, Chains.kt,
        FORKSKINNY_128_384_ROUNDS_BEFORE + 2 * FORKSKINNY_128_384_ROUNDS_AFTER, 0
    );
    forkskinny_128_384_init_tks_part(
        Sonic.fs_tks2, Chains.kt + SONICS_384_K_SIZE,
        FORKSKINNY_128_384_ROUNDS_BEFORE + 2 * FORKSKINNY_128_384_ROUNDS_AFTER, 1
    );
    forkskinny_128_384_init_tks_part(
        Sonic.fs_tks3, Chains.kt + SONICS_384_K_SIZE * 2,
        FORKSKINNY_128_384_ROUNDS_BEFORE + 2 * FORKSKINNY_128_384_ROUNDS_AFTER, 2
    );
    forkskinny_128_384_encrypt_with_tks(
        Sonic.fs_tks1, Sonic.fs_tks2, Sonic.fs_tks3,
        out_left, out_right, Chains.m
    );
    cnt_384_2leg++;
}

void supersonic_256_star_precompute(const uint8_t key[16],
                                    supersonic256_star_ctx_t *ctx)
{
    forkskinny_128_256_tweakey_schedule_t tks1, tks2;
    uint8_t P[SONICS_256_P_SIZE + 1];
    memset(P, 0, sizeof(P));

    forkskinny_128_256_init_tks_part(
        &tks1, key,
        FORKSKINNY_128_256_ROUNDS_BEFORE + 2 * FORKSKINNY_128_256_ROUNDS_AFTER, 0
    );
    forkskinny_128_256_init_tks_part(
        &tks2, P,
        FORKSKINNY_128_256_ROUNDS_BEFORE + 2 * FORKSKINNY_128_256_ROUNDS_AFTER, 1
    );
    forkskinny_128_256_encrypt_with_tks(&tks1, &tks2, ctx->K_prime, ctx->mask, P);
    cnt_256_2leg++;
}

void supersonic_256_star_compute(const supersonic256_star_ctx_t *ctx,
                                uint8_t out_left[16], uint8_t out_right[16],
                                const uint8_t *message, uint32_t mlen)
{
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_256_K_SIZE], mask[SONICS_256_N_SIZE];
    uint8_t buffer[SONICS_256_N_SIZE];
    forkskinny_128_256_tweakey_schedule_t tks1, tks2;
    SonicChains Chains;
    Sonics_256_struct_t Sonic;

    res = (uint8_t)(mlen % (SONICS_256_P_SIZE - 1));
    /* Rounds are numbered 1..blocks in the 12 counter bits of the tweak, so
     * refuse anything that would wrap past SONICS_MAX_ROUNDS.  blocks is kept
     * in 32 bits so a huge mlen cannot truncate into a small numP. */
    blocks = (mlen == 0u) ? 1u :
             ((mlen - 1u) / (SONICS_256_P_SIZE - 1u)) + 1u;
    if (blocks > SONICS_MAX_ROUNDS) {
        memset(out_left,  0, SONICS_256_N_SIZE);
        memset(out_right, 0, SONICS_256_N_SIZE);
        return;
    }
    numP = (uint16_t)(blocks - 1u);

    memcpy(K_prime, ctx->K_prime, SONICS_256_K_SIZE);
    memcpy(mask,    ctx->mask,    SONICS_256_N_SIZE);

    Sonic.fs_tks1 = &tks1;
    Sonic.fs_tks2 = &tks2;
    Sonic.K_prime = K_prime;
    Sonic.mask    = mask;
    memset(Sonic.P,   0, SONICS_256_P_SIZE + 1);
    memset(Chains.m,  0, SONICS_256_N_SIZE);
    memset(Chains.kt, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);
    memset(buffer,    0, sizeof(buffer));

    for (i = 0; i < numP; ++i) {
        memcpy(Sonic.P, message + (SONICS_256_P_SIZE - 1) * i, (SONICS_256_P_SIZE - 1));
        supersonic_256_round_star(&Sonic, &Chains, buffer, i);
    }

    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;
    } else {
        const uint32_t final_len = (res == 0u) ?
            (SONICS_256_P_SIZE - 1u) : res;
        memcpy(Sonic.P, message + numP * (SONICS_256_P_SIZE - 1u),
               final_len);
        if (res != 0u) Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_256_round_star(&Sonic, &Chains, buffer, numP);

    Chains.kt[SONICS_256_K_SIZE + SONICS_256_T_SIZE] =
        0x01u + (0x02u * ((res > 0u) || (mlen == 0u)));
    arrXOR(Chains.kt, K_prime, SONICS_256_K_SIZE);
    arrXOR(Chains.m,  mask,    SONICS_256_N_SIZE);

    forkskinny_128_256_init_tks_part(
        &tks1, Chains.kt,
        FORKSKINNY_128_256_ROUNDS_BEFORE + 2 * FORKSKINNY_128_256_ROUNDS_AFTER, 0
    );
    forkskinny_128_256_init_tks_part(
        &tks2, Chains.kt + SONICS_256_K_SIZE,
        FORKSKINNY_128_256_ROUNDS_BEFORE + 2 * FORKSKINNY_128_256_ROUNDS_AFTER, 1
    );
    forkskinny_128_256_encrypt_with_tks(&tks1, &tks2, out_left, out_right, Chains.m);
    cnt_256_2leg++;
}

void supersonic_256_star(const uint8_t key[16],
                         uint8_t out_left[16], uint8_t out_right[16],
                         const uint8_t *message, const uint32_t mlen)
{
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_256_K_SIZE], mask[SONICS_256_N_SIZE], buffer[SONICS_256_N_SIZE];
    forkskinny_128_256_tweakey_schedule_t tks1, tks2;
    SonicChains Chains;
    Sonics_256_struct_t Sonic;

    res = (uint8_t)(mlen % (SONICS_256_P_SIZE - 1));
    /* Rounds are numbered 1..blocks in the 12 counter bits of the tweak, so
     * refuse anything that would wrap past SONICS_MAX_ROUNDS.  blocks is kept
     * in 32 bits so a huge mlen cannot truncate into a small numP. */
    blocks = (mlen == 0u) ? 1u :
             ((mlen - 1u) / (SONICS_256_P_SIZE - 1u)) + 1u;
    if (blocks > SONICS_MAX_ROUNDS) {
        memset(out_left,  0, SONICS_256_N_SIZE);
        memset(out_right, 0, SONICS_256_N_SIZE);
        return;
    }
    numP = (uint16_t)(blocks - 1u);

    Sonic.fs_tks1 = &tks1;
    Sonic.fs_tks2 = &tks2;
    Sonic.K_prime = K_prime;
    Sonic.mask = mask;
    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    memset(Chains.m, 0, SONICS_256_N_SIZE);
    memset(Chains.kt, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);
    memset(buffer, 0, sizeof(buffer));

    /* FC(K, 0^t, 0^m) -> K' and mask */
    forkskinny_128_256_init_tks_part(
        Sonic.fs_tks1, key,
        FORKSKINNY_128_256_ROUNDS_BEFORE + 2 * FORKSKINNY_128_256_ROUNDS_AFTER, 0
    );
    forkskinny_128_256_init_tks_part(
        Sonic.fs_tks2, Sonic.P,
        FORKSKINNY_128_256_ROUNDS_BEFORE + 2 * FORKSKINNY_128_256_ROUNDS_AFTER, 1
    );
    forkskinny_128_256_encrypt_with_tks(
        Sonic.fs_tks1, Sonic.fs_tks2,
        Sonic.K_prime, Sonic.mask, Sonic.P
    );
    cnt_256_2leg++;

    for (i = 0; i < numP; ++i) {
        memcpy(Sonic.P, message + (SONICS_256_P_SIZE - 1) * i, (SONICS_256_P_SIZE - 1));
        supersonic_256_round_star(&Sonic, &Chains, buffer, i);
    }

    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;
    } else {
        const uint32_t final_len = (res == 0u) ?
            (SONICS_256_P_SIZE - 1u) : res;
        memcpy(Sonic.P, message + numP * (SONICS_256_P_SIZE - 1u),
               final_len);
        if (res != 0u) Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_256_round_star(&Sonic, &Chains, buffer, numP);

    Chains.kt[SONICS_256_K_SIZE + SONICS_256_T_SIZE] =
        0x01u + (0x02u * ((res > 0u) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_256_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask, SONICS_256_N_SIZE);

    forkskinny_128_256_init_tks_part(
        Sonic.fs_tks1, Chains.kt,
        FORKSKINNY_128_256_ROUNDS_BEFORE + 2 * FORKSKINNY_128_256_ROUNDS_AFTER, 0
    );
    forkskinny_128_256_init_tks_part(
        Sonic.fs_tks2, Chains.kt + SONICS_256_K_SIZE,
        FORKSKINNY_128_256_ROUNDS_BEFORE + 2 * FORKSKINNY_128_256_ROUNDS_AFTER, 1
    );
    forkskinny_128_256_encrypt_with_tks(
        Sonic.fs_tks1, Sonic.fs_tks2,
        out_left, out_right, Chains.m
    );
    cnt_256_2leg++;
}

void supersonic_192_star(const uint8_t key[16],
                         uint8_t out_left[8], uint8_t out_right[8],
                         const uint8_t *message, const uint32_t mlen)
{
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_192_K_SIZE], mask[SONICS_192_N_SIZE], buffer[SONICS_192_N_SIZE];
    static forkskinny_64_192_tweakey_schedule_t tks1, tks2;
    SonicChains Chains;
    Sonics_192_struct_t Sonic;

    res  = mlen % (SONICS_192_P_SIZE - 1);
    /* Rounds are numbered 1..blocks in the 12 counter bits of the tweak, so
     * refuse anything that would wrap past SONICS_MAX_ROUNDS.  Computing
     * blocks in 32 bits also removes the uint16_t underflow that mlen == 0
     * used to cause here (numP became 65535). */
    blocks = (mlen == 0u) ? 1u :
             ((mlen - 1u) / (SONICS_192_P_SIZE - 1u)) + 1u;
    if (blocks > SONICS_MAX_ROUNDS) {
        memset(out_left,  0, SONICS_192_N_SIZE);
        memset(out_right, 0, SONICS_192_N_SIZE);
        return;
    }
    numP = (uint16_t)(blocks - 1u);

    Sonic.fs_tks1 = &tks1;
    Sonic.fs_tks2 = &tks2;
    Sonic.K_prime = K_prime;
    Sonic.mask = mask;
    memset(Sonic.P, 0, SONICS_192_P_SIZE + 1);
    memset(Chains.m, 0, SONICS_192_N_SIZE);
    memset(Chains.kt, 0, SONICS_192_K_SIZE + SONICS_192_T_SIZE + 1);
    memset(buffer, 0, sizeof(buffer));

    /* FC(K, 0^t, 0^m) -> K' and mask */
    forkskinny_64_192_init_tks_keypart(
        Sonic.fs_tks1, key,
        FORKSKINNY_64_192_ROUNDS_BEFORE + 2 * FORKSKINNY_64_192_ROUNDS_AFTER
    );
    forkskinny_64_192_init_tks_tweakpart(
        Sonic.fs_tks2, Sonic.P,
        FORKSKINNY_64_192_ROUNDS_BEFORE + 2 * FORKSKINNY_64_192_ROUNDS_AFTER
    );
    forkskinny_64_192_encrypt_with_tks(
        Sonic.fs_tks1, Sonic.fs_tks2,
        Sonic.K_prime, Sonic.K_prime + SONICS_192_K_SIZE / 2, Sonic.P
    );
    Sonic.P[SONICS_192_N_SIZE - 1] = 1;
    forkskinny_64_192_encrypt_with_tks(
        Sonic.fs_tks1, Sonic.fs_tks2,
        0, Sonic.mask, Sonic.P
    );

    for (i = 0; i < numP; ++i) {
        memcpy(Sonic.P, message + (SONICS_192_P_SIZE - 1) * i, (SONICS_192_P_SIZE - 1));
        supersonic_192_round_star(&Sonic, &Chains, buffer, i);
    }

    memset(Sonic.P, 0, SONICS_192_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;   /* nothing to copy in */
    } else {
        memcpy(Sonic.P, message + numP * (SONICS_192_P_SIZE - 1),
               (SONICS_192_P_SIZE - 1) * (res == 0) + res);
        if (res != 0)
            Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_192_round_star(&Sonic, &Chains, buffer, numP);

    Chains.kt[SONICS_192_K_SIZE + SONICS_192_T_SIZE] =
        0b01 + (0b10 * ((res > 0) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_192_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask, SONICS_192_N_SIZE);

    forkskinny_64_192_init_tks_keypart(
        Sonic.fs_tks1, Chains.kt,
        FORKSKINNY_64_192_ROUNDS_BEFORE + 2 * FORKSKINNY_64_192_ROUNDS_AFTER
    );
    forkskinny_64_192_init_tks_tweakpart(
        Sonic.fs_tks2, Chains.kt + SONICS_192_K_SIZE,
        FORKSKINNY_64_192_ROUNDS_BEFORE + 2 * FORKSKINNY_64_192_ROUNDS_AFTER
    );
    forkskinny_64_192_encrypt_with_tks(
        Sonic.fs_tks1, Sonic.fs_tks2,
        out_left, out_right, Chains.m
    );
}

/* V8 scatter/gather online driver for the 256-bit ForkSKINNY profile.       */

typedef struct {
    const supersonic_fs_iov_t *iov;
    uint32_t iovcnt;
    uint32_t index;
    uint32_t offset;
} supersonic_fs_iov_cursor_t;

static int supersonic_fs_iov_read(supersonic_fs_iov_cursor_t *cur,
                                  uint8_t *dst, uint32_t len)
{
    while (len != 0u) {
        uint32_t avail, take;
        while (cur->index < cur->iovcnt &&
               cur->offset == cur->iov[cur->index].len) {
            ++cur->index;
            cur->offset = 0u;
        }
        if (cur->index == cur->iovcnt)
            return 0;
        avail = cur->iov[cur->index].len - cur->offset;
        take = len < avail ? len : avail;
        memcpy(dst, cur->iov[cur->index].base + cur->offset, take);
        dst += take;
        len -= take;
        cur->offset += take;
    }
    return 1;
}

int supersonic_256_star_compute_iov(
    const supersonic256_star_ctx_t *ctx,
    uint8_t out_left[16], uint8_t out_right[16],
    const supersonic_fs_iov_t *iov, uint32_t iovcnt)
{
    const uint32_t rate = SONICS_256_P_SIZE - 1u;
    uint64_t total64 = 0u;
    uint32_t total, full, nonfinal, res, i;
    uint8_t K_prime[SONICS_256_K_SIZE], mask[SONICS_256_N_SIZE];
    uint8_t buffer[SONICS_256_N_SIZE];
    forkskinny_128_256_tweakey_schedule_t tks1, tks2;
    SonicChains Chains;
    Sonics_256_struct_t Sonic;
    supersonic_fs_iov_cursor_t cur;

    if (ctx == NULL || out_left == NULL || out_right == NULL ||
        (iovcnt != 0u && iov == NULL))
        return 0;
    for (i = 0u; i < iovcnt; ++i) {
        if (iov[i].len != 0u && iov[i].base == NULL)
            return 0;
        total64 += iov[i].len;
        if (total64 > UINT32_MAX)
            return 0;
    }
    total = (uint32_t)total64;
    full = total / rate;
    res = total % rate;
    if (full > UINT16_MAX)
        return 0;
    nonfinal = res != 0u ? full : (full != 0u ? full - 1u : 0u);
    /* Only 12 of those counter bits reach the tweak block, so the real limit
     * is SONICS_MAX_ROUNDS rounds (rounds are numbered 1..nonfinal+1). */
    if (nonfinal + 1u > SONICS_MAX_ROUNDS)
        return 0;

    memcpy(K_prime, ctx->K_prime, sizeof(K_prime));
    memcpy(mask, ctx->mask, sizeof(mask));
    Sonic.fs_tks1 = &tks1;
    Sonic.fs_tks2 = &tks2;
    Sonic.K_prime = K_prime;
    Sonic.mask = mask;
    cur.iov = iov;
    cur.iovcnt = iovcnt;
    cur.index = 0u;
    cur.offset = 0u;
    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    memset(Chains.m, 0, SONICS_256_N_SIZE);
    memset(Chains.kt, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);
    memset(buffer, 0, sizeof(buffer));

    for (i = 0u; i < nonfinal; ++i) {
        if (!supersonic_fs_iov_read(&cur, Sonic.P, rate))
            return 0;
        supersonic_256_round_star(&Sonic, &Chains, buffer, (uint16_t)i);
    }

    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    if (total == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;
    } else if (res == 0u) {
        if (!supersonic_fs_iov_read(&cur, Sonic.P, rate))
            return 0;
    } else {
        if (!supersonic_fs_iov_read(&cur, Sonic.P, res))
            return 0;
        Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_256_round_star(&Sonic, &Chains, buffer, (uint16_t)nonfinal);

    Chains.kt[SONICS_256_K_SIZE + SONICS_256_T_SIZE] =
        0x01u + (0x02u * ((res != 0u) || (total == 0u)));
    arrXOR(Chains.kt, K_prime, SONICS_256_K_SIZE);
    arrXOR(Chains.m, mask, SONICS_256_N_SIZE);
    forkskinny_128_256_init_tks_part(
        &tks1, Chains.kt,
        FORKSKINNY_128_256_ROUNDS_BEFORE +
            2 * FORKSKINNY_128_256_ROUNDS_AFTER, 0);
    forkskinny_128_256_init_tks_part(
        &tks2, Chains.kt + SONICS_256_K_SIZE,
        FORKSKINNY_128_256_ROUNDS_BEFORE +
            2 * FORKSKINNY_128_256_ROUNDS_AFTER, 1);
    forkskinny_128_256_encrypt_with_tks(
        &tks1, &tks2, out_left, out_right, Chains.m);
    cnt_256_2leg++;
    return 1;
}
