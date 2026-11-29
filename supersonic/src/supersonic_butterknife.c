#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "butterknife.h"
#include "sonics_ref.h"
#include "internal-forkskinny.h"
#include "include/supersonic.h"

/* Call counters. */
static uint32_t cnt_1leg;  /* Butterknife 1-leg calls */
static uint32_t cnt_2leg;  /* Butterknife 2-leg calls */

void supersonic_bk_reset_counters(void)
{
    cnt_1leg = cnt_2leg = 0;
}

void supersonic_bk_get_counters(uint32_t *oneleg, uint32_t *twoleg)
{
    *oneleg = cnt_1leg;
    *twoleg = cnt_2leg;
}

static void arrXOR(uint8_t *out, const uint8_t *right, uint16_t len){
    for(uint8_t i = 0; i<len; ++i){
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
static void arrDOUBLE_128(uint8_t out[16]){
    uint8_t tmp;

    tmp = (out[0] >> 7) & 1;
    for (uint8_t i = 0;  i < 15;  ++i){
        out[i] = (out[i] << 1) | ((out[i+1] >> 7) & 1);
    }
    out[15] = out[15] << 1;
    out[15] ^= 0x87 * tmp;
}

static void supersonic_256_round(Sonics_256_struct_t *Sonic, SonicChains *Chains, uint8_t buffer[SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1], uint16_t Nr){
    /* Round function */
    arrXOR(Chains->kt, Sonic->P + SONICS_256_N_SIZE, SONICS_256_K_SIZE); //k-Chain
    arrXOR(Sonic->P, Sonic->mask, SONICS_256_N_SIZE); //input-block
    arrXOR(Sonic->P + SONICS_256_N_SIZE, Sonic->K_prime, SONICS_256_K_SIZE); //key-block
    /* Set counter into 12 bit but keeps last 4 empty*/
    Sonic->P[SONICS_256_P_SIZE - 1] = (uint8_t)((Nr+1)&0xff);        //tweak-block
    Sonic->P[SONICS_256_P_SIZE    ] = (uint8_t)(((Nr+1)&0x0f00)>>4);
    butterknife_256_precompute_rtk(Sonic->P + SONICS_256_N_SIZE, Sonic->bk_rtk, 1);
    butterknife_256_encrypt_w_rtk(Sonic->bk_rtk, buffer, Sonic->P, 1);
    cnt_1leg++;

    arrXOR(Chains->m,  buffer, SONICS_256_N_SIZE); //m-Chain
    arrDOUBLE_128(Chains->m);
    arrXOR(buffer, Sonic->P + SONICS_256_N_SIZE + SONICS_256_K_SIZE, SONICS_256_T_SIZE); //t-Chain
    arrXOR(Chains->kt + SONICS_256_K_SIZE, buffer, SONICS_256_T_SIZE);
}

void supersonic_256_butterknife(const uint8_t key[16],
                                uint8_t out_left[16], uint8_t out_right[16],
                                const uint8_t *message, const uint32_t mlen){
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t Kmask[SONICS_256_K_SIZE + SONICS_256_N_SIZE], buffer[SONICS_256_K_SIZE + SONICS_256_T_SIZE+1];
    uint32_t rtk[4*(BUTTERKNIFE_ROUNDS+1)];
    SonicChains Chains;
    Sonics_256_struct_t Sonic;

    res = mlen%(SONICS_256_P_SIZE-1);
    /* Rounds are numbered 1..blocks in the 12 counter bits of the tweak, so
     * refuse anything that would wrap past SONICS_MAX_ROUNDS.  Computing
     * blocks in 32 bits also removes the uint16_t underflow that mlen == 0
     * used to cause here (numP became 65535). */
    blocks = (mlen == 0u) ? 1u :
             ((mlen - 1u) / (SONICS_256_P_SIZE - 1u)) + 1u;
    if (blocks > SONICS_MAX_ROUNDS) {
        memset(out_left,  0, SONICS_256_N_SIZE);
        memset(out_right, 0, SONICS_256_N_SIZE);
        return;
    }
    numP = (uint16_t)(blocks - 1u);

    Sonic.bk_rtk = rtk;
    Sonic.K_prime = Kmask;
    Sonic.mask = Kmask + SONICS_256_K_SIZE;
    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    memset(Chains.m, 0, SONICS_256_N_SIZE);
    memset(Chains.kt, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);
    memset(buffer, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);

    /* Key expansion forkcipher call to generate K' and Mask: FC(K, 0^t, 0^m) */
    memcpy(Sonic.P, key, SONICS_256_K_SIZE);
    butterknife_256_precompute_rtk(Sonic.P, Sonic.bk_rtk, 2);
    butterknife_256_encrypt_w_rtk(Sonic.bk_rtk, Kmask, Sonic.P + SONICS_256_K_SIZE, 2);
    cnt_2leg++;

    for(i=0; i<numP; ++i){
        /**
         * Sonic.P order:
         * M_3i   = 'Input'
         * M_3i+1 = 'Key'
         * M_3i+2 = 'Tweak'
         **/
        memcpy(Sonic.P, message + (SONICS_256_P_SIZE-1)*i, (SONICS_256_P_SIZE-1));
        supersonic_256_round(&Sonic, &Chains, buffer, i);
    }
    /* Padding */
    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;   /* nothing to copy in */
    } else {
        memcpy(Sonic.P, message + numP * (SONICS_256_P_SIZE - 1),
               (SONICS_256_P_SIZE - 1) * (res == 0) + res);
        if (res != 0)
            Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_256_round(&Sonic, &Chains, buffer, numP);

    /* Last Round */
    Chains.kt[SONICS_256_K_SIZE + SONICS_256_T_SIZE] =
        0b01 + (0b10 * ((res > 0) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_256_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask, SONICS_256_N_SIZE);
    butterknife_256_precompute_rtk(Chains.kt, Sonic.bk_rtk, 2);
    butterknife_256_encrypt_w_rtk(Sonic.bk_rtk, buffer, Chains.m, 2);
    cnt_2leg++;

    memcpy(out_left, buffer, SONICS_256_N_SIZE);
    memcpy(out_right, buffer + SONICS_256_N_SIZE, SONICS_256_N_SIZE);
}

void supersonic_256_bk_precompute(const uint8_t key[16], supersonic256_ctx_t *ctx)
{
    uint8_t P[SONICS_256_P_SIZE + 1];
    uint8_t Kmask[SONICS_256_K_SIZE + SONICS_256_N_SIZE];
    static uint32_t rtk[4 * (BUTTERKNIFE_ROUNDS + 1)];

    memset(P, 0, sizeof(P));
    memcpy(P, key, SONICS_256_K_SIZE);

    butterknife_256_precompute_rtk(P, rtk, 2);
    butterknife_256_encrypt_w_rtk(rtk, Kmask, P + SONICS_256_K_SIZE, 2);
    cnt_2leg++;

    memcpy(ctx->K_prime, Kmask,                    SONICS_256_K_SIZE);
    memcpy(ctx->mask,    Kmask + SONICS_256_K_SIZE, SONICS_256_N_SIZE);
}

void supersonic_256_bk_compute(const supersonic256_ctx_t *ctx,
                                uint8_t out_left[16], uint8_t out_right[16],
                                const uint8_t *message, uint32_t mlen)
{
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_256_K_SIZE];
    uint8_t mask_val[SONICS_256_N_SIZE];
    uint8_t buffer[SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1];
    static uint32_t rtk[4 * (BUTTERKNIFE_ROUNDS + 1)];
    SonicChains Chains;
    Sonics_256_struct_t Sonic;

    memcpy(K_prime,  ctx->K_prime, SONICS_256_K_SIZE);
    memcpy(mask_val, ctx->mask,    SONICS_256_N_SIZE);

    res  = mlen % (SONICS_256_P_SIZE - 1);
    /* Rounds are numbered 1..blocks in the 12 counter bits of the tweak, so
     * refuse anything that would wrap past SONICS_MAX_ROUNDS.  Computing
     * blocks in 32 bits also removes the uint16_t underflow that mlen == 0
     * used to cause here (numP became 65535). */
    blocks = (mlen == 0u) ? 1u :
             ((mlen - 1u) / (SONICS_256_P_SIZE - 1u)) + 1u;
    if (blocks > SONICS_MAX_ROUNDS) {
        memset(out_left,  0, SONICS_256_N_SIZE);
        memset(out_right, 0, SONICS_256_N_SIZE);
        return;
    }
    numP = (uint16_t)(blocks - 1u);

    Sonic.bk_rtk  = rtk;
    Sonic.K_prime = K_prime;
    Sonic.mask    = mask_val;

    memset(Sonic.P,   0, SONICS_256_P_SIZE + 1);
    memset(Chains.m,  0, SONICS_256_N_SIZE);
    memset(Chains.kt, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);
    memset(buffer,    0, sizeof(buffer));

    for (i = 0; i < numP; ++i) {
        memcpy(Sonic.P, message + (SONICS_256_P_SIZE - 1) * i, (SONICS_256_P_SIZE - 1));
        supersonic_256_round(&Sonic, &Chains, buffer, i);
    }

    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;   /* nothing to copy in */
    } else {
        memcpy(Sonic.P, message + numP * (SONICS_256_P_SIZE - 1),
               (SONICS_256_P_SIZE - 1) * (res == 0) + res);
        if (res != 0)
            Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_256_round(&Sonic, &Chains, buffer, numP);

    Chains.kt[SONICS_256_K_SIZE + SONICS_256_T_SIZE] =
        0b01 + (0b10 * ((res > 0) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_256_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask,    SONICS_256_N_SIZE);

    butterknife_256_precompute_rtk(Chains.kt, Sonic.bk_rtk, 2);
    butterknife_256_encrypt_w_rtk(Sonic.bk_rtk, buffer, Chains.m, 2);
    cnt_2leg++;

    memcpy(out_left,  buffer,                     SONICS_256_N_SIZE);
    memcpy(out_right, buffer + SONICS_256_N_SIZE, SONICS_256_N_SIZE);
}
