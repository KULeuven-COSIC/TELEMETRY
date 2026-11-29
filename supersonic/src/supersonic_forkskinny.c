#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "butterknife.h"
#include "sonics_ref.h"
#include "internal-forkskinny.h"
#include "include/supersonic.h"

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

/* Double Function in GF(2^64), reduction x^64 + x^4 + x^3 + x + 1.
 * Same carry-end correction as arrDOUBLE_128 above. */
static void arrDOUBLE_64(uint8_t out[8]){
    uint8_t tmp;

    tmp = (out[0] >> 7) & 1;
    for (uint8_t i = 0;  i < 7;  ++i){
        out[i] = (out[i] << 1) | ((out[i+1] >> 7) & 1);
    }
    out[7] = out[7] << 1;
    out[7] ^= 0x1b * tmp;
}

static void supersonic_384_round(Sonics_384_struct_t *Sonic, SonicChains *Chains, uint8_t buffer[SONICS_384_K_SIZE + SONICS_384_T_SIZE + 1], uint16_t Nr){
    /* Round function */
    arrXOR(Chains->kt, Sonic->P + SONICS_384_N_SIZE, SONICS_384_K_SIZE); //k-Chain
    arrXOR(Sonic->P, Sonic->mask, SONICS_384_N_SIZE); //input-block
    arrXOR(Sonic->P + SONICS_384_N_SIZE, Sonic->K_prime, SONICS_384_K_SIZE); //key-block
    /* Set counter into 12 bit but keeps last 4 empty*/
    Sonic->P[SONICS_384_P_SIZE - 1] = (uint8_t)((Nr+1)&0xff);        //tweak-block
    Sonic->P[SONICS_384_P_SIZE    ] = (uint8_t)(((Nr+1)&0x0f00)>>4);
    forkskinny_128_384_init_tks_part(Sonic->fs_tks1, Sonic->P + SONICS_384_N_SIZE                      , FORKSKINNY_128_384_ROUNDS_BEFORE + FORKSKINNY_128_384_ROUNDS_AFTER, 0); //reduced rounds
    forkskinny_128_384_init_tks_part(Sonic->fs_tks2, Sonic->P + SONICS_384_N_SIZE + SONICS_384_K_SIZE  , FORKSKINNY_128_384_ROUNDS_BEFORE + FORKSKINNY_128_384_ROUNDS_AFTER, 1); //reduced rounds
    forkskinny_128_384_init_tks_part(Sonic->fs_tks3, Sonic->P + SONICS_384_N_SIZE + SONICS_384_K_SIZE*2, FORKSKINNY_128_384_ROUNDS_BEFORE + FORKSKINNY_128_384_ROUNDS_AFTER, 2); //reduced rounds
    forkskinny_128_384_encrypt_with_tks(Sonic->fs_tks1, Sonic->fs_tks2, Sonic->fs_tks3, 0, buffer, Sonic->P); // in this forkskinny implementation the right output is the first branch

    arrXOR(Chains->m,  buffer, SONICS_384_N_SIZE); //m-Chain
    arrDOUBLE_128(Chains->m);
    arrXOR(buffer, Sonic->P + SONICS_384_N_SIZE + SONICS_384_K_SIZE, SONICS_384_T_SIZE); //t-Chain
    arrXOR(Chains->kt + SONICS_384_K_SIZE, buffer, SONICS_384_T_SIZE);
}

static void supersonic_256_round(Sonics_256_struct_t *Sonic, SonicChains *Chains, uint8_t buffer[SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1], uint16_t Nr){
    /* Round function */
    arrXOR(Chains->kt, Sonic->P + SONICS_256_N_SIZE, SONICS_256_K_SIZE); //k-Chain
    arrXOR(Sonic->P, Sonic->mask, SONICS_256_N_SIZE); //input-block
    arrXOR(Sonic->P + SONICS_256_N_SIZE, Sonic->K_prime, SONICS_256_K_SIZE); //key-block
    /* Set counter into 12 bit but keeps last 4 empty*/
    Sonic->P[SONICS_256_P_SIZE - 1] = (uint8_t)((Nr+1)&0xff);        //tweak-block
    Sonic->P[SONICS_256_P_SIZE    ] = (uint8_t)(((Nr+1)&0x0f00)>>4);
    forkskinny_128_256_init_tks_part(Sonic->fs_tks1, Sonic->P + SONICS_256_N_SIZE                      , FORKSKINNY_128_256_ROUNDS_BEFORE + FORKSKINNY_128_256_ROUNDS_AFTER, 0); //reduced rounds
    forkskinny_128_256_init_tks_part(Sonic->fs_tks2, Sonic->P + SONICS_256_N_SIZE + SONICS_256_K_SIZE  , FORKSKINNY_128_256_ROUNDS_BEFORE + FORKSKINNY_128_256_ROUNDS_AFTER, 1); //reduced rounds
    forkskinny_128_256_encrypt_with_tks(Sonic->fs_tks1, Sonic->fs_tks2, 0, buffer, Sonic->P); // in this forkskinny implementation the right output is the first branch

    arrXOR(Chains->m,  buffer, SONICS_256_N_SIZE); //m-Chain
    arrDOUBLE_128(Chains->m);
    arrXOR(buffer, Sonic->P + SONICS_256_N_SIZE + SONICS_256_K_SIZE, SONICS_256_T_SIZE); //t-Chain
    arrXOR(Chains->kt + SONICS_256_K_SIZE, buffer, SONICS_256_T_SIZE);
}

static void supersonic_192_round(Sonics_192_struct_t *Sonic, SonicChains *Chains, uint8_t buffer[SONICS_192_K_SIZE + SONICS_192_T_SIZE + 1], uint16_t Nr){
    /* Round function */
    arrXOR(Chains->kt, Sonic->P + SONICS_192_N_SIZE, SONICS_192_K_SIZE); //k-Chain
    arrXOR(Sonic->P, Sonic->mask, SONICS_192_N_SIZE); //input-block
    arrXOR(Sonic->P + SONICS_192_N_SIZE, Sonic->K_prime, SONICS_192_K_SIZE); //key-block
    /* Set counter into 12 bit but keeps last 4 empty*/
    Sonic->P[SONICS_192_P_SIZE - 1] = (uint8_t)((Nr+1)&0xff);        //tweak-block
    Sonic->P[SONICS_192_P_SIZE    ] = (uint8_t)(((Nr+1)&0x0f00)>>4);
    forkskinny_64_192_init_tks_keypart(Sonic->fs_tks1, Sonic->P + SONICS_192_N_SIZE, FORKSKINNY_64_192_ROUNDS_BEFORE + FORKSKINNY_64_192_ROUNDS_AFTER); //reduced rounds
    forkskinny_64_192_init_tks_tweakpart(Sonic->fs_tks2, Sonic->P + SONICS_192_N_SIZE + SONICS_192_K_SIZE  , FORKSKINNY_64_192_ROUNDS_BEFORE + FORKSKINNY_64_192_ROUNDS_AFTER); //reduced rounds
    forkskinny_64_192_encrypt_with_tks(Sonic->fs_tks1, Sonic->fs_tks2, 0, buffer, Sonic->P); // in this forkskinny implementation the right output is the first branch

    arrXOR(Chains->m,  buffer, SONICS_192_N_SIZE); //m-Chain
    arrDOUBLE_64(Chains->m);
    arrXOR(buffer, Sonic->P + SONICS_192_N_SIZE + SONICS_192_K_SIZE, SONICS_192_T_SIZE); //t-Chain
    arrXOR(Chains->kt + SONICS_192_K_SIZE, buffer, SONICS_192_T_SIZE);
}

void supersonic_384_forkskinny(const uint8_t key[16],
                               uint8_t out_left[16], uint8_t out_right[16],
                               const uint8_t *message, const uint32_t mlen){
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_384_K_SIZE], mask[SONICS_384_N_SIZE], buffer[SONICS_384_K_SIZE + SONICS_384_T_SIZE+1];
    forkskinny_128_384_tweakey_schedule_t tks1, tks2, tks3;
    SonicChains Chains;
    Sonics_384_struct_t Sonic;

    res = mlen%(SONICS_384_P_SIZE-1);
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
    memset(buffer, 0, SONICS_384_K_SIZE + SONICS_384_T_SIZE + 1);

    // /* Key expansion forkcipher call to generate K' and Mask: FC(K, 0^t, 0^m) */
    forkskinny_128_384_init_tks_part(Sonic.fs_tks1, key       , FORKSKINNY_128_384_ROUNDS_BEFORE + 2*FORKSKINNY_128_384_ROUNDS_AFTER, 0);
    forkskinny_128_384_init_tks_part(Sonic.fs_tks2, Sonic.P, FORKSKINNY_128_384_ROUNDS_BEFORE + 2*FORKSKINNY_128_384_ROUNDS_AFTER, 1);
    forkskinny_128_384_init_tks_part(Sonic.fs_tks3, Sonic.P, FORKSKINNY_128_384_ROUNDS_BEFORE + 2*FORKSKINNY_128_384_ROUNDS_AFTER, 2);
    forkskinny_128_384_encrypt_with_tks(Sonic.fs_tks1, Sonic.fs_tks2, Sonic.fs_tks3, Sonic.K_prime, Sonic.mask, Sonic.P);

    for(i=0; i<numP; ++i){
        /**
         * Sonic.P order:
         * M_3i   = 'Input'
         * M_3i+1 = 'Key'
         * M_3i+2 = 'Tweak'
         **/
        memcpy(Sonic.P, message + (SONICS_384_P_SIZE-1)*i, (SONICS_384_P_SIZE-1));
        supersonic_384_round(&Sonic, &Chains, buffer, i);
    }
    /* Padding */
    memset(Sonic.P, 0, SONICS_384_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;   /* nothing to copy in */
    } else {
        memcpy(Sonic.P, message + numP * (SONICS_384_P_SIZE - 1),
               (SONICS_384_P_SIZE - 1) * (res == 0) + res);
        if (res != 0)
            Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_384_round(&Sonic, &Chains, buffer, numP);

    /* Last Round */
    Chains.kt[SONICS_384_K_SIZE + SONICS_384_T_SIZE] =
        0b01 + (0b10 * ((res > 0) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_384_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask, SONICS_384_N_SIZE);
    forkskinny_128_384_init_tks_part(Sonic.fs_tks1, Chains.kt                      , FORKSKINNY_128_384_ROUNDS_BEFORE + 2*FORKSKINNY_128_384_ROUNDS_AFTER, 0);
    forkskinny_128_384_init_tks_part(Sonic.fs_tks2, Chains.kt + SONICS_384_K_SIZE  , FORKSKINNY_128_384_ROUNDS_BEFORE + 2*FORKSKINNY_128_384_ROUNDS_AFTER, 1);
    forkskinny_128_384_init_tks_part(Sonic.fs_tks3, Chains.kt + SONICS_384_K_SIZE*2, FORKSKINNY_128_384_ROUNDS_BEFORE + 2*FORKSKINNY_128_384_ROUNDS_AFTER, 2);
    forkskinny_128_384_encrypt_with_tks(Sonic.fs_tks1, Sonic.fs_tks2, Sonic.fs_tks3, out_left, out_right, Chains.m);
}

void supersonic_256_forkskinny(const uint8_t key[16],
                               uint8_t out_left[16], uint8_t out_right[16],
                               const uint8_t *message, const uint32_t mlen){
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_256_K_SIZE], mask[SONICS_256_N_SIZE], buffer[SONICS_256_K_SIZE + SONICS_256_T_SIZE+1];
    forkskinny_128_256_tweakey_schedule_t tks1, tks2;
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

    Sonic.fs_tks1 = &tks1;
    Sonic.fs_tks2 = &tks2;
    Sonic.K_prime = K_prime;
    Sonic.mask = mask;
    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    memset(Chains.m, 0, SONICS_256_N_SIZE);
    memset(Chains.kt, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);
    memset(buffer, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);

    // /* Key expansion forkcipher call to generate K' and Mask: FC(K, 0^t, 0^m) */
    forkskinny_128_256_init_tks_part(Sonic.fs_tks1, key    , FORKSKINNY_128_256_ROUNDS_BEFORE + 2*FORKSKINNY_128_256_ROUNDS_AFTER, 0);
    forkskinny_128_256_init_tks_part(Sonic.fs_tks2, Sonic.P, FORKSKINNY_128_256_ROUNDS_BEFORE + 2*FORKSKINNY_128_256_ROUNDS_AFTER, 1);
    forkskinny_128_256_encrypt_with_tks(Sonic.fs_tks1, Sonic.fs_tks2, Sonic.K_prime, Sonic.mask, Sonic.P);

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
    forkskinny_128_256_init_tks_part(Sonic.fs_tks1, Chains.kt                      , FORKSKINNY_128_256_ROUNDS_BEFORE + 2*FORKSKINNY_128_256_ROUNDS_AFTER, 0);
    forkskinny_128_256_init_tks_part(Sonic.fs_tks2, Chains.kt + SONICS_256_K_SIZE  , FORKSKINNY_128_256_ROUNDS_BEFORE + 2*FORKSKINNY_128_256_ROUNDS_AFTER, 1);
    forkskinny_128_256_encrypt_with_tks(Sonic.fs_tks1, Sonic.fs_tks2, out_left, out_right, Chains.m);
}

void supersonic_192_forkskinny(const uint8_t key[16],
                               uint8_t out_left[8], uint8_t out_right[8],
                               const uint8_t *message, const uint32_t mlen){
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_192_K_SIZE], mask[SONICS_192_N_SIZE], buffer[SONICS_192_K_SIZE + SONICS_192_T_SIZE+1];
    forkskinny_64_192_tweakey_schedule_t tks1, tks2;
    SonicChains Chains;
    Sonics_192_struct_t Sonic;

    res = mlen%(SONICS_192_P_SIZE-1);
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
    memset(buffer, 0, SONICS_192_K_SIZE + SONICS_192_T_SIZE + 1);

    // /* Key expansion forkcipher call to generate K' and Mask: FC(K, 0^t, 0^m) */
    forkskinny_64_192_init_tks_keypart(Sonic.fs_tks1, key, FORKSKINNY_64_192_ROUNDS_BEFORE + 2*FORKSKINNY_64_192_ROUNDS_AFTER);
    forkskinny_64_192_init_tks_tweakpart(Sonic.fs_tks2, Sonic.P, FORKSKINNY_64_192_ROUNDS_BEFORE + 2*FORKSKINNY_64_192_ROUNDS_AFTER);
    forkskinny_64_192_encrypt_with_tks(Sonic.fs_tks1, Sonic.fs_tks2, Sonic.K_prime, Sonic.K_prime + SONICS_192_K_SIZE/2, Sonic.P);
    Sonic.P[SONICS_192_N_SIZE -1] = 1;
    forkskinny_64_192_encrypt_with_tks(Sonic.fs_tks1, Sonic.fs_tks2, 0, Sonic.mask, Sonic.P);

    for(i=0; i<numP; ++i){
        /**
         * Sonic.P order:
         * M_3i   = 'Input'
         * M_3i+1 = 'Key'
         * M_3i+2 = 'Tweak'
         **/
        memcpy(Sonic.P, message + (SONICS_192_P_SIZE-1)*i, (SONICS_192_P_SIZE-1));
        supersonic_192_round(&Sonic, &Chains, buffer, i);
    }
    /* Padding */
    memset(Sonic.P, 0, SONICS_192_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;   /* nothing to copy in */
    } else {
        memcpy(Sonic.P, message + numP * (SONICS_192_P_SIZE - 1),
               (SONICS_192_P_SIZE - 1) * (res == 0) + res);
        if (res != 0)
            Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_192_round(&Sonic, &Chains, buffer, numP);

    /* Last Round */
    Chains.kt[SONICS_192_K_SIZE + SONICS_192_T_SIZE] =
        0b01 + (0b10 * ((res > 0) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_192_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask, SONICS_192_N_SIZE);
    forkskinny_64_192_init_tks_keypart(Sonic.fs_tks1, Chains.kt, FORKSKINNY_64_192_ROUNDS_BEFORE + 2*FORKSKINNY_64_192_ROUNDS_AFTER);
    forkskinny_64_192_init_tks_tweakpart(Sonic.fs_tks2, Chains.kt + SONICS_192_K_SIZE, FORKSKINNY_64_192_ROUNDS_BEFORE + 2*FORKSKINNY_64_192_ROUNDS_AFTER);
    forkskinny_64_192_encrypt_with_tks(Sonic.fs_tks1, Sonic.fs_tks2, out_left, out_right, Chains.m);
}

void supersonic_256_fs_precompute(const uint8_t key[16], supersonic256_ctx_t *ctx)
{
    uint8_t P[SONICS_256_P_SIZE + 1];
    static forkskinny_128_256_tweakey_schedule_t tks1, tks2;

    memset(P, 0, sizeof(P));

    forkskinny_128_256_init_tks_part(&tks1, key, FORKSKINNY_128_256_ROUNDS_BEFORE + 2*FORKSKINNY_128_256_ROUNDS_AFTER, 0);
    forkskinny_128_256_init_tks_part(&tks2, P,   FORKSKINNY_128_256_ROUNDS_BEFORE + 2*FORKSKINNY_128_256_ROUNDS_AFTER, 1);
    forkskinny_128_256_encrypt_with_tks(&tks1, &tks2, ctx->K_prime, ctx->mask, P);
}

void supersonic_256_fs_compute(const supersonic256_ctx_t *ctx,
                                uint8_t out_left[16], uint8_t out_right[16],
                                const uint8_t *message, uint32_t mlen)
{
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_256_K_SIZE];
    uint8_t mask_val[SONICS_256_N_SIZE];
    uint8_t buffer[SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1];
    forkskinny_128_256_tweakey_schedule_t tks1, tks2;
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

    Sonic.fs_tks1 = &tks1;
    Sonic.fs_tks2 = &tks2;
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

    forkskinny_128_256_init_tks_part(&tks1, Chains.kt,                     FORKSKINNY_128_256_ROUNDS_BEFORE + 2*FORKSKINNY_128_256_ROUNDS_AFTER, 0);
    forkskinny_128_256_init_tks_part(&tks2, Chains.kt + SONICS_256_K_SIZE, FORKSKINNY_128_256_ROUNDS_BEFORE + 2*FORKSKINNY_128_256_ROUNDS_AFTER, 1);
    forkskinny_128_256_encrypt_with_tks(&tks1, &tks2, out_left, out_right, Chains.m);
}

void forkskinny_supersonic_tag(const uint8_t key[16],
                               const uint8_t *message,
                               uint32_t message_len,
                               uint8_t tag[32])
{
    supersonic_256_forkskinny(key, tag, tag + 16, message, message_len);
}
