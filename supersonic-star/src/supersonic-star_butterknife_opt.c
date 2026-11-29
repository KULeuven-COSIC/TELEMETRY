#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "butterknife.h"
#include "sonics_ref.h"
#include "supersonic_bk_star.h"
#include "deoxysbc256_opt.h"

/* Call counters */
static uint32_t cnt_1leg;
static uint32_t cnt_2leg;

void supersonic_bk_deoxys_opt_reset_counters(void)
{
    cnt_1leg = cnt_2leg = 0;
}

void supersonic_bk_deoxys_opt_get_counters(uint32_t *oneleg, uint32_t *twoleg)
{
    *oneleg = cnt_1leg;
    *twoleg = cnt_2leg;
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

/* Deoxys-I-128 one-leg helper: Deoxys-BC-256, 2 TK words, 14 rounds       */

static void deoxysBC_256_encrypt_1leg(const uint8_t tk[32],
                                      uint8_t out[16],
                                      const uint8_t in[16])
{
    deoxysbc256_encrypt_full(tk, in, out);
    cnt_1leg++;
}

/* Shared per-round logic                                                    */

static void supersonic_256_round_core(Sonics_256_struct_t *Sonic,
                                      SonicChains *Chains,
                                      uint8_t buffer[SONICS_256_N_SIZE],
                                      uint16_t Nr)
{
    uint8_t tk[32];

    arrXOR(Chains->kt, Sonic->P + SONICS_256_N_SIZE, SONICS_256_K_SIZE);
    arrXOR(Sonic->P, Sonic->mask, SONICS_256_N_SIZE);
    arrXOR(Sonic->P + SONICS_256_N_SIZE, Sonic->K_prime, SONICS_256_K_SIZE);

    Sonic->P[SONICS_256_P_SIZE - 1] = (uint8_t)((Nr + 1) & 0xff);
    Sonic->P[SONICS_256_P_SIZE]     = (uint8_t)(((Nr + 1) & 0x0f00) >> 4);

    memcpy(tk,      Sonic->P + SONICS_256_N_SIZE,                     16);
    memcpy(tk + 16, Sonic->P + SONICS_256_N_SIZE + SONICS_256_K_SIZE, 16);

    deoxysBC_256_encrypt_1leg(tk, buffer, Sonic->P);

    arrXOR(Chains->m, buffer, SONICS_256_N_SIZE);
    arrDOUBLE_128(Chains->m);
    arrXOR(buffer, Sonic->P + SONICS_256_N_SIZE + SONICS_256_K_SIZE, SONICS_256_T_SIZE);
    arrXOR(Chains->kt + SONICS_256_K_SIZE, buffer, SONICS_256_T_SIZE);
}

/* Shared driver                                                             */

static void supersonic_256_butterknife_core(
    const uint8_t key[16],
    uint8_t out_left[16],
    uint8_t out_right[16],
    const uint8_t *message,
    const uint32_t mlen)
{
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t Kmask[SONICS_256_K_SIZE + SONICS_256_N_SIZE];
    uint8_t buffer[32];   /* final Butterknife call returns 2 legs = 32 bytes */
    uint32_t rtk[4 * (BUTTERKNIFE_ROUNDS + 1)];
    SonicChains Chains;
    Sonics_256_struct_t Sonic;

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
    Sonic.K_prime = Kmask;
    Sonic.mask    = Kmask + SONICS_256_K_SIZE;

    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    memset(Chains.m, 0, SONICS_256_N_SIZE);
    memset(Chains.kt, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);
    memset(buffer, 0, sizeof(buffer));

    /*
     * 2-leg precompute stays Butterknife:
     * FC(K, 0^t, 0^m) -> K' || mask
     */
    memcpy(Sonic.P, key, SONICS_256_K_SIZE);
    butterknife_256_precompute_rtk(Sonic.P, Sonic.bk_rtk, 2);
    butterknife_256_encrypt_w_rtk(Sonic.bk_rtk, Kmask, Sonic.P + SONICS_256_K_SIZE, 2);
    cnt_2leg++;

    for (i = 0; i < numP; ++i) {
        /*
         * Sonic.P order:
         * M_3i   = input
         * M_3i+1 = key-part
         * M_3i+2 = tweak-part
         */
        memcpy(Sonic.P, message + (SONICS_256_P_SIZE - 1) * i, (SONICS_256_P_SIZE - 1));

        supersonic_256_round_core(&Sonic, &Chains, buffer, i);
    }

    /* Padding */
    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    if (mlen == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;   /* nothing to copy in */
    } else {
        memcpy(Sonic.P,
               message + numP * (SONICS_256_P_SIZE - 1),
               (SONICS_256_P_SIZE - 1) * (res == 0) + res);
        if (res != 0)
            Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }

    supersonic_256_round_core(&Sonic, &Chains, buffer, numP);

    /* Final 2-leg call stays Butterknife */
    Chains.kt[SONICS_256_K_SIZE + SONICS_256_T_SIZE] =
        0b01 + (0b10 * ((res > 0) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_256_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask,    SONICS_256_N_SIZE);

    butterknife_256_precompute_rtk(Chains.kt, Sonic.bk_rtk, 2);
    butterknife_256_encrypt_w_rtk(Sonic.bk_rtk, buffer, Chains.m, 2);
    cnt_2leg++;

    memcpy(out_left,  buffer,     SONICS_256_N_SIZE);
    memcpy(out_right, buffer + 16, SONICS_256_N_SIZE);
}

void supersonic_256_butterknife_deoxys_opt(const uint8_t key[16],
                                           uint8_t out_left[16],
                                           uint8_t out_right[16],
                                           const uint8_t *message,
                                           const uint32_t mlen)
{
    supersonic_256_butterknife_core(key, out_left, out_right, message, mlen);
}

void supersonic_256_bk_deoxys_opt_precompute(const uint8_t key[16],
                                              supersonic256_bk_star_ctx_t *ctx)
{
    uint8_t P[SONICS_256_P_SIZE + 1];
    uint8_t Kmask[SONICS_256_K_SIZE + SONICS_256_N_SIZE];
    uint32_t rtk[4 * (BUTTERKNIFE_ROUNDS + 1)];

    memset(P, 0, sizeof(P));
    memcpy(P, key, SONICS_256_K_SIZE);

    butterknife_256_precompute_rtk(P, rtk, 2);
    butterknife_256_encrypt_w_rtk(rtk, Kmask, P + SONICS_256_K_SIZE, 2);
    cnt_2leg++;

    memcpy(ctx->K_prime, Kmask,                    SONICS_256_K_SIZE);
    memcpy(ctx->mask,    Kmask + SONICS_256_K_SIZE, SONICS_256_N_SIZE);
}

void supersonic_256_bk_deoxys_opt_compute(const supersonic256_bk_star_ctx_t *ctx,
                                          uint8_t out_left[16], uint8_t out_right[16],
                                          const uint8_t *message, uint32_t mlen)
{
    uint8_t res;
    uint16_t i, numP;
    uint32_t blocks;
    uint8_t K_prime[SONICS_256_K_SIZE];
    uint8_t mask_val[SONICS_256_N_SIZE];
    uint8_t buffer[32];
    uint32_t rtk[4 * (BUTTERKNIFE_ROUNDS + 1)];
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
        supersonic_256_round_core(&Sonic, &Chains, buffer, i);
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
    supersonic_256_round_core(&Sonic, &Chains, buffer, numP);

    Chains.kt[SONICS_256_K_SIZE + SONICS_256_T_SIZE] =
        0b01 + (0b10 * ((res > 0) || (mlen == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_256_K_SIZE);
    arrXOR(Chains.m,  Sonic.mask,    SONICS_256_N_SIZE);

    butterknife_256_precompute_rtk(Chains.kt, Sonic.bk_rtk, 2);
    butterknife_256_encrypt_w_rtk(Sonic.bk_rtk, buffer, Chains.m, 2);
    cnt_2leg++;

    memcpy(out_left,  buffer,      SONICS_256_N_SIZE);
    memcpy(out_right, buffer + 16, SONICS_256_N_SIZE);
}

/* Scatter/gather online driver                                               */

typedef struct {
    const supersonic_bk_iov_t *iov;
    uint32_t iovcnt;
    uint32_t index;
    uint32_t offset;
} supersonic_bk_iov_cursor_t;

static int supersonic_bk_iov_read(supersonic_bk_iov_cursor_t *cur,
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
        take = (len < avail) ? len : avail;
        memcpy(dst, cur->iov[cur->index].base + cur->offset, take);
        dst += take;
        len -= take;
        cur->offset += take;
    }
    return 1;
}

int supersonic_256_bk_deoxys_opt_compute_iov(
    const supersonic256_bk_star_ctx_t *ctx,
    uint8_t out_left[16], uint8_t out_right[16],
    const supersonic_bk_iov_t *iov, uint32_t iovcnt)
{
    const uint32_t rate = SONICS_256_P_SIZE - 1u;
    uint64_t total64 = 0u;
    uint32_t total, full, nonfinal, res, i;
    uint8_t K_prime[SONICS_256_K_SIZE];
    uint8_t mask_val[SONICS_256_N_SIZE];
    uint8_t buffer[32];
    uint32_t rtk[4 * (BUTTERKNIFE_ROUNDS + 1)];
    SonicChains Chains;
    Sonics_256_struct_t Sonic;
    supersonic_bk_iov_cursor_t cur;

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

    /* The construction numbers its message calls with a uint16_t. */
    if (full > UINT16_MAX)
        return 0;
    nonfinal = (res != 0u) ? full : ((full != 0u) ? full - 1u : 0u);
    /* ...but only 12 of those bits reach the tweak block, so the real limit is
     * SONICS_MAX_ROUNDS rounds (rounds are numbered 1..nonfinal+1). */
    if (nonfinal + 1u > SONICS_MAX_ROUNDS)
        return 0;

    memcpy(K_prime, ctx->K_prime, SONICS_256_K_SIZE);
    memcpy(mask_val, ctx->mask, SONICS_256_N_SIZE);

    Sonic.bk_rtk = rtk;
    Sonic.K_prime = K_prime;
    Sonic.mask = mask_val;
    cur.iov = iov;
    cur.iovcnt = iovcnt;
    cur.index = 0u;
    cur.offset = 0u;

    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    memset(Chains.m, 0, SONICS_256_N_SIZE);
    memset(Chains.kt, 0, SONICS_256_K_SIZE + SONICS_256_T_SIZE + 1);
    memset(buffer, 0, sizeof(buffer));

    for (i = 0u; i < nonfinal; ++i) {
        if (!supersonic_bk_iov_read(&cur, Sonic.P, rate))
            return 0;
        supersonic_256_round_core(&Sonic, &Chains, buffer, (uint16_t)i);
    }

    memset(Sonic.P, 0, SONICS_256_P_SIZE + 1);
    if (total == 0u) {
        Sonic.P[0] = SONICS_END_OF_MESSAGE;
    } else if (res == 0u) {
        if (!supersonic_bk_iov_read(&cur, Sonic.P, rate))
            return 0;
    } else {
        if (!supersonic_bk_iov_read(&cur, Sonic.P, res))
            return 0;
        Sonic.P[res] = SONICS_END_OF_MESSAGE;
    }
    supersonic_256_round_core(&Sonic, &Chains, buffer, (uint16_t)nonfinal);

    /* Empty input is a padded (partial) final block.  V8 always authenticates
     * a non-empty transcript, but defining this case avoids the V5/V7
     * zero-length underflow if the iov helper is reused independently. */
    Chains.kt[SONICS_256_K_SIZE + SONICS_256_T_SIZE] =
        0b01 + (0b10 * ((res != 0u) || (total == 0u)));
    arrXOR(Chains.kt, Sonic.K_prime, SONICS_256_K_SIZE);
    arrXOR(Chains.m, Sonic.mask, SONICS_256_N_SIZE);

    butterknife_256_precompute_rtk(Chains.kt, Sonic.bk_rtk, 2);
    butterknife_256_encrypt_w_rtk(Sonic.bk_rtk, buffer, Chains.m, 2);
    cnt_2leg++;

    memcpy(out_left, buffer, SONICS_256_N_SIZE);
    memcpy(out_right, buffer + 16, SONICS_256_N_SIZE);
    return 1;
}
