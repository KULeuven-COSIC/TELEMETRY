/*
 * server/ascon - host benchmark.
 * Ascon-AEAD128 (NIST SP 800-232) as a standalone baseline for the
 * dissymmetric channel. Server role:
 *   - seal : server -> device (downlink)
 *   - open : device -> server (uplink)   (+ forged-packet cost)
 *
 * Deliberately NOT labelled GCM/SIV. Ascon is neither a block cipher nor a
 * mode of operation: it is one monolithic AEAD, and it has no Enc-then-MAC vs
 * MAC-then-Enc distinction to name. Both directions are the same call.
 *
 * ONE row per operation, no with/without-precompute pair. Ascon has no key
 * schedule -- key setup is two 64-bit loads assigned straight into the state --
 * so there is nothing to hoist out of the per-message path. Printing a pair
 * would assert a distinction the algorithm does not have. Three rows per size:
 * seal, open, open-on-forgery.
 *
 * Built for the host with -O3 -march=native, same as the other three.
 */
#include <string.h>

#include "aead_ascon.h"
#include "bench.h"

/* shared work state (file-static so bench ops take no args) */
static uint8_t key[AEAD_ASCON_KEY_LEN];
static uint8_t npub[AEAD_ASCON_NPUB_LEN];
/* ct carries ciphertext||tag, hence the + AEAD_ASCON_TAG_LEN */
static uint8_t pt[4096], ct[4096 + AEAD_ASCON_TAG_LEN], dec[4096];
static uint8_t badct[4096 + AEAD_ASCON_TAG_LEN];  /* one flipped tag byte = forged packet */
static size_t  curlen;

static volatile int sink;

static void op_seal(void)     { aead_ascon_seal(key, npub, pt, curlen, ct); }
static void op_open(void)     { sink += aead_ascon_open(key, npub, ct, curlen, dec); }
static void op_open_bad(void) { sink += aead_ascon_open(key, npub, badct, curlen, dec); }

static void fill(uint8_t *b, size_t n) { for (size_t i = 0; i < n; ++i) b[i] = (uint8_t)(i & 0xff); }

int main(void)
{
    timing_init();
    timing_start();

    for (unsigned i = 0; i < AEAD_ASCON_KEY_LEN;  ++i) key[i]  = (uint8_t)i;
    for (unsigned i = 0; i < AEAD_ASCON_NPUB_LEN; ++i) npub[i] = (uint8_t)(0xA0 + i);

    printk("\n=== [server ascon] Ascon-AEAD128 (NIST SP 800-232) "
           "seal(downlink)/open(uplink)  AD=0  iters=%d ===\n", BENCH_ITERS);
    printk("    note: standalone AEAD, not a block cipher + mode. Seal and open are\n"
           "    the same construction in both directions; no EtM/MtE distinction\n"
           "    exists. No key schedule, so there is no precompute to separate --\n"
           "    each op is measured once, whole.\n");

    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = BENCH_SIZES[s];
        fill(pt, curlen);

        aead_ascon_seal(key, npub, pt, curlen, ct);
        if (!aead_ascon_open(key, npub, ct, curlen, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("  !! self-check FAILED size=%u\n", (unsigned)curlen);

        /* seal: server sends (downlink) */
        bench_measure("Ascon seal", curlen, "whole op", op_seal, NULL, NULL);

        /* open: server receives (uplink) */
        bench_measure("Ascon open", curlen, "whole op", op_open, NULL, NULL);

        /* forged packet: same ciphertext, one flipped tag byte -- must be rejected.
         * The tag lives at ct + curlen, not in a separate buffer. */
        memcpy(badct, ct, curlen + AEAD_ASCON_TAG_LEN);
        badct[curlen] ^= 0x01;
        if (aead_ascon_open(key, npub, badct, curlen, dec))
            printk("  !! FORGERY ACCEPTED size=%u\n", (unsigned)curlen);
        bench_measure("Ascon open", curlen, "bad tag", op_open_bad, NULL, NULL);
    }

    printk("=== done (sink=%d) ===\n\n", sink);
    return 0;
}
