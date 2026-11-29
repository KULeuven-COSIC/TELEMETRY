/*
 * device/ascon - nRF5340DK, single app.
 * Ascon-AEAD128 (NIST SP 800-232) as a standalone baseline.
 *
 * ONE app, not a gcm/siv pair. Ascon is neither a block cipher nor a mode of
 * operation: it is one monolithic permutation-based AEAD. It has no
 * Enc-then-MAC vs MAC-then-Enc distinction, so splitting it across two "mode"
 * directories would print a difference that does not exist. Both device roles
 * are measured here with the same construction:
 *
 *   seal : device -> server (uplink)
 *   open : server -> device (downlink)   (+ forged-packet cost)
 *
 * ONE row per operation, no with/without-precompute pair. Ascon has no key
 * schedule -- key setup is two 64-bit loads assigned straight into the state --
 * so there is nothing to hoist out of the per-message path.
 *
 * Ascon has no Verify-then-Dec structure either: it decrypts through the duplex
 * and checks the tag only at the end, so a forged packet always costs a full
 * pass.
 *
 * The uplink nonce is a plain RAM counter, so these figures are Ascon's best
 * case -- the algorithm cost alone. Unlike the deterministic SIV sender it is
 * compared against, a real deployment must keep that counter across reboots,
 * which costs a non-volatile write per message. Report as a footnote.
 */
#include <string.h>

#include "aead_ascon.h"
#include "bench.h"

static uint8_t key[AEAD_ASCON_KEY_LEN];
/* Two nonces, deliberately separate: npub_tx advances every seal, so reusing it
 * for the open path would decrypt a packet under the wrong nonce and turn the
 * open measurement into a rejection measurement. */
static uint8_t npub_tx[AEAD_ASCON_NPUB_LEN];   /* uplink counter   */
static uint8_t npub_rx[AEAD_ASCON_NPUB_LEN];   /* downlink, fixed  */
/* ct carries ciphertext||tag, hence the + AEAD_ASCON_TAG_LEN */
static uint8_t pt[4096], ct[4096 + AEAD_ASCON_TAG_LEN], dec[4096];
static uint8_t badct[4096 + AEAD_ASCON_TAG_LEN];  /* one flipped tag byte = forged packet */
static uint8_t txbuf[4096 + AEAD_ASCON_TAG_LEN];  /* seal target, keeps ct intact */
static size_t  curlen;
static volatile int sink;

/* 128-bit little-endian counter; RAM only (see file header). */
static void npub_next(void)
{
    for (unsigned i = 0; i < AEAD_ASCON_NPUB_LEN; ++i)
        if (++npub_tx[i] != 0) break;
}

/* The increment is inside the measured op: it is work the sender must do per
 * message, and the SIV sender it is compared against does no equivalent. */
static void op_seal(void)     { npub_next(); aead_ascon_seal(key, npub_tx, pt, curlen, txbuf); }
static void op_open(void)     { sink += aead_ascon_open(key, npub_rx, ct, curlen, dec); }
static void op_open_bad(void) { sink += aead_ascon_open(key, npub_rx, badct, curlen, dec); }

static void fill(uint8_t *b, size_t n) { for (size_t i = 0; i < n; ++i) b[i] = (uint8_t)(i & 0xff); }

int main(void)
{
    timing_init();
    timing_start();

    for (unsigned i = 0; i < AEAD_ASCON_KEY_LEN;  ++i) key[i]     = (uint8_t)i;
    for (unsigned i = 0; i < AEAD_ASCON_NPUB_LEN; ++i) npub_rx[i] = (uint8_t)(0xA0 + i);
    memset(npub_tx, 0, sizeof npub_tx);

    printk("\n=== [device ascon] Ascon-AEAD128 (NIST SP 800-232) "
           "seal(uplink)/open(downlink)  AD=0  iters=%d ===\n", BENCH_ITERS);
    printk("    note: standalone AEAD, not a block cipher + mode -- seal and open\n"
           "    are the same construction in both directions. Nonce-based, NOT\n"
           "    misuse-resistant: the uplink nonce is a RAM counter, so a\n"
           "    reboot-safe deployment pays an extra NVM write per message.\n"
           "    No key schedule, so there is no precompute to separate --\n"
           "    each op is measured once, whole.\n");

    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = BENCH_SIZES[s];
        fill(pt, curlen);

        /* downlink packet the device must open, sealed under the fixed rx nonce */
        aead_ascon_seal(key, npub_rx, pt, curlen, ct);
        if (!aead_ascon_open(key, npub_rx, ct, curlen, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("  !! self-check FAILED size=%u\n", (unsigned)curlen);

        /* forged packet: same ciphertext, one flipped tag byte -- must be rejected.
         * The tag lives at ct + curlen, not in a separate buffer. */
        memcpy(badct, ct, curlen + AEAD_ASCON_TAG_LEN);
        badct[curlen] ^= 0x01;
        if (aead_ascon_open(key, npub_rx, badct, curlen, dec))
            printk("  !! FORGERY ACCEPTED size=%u\n", (unsigned)curlen);

        /* seal: device sends (uplink) */
        bench_measure("Ascon seal", curlen, "whole op", op_seal, NULL, NULL);

        /* open: device receives (downlink) */
        bench_measure("Ascon open", curlen, "whole op", op_open, NULL, NULL);
        bench_measure("Ascon open", curlen, "bad tag", op_open_bad, NULL, NULL);
    }

    printk("=== done (sink=%d) ===\n\n", sink);
    return 0;
}
