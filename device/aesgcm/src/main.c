/*
 * device/aesgcm - nRF5340DK, AES-128-GCM and AES-256-GCM device rows.
 *
 * WHY THIS APP EXISTS (GAP 2)
 * AES-128-GCM and AES-256-GCM had NO device row of their own.  The published
 * AES figures were obtained by hand, by adding two SEPARATELY TIMED halves
 * from the gcm/aes app -- "GCM (CTR)" plus "GCM (GHASH)" -- and the decryption
 * column was the encryption sum copied across.  Three things were wrong with
 * that, and all three are fixed by measuring the whole operation instead:
 *
 *   1. A sum of two timed halves is not the cost of the composed operation.
 *      Each half pays its own call, key schedule, J0 derivation and H
 *      derivation, so the sum double-counts the per-message setup.  It is a
 *      systematic OVER-estimate, not noise.
 *   2. Decryption is not encryption.  GCM open is Verify-then-Dec: it GHASHes
 *      the ciphertext, compares, and only then runs CTR.  Copying the
 *      encryption number across asserts an equality nobody measured.
 *   3. There was no forged-record number at all.  A GCM receiver that rejects
 *      a forgery pays the GHASH pass and skips CTR entirely, so it is
 *      materially CHEAPER than a valid open -- the single most useful number
 *      for a downlink DoS argument, and it was absent.
 *
 * This app measures, per size, six things per key length: the whole seal, the
 * whole valid open, the whole open of a record with one flipped tag bit, and
 * (see below) the key schedule alone.  Nothing has to be added, subtracted or
 * copied to fill the paper's table.
 *
 * SAME HARNESS AS EVERY OTHER DEVICE ROW.  It uses server/common/bench.h, so
 * it reports the MINIMUM of BENCH_ITERS runs in the same
 * "<label> size=<n> <mode>: <cycles> cycles | <ns> ns" format, and emits the
 * same BENCHSAMPLES / BENCHSTATS dispersion lines.  The gcm/aes app reports
 * MEANS from its own loop; that app is kept as-is for continuity and its new
 * combined rows cross-check these, but the paper's device table should be
 * built from THIS app so every row in it is the same statistic.
 *
 * KEY SCHEDULE IS INSIDE THE MEASURED OP, AND THAT IS NOT OPTIONAL.
 * gcm/aes/src/aes_gcm.c calls mbedtls_aes_setkey_enc() inside every entry
 * point; there is no *_online form of the AES-GCM API in this tree, unlike
 * Rijndael-256 (rijndael256_gcm_precompute + *_online) and the V8 suite
 * (aead_*_precompute).  So the AES rows here are "cold": they include the AES
 * key schedule and the derivation of H and J0 once per message, while the V8
 * "online valid" rows do not include their key schedule.
 *
 * Rather than leave that as a footnote, the cost is MEASURED: the
 * "key sched only" row calls aes_*_gcm_ctr_crypt with length 0, which performs
 * exactly mbedtls_aes_init + setkey_enc + free and encrypts no blocks (its
 * [calls/op] line reads 0, which is the proof).  Subtract it if an
 * online-comparable AES figure is wanted; do not guess it.
 *
 * AD is empty, matching every other app in this tree.
 */
#include <string.h>

#include "aes_gcm.h"
#include "bench.h"

#define MAXLEN 4096u

static uint8_t pt[MAXLEN];
static uint8_t ct[MAXLEN], dec[MAXLEN];
static uint8_t seal_ct[MAXLEN];
static uint8_t tag[AES_GCM_TAG_LEN], badtag[AES_GCM_TAG_LEN];
static uint8_t seal_tag[AES_GCM_TAG_LEN];
static size_t  curlen;
static volatile int sink;

/* 0 = AES-128, 1 = AES-256.  bench_measure's reset/print callbacks take no
 * arguments, so the selection has to live here. */
static int sel256;

static const uint8_t key128[AES128_KEY_LEN] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};

static const uint8_t key256[AES256_KEY_LEN] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
};

/* Same nonce as gcm/aes/src/bench.c, so the two apps' [calls/op] lines and
 * ciphertexts can be compared directly. */
static const uint8_t nonce[AES_GCM_NONCE_LEN] = {
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
    0xa8,0xa9,0xaa,0xab
};

/* measured operations */

static void op_seal_128(void)
{
    aes_128_gcm_encrypt_auth(key128, nonce, AES_GCM_NONCE_LEN, NULL, 0,
                             pt, curlen, seal_ct, seal_tag);
}

static void op_open_128(void)
{
    sink += aes_128_gcm_decrypt_verify(key128, nonce, AES_GCM_NONCE_LEN,
                                       NULL, 0, ct, curlen, tag, dec);
}

static void op_bad_128(void)
{
    sink += aes_128_gcm_decrypt_verify(key128, nonce, AES_GCM_NONCE_LEN,
                                       NULL, 0, ct, curlen, badtag, dec);
}

static void op_keysched_128(void)
{
    /* length 0: init + setkey_enc + free, zero AES block calls. */
    aes_128_gcm_ctr_crypt(key128, nonce, pt, 0u, seal_ct);
}

static void op_seal_256(void)
{
    aes_256_gcm_encrypt_auth(key256, nonce, AES_GCM_NONCE_LEN, NULL, 0,
                             pt, curlen, seal_ct, seal_tag);
}

static void op_open_256(void)
{
    sink += aes_256_gcm_decrypt_verify(key256, nonce, AES_GCM_NONCE_LEN,
                                       NULL, 0, ct, curlen, tag, dec);
}

static void op_bad_256(void)
{
    sink += aes_256_gcm_decrypt_verify(key256, nonce, AES_GCM_NONCE_LEN,
                                       NULL, 0, ct, curlen, badtag, dec);
}

static void op_keysched_256(void)
{
    aes_256_gcm_ctr_crypt(key256, nonce, pt, 0u, seal_ct);
}

/* [calls/op] annotation, same shape as the other device apps */

static void aes_counters_reset(void) { aes_gcm_counters_reset(); }

static void aes_counters_print(void)
{
    if (sel256)
        printk("    [calls/op] aes256_blk=%u\n",
               (unsigned)aes_256_gcm_get_block_calls());
    else
        printk("    [calls/op] aes128_blk=%u\n",
               (unsigned)aes_128_gcm_get_block_calls());
}

/* helpers */

static void fill(uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) b[i] = (uint8_t)(i & 0xffu);
}

/* GCM open is Verify-then-Dec and this implementation returns before it ever
 * writes the plaintext buffer, so on rejection the buffer must be UNCHANGED.
 * That is a different (and weaker) guarantee from the V8 suite, which wipes
 * the buffer on every failure; check what is actually promised, not what the
 * other apps promise. */
static int all_equal(const uint8_t *b, size_t n, uint8_t v)
{
    for (size_t i = 0; i < n; ++i) if (b[i] != v) return 0;
    return 1;
}

int main(void)
{
    timing_init();
    timing_start();

    printk("\n=== [device aesgcm] AES-128-GCM / AES-256-GCM "
           "seal / open / forged open;  AD=0;  iters=%d ===\n", BENCH_ITERS);
    printk("    Whole-operation figures. No sum of halves, no column copied\n"
           "    across: seal, valid open and forged open are each measured.\n"
           "    Every row INCLUDES the AES key schedule and the per-message\n"
           "    derivation of H and J0 -- this API has no online form. The\n"
           "    \"key sched only\" row measures that setup on its own (length 0,\n"
           "    so aes*_blk=0) if an online-comparable figure is wanted.\n"
           "    Forged open is CHEAPER than valid open by design: GCM verifies\n"
           "    before it decrypts, so a rejected record skips CTR entirely.\n");

    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = BENCH_SIZES[s];
        fill(pt, curlen);

        /* AES-128-GCM */
        sel256 = 0;

        aes_128_gcm_encrypt_auth(key128, nonce, AES_GCM_NONCE_LEN, NULL, 0,
                                 pt, curlen, ct, tag);
        memset(dec, 0xA5, curlen);
        if (aes_128_gcm_decrypt_verify(key128, nonce, AES_GCM_NONCE_LEN,
                                       NULL, 0, ct, curlen, tag, dec) != 0 ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! AES128 self-check FAILED size=%u\n", (unsigned)curlen);

        memcpy(badtag, tag, sizeof(badtag));
        badtag[0] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aes_128_gcm_decrypt_verify(key128, nonce, AES_GCM_NONCE_LEN,
                                       NULL, 0, ct, curlen, badtag, dec) == 0 ||
            !all_equal(dec, curlen, 0xA5u))
            printk("!! AES128 forgery FAILED size=%u\n", (unsigned)curlen);

        /* the seal row must reproduce the reference record exactly */
        aes_128_gcm_encrypt_auth(key128, nonce, AES_GCM_NONCE_LEN, NULL, 0,
                                 pt, curlen, seal_ct, seal_tag);
        if (memcmp(seal_ct, ct, curlen) != 0 ||
            memcmp(seal_tag, tag, sizeof(seal_tag)) != 0)
            printk("!! AES128 seal self-check FAILED size=%u\n", (unsigned)curlen);

        bench_measure("AES128 seal", curlen, "whole op", op_seal_128,
                      aes_counters_reset, aes_counters_print);
        bench_measure("AES128 open", curlen, "whole op valid", op_open_128,
                      aes_counters_reset, aes_counters_print);
        bench_measure("AES128 open", curlen, "whole op bad tag", op_bad_128,
                      aes_counters_reset, aes_counters_print);
        bench_measure("AES128 ksch", 0u, "key sched only", op_keysched_128,
                      aes_counters_reset, aes_counters_print);

        /* AES-256-GCM */
        sel256 = 1;

        aes_256_gcm_encrypt_auth(key256, nonce, AES_GCM_NONCE_LEN, NULL, 0,
                                 pt, curlen, ct, tag);
        memset(dec, 0xA5, curlen);
        if (aes_256_gcm_decrypt_verify(key256, nonce, AES_GCM_NONCE_LEN,
                                       NULL, 0, ct, curlen, tag, dec) != 0 ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! AES256 self-check FAILED size=%u\n", (unsigned)curlen);

        memcpy(badtag, tag, sizeof(badtag));
        badtag[0] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aes_256_gcm_decrypt_verify(key256, nonce, AES_GCM_NONCE_LEN,
                                       NULL, 0, ct, curlen, badtag, dec) == 0 ||
            !all_equal(dec, curlen, 0xA5u))
            printk("!! AES256 forgery FAILED size=%u\n", (unsigned)curlen);

        aes_256_gcm_encrypt_auth(key256, nonce, AES_GCM_NONCE_LEN, NULL, 0,
                                 pt, curlen, seal_ct, seal_tag);
        if (memcmp(seal_ct, ct, curlen) != 0 ||
            memcmp(seal_tag, tag, sizeof(seal_tag)) != 0)
            printk("!! AES256 seal self-check FAILED size=%u\n", (unsigned)curlen);

        bench_measure("AES256 seal", curlen, "whole op", op_seal_256,
                      aes_counters_reset, aes_counters_print);
        bench_measure("AES256 open", curlen, "whole op valid", op_open_256,
                      aes_counters_reset, aes_counters_print);
        bench_measure("AES256 open", curlen, "whole op bad tag", op_bad_256,
                      aes_counters_reset, aes_counters_print);
        bench_measure("AES256 ksch", 0u, "key sched only", op_keysched_256,
                      aes_counters_reset, aes_counters_print);
    }

    printk("=== done (sink=%d) ===\n\n", sink);
    return 0;
}
