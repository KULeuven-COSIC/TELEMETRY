/* V8 nRF5340DK uplink-sender benchmark: context-bound SIV.
 *
 * COMPLETE-COMPOSITION ROWS (added).  This app used to measure only the SEAL
 * side of the SIV (MAC-then-Enc, Dec-then-Verify) composition, so the SIV
 * scheme had no open row and no forged-record row anywhere on the device.
 * Added here, with new labels:
 *
 *     new label          function measured
 *     "V8-UP open"       aead_bk_v8_up_open, valid record
 *     "V8-UP open"        ... same, one SIV bit flipped: must reject
 *     "UR2-UP open"      aead_bk_v8_urob_up_open, valid record
 *     "UR2-UP open"       ... same, one outer-tag bit flipped: must reject
 *
 * The SIV bad-record cost is not the GCM bad-record cost. SIV is
 * Dec-then-Verify: the whole message is decrypted before the tag is checked,
 * so a forged record costs a full pass.  GCM open stops after the MAC pass.
 * That asymmetry is a property of the composition and is the reason both must
 * be measured rather than one copied across.
 *
 * Every pre-existing label ("V8-UP seal", "UROB2 seal") is untouched.
 */
#include <string.h>

#include "aead_v8.h"
#include "aead_v8_bench.h"
#include "bench.h"

static uint8_t key[AEAD_V8_KEY_LEN];
static uint8_t pt[4096], ct[4096], dec[4096];
static uint8_t siv[AEAD_V8_UP_SIV_LEN];
static uint8_t bad_siv[AEAD_V8_UP_SIV_LEN];
static uint8_t ur_ct[4096], ur_tag[AEAD_V8_UROB_TAG_LEN];
static uint8_t ur_bad[AEAD_V8_UROB_TAG_LEN];
static uint32_t curlen;
static const uint64_t session_id = UINT64_C(0x0102030405060708);
static const uint64_t epoch_id = UINT64_C(7);
static const uint64_t challenge_id = UINT64_C(0x1112131415161718);
static aead_bk_v8_ctx_t ctx;
static volatile int sink;

static void op_seal(void)
{
    sink += aead_bk_v8_up_seal(&ctx, challenge_id, NULL, 0u,
                               pt, curlen, ct, siv);
}

static void op_ur_seal(void)
{
    sink += aead_bk_v8_urob_up_seal(&ctx, challenge_id, NULL, 0u,
                                    pt, curlen, ur_ct, ur_tag);
}

/* open of the SAME composition the seal rows above measure (added) */
static void op_open(void)
{
    sink += aead_bk_v8_up_open(&ctx, challenge_id, NULL, 0u,
                               ct, curlen, siv, dec);
}

static void op_bad(void)
{
    sink += aead_bk_v8_up_open(&ctx, challenge_id, NULL, 0u,
                               ct, curlen, bad_siv, dec);
}

static void op_ur_open(void)
{
    sink += aead_bk_v8_urob_up_open(&ctx, challenge_id, NULL, 0u,
                                    ur_ct, curlen, ur_tag, dec);
}

static void op_ur_bad(void)
{
    sink += aead_bk_v8_urob_up_open(&ctx, challenge_id, NULL, 0u,
                                    ur_ct, curlen, ur_bad, dec);
}

static void fill(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; ++i) buf[i] = (uint8_t)i;
}

static int all_zero(const uint8_t *buf, size_t len)
{
    uint8_t acc = 0u;
    for (size_t i = 0; i < len; ++i) acc |= buf[i];
    return acc == 0u;
}

int main(void)
{
    timing_init();
    timing_start();
    fill(key, sizeof(key));

    if (!aead_bk_v8_precompute(key, &ctx) ||
        !aead_bk_v8_set_epoch(&ctx, session_id, epoch_id)) {
        printk("!! V8 setup FAILED\n");
        return 1;
    }

    printk("\n=== [M33 V8 BK+Deoxys] uplink SIV seal; AD=0; iters=%d ===\n",
           BENCH_ITERS);
    printk("    implicit authenticated prefix=%u B; wire expansion=%u B\n",
           (unsigned)AEAD_V8_PREFIX_LEN, (unsigned)AEAD_V8_UP_SIV_LEN);

    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = (uint32_t)BENCH_SIZES[s];
        fill(pt, curlen);

        if (!aead_bk_v8_up_seal(&ctx, challenge_id, NULL, 0u,
                                pt, curlen, ct, siv) ||
            !aead_bk_v8_up_open(&ctx, challenge_id, NULL, 0u,
                                ct, curlen, siv, dec) ||
            memcmp(dec, pt, curlen) != 0) {
            printk("!! V8-UP self-check FAILED size=%u\n", (unsigned)curlen);
            continue;
        }
        if (!aead_bk_v8_urob_up_seal(&ctx, challenge_id, NULL, 0u,
                                     pt, curlen, ur_ct, ur_tag) ||
            !aead_bk_v8_urob_up_open(&ctx, challenge_id, NULL, 0u,
                                     ur_ct, curlen, ur_tag, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! UROB2-UP self-check FAILED size=%u\n", (unsigned)curlen);

        /* Forged records for the new bad-tag rows: one bit flipped, exactly as
         * device/butterknife/gcm does.  Both must be rejected AND must wipe
         * the plaintext buffer, or the bad-tag timing is meaningless. */
        memcpy(bad_siv, siv, sizeof(bad_siv));
        bad_siv[0] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_bk_v8_up_open(&ctx, challenge_id, NULL, 0u,
                               ct, curlen, bad_siv, dec) ||
            !all_zero(dec, curlen))
            printk("!! V8-UP forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        memcpy(ur_bad, ur_tag, sizeof(ur_bad));
        ur_bad[AEAD_V8_UP_SIV_LEN] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_bk_v8_urob_up_open(&ctx, challenge_id, NULL, 0u,
                                    ur_ct, curlen, ur_bad, dec) ||
            !all_zero(dec, curlen))
            printk("!! UROB2-UP forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        bench_measure("V8-UP seal", curlen, "online valid", op_seal,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UROB2 seal", curlen, "online valid", op_ur_seal,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);

        bench_measure("V8-UP open", curlen, "online valid", op_open,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("V8-UP open", curlen, "online bad siv", op_bad,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UR2-UP open", curlen, "online valid", op_ur_open,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UR2-UP open", curlen, "online bad outer", op_ur_bad,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
    }

    printk("=== done (sink=%d) ===\n", sink);
    return 0;
}
