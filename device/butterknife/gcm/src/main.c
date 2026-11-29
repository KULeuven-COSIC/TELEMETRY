/* V8 nRF5340DK downlink-receiver benchmark: BK + Deoxys profile.
 *
 * COMPLETE-COMPOSITION ROWS (added).  This app used to measure only the OPEN
 * side of the MAC-then-Enc (GCM-shaped) downlink composition.  The paper's
 * device table then had to take its "Enc" number from the OTHER app
 * (device/butterknife/siv, the SIV composition) and its "Dec" number from
 * here, i.e. from two different constructions in one table row.
 *
 * The seal of THIS composition is now measured here, so one row of the table
 * can be Enc and Dec of ONE scheme:
 *
 *     new label          function measured
 *     "V8-DN seal"       aead_bk_v8_down_seal   (GCM-shaped, EtM)
 *     "UR2-DN seal"      aead_bk_v8_urob_down_seal (three-pass, downlink)
 *
 * Every pre-existing label ("V8-DN open", "UROB2 open") and its output format
 * are untouched, so logs captured before this change still parse.
 */
#include <string.h>

#include "aead_v8.h"
#include "aead_v8_bench.h"
#include "bench.h"

static uint8_t key[AEAD_V8_KEY_LEN];
static uint8_t pt[4096], ct[4096], dec[4096];
static uint8_t tag[AEAD_V8_DOWN_TAG_LEN], badtag[AEAD_V8_DOWN_TAG_LEN];
static uint8_t ur_ct[4096], ur_tag[AEAD_V8_UROB_TAG_LEN];
static uint8_t ur_bad[AEAD_V8_UROB_TAG_LEN];
/* Separate seal targets so the measured seal cannot overwrite the ct/tag the
 * open benchmarks were validated against. */
static uint8_t seal_ct[4096], seal_tag[AEAD_V8_DOWN_TAG_LEN];
static uint8_t seal_ur_ct[4096], seal_ur_tag[AEAD_V8_UROB_TAG_LEN];
static uint32_t curlen;
static const uint64_t session_id = UINT64_C(0x0102030405060708);
static const uint64_t epoch_id = UINT64_C(7);
static const uint64_t record_id = UINT64_C(42);
static aead_bk_v8_ctx_t ctx, epoch_ctx;
static volatile int sink;

/* seal of the SAME composition the open rows below measure (added) */
static void op_seal(void)
{
    sink += aead_bk_v8_down_seal(&ctx, record_id, NULL, 0u,
                                 pt, curlen, seal_ct, seal_tag);
}

static void op_ur_seal(void)
{
    sink += aead_bk_v8_urob_down_seal(&ctx, record_id, NULL, 0u,
                                      pt, curlen, seal_ur_ct, seal_ur_tag);
}

static void op_open(void)
{
    sink += aead_bk_v8_down_open(&ctx, record_id, NULL, 0u,
                                 ct, curlen, tag, dec);
}

static void op_bad(void)
{
    sink += aead_bk_v8_down_open(&ctx, record_id, NULL, 0u,
                                 ct, curlen, badtag, dec);
}

static void op_ur_open(void)
{
    sink += aead_bk_v8_urob_down_open(&ctx, record_id, NULL, 0u,
                                      ur_ct, curlen, ur_tag, dec);
}

static void op_ur_bad(void)
{
    sink += aead_bk_v8_urob_down_open(&ctx, record_id, NULL, 0u,
                                      ur_ct, curlen, ur_bad, dec);
}

static void op_epoch_setup(void)
{
    sink += aead_bk_v8_set_epoch(&epoch_ctx, session_id, epoch_id);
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
        !aead_bk_v8_set_epoch(&ctx, session_id, epoch_id) ||
        !aead_bk_v8_precompute(key, &epoch_ctx)) {
        printk("!! V8 setup FAILED\n");
        return 1;
    }

    printk("\n=== [M33 V8 BK+Deoxys] downlink open; AD=0; iters=%d ===\n",
           BENCH_ITERS);
    printk("    implicit authenticated prefix=%u B; wire expansion=%u B\n",
           (unsigned)AEAD_V8_PREFIX_LEN, (unsigned)AEAD_V8_DOWN_TAG_LEN);
    bench_measure("V8 epoch", 0u, "epoch setup", op_epoch_setup, NULL, NULL);

    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = (uint32_t)BENCH_SIZES[s];
        fill(pt, curlen);

        if (!aead_bk_v8_down_seal(&ctx, record_id, NULL, 0u,
                                  pt, curlen, ct, tag) ||
            !aead_bk_v8_down_open(&ctx, record_id, NULL, 0u,
                                  ct, curlen, tag, dec) ||
            memcmp(dec, pt, curlen) != 0) {
            printk("!! V8-DN self-check FAILED size=%u\n", (unsigned)curlen);
            continue;
        }

        memcpy(badtag, tag, sizeof(badtag));
        badtag[0] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_bk_v8_down_open(&ctx, record_id, NULL, 0u,
                                 ct, curlen, badtag, dec) ||
            !all_zero(dec, curlen))
            printk("!! V8-DN forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        if (!aead_bk_v8_urob_down_seal(&ctx, record_id, NULL, 0u,
                                       pt, curlen, ur_ct, ur_tag) ||
            !aead_bk_v8_urob_down_open(&ctx, record_id, NULL, 0u,
                                       ur_ct, curlen, ur_tag, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! UROB2 self-check FAILED size=%u\n", (unsigned)curlen);
        memcpy(ur_bad, ur_tag, sizeof(ur_bad));
        ur_bad[AEAD_V8_UP_SIV_LEN] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_bk_v8_urob_down_open(&ctx, record_id, NULL, 0u,
                                      ur_ct, curlen, ur_bad, dec) ||
            !all_zero(dec, curlen))
            printk("!! UROB2 forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        /* The new seal rows must produce records the open path accepts, and
         * must agree byte-for-byte with the reference seal above. */
        if (!aead_bk_v8_down_seal(&ctx, record_id, NULL, 0u,
                                  pt, curlen, seal_ct, seal_tag) ||
            memcmp(seal_ct, ct, curlen) != 0 ||
            memcmp(seal_tag, tag, sizeof(seal_tag)) != 0 ||
            !aead_bk_v8_down_open(&ctx, record_id, NULL, 0u,
                                  seal_ct, curlen, seal_tag, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! V8-DN seal self-check FAILED size=%u\n", (unsigned)curlen);
        if (!aead_bk_v8_urob_down_seal(&ctx, record_id, NULL, 0u,
                                       pt, curlen, seal_ur_ct, seal_ur_tag) ||
            !aead_bk_v8_urob_down_open(&ctx, record_id, NULL, 0u,
                                       seal_ur_ct, curlen, seal_ur_tag, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! UR2-DN seal self-check FAILED size=%u\n", (unsigned)curlen);

        /* Seal first: new rows, and they must complete the composition whose
         * open rows follow.  Cross-checked against the open path above. */
        bench_measure("V8-DN seal", curlen, "online valid", op_seal,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UR2-DN seal", curlen, "online valid", op_ur_seal,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);

        bench_measure("V8-DN open", curlen, "online valid", op_open,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("V8-DN open", curlen, "online bad tag", op_bad,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UROB2 open", curlen, "online valid", op_ur_open,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UROB2 open", curlen, "online bad outer", op_ur_bad,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
    }

    printk("=== done (sink=%d) ===\n", sink);
    return 0;
}
