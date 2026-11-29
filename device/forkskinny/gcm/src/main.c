/* V8 M33 compact-profile downlink receiver benchmark.
 *
 * COMPLETE-COMPOSITION ROWS (added).  Only the OPEN side of this MAC-then-Enc
 * (GCM-shaped) downlink composition is the one measured, so the paper can
 * pair it with a seal from the SIV app -- two different constructions in one
 * table row.  The seal of THIS composition is now measured here:
 *
 *     "FS-DN seal"     aead_fs_v8_down_seal        (GCM-shaped, EtM)
 *     "FS-URDN seal"   aead_fs_v8_urob_down_seal   (three-pass, downlink)
 *
 * Pre-existing labels ("FS-DN open", "FS-UR open") are untouched.
 */
#include <string.h>

#include "aead_fs_v8.h"
#include "aead_fs_v8_bench.h"
#include "bench.h"

#define RECORD UINT64_C(42)

static uint8_t key[AEAD_FS_V8_KEY_LEN];
static uint8_t pt[4096], ct[4096], dec[4096], ur_ct[4096];
static uint8_t tag[AEAD_FS_V8_DOWN_TAG_LEN], bad[AEAD_FS_V8_DOWN_TAG_LEN];
static uint8_t ur_tag[AEAD_FS_V8_UROB_TAG_LEN], ur_bad[AEAD_FS_V8_UROB_TAG_LEN];
/* Separate seal targets: the measured seal must not clobber the record the
 * open benchmarks were validated against. */
static uint8_t seal_ct[4096], seal_tag[AEAD_FS_V8_DOWN_TAG_LEN];
static uint8_t seal_ur_ct[4096], seal_ur_tag[AEAD_FS_V8_UROB_TAG_LEN];
static uint32_t curlen;
static aead_fs_v8_ctx_t ctx, epoch_ctx;
static volatile int sink;

static void op_seal(void)
{ sink += aead_fs_v8_down_seal(&ctx, RECORD, NULL, 0, pt, curlen, seal_ct, seal_tag); }
static void op_ur_seal(void)
{ sink += aead_fs_v8_urob_down_seal(&ctx, RECORD, NULL, 0,
                                    pt, curlen, seal_ur_ct, seal_ur_tag); }
static void op_open(void)
{ sink += aead_fs_v8_down_open(&ctx, RECORD, NULL, 0, ct, curlen, tag, dec); }
static void op_bad(void)
{ sink += aead_fs_v8_down_open(&ctx, RECORD, NULL, 0, ct, curlen, bad, dec); }
static void op_ur_open(void)
{ sink += aead_fs_v8_urob_down_open(&ctx, RECORD, NULL, 0, ur_ct, curlen, ur_tag, dec); }
static void op_ur_bad(void)
{ sink += aead_fs_v8_urob_down_open(&ctx, RECORD, NULL, 0, ur_ct, curlen, ur_bad, dec); }
static void op_epoch(void)
{ sink += aead_fs_v8_set_epoch(&epoch_ctx, UINT64_C(0x0102030405060708), 7); }

static void fill(uint8_t *p, size_t n, uint8_t seed)
{ for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(seed + i); }
static int zero(const uint8_t *p, size_t n)
{ uint8_t x = 0; while (n-- != 0u) x |= *p++; return x == 0u; }

int main(void)
{
    timing_init(); timing_start(); fill(key, sizeof(key), 0x20u);
    if (!aead_fs_v8_precompute(key, &ctx) ||
        !aead_fs_v8_set_epoch(&ctx, UINT64_C(0x0102030405060708), 7) ||
        !aead_fs_v8_precompute(key, &epoch_ctx)) {
        printk("!! FS V8 setup FAILED\n"); return 1;
    }
    printk("\n=== [M33 FS V8] downlink open; AD=0; iters=%d ===\n", BENCH_ITERS);
    printk("    implicit prefix=%u B; wire expansion=%u B\n",
           (unsigned)AEAD_FS_V8_PREFIX_LEN, (unsigned)AEAD_FS_V8_DOWN_TAG_LEN);
    bench_measure("FS epoch", 0, "epoch setup", op_epoch, NULL, NULL);

    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = (uint32_t)BENCH_SIZES[s]; fill(pt, curlen, 1u);
        if (!aead_fs_v8_down_seal(&ctx, RECORD, NULL, 0, pt, curlen, ct, tag) ||
            !aead_fs_v8_down_open(&ctx, RECORD, NULL, 0, ct, curlen, tag, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! FS V8-DN self-check FAILED size=%u\n", (unsigned)curlen);
        memcpy(bad, tag, sizeof(bad)); bad[0] ^= 1u; memset(dec, 0xA5, curlen);
        if (aead_fs_v8_down_open(&ctx, RECORD, NULL, 0, ct, curlen, bad, dec) ||
            !zero(dec, curlen))
            printk("!! FS V8-DN forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        if (!aead_fs_v8_urob_down_seal(&ctx, RECORD, NULL, 0,
                                       pt, curlen, ur_ct, ur_tag) ||
            !aead_fs_v8_urob_down_open(&ctx, RECORD, NULL, 0,
                                       ur_ct, curlen, ur_tag, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! FS UROB self-check FAILED size=%u\n", (unsigned)curlen);
        memcpy(ur_bad, ur_tag, sizeof(ur_bad)); ur_bad[32] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_fs_v8_urob_down_open(&ctx, RECORD, NULL, 0,
                                      ur_ct, curlen, ur_bad, dec) || !zero(dec, curlen))
            printk("!! FS UROB forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        /* The new seal rows must reproduce the reference record exactly and
         * must round-trip through the open path. */
        if (!aead_fs_v8_down_seal(&ctx, RECORD, NULL, 0,
                                  pt, curlen, seal_ct, seal_tag) ||
            memcmp(seal_ct, ct, curlen) != 0 ||
            memcmp(seal_tag, tag, sizeof(seal_tag)) != 0 ||
            !aead_fs_v8_down_open(&ctx, RECORD, NULL, 0,
                                  seal_ct, curlen, seal_tag, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! FS-DN seal self-check FAILED size=%u\n", (unsigned)curlen);
        if (!aead_fs_v8_urob_down_seal(&ctx, RECORD, NULL, 0,
                                       pt, curlen, seal_ur_ct, seal_ur_tag) ||
            !aead_fs_v8_urob_down_open(&ctx, RECORD, NULL, 0,
                                       seal_ur_ct, curlen, seal_ur_tag, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! FS-URDN seal self-check FAILED size=%u\n", (unsigned)curlen);

        bench_measure("FS-DN seal", curlen, "online valid", op_seal,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-URDN seal", curlen, "online valid", op_ur_seal,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);

        bench_measure("FS-DN open", curlen, "online valid", op_open,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-DN open", curlen, "online bad tag", op_bad,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-UR open", curlen, "online valid", op_ur_open,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-UR open", curlen, "online bad outer", op_ur_bad,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
    }
    printk("=== done (sink=%d) ===\n", sink); return 0;
}
