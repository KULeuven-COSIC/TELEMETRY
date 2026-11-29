#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include <inttypes.h>
#include <stdint.h>
#include <string.h>

#include "include/sonics_ref.h"
#include "include/supersonic_fs_star.h"
#include "include/supersonic_bk_star.h"
#include "include/butterknife.h"
#include "supersonic.h"

/* Iteration counts.  Overridable from the build (they were hard-coded at 10 /
 * 100), and raised to match the new server/common/bench.h default of 1000 so
 * that this table's mean and the main table's minimum are computed from the
 * same number of samples.  Override with e.g.
 *   west build ... -- -DCONFIG_COMPILER_OPT="-DBENCH_ITERS=100"
 * BENCH_ITERS must be defined BEFORE bench_dispersion.h, which sizes the
 * static sample store from it. */
#ifndef WARMUP_ITERS
#define WARMUP_ITERS 20
#endif
#ifndef BENCH_ITERS
#define BENCH_ITERS  1000
#endif

/* Per-iteration capture + on-device min/median/mean/IQR/max.  This harness
 * reports the arithmetic MEAN (total/BENCH_ITERS); the main device table in
 * server/common/bench.h reports the MINIMUM.  The two were therefore not
 * comparable.  Including the shared helper below adds, for every benchmark in
 * this file, one BENCHSAMPLES line with all BENCH_ITERS raw cycle counts and
 * one BENCHSTATS line that carries the MINIMUM as well as the median, mean,
 * IQR and max, so the substitution table can be rebuilt on the same footing as
 * the main table.  Every pre-existing printk is left byte-for-byte unchanged
 * and in the same order; the two new lines are appended after each block.
 * Compile with -DBENCH_EMIT_SAMPLES=0 -DBENCH_EMIT_STATS=0 to restore the
 * previous output exactly. */
#include "bench_dispersion.h"

typedef void (*supersonic_fn_t)(const uint8_t key[16],
                                uint8_t out_left[16],
                                uint8_t out_right[16],
                                const uint8_t *message,
                                const uint32_t mlen);

typedef void (*bk_precompute_fn_t)(const uint8_t *, supersonic256_bk_star_ctx_t *);
typedef void (*bk_compute_fn_t)(const supersonic256_bk_star_ctx_t *,
                                uint8_t *, uint8_t *,
                                const uint8_t *, uint32_t);
typedef void (*bk_reset_fn_t)(void);
typedef void (*bk_get_fn_t)(uint32_t *, uint32_t *);

static uint8_t msg_buf[4096];
static const uint8_t bench_key[16] = {
    0x00, 0x01, 0x02, 0x03,
    0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f
};

static volatile uint8_t sink;

static void fill_pattern(uint8_t *buf, uint32_t len)
{
    for (uint32_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)(i & 0xffU);
    }
}

static void bench_supersonic_star_variant(supersonic_fn_t fn, uint32_t mlen,
                                          uint64_t *out_cycles, uint64_t *out_ns)
{
    timing_t start;
    timing_t end;
    uint64_t total_cycles = 0;
    uint64_t total_ns = 0;
    uint8_t out_left[16];
    uint8_t out_right[16];

    fill_pattern(msg_buf, mlen);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        fn(bench_key, out_left, out_right, msg_buf, mlen);
    }

    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        fn(bench_key, out_left, out_right, msg_buf, mlen);
        end = timing_counter_get();

        uint64_t cycles = timing_cycles_get(&start, &end);
        total_cycles += cycles;
        total_ns += timing_cycles_to_ns(cycles);
        bench_dsp_add(cycles);
    }

    sink ^= out_left[0] ^ out_right[0];

    *out_cycles = total_cycles;
    *out_ns     = total_ns;
}

#define TOTAL_ITERS (WARMUP_ITERS + BENCH_ITERS)

/* c1: 1-leg primitive call count (accumulated over TOTAL_ITERS).
 * c2: 2-leg primitive call count (accumulated over TOTAL_ITERS). */
static void print_counters(const char *name1, uint32_t c1,
                           const char *name2, uint32_t c2)
{
    uint32_t l1 = c1 / TOTAL_ITERS;
    uint32_t l2 = c2 / TOTAL_ITERS;
    if (l2 > 0)
        printk("    [calls/op] %s=%" PRIu32 "  %s=%" PRIu32 "\n",
               name1, l1, name2, l2);
    else
        printk("    [calls/op] %s=%" PRIu32 "\n",
               name1, l1);
}

static void print_variant(const char *name, uint32_t mlen,
                          uint64_t total_cycles, uint64_t total_ns,
                          uint32_t oneleg, uint32_t twoleg)
{
    uint32_t legs_per_op = (oneleg + 2u * twoleg) / TOTAL_ITERS;

    printk("  %-26s %6u B : %12" PRIu64 " cycles | %12" PRIu64 " ns  [%u legs/op]\n",
           name, mlen,
           total_cycles / BENCH_ITERS,
           total_ns     / BENCH_ITERS,
           legs_per_op);

    /* The sample window filled by bench_supersonic_star_variant() is still
     * intact: this function is only ever called immediately after it, and it
     * is the caller that knows the variant's name.  Keep that order. */
    bench_dsp_report(name, "one-shot", mlen);
}

static void bench_precompute_compute(uint32_t mlen)
{
    supersonic256_star_ctx_t ctx;
    uint8_t out_left[16], out_right[16];
    timing_t t0, t1;
    uint64_t total_cyc, total_ns;
    uint32_t oneleg, twoleg;

    printk("\n[Precompute vs Compute: %u bytes]\n", mlen);
    fill_pattern(msg_buf, mlen);

    /* precompute phase */
    supersonic_fs_star_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_star_precompute(bench_key, &ctx);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_star_precompute(bench_key, &ctx);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    supersonic_fs256_star_get_counters(&oneleg, &twoleg);
    printk("  precompute (FC(K)->K',mask): %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    printk("    [calls/op] forkskinny_256=%" PRIu32 "\n", twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_star", "precompute", mlen);
    k_msleep(1);

    /* compute phase (K'/mask precomputed outside loop) */
    supersonic_256_star_precompute(bench_key, &ctx);
    supersonic_fs_star_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_star_compute(&ctx, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_star_compute(&ctx, out_left, out_right, msg_buf, mlen);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0];
    supersonic_fs256_star_get_counters(&oneleg, &twoleg);
    printk("  compute auth (N*1leg+1*2leg): %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    printk("    [calls/op] skinny=%" PRIu32 "  forkskinny_256=%" PRIu32 "\n",
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_star", "compute auth", mlen);
    k_msleep(1);

    /* compute verify phase (recompute tag, compare) */
    uint8_t ref_left[16], ref_right[16];
    supersonic_256_star_compute(&ctx, ref_left, ref_right, msg_buf, mlen);

    supersonic_fs_star_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_star_compute(&ctx, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    volatile int match = 1;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_star_compute(&ctx, out_left, out_right, msg_buf, mlen);
        match = ((memcmp(out_left, ref_left, 16) == 0) & (memcmp(out_right, ref_right, 16) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0] ^ (uint8_t)match;
    supersonic_fs256_star_get_counters(&oneleg, &twoleg);
    printk("  compute verify              : %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    printk("    [calls/op] skinny=%" PRIu32 "  forkskinny_256=%" PRIu32 "  verify=%s\n",
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS, match ? "OK" : "FAIL");
    bench_dsp_report("supersonic_256_star", "compute verify", mlen);
}

static void bench_precompute_compute_bk(const char *name, uint32_t mlen,
                                        const char *name_1leg,
                                        const char *name_2leg,
                                        bk_precompute_fn_t precompute,
                                        bk_compute_fn_t compute,
                                        bk_reset_fn_t reset_cnt,
                                        bk_get_fn_t get_cnt)
{
    supersonic256_bk_star_ctx_t ctx;
    uint8_t out_left[16], out_right[16];
    uint8_t ref_left[16], ref_right[16];
    timing_t t0, t1;
    uint64_t total_cyc, total_ns;
    uint32_t oneleg, twoleg;

    printk("  [%s | %u B]\n", name, mlen);
    fill_pattern(msg_buf, mlen);

    /* precompute phase */
    reset_cnt();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        precompute(bench_key, &ctx);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        precompute(bench_key, &ctx);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    get_cnt(&oneleg, &twoleg);
    printk("    precompute (BK(K)->K',mask): %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    printk("      [calls/op] %s=%" PRIu32 "\n", name_2leg, twoleg / TOTAL_ITERS);
    bench_dsp_report(name, "precompute", mlen);
    k_msleep(1);

    /* compute auth phase (K'/mask precomputed outside loop) */
    precompute(bench_key, &ctx);
    reset_cnt();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        compute(&ctx, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        compute(&ctx, out_left, out_right, msg_buf, mlen);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0];
    get_cnt(&oneleg, &twoleg);
    printk("    compute auth (N*1leg+1*BK)  : %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    printk("      [calls/op] %s=%" PRIu32 "  %s=%" PRIu32 "\n",
           name_1leg, oneleg / TOTAL_ITERS, name_2leg, twoleg / TOTAL_ITERS);
    bench_dsp_report(name, "compute auth", mlen);
    k_msleep(1);

    /* compute verify phase */
    compute(&ctx, ref_left, ref_right, msg_buf, mlen);
    reset_cnt();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        compute(&ctx, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    volatile int match = 1;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        compute(&ctx, out_left, out_right, msg_buf, mlen);
        match = ((memcmp(out_left,  ref_left,  16) == 0) &
                 (memcmp(out_right, ref_right, 16) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0] ^ (uint8_t)match;
    get_cnt(&oneleg, &twoleg);
    printk("    compute verify               : %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    printk("      [calls/op] %s=%" PRIu32 "  %s=%" PRIu32 "  verify=%s\n",
           name_1leg, oneleg / TOTAL_ITERS, name_2leg, twoleg / TOTAL_ITERS,
           match ? "OK" : "FAIL");
    bench_dsp_report(name, "compute verify", mlen);
}

static void bench_precompute_compare_fs(uint32_t mlen)
{
    supersonic256_ctx_t      ctx_s;
    supersonic256_star_ctx_t ctx_star;
    uint8_t out_left[16], out_right[16];
    uint8_t ref_left[16], ref_right[16];
    timing_t t0, t1;
    uint64_t total_cyc, total_ns;
    uint32_t oneleg, twoleg;
    volatile int match;

    fill_pattern(msg_buf, mlen);
    printk("  [forkskinny | %u B]\n", mlen);

    /* supersonic_256_fs */
    printk("    supersonic_256_fs:\n");

    forkskinny_counters_reset();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_fs_precompute(bench_key, &ctx_s);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_fs_precompute(bench_key, &ctx_s);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    printk("      precompute:    %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] forkskinny_256=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           g_fs128_256_2leg_calls / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_fs", "precompute", mlen);
    k_msleep(1);

    supersonic_256_fs_precompute(bench_key, &ctx_s);
    forkskinny_counters_reset();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_fs_compute(&ctx_s, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_fs_compute(&ctx_s, out_left, out_right, msg_buf, mlen);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0];
    printk("      compute auth:  %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] forkskinny_256_1leg=%" PRIu32 "  forkskinny_256_2leg=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           g_fs128_256_1leg_calls / TOTAL_ITERS, g_fs128_256_2leg_calls / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_fs", "compute auth", mlen);
    k_msleep(1);

    supersonic_256_fs_compute(&ctx_s, ref_left, ref_right, msg_buf, mlen);
    forkskinny_counters_reset();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_fs_compute(&ctx_s, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0; match = 1;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_fs_compute(&ctx_s, out_left, out_right, msg_buf, mlen);
        match = ((memcmp(out_left, ref_left, 16) == 0) & (memcmp(out_right, ref_right, 16) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0] ^ (uint8_t)match;
    printk("      compute verify: %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] forkskinny_256_1leg=%" PRIu32 "  forkskinny_256_2leg=%" PRIu32
           "  verify=%s\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           g_fs128_256_1leg_calls / TOTAL_ITERS, g_fs128_256_2leg_calls / TOTAL_ITERS,
           match ? "OK" : "FAIL");
    bench_dsp_report("supersonic_256_fs", "compute verify", mlen);
    k_msleep(1);

    /* supersonic_256_star */
    printk("    supersonic_256_star:\n");

    supersonic_fs_star_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_star_precompute(bench_key, &ctx_star);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_star_precompute(bench_key, &ctx_star);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    supersonic_fs256_star_get_counters(&oneleg, &twoleg);
    printk("      precompute:    %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] forkskinny_256=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_star", "precompute (cmp)", mlen);
    k_msleep(1);

    supersonic_256_star_precompute(bench_key, &ctx_star);
    supersonic_fs_star_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_star_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_star_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0];
    supersonic_fs256_star_get_counters(&oneleg, &twoleg);
    printk("      compute auth:  %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] skinny=%" PRIu32 "  forkskinny_256=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_star", "compute auth (cmp)", mlen);
    k_msleep(1);

    supersonic_256_star_compute(&ctx_star, ref_left, ref_right, msg_buf, mlen);
    supersonic_fs_star_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_star_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0; match = 1;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_star_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
        match = ((memcmp(out_left, ref_left, 16) == 0) & (memcmp(out_right, ref_right, 16) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0] ^ (uint8_t)match;
    supersonic_fs256_star_get_counters(&oneleg, &twoleg);
    printk("      compute verify: %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] skinny=%" PRIu32 "  forkskinny_256=%" PRIu32 "  verify=%s\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS, match ? "OK" : "FAIL");
    bench_dsp_report("supersonic_256_star", "compute verify (cmp)", mlen);
}

static void bench_precompute_compare_bk(uint32_t mlen)
{
    supersonic256_ctx_t          ctx_s;
    supersonic256_bk_star_ctx_t  ctx_star;
    uint8_t out_left[16], out_right[16];
    uint8_t ref_left[16], ref_right[16];
    timing_t t0, t1;
    uint64_t total_cyc, total_ns;
    uint32_t oneleg, twoleg;
    volatile int match;

    fill_pattern(msg_buf, mlen);
    printk("  [butterknife | %u B]\n", mlen);

    /* supersonic_256_bk */
    printk("    supersonic_256_bk:\n");

    supersonic_bk_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_precompute(bench_key, &ctx_s);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_precompute(bench_key, &ctx_s);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    supersonic_bk_get_counters(&oneleg, &twoleg);
    printk("      precompute:    %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] butterknife=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_bk", "precompute", mlen);
    k_msleep(1);

    supersonic_256_bk_precompute(bench_key, &ctx_s);
    supersonic_bk_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_compute(&ctx_s, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_compute(&ctx_s, out_left, out_right, msg_buf, mlen);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0];
    supersonic_bk_get_counters(&oneleg, &twoleg);
    printk("      compute auth:  %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] butterknife_1leg=%" PRIu32 "  butterknife_2leg=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_bk", "compute auth", mlen);
    k_msleep(1);

    supersonic_256_bk_compute(&ctx_s, ref_left, ref_right, msg_buf, mlen);
    supersonic_bk_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_compute(&ctx_s, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0; match = 1;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_compute(&ctx_s, out_left, out_right, msg_buf, mlen);
        match = ((memcmp(out_left, ref_left, 16) == 0) & (memcmp(out_right, ref_right, 16) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0] ^ (uint8_t)match;
    supersonic_bk_get_counters(&oneleg, &twoleg);
    printk("      compute verify: %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] butterknife_1leg=%" PRIu32 "  butterknife_2leg=%" PRIu32
           "  verify=%s\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS, match ? "OK" : "FAIL");
    bench_dsp_report("supersonic_256_bk", "compute verify", mlen);
    k_msleep(1);

    /* supersonic_256_bk_deoxys */
    printk("    supersonic_256_bk_deoxys:\n");

    supersonic_bk_deoxys_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_deoxys_precompute(bench_key, &ctx_star);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_deoxys_precompute(bench_key, &ctx_star);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    supersonic_bk_deoxys_get_counters(&oneleg, &twoleg);
    printk("      precompute:    %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] butterknife=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_bk_deoxys", "precompute", mlen);
    k_msleep(1);

    supersonic_256_bk_deoxys_precompute(bench_key, &ctx_star);
    supersonic_bk_deoxys_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_deoxys_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_deoxys_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0];
    supersonic_bk_deoxys_get_counters(&oneleg, &twoleg);
    printk("      compute auth:  %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] deoxysBC=%" PRIu32 "  butterknife=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_bk_deoxys", "compute auth", mlen);
    k_msleep(1);

    supersonic_256_bk_deoxys_compute(&ctx_star, ref_left, ref_right, msg_buf, mlen);
    supersonic_bk_deoxys_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_deoxys_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0; match = 1;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_deoxys_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
        match = ((memcmp(out_left, ref_left, 16) == 0) & (memcmp(out_right, ref_right, 16) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0] ^ (uint8_t)match;
    supersonic_bk_deoxys_get_counters(&oneleg, &twoleg);
    printk("      compute verify: %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] deoxysBC=%" PRIu32 "  butterknife=%" PRIu32 "  verify=%s\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS, match ? "OK" : "FAIL");
    bench_dsp_report("supersonic_256_bk_deoxys", "compute verify", mlen);
    k_msleep(1);

    /* supersonic_256_bk_skinny */
    printk("    supersonic_256_bk_skinny:\n");

    supersonic_bk_skinny_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_skinny_precompute(bench_key, &ctx_star);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_skinny_precompute(bench_key, &ctx_star);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    supersonic_bk_skinny_get_counters(&oneleg, &twoleg);
    printk("      precompute:    %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] butterknife=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_bk_skinny", "precompute", mlen);
    k_msleep(1);

    supersonic_256_bk_skinny_precompute(bench_key, &ctx_star);
    supersonic_bk_skinny_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_skinny_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_skinny_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0];
    supersonic_bk_skinny_get_counters(&oneleg, &twoleg);
    printk("      compute auth:  %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] skinny=%" PRIu32 "  butterknife=%" PRIu32 "\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS);
    bench_dsp_report("supersonic_256_bk_skinny", "compute auth", mlen);
    k_msleep(1);

    supersonic_256_bk_skinny_compute(&ctx_star, ref_left, ref_right, msg_buf, mlen);
    supersonic_bk_skinny_reset_counters();
    for (int i = 0; i < WARMUP_ITERS; ++i)
        supersonic_256_bk_skinny_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
    total_cyc = total_ns = 0; match = 1;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        t0 = timing_counter_get();
        supersonic_256_bk_skinny_compute(&ctx_star, out_left, out_right, msg_buf, mlen);
        match = ((memcmp(out_left, ref_left, 16) == 0) & (memcmp(out_right, ref_right, 16) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c; total_ns += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    sink ^= out_left[0] ^ out_right[0] ^ (uint8_t)match;
    supersonic_bk_skinny_get_counters(&oneleg, &twoleg);
    printk("      compute verify: %12" PRIu64 " cycles | %12" PRIu64 " ns"
           "  [calls/op] skinny=%" PRIu32 "  butterknife=%" PRIu32 "  verify=%s\n",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS,
           oneleg / TOTAL_ITERS, twoleg / TOTAL_ITERS, match ? "OK" : "FAIL");
    bench_dsp_report("supersonic_256_bk_skinny", "compute verify", mlen);
}

static void bench_size(uint32_t mlen)
{
    uint32_t oneleg, twoleg;
    uint64_t cyc, ns;

    printk("\n[Message size: %u bytes]\n", mlen);

    supersonic_fs_star_reset_counters();
    bench_supersonic_star_variant(supersonic_256_star, mlen, &cyc, &ns);
    supersonic_fs256_star_get_counters(&oneleg, &twoleg);
    print_variant("supersonic_256_forkskinny", mlen, cyc, ns, oneleg, twoleg);
    print_counters("skinny", oneleg, "forkskinny_256", twoleg);

    supersonic_fs_star_reset_counters();
    bench_supersonic_star_variant(supersonic_384_star, mlen, &cyc, &ns);
    supersonic_fs384_star_get_counters(&oneleg, &twoleg);
    print_variant("supersonic_384_forkskinny", mlen, cyc, ns, oneleg, twoleg);
    print_counters("forkskinny_384_enc", oneleg, "forkskinny_384_fork", twoleg);

    supersonic_bk_deoxys_reset_counters();
    bench_supersonic_star_variant(supersonic_256_butterknife_deoxys, mlen, &cyc, &ns);
    supersonic_bk_deoxys_get_counters(&oneleg, &twoleg);
    print_variant("supersonic_256_bk_deoxys", mlen, cyc, ns, oneleg, twoleg);
    print_counters("deoxysBC", oneleg, "butterknife", twoleg);

    supersonic_bk_deoxys_opt_reset_counters();
    bench_supersonic_star_variant(supersonic_256_butterknife_deoxys_opt, mlen, &cyc, &ns);
    supersonic_bk_deoxys_opt_get_counters(&oneleg, &twoleg);
    print_variant("supersonic_256_bk_deoxys_opt", mlen, cyc, ns, oneleg, twoleg);
    print_counters("deoxysBC_opt", oneleg, "butterknife", twoleg);

    supersonic_bk_skinny_reset_counters();
    bench_supersonic_star_variant(supersonic_256_butterknife_skinny, mlen, &cyc, &ns);
    supersonic_bk_skinny_get_counters(&oneleg, &twoleg);
    print_variant("supersonic_256_bk_skinny", mlen, cyc, ns, oneleg, twoleg);
    print_counters("skinny", oneleg, "butterknife", twoleg);
}

/*
 * Verify helpers
 */

static void print_hex(const char *label, const uint8_t *buf, uint8_t len)
{
    printk("  %-22s: ", label);
    for (uint8_t i = 0; i < len; i++)
        printk("%02x ", buf[i]);
    printk("\n");
}

/* Verify + averaged timing for 16-byte-output variants. */
static void bench_verify_16(const char *name, supersonic_fn_t fn, uint32_t mlen)
{
    uint8_t ref_L[16], ref_R[16];
    uint8_t chk_L[16], chk_R[16];
    timing_t t0, t1;
    uint64_t total_cyc, total_ns;
    int ok;

    fill_pattern(msg_buf, mlen);
    fn(bench_key, ref_L, ref_R, msg_buf, mlen);

    printk("\n=== Verify: %-30s [%u B] ===\n", name, mlen);
    print_hex("tag_L", ref_L, 16);
    print_hex("tag_R", ref_R, 16);

    /* Same message, must match. */
    for (int i = 0; i < WARMUP_ITERS; i++) {
        fn(bench_key, chk_L, chk_R, msg_buf, mlen);
        sink ^= (memcmp(chk_L, ref_L, 16) == 0) ? 1u : 0u;
    }
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; i++) {
        t0 = timing_counter_get();
        fn(bench_key, chk_L, chk_R, msg_buf, mlen);
        ok = ((memcmp(chk_L, ref_L, 16) == 0) & (memcmp(chk_R, ref_R, 16) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    printk("  verify(same msg):    [%s] %-20s  %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           ok ? "PASS" : "FAIL",
           ok ? "MATCH" : "MISMATCH (wrong!)",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    bench_dsp_report(name, "verify same msg", mlen);

    /* Tampered message, must not match. */
    msg_buf[mlen / 2] ^= 0x01;
    for (int i = 0; i < WARMUP_ITERS; i++) {
        fn(bench_key, chk_L, chk_R, msg_buf, mlen);
        sink ^= (memcmp(chk_L, ref_L, 16) != 0) ? 1u : 0u;
    }
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; i++) {
        t0 = timing_counter_get();
        fn(bench_key, chk_L, chk_R, msg_buf, mlen);
        ok = ((memcmp(chk_L, ref_L, 16) != 0) | (memcmp(chk_R, ref_R, 16) != 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    printk("  verify(tampered):    [%s] %-20s  %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           ok ? "PASS" : "FAIL",
           ok ? "MISMATCH (correct)" : "MATCH (wrong!)",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    bench_dsp_report(name, "verify tampered", mlen);
    msg_buf[mlen / 2] ^= 0x01;  /* restore */

    sink ^= chk_L[0] ^ chk_R[0];
}

/* Verify + averaged timing for supersonic_192_star (8-byte outputs). */
static void bench_verify_192(uint32_t mlen)
{
    uint8_t ref_L[8], ref_R[8];
    uint8_t chk_L[8], chk_R[8];
    timing_t t0, t1;
    uint64_t total_cyc, total_ns;
    int ok;

    fill_pattern(msg_buf, mlen);
    supersonic_192_star(bench_key, ref_L, ref_R, msg_buf, mlen);

    printk("\n=== Verify: %-30s [%u B] ===\n", "supersonic_192_star", mlen);
    print_hex("tag_L", ref_L, 8);
    print_hex("tag_R", ref_R, 8);

    /* Same message, must match. */
    for (int i = 0; i < WARMUP_ITERS; i++) {
        supersonic_192_star(bench_key, chk_L, chk_R, msg_buf, mlen);
        sink ^= (memcmp(chk_L, ref_L, 8) == 0) ? 1u : 0u;
    }
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; i++) {
        t0 = timing_counter_get();
        supersonic_192_star(bench_key, chk_L, chk_R, msg_buf, mlen);
        ok = ((memcmp(chk_L, ref_L, 8) == 0) & (memcmp(chk_R, ref_R, 8) == 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    printk("  verify(same msg):    [%s] %-20s  %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           ok ? "PASS" : "FAIL",
           ok ? "MATCH" : "MISMATCH (wrong!)",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    bench_dsp_report("supersonic_192_star", "verify same msg", mlen);

    /* Tampered message, must not match. */
    msg_buf[mlen / 2] ^= 0x01;
    for (int i = 0; i < WARMUP_ITERS; i++) {
        supersonic_192_star(bench_key, chk_L, chk_R, msg_buf, mlen);
        sink ^= (memcmp(chk_L, ref_L, 8) != 0) ? 1u : 0u;
    }
    total_cyc = total_ns = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; i++) {
        t0 = timing_counter_get();
        supersonic_192_star(bench_key, chk_L, chk_R, msg_buf, mlen);
        ok = ((memcmp(chk_L, ref_L, 8) != 0) | (memcmp(chk_R, ref_R, 8) != 0));
        t1 = timing_counter_get();
        uint64_t c = timing_cycles_get(&t0, &t1);
        total_cyc += c;
        total_ns  += timing_cycles_to_ns(c);
        bench_dsp_add(c);
    }
    printk("  verify(tampered):    [%s] %-20s  %12" PRIu64 " cycles | %12" PRIu64 " ns\n",
           ok ? "PASS" : "FAIL",
           ok ? "MISMATCH (correct)" : "MATCH (wrong!)",
           total_cyc / BENCH_ITERS, total_ns / BENCH_ITERS);
    bench_dsp_report("supersonic_192_star", "verify tampered", mlen);
    msg_buf[mlen / 2] ^= 0x01;  /* restore */

    sink ^= chk_L[0] ^ chk_R[0];
}

static void verify_size(uint32_t mlen)
{
    printk("\n--- Verify [%u bytes] ---", mlen);

    bench_verify_16("supersonic_256_forkskinny",    supersonic_256_star,                   mlen);
    bench_verify_16("supersonic_384_forkskinny",    supersonic_384_star,                   mlen);
    bench_verify_192(mlen);
    bench_verify_16("supersonic_256_bk_deoxys",     supersonic_256_butterknife_deoxys,     mlen);
    bench_verify_16("supersonic_256_bk_deoxys_opt", supersonic_256_butterknife_deoxys_opt, mlen);
    bench_verify_16("supersonic_256_bk_skinny",     supersonic_256_butterknife_skinny,     mlen);
}

int main(void)
{
    timing_init();
    timing_start();

    printk("\n=== Supersonic Star Benchmark (Deoxys / Butterknife / Skinny) ===\n");
    printk("iters=%d, warmup=%d\n", BENCH_ITERS, WARMUP_ITERS);
    printk("format: <variant> <size> : <avg cycles> | <avg ns>  [legs/op]\n");
    printk("dispersion: every benchmark also emits BENCHSAMPLES (all %d raw\n",
           BENCH_ITERS);
    printk("            per-iteration cycle counts) and BENCHSTATS\n");
    printk("            (min/q1/median/q3/iqr/max/mean).  The MINIMUM, needed to\n");
    printk("            compare this table with the min-based device table, is the\n");
    printk("            min= field of BENCHSTATS.  Parse with tools/bench_dispersion.py.\n");

    bench_size(8);
    bench_size(100);
    bench_size(4096);

    printk("\n\n=== Precompute vs Compute (supersonic_256_star forkskinny) ===\n");
    bench_precompute_compute(8);
    bench_precompute_compute(100);
    bench_precompute_compute(4096);

    printk("\n\n=== Precompute vs Compute (supersonic_256_star butterknife) ===\n");
    for (uint32_t sz = 0; sz < 3; ++sz) {
        uint32_t mlen = (sz == 0) ? 8 : (sz == 1) ? 100 : 4096;
        printk("\n[Message size: %u bytes]\n", mlen);
        supersonic_bk_deoxys_reset_counters();
        bench_precompute_compute_bk("bk_deoxys", mlen,
            "deoxysBC", "butterknife",
            supersonic_256_bk_deoxys_precompute,
            supersonic_256_bk_deoxys_compute,
            supersonic_bk_deoxys_reset_counters,
            supersonic_bk_deoxys_get_counters);
        supersonic_bk_deoxys_opt_reset_counters();
        bench_precompute_compute_bk("bk_deoxys_opt", mlen,
            "deoxysBC_opt", "butterknife",
            supersonic_256_bk_deoxys_opt_precompute,
            supersonic_256_bk_deoxys_opt_compute,
            supersonic_bk_deoxys_opt_reset_counters,
            supersonic_bk_deoxys_opt_get_counters);
        supersonic_bk_skinny_reset_counters();
        bench_precompute_compute_bk("bk_skinny", mlen,
            "skinny", "butterknife",
            supersonic_256_bk_skinny_precompute,
            supersonic_256_bk_skinny_compute,
            supersonic_bk_skinny_reset_counters,
            supersonic_bk_skinny_get_counters);
    }

    printk("\n\n=== Precompute Comparison (supersonic_256 vs supersonic_256_star) ===\n");
    for (uint32_t sz = 0; sz < 3; ++sz) {
        uint32_t mlen = (sz == 0) ? 8 : (sz == 1) ? 100 : 4096;
        printk("\n[Message size: %u bytes]\n", mlen);
        bench_precompute_compare_fs(mlen);
        bench_precompute_compare_bk(mlen);
    }

    printk("\n\n=== Supersonic Star Verification ===\n");
    printk("format: tag hex | verify result | avg cycles/ns (%d iters, %d warmup)\n",
           BENCH_ITERS, WARMUP_ITERS);

    verify_size(8);
    verify_size(100);
    verify_size(4096);

    printk("\nBenchmark done (sink=%u).\n", sink);
    return 0;
}
