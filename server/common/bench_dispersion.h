/*
 * bench_dispersion.h - per-iteration sample capture + on-device dispersion
 *                      summary, shared by BOTH benchmark harnesses.
 *
 * Purpose.
 * Both harnesses used to collapse BENCH_ITERS timed runs into ONE number:
 *   - server/common/bench.h            reports the MINIMUM  (device main table)
 *   - supersonic-star/src/main.c       reports the MEAN     (substitution table)
 * A single number cannot be checked, cannot carry an error bar, and hides
 * interrupt contamination.  This header adds, per benchmark:
 *
 *   1. one machine-parsable line with the FULL per-iteration record
 *      (guarded by BENCH_EMIT_SAMPLES, default on), and
 *   2. one line with min / lower quartile / median / upper quartile / IQR /
 *      max / mean computed ON THE DEVICE (guarded by BENCH_EMIT_STATS,
 *      default on), so the summary survives even if the console truncates the
 *      raw line.
 *
 * The pre-existing human-readable line of each harness is NOT touched, so any
 * existing log scraper keeps working.
 *
 * THREE THINGS THAT NEEDED CARE ON A ZEPHYR TARGET
 * (a) STACK, AND SAMPLE WIDTH.  The store is a STATIC (.bss) buffer, declared
 *     once per translation unit, never a stack array: several of these apps run
 *     with CONFIG_MAIN_STACK_SIZE=4096 (see supersonic-star/prj.conf) and the
 *     benchmark functions already hold multi-hundred-byte contexts.  It costs
 *     RAM, not stack.  Consequence: it is NOT re-entrant.  Never call the
 *     report from an ISR and never nest two measurements.  Both harnesses are
 *     single-threaded from main().
 *
 *     Samples are stored as uint32_t, not uint64_t.  At the raised default of
 *     BENCH_ITERS=1000 that is 4000 bytes per translation unit instead of
 *     8000.  This is exact, not a compromise:
 *       - the Cortex-M33 timing back-end is the 32-bit DWT CYCCNT, so a single
 *         sample cannot carry more than 32 bits of information anyway;
 *       - 2^32 cycles at 64 MHz is 67 seconds, and the largest op measured
 *         here (4096 bytes) is milliseconds, so there are ~4 orders of
 *         magnitude of headroom;
 *       - the running SUM stays uint64_t, so the mean is exact regardless;
 *       - and any sample that does exceed UINT32_MAX (only reachable on the
 *         host, if the OS deschedules an iteration for over a second) is
 *         clamped, counted in bench_dsp_clipped, and reported as
 *         "BENCHWARN ... clipped=" so it can never be mistaken for a real
 *         order statistic.
 *     Set BENCH_DSP_SAMPLE_64=1 to store 64-bit samples instead (8 bytes per
 *     sample) if a future target ever needs it.
 *
 * (b) printk AND 64-BIT VALUES.  Zephyr's printk is a reduced formatter and
 *     its 64-bit support depends on CONFIG_* choices that differ per board and
 *     per SDK version.  To remove that variable entirely, every 64-bit number
 *     below is converted to ASCII by bench_dsp_u64() in this file and printed
 *     with plain "%s".  No %llu, no PRIu64, no floating point (printk float
 *     support is off by default, and the M33 must not be asked for doubles in
 *     a benchmark).  All statistics are therefore INTEGER statistics; the
 *     exact rounding rules are stated below and are mirrored bit-for-bit by
 *     tools/bench_dispersion.py.
 *
 * (c) CONSOLE THROUGHPUT.  This is the one real cost of raising BENCH_ITERS.
 *     A sample is 4-7 decimal digits plus a comma, so:
 *        n=100   ->  ~600-900 characters per benchmark   (~60-80 ms at 115200)
 *        n=1000  ->  ~6000-9000 characters per benchmark (~0.6-0.8 s)
 *     A full supersonic-star run is ~130 benchmarks, so at the new n=1000
 *     default the raw-sample lines alone are of the order of 1 MB and 90 s of
 *     serial time, on top of 10x more measured work.  That is the price of a
 *     quotable median and IQR; budget a few minutes per target, not seconds.
 *     It is loss-free: none of these apps enable CONFIG_LOG, so printk goes
 *     out through the blocking polled console driver.  If you switch a build
 *     to deferred logging, or to the RTT console with a small up-buffer (see
 *     device/butterknife/gcm/prj.conf), output CAN be dropped - in that case raise the
 *     buffer, or build with -DBENCH_EMIT_SAMPLES=0 and rely on the stats line,
 *     which is one short line and is computed on the device.  The samples are
 *     emitted in ~192-byte chunks rather than one printk per value, to keep
 *     the per-call overhead down.
 *
 * STATISTIC DEFINITIONS (integer, deliberately simple, reproducible)
 * With n samples sorted ascending as s[0..n-1]:
 *   min    = s[0]
 *   max    = s[n-1]
 *   median = n odd  ? s[n/2]
 *                   : (s[n/2 - 1] + s[n/2]) / 2      (integer, truncated)
 *   q1     = s[n/4]                                  (n=100 -> s[25])
 *   q3     = s[(3*n)/4]                              (n=100 -> s[75])
 *   iqr    = q3 - q1
 *   mean   = (sum of all samples) / n                (integer, truncated)
 *   gap    = mean - min
 *   gap_pct100 = ((mean - min) * 10000) / min        (percent x 100, e.g.
 *                                                     213 means 2.13 %)
 * The nanosecond fields are produced by the platform's own
 * timing_cycles_to_ns() applied to each order statistic, so they agree with
 * the ns figure the harness already prints.
 *
 * OUTPUT FORMAT (both lines are one physical line each)
 *   BENCHSAMPLES v=1 label="<label>" mode="<mode>" size=<bytes> n=<count>
 *                unit=cycles data=<c0>,<c1>,...,<c(n-1)>
 *   BENCHSTATS   v=1 label="<label>" mode="<mode>" size=<bytes> n=<count>
 *                min=.. q1=.. median=.. q3=.. iqr=.. max=.. mean=.. gap=..
 *                gap_pct100=.. min_ns=.. median_ns=.. mean_ns=.. max_ns=..
 * "data=" is always the LAST field of the samples line, so a truncated line is
 * detectable (fewer values than n=) and still parsable up to the cut.
 */
#ifndef BENCH_DISPERSION_H
#define BENCH_DISPERSION_H

#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>
#include <stdint.h>
#include <stddef.h>

/* Raw per-iteration line.  Default ON.  Set to 0 to keep only the summary. */
#ifndef BENCH_EMIT_SAMPLES
#define BENCH_EMIT_SAMPLES 1
#endif

/* On-device min/median/mean/IQR/max line.  Default ON. */
#ifndef BENCH_EMIT_STATS
#define BENCH_EMIT_STATS 1
#endif

/* Capacity of the static sample store.  Follows BENCH_ITERS when the
 * including harness has already defined it, so raising BENCH_ITERS can never
 * overflow the store (server/common/bench.h also static-asserts the relation).
 * The fallback matches bench.h's own default. */
#ifndef BENCH_DSP_MAX
#  ifdef BENCH_ITERS
#    define BENCH_DSP_MAX BENCH_ITERS
#  else
#    define BENCH_DSP_MAX 1000
#  endif
#endif

/* Stored sample width.  0 (default) = uint32_t + clamp guard, see note (a).
 * 1 = uint64_t, double the RAM, no guard needed. */
#ifndef BENCH_DSP_SAMPLE_64
#define BENCH_DSP_SAMPLE_64 0
#endif

#if BENCH_DSP_SAMPLE_64
typedef uint64_t bench_dsp_sample_t;
#define BENCH_DSP_SAMPLE_MAX UINT64_MAX
#else
typedef uint32_t bench_dsp_sample_t;
#define BENCH_DSP_SAMPLE_MAX UINT32_MAX
#endif

/* Bytes of console text buffered before each printk of the raw line. */
#ifndef BENCH_DSP_CHUNK
#define BENCH_DSP_CHUNK 192
#endif

#if BENCH_EMIT_SAMPLES || BENCH_EMIT_STATS
#define BENCH_DSP_ENABLED 1
#else
#define BENCH_DSP_ENABLED 0
#endif

#if BENCH_DSP_ENABLED

/* .bss, not stack - see note (a) above.  4000 B at the BENCH_DSP_MAX=1000
 * default with 32-bit samples; 8000 B with BENCH_DSP_SAMPLE_64=1. */
static bench_dsp_sample_t bench_dsp_buf[BENCH_DSP_MAX];
static unsigned bench_dsp_n;
static unsigned bench_dsp_dropped;     /* samples offered beyond capacity   */
static unsigned bench_dsp_clipped;     /* samples that exceeded the width   */
static uint64_t bench_dsp_sum;         /* exact regardless of sample width  */
static char     bench_dsp_line[BENCH_DSP_CHUNK + 24];

/* uint64 -> decimal ASCII, NUL-terminated.  Returns the digit count.
 * Hand-rolled so that no printk 64-bit format support is required. */
static inline unsigned bench_dsp_u64(uint64_t v, char *out)
{
    char tmp[20];
    unsigned n = 0u, i;

    do {
        tmp[n++] = (char)('0' + (unsigned)(v % 10u));
        v /= 10u;
    } while (v != 0u);

    for (i = 0u; i < n; ++i)
        out[i] = tmp[n - 1u - i];
    out[n] = '\0';
    return n;
}

/* Start a new measurement window. */
static inline void bench_dsp_begin(void)
{
    bench_dsp_n = 0u;
    bench_dsp_dropped = 0u;
    bench_dsp_clipped = 0u;
    bench_dsp_sum = 0u;
}

/* Record one timed iteration.  Call this AFTER the second
 * timing_counter_get(), i.e. outside the measured interval.
 *
 * The argument stays uint64_t (that is what timing_cycles_get returns); the
 * STORE may be narrower.  A value too wide for the store is clamped and
 * counted, never truncated modulo 2^32 -- a wrapped sample would look like a
 * plausible fast iteration and would poison the minimum.  bench_dsp_sum keeps
 * the untouched 64-bit value, so the mean survives a clip. */
static inline void bench_dsp_add(uint64_t cycles)
{
    bench_dsp_sample_t s;

    if (cycles > (uint64_t)BENCH_DSP_SAMPLE_MAX) {
        s = (bench_dsp_sample_t)BENCH_DSP_SAMPLE_MAX;
        ++bench_dsp_clipped;
    } else {
        s = (bench_dsp_sample_t)cycles;
    }

    if (bench_dsp_n < (unsigned)BENCH_DSP_MAX)
        bench_dsp_buf[bench_dsp_n++] = s;
    else
        ++bench_dsp_dropped;
    bench_dsp_sum += cycles;
}

static inline void bench_dsp_flush(unsigned *len)
{
    if (*len != 0u) {
        bench_dsp_line[*len] = '\0';
        printk("%s", bench_dsp_line);
        *len = 0u;
    }
}

/* Append "key=value " with value printed from a uint64. */
static inline void bench_dsp_kv(const char *key, uint64_t v)
{
    char num[24];

    (void)bench_dsp_u64(v, num);
    printk(" %s=%s", key, num);
}

/* Shell sort (Ciura gaps).  Was an insertion sort, which is O(n^2) and cost
 * of the order of 10^6 comparisons per benchmark once BENCH_ITERS rose to
 * 1000 -- ~130 benchmarks of that on a 64 MHz M33 is minutes of pure sorting.
 * Shell sort keeps the property that matters (in place, no extra memory, no
 * recursion, no stack growth) and is well under 10^5 comparisons at n=1000.
 * It is off the timed path, so it cannot affect any reported cycle count; it
 * only affects how long the intern waits. */
static inline void bench_dsp_sort(bench_dsp_sample_t *a, unsigned n)
{
    static const unsigned gaps[] = { 701u, 301u, 132u, 57u, 23u, 10u, 4u, 1u };
    unsigned g, i;

    for (g = 0u; g < sizeof(gaps) / sizeof(gaps[0]); ++g) {
        unsigned gap = gaps[g];

        if (gap >= n)
            continue;
        for (i = gap; i < n; ++i) {
            bench_dsp_sample_t k = a[i];
            unsigned j = i;

            while (j >= gap && a[j - gap] > k) {
                a[j] = a[j - gap];
                j -= gap;
            }
            a[j] = k;
        }
    }
}

/*
 * Emit the raw line (unsorted, i.e. in measurement order, so a thermal or
 * cache warm-up drift stays visible) and then the summary line.  Sorts the
 * static buffer in place afterwards, so the samples must not be read again.
 */
static inline void bench_dsp_report(const char *label, const char *mode,
                                    unsigned size)
{
    unsigned n = bench_dsp_n;

    if (n == 0u)
        return;

    if (bench_dsp_dropped != 0u)
        printk("BENCHWARN label=\"%s\" mode=\"%s\" size=%u dropped=%u"
               " (BENCH_DSP_MAX too small)\n",
               label, mode, size, bench_dsp_dropped);

    /* A clipped sample means the order statistics below are not trustworthy
     * for that iteration.  Say so on its own line rather than hiding it. */
    if (bench_dsp_clipped != 0u)
        printk("BENCHWARN label=\"%s\" mode=\"%s\" size=%u clipped=%u"
               " (sample wider than the store; build -DBENCH_DSP_SAMPLE_64=1)\n",
               label, mode, size, bench_dsp_clipped);

#if BENCH_EMIT_SAMPLES
    {
        unsigned len = 0u;
        unsigned i;

        printk("BENCHSAMPLES v=1 label=\"%s\" mode=\"%s\" size=%u n=%u"
               " unit=cycles data=", label, mode, size, n);
        for (i = 0u; i < n; ++i) {
            if (len + 24u >= (unsigned)BENCH_DSP_CHUNK)
                bench_dsp_flush(&len);
            if (i != 0u)
                bench_dsp_line[len++] = ',';
            len += bench_dsp_u64(bench_dsp_buf[i], &bench_dsp_line[len]);
        }
        bench_dsp_flush(&len);
        printk("\n");
    }
#endif

#if BENCH_EMIT_STATS
    {
        uint64_t mn, mx, med, q1, q3, mean, gap;

        bench_dsp_sort(bench_dsp_buf, n);

        mn  = (uint64_t)bench_dsp_buf[0];
        mx  = (uint64_t)bench_dsp_buf[n - 1u];
        /* The casts matter: with 32-bit samples the even-n average would
         * otherwise be computed in unsigned int and could wrap. */
        med = (n & 1u) ? (uint64_t)bench_dsp_buf[n / 2u]
                       : ((uint64_t)bench_dsp_buf[n / 2u - 1u] +
                          (uint64_t)bench_dsp_buf[n / 2u]) / 2u;
        q1  = (uint64_t)bench_dsp_buf[n / 4u];
        q3  = (uint64_t)bench_dsp_buf[(3u * n) / 4u];
        mean = bench_dsp_sum / (uint64_t)n;
        gap  = (mean > mn) ? (mean - mn) : 0u;

        printk("BENCHSTATS v=1 label=\"%s\" mode=\"%s\" size=%u n=%u",
               label, mode, size, n);
        bench_dsp_kv("min",    mn);
        bench_dsp_kv("q1",     q1);
        bench_dsp_kv("median", med);
        bench_dsp_kv("q3",     q3);
        bench_dsp_kv("iqr",    q3 - q1);
        bench_dsp_kv("max",    mx);
        bench_dsp_kv("mean",   mean);
        bench_dsp_kv("gap",    gap);
        bench_dsp_kv("gap_pct100", mn ? (gap * 10000u) / mn : 0u);
        bench_dsp_kv("min_ns",    (uint64_t)timing_cycles_to_ns(mn));
        bench_dsp_kv("median_ns", (uint64_t)timing_cycles_to_ns(med));
        bench_dsp_kv("mean_ns",   (uint64_t)timing_cycles_to_ns(mean));
        bench_dsp_kv("max_ns",    (uint64_t)timing_cycles_to_ns(mx));
        printk("\n");
    }
#endif
}

#else  /* dispersion reporting compiled out entirely */

static inline void bench_dsp_begin(void) { }
static inline void bench_dsp_add(uint64_t cycles) { (void)cycles; }
static inline void bench_dsp_report(const char *label, const char *mode,
                                    unsigned size)
{ (void)label; (void)mode; (void)size; }

#endif /* BENCH_DSP_ENABLED */

#endif /* BENCH_DISPERSION_H */
