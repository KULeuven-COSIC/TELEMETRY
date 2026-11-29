/*
 * bench.h - shared timing harness for the AEAD benchmark.
 *
 * Times one *full* construction call (seal or open) over BENCH_ITERS runs and
 * prints "<cycles> cycles | <ns> ns" (the MINIMUM single-op time), then a
 * "[calls/op]" line with the primitive-call counts for the whole construction.
 *
 * The minimum is reported rather than the average: the timer (Zephyr timing API, shimmed
 * to the invariant __rdtsc on the host) measures wall-clock time, so OS
 * pre-emption / frequency scaling can only ever ADD time to an op. The fastest
 * of BENCH_ITERS iterations is therefore the clean, interruption-free cost --
 * stable run-to-run, and it guarantees "without precompute" <= "with precompute".
 *
 * Label convention: "with precompute" = the key-dependent setup is performed
 * inside the measured op (cold, un-amortized). "without precompute" = the setup
 * was done once beforehand and only the per-message path is timed.
 *
 * "bad tag, ..." = the same open call on a FORGED packet: one byte of the tag is
 * flipped, so the op must reject. This is the cost a receiver pays per forged
 * packet -- for Verify-then-Dec (GCM open) it stops after the MAC pass, for
 * Dec-then-Verify (SIV open) the whole message is decrypted before the check.
 *
 * Uses the Zephyr timing API; on the host this is transparently shimmed to
 * __rdtsc by supersonic/src/host_compat.h (injected with -include).
 *
 * DISPERSION (added; see server/common/bench_dispersion.h for the details).
 * The single minimum above is still printed, byte-for-byte unchanged, so every
 * existing log scraper keeps working.  In addition each benchmark now emits:
 *
 *   BENCHSAMPLES ... data=<the BENCH_ITERS raw per-iteration cycle counts>
 *   BENCHSTATS   ... min= q1= median= q3= iqr= max= mean= gap= ... _ns=
 *
 * so the paper can report a distribution instead of one number, and so the
 * minimum-based table and the mean-based supersonic-star table can be put on
 * the same footing.  Both extra lines are compile-time switchable
 * (BENCH_EMIT_SAMPLES / BENCH_EMIT_STATS, both default 1); define
 * BENCH_EMIT_SAMPLES=0 and BENCH_EMIT_STATS=0 to get exactly the old output
 * and the old code path.  The samples live in a static buffer, NOT on the
 * stack.  Parse the log with tools/bench_dispersion.py.
 *
 * ITERATION COUNT (raised; was BENCH_WARMUP=10 / BENCH_ITERS=100)
 * The default is now BENCH_WARMUP=20 / BENCH_ITERS=1000.  Both are plain
 * #ifndef-guarded macros, so either can be overridden from the build without
 * editing a source file:
 *
 *   west build -b nrf5340dk/nrf5340/cpuapp <app> -- \
 *        -DCONFIG_COMPILER_OPT="-DBENCH_ITERS=200 -DBENCH_WARMUP=10"
 *
 * or, for the host builds,   CFLAGS_EXTRA='-DBENCH_ITERS=200'.
 *
 * Sample count. The reported figure is the minimum, and the minimum of n samples
 * is a biased-low estimator whose bias shrinks with n.  At n=100 the minimum
 * still moved by a few tenths of a percent between runs on the M33; at n=1000
 * it is stable to the cycle for the small sizes.  It also makes the dispersion
 * summary (median / IQR) worth quoting: quartiles from 100 samples are noisy,
 * from 1000 they are not.  The cost is time and serial output, not accuracy --
 * see bench_dispersion.h for the console-throughput arithmetic at n=1000.
 *
 * BENCH_ITERS must stay <= BENCH_DSP_MAX or the sample store silently drops
 * samples; it cannot, because BENCH_DSP_MAX is *defined from* BENCH_ITERS in
 * bench_dispersion.h, and a static assertion below re-checks it.
 */
#ifndef BENCH_H
#define BENCH_H

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>
#include <stdint.h>
#include <stddef.h>

#ifndef BENCH_WARMUP
#define BENCH_WARMUP 20
#endif
#ifndef BENCH_ITERS
#define BENCH_ITERS 1000
#endif

/* Per-iteration capture + on-device min/median/mean/IQR/max.  Included after
 * BENCH_ITERS so the static sample store is sized from it. */
#include "bench_dispersion.h"

/* The sample store must be able to hold a whole measurement window.  C99, so
 * no _Static_assert: a negative-width bitfield fails the build the same way. */
struct bench_iters_fit_in_sample_store {
    int ok : ((BENCH_ITERS) <= (BENCH_DSP_MAX)) ? 1 : -1;
};

/* message sizes (bytes) benchmarked everywhere */
static const size_t BENCH_SIZES[] = { 8, 100, 4096 };
#define BENCH_NSIZES (sizeof(BENCH_SIZES) / sizeof(BENCH_SIZES[0]))

typedef void (*bench_op_fn)(void);       /* runs one full seal/open      */
typedef void (*bench_void_fn)(void);     /* reset counters / print calls */

static inline void bench_measure(const char *label, size_t size,
                                 const char *mode, bench_op_fn op,
                                 bench_void_fn reset_counters,
                                 bench_void_fn print_calls)
{
    for (int i = 0; i < BENCH_WARMUP; ++i) op();

    uint64_t min_c = 0;
    int have = 0;
    bench_dsp_begin();
    for (int i = 0; i < BENCH_ITERS; ++i) {
        timing_t s = timing_counter_get();
        op();
        timing_t e = timing_counter_get();
        uint64_t c = timing_cycles_get(&s, &e);
        bench_dsp_add(c);            /* outside the timed interval */
        if (!have || c < min_c) { min_c = c; have = 1; }
    }

    printk("  %-10s size=%-5u %-22s: %10llu cycles | %10llu ns\n",
           label, (unsigned)size, mode,
           (unsigned long long)min_c,
           (unsigned long long)timing_cycles_to_ns(min_c));

    bench_dsp_report(label, mode, (unsigned)size);

    if (reset_counters && print_calls) {
        reset_counters();
        op();
        print_calls();
    }
}

#endif /* BENCH_H */
