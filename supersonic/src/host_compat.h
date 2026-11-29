#pragma once
/* clock_gettime, CLOCK_MONOTONIC and struct timespec are POSIX, not ISO C, so
 * a strict -std=c99 build (which defines __STRICT_ANSI__) does not see them and
 * this header failed to compile.  Ask for POSIX.1b only in that case, so the
 * default gnu-dialect builds used by server/build_server.sh keep exactly the
 * feature set they had.  Must precede the first libc include, and this header
 * is injected with -include, so it does. */
#if defined(__STRICT_ANSI__) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#  define _POSIX_C_SOURCE 199309L
#endif
#include <stdio.h>
#include <stdint.h>
#include <time.h>

/*
 * HOST CYCLE SOURCE - portable selection (added; x86 path unchanged).
 *
 * The device builds use Zephyr's timing API on the Cortex-M33 DWT cycle
 * counter.  On the host that API is shimmed here.  Originally this file
 * unconditionally included <x86intrin.h> and called __rdtsc(), so the whole
 * host side (server/build_server.sh, tests/run_host_selftests.sh via the
 * -include of this header) failed to compile on anything that is not x86.
 *
 * Three back-ends, chosen by preprocessor architecture checks:
 *
 *   HOST_CLK_RDTSC   x86 / x86_64.  UNCHANGED from the original file:
 *                    <x86intrin.h> + __rdtsc().  Byte-for-byte the same
 *                    arithmetic, so previously captured host numbers stay
 *                    comparable.
 *   HOST_CLK_CNTVCT  aarch64.  Reads CNTVCT_EL0, the architected virtual
 *                    counter, which is user-readable on Linux.  This is a
 *                    FIXED-FREQUENCY counter (typically 24-100 MHz), NOT a
 *                    CPU-cycle counter, so its "cycles" are counter ticks.
 *                    timing_cycles_to_ns() still returns honest nanoseconds
 *                    because _host_cpu_hz is calibrated against
 *                    CLOCK_MONOTONIC in exactly the same way as for rdtsc.
 *   HOST_CLK_POSIX   anything else.  clock_gettime(CLOCK_MONOTONIC) in
 *                    nanoseconds; _host_cpu_hz calibrates to 1e9 so the
 *                    ns conversion is the identity.
 *
 * Only the device numbers (Cortex-M33 at 64 MHz,
 * 15.625 ns per cycle) go into the device table.  Host "cycle" figures are a
 * relative sanity check between constructions on one machine; on aarch64 and
 * POSIX they are ticks, not CPU cycles, and must be quoted in nanoseconds if
 * they are quoted at all.  The counter identity is printed by
 * host_compat_clock_name() so every host log says which one was used.
 */
#if defined(__x86_64__) || defined(__i386__) || defined(_M_X64) || defined(_M_IX86)
#  define HOST_CLK_RDTSC 1
#  include <x86intrin.h>
#elif defined(__aarch64__)
#  define HOST_CLK_CNTVCT 1
#else
#  define HOST_CLK_POSIX 1
#endif

#define printk printf

typedef uint64_t timing_t;

extern uint64_t _host_cpu_hz;

static inline const char *host_compat_clock_name(void)
{
#if HOST_CLK_RDTSC
    return "x86 rdtsc (CPU cycles)";
#elif HOST_CLK_CNTVCT
    return "aarch64 cntvct_el0 (fixed-rate ticks, NOT CPU cycles)";
#else
    return "clock_gettime(CLOCK_MONOTONIC) (nanoseconds, NOT CPU cycles)";
#endif
}

static inline uint64_t host_cycle_counter(void)
{
#if HOST_CLK_RDTSC
    return (uint64_t)__rdtsc();
#elif HOST_CLK_CNTVCT
    uint64_t v;
    /* CNTVCT_EL0 is readable from EL0 on Linux (CNTKCTL_EL1.EL0VCTEN=1).
     * isb() orders the read against surrounding instructions, which is what
     * rdtsc's implicit ordering gives on x86 in practice. */
    __asm__ __volatile__("isb\n\tmrs %0, cntvct_el0" : "=r"(v) :: "memory");
    return v;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static inline void timing_init(void) {
    struct timespec t0, t1;
    uint64_t c0, c1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    c0 = host_cycle_counter();
    struct timespec end = { t0.tv_sec, t0.tv_nsec + 10000000L };
    if (end.tv_nsec >= 1000000000L) { end.tv_sec++; end.tv_nsec -= 1000000000L; }
    do { clock_gettime(CLOCK_MONOTONIC, &t1); }
    while (t1.tv_sec < end.tv_sec ||
           (t1.tv_sec == end.tv_sec && t1.tv_nsec < end.tv_nsec));
    c1 = host_cycle_counter();
    uint64_t ns = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL
                + (uint64_t)(t1.tv_nsec - t0.tv_nsec);
    _host_cpu_hz = ns ? (c1 - c0) * 1000000000ULL / ns : 0;

    /* Say which counter produced the numbers and at what resolution, so a host
     * log can never be mistaken for a device log or for x86 CPU cycles.  On
     * aarch64 the architected counter typically runs at 24-100 MHz, i.e. a tick
     * is 10-40 ns, so short operations sit at the resolution floor and only the
     * larger payloads carry meaning.  The device numbers are the authoritative
     * ones (Cortex-M33 DWT at 64 MHz, 15.625 ns per cycle). */
    printf("[host clock] %s; %llu Hz; %.3f ns per tick\n",
           host_compat_clock_name(),
           (unsigned long long)_host_cpu_hz,
           _host_cpu_hz ? 1e9 / (double)_host_cpu_hz : 0.0);
}

static inline void timing_start(void) {}
static inline void timing_stop(void)  {}

static inline timing_t timing_counter_get(void) { return (timing_t)host_cycle_counter(); }

static inline uint64_t timing_cycles_get(timing_t *s, timing_t *e) { return *e - *s; }

static inline uint64_t timing_cycles_to_ns(uint64_t cycles) {
    return _host_cpu_hz ? cycles * 1000000000ULL / _host_cpu_hz : 0;
}

static inline void k_msleep(int ms) { (void)ms; }
