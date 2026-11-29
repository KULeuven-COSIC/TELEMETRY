#include "aead_v8_bench.h"

#include <stdint.h>
#include <zephyr/sys/printk.h>

#include "butterknife.h"
#include "supersonic_bk_star.h"

/* The repository contains two historical Butterknife headers; the one found
 * first by some targets lacks the benchmark-counter declarations. */
extern uint32_t g_butterknife_256_enc_calls;
void butterknife_counters_reset(void);

void aead_bk_v8_counters_reset(void)
{
    butterknife_counters_reset();
    supersonic_bk_deoxys_opt_reset_counters();
}

void aead_bk_v8_counters_print(void)
{
    uint32_t oneleg = 0u, twoleg = 0u;
    supersonic_bk_deoxys_opt_get_counters(&oneleg, &twoleg);
    printk("    [calls/op] gctr3_butterknife_legs=%u  "
           "deoxys_1leg=%u  butterknife_2leg=%u\n",
           (unsigned)g_butterknife_256_enc_calls,
           (unsigned)oneleg, (unsigned)twoleg);
}
