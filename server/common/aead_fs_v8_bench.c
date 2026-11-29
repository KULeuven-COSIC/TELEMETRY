#include "aead_fs_v8_bench.h"

#include <stdint.h>
#include <zephyr/sys/printk.h>

#include "internal-forkskinny.h"
#include "supersonic_fs_star.h"

void aead_fs_v8_counters_reset(void)
{
    forkskinny_counters_reset();
    supersonic_fs_star_reset_counters();
}

void aead_fs_v8_counters_print(void)
{
    uint32_t oneleg = 0u, twoleg = 0u;
    uint32_t enc_twoleg;
    supersonic_fs256_star_get_counters(&oneleg, &twoleg);
    enc_twoleg = (g_fs128_256_2leg_calls >= twoleg) ?
                 (g_fs128_256_2leg_calls - twoleg) : 0u;
    printk("    [calls/op] gctr3_fs_1leg=%u  gctr3_fs_2leg=%u  "
           "skinny_1leg=%u  forkskinny_2leg=%u\n",
           (unsigned)g_fs128_256_1leg_calls, (unsigned)enc_twoleg,
           (unsigned)oneleg, (unsigned)twoleg);
}
