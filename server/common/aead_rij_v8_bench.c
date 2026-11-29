#include "aead_rij_v8_bench.h"

#include <stdint.h>
#include <zephyr/sys/printk.h>

#include "rijndael_256_gcm.h"

/* Rijndael-256 block calls made by the CMAC/CTR side of aead_rij_v8.c.
 * Wide-GCM block calls are counted separately by the gcm module. */
extern uint32_t g_rij_v8_blk;

void aead_rij_v8_counters_reset(void)
{
    rijndael256_gcm_counters_reset();
    g_rij_v8_blk = 0u;
}

void aead_rij_v8_counters_print(void)
{
    uint32_t gcm = rijndael256_gcm_get_block_calls();
    printk("    [calls/op] rij256_gcm_blk=%u  rij256_mac_ctr_blk=%u  "
           "rij256_blk_total=%u\n",
           (unsigned)gcm, (unsigned)g_rij_v8_blk,
           (unsigned)(gcm + g_rij_v8_blk));
}
