/* V8 compact-profile host benchmark: downlink seal and uplink open. */
#include <string.h>

#include "aead_fs_v8.h"
#include "aead_fs_v8_bench.h"
#include "bench.h"

#define RECORD UINT64_C(42)
#define CHALLENGE UINT64_C(0x1112131415161718)

static uint8_t key[16], pt[4096], dn_ct[4096], up_ct[4096], dec[4096];
static uint8_t dn_tag[16], up_siv[32], up_bad[32];
static uint8_t ur_ct[4096], ur_tag[48], ur_bad[48];
/* Separate buffers for the downlink UROB seal: sharing ur_ct/ur_tag would let
 * the seal benchmark overwrite the uplink UROB packet the open rows measure. */
static uint8_t urd_ct[4096], urd_tag[48];
static uint32_t curlen;
static aead_fs_v8_ctx_t ctx, epoch_ctx;
static volatile int sink;

static void op_dn(void)
{ sink += aead_fs_v8_down_seal(&ctx, RECORD, NULL, 0, pt, curlen, dn_ct, dn_tag); }
static void op_up(void)
{ sink += aead_fs_v8_up_open(&ctx, CHALLENGE, NULL, 0, up_ct, curlen, up_siv, dec); }
static void op_up_bad(void)
{ sink += aead_fs_v8_up_open(&ctx, CHALLENGE, NULL, 0, up_ct, curlen, up_bad, dec); }
static void op_ur(void)
{ sink += aead_fs_v8_urob_up_open(&ctx, CHALLENGE, NULL, 0, ur_ct, curlen, ur_tag, dec); }
static void op_ur_bad(void)
{ sink += aead_fs_v8_urob_up_open(&ctx, CHALLENGE, NULL, 0, ur_ct, curlen, ur_bad, dec); }
/* Server sealing a downlink UROB packet -- the mirror of op_dn, and the
 * counterpart to the device's urob_down_open. */
static void op_ur_dn_seal(void)
{ sink += aead_fs_v8_urob_down_seal(&ctx, RECORD, NULL, 0, pt, curlen, urd_ct, urd_tag); }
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
    printk("\n=== [server FS V8] DN seal / UP open; AD=0; iters=%d ===\n",
           BENCH_ITERS);
    bench_measure("FS epoch", 0, "epoch setup", op_epoch, NULL, NULL);
    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = (uint32_t)BENCH_SIZES[s]; fill(pt, curlen, 1u);
        if (!aead_fs_v8_down_seal(&ctx, RECORD, NULL, 0,
                                  pt, curlen, dn_ct, dn_tag) ||
            !aead_fs_v8_down_open(&ctx, RECORD, NULL, 0,
                                  dn_ct, curlen, dn_tag, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! FS V8-DN self-check FAILED size=%u\n", (unsigned)curlen);
        if (!aead_fs_v8_up_seal(&ctx, CHALLENGE, NULL, 0,
                                pt, curlen, up_ct, up_siv) ||
            !aead_fs_v8_up_open(&ctx, CHALLENGE, NULL, 0,
                                up_ct, curlen, up_siv, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! FS V8-UP self-check FAILED size=%u\n", (unsigned)curlen);
        memcpy(up_bad, up_siv, sizeof(up_bad)); up_bad[0] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_fs_v8_up_open(&ctx, CHALLENGE, NULL, 0,
                               up_ct, curlen, up_bad, dec) || !zero(dec, curlen))
            printk("!! FS V8-UP forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        if (!aead_fs_v8_urob_up_seal(&ctx, CHALLENGE, NULL, 0,
                                     pt, curlen, ur_ct, ur_tag) ||
            !aead_fs_v8_urob_up_open(&ctx, CHALLENGE, NULL, 0,
                                     ur_ct, curlen, ur_tag, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! FS UROB self-check FAILED size=%u\n", (unsigned)curlen);
        memcpy(ur_bad, ur_tag, sizeof(ur_bad)); ur_bad[32] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_fs_v8_urob_up_open(&ctx, CHALLENGE, NULL, 0,
                                    ur_ct, curlen, ur_bad, dec) || !zero(dec, curlen))
            printk("!! FS UROB forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        if (!aead_fs_v8_urob_down_seal(&ctx, RECORD, NULL, 0,
                                       pt, curlen, urd_ct, urd_tag) ||
            !aead_fs_v8_urob_down_open(&ctx, RECORD, NULL, 0,
                                       urd_ct, curlen, urd_tag, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! FS UROB-DN self-check FAILED size=%u\n", (unsigned)curlen);

        bench_measure("FS-DN seal", curlen, "online valid", op_dn,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-UP open", curlen, "online valid", op_up,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-UP open", curlen, "online bad SIV", op_up_bad,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-UR seal", curlen, "online valid", op_ur_dn_seal,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-UR open", curlen, "online valid", op_ur,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
        bench_measure("FS-UR open", curlen, "online bad outer", op_ur_bad,
                      aead_fs_v8_counters_reset, aead_fs_v8_counters_print);
    }
    printk("=== done (sink=%d) ===\n", sink); return 0;
}
