/* V8 host/server benchmark: downlink seal and uplink open. */
#include <string.h>

#include "aead_v8.h"
#include "aead_v8_bench.h"
#include "bench.h"

static uint8_t key[AEAD_V8_KEY_LEN];
static uint8_t pt[4096], dn_ct[4096], up_ct[4096], dec[4096];
static uint8_t dn_tag[AEAD_V8_DOWN_TAG_LEN];
static uint8_t up_siv[AEAD_V8_UP_SIV_LEN], up_bad[AEAD_V8_UP_SIV_LEN];
static uint8_t ur_ct[4096], ur_tag[AEAD_V8_UROB_TAG_LEN];
static uint8_t ur_bad[AEAD_V8_UROB_TAG_LEN];
/* Separate buffers for the downlink UROB seal: sharing ur_ct/ur_tag would let
 * the seal benchmark overwrite the uplink UROB packet the open rows measure. */
static uint8_t urd_ct[4096], urd_tag[AEAD_V8_UROB_TAG_LEN];
static uint32_t curlen;
static const uint64_t session_id = UINT64_C(0x0102030405060708);
static const uint64_t epoch_id = UINT64_C(7);
static const uint64_t record_id = UINT64_C(42);
static const uint64_t challenge_id = UINT64_C(0x1112131415161718);
static aead_bk_v8_ctx_t ctx, epoch_ctx;
static volatile int sink;

static void op_dn_seal(void)
{
    sink += aead_bk_v8_down_seal(&ctx, record_id, NULL, 0u,
                                 pt, curlen, dn_ct, dn_tag);
}

static void op_up_open(void)
{
    sink += aead_bk_v8_up_open(&ctx, challenge_id, NULL, 0u,
                               up_ct, curlen, up_siv, dec);
}

static void op_up_bad(void)
{
    sink += aead_bk_v8_up_open(&ctx, challenge_id, NULL, 0u,
                               up_ct, curlen, up_bad, dec);
}

static void op_ur_open(void)
{
    sink += aead_bk_v8_urob_up_open(&ctx, challenge_id, NULL, 0u,
                                    ur_ct, curlen, ur_tag, dec);
}

static void op_ur_bad(void)
{
    sink += aead_bk_v8_urob_up_open(&ctx, challenge_id, NULL, 0u,
                                    ur_ct, curlen, ur_bad, dec);
}

/* Server sealing a downlink UROB packet -- the mirror of op_dn_seal, and the
 * counterpart to the device's urob_down_open. */
static void op_ur_dn_seal(void)
{
    sink += aead_bk_v8_urob_down_seal(&ctx, record_id, NULL, 0u,
                                      pt, curlen, urd_ct, urd_tag);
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

    printk("\n=== [server V8 BK+Deoxys] DN seal / UP open; AD=0; iters=%d ===\n",
           BENCH_ITERS);
    bench_measure("V8 epoch", 0u, "epoch setup", op_epoch_setup, NULL, NULL);

    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = (uint32_t)BENCH_SIZES[s];
        fill(pt, curlen);

        if (!aead_bk_v8_down_seal(&ctx, record_id, NULL, 0u,
                                  pt, curlen, dn_ct, dn_tag) ||
            !aead_bk_v8_down_open(&ctx, record_id, NULL, 0u,
                                  dn_ct, curlen, dn_tag, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! V8-DN self-check FAILED size=%u\n", (unsigned)curlen);

        if (!aead_bk_v8_up_seal(&ctx, challenge_id, NULL, 0u,
                                pt, curlen, up_ct, up_siv) ||
            !aead_bk_v8_up_open(&ctx, challenge_id, NULL, 0u,
                                up_ct, curlen, up_siv, dec) ||
            memcmp(dec, pt, curlen) != 0) {
            printk("!! V8-UP self-check FAILED size=%u\n", (unsigned)curlen);
            continue;
        }
        memcpy(up_bad, up_siv, sizeof(up_bad));
        up_bad[0] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_bk_v8_up_open(&ctx, challenge_id, NULL, 0u,
                               up_ct, curlen, up_bad, dec) ||
            !all_zero(dec, curlen))
            printk("!! V8-UP forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        if (!aead_bk_v8_urob_up_seal(&ctx, challenge_id, NULL, 0u,
                                     pt, curlen, ur_ct, ur_tag) ||
            !aead_bk_v8_urob_up_open(&ctx, challenge_id, NULL, 0u,
                                     ur_ct, curlen, ur_tag, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! UROB2 self-check FAILED size=%u\n", (unsigned)curlen);
        memcpy(ur_bad, ur_tag, sizeof(ur_bad));
        ur_bad[AEAD_V8_UP_SIV_LEN] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_bk_v8_urob_up_open(&ctx, challenge_id, NULL, 0u,
                                    ur_ct, curlen, ur_bad, dec) ||
            !all_zero(dec, curlen))
            printk("!! UROB2 forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        if (!aead_bk_v8_urob_down_seal(&ctx, record_id, NULL, 0u,
                                       pt, curlen, urd_ct, urd_tag) ||
            !aead_bk_v8_urob_down_open(&ctx, record_id, NULL, 0u,
                                       urd_ct, curlen, urd_tag, dec) ||
            memcmp(dec, pt, curlen) != 0)
            printk("!! UROB2-DN self-check FAILED size=%u\n", (unsigned)curlen);

        bench_measure("V8-DN seal", curlen, "online valid", op_dn_seal,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("V8-UP open", curlen, "online valid", op_up_open,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("V8-UP open", curlen, "online bad SIV", op_up_bad,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UROB2 seal", curlen, "online valid", op_ur_dn_seal,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UROB2 open", curlen, "online valid", op_ur_open,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
        bench_measure("UROB2 open", curlen, "online bad outer", op_ur_bad,
                      aead_bk_v8_counters_reset, aead_bk_v8_counters_print);
    }

    printk("=== done (sink=%d) ===\n", sink);
    return 0;
}
