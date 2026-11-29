/* V8 M33 compact-profile uplink sender benchmark.
 * Rijndael-256 suite -- CMAC+CTR SIV uplink. Mirrors device/forkskinny/siv.
 *
 * COMPLETE-COMPOSITION ROWS (added).  This app measures the SIV composition,
 * which uses CMAC + CTR: its [calls/op] line shows rij256_mac_ctr_blk > 0 and
 * rij256_gcm_blk == 0.  The downlink app (device/rijndael/gcm) measures the
 * wide-GCM composition instead.  They are DIFFERENT schemes and their numbers
 * must not be mixed into one table row -- see the header of
 * device/rijndael/gcm/src/main.c.
 *
 * The open side of THIS composition is added here, so the SIV row is also
 * complete on its own terms:
 *
 *     "RIJ-UP open"     aead_rij_v8_up_open       valid / one SIV bit flipped
 *     "RIJ-URUP open"   aead_rij_v8_urob_up_open  valid / one outer bit flipped
 *
 * Pre-existing labels ("RIJ-UP seal", "RIJ-UR seal") are untouched.
 */
#include <string.h>

#include "aead_rij_v8.h"
#include "aead_rij_v8_bench.h"
#include "bench.h"

#define CHALLENGE UINT64_C(0x1112131415161718)

static uint8_t key[AEAD_RIJ_V8_KEY_LEN];
static uint8_t pt[4096], ct[4096], dec[4096], ur_ct[4096];
static uint8_t siv[AEAD_RIJ_V8_UP_SIV_LEN], ur_tag[AEAD_RIJ_V8_UROB_TAG_LEN];
static uint8_t bad_siv[AEAD_RIJ_V8_UP_SIV_LEN], ur_bad[AEAD_RIJ_V8_UROB_TAG_LEN];
static uint32_t curlen;
static aead_rij_v8_ctx_t ctx;
static volatile int sink;

static void op_seal(void)
{ sink += aead_rij_v8_up_seal(&ctx, CHALLENGE, NULL, 0, pt, curlen, ct, siv); }
static void op_ur_seal(void)
{ sink += aead_rij_v8_urob_up_seal(&ctx, CHALLENGE, NULL, 0, pt, curlen, ur_ct, ur_tag); }
static void op_open(void)
{ sink += aead_rij_v8_up_open(&ctx, CHALLENGE, NULL, 0, ct, curlen, siv, dec); }
static void op_bad(void)
{ sink += aead_rij_v8_up_open(&ctx, CHALLENGE, NULL, 0, ct, curlen, bad_siv, dec); }
static void op_ur_open(void)
{ sink += aead_rij_v8_urob_up_open(&ctx, CHALLENGE, NULL, 0, ur_ct, curlen, ur_tag, dec); }
static void op_ur_bad(void)
{ sink += aead_rij_v8_urob_up_open(&ctx, CHALLENGE, NULL, 0, ur_ct, curlen, ur_bad, dec); }
static void fill(uint8_t *p, size_t n, uint8_t seed)
{ for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(seed + i); }
static int zero(const uint8_t *p, size_t n)
{ uint8_t x = 0; while (n-- != 0u) x |= *p++; return x == 0u; }

int main(void)
{
    timing_init(); timing_start(); fill(key, sizeof(key), 0x20u);
    if (!aead_rij_v8_precompute(key, &ctx) ||
        !aead_rij_v8_set_epoch(&ctx, UINT64_C(0x0102030405060708), 7)) {
        printk("!! RIJ V8 setup FAILED\n"); return 1;
    }
    printk("\n=== [M33 RIJ V8] uplink seal; AD=0; iters=%d ===\n", BENCH_ITERS);
    for (size_t s = 0; s < BENCH_NSIZES; ++s) {
        curlen = (uint32_t)BENCH_SIZES[s]; fill(pt, curlen, 1u);
        if (!aead_rij_v8_up_seal(&ctx, CHALLENGE, NULL, 0,
                                 pt, curlen, ct, siv) ||
            !aead_rij_v8_up_open(&ctx, CHALLENGE, NULL, 0,
                                 ct, curlen, siv, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! RIJ V8-UP self-check FAILED size=%u\n", (unsigned)curlen);
        if (!aead_rij_v8_urob_up_seal(&ctx, CHALLENGE, NULL, 0,
                                      pt, curlen, ur_ct, ur_tag) ||
            !aead_rij_v8_urob_up_open(&ctx, CHALLENGE, NULL, 0,
                                      ur_ct, curlen, ur_tag, dec) ||
            memcmp(pt, dec, curlen) != 0)
            printk("!! RIJ UROB self-check FAILED size=%u\n", (unsigned)curlen);

        /* Forged records for the new bad-tag rows: one flipped bit. */
        memcpy(bad_siv, siv, sizeof(bad_siv)); bad_siv[0] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_rij_v8_up_open(&ctx, CHALLENGE, NULL, 0,
                                ct, curlen, bad_siv, dec) || !zero(dec, curlen))
            printk("!! RIJ-UP forgery/wipe FAILED size=%u\n", (unsigned)curlen);
        memcpy(ur_bad, ur_tag, sizeof(ur_bad)); ur_bad[32] ^= 1u;
        memset(dec, 0xA5, curlen);
        if (aead_rij_v8_urob_up_open(&ctx, CHALLENGE, NULL, 0,
                                     ur_ct, curlen, ur_bad, dec) || !zero(dec, curlen))
            printk("!! RIJ-URUP forgery/wipe FAILED size=%u\n", (unsigned)curlen);

        bench_measure("RIJ-UP seal", curlen, "online valid", op_seal,
                      aead_rij_v8_counters_reset, aead_rij_v8_counters_print);
        bench_measure("RIJ-UR seal", curlen, "online valid", op_ur_seal,
                      aead_rij_v8_counters_reset, aead_rij_v8_counters_print);

        bench_measure("RIJ-UP open", curlen, "online valid", op_open,
                      aead_rij_v8_counters_reset, aead_rij_v8_counters_print);
        bench_measure("RIJ-UP open", curlen, "online bad siv", op_bad,
                      aead_rij_v8_counters_reset, aead_rij_v8_counters_print);
        bench_measure("RIJ-URUP open", curlen, "online valid", op_ur_open,
                      aead_rij_v8_counters_reset, aead_rij_v8_counters_print);
        bench_measure("RIJ-URUP open", curlen, "online bad outer", op_ur_bad,
                      aead_rij_v8_counters_reset, aead_rij_v8_counters_print);
    }
    printk("=== done (sink=%d) ===\n", sink); return 0;
}
