#include <psa/crypto.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include "aes_gcm.h"
#include "rijndael_256_gcm.h"
#include "bench.h"

/* Overridable from the build; defaults deliberately UNCHANGED at 10 / 100.
 *
 * server/common/bench.h raised its default to 1000, but this file is a
 * different harness: it reports MEANS, it has no dispersion output, and the
 * paper already quotes numbers from it ("GCM (CTR)", "GCM (GHASH)").  Raising
 * the default here would silently move those published values.  The device
 * table should be built from device/aesgcm, which does run at 1000 with the
 * shared harness; this app stays put so old and new logs stay comparable.
 * Raise it explicitly if you want to:
 *   west build -b nrf5340dk/nrf5340/cpuapp gcm/aes -- \
 *        -DCONFIG_COMPILER_OPT="-DBENCH_ITERS=1000" */
#ifndef WARMUP_ITERS
#define WARMUP_ITERS   10
#endif
#ifndef BENCH_ITERS
#define BENCH_ITERS   100
#endif
#define MAX_MSG_LEN   4096
#define AD_LEN         0

static const size_t bench_sizes[] = {8, 100, 4096};
#define NUM_SIZES ((int)(sizeof(bench_sizes) / sizeof(bench_sizes[0])))

static uint8_t pt_buf[MAX_MSG_LEN];
static uint8_t ct_buf[MAX_MSG_LEN];
static uint8_t dec_buf[MAX_MSG_LEN];
static uint8_t tag_buf[AES_GCM_TAG_LEN];
static uint8_t tag_buf_r256[RIJNDAEL256_GCM_TAG_LEN];
/* Forged tags for the new bad-tag rows: one flipped bit, the same corruption
 * device/butterknife/gcm/src/main.c uses (badtag[0] ^= 1u). */
static uint8_t badtag_buf[AES_GCM_TAG_LEN];
static uint8_t badtag_buf_r256[RIJNDAEL256_GCM_TAG_LEN];

#if AD_LEN > 0
static uint8_t ad_buf[AD_LEN];
#else
static uint8_t *ad_buf = NULL;
#endif

static const uint8_t bench_key_128[AES128_KEY_LEN] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};

static const uint8_t bench_key_256[AES256_KEY_LEN] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
};

static const uint8_t bench_nonce[AES_GCM_NONCE_LEN] = {
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
    0xa8,0xa9,0xaa,0xab
};

static const uint8_t bench_key_rijndael256[RIJNDAEL256_KEY_LEN] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
};

static const uint8_t bench_nonce_rijndael256[RIJNDAEL256_GCM_NONCE_LEN] = {
    0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xb8,0xb9,0xba,0xbb
};

static void fill_pattern(uint8_t *buf, size_t len)
{
    if (!buf || len == 0U) {
        return;
    }

    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)(i & 0xFFU);
    }
}

static void print_hex(const char *label, const uint8_t *buf, size_t len)
{
    printk("%s", label);
    for (size_t i = 0; i < len; ++i) {
        printk("%02x", buf[i]);
    }
    printk("\n");
}

static bool psa_import_aes_key(const uint8_t *key, size_t key_len, size_t key_bits, psa_key_id_t *key_id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t st;

    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, key_bits);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);

    st = psa_import_key(&attr, key, key_len, key_id);
    if (st != PSA_SUCCESS) {
        printk("  psa_import_key failed: %d\n", (int)st);
        return false;
    }

    return true;
}

// probe helpers

static uint32_t probe_128_block_calls_auth_only(size_t msg_len)
{
    aes_gcm_counters_reset();
    aes_128_gcm_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                     ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
    return aes_128_gcm_get_block_calls();
}

static uint32_t probe_128_block_calls_verify_only(size_t msg_len)
{
    aes_gcm_counters_reset();
    (void)aes_128_gcm_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
    return aes_128_gcm_get_block_calls();
}

static uint32_t probe_128_block_calls_encrypt_only(size_t msg_len)
{
    aes_gcm_counters_reset();
    aes_128_gcm_ctr_crypt(bench_key_128, bench_nonce, pt_buf, msg_len, ct_buf);
    return aes_128_gcm_get_block_calls();
}

static uint32_t probe_128_block_calls_decrypt_only(size_t msg_len)
{
    aes_gcm_counters_reset();
    aes_128_gcm_ctr_crypt(bench_key_128, bench_nonce, ct_buf, msg_len, dec_buf);
    return aes_128_gcm_get_block_calls();
}

static uint32_t probe_256_block_calls_auth_only(size_t msg_len)
{
    aes_gcm_counters_reset();
    aes_256_gcm_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                     ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
    return aes_256_gcm_get_block_calls();
}

static uint32_t probe_256_block_calls_verify_only(size_t msg_len)
{
    aes_gcm_counters_reset();
    (void)aes_256_gcm_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
    return aes_256_gcm_get_block_calls();
}

static uint32_t probe_256_block_calls_encrypt_only(size_t msg_len)
{
    aes_gcm_counters_reset();
    aes_256_gcm_ctr_crypt(bench_key_256, bench_nonce, pt_buf, msg_len, ct_buf);
    return aes_256_gcm_get_block_calls();
}

static uint32_t probe_256_block_calls_decrypt_only(size_t msg_len)
{
    aes_gcm_counters_reset();
    aes_256_gcm_ctr_crypt(bench_key_256, bench_nonce, ct_buf, msg_len, dec_buf);
    return aes_256_gcm_get_block_calls();
}

static uint32_t probe_rijndael256_block_calls_auth_only(size_t msg_len)
{
    rijndael256_gcm_counters_reset();
    rijndael256_gcm_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
    return rijndael256_gcm_get_block_calls();
}

static uint32_t probe_rijndael256_block_calls_verify_only(size_t msg_len)
{
    rijndael256_gcm_counters_reset();
    (void)rijndael256_gcm_verify(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
    return rijndael256_gcm_get_block_calls();
}

static uint32_t probe_rijndael256_block_calls_encrypt_only(size_t msg_len)
{
    rijndael256_gcm_counters_reset();
    rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                               pt_buf, msg_len, ct_buf);
    return rijndael256_gcm_get_block_calls();
}

static uint32_t probe_rijndael256_block_calls_decrypt_only(size_t msg_len)
{
    rijndael256_gcm_counters_reset();
    rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                               ct_buf, msg_len, dec_buf);
    return rijndael256_gcm_get_block_calls();
}

static uint32_t probe_rijndael256_block_calls_encrypt_auth(size_t msg_len)
{
    rijndael256_gcm_counters_reset();
    rijndael256_gcm_encrypt_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf_r256);
    return rijndael256_gcm_get_block_calls();
}

static uint32_t probe_rijndael256_block_calls_decrypt_verify(size_t msg_len)
{
    rijndael256_gcm_counters_reset();
    (void)rijndael256_gcm_decrypt_verify(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256, dec_buf);
    return rijndael256_gcm_get_block_calls();
}

/* probes for the COMBINED and BAD-TAG rows added below */

static uint32_t probe_128_block_calls_encrypt_auth(size_t msg_len)
{
    aes_gcm_counters_reset();
    aes_128_gcm_encrypt_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    return aes_128_gcm_get_block_calls();
}

static uint32_t probe_128_block_calls_decrypt_verify(size_t msg_len)
{
    aes_gcm_counters_reset();
    (void)aes_128_gcm_decrypt_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                     ad_buf, AD_LEN, ct_buf, msg_len,
                                     tag_buf, dec_buf);
    return aes_128_gcm_get_block_calls();
}

static uint32_t probe_128_block_calls_decrypt_verify_bad(size_t msg_len)
{
    aes_gcm_counters_reset();
    (void)aes_128_gcm_decrypt_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                     ad_buf, AD_LEN, ct_buf, msg_len,
                                     badtag_buf, dec_buf);
    return aes_128_gcm_get_block_calls();
}

static uint32_t probe_256_block_calls_encrypt_auth(size_t msg_len)
{
    aes_gcm_counters_reset();
    aes_256_gcm_encrypt_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    return aes_256_gcm_get_block_calls();
}

static uint32_t probe_256_block_calls_decrypt_verify(size_t msg_len)
{
    aes_gcm_counters_reset();
    (void)aes_256_gcm_decrypt_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                     ad_buf, AD_LEN, ct_buf, msg_len,
                                     tag_buf, dec_buf);
    return aes_256_gcm_get_block_calls();
}

static uint32_t probe_256_block_calls_decrypt_verify_bad(size_t msg_len)
{
    aes_gcm_counters_reset();
    (void)aes_256_gcm_decrypt_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                     ad_buf, AD_LEN, ct_buf, msg_len,
                                     badtag_buf, dec_buf);
    return aes_256_gcm_get_block_calls();
}

static uint32_t probe_rijndael256_block_calls_decrypt_verify_bad(size_t msg_len)
{
    rijndael256_gcm_counters_reset();
    (void)rijndael256_gcm_decrypt_verify(bench_key_rijndael256,
                                         bench_nonce_rijndael256,
                                         ad_buf, AD_LEN, ct_buf, msg_len,
                                         badtag_buf_r256, dec_buf);
    return rijndael256_gcm_get_block_calls();
}

// correctness

static void correctness_128(void)
{
    static const uint8_t test_pt[] = "Hello, AES-128-GCM!";
    uint8_t our_ct[sizeof(test_pt) - 1U];
    uint8_t our_tag[AES_GCM_TAG_LEN];
    uint8_t our_dec[sizeof(test_pt)];
    uint8_t psa_out[(sizeof(test_pt) - 1U) + AES_GCM_TAG_LEN];
    uint8_t psa_ct[sizeof(test_pt) - 1U];
    uint8_t psa_tag[AES_GCM_TAG_LEN];
    uint8_t psa_dec[sizeof(test_pt)];
    size_t out_len = 0;
    size_t dec_len = 0;
    psa_key_id_t key_id;
    psa_status_t st;
    int rc;

    printk("[AES-128-GCM]\n");
    printk("  PT: \"%s\"\n", test_pt);

    aes_128_gcm_encrypt_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                             NULL, 0,
                             test_pt, sizeof(test_pt) - 1U,
                             our_ct, our_tag);
    rc = aes_128_gcm_decrypt_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                    NULL, 0,
                                    our_ct, sizeof(test_pt) - 1U,
                                    our_tag, our_dec);
    our_dec[sizeof(test_pt) - 1U] = '\0';

    printk("  [Our implementation]\n");
    print_hex("    CT:  ", our_ct, sizeof(test_pt) - 1U);
    print_hex("    TAG: ", our_tag, AES_GCM_TAG_LEN);
    printk("    DEC: %s\n", our_dec);
    printk("    verify: %s\n", rc == 0 ? "OK" : "FAIL");

    if (!psa_import_aes_key(bench_key_128, sizeof(bench_key_128), 128U, &key_id)) {
        printk("\n");
        return;
    }

    st = psa_aead_encrypt(key_id, PSA_ALG_GCM,
                          bench_nonce, sizeof(bench_nonce),
                          NULL, 0,
                          test_pt, sizeof(test_pt) - 1U,
                          psa_out, sizeof(psa_out), &out_len);
    if (st != PSA_SUCCESS) {
        printk("  [PSA]\n    encrypt failed: %d\n\n", (int)st);
        psa_destroy_key(key_id);
        return;
    }

    memcpy(psa_ct, psa_out, sizeof(test_pt) - 1U);
    memcpy(psa_tag, psa_out + (sizeof(test_pt) - 1U), AES_GCM_TAG_LEN);

    st = psa_aead_decrypt(key_id, PSA_ALG_GCM,
                          bench_nonce, sizeof(bench_nonce),
                          NULL, 0,
                          psa_out, out_len,
                          psa_dec, sizeof(psa_dec), &dec_len);
    psa_dec[sizeof(test_pt) - 1U] = '\0';

    printk("  [PSA Crypto]\n");
    print_hex("    CT:  ", psa_ct, sizeof(test_pt) - 1U);
    print_hex("    TAG: ", psa_tag, AES_GCM_TAG_LEN);
    printk("    DEC: %s\n", psa_dec);
    printk("    verify: %s\n", st == PSA_SUCCESS ? "OK" : "FAIL");

    printk("  [CT match]  %s\n",
           memcmp(our_ct, psa_ct, sizeof(test_pt) - 1U) == 0 ? "OK" : "MISMATCH");
    printk("  [TAG match] %s\n\n",
           memcmp(our_tag, psa_tag, AES_GCM_TAG_LEN) == 0 ? "OK" : "MISMATCH");

    psa_destroy_key(key_id);
}

static void correctness_256(void)
{
    static const uint8_t test_pt[] = "Hello, AES-256-GCM!";
    uint8_t our_ct[sizeof(test_pt) - 1U];
    uint8_t our_tag[AES_GCM_TAG_LEN];
    uint8_t our_dec[sizeof(test_pt)];
    uint8_t psa_out[(sizeof(test_pt) - 1U) + AES_GCM_TAG_LEN];
    uint8_t psa_ct[sizeof(test_pt) - 1U];
    uint8_t psa_tag[AES_GCM_TAG_LEN];
    uint8_t psa_dec[sizeof(test_pt)];
    size_t out_len = 0;
    size_t dec_len = 0;
    psa_key_id_t key_id;
    psa_status_t st;
    int rc;

    printk("[AES-256-GCM]\n");
    printk("  PT: \"%s\"\n", test_pt);

    aes_256_gcm_encrypt_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                             NULL, 0,
                             test_pt, sizeof(test_pt) - 1U,
                             our_ct, our_tag);
    rc = aes_256_gcm_decrypt_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                    NULL, 0,
                                    our_ct, sizeof(test_pt) - 1U,
                                    our_tag, our_dec);
    our_dec[sizeof(test_pt) - 1U] = '\0';

    printk("  [Our implementation]\n");
    print_hex("    CT:  ", our_ct, sizeof(test_pt) - 1U);
    print_hex("    TAG: ", our_tag, AES_GCM_TAG_LEN);
    printk("    DEC: %s\n", our_dec);
    printk("    verify: %s\n", rc == 0 ? "OK" : "FAIL");

    if (!psa_import_aes_key(bench_key_256, sizeof(bench_key_256), 256U, &key_id)) {
        printk("\n");
        return;
    }

    st = psa_aead_encrypt(key_id, PSA_ALG_GCM,
                          bench_nonce, sizeof(bench_nonce),
                          NULL, 0,
                          test_pt, sizeof(test_pt) - 1U,
                          psa_out, sizeof(psa_out), &out_len);
    if (st != PSA_SUCCESS) {
        printk("  [PSA]\n    encrypt failed: %d\n\n", (int)st);
        psa_destroy_key(key_id);
        return;
    }

    memcpy(psa_ct, psa_out, sizeof(test_pt) - 1U);
    memcpy(psa_tag, psa_out + (sizeof(test_pt) - 1U), AES_GCM_TAG_LEN);

    st = psa_aead_decrypt(key_id, PSA_ALG_GCM,
                          bench_nonce, sizeof(bench_nonce),
                          NULL, 0,
                          psa_out, out_len,
                          psa_dec, sizeof(psa_dec), &dec_len);
    psa_dec[sizeof(test_pt) - 1U] = '\0';

    printk("  [PSA Crypto]\n");
    print_hex("    CT:  ", psa_ct, sizeof(test_pt) - 1U);
    print_hex("    TAG: ", psa_tag, AES_GCM_TAG_LEN);
    printk("    DEC: %s\n", psa_dec);
    printk("    verify: %s\n", st == PSA_SUCCESS ? "OK" : "FAIL");

    printk("  [CT match]  %s\n",
           memcmp(our_ct, psa_ct, sizeof(test_pt) - 1U) == 0 ? "OK" : "MISMATCH");
    printk("  [TAG match] %s\n\n",
           memcmp(our_tag, psa_tag, AES_GCM_TAG_LEN) == 0 ? "OK" : "MISMATCH");

    psa_destroy_key(key_id);
}

static void correctness_rijndael256(void)
{
    static const uint8_t test_pt[] = "Hello, Rijndael-256-GCM!";
    uint8_t our_ct[sizeof(test_pt) - 1U];
    uint8_t our_tag[RIJNDAEL256_GCM_TAG_LEN];
    uint8_t our_dec[sizeof(test_pt)];
    uint8_t tampered_ct[sizeof(test_pt) - 1U];
    int rc, rc_tamper;

    printk("[Rijndael-256-GCM]\n");
    printk("  PT: \"%s\"\n", test_pt);

    rijndael256_gcm_encrypt_auth(bench_key_rijndael256, bench_nonce_rijndael256, NULL, 0,
                                 test_pt, sizeof(test_pt) - 1U,
                                 our_ct, our_tag);
    rc = rijndael256_gcm_decrypt_verify(bench_key_rijndael256, bench_nonce_rijndael256, NULL, 0,
                                        our_ct, sizeof(test_pt) - 1U,
                                        our_tag, our_dec);
    our_dec[sizeof(test_pt) - 1U] = '\0';

    printk("  [Our implementation]\n");
    print_hex("    CT:  ", our_ct, sizeof(test_pt) - 1U);
    print_hex("    TAG: ", our_tag, RIJNDAEL256_GCM_TAG_LEN);
    printk("    DEC: \"%s\"\n", our_dec);
    printk("    verify(same):    [%s] %s\n",
           rc == 1 ? "PASS" : "FAIL",
           rc == 1 ? "MATCH" : "MISMATCH (wrong!)");

    memcpy(tampered_ct, our_ct, sizeof(test_pt) - 1U);
    tampered_ct[0] ^= 0x01;
    rc_tamper = rijndael256_gcm_decrypt_verify(bench_key_rijndael256, bench_nonce_rijndael256, NULL, 0,
                                               tampered_ct, sizeof(test_pt) - 1U,
                                               our_tag, our_dec);
    printk("    verify(tampered):[%s] %s\n\n",
           rc_tamper == 0 ? "PASS" : "FAIL",
           rc_tamper == 0 ? "MISMATCH (correct)" : "MATCH (wrong!)");
}

void verify_correctness(void)
{
    printk("--- Correctness ---\n\n");
    correctness_128();
    correctness_256();
    correctness_rijndael256();
}

// AES-128 benchmarks

static void bench_128_auth_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    aes_128_gcm_ctr_crypt(bench_key_128, bench_nonce, pt_buf, msg_len, ct_buf);
    block_calls = probe_128_block_calls_auth_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        aes_128_gcm_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                         ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        aes_128_gcm_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                         ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "auth only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_128_verify_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    aes_128_gcm_encrypt_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    block_calls = probe_128_block_calls_verify_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)aes_128_gcm_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                 ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        (void)aes_128_gcm_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                 ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "verify only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_128_encrypt_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    block_calls = probe_128_block_calls_encrypt_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        aes_128_gcm_ctr_crypt(bench_key_128, bench_nonce, pt_buf, msg_len, ct_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        aes_128_gcm_ctr_crypt(bench_key_128, bench_nonce, pt_buf, msg_len, ct_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "encrypt only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_128_decrypt_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    aes_128_gcm_ctr_crypt(bench_key_128, bench_nonce, pt_buf, msg_len, ct_buf);
    block_calls = probe_128_block_calls_decrypt_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        aes_128_gcm_ctr_crypt(bench_key_128, bench_nonce, ct_buf, msg_len, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        aes_128_gcm_ctr_crypt(bench_key_128, bench_nonce, ct_buf, msg_len, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "decrypt only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_128_psa_encrypt(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    psa_key_id_t key_id;
    static uint8_t out[MAX_MSG_LEN + AES_GCM_TAG_LEN];
    size_t out_len = 0;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);

    if (!psa_import_aes_key(bench_key_128, sizeof(bench_key_128), 128U, &key_id)) {
        return;
    }
    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)psa_aead_encrypt(key_id, PSA_ALG_GCM,
                               bench_nonce, sizeof(bench_nonce),
                               ad_buf, AD_LEN, pt_buf, msg_len,
                               out, sizeof(out), &out_len);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        (void)psa_aead_encrypt(key_id, PSA_ALG_GCM,
                               bench_nonce, sizeof(bench_nonce),
                               ad_buf, AD_LEN, pt_buf, msg_len,
                               out, sizeof(out), &out_len);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns\n", "psa encrypt",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS));
    psa_destroy_key(key_id);
}

static void bench_128_psa_decrypt(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    psa_key_id_t key_id;
    static uint8_t enc[MAX_MSG_LEN + AES_GCM_TAG_LEN];
    static uint8_t dec[MAX_MSG_LEN];
    size_t enc_len = 0, dec_len = 0;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);

    if (!psa_import_aes_key(bench_key_128, sizeof(bench_key_128), 128U, &key_id)) {
        return;
    }
    (void)psa_aead_encrypt(key_id, PSA_ALG_GCM,
                           bench_nonce, sizeof(bench_nonce),
                           ad_buf, AD_LEN, pt_buf, msg_len,
                           enc, sizeof(enc), &enc_len);
    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)psa_aead_decrypt(key_id, PSA_ALG_GCM,
                               bench_nonce, sizeof(bench_nonce),
                               ad_buf, AD_LEN, enc, enc_len,
                               dec, sizeof(dec), &dec_len);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        (void)psa_aead_decrypt(key_id, PSA_ALG_GCM,
                               bench_nonce, sizeof(bench_nonce),
                               ad_buf, AD_LEN, enc, enc_len,
                               dec, sizeof(dec), &dec_len);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns\n", "psa decrypt",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS));
    psa_destroy_key(key_id);
}

// AES-256 benchmarks

static void bench_256_auth_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    aes_256_gcm_ctr_crypt(bench_key_256, bench_nonce, pt_buf, msg_len, ct_buf);
    block_calls = probe_256_block_calls_auth_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        aes_256_gcm_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                         ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        aes_256_gcm_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                         ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "auth only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_256_verify_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    aes_256_gcm_encrypt_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    block_calls = probe_256_block_calls_verify_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)aes_256_gcm_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                 ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        (void)aes_256_gcm_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                 ad_buf, AD_LEN, ct_buf, msg_len, tag_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "verify only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_256_encrypt_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    block_calls = probe_256_block_calls_encrypt_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        aes_256_gcm_ctr_crypt(bench_key_256, bench_nonce, pt_buf, msg_len, ct_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        aes_256_gcm_ctr_crypt(bench_key_256, bench_nonce, pt_buf, msg_len, ct_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "encrypt only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_256_decrypt_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    aes_256_gcm_ctr_crypt(bench_key_256, bench_nonce, pt_buf, msg_len, ct_buf);
    block_calls = probe_256_block_calls_decrypt_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        aes_256_gcm_ctr_crypt(bench_key_256, bench_nonce, ct_buf, msg_len, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        aes_256_gcm_ctr_crypt(bench_key_256, bench_nonce, ct_buf, msg_len, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "decrypt only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_256_psa_encrypt(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    psa_key_id_t key_id;
    static uint8_t out[MAX_MSG_LEN + AES_GCM_TAG_LEN];
    size_t out_len = 0;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);

    if (!psa_import_aes_key(bench_key_256, sizeof(bench_key_256), 256U, &key_id)) {
        return;
    }
    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)psa_aead_encrypt(key_id, PSA_ALG_GCM,
                               bench_nonce, sizeof(bench_nonce),
                               ad_buf, AD_LEN, pt_buf, msg_len,
                               out, sizeof(out), &out_len);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        (void)psa_aead_encrypt(key_id, PSA_ALG_GCM,
                               bench_nonce, sizeof(bench_nonce),
                               ad_buf, AD_LEN, pt_buf, msg_len,
                               out, sizeof(out), &out_len);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns\n", "psa encrypt",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS));
    psa_destroy_key(key_id);
}

static void bench_256_psa_decrypt(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    psa_key_id_t key_id;
    static uint8_t enc[MAX_MSG_LEN + AES_GCM_TAG_LEN];
    static uint8_t dec[MAX_MSG_LEN];
    size_t enc_len = 0, dec_len = 0;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);

    if (!psa_import_aes_key(bench_key_256, sizeof(bench_key_256), 256U, &key_id)) {
        return;
    }
    (void)psa_aead_encrypt(key_id, PSA_ALG_GCM,
                           bench_nonce, sizeof(bench_nonce),
                           ad_buf, AD_LEN, pt_buf, msg_len,
                           enc, sizeof(enc), &enc_len);
    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)psa_aead_decrypt(key_id, PSA_ALG_GCM,
                               bench_nonce, sizeof(bench_nonce),
                               ad_buf, AD_LEN, enc, enc_len,
                               dec, sizeof(dec), &dec_len);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        (void)psa_aead_decrypt(key_id, PSA_ALG_GCM,
                               bench_nonce, sizeof(bench_nonce),
                               ad_buf, AD_LEN, enc, enc_len,
                               dec, sizeof(dec), &dec_len);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns\n", "psa decrypt",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS));
    psa_destroy_key(key_id);
}

/*
 * COMBINED AND BAD-TAG ROWS (added).
 *
 * Everything above this point times an ISOLATED PIECE: encrypt only, auth
 * only, decrypt only, verify only.  Nothing timed a whole AEAD operation, and
 * nothing timed a rejection, so the paper's AES numbers had to be produced by
 * hand: "GCM (CTR)" + "GCM (GHASH)" added together for encryption, and that
 * same sum reused for decryption.
 *
 * Adding two separately timed halves over-counts, because each half pays its
 * own call, its own AES key schedule and its own H / J0 derivation.  And
 * decryption is genuinely different work: GCM open is Verify-then-Dec, so a
 * valid open is GHASH + CTR while a REJECTED open is GHASH only and is
 * therefore materially cheaper.  These three rows measure exactly that:
 *
 *     "encrypt+auth"           whole seal
 *     "decrypt+verify"         whole valid open
 *     "decrypt+verify bad tag" whole open of a record with one tag bit flipped
 *
 * Labels match the ones the Rijndael-256 block in this file already uses, so
 * the three ciphers print the same row names under their own headers.  No
 * existing row, label or format is touched.
 */

static void bench_128_encrypt_auth(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    block_calls = probe_128_block_calls_encrypt_auth(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        aes_128_gcm_encrypt_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                 ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        aes_128_gcm_encrypt_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                 ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "encrypt+auth",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_128_decrypt_verify(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;
    int rc = -1;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    aes_128_gcm_encrypt_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    block_calls = probe_128_block_calls_decrypt_verify(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)aes_128_gcm_decrypt_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                         ad_buf, AD_LEN, ct_buf, msg_len,
                                         tag_buf, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rc = aes_128_gcm_decrypt_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                        ad_buf, AD_LEN, ct_buf, msg_len,
                                        tag_buf, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]  verify=%s\n",
           "decrypt+verify",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls,
           rc == 0 ? "OK" : "FAIL");
}

static void bench_128_decrypt_verify_bad(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;
    int rc = 0;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    aes_128_gcm_encrypt_auth(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    memcpy(badtag_buf, tag_buf, sizeof(badtag_buf));
    badtag_buf[0] ^= 1u;
    block_calls = probe_128_block_calls_decrypt_verify_bad(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)aes_128_gcm_decrypt_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                         ad_buf, AD_LEN, ct_buf, msg_len,
                                         badtag_buf, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rc = aes_128_gcm_decrypt_verify(bench_key_128, bench_nonce, AES_GCM_NONCE_LEN,
                                       ad_buf, AD_LEN, ct_buf, msg_len,
                                       badtag_buf, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    /* reject=OK means the forgery was refused, which is the correct outcome */
    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]  reject=%s\n",
           "decrypt+verify bad tag",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls,
           rc != 0 ? "OK" : "FAIL(accepted!)");
}

static void bench_256_encrypt_auth(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    block_calls = probe_256_block_calls_encrypt_auth(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        aes_256_gcm_encrypt_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                 ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        aes_256_gcm_encrypt_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                 ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "encrypt+auth",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_256_decrypt_verify(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;
    int rc = -1;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    aes_256_gcm_encrypt_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    block_calls = probe_256_block_calls_decrypt_verify(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)aes_256_gcm_decrypt_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                         ad_buf, AD_LEN, ct_buf, msg_len,
                                         tag_buf, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rc = aes_256_gcm_decrypt_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                        ad_buf, AD_LEN, ct_buf, msg_len,
                                        tag_buf, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]  verify=%s\n",
           "decrypt+verify",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls,
           rc == 0 ? "OK" : "FAIL");
}

static void bench_256_decrypt_verify_bad(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;
    int rc = 0;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    aes_256_gcm_encrypt_auth(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                             ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf);
    memcpy(badtag_buf, tag_buf, sizeof(badtag_buf));
    badtag_buf[0] ^= 1u;
    block_calls = probe_256_block_calls_decrypt_verify_bad(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)aes_256_gcm_decrypt_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                         ad_buf, AD_LEN, ct_buf, msg_len,
                                         badtag_buf, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rc = aes_256_gcm_decrypt_verify(bench_key_256, bench_nonce, AES_GCM_NONCE_LEN,
                                       ad_buf, AD_LEN, ct_buf, msg_len,
                                       badtag_buf, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]  reject=%s\n",
           "decrypt+verify bad tag",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls,
           rc != 0 ? "OK" : "FAIL(accepted!)");
}

// Rijndael-256 benchmarks

static void bench_rijndael256_auth_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                               pt_buf, msg_len, ct_buf);
    block_calls = probe_rijndael256_block_calls_auth_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        rijndael256_gcm_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rijndael256_gcm_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "auth only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_rijndael256_verify_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    rijndael256_gcm_encrypt_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf_r256);
    block_calls = probe_rijndael256_block_calls_verify_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)rijndael256_gcm_verify(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        (void)rijndael256_gcm_verify(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "verify only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_rijndael256_encrypt_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    block_calls = probe_rijndael256_block_calls_encrypt_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                                   pt_buf, msg_len, ct_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                                   pt_buf, msg_len, ct_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "encrypt only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_rijndael256_decrypt_only(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                               pt_buf, msg_len, ct_buf);
    block_calls = probe_rijndael256_block_calls_decrypt_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                                   ct_buf, msg_len, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                                   ct_buf, msg_len, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "decrypt only",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_rijndael256_encrypt_auth(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    block_calls = probe_rijndael256_block_calls_encrypt_auth(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        rijndael256_gcm_encrypt_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf_r256);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rijndael256_gcm_encrypt_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf_r256);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "encrypt+auth",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_rijndael256_precompute(void)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    rijndael256_gcm_ctx_t ctx;
    uint32_t block_calls;

    rijndael256_gcm_counters_reset();
    rijndael256_gcm_precompute(bench_key_rijndael256, &ctx);
    block_calls = rijndael256_gcm_get_block_calls();

    for (int i = 0; i < WARMUP_ITERS; ++i)
        rijndael256_gcm_precompute(bench_key_rijndael256, &ctx);
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rijndael256_gcm_precompute(bench_key_rijndael256, &ctx);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "precompute",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_rijndael256_auth_no_precompute(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    rijndael256_gcm_ctx_t ctx;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                               pt_buf, msg_len, ct_buf);
    rijndael256_gcm_precompute(bench_key_rijndael256, &ctx);

    rijndael256_gcm_counters_reset();
    rijndael256_gcm_auth_online(&ctx, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
    block_calls = rijndael256_gcm_get_block_calls();

    for (int i = 0; i < WARMUP_ITERS; ++i)
        rijndael256_gcm_auth_online(&ctx, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rijndael256_gcm_auth_online(&ctx, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "auth w/o precompute",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_rijndael256_verify_no_precompute(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    rijndael256_gcm_ctx_t ctx;
    uint32_t block_calls;
    volatile int rc = 1;

    fill_pattern(pt_buf, msg_len);
    rijndael256_gcm_encrypt_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf_r256);
    rijndael256_gcm_precompute(bench_key_rijndael256, &ctx);

    rijndael256_gcm_counters_reset();
    rijndael256_gcm_verify_online(&ctx, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
    block_calls = rijndael256_gcm_get_block_calls();

    for (int i = 0; i < WARMUP_ITERS; ++i)
        rijndael256_gcm_verify_online(&ctx, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rc = rijndael256_gcm_verify_online(&ctx, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]  verify=%s\n",
           "verify w/o precompute",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls,
           rc == 1 ? "OK" : "FAIL");
}

static void bench_rijndael256_decrypt_verify(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;
    int rc = 1;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    rijndael256_gcm_encrypt_auth(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, pt_buf, msg_len, ct_buf, tag_buf_r256);
    block_calls = probe_rijndael256_block_calls_decrypt_verify(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)rijndael256_gcm_decrypt_verify(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rc = rijndael256_gcm_decrypt_verify(bench_key_rijndael256, bench_nonce_rijndael256, ad_buf, AD_LEN, ct_buf, msg_len, tag_buf_r256, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]  verify=%s\n",
           "decrypt+verify",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls,
           rc == 1 ? "OK" : "FAIL");
}

/* Forged-record cost for the wide-GCM reference.  It was the only one of the
 * three ciphers in this file with a combined decrypt+verify row but no
 * rejection row, so the cost of refusing a forgery was unmeasured here too. */
static void bench_rijndael256_decrypt_verify_bad(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    uint32_t block_calls;
    int rc = 1;

    fill_pattern(pt_buf, msg_len);
    fill_pattern(ad_buf, AD_LEN);
    rijndael256_gcm_encrypt_auth(bench_key_rijndael256, bench_nonce_rijndael256,
                                 ad_buf, AD_LEN, pt_buf, msg_len,
                                 ct_buf, tag_buf_r256);
    memcpy(badtag_buf_r256, tag_buf_r256, sizeof(badtag_buf_r256));
    badtag_buf_r256[0] ^= 1u;
    block_calls = probe_rijndael256_block_calls_decrypt_verify_bad(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        (void)rijndael256_gcm_decrypt_verify(bench_key_rijndael256,
                                             bench_nonce_rijndael256,
                                             ad_buf, AD_LEN, ct_buf, msg_len,
                                             badtag_buf_r256, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rc = rijndael256_gcm_decrypt_verify(bench_key_rijndael256,
                                            bench_nonce_rijndael256,
                                            ad_buf, AD_LEN, ct_buf, msg_len,
                                            badtag_buf_r256, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    /* this API returns 1 for accept, 0 for reject (opposite to the AES one) */
    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]  reject=%s\n",
           "decrypt+verify bad tag",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls,
           rc == 0 ? "OK" : "FAIL(accepted!)");
}

static void bench_rijndael256_encrypt_only_no_precompute(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    rijndael256_gcm_ctx_t ctx;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    rijndael256_gcm_precompute(bench_key_rijndael256, &ctx);
    block_calls = probe_rijndael256_block_calls_encrypt_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        rijndael256_gcm_ctr_crypt_online(&ctx, bench_nonce_rijndael256,
                                         pt_buf, msg_len, ct_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rijndael256_gcm_ctr_crypt_online(&ctx, bench_nonce_rijndael256,
                                         pt_buf, msg_len, ct_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "enc w/o precompute",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

static void bench_rijndael256_decrypt_only_no_precompute(size_t msg_len)
{
    timing_t start, end;
    uint64_t total_c = 0, total_ns = 0;
    rijndael256_gcm_ctx_t ctx;
    uint32_t block_calls;

    fill_pattern(pt_buf, msg_len);
    rijndael256_gcm_ctr_crypt(bench_key_rijndael256, bench_nonce_rijndael256,
                               pt_buf, msg_len, ct_buf);
    rijndael256_gcm_precompute(bench_key_rijndael256, &ctx);
    block_calls = probe_rijndael256_block_calls_decrypt_only(msg_len);

    for (int i = 0; i < WARMUP_ITERS; ++i) {
        rijndael256_gcm_ctr_crypt_online(&ctx, bench_nonce_rijndael256,
                                         ct_buf, msg_len, dec_buf);
    }
    for (int i = 0; i < BENCH_ITERS; ++i) {
        start = timing_counter_get();
        rijndael256_gcm_ctr_crypt_online(&ctx, bench_nonce_rijndael256,
                                         ct_buf, msg_len, dec_buf);
        end = timing_counter_get();
        uint64_t c = timing_cycles_get(&start, &end);
        total_c += c; total_ns += timing_cycles_to_ns(c);
    }

    printk("  %-22s: %10llu cycles  |  %10llu ns  [block/op %lu]\n", "dec w/o precompute",
           (unsigned long long)(total_c / BENCH_ITERS),
           (unsigned long long)(total_ns / BENCH_ITERS),
           (unsigned long)block_calls);
}

// top-level entry

void bench_gcm_all(void)
{
    printk("--- Timing ---\n\n");

    for (int s = 0; s < NUM_SIZES; ++s) {
        size_t msg_len = bench_sizes[s];

        printk("[AES-128-GCM]  msg=%u  ad=%d  iters=%d\n",
               (unsigned)msg_len, AD_LEN, BENCH_ITERS);
        printk("  %-22s  %10s    %12s\n", "operation", "cycles", "ns");
        printk("  [Our implementation]\n");
        bench_128_auth_only(msg_len);
        bench_128_verify_only(msg_len);
        bench_128_encrypt_only(msg_len);
        bench_128_decrypt_only(msg_len);
        /* whole-operation rows: no sum of halves needed for the paper */
        bench_128_encrypt_auth(msg_len);
        bench_128_decrypt_verify(msg_len);
        bench_128_decrypt_verify_bad(msg_len);
        printk("  [PSA Crypto]\n");
        bench_128_psa_encrypt(msg_len);
        bench_128_psa_decrypt(msg_len);
        printk("\n");

        printk("[AES-256-GCM]  msg=%u  ad=%d  iters=%d\n",
               (unsigned)msg_len, AD_LEN, BENCH_ITERS);
        printk("  %-22s  %10s    %12s\n", "operation", "cycles", "ns");
        printk("  [Our implementation]\n");
        bench_256_auth_only(msg_len);
        bench_256_verify_only(msg_len);
        bench_256_encrypt_only(msg_len);
        bench_256_decrypt_only(msg_len);
        /* whole-operation rows: no sum of halves needed for the paper */
        bench_256_encrypt_auth(msg_len);
        bench_256_decrypt_verify(msg_len);
        bench_256_decrypt_verify_bad(msg_len);
        printk("  [PSA Crypto]\n");
        bench_256_psa_encrypt(msg_len);
        bench_256_psa_decrypt(msg_len);
        printk("\n");

        printk("[Rijndael-256-GCM]  msg=%u  ad=%d  iters=%d\n",
               (unsigned)msg_len, AD_LEN, BENCH_ITERS);
        printk("  %-22s  %10s    %12s\n", "operation", "cycles", "ns");
        bench_rijndael256_auth_only(msg_len);
        bench_rijndael256_verify_only(msg_len);
        bench_rijndael256_encrypt_only(msg_len);
        bench_rijndael256_decrypt_only(msg_len);
        bench_rijndael256_encrypt_auth(msg_len);
        bench_rijndael256_decrypt_verify(msg_len);
        bench_rijndael256_decrypt_verify_bad(msg_len);
        printk("  [split: precompute key schedule once; timings below exclude precompute]\n");
        bench_rijndael256_precompute();
        bench_rijndael256_auth_no_precompute(msg_len);
        bench_rijndael256_verify_no_precompute(msg_len);
        bench_rijndael256_encrypt_only_no_precompute(msg_len);
        bench_rijndael256_decrypt_only_no_precompute(msg_len);
        printk("\n");
    }

    printk("--- Benchmark complete ---\n");
}
