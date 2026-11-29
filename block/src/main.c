#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include <mbedtls/aes.h>
#include "rijndael256.h"
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "butterknife.h"
#include "internal-forkskinny.h"
#include "deoxysbc256_opt.h"
#include "tweakableBC.h"

// (deoxysi/)

// (deoxysi128/deoxysi128/ref)

// (deoxysi256/deoxysi256/ref)

#define WARMUP_ITERS  10
#define BENCH_ITERS   100

static volatile uint8_t sink;

static const uint8_t key_16[16] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};
static const uint8_t key_32[32] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
};
static const uint8_t plaintext[16] = {
    0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
    0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
};
static const uint8_t plaintext_32[32] = {
    0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
    0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34,
    0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
    0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
};
static const uint8_t nonce_8[8] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07
};

static void print_hex(const char *label, const uint8_t *data, size_t len)
{
    printk("  %-30s : ", label);
    for (size_t i = 0; i < len; i++) printk("%02x", data[i]);
    printk("\n");
}

#define BENCH_BEGIN(name_)                                  \
    do {                                                    \
        const char *_name = (name_);                        \
        timing_t _start, _end;                              \
        uint64_t _total_c = 0, _total_ns = 0;

#define BENCH_WARMUP(call_)                                 \
        for (int _i = 0; _i < WARMUP_ITERS; _i++) { call_; }

#define BENCH_MEASURE(call_)                                \
        for (int _i = 0; _i < BENCH_ITERS; _i++) {         \
            _start = timing_counter_get();                  \
            call_;                                          \
            _end = timing_counter_get();                    \
            uint64_t _c = timing_cycles_get(&_start, &_end);\
            _total_c  += _c;                                \
            _total_ns += timing_cycles_to_ns(_c);           \
        }

#define BENCH_END()                                         \
        printk("  %-30s : %10" PRIu64 " cycles | %10" PRIu64 " ns\n", \
               _name,                                       \
               _total_c  / BENCH_ITERS,                     \
               _total_ns / BENCH_ITERS);                    \
    } while (0)

static void bench_forkskinny128_256_1leg(void)
{
    uint8_t out_right[16];

    BENCH_BEGIN("ForkSkinny-128-256 1-leg")
    BENCH_WARMUP(forkskinny_128_256_encrypt(key_32, NULL, out_right, plaintext))
    BENCH_MEASURE(forkskinny_128_256_encrypt(key_32, NULL, out_right, plaintext))
    sink ^= out_right[0];
    BENCH_END();
}

static void bench_forkskinny128_256_2leg(void)
{
    uint8_t out_left[16], out_right[16];

    BENCH_BEGIN("ForkSkinny-128-256 2-leg")
    BENCH_WARMUP(forkskinny_128_256_encrypt(key_32, out_left, out_right, plaintext))
    BENCH_MEASURE(forkskinny_128_256_encrypt(key_32, out_left, out_right, plaintext))
    sink ^= out_left[0] ^ out_right[0];
    BENCH_END();
}

static void bench_deoxysbc(void)
{
    uint8_t output[16];
    uint8_t tk[32];
    memcpy(tk, key_32, 32);

    BENCH_BEGIN("Deoxys-BC")
    BENCH_WARMUP(aesTweakEncrypt(256, plaintext, tk, output))
    BENCH_MEASURE(aesTweakEncrypt(256, plaintext, tk, output))
    sink ^= output[0];
    BENCH_END();
}

static void bench_deoxysbc_opt_full(void)
{
    uint8_t output[16];

    BENCH_BEGIN("Deoxys-BC opt (full)")
    BENCH_WARMUP(deoxysbc256_encrypt_full(key_32, plaintext, output))
    BENCH_MEASURE(deoxysbc256_encrypt_full(key_32, plaintext, output))
    sink ^= output[0];
    BENCH_END();
}

static void bench_deoxysbc_opt_pre(void)
{
    uint8_t output[16];
    deoxysbc256_ctx_t ctx;
    deoxysbc256_precompute_tk1(&ctx, key_32);

    BENCH_BEGIN("Deoxys-BC opt (pre TK1)")
    BENCH_WARMUP(deoxysbc256_encrypt(&ctx, key_32 + 16, plaintext, output))
    BENCH_MEASURE(deoxysbc256_encrypt(&ctx, key_32 + 16, plaintext, output))
    sink ^= output[0];
    BENCH_END();
}

static void bench_butterknife256(uint8_t num_branches, const char *label)
{
    uint8_t output[16];
    uint32_t rtk[4 * 16];
    butterknife_256_precompute_rtk(key_32, rtk, num_branches);

    BENCH_BEGIN(label)
    BENCH_WARMUP(butterknife_256_encrypt_w_rtk(rtk, output, plaintext, num_branches))
    BENCH_MEASURE(butterknife_256_encrypt_w_rtk(rtk, output, plaintext, num_branches))
    sink ^= output[0];
    BENCH_END();
}

static void bench_aes128(void)
{
    uint8_t output[16];
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key_16, 128);

    BENCH_BEGIN("AES-128")
    BENCH_WARMUP(mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, plaintext, output))
    BENCH_MEASURE(mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, plaintext, output))
    sink ^= output[0];
    BENCH_END();

    mbedtls_aes_free(&ctx);
}

static void bench_aes256(void)
{
    uint8_t output[16];
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key_32, 256);

    BENCH_BEGIN("AES-256")
    BENCH_WARMUP(mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, plaintext, output))
    BENCH_MEASURE(mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, plaintext, output))
    sink ^= output[0];
    BENCH_END();

    mbedtls_aes_free(&ctx);
}

static void bench_rijndael256(void)
{
    uint8_t output[32];
    rijndael256_ctx_t ctx;
    rijndael256_set_key(&ctx, key_32);

    BENCH_BEGIN("Rijndael-256")
    BENCH_WARMUP(rijndael256_encrypt(&ctx, plaintext_32, output))
    BENCH_MEASURE(rijndael256_encrypt(&ctx, plaintext_32, output))
    sink ^= output[0];
    BENCH_END();
}

int main(void)
{
    timing_init();
    timing_start();

    printk("=== Block Primitive Benchmark ===\n");
    printk("Single block (16 bytes), key schedule pre-computed\n");
    printk("iters=%d, warmup=%d\n\n", BENCH_ITERS, WARMUP_ITERS);
    printk("  %-30s   %10s     %10s\n", "Primitive", "avg cycles", "avg ns");
    printk("  %-30s   %10s     %10s\n",
           "------------------------------", "----------", "----------");

    bench_forkskinny128_256_1leg();
    bench_forkskinny128_256_2leg();
    bench_deoxysbc();
    bench_deoxysbc_opt_full();
    bench_deoxysbc_opt_pre();
    bench_butterknife256(1, "Butterknife-256 1-leg");
    bench_butterknife256(7, "Butterknife-256 7-leg");
    bench_butterknife256(8, "Butterknife-256 8-leg");
    bench_aes128();
    bench_aes256();
    bench_rijndael256();
    timing_stop();

    printk("\nDone (sink=%u).\n", sink);
    return 0;
}
