#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "telemetry_crypto.h"

/* Fixed inputs are solely for repeatable functional testing. */
int main(void)
{
    const uint8_t key[16] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint8_t message[] = "TELEMETRY library self-test";
    const uint8_t ad[] = "example metadata";
    uint8_t ciphertext[sizeof message], recovered[sizeof message];
    uint8_t tag[AEAD_V8_DOWN_TAG_LEN], siv[AEAD_V8_UP_SIV_LEN];
    uint8_t l[16], r[16], l2[16], r2[16];
    supersonic256_bk_star_ctx_t mac;
    aead_bk_v8_ctx_t bk;
    aead_fs_v8_ctx_t fs;

    supersonic_256_bk_deoxys_opt_precompute(key, &mac);
    supersonic_256_bk_deoxys_opt_compute(&mac, l, r, message, sizeof message);
    supersonic_256_butterknife_deoxys_opt(key, l2, r2, message, sizeof message);
    if (memcmp(l, l2, sizeof l) || memcmp(r, r2, sizeof r)) return 1;

    if (!aead_bk_v8_precompute(key, &bk) || !aead_bk_v8_set_epoch(&bk, 1, 1)) return 2;
    if (!aead_bk_v8_down_seal(&bk, 1, ad, sizeof ad, message, sizeof message, ciphertext, tag) ||
        !aead_bk_v8_down_open(&bk, 1, ad, sizeof ad, ciphertext, sizeof ciphertext, tag, recovered) ||
        memcmp(message, recovered, sizeof message)) return 3;
    if (!aead_bk_v8_up_seal(&bk, 2, ad, sizeof ad, message, sizeof message, ciphertext, siv) ||
        !aead_bk_v8_up_open(&bk, 2, ad, sizeof ad, ciphertext, sizeof ciphertext, siv, recovered) ||
        memcmp(message, recovered, sizeof message)) return 4;

    if (!aead_fs_v8_precompute(key, &fs) || !aead_fs_v8_set_epoch(&fs, 1, 1)) return 5;
    if (!aead_fs_v8_down_seal(&fs, 1, ad, sizeof ad, message, sizeof message, ciphertext, tag) ||
        !aead_fs_v8_down_open(&fs, 1, ad, sizeof ad, ciphertext, sizeof ciphertext, tag, recovered) ||
        memcmp(message, recovered, sizeof message)) return 6;
    if (!aead_fs_v8_up_seal(&fs, 2, ad, sizeof ad, message, sizeof message, ciphertext, siv) ||
        !aead_fs_v8_up_open(&fs, 2, ad, sizeof ad, ciphertext, sizeof ciphertext, siv, recovered) ||
        memcmp(message, recovered, sizeof message)) return 7;

    puts("TELEMETRY cryptographic library: functional self-test passed");
    return 0;
}
