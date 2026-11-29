/*
 * aead_ascon.c - thin adapter from the eBACS AEAD interface exposed by
 * ascon-c to the seal/open shape used by the benchmark apps.
 *
 * See aead_ascon.h for why the tag stays contiguous with the ciphertext and
 * why there is no precompute variant.
 */
#include "aead_ascon.h"

/* eBACS AEAD interface, implemented by
 * ascon-c/crypto_aead/asconaead128/<impl>/aead.c. Taken from the canonical
 * header rather than re-declared locally: ascon-c's own aead.c includes it
 * too, so the directory is on the include path regardless, and a hand-copied
 * prototype could drift out of sync without the compiler noticing. */
#include "crypto_aead.h"

static void ascon_wipe(uint8_t *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n-- != 0u) *v++ = 0u;
}

void aead_ascon_seal(const uint8_t key[AEAD_ASCON_KEY_LEN],
                     const uint8_t npub[AEAD_ASCON_NPUB_LEN],
                     const uint8_t *pt, size_t len, uint8_t *ct)
{
    unsigned long long clen;
    crypto_aead_encrypt(ct, &clen, pt, (unsigned long long)len,
                        NULL, 0, NULL, npub, key);
}

int aead_ascon_open(const uint8_t key[AEAD_ASCON_KEY_LEN],
                    const uint8_t npub[AEAD_ASCON_NPUB_LEN],
                    const uint8_t *ct, size_t len, uint8_t *pt)
{
    unsigned long long mlen;
    if (crypto_aead_decrypt(pt, &mlen, NULL, ct,
                            (unsigned long long)len + AEAD_ASCON_TAG_LEN,
                            NULL, 0, npub, key) != 0) {
        ascon_wipe(pt, len);
        return 0;
    }
    return 1;
}
