/*
 * aead_ascon.h - Ascon-AEAD128 (NIST SP 800-232) baseline for the
 * device<->server benchmark.
 *
 * Ascon is NOT a fourth backend for the constructions in aead.h: it is a
 * permutation-based duplex AEAD with no tweakable block cipher inside, so
 * there is nothing to plug into GCTR-3 or Supersonic*. It enters the table as
 * a standalone reference row.
 *
 * Consequences for the benchmark, all deliberate:
 *
 *   - ONE algorithm covers both channel directions. Ascon has no Enc-then-MAC
 *     vs MAC-then-Enc distinction, so there is no GCM/SIV split to make: seal
 *     and open are the same construction whichever way the packet travels.
 *
 *   - NO KEY SCHEDULE, and therefore no precompute API. Key setup is two
 *     64-bit loads assigned straight into the state, so nothing can be hoisted
 *     out of the per-message path. Offering a *_online variant would invite a
 *     "with / without precompute" row pair that measures identical work and
 *     asserts a distinction the algorithm does not have.
 *
 *   - TAG IS CONTIGUOUS WITH THE CIPHERTEXT, unlike the (ct, tag) split used
 *     in aead.h. The eBACS interface emits ct||tag with clen = mlen + 16;
 *     splitting them would mean a memcpy of up to 4 KB *inside* the measured
 *     op, charging Ascon overhead its design does not have. Callers therefore
 *     size the ciphertext buffer as len + AEAD_ASCON_TAG_LEN and find the tag
 *     at ct + len.
 *
 *   - Ascon is nonce-based and nonce-respecting. It cannot fill the
 *     deterministic device-seal role that SIV does; the device app supplies a
 *     RAM counter, which is a lower bound on what a real deployment pays
 *     (a reboot-safe nonce needs non-volatile storage).
 *
 * The ascon-c tree is third-party and referenced read-only; only files under
 * server/ and device/ are part of this work.
 */
#ifndef AEAD_ASCON_H
#define AEAD_ASCON_H

#include <stdint.h>
#include <stddef.h>

/* Build requirement: the ascon-c implementation directory AND ascon-c/tests
 * must both be on the include path -- ascon-c's aead.c includes
 * tests/crypto_aead.h for the eBACS prototypes. */

/* sizes (Ascon-AEAD128, NIST SP 800-232) */
#define AEAD_ASCON_KEY_LEN  16u
#define AEAD_ASCON_NPUB_LEN 16u
#define AEAD_ASCON_TAG_LEN  16u

/* seal: writes len + AEAD_ASCON_TAG_LEN bytes to ct (ciphertext || tag). */
void aead_ascon_seal(const uint8_t key[AEAD_ASCON_KEY_LEN],
                     const uint8_t npub[AEAD_ASCON_NPUB_LEN],
                     const uint8_t *pt, size_t len, uint8_t *ct);

/* open: reads len + AEAD_ASCON_TAG_LEN bytes from ct, writes len to pt.
 * Returns 1 on success / 0 on reject, matching the aead.h convention
 * (crypto_aead_decrypt's own 0 = success is inverted here). */
int  aead_ascon_open(const uint8_t key[AEAD_ASCON_KEY_LEN],
                     const uint8_t npub[AEAD_ASCON_NPUB_LEN],
                     const uint8_t *ct, size_t len, uint8_t *pt);

#endif /* AEAD_ASCON_H */
