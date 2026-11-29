# Third-party components

The TELEMETRY Cryptographic Library builds on the third-party code listed below. Each component keeps its own licence and copyright notice. Imported cryptographic source material, logs and associated documentation retain CC BY 4.0, see [LICENSE-CC-BY-4.0](LICENSE-CC-BY-4.0). The repository's CC0 licence applies to the new packaging material. CHRONOS is a separate project included as a Git submodule and retains its own licence.

## Ascon (`ascon-c/`)

The Ascon C implementations from <https://github.com/ascon/ascon-c>, trimmed to Ascon-AEAD128 (`bi32_armv7m` for the device and `opt64` for the host) and the eBACS headers under `ascon-c/tests/`. The files we kept are unchanged.

Licence: CC0 1.0 Universal, see [ascon-c/LICENSE](ascon-c/LICENSE).

## Butterknife (`butterknife/`)

The Butterknife-256 reference implementation by n0900, itself based on Tiny-AES and the Deoxys-BC reference code in SUPERCOP, as its [README](butterknife/README.md) states. The folder carries the primitive call counter that the measurements read, and the original benchmark files are omitted. Adapted copies of its header sit in `supersonic/src/include/butterknife.h` and `supersonic-star/src/include/butterknife.h`, under the same licence.

Licence: MIT, Copyright (c) 2023 n0900, see [butterknife/LICENSE](butterknife/LICENSE).

## ForkSkinny (`forkskinny-opt32/`)

ForkSkinny-128-256 from Rhys Weatherley's lightweight-crypto library, <https://github.com/rweather/lightweight-crypto>. The licence notice is kept at the top of `internal-forkskinny.c`, `internal-forkskinny.h`, `internal-skinnyutil.h` and `internal-util.h`. Primitive call counters were added for the measurements. The remaining files of the folder, `skinny.c`, `skinny.h` and `cortex-m4.mk`, carry no notice of their own and are distributed under the same terms.

Licence: MIT, Copyright (C) 2020 Southern Storm Software, Pty Ltd.

## Deoxys-BC reference (`deoxysi128/deoxysi128/ref/`)

The Deoxys-BC reference implementation by Jérémy Jean, Ivica Nikolić and Thomas Peyrin (2016). The files are kept as we received them.

Licence: GNU General Public License, version 2 or (at your option) any later version, as stated at the top of each file. A copy of the licence is in [deoxysi128/deoxysi128/ref/COPYING](deoxysi128/deoxysi128/ref/COPYING).

Only the component harnesses `block/` and `supersonic-star/` compile this code, to compare it against the optimised Deoxys-BC-256 in `deoxysi128/deoxysi128/deoxysbc256_opt.c`. None of the eight device applications, the host executables or the self-tests include it. A binary built from `block/` or `supersonic-star/` therefore falls under the GPL.

## Dependencies that are not redistributed

- The AES-GCM baselines call the AES block function of Mbed TLS as shipped with the nRF Connect SDK, see `gcm/aes/src/aes_gcm.c`. Mbed TLS is not included in this repository.
- Zephyr and the nRF Connect SDK are build dependencies and are not included in this repository.
