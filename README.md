# TELEMETRY Cryptographic Library

The TELEMETRY Cryptographic Library is a modular collection of lightweight cryptographic building blocks developed by KU Leuven's Computer Security and Industrial Cryptography (COSIC) research group within the European Horizon Europe project TELEMETRY (grant agreement 101119747).

The library addresses secure software updates and authenticated communications on resource-constrained IoT devices. Its components can be used independently or together, depending on the integrity, confidentiality and key-establishment requirements of the application.

## Components

| Component | Function | Implementation |
| --- | --- | --- |
| **Message authentication (MAC)** | Authentication and integrity protection for messages, update records and associated metadata without requiring encryption. | Butterknife boundary operations with optimised Deoxys-BC message processing, and an alternative ForkSkinny/Skinny profile. |
| **Encryption (ENC)** | Lightweight symmetric confidentiality operations used by the authenticated-encryption construction. | GCTR-3 and its variants over Butterknife and ForkSkinny. |
| **Authenticated encryption (AEAD)** | Combined confidentiality, integrity and authentication for bidirectional device communications. | Direction-specific constructions with verification before decryption for downlink records and synthetic-IV protection for uplink records. |
| **Key derivation (KDF)** | Derivation and separation of session and epoch keys for the AEAD constructions. | Built into the AEAD key-initialisation and epoch-setup APIs. |
| **Key establishment** | Lightweight authenticated session-key establishment, controlled access, forward secrecy and recovery from interrupted state updates. | [CHRONOS](https://github.com/KULeuven-COSIC/CHRONOS), maintained independently and included as a Git submodule. |

### Cryptographic profiles

The primary profile combines Butterknife and Deoxys-BC, while an alternative combines ForkSkinny and Skinny. Both implement the same direction-specific AEAD interface. Downlink protection is designed to verify authentication before decryption, reducing the processing cost of invalid update records. Uplink protection provides nonce-misuse resistance under the construction's assumptions. A uniform three-pass reference profile is also included for comparison.

The raw MAC and encryption components are available independently. The application remains responsible for its key management, freshness, replay handling, update authorisation and installation policy. For applications requiring both confidentiality and authentication, use the complete AEAD interface. The key-derivation operations are specific to these AEAD profiles and are not a separate general-purpose KDF API.

## Getting started

Clone the repository, including the pinned CHRONOS version:

```sh
git clone --recurse-submodules https://github.com/KULeuven-COSIC/TELEMETRY.git
cd TELEMETRY
```

For an existing clone, initialise the submodule with `git submodule update --init --recursive`.

To build the portable C library on a host, install a C99 compiler and CMake 3.21 or later:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

The build produces the static library `libtelemetry_crypto.a`. Include [`telemetry_crypto.h`](include/telemetry_crypto.h) to access the original component interfaces. In a CMake application, add this repository with `add_subdirectory()` and link the target `TELEMETRY::crypto`. The [functional self-test](tests/library_selftest.c) illustrates the library's interfaces with fixed test data.

| Interface | Header |
| --- | --- |
| Primary MAC | [`supersonic_bk_star.h`](supersonic-star/src/include/supersonic_bk_star.h) (optimised Deoxys APIs) |
| Alternative MAC | [`supersonic_fs_star.h`](supersonic-star/src/include/supersonic_fs_star.h) |
| ENC | [`gctr3.h`](supersonic/src/include/gctr3.h) |
| Primary AEAD and key separation | [`aead_v8.h`](server/common/aead_v8.h) |
| Alternative AEAD and key separation | [`aead_fs_v8.h`](server/common/aead_fs_v8.h) |

The portable target builds the optimised primary and alternative MAC/ENC/AEAD profiles. Additional comparison-only implementations are available in the measurement applications. CHRONOS provides its own build and deployment instructions in its [repository README](https://github.com/KULeuven-COSIC/CHRONOS).

## Embedded implementation and evaluation

The cryptographic components have been implemented and evaluated on physical Nordic nRF5340 development hardware (Arm Cortex-M33). The supplied embedded applications target the nRF Connect SDK and Zephyr. The laboratory measurements include normal encryption and decryption costs, authentication costs and the cost of rejecting invalid records.

The repository also includes the comparison implementations for AES-GCM, experimental Rijndael-256 and Ascon-AEAD128, alongside captured device measurements and analysis tooling. See [Building and reproducing the benchmarks](docs/benchmarks.md) for the application map and reproduction steps.

For the TELEMETRY aviation use case (UC1), the standalone MAC component was selected for the data-handover workflow with Antonov and MTU's Auditable Data Infrastructure (ADI). The entire library is available for reuse independently of this use case.

## Repository layout

| Path | Contents |
| --- | --- |
| [`include/`](include/) | Umbrella header for the portable library |
| [`supersonic-star/`](supersonic-star/) | Optimised MAC and component evaluation applications |
| [`supersonic/`](supersonic/) | Encryption transforms and additional MAC/component reference implementations |
| [`server/common/`](server/common/) | AEAD compositions, internal KDF and measurement support |
| [`device/`](device/) and [`server/`](server/) | Embedded and host measurement applications |
| [`butterknife/`](butterknife/), [`deoxysi128/`](deoxysi128/), [`forkskinny-opt32/`](forkskinny-opt32/) | Underlying cryptographic primitives |
| [`block/`](block/), [`gcm/`](gcm/), [`ascon-c/`](ascon-c/) | Additional primitive and AEAD comparison implementations |
| [`logs/`](logs/), [`tools/`](tools/) | Captured embedded measurements and reproducibility tools |
| [`CHRONOS/`](CHRONOS/) | Independent key-establishment protocol and implementation |

## Licence and acknowledgement

The existing repository licence is [CC0 1.0 Universal](LICENSE). Imported cryptographic source material, measurement data and associated documentation retain their original [Creative Commons Attribution 4.0 International licence](LICENSE-CC-BY-4.0), except where individual files or folders specify other terms. Third-party components retain their respective licences and copyright notices, documented in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). CHRONOS retains its own licence. Reference benchmark applications that include the GPL Deoxys-BC reference code are separate from the portable library target.

Developed at KU Leuven (COSIC) as part of TELEMETRY, funded by the European Union's Horizon Europe research and innovation programme under grant agreement No. 101119747.
