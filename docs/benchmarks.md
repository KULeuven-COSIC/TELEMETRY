# Building and reproducing the benchmarks

The embedded measurement applications are independent Zephyr projects. The recorded evaluation used the Nordic nRF5340 DK with nRF Connect SDK v3.3.0 and Zephyr OS v4.3.99. The application core was fixed at 64 MHz and the CryptoCell-312 accelerator was disabled for the software comparison.

| Application | Purpose |
| --- | --- |
| `device/butterknife/gcm/` | Primary downlink AEAD and uniform comparison |
| `device/butterknife/siv/` | Primary uplink AEAD and uniform comparison |
| `device/forkskinny/gcm/`, `device/forkskinny/siv/` | Alternative downlink/uplink AEAD |
| `device/rijndael/gcm/`, `device/rijndael/siv/` | Wider-block Rijndael-256 reference profiles |
| `device/aesgcm/`, `device/ascon/` | AES-GCM and Ascon-AEAD128 references |
| `supersonic/`, `supersonic-star/`, `block/` | Individual component measurements |

From each application directory, use the Nordic SDK's configured terminal and build for the application core of the actual development kit:

```sh
west build -b nrf5340dk/nrf5340/cpuapp --pristine
west flash
```

The existing application harness writes its results to the serial console at 115200 baud. Capture the output for offline analysis. The recorded measurement protocol uses 20 warm-up executions followed by 1,000 timed executions per case, and payload sizes of 8, 100 and 4,096 bytes.

The bundled analysis program recomputes the statistics from the captured logs. For example:

```sh
python3 tools/bench_dispersion.py logs/butterknife_gcm.log --csv out.csv
```

[`logs/bench-analysis.csv`](../logs/bench-analysis.csv) contains the corresponding archived analysis. The logs and source implementations are from the same evaluation snapshot; they are not results measured from a later experimental implementation.

For example, the following recorded medians compare complete authenticated operations on 4 KiB records, including authentication, against the corresponding experimental Rijndael-256 reference profile:

| Operation | Primary profile (cycles) | Reference (cycles) | Reduction |
| --- | ---: | ---: | ---: |
| Downlink encryption | 2,270,816 | 5,275,900 | 56.96% |
| Downlink decryption | 2,270,968 | 5,276,075 | 56.96% |
| Uplink encryption | 2,271,000 | 4,531,342 | 49.88% |
| Uplink decryption | 2,271,472 | 4,531,843 | 49.88% |

The percentages quantify cryptographic computation. Key preparation is measured separately, and the figures exclude transfer, storage and installation time. They support the laboratory performance evaluation reported in the TELEMETRY project.

The host measurement applications can be built independently:

```sh
bash server/build_server.sh
```

Host timings depend on the executing processor and are not interchangeable with the recorded MCU cycle counts. The portable library and its host self-test are built with the root CMake project instead.
