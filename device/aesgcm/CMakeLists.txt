cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})

project(aesgcm_device)

# repo root (device/aesgcm/ -> ../..)
set(REPO ${CMAKE_CURRENT_LIST_DIR}/../..)

# ONE app for both AES key lengths: AES-128-GCM and AES-256-GCM are the same
# mode over the same block cipher, so splitting them across two directories
# would duplicate the whole harness for a key-length constant.
#
# INCLUDE ORDER MATTERS.  server/common MUST come before gcm/aes/src, because
# both directories contain a "bench.h" and this app wants the shared harness
# (server/common/bench.h, the one with bench_measure + the dispersion lines),
# not gcm/aes/src/bench.h, which is only a two-line declaration header for that
# other app.  device/rijndael/gcm relies on the same ordering.
zephyr_include_directories(
    ${REPO}/server/common
    ${REPO}/gcm/aes/src
)

# Only aes_gcm.c is pulled in: this image contains AES-GCM and nothing else.
# Rijndael-256 lives in the same source directory but is a separate file and a
# separate app (device/rijndael/*), so it is deliberately not linked here.
target_sources(app PRIVATE
    src/main.c
    ${REPO}/gcm/aes/src/aes_gcm.c
)
