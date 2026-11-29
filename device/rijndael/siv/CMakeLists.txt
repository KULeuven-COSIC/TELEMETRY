cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})

project(rijndael_siv_device)

# repo root (device/<cipher>/<mode>/ -> ../../..)
set(REPO ${CMAKE_CURRENT_LIST_DIR}/../../..)

# V8 suite: only the Rijndael-256 primitives are referenced. The other ciphers'
# headers are deliberately absent so this image contains nothing else.
zephyr_include_directories(
    ${REPO}/server/common
    ${REPO}/gcm/aes/src
    ${REPO}/block/src
)

target_sources(app PRIVATE
    src/main.c
    ${REPO}/server/common/aead_rij_v8.c
    ${REPO}/server/common/aead_rij_v8_bench.c
    ${REPO}/gcm/aes/src/rijndael_256_gcm.c
    ${REPO}/block/src/rijndael256.c
)
