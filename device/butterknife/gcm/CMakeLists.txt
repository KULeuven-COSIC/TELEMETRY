cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})

project(butterknife_gcm_device)

# repo root (device/<cipher>/<mode>/ -> ../../..)
set(REPO ${CMAKE_CURRENT_LIST_DIR}/../../..)

# AEAD glue + all primitives are referenced read-only from sibling folders.
zephyr_include_directories(
    ${REPO}/server/common
    ${REPO}/supersonic/src/include
    ${REPO}/gcm/aes/src
    ${REPO}/block/src
    ${REPO}/butterknife/include
    ${REPO}/forkskinny-opt32
    ${REPO}/deoxysi128/deoxysi128
    ${REPO}/supersonic-star/src
    ${REPO}/supersonic-star/src/include
)

target_sources(app PRIVATE
    src/main.c
    ${REPO}/server/common/aead_v8.c
    ${REPO}/server/common/aead_v8_bench.c
    ${REPO}/supersonic/src/gctr3.c
    ${REPO}/butterknife/source/butterknife256.c
    ${REPO}/butterknife/source/butterknife256_tks.c
    ${REPO}/deoxysi128/deoxysi128/deoxysbc256_opt.c
    ${REPO}/forkskinny-opt32/internal-forkskinny.c
    ${REPO}/supersonic-star/src/supersonic-star_butterknife_opt.c
)
