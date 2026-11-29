cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})

project(ascon_device)

# repo root (device/ascon/ -> ../..)
set(REPO ${CMAKE_CURRENT_LIST_DIR}/../..)

# ONE app, not a gcm/siv pair: Ascon-AEAD128 is a single monolithic AEAD, so
# there is no cipher-x-mode grid to expand. This image measures both device
# roles (uplink seal, downlink open) with the same construction.

# ascon-c implementation variant, referenced read-only from the clone.
# bi32_armv7m = bit-interleaved with hand-written Thumb-2 asm; ascon-c lists it
# as ARMv7-M / ARMv8 / ARMv9, and the nRF5340 application core is a Cortex-M33
# (ARMv8-M Mainline). Bit-interleaving avoids the 64-bit rotation cost that
# makes the generic opt64 variant a poor fit for a 32-bit core.
#
# This variant is the speed-optimised one. It fully unrolls the 12/8-round
# permutation and inlines it into both the encrypt and decrypt paths, costing
# ~27 KB of ROM. For a size-comparable figure build with
#   west build -- -DASCON_IMPL=bi32_armv7m_small
# and report both -- Ascon's ROM/speed position is a config choice, not a fact.
set(ASCON_IMPL "bi32_armv7m" CACHE STRING "ascon-c asconaead128 implementation")
set(ASCON_DIR ${REPO}/ascon-c/crypto_aead/asconaead128/${ASCON_IMPL})

if(NOT EXISTS ${ASCON_DIR})
    message(FATAL_ERROR "ASCON_IMPL='${ASCON_IMPL}' not found at ${ASCON_DIR}")
endif()

# Only the harness and ascon are on the include path -- the other ciphers'
# headers are deliberately absent so this image contains nothing else.
# ascon-c/tests supplies crypto_aead.h, which ascon-c's own aead.c includes.
zephyr_include_directories(
    ${REPO}/server/common
    ${ASCON_DIR}
    ${REPO}/ascon-c/tests
)

# The file set differs per variant (bi32_armv7m adds constants.c + interleave.c;
# printstate.c is entirely #ifdef ASCON_PRINT_STATE and compiles to an empty TU).
file(GLOB ASCON_SRC ${ASCON_DIR}/*.c)

target_sources(app PRIVATE
    src/main.c
    ${REPO}/server/common/aead_ascon.c
    ${ASCON_SRC}
)
