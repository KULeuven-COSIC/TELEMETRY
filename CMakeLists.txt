cmake_minimum_required(VERSION 3.21)
project(telemetry_crypto VERSION 1.0.0 LANGUAGES C)

# Core software implementations. Reference comparisons and measurement
# applications are intentionally independent of this library target.
add_library(telemetry_crypto STATIC
    server/common/aead_v8.c
    server/common/aead_fs_v8.c
    supersonic/src/gctr3.c
    supersonic-star/src/supersonic-star_butterknife_opt.c
    supersonic-star/src/supersonic-star_forkskinny.c
    butterknife/source/butterknife256.c
    butterknife/source/butterknife256_tks.c
    deoxysi128/deoxysi128/deoxysbc256_opt.c
    forkskinny-opt32/internal-forkskinny.c
    forkskinny-opt32/skinny.c
)
add_library(TELEMETRY::crypto ALIAS telemetry_crypto)
target_compile_features(telemetry_crypto PUBLIC c_std_99)
target_include_directories(telemetry_crypto PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/server/common
    ${CMAKE_CURRENT_SOURCE_DIR}/supersonic/src/include
    ${CMAKE_CURRENT_SOURCE_DIR}/butterknife/include
    ${CMAKE_CURRENT_SOURCE_DIR}/forkskinny-opt32
    ${CMAKE_CURRENT_SOURCE_DIR}/deoxysi128/deoxysi128
    ${CMAKE_CURRENT_SOURCE_DIR}/supersonic-star/src/include
)

option(TELEMETRY_BUILD_SELFTEST "Build the portable library smoke test" ${PROJECT_IS_TOP_LEVEL})
if(TELEMETRY_BUILD_SELFTEST)
    enable_testing()
    add_executable(telemetry_crypto_selftest tests/library_selftest.c)
    target_link_libraries(telemetry_crypto_selftest PRIVATE TELEMETRY::crypto)
    add_test(NAME telemetry_crypto_selftest COMMAND telemetry_crypto_selftest)
endif()
