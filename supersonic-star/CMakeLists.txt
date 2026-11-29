cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})

project(supersonic)

zephyr_include_directories(
    ../server/common          # bench_dispersion.h (shared with server/common/bench.h)
    ../butterknife/include
    ../forkskinny-opt32
    ../deoxysi128/deoxysi128/ref
    ../deoxysi128/deoxysi128
    src
    ../supersonic/src/include
)

target_sources(app PRIVATE
    src/main.c
    src/supersonic-star_butterknife_skinny.c
    src/supersonic-star_butterknife.c
    src/supersonic-star_butterknife_opt.c
    ../deoxysi128/deoxysi128/deoxysbc256_opt.c
    src/supersonic-star_forkskinny.c
    ../butterknife/source/butterknife256_tks.c
    ../butterknife/source/butterknife256.c
    ../forkskinny-opt32/internal-forkskinny.c
    ../forkskinny-opt32/skinny.c
    ../deoxysi128/deoxysi128/ref/tweakableBC.c
    ../supersonic/src/supersonic_butterknife.c
    ../supersonic/src/supersonic_forkskinny.c
)
