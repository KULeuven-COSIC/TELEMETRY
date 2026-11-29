cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})

project(block)

zephyr_include_directories(
    ../butterknife/include
    ../forkskinny-opt32
    ../deoxysi128/deoxysi128/ref
    ../deoxysi128/deoxysi128
)

target_sources(app PRIVATE
    src/main.c
    src/rijndael256.c
    ../deoxysi128/deoxysi128/deoxysbc256_opt.c
    ../butterknife/source/butterknife256.c
    ../butterknife/source/butterknife256_tks.c
    ../forkskinny-opt32/internal-forkskinny.c
    ../forkskinny-opt32/skinny.c
    ../deoxysi128/deoxysi128/ref/tweakableBC.c
)
