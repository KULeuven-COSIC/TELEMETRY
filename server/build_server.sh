#!/bin/bash
# Build the host (server) AEAD benchmarks.
#
# Produces one native exe per cipher:
#   server/rijndael/rijndael_server.exe
#   server/butterknife/butterknife_server.exe
#   server/forkskinny/forkskinny_server.exe
#   server/ascon/ascon_server.exe          (standalone Ascon-AEAD128 baseline)
#
# All cryptographic primitives are compiled read-only from sibling folders;
# only files under server/ and device/ are part of this work. Zephyr's timing
# API is shimmed via supersonic/src/host_compat.h (-include): __rdtsc on x86,
# cntvct_el0 on aarch64, clock_gettime elsewhere -- see that header.
# Built with -O3 -march=native so the compiler uses host SIMD (no external libs).
#
# QUOTING: CF/INC are bash ARRAYS, not strings.  They used to be strings
# expanded unquoted, which broke as soon as the checkout path contained a
# space (the -include argument split and gcc saw several input files with one
# -o).  Arrays keep every path a single word.
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-gcc}"
OBJ="$ROOT/server/obj"
mkdir -p "$OBJ"

# Override with e.g.  HOST_ARCH_FLAGS="-mcpu=native"  or  HOST_ARCH_FLAGS=""
HOST_ARCH_FLAGS="${HOST_ARCH_FLAGS--march=native}"

CF=(-O3)
[ -n "$HOST_ARCH_FLAGS" ] && CF+=("$HOST_ARCH_FLAGS")
CF+=(-include "$ROOT/supersonic/src/host_compat.h")

INC=(
 -I "$ROOT/server/common"
 -I "$ROOT/supersonic/src/include"
 -I "$ROOT/gcm/aes/src"
 -I "$ROOT/block/src"
 -I "$ROOT/butterknife/include"
 -I "$ROOT/forkskinny-opt32"
 -I "$ROOT/deoxysi128/deoxysi128"
 -I "$ROOT/supersonic-star/src"
 -I "$ROOT/supersonic-star/src/include"
 -I "$ROOT/host_shim"
)

# Primitive and glue sources shared by every executable.
COMMON_SRC=(
  "$ROOT/server/common/aead_v8.c"
  "$ROOT/server/common/aead_v8_bench.c"
  "$ROOT/server/common/aead_fs_v8.c"
  "$ROOT/server/common/aead_fs_v8_bench.c"
  "$ROOT/server/common/aead_rij_v8.c"
  "$ROOT/server/common/aead_rij_v8_bench.c"
  "$ROOT/supersonic/src/gctr3.c"
  "$ROOT/supersonic/src/host_compat.c"
  "$ROOT/gcm/aes/src/rijndael_256_gcm.c"
  "$ROOT/block/src/rijndael256.c"
  "$ROOT/butterknife/source/butterknife256.c"
  "$ROOT/butterknife/source/butterknife256_tks.c"
  "$ROOT/deoxysi128/deoxysi128/deoxysbc256_opt.c"
  "$ROOT/forkskinny-opt32/internal-forkskinny.c"
  "$ROOT/forkskinny-opt32/skinny.c"
  "$ROOT/supersonic-star/src/supersonic-star_butterknife_opt.c"
  "$ROOT/supersonic-star/src/supersonic-star_forkskinny.c"
)

echo "[*] Compiling shared objects..."
COMMON_OBJ=()
for src in "${COMMON_SRC[@]}"; do
  o="$OBJ/$(basename "${src%.c}").o"
  "$CC" -c "${CF[@]}" "${INC[@]}" "$src" -o "$o"
  COMMON_OBJ+=("$o")
done

build_one() {
  local cipher="$1"
  echo "[*] Linking $cipher..."
  "$CC" -c "${CF[@]}" "${INC[@]}" "$ROOT/server/$cipher/main.c" -o "$OBJ/main_$cipher.o"
  "$CC" "${COMMON_OBJ[@]}" "$OBJ/main_$cipher.o" \
      -o "$ROOT/server/$cipher/${cipher}_server.exe"
  echo "    -> server/$cipher/${cipher}_server.exe"
}

build_one rijndael
build_one butterknife
build_one forkskinny

# Ascon-AEAD128 (NIST SP 800-232)
# Built separately, not via build_one, for two reasons:
#   1. Ascon is a standalone AEAD rather than a backend for the directional
#      constructions, so it links only host_compat.o.
#   2. ascon-c ships its own aead.c, whose object would collide under the
#      basename rule used for COMMON_SRC above, so its objects are given an
#      explicit ascon_ prefix.
# Host uses opt64; the device app uses bi32_armv7m (see device/ascon/CMakeLists).
ASCON_IMPL="${ASCON_IMPL:-opt64}"
ASCON_DIR="$ROOT/ascon-c/crypto_aead/asconaead128/$ASCON_IMPL"
[ -d "$ASCON_DIR" ] || { echo "!! ASCON_IMPL='$ASCON_IMPL' not found at $ASCON_DIR" >&2; exit 1; }

# ascon-c/tests supplies crypto_aead.h, which ascon-c's own aead.c includes.
ASCON_INC=(-I "$ASCON_DIR" -I "$ROOT/ascon-c/tests")

echo "[*] Compiling ascon ($ASCON_IMPL)..."
ASCON_OBJ=()
for src in "$ASCON_DIR"/*.c; do
  o="$OBJ/ascon_$(basename "${src%.c}").o"
  "$CC" -c "${CF[@]}" "${ASCON_INC[@]}" "$src" -o "$o"
  ASCON_OBJ+=("$o")
done
"$CC" -c "${CF[@]}" "${ASCON_INC[@]}" -I "$ROOT/server/common" \
    "$ROOT/server/common/aead_ascon.c" -o "$OBJ/aead_ascon.o"
ASCON_OBJ+=("$OBJ/aead_ascon.o")

echo "[*] Linking ascon..."
"$CC" -c "${CF[@]}" "${INC[@]}" "${ASCON_INC[@]}" "$ROOT/server/ascon/main.c" -o "$OBJ/main_ascon.o"
"$CC" "$OBJ/host_compat.o" "${ASCON_OBJ[@]}" "$OBJ/main_ascon.o" \
    -o "$ROOT/server/ascon/ascon_server.exe"
echo "    -> server/ascon/ascon_server.exe"

echo "[*] Done. Run e.g.:  ./server/rijndael/rijndael_server.exe"
