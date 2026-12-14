#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SCRIPT_DIR}/src"
TEST_DIR="${SCRIPT_DIR}/tests"
DIST_DIR="${SCRIPT_DIR}/dist"
mkdir -p "${DIST_DIR}"

echo "[1/2] Running host unit tests for ip_filter + AOB scanner..."
if command -v cc >/dev/null 2>&1; then
  cc -std=c11 -Wall -Wextra -Werror -O2 -I"${SRC_DIR}" \
    "${TEST_DIR}/test_netfix.c" "${SRC_DIR}/ip_filter.c" \
    -o "${DIST_DIR}/test_netfix"
  "${DIST_DIR}/test_netfix"
elif command -v nix >/dev/null 2>&1; then
  nix shell nixpkgs#stdenv.cc -c bash -c "
    set -euo pipefail
    cc -std=c11 -Wall -Wextra -Werror -O2 -I'${SRC_DIR}' \
      '${TEST_DIR}/test_netfix.c' '${SRC_DIR}/ip_filter.c' \
      -o '${DIST_DIR}/test_netfix'
    '${DIST_DIR}/test_netfix'
  "
else
  echo "ERROR: neither cc nor nix found in PATH" >&2
  exit 1
fi

echo "[2/2] Cross-compiling Win64 dinput8.dll proxy + netfix patcher..."
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  x86_64-w64-mingw32-windres "${SRC_DIR}/version.rc" -O coff -o "${DIST_DIR}/version.o"
  x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O2 -shared -I"${SRC_DIR}" \
    "${SRC_DIR}/dinput8_proxy.c" \
    "${SRC_DIR}/netfix.c" \
    "${SRC_DIR}/ip_filter.c" \
    "${DIST_DIR}/version.o" \
    "${SRC_DIR}/dinput8.def" \
    -o "${DIST_DIR}/dinput8.dll" \
    -Wl,--as-needed -lws2_32 -Wl,--enable-stdcall-fixup
  x86_64-w64-mingw32-strip --strip-unneeded "${DIST_DIR}/dinput8.dll"
  echo "--- Resource Section ---"
  x86_64-w64-mingw32-objdump -h "${DIST_DIR}/dinput8.dll" | grep '\.rsrc'
  echo "--- Imported DLLs ---"
  x86_64-w64-mingw32-objdump -p "${DIST_DIR}/dinput8.dll" | grep 'DLL Name:'
  echo "--- Export Table ---"
  x86_64-w64-mingw32-objdump -p "${DIST_DIR}/dinput8.dll" | grep -A 14 '\[Ordinal/Name Pointer\] Table'
elif command -v nix >/dev/null 2>&1; then
  nix shell \
    nixpkgs#pkgsCross.mingw-msvcrt-x86_64.stdenv.cc \
    nixpkgs#pkgsCross.mingw-msvcrt-x86_64.windows.mcfgthreads \
    -c bash -c "
    set -euo pipefail
    MCF_LIB=\"\$(nix path-info nixpkgs#pkgsCross.mingw-msvcrt-x86_64.windows.mcfgthreads)/lib\"
    x86_64-w64-mingw32-windres '${SRC_DIR}/version.rc' -O coff -o '${DIST_DIR}/version.o'
    x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O2 -shared -I'${SRC_DIR}' \
      '${SRC_DIR}/dinput8_proxy.c' \
      '${SRC_DIR}/netfix.c' \
      '${SRC_DIR}/ip_filter.c' \
      '${DIST_DIR}/version.o' \
      '${SRC_DIR}/dinput8.def' \
      -o '${DIST_DIR}/dinput8.dll' \
      -L\"\${MCF_LIB}\" -Wl,--as-needed -lws2_32 -Wl,--enable-stdcall-fixup
    x86_64-w64-mingw32-strip --strip-unneeded '${DIST_DIR}/dinput8.dll'
    echo '--- Resource Section ---'
    x86_64-w64-mingw32-objdump -h '${DIST_DIR}/dinput8.dll' | grep '\.rsrc'
    echo '--- Imported DLLs ---'
    x86_64-w64-mingw32-objdump -p '${DIST_DIR}/dinput8.dll' | grep 'DLL Name:'
    echo '--- Export Table ---'
    x86_64-w64-mingw32-objdump -p '${DIST_DIR}/dinput8.dll' | grep -A 14 '\[Ordinal/Name Pointer\] Table'
  "
else
  echo "ERROR: neither x86_64-w64-mingw32-gcc nor nix found in PATH" >&2
  exit 1
fi

ls -lh "${DIST_DIR}/dinput8.dll"
