#!/usr/bin/env bash
# Run root-linked unit tests and print LLVM coverage (CTest >= 3.26).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT}/build-cov}"
THIRD_PARTY="${THIRD_PARTY_LIBRARY_DIR:-/root/dev}"
mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd "$BUILD_DIR" && pwd)"

PROXY_SOURCES=(
    "ppp/app/ApplicationMode.cpp"
    "ppp/app/ApplicationConfig.cpp"
    "ppp/app/ApplicationInitialize.cpp"
    "ppp/tap/TapStub.cpp"
    "ppp/configurations/AppConfiguration.cpp"
    "ppp/app/client/VEthernetNetworkSwitcher.cpp"
)

cmake -S "${ROOT}" -B "${BUILD_DIR}" \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_CXX_COMPILER="${CXX:-clang++}" \
    -DCMAKE_C_COMPILER="${CC:-clang}" \
    -DENABLE_TESTS=ON \
    -DENABLE_COVERAGE=ON \
    -DPPP_OUTPUT_DIR="$BUILD_DIR/bin" \
    -DTHIRD_PARTY_LIBRARY_DIR="${THIRD_PARTY}"

cmake --build "${BUILD_DIR}" -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

cd "${BUILD_DIR}"
profile_dir="$(mktemp -d "$BUILD_DIR/profile.XXXXXX")"
export LLVM_PROFILE_FILE="$profile_dir/%p-%m.profraw"
# Both root suites must execute; a missing GTest discovery or TTL target is an error.
ctest --no-tests=error --output-on-failure -E '^openppp2_dns_cache_ttl_tests$'
ctest --no-tests=error --output-on-failure -R '^openppp2_dns_cache_ttl_tests$'

shopt -s nullglob
profiles=("$profile_dir"/*.profraw)
if (( ${#profiles[@]} == 0 )); then
    echo "No test coverage profiles found" >&2
    exit 1
fi
llvm-profdata merge -sparse "${profiles[@]}" -o default.profdata

REPORT_ARGS=()
for src in "${PROXY_SOURCES[@]}"; do
    REPORT_ARGS+=("${ROOT}/${src}")
done

echo ""
echo "=== Proxy-only path coverage ==="
llvm-cov report "$BUILD_DIR/bin/openppp2_tests" -instr-profile=default.profdata "${REPORT_ARGS[@]}" | tee "$BUILD_DIR/summary.txt"
test -s "$BUILD_DIR/summary.txt"

echo ""
echo "=== HTML report (optional) ==="
echo "llvm-cov show $BUILD_DIR/bin/openppp2_tests -instr-profile=default.profdata --format=html -o cov-html ${REPORT_ARGS[*]}"
