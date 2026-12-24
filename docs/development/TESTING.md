# Testing

> Status: Active
> Type: Development guide
> Last verified: 2026-12-06
>
> **Purpose:** Select and run the test entry point that actually covers the changed surface.
> **Audience:** Contributors and CI maintainers.
> **Prerequisites:** Read [Source Reading Guide](SOURCE_READING_GUIDE.md) to identify the changed boundary, and prepare the toolchain/dependencies required by the selected command. Do not assume one test path covers another.
> **Verification limit:** A passing test, sanitizer, coverage run, or build is evidence only for the exercised configuration and paths; it is not by itself production acceptance, live-network acceptance, or device/platform acceptance.
> **Next:** For optional coroutine work, follow [corocc build and validation](COROCC_BACKEND.md) and [the validation record](COROCC_VALIDATION.md); for lifecycle boundaries, consult [VPN Network Lifecycle Contract](../architecture/NETWORK_LIFECYCLE_CONTRACT.md).

## Choose the correct C++ test boundary

The repository has two distinct C++ test paths. Do not describe one as a shortcut for the other.

| Path | What it builds | When to use it |
|---|---|---|
| `tests/cpp` | Focused standalone executables registered with CTest | Fast unit/regression work without configuring the full native runtime. |
| Root CMake + `ENABLE_TESTS=ON` | `ppp`, `openppp2_lib`, GTest-based `openppp2_tests`, and `openppp2_dns_cache_ttl_tests` | Changes that need the root native dependency graph or root-linked test behavior. |

### Standalone C++ suite

The script configures `tests/cpp` with Ninja, builds it, and runs CTest:

```bash
scripts/run-cpp-tests.sh
```

That project requires CMake 3.16 or newer, a C++17-capable compiler, OpenSSL, and Ninja because the script selects it explicitly. It writes its build tree to `build/test`.

### Focused P2P V2 Isolation

Run the fixed suite from the repository root; each mode uses its own build
directory and also compiles the real application wiring:

```sh
sh scripts/run-p2p-v2-isolation.sh normal
sh scripts/run-p2p-v2-isolation.sh asan
sh scripts/run-p2p-v2-isolation.sh tsan
```

Set `OPENPPP2_P2P_BUILD_DIR` to a separate directory when existing build
artifacts must be preserved. `CXX` selects the compiler and
`OPENPPP2_BUILD_JOBS` controls build parallelism.

Configure `tests/cpp` in a separate build directory and build the `p2p_*`
targets. The v2 targets include `p2p_v2_offer_test`, `p2p_v2_channel_test`,
`p2p_v2_noise_test`, `p2p_v2_integration_test`, `p2p_probe_coordinator_test`,
`p2p_ingress_limiter_test`, `p2p_stun_gatherer_test` and
`p2p_native_socket_stun_test`. The fixed suite additionally includes
`p2p_information_message_test` and `p2p_v2_server_coordination_test`, the latter
testing the production coordination helper for concurrent renew, bilateral
activation, cancellation, stale callbacks and conservative predecessor recovery.
`p2p_v2_app_wiring_compile` compiles the actual
client, server and carrier wiring without linking or starting PPP.

Use separate `-DENABLE_SANITIZERS=ON` and `-DENABLE_TSAN=ON` trees. Native
socket tests use only unprivileged loopback UDP; a sandbox may require
permission to open those sockets. Never run PPP or privileged netns for this
suite. The integration test uses real offer/channel/codec and IPv4 parsing,
with simulated NAT/relay/clock, including 180 seconds of rotation, 100
connect/refresh/stop cycles, migration, nonce exhaustion and lost CommitACK.
That integration target does not instantiate full Exchanger automatic socket recovery.
The separate root-linked recovery target below uses the actual Exchanger. These
checks do not establish Android device behavior, real NAT traversal or Linux
SO_MARK bypass of TUN. Keep the production gate disabled.

Historical 2026-10-05 P2P v2 validation snapshot (from the pre-v2.1.7 implementation; v2.1.7 and later releases have since shipped):

On 2026-10-05 the ordinary P2P and existing Noise regression suite passed 30 targets, including
separate unprivileged loopback runs for socket-restricted tests. Both existing
Noise handshake/exporter targets also passed. The final focused suite
passed 10 targets and 80 cases under ASan/UBSan/LSan and separately under TSan;
the integration target contains 16 cases, including the 180-second and
100-cycle scenarios. The actual application wiring object target also compiled.
The final channel tests cover large authenticated numeric RX sequence advances
without wrap, duplicate delivery or receive-window mutation on failed AEAD.
The associated tooling suite passed 46 tests.
These focused results concern isolated Linux checks. The subsequent root
Linux Release build completed all 283 compilation/link actions and was
incrementally relinked after the recovery fix. The final production build has
no recovery-test macro and keeps the gate closed. This does not establish
Windows MSBuild, Android SDK/device tests or live network acceptance.

### Root CMake tests

For actual Exchanger recovery, prepare the root native dependency layout and
run the dedicated script. Pass the dependency root as a CMake option; no
dependencies are installed by this script:

```sh
sh scripts/run-p2p-v2-exchanger-recovery.sh normal -DTHIRD_PARTY_LIBRARY_DIR=/path/to/native-deps
sh scripts/run-p2p-v2-exchanger-recovery.sh asan -DTHIRD_PARTY_LIBRARY_DIR=/path/to/native-deps
sh scripts/run-p2p-v2-exchanger-recovery.sh tsan -DTHIRD_PARTY_LIBRARY_DIR=/path/to/native-deps
```

Each mode builds the actual `openppp2_lib` in a separate directory and runs only
`p2p_v2_exchanger_recovery_test`, without starting PPP. Override
`OPENPPP2_P2P_RECOVERY_BUILD_DIR`, `CC`, `CXX` and `OPENPPP2_BUILD_JOBS` as needed.
The root option `ENABLE_P2P_RECOVERY_TESTS` defaults to OFF. Its compile-gated
dependency hooks require explicit test capability; the production gate stays
closed. The test exercises socket failure, retry backoff, registration failure,
scheduling failure, stale callbacks and suspended coroutines, authenticated v2
reconnection, v1 rejection and FRP maintenance through the actual Update method.
Root ASan/UBSan and TSan builds must use separate directories.

On 2026-10-05 all nine actual Exchanger cases passed in normal,
ASan/UBSan/LSan and separate TSan builds of the full library. The script was
repeated successfully in each mode. LSan required permission for isolated
process inspection in this sandbox. Registration, transport and relay output
are simulated dependencies; native socket protection, real INFO delivery,
NAT traversal and device behavior remain unverified. Recovery failure without
a ready transport now schedules its retry without sending a renewal.

Prepare the root dependency layout first, then configure the root project with `ENABLE_TESTS`:

```bash
cmake -S . -B build/root-tests \
  -DCMAKE_BUILD_TYPE=Debug \
  -DENABLE_TESTS=ON \
  -DTHIRD_PARTY_LIBRARY_DIR=third-party
cmake --build build/root-tests
ctest --test-dir build/root-tests --output-on-failure
```

`ENABLE_TESTS` defaults to `OFF`. When enabled, `tests/CMakeLists.txt` fetches GoogleTest v1.14.0, so a first configuration may need network access in addition to the root native dependencies. This is separate from `tests/cpp`.

## Coverage and sanitizers

### Focused LLVM coverage

```bash
scripts/run-cpp-coverage.sh
```

The script configures `tests/cpp` with coverage enabled, builds and runs only `p2p_replay_window_test`, `dns_buffer_test`, and `base64_test`, then writes `build/coverage/summary.txt`. It requires `llvm-profdata` and `llvm-cov` in addition to the standalone-suite prerequisites.

### Root runtime coverage

```bash
THIRD_PARTY_LIBRARY_DIR=third-party scripts/coverage.sh
```

This script configures the root project with Clang, `ENABLE_TESTS=ON`, and `ENABLE_COVERAGE=ON`; it therefore requires the full native dependency layout. Root coverage instrumentation is not supported with MSVC.

### Standalone ASan/UBSan suite

```bash
scripts/run-cpp-asan-tests.sh
```

The script configures `tests/cpp` in `build/test-asan` with `ENABLE_SANITIZERS=ON`, builds the standalone C++ suite, and runs CTest with `ASAN_OPTIONS` enabling leak detection and stack-use-after-return checks (disabling ASLR via `setarch $(uname -m) -R` on WSL).

### Lifecycle sanitizer targets

```bash
scripts/run-lifecycle-sanitizers.sh
```

The script configures the standalone C++ project with `ENABLE_SANITIZERS=ON`, defaults to `clang++`, and builds/runs eleven named lifecycle, route, and DNS targets (`runtime_lifecycle_test`, `runtime_stop_pipeline_test`, `client_lifecycle_stress_test`, `network_recovery_journal_test`, `network_ownership_test`, `route_coordinator_test`, `route_snapshot_contract_test`, `windows_route_snapshot_test`, `route_platform_adapters_test`, `linux_route_platform_contract_test`, and `dns_controller_test`). Use it for lifecycle-sensitive changes; it is not a build of the complete native executable.

### Optional corocc coroutine backend

For the optional coroutine backend, prepare the pinned `corocc` source tree first and run both normal suites plus separate `ENABLE_COROCC=1` ASan and TSan builds:

```bash
bash tools/prepare_corocc.sh
ENABLE_COROCC=1 bash scripts/run-cpp-tests.sh
ENABLE_COROCC=1 bash scripts/run-cpp-asan-tests.sh
ENABLE_COROCC=1 bash scripts/run-cpp-tsan-tests.sh
```

See [corocc commands and coverage](COROCC_BACKEND.md) and [recorded results](COROCC_VALIDATION.md). Guard-page death tests run only in opt-in guard builds (`-DPPP_COROCC_GUARD_STACK=ON`) and use a child process.

### ThreadSanitizer

```bash
CXX=clang++ scripts/run-cpp-tsan-tests.sh
```

The script configures the complete standalone C++ suite in `build/test-tsan` with `ENABLE_TSAN=ON`, then builds and runs every registered CTest target. TSan is mutually exclusive with `ENABLE_SANITIZERS` (ASan/UBSan), requires a compiler with a working ThreadSanitizer runtime, and does not build the root native executable. Use `CXX=g++` when the local Clang TSan runtime is unavailable. Every standalone test registered through `openppp2_add_cpp_test()` has a 120-second watchdog so a deadlock fails instead of hanging CI.

On Linux the script re-executes with `setarch "$(uname -m)" -R` unless
`ADDR_NO_RANDOMIZE` is already set. High-entropy ASLR (observed with
`vm.mmap_rnd_bits=32` on WSL2) can put PIE or shared libraries in TSan's reserved
address ranges and fail before `main` with `unexpected memory mapping`.
Disabling PIE alone does not control shared-library placement. This changes
only the test process tree, never host sysctls. `setarch` (util-linux) and
permission to set this personality flag are required; containers that deny it
fail with a diagnostic. Startup failures must not be retried until they pass.

Use `TSAN_BUILD_DIR` for a separate build tree, `CMAKE_BUILD_PARALLEL_LEVEL` to
bound build jobs, and extra script arguments for CMake options:

```bash
TSAN_BUILD_DIR=/tmp/cpp-tsan CMAKE_BUILD_PARALLEL_LEVEL=8 CXX=g++ \
  sh scripts/run-cpp-tsan-tests.sh -DENABLE_XTCP_TESTS=ON \
  -DXTCP_SOURCE_DIR=/path/to/prepared/xtcp -DCMAKE_BUILD_TYPE=RelWithDebInfo
```

For the vendored XTCP suite itself, instrument both its library and tests:

```bash
cmake -S /path/to/prepared/xtcp -B /tmp/xtcp-tsan -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DXTCP_CHECKSUM_VALIDATE=ON \
  -DXTCP_SANITIZE=OFF -DXTCP_BUILD_TESTS=ON \
  -DCMAKE_CXX_FLAGS='-fsanitize=thread -fno-omit-frame-pointer' \
  -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread
cmake --build /tmp/xtcp-tsan --parallel 8
TSAN_OPTIONS='halt_on_error=0 exitcode=66' setarch "$(uname -m)" -R \
  ctest --test-dir /tmp/xtcp-tsan --output-on-failure --timeout 120
```

M3 concurrency coverage includes `spsc_handoff_test`, `xtcp_direct_handoff_test`,
`tap_output_lane_test`, `tap_lane_envelope_handoff_test`,
`xtcp_queue_mode_lifecycle_test`, and `xtcp_shard_policy_test`; XTCP adds
`test_shard`, `test_thread_data`,
`test_thread_send_abort`, and `test_conn_churn_threads`. The shard-policy test
checks selection rules, not concurrent runtime execution. TSan success covers
the exercised offline paths, not a live VPN session.

Key deterministic concurrency tests in this batch are `yield_context_test`, `spinlock_test`, `asynchronous_write_io_queue_test`, `dns_udp_relay_test`, `client_datagram_port_manager_test`, `protector_network_request_test`, `transmission_qos_concurrency_test`, `vdns_request_lifecycle_test`, `mapping_port_connect_reentrancy_test`, and `dns_controller_test`.

## Runtime contract, fuzzing, XTCP, multipath, and governance checks

### Runtime contract checks

`bash scripts/test-runtime-contract.sh` verifies fixture hashes via `python3 tools/check_runtime_fixture_hashes.py` and `tests.tooling.test_runtime_fixture_hashes`, and optionally runs the `cpp`, `dart`, or `swift` runtime-snapshot contract tests:

```bash
bash scripts/test-runtime-contract.sh hashes
cmake -S tests/cpp -B build/test -G Ninja
bash scripts/test-runtime-contract.sh cpp
```

### XTCP fault suite

To test the vendored XTCP stack independently of the embedded runtime build (with checksum validation, tests, and benchmarks enabled):

```bash
bash tools/prepare_xtcp.sh
bash tools/run_xtcp_fault_suite.sh        # fault-injection subset + bench_throughput
bash tools/run_xtcp_fault_suite.sh --full # full upstream XTCP CTest suite
```

### VMUX libFuzzer targets

Optional libFuzzer targets (`vmux_ack_frame_fuzz`, `vmux_fec_frame_fuzz`, `vmux_flow_control_fuzz`) exercise untrusted VMUX reliability and flow-control bytes without starting PPP or modifying host network state. Configure `tests/cpp` with Clang and `-DENABLE_VMUX_FUZZ=ON`; see [VMUX fuzz targets](../../tests/fuzz/README.md).

### Multipath crypto and integration checks

- Cross-check multipath Noise/AEAD reference vectors using `python3 tests/crypto/multipath_reference_vectors.py` (with `tests/crypto/requirements-multipath.txt` installed in a venv).
- Run Linux namespace multipath impairment and fault-matrix checks (`sudo python3 tests/integration/multipath/run.py ...`); see [Linux multipath impairment harness](../../tests/integration/multipath/README.md) and [Multipath acceptance](../testing/MULTIPATH_ACCEPTANCE_CN.md).

### Repository governance and tooling tests

```bash
bash tools/check_include_boundaries.sh
bash tools/check_vcxproj_sources.sh
python3 tools/check_repository_layout.py
python3 tools/check_docs.py
python3 tools/docs_site.py build
python3 -m unittest discover -s tests/tooling -v
```

The local discovery command above covers the repository’s `tests/tooling/test_*.py` suites. Hosted workflows invoke a selected subset and the runtime-contract helper; the workflow and helper at the tested revision, not the local discovery command, define which checks ran.

## Other checked-in component tests

Run these from the stated directories when changing those components:

```bash
# Guardian Go package
( cd go/guardian && go test ./... )

# Go manager/backend package checks used by CI
( cd go && go vet ./ppp/... && go test ./ppp/... )

# Android Flutter tests
( cd android && flutter pub get && flutter test )

# iOS logic tests
( cd ios/App && ./run-tests.sh )

# Experimental Desktop Client frontend and Rust shell
( cd desktop/client && npm ci && npm test && npm run build \
  && cargo test --manifest-path src-tauri/Cargo.toml )
```

Some commands require their platform SDK/toolchain; do not treat a missing local SDK as a runtime failure.

### Windows Slint client

Use Windows Cargo from the repository root. When building from a WSL share,
set `CARGO_TARGET_DIR` to a local Windows directory for MSVC and incremental locks.

```powershell
cargo test --locked --manifest-path desktop/core/Cargo.toml
cargo test --locked --manifest-path desktop/client/src-tauri/Cargo.toml
cargo test --locked --manifest-path desktop/native/Cargo.toml
cargo build --locked --profile native --manifest-path desktop/native/Cargo.toml
```

The size-optimized executable is under `desktop/target/native` or
`$env:CARGO_TARGET_DIR/native`. With all desktop clients stopped, start
`openppp2-native.exe --smoke` to exercise window creation, hiding at 6 seconds,
reopening at 11 seconds and exit at 16 seconds. Record private bytes, CPU
and exit status. Keep this run separate from connected measurements.

For an explicitly authorized Windows proxy test, build the same target with
`--features live-test`, set `OPENPPP2_TEST_KERNEL` to an absolute trusted kernel
path and `OPENPPP2_TEST_NODE` to a saved manual node name. Check that ports
38421 and 38422 are free. Run with `--live` only when no session is active.
The isolated preferences disable automatic system proxy changes. Confirm
HTTP success using an explicit loopback proxy request, sample both processes
and verify exit after 36 seconds. Never distribute the live-test build.
See [the acceptance checklist](../../desktop/desktop_native_slint_plan.md).

With `OPENPPP2_TEST_KERNEL` set to the trusted Windows executable, exercise
the DNS and routing editor model against a temporary policy workspace.
The test runs offline policy init, check and explain without opening a tunnel.

```powershell
cargo test --locked --manifest-path desktop/native/Cargo.toml -- --ignored kernel_accepts_dns_form
```

## Root CMake test-related options

All of these options default to `OFF`:

| Option | Effect |
|---|---|
| `ENABLE_TESTS` | Enables CTest and adds the root GTest/DNS test subdirectory. |
| `ENABLE_COVERAGE` | Adds LLVM coverage instrumentation on non-MSVC toolchains. |
| `ENABLE_VMUX_CHURN_TEST` | Builds and registers the root-linked VMUX carrier-churn integration test. |
| `ENABLE_VMUX_RECEIVE_SEMANTICS_TEST` | Builds and registers the root-linked VMUX receive-semantics test. |
| `ENABLE_ASAN`, `ENABLE_UBSAN` | Enable diagnostic sanitizer flags in the root project; not production build modes. |

Production build options are explicit by profile. Linux generic builds keep
`ENABLE_XTCP=ON` but disable `ENABLE_IO_URING`, `ENABLE_SYSNAT`, `ENABLE_SIMD`,
and `ENABLE_SSEA_SIMD`; the `-modern` Linux package enables all five and
requires Linux 5.10+, BPF/TC permissions, and a CPU supporting the selected
SIMD levels.
Android, macOS, and Windows pass their platform-specific values explicitly.
Windows MSBuild accepts `/p:OpenPPP2EnableSimd=false` to remove `__SIMD__`.

## CI coverage today

The control-plane lifecycle contract, issue decomposition, and platform acceptance limits are documented in [VPN Network Lifecycle Contract](../architecture/NETWORK_LIFECYCLE_CONTRACT.md). Offline tests and real-system tests are separate evidence; passing CTest does not verify Windows DNS, route, or proxy restoration on a host.

`.github/workflows/test.yml` is the primary unit-test workflow. It runs the standalone C++/coverage path (including `tools/check_include_boundaries.sh`, `tools/check_vcxproj_sources.sh`, `tools/check_repository_layout.py`, `tools/check_docs.py`, its selected `tests/tooling` checks, `tools/prepare_xtcp.sh` + upstream XTCP tests, and Linux namespace route/DNS rollback), a separate full-suite ThreadSanitizer job, lifecycle sanitizers, P2P v2 isolated ASan/UBSan, Guardian and Go checks, Desktop Client frontend and Rust checks (`desktop-rust` on Ubuntu and Windows via `npm ci`, `npm test`, `npm run build`, and `cargo test --locked`), Flutter tests, and iOS logic tests.

Native build workflows are separate from that unit workflow. Read the relevant workflow before calling a platform or feature combination CI-covered.
