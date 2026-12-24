# Contributing

Use an isolated feature branch, keep commits scoped, and match the style of the files you touch. Native code is
C++17 with four-space indentation. Go changes must be `gofmt` formatted, Dart changes must pass the existing
Flutter analysis and test gates. Desktop Client changes require the relevant checks in [Testing](docs/development/TESTING.md#windows-slint-client), including shared Rust core and Slint targets as applicable; keep the existing Tauri Svelte/JS (`npm test` in `desktop/client`) and Rust (`cargo test --locked --manifest-path src-tauri/Cargo.toml`) fallback checks.

## Boundaries

- `ppp/app/runtime` owns runtime snapshots and lifecycle publication.
- `ppp/app/client/dns` owns client DNS policy and sessions.
- `ppp/app/client/policy` owns client policy-v2 loading, compilation, evaluation, and update services.
- `ppp/app/client/route` owns route state, transactions, and platform route inputs.
- `ppp/app/client/xtcp` owns client XTCP userspace TCP integration and policy bridges.
- `ppp/app/multipath` owns multipath session, control, path dialing, and scheduling state.
- `ppp/app/mux` owns VMUX protocol and scheduling.
- `ppp/coroutines/backend` owns coroutine backend adapters (`BoostFcontextBackend` and optional `CoroccBackend`).
- `ppp/p2p` owns direct-channel protocol primitives.
- Platform directories own operating-system calls; Android and iOS presentation code consumes runtime snapshots.

Do not add `.inc` fragments, owner-only `Bind(this)` helpers, UI log parsing, mutable-container pointers in service
interfaces, or protocol-to-client/server reverse includes. Update paired English and Chinese stable documentation
when behavior changes. See [code style](docs/governance/CODE_STYLE.md) and
[documentation style](docs/governance/DOCUMENTATION_STYLE.md).

## Verification

Run the focused tests for the changed subsystem (such as `scripts/run-cpp-tests.sh` for standalone C++ tests, `go test ./...` for Guardian, `flutter test` for Android, `npm test` and `cargo test --locked` for Desktop Client), then the repository architecture and documentation checks (`tools/check_include_boundaries.sh`, `tools/check_vcxproj_sources.sh`, `tools/check_repository_layout.py`, and `tools/check_docs.py`). Pull
requests must list the commands run and include platform evidence for platform-specific behavior.
