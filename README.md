# OPENPPP2

Optional dependency: the experimental corocc L0 coroutine backend is **OFF by
default**. Boost fcontext remains the default. See
[build and tests](docs/development/COROCC_BACKEND.md) and
[design](docs/adr/0003-corocc-coroutine-backend.md).

> Status: Current
> Type: Navigation
> Last verified: 2026-12-06
> Documentation index: [Documentation by task](docs/README.md) · Chinese: [简体中文](README_CN.md)

English | [简体中文](README_CN.md)

OPENPPP2 is a C++ network runtime. The root CMake project builds the native
`ppp` executable and the static `openppp2_lib` library. This page is the
repository entry point; use the task pages below for current instructions. If this README came from an extracted ZIP without the source tree, use the [documentation index on GitHub](https://github.com/Miaocchi/openppp2/blob/main/docs/README.md) or the [online handbook](https://miaocchi.github.io/openppp2/) instead of the relative source links. [中文手册](https://miaocchi.github.io/openppp2/zh/).

## One first-use path

For a first native `ppp` run, follow these pages in order:

1. [Getting started](docs/getting-started/README.md)
2. [Write a minimal configuration](docs/getting-started/CONFIGURE.md)
3. [Configuration reference](docs/reference/CONFIGURATION.md) and [CLI reference](docs/reference/CLI_REFERENCE.md) — start the selected client, server, or proxy mode
4. [Operations checklist and troubleshooting](docs/operations/OPERATIONS.md)

## Choose a route

| Role or need | Canonical starting point |
|---|---|
| User: install, configure, and use `ppp` | [Getting started](docs/getting-started/README.md) · [Guides](docs/guides/README.md) |
| Operator: deploy, observe, secure, or troubleshoot | [Operations](docs/operations/README.md) |
| Developer: understand or change the runtime | [Architecture](docs/architecture/README.md) · [Development](docs/development/README.md) · [Source reading guide](docs/development/SOURCE_READING_GUIDE.md) |
| Reference: configuration, CLI, interfaces, and formats | [Reference](docs/reference/README.md) · [Project interface map](docs/reference/PROJECT_INTERFACE_MAP.md) |
| Historical rationale and evidence | [Archive](docs/archive/README.md) · [ADRs](docs/adr/README.md) · [Design](docs/design/README.md) |

## Core and companion surfaces

- **Core `ppp` runtime:** `main.cpp`, `ppp/`, `common/`, and the Windows,
  Linux, or Darwin platform sources selected by the root CMake build. The
  root project includes `tests/` only with `-DENABLE_TESTS=ON`; see the
  [development documentation](docs/development/README.md) for supported test workflows.
- **Go companions:** `go/` is the management backend; `go/guardian/` is the local supervisor, with a separate TUI module. See the [Go product map](go/debug.md); they are not root CMake targets.
- **Android:** `android/` contains the in-tree Flutter application and
  Android/NDK build files.
- **iOS:** `ios/` is a CMake project (`ios/CMakeLists.txt` building
  `openppp2_ios` / `OpenPPP2.xcframework`) plus an Xcode host app and Network
  Extension project (`ios/App/OpenPPP2.xcodeproj`), while `ios/App/Package.swift`
  only hosts logic tests (`OpenPPP2LogicTests`).
- **Desktop:** `desktop/` has a shared Rust core, Slint native GUI, and the Svelte/Vite/Tauri fallback. See the [desktop release entry](docs/operations/releases/v2.1.10.4.md).

These companion surfaces have independent build and readiness boundaries. Read
their local documentation and manifests before treating Guardian, Android, iOS,
or the desktop client as a production deployment path; building core `ppp`
does not build them.

## Major runtime and build options

- **Multipath (experimental, off by default):** Opt-in `client.multipath` and
  `server.multipath` configuration over VMUX with authenticated carriers.
- **VMUX TCP intent routing (off by default):** Opt-in `mux.intent`
  per-flow classification and path selection on negotiated `flow_v2` sessions.
- **Pinned XTCP userspace TCP (`ENABLE_XTCP`):** Default-on in supported root CMake configurations; other platform/build entry points differ. Verify the specific build option; runtime selection is explicit with `--tcp-stack=xtcp`. See the [CLI reference](docs/reference/CLI_REFERENCE.md).
- **Linux build profiles:** Choose the generic compatibility package unless the requirements for your selected feature combination are known. See [platform profiles](docs/guides/PLATFORMS.md#2-linux) for `-modern` and the separately selectable variants.

## `ppp` startup chain

Before bootstrapping, `main.cpp` dispatches network-recovery commands and offline policy CLI commands. The normal runtime loads configuration, resolves the role, initializes its executor and starts the selected process path. See [startup and lifecycle](docs/architecture/STARTUP_AND_LIFECYCLE.md#entry-and-process-owner) for the implementation sequence and shutdown, and the [source reading guide](docs/development/SOURCE_READING_GUIDE.md) for callers.

## Canonical versus historical material

The current task and category pages linked above are the canonical route for
configuration, CLI, operations, and development guidance. Material under
`docs/archive/`, `docs/adr/`, and `docs/design/` preserves historical rationale,
decisions, plans, or evidence; it is not a substitute for current instructions
unless a current page explicitly points to it. Check each page's Status, Type,
Last verified, language-peer, and parent-index metadata before relying on it.
The English and Chinese navigation pages are a maintained pair.
