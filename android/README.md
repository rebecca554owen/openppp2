# OpenPPP2 Android client

> [中文](README_CN.md) · [Technical guide](debug.md) · [Rule assets](android/app/src/main/assets/rules/README.md)

**Status:** Experimental

**Type:** Platform-specific Flutter, Android VPN, and JNI client surface

**Last verified:** 2026-12-06

This directory is the Android client that is shipped with this OpenPPP2 tree. It is a Flutter application backed by an Android `VpnService` and the bundled native `libopenppp2.so`; it is not a standalone SDK or a replacement for the native command-line runtime.

> **Audience:** Flutter/Android developers, JNI/native maintainers, and evaluators testing the client on a disposable device.
> **Supported status:** Experimental platform surface; the native library is supplied separately; no universal device or release support is claimed.
> **Build/runtime boundary:** This directory builds the Flutter app, Android `VpnService`, and JNI bridge around `libopenppp2.so`; a successful build does not establish a working VPN session or replace the native command-line runtime.
> **Canonical next page:** [Technical guide](debug.md) for the current lifecycle, JNI boundary, and troubleshooting signals.

## What is here

- Flutter UI and profile/settings code in `lib/`.
- Android activity, VPN service, state mirror, and JNI declarations in `android/app/src/main/`.
- `android/app/src/main/jniLibs/<ABI>/libopenppp2.so`: local packaging input, not a tracked file.
- Native Android CMake sources and the ABI-oriented `build.sh` helper at this directory level.

The UI currently has Home, launch-options, profiles, and settings areas. The profile manager and selector support search and recovery from empty results. The editor puts common fields first, then encryption, local proxy and explicit Raw JSON; leaving with unsaved changes is guarded. Launch options, per-app proxy, settings and telemetry distinguish saved values, next-connection applicability and privacy/diagnostic scope. Treat the client as an experimental platform surface: validate a real connection and the device's VPN behavior before relying on it operationally.

Home separates connection status from the selected profile's saved settings. The per-app list controls which packages are eligible for VPN routing; it does not mean every request from those apps uses the remote server. With an empty package list, Android does not install an app filter. Expand the connection options for LAN listeners, QUIC blocking and the routing preset.

## Startup and runtime path

Flutter calls the activity via MethodChannel; the VPN service runs in `:vpn` and mirrors native state to files. See [the technical guide](debug.md#connection-lifecycle) for the exact startup and JNI handoff, and [state delivery](debug.md#state-delivery-and-liveness) for diagnostics.

## Work on the Flutter application

From this directory, with a compatible Flutter/Android toolchain installed:

```sh
flutter pub get
flutter test
```

A clean checkout does not contain `libopenppp2.so` in `jniLibs`. In [app/build.gradle](android/app/build.gradle), the debug variant filters x86_64 and release filters arm64-v8a. Supply a matching ABI library before a device run/build; CI populates these from the native ZIPs it builds. The following debug command requires a compatible x86_64 Android environment.

```sh
flutter run
```

Use a disposable development device and a non-production configuration. Do not put credentials or private endpoints in documentation, screenshots, or committed test profiles.

### Rebuild the native library (maintainers)

`CMakeLists.txt` builds `libopenppp2.so` from the shared C/C++ runtime and writes it under `bin/android/<ABI>/`. `build.sh` selects `x86`, `x64`, `arm`, `arm64`, or `all`; it requires an Android NDK plus matching prebuilt Boost and OpenSSL libraries. By default, `build.sh` sets `PPP_ENABLE_XTCP=ON` and runs `../tools/prepare_xtcp.sh` before configuring CMake (pass `PPP_ENABLE_XTCP=OFF` for a compatibility override), whereas invoking `android/CMakeLists.txt` directly defaults `ENABLE_XTCP` to `OFF` unless `-DENABLE_XTCP=ON` is passed with `third-party/xtcp` already prepared. `android/CMakeLists.txt` also supports the optional `ENABLE_COROCC` backend option (default `OFF`).

The Android CI native ZIPs currently use direct CMake with its default XTCP-off setting, not this helper; compare feature switches before treating local and CI builds as equivalent.

A path-independent template for an arm64 release-library build (from the repository root) is:

```sh
cd android
NDK_ROOT=/path/to/android-ndk \
OTHER_ARGS="-DTHIRD_PARTY_LIBRARY_DIR=/path/to/android-third-party" \
./build.sh arm64

mkdir -p android/app/src/main/jniLibs/arm64-v8a
cp ../bin/android/arm64-v8a/libopenppp2.so \
  android/app/src/main/jniLibs/arm64-v8a/libopenppp2.so
```

For the x86_64 debug variant, replace the helper argument by `x64` and all arm64-v8a directory components above by `x86_64`. The helper removes its temporary `build/` directory. Check the active Gradle scripts and package each required ABI deliberately before using the result. The local bootstrap/WSL helper scripts contain overwrite behavior or machine-specific paths, so they are not general onboarding commands.

## Documentation boundary

- [Technical guide](debug.md) documents the current Flutter/Kotlin/JNI implementation and troubleshooting signals.
- [Rule assets](android/app/src/main/assets/rules/README.md) documents the bundled GeoIP/GeoSite fallback files.

Configuration field semantics, protocol behavior, and cross-platform runtime guarantees belong to the canonical project documentation, not to this platform wrapper.
