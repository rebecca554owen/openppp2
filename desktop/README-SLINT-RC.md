# OpenPPP2 Windows x64 Slint portable candidate

This unsigned candidate is for evaluation, not the published release. Extract it to a new folder and start **OpenPPP2-Client.exe** (Slint). Keep the supplied `ppp.exe` alongside it. The launcher does not install drivers, a service, or Tauri; adapter mode may need the matching driver and administrator privileges. Do not test production connections on this candidate before validating its profile and kernel.

## Upgrade and rollback

1. Disconnect and fully exit the old client's tray before starting Slint. Do not run the two clients against the same live profile concurrently.
2. Preserve the old application directory, old kernel and a private backup of `%APPDATA%\org.openppp2.client`; it may contain credentials. Do not upload this backup.
3. Slint uses that same roaming profile. Check the selected kernel path, imported nodes, subscriptions, routing, autostart target, and system-proxy recovery before promotion. The included kernel is only the fallback when no custom path is configured.
4. To roll back, fully exit Slint, restore the original profile backup if needed, and restart the retained Tauri application. The Tauri source/build remains in `desktop/client`; it is not bundled as a second launcher.

`manifest.json` records source revision and member digests. Verify the ZIP against `SHA256SUMS.txt`. Build-only validation does not establish full feature parity, signed installation, upgrade safety on real profiles, or Windows ARM64 support.
