#!/usr/bin/env python3
"""Assemble a Windows x64 Slint RC; never extract arbitrary archive entries."""
import argparse
import hashlib
import json
import pathlib
import re
import struct
import zipfile

LAUNCHER = "OpenPPP2-Client.exe"
REQUIRED = {"ppp.exe", "kernel-source-sha.txt"}
OPTIONAL = {
    "PaperAirplane.dll", "wintun.dll", "Driver/x64/PaperAirplane.dll",
    "Driver/x64/sysproxy64.exe", "OemVista.inf", "tap0901.cat", "tap0901.sys",
    "tapinstall.exe", "cacert.pem", "cacert.sha256", "dns-rules.txt",
    "firewall-rules.txt", "ip.txt", "cmcc.txt",
}
MAX_MEMBER = 150 * 1024 * 1024


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_amd64(data, name):
    if len(data) >= 64 and data[:2] == b"MZ":
        start = struct.unpack_from("<I", data, 0x3C)[0]
        if 64 <= start <= len(data) - 6 and data[start:start+6] == b"PE\0\0\x64\x86":
            return
    raise ValueError(f"Not an x64 Windows PE: {name}")


def kernel_files(path, revision):
    values = {}
    with zipfile.ZipFile(path) as src:
        for member in src.infolist():
            name = member.filename.replace("\\", "/")
            if name not in REQUIRED | OPTIONAL:
                continue  # Do not open configurations, keys or any arbitrary files.
            if name in values or member.is_dir() or not 0 < member.file_size <= MAX_MEMBER:
                raise ValueError(f"Invalid or duplicate kernel member: {name}")
            values[name] = src.read(member)
    if missing := REQUIRED - values.keys():
        raise ValueError(f"Missing kernel members: {sorted(missing)}")
    if values.pop("kernel-source-sha.txt").decode("utf-8").strip() != revision:
        raise ValueError("Kernel archive is not from the requested revision")
    check_amd64(values["ppp.exe"], "ppp.exe")
    return values


def assemble(kernel, gui, license_path, readme, revision, out):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("A full lowercase source SHA is required")
    files = kernel_files(kernel, revision)
    files[LAUNCHER] = gui.read_bytes()
    check_amd64(files[LAUNCHER], LAUNCHER)
    files["LICENSE"] = license_path.read_bytes()
    files["README-RC.md"] = readme.read_bytes()
    if any(not payload for payload in files.values()):
        raise ValueError("Empty candidate file")
    manifest = {
        "source_sha": revision,
        "target": "x86_64-pc-windows-msvc",
        "gui": "Slint",
        "launcher": LAUNCHER,
        "release_candidate": True,
        "application_signing_performed": False,
        "files": [
            {"path": name, "bytes": len(data), "sha256": sha256(data)}
            for name, data in sorted(files.items())
        ],
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    files["manifest.json"] = manifest_text.encode("utf-8")
    out.mkdir(parents=True, exist_ok=False)
    archive = out / f"openppp2-slint-windows-x64-rc-{revision[:12]}.zip"
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(files.items()):
            z.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(archive) as z:
        if z.testzip() is not None or set(z.namelist()) != set(files):
            raise ValueError("Candidate archive integrity check failed")
    (out / "manifest.json").write_bytes(files["manifest.json"])
    (out / "SHA256SUMS.txt").write_bytes(
        f"{sha256(archive.read_bytes())}  {archive.name}\n".encode("ascii")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("kernel", "gui", "license-path", "readme", "out"):
        parser.add_argument("--" + arg, type=pathlib.Path, required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    assemble(args.kernel, args.gui, args.license_path, args.readme, args.revision, args.out)


if __name__ == "__main__":
    main()
