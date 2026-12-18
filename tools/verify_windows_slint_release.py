#!/usr/bin/env python3
"""Verify the exact Slint Actions artifact and emit one stable release ZIP."""
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import stat
import struct
import zipfile

NAME = "openppp2-slint-windows-x64.zip"
GUI = "OpenPPP2-Client.exe"
REQUIRED = {GUI, "ppp.exe", "LICENSE", "README-RC.md"}
OPTIONAL = {
    "PaperAirplane.dll", "wintun.dll", "Driver/x64/PaperAirplane.dll",
    "Driver/x64/sysproxy64.exe", "OemVista.inf", "tap0901.cat", "tap0901.sys",
    "tapinstall.exe", "cacert.pem", "cacert.sha256", "dns-rules.txt",
    "firewall-rules.txt", "ip.txt", "cmcc.txt",
}
LIMIT = 150 * 1024 * 1024
META_LIMIT = 64 * 1024


def no_dup_keys(pairs):
    values = {}
    for name, value in pairs:
        if name in values:
            raise ValueError(f"Duplicate manifest field: {name!r}")
        values[name] = value
    return values


def amd64(file, name):
    header = file.read(64)
    if len(header) == 64 and header[:2] == b"MZ":
        offset, = struct.unpack_from("<I", header, 60)
        if 64 <= offset <= META_LIMIT:
            file.seek(offset)
            if file.read(6) == b"PE\0\0\x64\x86":
                return
    raise ValueError(f"Not an x64 Windows PE: {name}")


def verify(artifact, revision, output):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected full release SHA")
    archive_name = f"openppp2-slint-windows-x64-rc-{revision[:12]}.zip"
    expected = {archive_name, "SHA256SUMS.txt", "manifest.json"}
    entries = list(artifact.iterdir())
    if {f.name for f in entries} != expected or any(f.is_symlink() or not f.is_file() for f in entries):
        raise ValueError("Unexpected candidate artifact files")
    archive = artifact / archive_name
    hashes = artifact / "SHA256SUMS.txt"
    external = artifact / "manifest.json"
    if not (0 < archive.stat().st_size <= LIMIT and
            0 < hashes.stat().st_size <= 512 and
            0 < external.stat().st_size <= META_LIMIT):
        raise ValueError("Archive or detached metadata size is invalid")
    with archive.open("rb") as af:
        digest = hashlib.file_digest(af, "sha256").hexdigest()
        if hashes.read_bytes() != f"{digest}  {archive_name}\n".encode("ascii"):
            raise ValueError("Detached SHA256SUMS does not match candidate archive")
        af.seek(0)
        with zipfile.ZipFile(af) as z:
            members = z.infolist()
            names = {item.filename for item in members}
            permitted = REQUIRED | OPTIONAL | {"manifest.json"}
            if (not (REQUIRED | {"manifest.json"}) <= names <= permitted
                    or len(names) != len(members)
                    or any(item.is_dir() or not 0 < item.file_size <= LIMIT
                           or stat.S_ISLNK(item.external_attr >> 16) for item in members)
                    or sum(item.file_size for item in members) > LIMIT
                    or z.getinfo("manifest.json").file_size > META_LIMIT):
                raise ValueError("Unexpected, duplicate or oversized ZIP members")
            data = external.read_bytes()
            if data != z.read("manifest.json"):
                raise ValueError("External/internal manifest mismatch")
            manifest = json.loads(data, object_pairs_hook=no_dup_keys)
            if not isinstance(manifest, dict) or (
                manifest.get("source_sha") != revision or
                manifest.get("target") != "x86_64-pc-windows-msvc" or
                manifest.get("gui") != "Slint" or manifest.get("launcher") != GUI or
                manifest.get("release_candidate") is not True or
                manifest.get("application_signing_performed") is not False or
                not isinstance(manifest.get("files"), list)
            ):
                raise ValueError("Release SHA or manifest identity is invalid")
            checked = set()
            for item in manifest["files"]:
                if not isinstance(item, dict) or set(item) != {"path", "bytes", "sha256"}:
                    raise ValueError("Invalid per-file manifest entry")
                name = item["path"]
                if not isinstance(name, str) or name not in names - {"manifest.json"} or name in checked:
                    raise ValueError("Invalid or repeated manifest path")
                checked.add(name)
                if type(item["bytes"]) is not int or z.getinfo(name).file_size != item["bytes"]:
                    raise ValueError(f"Member size does not match manifest: {name}")
                with z.open(name) as f:
                    if hashlib.file_digest(f, "sha256").hexdigest() != item["sha256"]:
                        raise ValueError(f"Member SHA256 does not match manifest: {name}")
            if checked != names - {"manifest.json"}:
                raise ValueError("Manifest does not describe every member")
            for name in (GUI, "ppp.exe"):
                with z.open(name) as f:
                    amd64(f, name)
        af.seek(0)
        with output.open("xb") as dest:
            shutil.copyfileobj(af, dest)
    print(f"Verified Slint Windows x64 {revision}, sha256={digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=pathlib.Path)
    parser.add_argument("revision")
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    if args.output.name != NAME:
        parser.error(f"output basename must be {NAME}")
    verify(args.artifact, args.revision, args.output)


if __name__ == "__main__":
    main()
