#!/usr/bin/env python3
"""Render reviewed release notes for a tag whose active versions agree."""
import argparse
import pathlib
import re

TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
ASAN = ("ASan archives are diagnostic builds for debugging and sanitizer analysis. "
        "They are not production binaries; use the matching non-ASan platform archive for normal use.")
SECTIONS = {"Windows x64 desktop", "Upgrade and rollback", "Runtime and VMUX", "Verification"}


def unique_match(pattern, path):
    values = re.findall(pattern, path.read_text(encoding="utf-8"), flags=re.MULTILINE)
    if len(values) != 1:
        raise ValueError(f"Expected exactly one active version in {path.name}")
    return values[0]


def render(repo, tag):
    if not TAG.fullmatch(tag):
        raise ValueError("Expected an exact vMAJOR.MINOR.PATCH.BUILD release tag")
    cmake = unique_match(r"^PROJECT\(\$\{NAME\} VERSION ([0-9.]+) LANGUAGES C CXX\)", repo / "CMakeLists.txt")
    source = unique_match(r'^#define PPP_APPLICATION_VERSION \("([0-9.]+)"\)', repo / "ppp/stdafx.h")
    if cmake != tag[1:] or source != tag[1:]:
        raise ValueError(f"Release tag disagrees with CMake ({cmake}) or runtime ({source})")
    note = repo / "docs/operations/releases" / f"{tag}.md"
    if not note.is_file() or note.is_symlink() or not 0 < note.stat().st_size <= 65536:
        raise ValueError(f"Missing or invalid reviewed notes: {note.name}")
    doc = note.read_text(encoding="utf-8")
    if any(ord(char) < 32 and char not in "\n\t" for char in doc):
        raise ValueError("Reviewed notes contain unexpected control characters")
    heading, _, remainder = doc.partition("\n")
    if heading != f"# OpenPPP2 {tag}":
        raise ValueError("Reviewed release notes heading does not match tag")
    sections = re.split(r"^## ([^\n]+)\n", remainder, flags=re.MULTILINE)
    if len(sections) != 9 or set(sections[1::2]) != SECTIONS or any(not p.strip() for p in sections[2::2]):
        raise ValueError("Required reviewed release notes sections are missing or empty")
    if re.search(r"\b(?:TODO|TBD|FIXME)\b", doc) or re.search(r"^\s*\*\*Full Changelog\*\*", doc, re.MULTILINE):
        raise ValueError("Reviewed notes must not contain placeholders or a duplicate generated changelog")
    return doc.rstrip() + "\n\n> " + ASAN + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("tag")
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    try:
        body = render(args.repo, args.tag)
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(body)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Invalid reviewed release body: {exc}\n")


if __name__ == "__main__":
    main()
