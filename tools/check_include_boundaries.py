#!/usr/bin/env python3
"""Cross-platform enforcement of C++ include boundaries and stdafx ceiling."""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path


# stdafx in headers: baseline grows only with new headers, fail only if count increases
# 103 -> 105: P2-e adds ServerUdpRelayHost.h + ServerDatagramPortManager.h, mirroring the client udp headers.
# 105 -> 107: P2-f adds StaticUdpRelayHost.h + StaticDatagramPortManager.h for the static-echo table.
# 107 -> 109: PMTU hardening adds VirtualEthernetPathMtu.h + VirtualEthernetTcpMss.h.
# 109 -> 110: MultipathConfiguration.h keeps typed AppConfiguration fields using ppp::string/vector.
# 110 -> 111: TransmissionFrameLimits.h shares the PPP buffer-based wire limit.
# 111 -> 113: v2.1.12 AEAD record layer adds AuthenticatedRecordProtector.h + RecordKeyDerivation.h.
STDAFX_BASELINE = 113

SOURCE_SUFFIXES = {".h", ".cpp"}
HEADER_SUFFIXES = {".h"}


@dataclass(frozen=True)
class BoundaryRule:
    relative_scope: str
    suffixes: frozenset[str]
    pattern: re.Pattern[str]
    message: str


RULES = (
    BoundaryRule(
        relative_scope="ppp/app/client",
        suffixes=frozenset(SOURCE_SUFFIXES),
        pattern=re.compile(r"#\s*include\s*<ppp/app/server/"),
        message=(
            "client must not include <ppp/app/server/...>; "
            "move shared types to ppp/app/protocol/ or ppp/app/mux/"
        ),
    ),
    BoundaryRule(
        relative_scope="ppp/threading",
        suffixes=frozenset(SOURCE_SUFFIXES),
        pattern=re.compile(
            r"#\s*include\s*<(?:ppp/app/|ppp/ethernet/|ppp/net/asio/vdns|common/libtcpip/)"
        ),
        message=(
            "threading layer must not include app/ethernet/DNS/netstack headers; "
            "wire them through Executors hooks"
        ),
    ),
    BoundaryRule(
        relative_scope="ppp/transmissions",
        suffixes=frozenset(SOURCE_SUFFIXES),
        pattern=re.compile(r"#\s*include\s*<ppp/app/client/"),
        message=(
            "transmissions must not include <ppp/app/client/...>; "
            "decouple through interfaces"
        ),
    ),
    BoundaryRule(
        relative_scope="ppp/app/PppApplicationInternal.h",
        suffixes=frozenset(HEADER_SUFFIXES),
        pattern=re.compile(
            r"#\s*include\s*<ppp/app/(?:client/VEthernetNetworkSwitcher|server/VirtualEthernetSwitcher)\.h>"
        ),
        message=(
            "PppApplicationInternal.h must not include concrete switcher headers"
        ),
    ),
    BoundaryRule(
        relative_scope="ppp/facade/views",
        suffixes=frozenset(HEADER_SUFFIXES),
        pattern=re.compile(r"configurations/AppConfiguration|json/json"),
        message="facade views must not pull AppConfiguration or json/json headers",
    ),
)


def _iter_scope_files(scope_path: Path, suffixes: frozenset[str]) -> list[Path]:
    if not scope_path.exists():
        return []
    if scope_path.is_file():
        return [scope_path] if scope_path.suffix in suffixes else []
    return sorted(
        path
        for path in scope_path.rglob("*")
        if path.is_file() and path.suffix in suffixes
    )


def check_repository(
    root: Path,
    stdafx_baseline: int = STDAFX_BASELINE,
) -> tuple[list[str], int]:
    """Return (violations, stdafx_header_count) for the repository at root."""
    root = root.resolve()
    violations: list[str] = []

    for rule in RULES:
        scope_path = root / rule.relative_scope
        for path in _iter_scope_files(scope_path, rule.suffixes):
            relative = path.relative_to(root).as_posix()
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for line_number, line in enumerate(lines, 1):
                if rule.pattern.search(line):
                    violations.append(f"{relative}:{line_number}: {rule.message}")

    ppp_root = root / "ppp"
    stdafx_headers: list[str] = []
    if ppp_root.is_dir():
        for path in sorted(ppp_root.rglob("*.h")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if "stdafx" in text:
                stdafx_headers.append(path.relative_to(root).as_posix())

    stdafx_count = len(stdafx_headers)
    if stdafx_count > stdafx_baseline:
        violations.append(
            f"ppp:1: stdafx in ppp/**/*.h increased ({stdafx_count} > {stdafx_baseline}); "
            "do not add new stdafx.h includes in headers — include standard/Boost headers directly"
        )

    return violations, stdafx_count


def main(argv: list[str]) -> int:
    root = (
        Path(argv[1]).resolve()
        if len(argv) > 1
        else Path(__file__).resolve().parents[1]
    )
    violations, stdafx_count = check_repository(root)
    print(f"INFO: stdafx in ppp/**/*.h = {stdafx_count} (baseline {STDAFX_BASELINE})")
    if violations:
        print("Include boundary violations:")
        for violation in violations:
            print(violation)
        return 1
    print("PASS: include boundaries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
