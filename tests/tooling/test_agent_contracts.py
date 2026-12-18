import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class AgentContractsTests(unittest.TestCase):
    def test_guardian_webui_dist_is_present_and_non_empty(self) -> None:
        webui_go = (ROOT / "go/guardian/webui.go").read_text(encoding="utf-8")
        self.assertIn("//go:embed webui/dist/*", webui_go)

        index_html = ROOT / "go/guardian/webui/dist/index.html"
        self.assertTrue(index_html.is_file(), "missing go/guardian/webui/dist/index.html")
        self.assertTrue(
            index_html.read_text(encoding="utf-8").strip(),
            "go/guardian/webui/dist/index.html must not be empty",
        )

    def test_desktop_default_appsettings_matches_ppp_and_guardian_keys(self) -> None:
        default_path = ROOT / "desktop/core/src/default-appsettings.json"
        appsettings_path = ROOT / "appsettings.json"
        validator_path = ROOT / "go/guardian/profile/validator.go"
        app_config_h = ROOT / "ppp/configurations/AppConfiguration.h"

        default_cfg = json.loads(default_path.read_text(encoding="utf-8"))
        root_cfg = json.loads(appsettings_path.read_text(encoding="utf-8-sig"))
        self.assertIsInstance(default_cfg, dict)
        self.assertIsInstance(root_cfg, dict)

        app_config_text = app_config_h.read_text(encoding="utf-8", errors="replace")
        unknown_keys = set(default_cfg) - set(root_cfg)
        if "telemetry" in unknown_keys:
            self.assertRegex(app_config_text, r"\btelemetry\s*;")
            unknown_keys.discard("telemetry")
        self.assertEqual(
            set(),
            unknown_keys,
            f"default-appsettings.json has unexpected top-level keys: {sorted(unknown_keys)}",
        )

        validator_text = validator_path.read_text(encoding="utf-8")
        block = re.search(r"var\s+knownPPPKeys\s*=\s*map\[string\]struct\{\}\s*\{(.*?)\}", validator_text, re.DOTALL)
        self.assertIsNotNone(block, "could not parse knownPPPKeys in go/guardian/profile/validator.go")
        known_ppp_keys = set(re.findall(r'"([^"]+)"\s*:', block.group(1)))
        self.assertTrue(
            set(default_cfg) & known_ppp_keys,
            "default-appsettings.json must contain Guardian knownPPPKeys",
        )
        self.assertTrue(
            {"concurrent", "key", "tcp", "udp", "websocket", "server", "client"}.issubset(
                default_cfg
            )
        )

    def test_gitnexusignore_is_tracked_and_uses_hyphenated_third_party(self) -> None:
        ignore_path = ROOT / ".gitnexusignore"
        self.assertTrue(ignore_path.is_file(), "missing .gitnexusignore")
        lines = [line.strip() for line in ignore_path.read_text(encoding="utf-8").splitlines()]
        self.assertIn("third-party/", lines)
        self.assertFalse(
            any("third_party" in line for line in lines),
            ".gitnexusignore must use third-party/, not third_party/",
        )

        gitignore_lines = [
            line.strip()
            for line in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        ]
        self.assertNotIn(".gitnexusignore", gitignore_lines)

        if shutil.which("git"):
            result = subprocess.run(
                ["git", "check-ignore", ".gitnexusignore"],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(0, result.returncode, ".gitnexusignore must not be gitignored")

    def test_rgignore_excludes_known_noise_paths(self) -> None:
        rgignore = ROOT / ".rgignore"
        self.assertTrue(rgignore.is_file(), "missing .rgignore")
        lines = {line.strip() for line in rgignore.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")}
        expected = {
            "common/lwip/",
            "common/json/",
            "ppp/ssl/root_certificates.hpp",
            "ppp/net/http/httplib.h",
            "go/guardian/webui/dist/",
            "docs/archive/",
            "tools/xtcp-patches/",
            "tools/bench/baseline/",
            "third-party/",
            "*.patch",
        }
        missing = sorted(expected - lines)
        self.assertEqual([], missing, f".rgignore missing noise exclusions: {missing}")

    def test_gitattributes_allows_vcxproj_crlf_eol(self) -> None:
        attrs = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
        normalized = {" ".join(line.split()) for line in attrs if line.strip() and not line.lstrip().startswith("#")}
        self.assertIn("*.vcxproj whitespace=cr-at-eol", normalized)
        self.assertIn("*.vcxproj.filters whitespace=cr-at-eol", normalized)


if __name__ == "__main__":
    unittest.main()
