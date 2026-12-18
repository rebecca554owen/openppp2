import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/prepare_reviewed_release_notes.py"
spec = importlib.util.spec_from_file_location("reviewed_notes", TOOL)
notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notes)
TAG = "v2.1.10.4"

class ReviewedReleaseNotesTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.note = self.root / "docs/operations/releases" / f"{TAG}.md"
        self.note.parent.mkdir(parents=True)
        self.good = (ROOT / "docs/operations/releases" / f"{TAG}.md").read_bytes()
        self.note.write_bytes(self.good)
        (self.root / "CMakeLists.txt").write_text("PROJECT($VAR VERSION 2.1.10.4 LANGUAGES C CXX)\n".replace("$VAR", "$" + "{NAME}"))
        self.header = self.root / "ppp/stdafx.h"
        self.header.parent.mkdir()
        self.header.write_text('#define PPP_APPLICATION_VERSION ("2.1.10.4")\n')

    def test_actual_tree_matches_tag_and_reviewed_body(self):
        body = notes.render(ROOT, TAG)
        self.assertTrue(body.startswith("# OpenPPP2 v2.1.10.4\n"))
        self.assertIn("openppp2-slint-windows-x64.zip", body)
        self.assertEqual(body.count(notes.ASAN), 1)
        self.assertNotIn("**Full Changelog**", body)

    def test_invalid_tag_is_not_a_path(self):
        with self.assertRaisesRegex(ValueError, "exact"):
            notes.render(self.root, "../v2.1.10.4")

    def test_missing_note_fails_without_output(self):
        self.note.unlink()
        output = self.root / "body.md"
        result = subprocess.run([sys.executable, str(TOOL), "--repo", str(self.root), TAG, str(output)],
                                text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Missing or invalid reviewed notes", result.stderr)
        self.assertFalse(output.exists())

    def test_invalid_utf8_is_not_replaced(self):
        self.note.write_bytes(b"\xff")
        with self.assertRaises(UnicodeDecodeError):
            notes.render(self.root, TAG)

    def test_mismatched_heading_and_missing_section(self):
        self.note.write_bytes(self.good.replace(b"# OpenPPP2 v2.1.10.4", b"# OpenPPP2 v2.1.10.3"))
        with self.assertRaisesRegex(ValueError, "heading"):
            notes.render(self.root, TAG)
        self.note.write_bytes(self.good.split(b"## Verification")[0])
        with self.assertRaisesRegex(ValueError, "sections"):
            notes.render(self.root, TAG)

    def test_mismatched_runtime_and_cmake_rejected(self):
        self.header.write_text('#define PPP_APPLICATION_VERSION ("2.1.10.3")\n')
        with self.assertRaisesRegex(ValueError, "disagrees"):
            notes.render(self.root, TAG)
        self.header.write_text('#define PPP_APPLICATION_VERSION ("2.1.10.4")\n')
        cmake = self.root / "CMakeLists.txt"
        cmake.write_bytes(cmake.read_bytes().replace(b"2.1.10.4", b"2.1.10.3"))
        with self.assertRaisesRegex(ValueError, "disagrees"):
            notes.render(self.root, TAG)

if __name__ == "__main__":
    unittest.main()
