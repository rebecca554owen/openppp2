import hashlib
import json
import pathlib
import struct
import tempfile
import unittest
import zipfile

from package_windows_slint_rc import assemble, check_amd64

REV = "f" * 40

def fixture_pe():
    head = bytearray(72)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 64)
    head[64:70] = b"PE\0\0\x64\x86"
    return head

class CandidateTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = pathlib.Path(root.name)
        self.gui = self.root / "gui.exe"
        self.gui.write_bytes(fixture_pe())
        self.note = self.root / "readme.md"
        self.note.write_text("fixture")
        self.kernel = self.root / "kernel.zip"

    def write_kernel(self, revision=REV, include_ppp=True):
        with zipfile.ZipFile(self.kernel, "w") as z:
            z.writestr("kernel-source-sha.txt", revision)
            if include_ppp:
                z.writestr("ppp.exe", fixture_pe())
            z.writestr("Driver/x64/sysproxy64.exe", fixture_pe())
            for name in ("appsettings.json", "secret.key", "../outside.txt"):
                z.writestr(name, b"synthetic excluded fixture")

    def run_assemble(self, dirname="out"):
        out = self.root / dirname
        assemble(self.kernel, self.gui, self.note, self.note, REV, out)
        return out

    def test_exact_members_digests_and_reproducible_output(self):
        self.write_kernel()
        result = self.run_assemble()
        archive = next(result.glob("*.zip"))
        with zipfile.ZipFile(archive) as z:
            manifest = json.loads(z.read("manifest.json"))
            self.assertEqual(set(z.namelist()), {"OpenPPP2-Client.exe", "ppp.exe", "Driver/x64/sysproxy64.exe",
                                                  "README-RC.md", "LICENSE", "manifest.json"})
            self.assertEqual(manifest["source_sha"], REV)
            for item in manifest["files"]:
                self.assertEqual(item["sha256"], hashlib.sha256(z.read(item["path"])).hexdigest())
            self.assertEqual((result / "manifest.json").read_bytes(), z.read("manifest.json"))
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),
                         (result / "SHA256SUMS.txt").read_text().split()[0])
        self.assertEqual(next(self.run_assemble("out2").glob("*.zip")).read_bytes(), archive.read_bytes())

    def test_denied_mismatched_revision(self):
        self.write_kernel("e" * 40)
        with self.assertRaisesRegex(ValueError, "requested revision"):
            self.run_assemble()
        self.assertFalse((self.root / "out").exists())

    def test_denied_missing_kernel(self):
        self.write_kernel(include_ppp=False)
        with self.assertRaisesRegex(ValueError, "Missing kernel members"):
            self.run_assemble()

    def test_denied_wrong_architecture(self):
        pe = fixture_pe()
        pe[68:70] = b"\x4c\x01"
        with self.assertRaisesRegex(ValueError, "Not an x64"):
            check_amd64(pe, "x86.exe")

if __name__ == "__main__":
    unittest.main()
