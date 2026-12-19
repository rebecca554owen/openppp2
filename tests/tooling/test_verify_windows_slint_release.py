import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile



ROOT = Path(__file__).resolve().parents[2]
verifier_spec = importlib.util.spec_from_file_location("slint_release", ROOT / "tools/verify_windows_slint_release.py")
verifier = importlib.util.module_from_spec(verifier_spec)
verifier_spec.loader.exec_module(verifier)
NAME, verify = verifier.NAME, verifier.verify
spec = importlib.util.spec_from_file_location("packer", ROOT / "scripts/package_windows_slint_rc.py")
pack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pack)

REV = "1234567890" * 4
RC_NAME = f"openppp2-slint-windows-x64-rc-{REV[:12]}.zip"

class ReleaseVerifierTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.artifact = self.root / "artifact"
        self.output = self.root / NAME
        self.archive = self.artifact / RC_NAME
        gui, doc, kernel = (self.root / name for name in ("client.exe", "readme", "kernel.zip"))
        pe = bytearray(72)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 60, 64)
        pe[64:70] = b"PE\0\0\x64\x86"
        gui.write_bytes(pe)
        doc.write_bytes(b"synthetic")
        with zipfile.ZipFile(kernel, "w") as z:
            z.writestr("ppp.exe", pe)
            z.writestr("kernel-source-sha.txt", REV)
        pack.assemble(kernel, gui, doc, doc, REV, self.artifact)

    def reject(self, detail, revision=REV):
        with self.assertRaisesRegex(ValueError, detail):
            verify(self.artifact, revision, self.output)
        self.assertFalse(self.output.exists())

    def rewrite_archive(self, change):
        with zipfile.ZipFile(self.archive) as z:
            data = {name: z.read(name) for name in z.namelist()}
        change(data)
        with zipfile.ZipFile(self.archive, "w") as z:
            for name, payload in data.items():
                z.writestr(name, payload)
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        (self.artifact / "SHA256SUMS.txt").write_bytes(f"{digest}  {RC_NAME}\n".encode())

    def test_produces_one_exact_stable_zip(self):
        verify(self.artifact, REV, self.output)
        self.assertEqual(self.archive.read_bytes(), self.output.read_bytes())

    def test_wrong_release_revision(self):
        self.reject("Unexpected candidate artifact files", "f" * 40)

    def test_detached_digest_mismatch(self):
        (self.artifact / "SHA256SUMS.txt").write_bytes(b"wrong")
        self.reject("Detached SHA256SUMS")

    def test_external_manifest_mismatch(self):
        (self.artifact / "manifest.json").write_bytes(b"{}")
        self.reject("External/internal manifest mismatch")

    def test_wrong_source_manifest_even_when_both_match(self):
        def malform(data):
            obj = json.loads(data["manifest.json"])
            obj["source_sha"] = "f" * 40
            data["manifest.json"] = json.dumps(obj).encode()
            (self.artifact / "manifest.json").write_bytes(data["manifest.json"])
        self.rewrite_archive(malform)
        self.reject("Release SHA or manifest identity")

    def test_rejects_nonaligned_member_digest(self):
        self.rewrite_archive(lambda data: data.update({"LICENSE": b"SYNTHETIC"}))
        self.reject("Member SHA256")

    def test_rejects_unknown_member_before_use(self):
        self.rewrite_archive(lambda data: data.update({"synthetic.key": b"fixture"}))
        self.reject("Unexpected, duplicate or oversized ZIP members")

    def test_rejects_extra_artifact(self):
        (self.artifact / "rc-kernel.zip").write_bytes(b"fixture")
        self.reject("Unexpected candidate artifact files")

if __name__ == "__main__":
    unittest.main()
