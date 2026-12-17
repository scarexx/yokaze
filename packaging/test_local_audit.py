"""Fixtures for the non-installing RC1/RC2 package audit."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import audit_rc as audit
import release as rc

MSI_FIXTURE = b"Yokaze RC2 synthetic MSI bytes\n"
ZIP_FIXTURE = b"Yokaze RC2 synthetic portable ZIP bytes\n"


def pe_stub(machine=0x8664):
    code = bytearray(128)
    code[:2] = b"MZ"
    struct.pack_into("<I", code, 60, 64)
    struct.pack_into("<4sH14xH2xH", code, 64, b"PE\0\0", machine, 2, 0x20B)
    return bytes(code)


class LocalAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.version = "0.2.0-rc.2"
        self.msi, self.zip = audit.asset_paths(self.root, self.version)
        self.msi.write_bytes(MSI_FIXTURE)
        self.zip.write_bytes(ZIP_FIXTURE)

    def test_asset_names(self):
        self.assertEqual(self.msi.name, "yokaze-0.2.0-rc.2-windows-x64.msi")
        name, archive = audit.asset_paths(self.root, "0.2.0-rc.1")
        self.assertEqual(name.name, "yokaze-0.2.0-rc.1-windows-x64.msi")
        self.assertEqual(archive.name, "yokaze-0.2.0-rc.1-windows-x64-portable.zip")
        msi, portable = audit.asset_paths(self.root, self.version, "e8230280")
        self.assertIn("TEST-UNSIGNED", msi.name)
        self.assertIn("TEST-UNSIGNED", portable.name)
        with self.assertRaises(ValueError):
            audit.asset_paths(self.root, self.version, "../other")
        with self.assertRaises(ValueError):
            rc.manifest(self.version, 1, 25, "test-v1", msi, portable)

    def test_raw_golden_and_mutations(self):
        expected = rc.manifest(self.version, 1, 25, "test-v1", self.msi, self.zip)
        fixture = rc.ROOT / "packaging/fixtures/update-manifest.rc2.unsigned.json"
        self.assertEqual(expected, fixture.read_bytes())
        candidate = self.root / "update-manifest.json"
        candidate.write_bytes(expected)
        audit.compare_unsigned(candidate, expected)
        for data in (b"\xef\xbb\xbf" + expected, expected + b"\n",
                     expected.replace(b'"release_id":25', b'"release_id":26'),
                     expected.replace(b'"ipc":1', b'"ipc":2'),
                     json.dumps(json.loads(expected), indent=2).encode()):
            candidate.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "bytes differ"):
                audit.compare_unsigned(candidate, expected)
        self.zip.write_bytes(ZIP_FIXTURE + b"x")
        mutated = rc.manifest(self.version, 1, 25, "test-v1", self.msi, self.zip)
        candidate.write_bytes(expected)
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            audit.compare_unsigned(candidate, mutated)

    def test_checksums_require_exact_names_and_bytes(self):
        sums = self.root / "SHA256SUMS.txt"
        entries = [f"{rc.sha(p)}  {p.name}\n" for p in (self.msi, self.zip)]
        good = "".join(entries)
        sums.write_text(good, "ascii")
        audit.checksums(sums, (self.msi, self.zip))
        for bad in (entries[0], good + entries[0], good.replace("  yokaze", "  ../yokaze"),
                    good.replace(rc.sha(self.msi), "0" * 64)):
            sums.write_text(bad, "ascii")
            with self.assertRaises(ValueError):
                audit.checksums(sums, (self.msi, self.zip))

    def test_pin_crosses_chunk_boundary(self):
        marker = b"b" * 64
        data = b"x" * (1024 * 1024 - 20) + marker
        self.assertEqual(audit.digest_and_contains(io.BytesIO(data), marker),
                         (hashlib.sha256(data).hexdigest(), True))

    def test_inventory_recognizes_valid_pe_pin_and_rejects_mismatch(self):
        service = pe_stub()
        pin = hashlib.sha256(service).hexdigest().encode()
        with patch.object(audit, "WINTUN_SHA256", hashlib.sha256(pe_stub()).hexdigest()):
            variants = ((pin, 0x8664, None), (b"incorrect", 0x8664, "GUI service pin"),
                        (pin, 0xAA64, "AMD64"))
            for payload, machine, fail in variants:
                with zipfile.ZipFile(self.zip, mode="w") as archive:
                    for name in sorted(rc.FILES):
                        data = service if name in audit.PE_FILES else name.encode()
                        if name == "yokaze.exe":
                            data = pe_stub(machine) + payload
                        archive.writestr(name, data)
                if fail is None:
                    self.assertEqual(set(audit.portable_inventory(self.zip)), rc.FILES)
                else:
                    with self.assertRaisesRegex(ValueError, fail):
                        audit.portable_inventory(self.zip)

    def test_fixture_regression_never_needs_signature_key(self):
        path = rc.ROOT / "packaging/fixtures"
        self.assertFalse(any(p.suffix in (".sig", ".pem", ".key") for p in path.iterdir()))

    def test_prebuilt_flags_never_emit_update_manifest(self):
        for args in (["--test-prebuilt", "--offline"],
                     ["--test-commit", "e8230280", "--offline"],
                     ["--test-prebuilt", "--test-commit", "e8230280"],
                     ["--test-prebuilt", "--test-commit", "e8230280", "--offline",
                      "--key-id", "test-v1", "--draft-id", "25"]):
            result = subprocess.run([sys.executable, "-B", rc.ROOT / "packaging/release.py", *args],
                                    cwd=rc.ROOT, check=False, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"cannot produce release metadata", result.stderr)
        with patch.object(rc.subprocess, "check_output",
                          side_effect=["e82302809ed37f8fd734fc0f25224f93587f32ba\n", b" M Cargo.toml"]):
            with self.assertRaisesRegex(ValueError, "clean"):
                rc.test_snapshot_commit("e8230280")
