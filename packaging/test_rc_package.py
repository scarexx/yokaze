"""Offline release gates. Never launch payloads or access production credentials."""
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

import release as rc

SPEC = importlib.util.spec_from_file_location("builder", rc.ROOT / "tests/build_windows_bundle.py")
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class RcPackage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sources = {name: self.root / name for name in rc.FILES}
        for name, path in self.sources.items():
            path.write_bytes(name.encode())
        self.version = "0.2.0-rc.2"
        stem = "yokaze-" + self.version + "-windows-x64"
        self.msi = self.root / (stem + ".msi")
        self.msi.write_bytes(b"synthetic msi")
        self.zip = self.root / (stem + "-portable.zip")
        self.stage = self.root / "stage"
        self.stage.mkdir()

    def archive(self, extra=None, change=None, skip=None):
        with zipfile.ZipFile(self.zip, "w") as z:
            for name in sorted(rc.FILES):
                if name == skip:
                    continue
                data = name.encode()
                if change == name:
                    data = b"_" * len(data)
                z.writestr(name, data)
            if extra:
                z.writestr(extra, b"extra")

    def test_project_and_tag(self):
        version, ipc = rc.project(rc.ROOT)
        self.assertEqual(rc.project(rc.ROOT, "v" + version), (version, ipc))
        with self.assertRaises(ValueError):
            rc.project(rc.ROOT, "v0.0.0-invalid")

    def test_reject_stale_lock(self):
        (self.root / "Cargo.toml").write_text('[workspace.package]' + "\n" + 'version="0.2.0-rc.2"')
        (self.root / "Cargo.lock").write_text('[[package]]' + "\n" + 'name="gui"' + "\n" + 'version="0.2.0-rc.1"')
        gui = self.root / "crates/gui"
        gui.mkdir(parents=True)
        (gui / "Cargo.toml").write_text('[package]' + "\n" + 'name="gui"' + "\n" + 'version.workspace=true')
        with self.assertRaisesRegex(ValueError, "gui"):
            rc.project(self.root)

    def test_msi_payload_matches_zip_contract(self):
        root = ET.parse(rc.ROOT / "packaging/windows.wxs")
        paths = [node.get("Source") for node in root.findall(".//{*}File")]
        self.assertCountEqual(paths, ["$(var.Bundle)\\" + name for name in rc.FILES])
        self.assertEqual(root.find(".//{*}Package").get("UpgradeCode"), "D24C65B3-B540-442C-8E1B-4AFAFC19FF8A")
        self.assertFalse(root.findall(".//{*}CustomAction"))
        self.assertFalse(root.findall(".//{*}ServiceInstall"))

    def test_stage_exact_package(self):
        self.archive()
        rc.stage_archive(self.zip, self.stage, self.sources)
        self.assertEqual({p.name for p in self.stage.iterdir()}, rc.FILES)
        for name, path in self.sources.items():
            self.assertEqual(path.read_bytes(), (self.stage / name).read_bytes())

    def test_reject_unexpected_missing_case_duplicate_and_traversal(self):
        for kwargs in (dict(extra="../outside"), dict(extra="YOKAZE.EXE"),
                       dict(extra="update.cmd"), dict(skip="wintun.dll")):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, "entries"):
                self.archive(**kwargs)
                rc.stage_archive(self.zip, self.stage, self.sources)
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_reject_symlink_entry(self):
        self.archive(skip="yokaze.exe")
        with zipfile.ZipFile(self.zip, "a") as z:
            entry = zipfile.ZipInfo("yokaze.exe")
            entry.create_system = 3
            entry.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(entry, b"yokaze.exe")
        with self.assertRaisesRegex(ValueError, "Invalid archive entry"):
            rc.stage_archive(self.zip, self.stage, self.sources)

    def test_reject_stale_payload_same_length(self):
        self.archive(change="yokaze-service.exe")
        with self.assertRaisesRegex(ValueError, "differs"):
            rc.stage_archive(self.zip, self.stage, self.sources)

    def test_wrong_pe_machine_and_format(self):
        dll = self.sources["wintun.dll"]
        for machine, magic in [(0x8664, 0x20B), (0xAA64, 0x20B), (0x14C, 0x10B), (0x8664, 0x10B)]:
            data = bytearray(128)
            data[:2] = b"MZ"
            struct.pack_into("<I", data, 60, 64)
            struct.pack_into("<4sH14xH2xH", data, 64, b"PE\0\0", machine, 2, magic)
            dll.write_bytes(data)
            if machine == 0x8664 and magic == 0x20B:
                builder.require_amd64_pe(dll)
            else:
                with self.assertRaisesRegex(ValueError, "AMD64"):
                    builder.require_amd64_pe(dll)

    def test_offline_driver_must_exist_and_match(self):
        with patch.object(rc, "TARGET", self.root), patch.object(rc, "BIN", self.root / "bin"), \
                patch.object(rc.urllib.request, "urlopen", side_effect=AssertionError):
            with self.assertRaises(FileNotFoundError):
                rc.prepare(offline=True)
            (self.root / "wintun.zip").write_bytes(b"not official")
            with self.assertRaisesRegex(ValueError, "Wintun hash"):
                rc.prepare(offline=True)

    def test_unsigned_manifest_uses_exact_asset_bytes(self):
        self.archive()
        args = (self.version, 1, 25, "test_key", self.msi, self.zip)
        raw = rc.manifest(*args)
        self.assertEqual(raw, rc.manifest(*args))
        self.assertTrue(raw.startswith(b"{"))
        doc = json.loads(raw.decode("utf-8"))
        self.assertEqual(doc["channel"], "prerelease")
        self.assertEqual(doc["compatibility"], dict(client=self.version, service=self.version, ipc=1))
        self.assertEqual(doc["repository"], "scarexx/yokaze")
        self.assertEqual(doc["release_id"], 25)
        self.assertEqual(len(doc["packages"]), 2)
        for kind, path, item in zip(("msi", "portable"), (self.msi, self.zip), doc["packages"]):
            self.assertEqual(item, dict(kind=kind, name=path.name, size=len(path.read_bytes()),
                                        sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
        self.assertFalse((self.root / "update-manifest.sig").exists())

    def test_reject_bad_id_key_path_and_empty_asset(self):
        self.archive()
        for rid, key in [(True, "id"), (0, "test"), (2**64, "test"), (1, "x" * 65), (1, "key/path")]:
            with self.assertRaises(ValueError):
                rc.manifest(self.version, 1, rid, key, self.msi, self.zip)
        with self.assertRaises(ValueError):
            rc.manifest(self.version, 1, 1, "test", self.zip, self.msi)
        self.msi.write_bytes(b"")
        with self.assertRaises(ValueError):
            rc.manifest(self.version, 1, 1, "test", self.msi, self.zip)

    def test_refuse_newer_ipc_or_oversize_update(self):
        self.archive()
        with self.assertRaisesRegex(ValueError, "IPC"):
            rc.manifest(self.version, 2, 1, "test", self.msi, self.zip)
        with patch.object(Path, "is_symlink", return_value=False), \
                patch.object(Path, "is_file", return_value=True), \
                patch.object(Path, "stat") as mocked:
            mocked.return_value.st_size = 512 * 1024 * 1024 + 1
            with self.assertRaisesRegex(ValueError, "Invalid package"):
                rc.manifest(self.version, 1, 1, "test", self.msi, self.zip)

    def test_release_notes_include_areas_not_paths(self):
        note = rc.changelog(self.version, ["crates/updater/private.txt", "crates/gui/special.rs"])
        self.assertIn(self.version, note)
        self.assertIn("Проверка обновлений", note)
        self.assertNotIn("private", note)
        self.assertNotIn("special", note)

    def test_verify_only_workflow(self):
        workflow = (rc.ROOT / ".github/workflows/windows.yml").read_text("utf-8")
        for forbidden in ("contents: write", "gh release", "secrets.", "pull_request_target"):
            self.assertNotIn(forbidden, workflow)
        self.assertIn("needs: verify", workflow)
        for line in workflow.splitlines():
            if "uses: " in line:
                self.assertRegex(line, r"@[\da-f]{40}(?: |$)")

    def test_signed_release_workflow_guards(self):
        workflow = (rc.ROOT / ".github/workflows/release.yml").read_text("utf-8")
        for forbidden in ("pull_request:", "pull_request_target", "actions/checkout@v", "actions/upload-artifact@v"):
            self.assertNotIn(forbidden, workflow)
        for required in (
            "permissions: {}",
            "needs: verify",
            "if: github.ref_type == 'tag' && startsWith(github.ref_name, 'v')",
            "YOKAZE_UPDATE_APP_CLIENT_ID",
            "YOKAZE_UPDATE_TRUSTED_KEYS",
            "YOKAZE_UPDATE_KEY_ID",
            "YOKAZE_SIGNING_KEY_PKCS8_B64",
            "yokaze-sign.exe pubkey",
            "yokaze-sign.exe sign",
            "yokaze-sign.exe verify",
            "update-manifest.json",
            "update-manifest.sig",
            "Get-AuthenticodeSignature",
            "Remove-Item -LiteralPath $keyFile -Force",
            "Refusing to overwrite already-published release",
        ):
            self.assertIn(required, workflow)
        for line in workflow.splitlines():
            if "uses: " in line:
                self.assertRegex(line, r"@[\da-f]{40}(?: |$)")
