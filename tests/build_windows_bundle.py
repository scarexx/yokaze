"""Build the native release with its service pin. Never starts or installs a service."""
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import zipfile


ROOT = Path(__file__).resolve().parents[1]
OUT = (ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "release").resolve()
WINTUN_SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_amd64_pe(path):
    with path.open("rb") as f:
        dos = f.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            raise ValueError(f"{path.name}: missing PE DOS header")
        offset, = struct.unpack_from("<I", dos, 60)
        if not 64 <= offset <= 1024 * 1024:
            raise ValueError(f"{path.name}: invalid PE header offset")
        f.seek(offset)
        pe = f.read(26)
    if (len(pe) != 26 or pe[:4] != b"PE\0\0" or
            struct.unpack_from("<H", pe, 4)[0] != 0x8664 or
            struct.unpack_from("<H", pe, 20)[0] < 2 or
            struct.unpack_from("<H", pe, 24)[0] != 0x20B):
        raise ValueError(f"{path.name}: expected AMD64 PE32+")


def build():
    dll = OUT / "wintun.dll"
    if dll.is_file():
        require_amd64_pe(dll)
    if not dll.is_file() or digest(dll) != WINTUN_SHA256:
        raise SystemExit("Expected the pinned official AMD64 wintun.dll in target/release")
    command = ["cargo", "build", "--workspace", "--locked", "--release"]
    if shutil.which("rtk"):
        command.insert(0, "rtk")
    service = OUT / "yokaze-service.exe"
    initial = os.environ.copy()
    initial["YOKAZE_EMBED_WINTUN"] = str(dll)
    if service.is_file():
        initial["YOKAZE_SERVICE_SHA256"] = digest(service)
    subprocess.run(command, cwd=ROOT, env=initial, check=True)
    require_amd64_pe(service)
    subprocess.run([service, "--verify-wintun", dll], cwd=ROOT, check=True)
    pin = digest(service)
    subprocess.run(
        command,
        cwd=ROOT,
        env=dict(os.environ, YOKAZE_SERVICE_SHA256=pin, YOKAZE_EMBED_WINTUN=str(dll)),
        check=True,
    )
    client = OUT / "yokaze.exe"
    for path in (client, service, OUT / "yokaze-cli.exe", dll):
        require_amd64_pe(path)
    if digest(dll) != WINTUN_SHA256:
        raise SystemExit("Wintun hash changed during the build, no archive created")
    subprocess.run([client, "--service", "--verify-wintun", dll], cwd=ROOT, check=True)
    if digest(service) != pin or pin.encode() not in client.read_bytes():
        raise SystemExit("Service mismatch, no archive created")
    bundle = OUT / "yokaze-windows-x64.zip"
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in (client, service, OUT / "yokaze-cli.exe", dll,
                     OUT / "WINTUN-LICENSE.txt", ROOT / "docs" / "THIRD_PARTY.md"):
            archive.write(path, path.name)
    print(bundle)


if __name__ == "__main__":
    build()
