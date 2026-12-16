"""Build the same checked ZIP and MSI on a workstation or a GitHub runner."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = (ROOT / os.environ.get("CARGO_TARGET_DIR", "target")).resolve()
BIN = TARGET / "release"
ARCHIVE = BIN / "yokaze-windows-x64.zip"
DRIVER = "https://www.wintun.net/builds/wintun-0.14.1.zip"
PIN = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"


def msi_version(version):
    # Windows compares only the first three fields. Reserve 99 for stable.
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-rc\.([1-9]\d?))?", version)
    if not m:
        raise ValueError(version)
    major, minor, patch = map(int, m.groups()[:3])
    rc = int(m[4] or 99)
    if max(major, minor) > 255 or patch > 654 or (m[4] and rc >= 99):
        raise ValueError(version)
    return f"{major}.{minor}.{patch * 100 + rc}"


def prepare():
    BIN.mkdir(parents=True, exist_ok=True)
    package = TARGET / "wintun.zip"
    if not package.exists():
        with urllib.request.urlopen(DRIVER, timeout=60) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != PIN:
            raise ValueError("Unexpected Wintun archive")
        package.write_bytes(data)
    if hashlib.sha256(package.read_bytes()).hexdigest() != PIN:
        raise ValueError("Wintun hash mismatch")
    with zipfile.ZipFile(package) as z:
        for src, dst in [("bin/amd64/wintun.dll", "wintun.dll"), ("LICENSE.txt", "WINTUN-LICENSE.txt")]:
            (BIN / dst).write_bytes(z.read("wintun/" + src))


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag")
    parser.add_argument("--wix", default="wix")
    args = parser.parse_args()
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    if args.tag and args.tag != "v" + version:
        raise SystemExit("Tag does not match Cargo.toml")
    numeric = msi_version(version)
    prepare()
    run(sys.executable, "tests/build_windows_bundle.py")
    run(sys.executable, ".agents/skills/yokaze-bundle/scripts/verify.py",
        "--release", BIN, "--zip", ARCHIVE)
    stage = TARGET / "payload"
    stage.mkdir(exist_ok=True)
    with zipfile.ZipFile(ARCHIVE) as z:
        for entry in z.namelist():
            if Path(entry).name != entry:
                raise ValueError(entry)
            (stage / entry).write_bytes(z.read(entry))
    out = TARGET / "dist"
    out.mkdir(exist_ok=True)
    name = f"yokaze-{version}-windows-x64"
    portable = out / (name + "-portable.zip")
    shutil.copyfile(ARCHIVE, portable)
    installer = out / (name + ".msi")
    run(args.wix, "build", "packaging/windows.wxs", "-arch", "x64",
        "-d", "Bundle=" + str(stage), "-d", "Version=" + numeric,
        "-intermediateFolder", TARGET / "wix-obj", "-pdbtype", "none", "-o", installer)
    (out / "SHA256SUMS.txt").write_text("".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
        for path in [portable, installer]), encoding="ascii")


if __name__ == "__main__":
    main()
