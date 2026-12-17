"""Build the same checked ZIP and MSI on a workstation or a GitHub runner."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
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
    m = re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.([1-9][0-9]?))?", version)
    if not m:
        raise ValueError(version)
    major, minor, patch = map(int, m.groups()[:3])
    rc = int(m[4] or 99)
    if max(major, minor) > 255 or patch > 654 or (m[4] and rc >= 99):
        raise ValueError(version)
    return f"{major}.{minor}.{patch * 100 + rc}"


def prepare(offline=False):
    BIN.mkdir(parents=True, exist_ok=True)
    package = TARGET / "wintun.zip"
    if not package.exists():
        if offline:
            raise FileNotFoundError("Offline build requires pinned " + str(package))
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


FILES = {"yokaze.exe", "yokaze-service.exe", "yokaze-cli.exe", "wintun.dll",
         "WINTUN-LICENSE.txt", "THIRD_PARTY.md"}


def project(root, tag=None):
    """Match the tag, client, service and IPC crate against the local lock."""
    version = tomllib.loads((root / "Cargo.toml").read_text("utf-8"))["workspace"]["package"]["version"]
    msi_version(version)
    if tag is not None and tag != "v" + version:
        raise ValueError("Tag does not match Cargo.toml")
    locked = tomllib.loads((root / "Cargo.lock").read_text("utf-8"))["package"]
    folders = ["gui", "host", "ipc"]
    if version != "0.2.0-rc.1":
        folders.append("updater")
    for folder in folders:
        package = tomllib.loads((root / "crates" / folder / "Cargo.toml").read_text("utf-8"))["package"]
        versions = [p["version"] for p in locked if p["name"] == package["name"] and "source" not in p]
        if package["version"] != {"workspace": True} or versions != [version]:
            raise ValueError(f"Unmatched version for {folder}")
    source = (root / "crates/ipc/src/lib.rs").read_text("utf-8")
    ipc, = re.findall(r"^pub const VERSION:\s*u16\s*=\s*([0-9]+);", source, re.M)
    return version, int(ipc)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def stage_archive(bundle, stage, sources):
    """Copy only exact, bounded regular entries into a fresh staging directory."""
    with zipfile.ZipFile(bundle) as z:
        if len(z.infolist()) != len(FILES) or set(z.namelist()) != FILES:
            raise ValueError("Unexpected, duplicate or missing archive entries")
        for entry in z.infolist():
            name = entry.filename
            src = sources[name]
            mode = stat.S_IFMT(entry.external_attr >> 16)
            if (mode not in (0, stat.S_IFREG) or entry.orig_filename != name or
                    src.is_symlink() or not src.is_file() or entry.file_size == 0 or
                    entry.file_size != src.stat().st_size):
                raise ValueError("Invalid archive entry: " + name)
            dst = stage / name
            with z.open(entry) as reader, dst.open("xb") as writer:
                shutil.copyfileobj(reader, writer)
            if sha(dst) != sha(src):
                raise ValueError("Bundle differs from source: " + name)


def manifest(version, ipc, release_id, key_id, msi, portable):
    """Prepare exact bytes for an independent trusted signer. Never sign here."""
    msi_version(version)
    if type(ipc) is not int or ipc != 1:
        raise ValueError("Unsupported IPC version for updater")
    if (type(release_id) is not int or not 0 < release_id < 2**64 or
            not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", key_id or "")):
        raise ValueError("Expected a positive draft id and a valid key id")
    stem = f"yokaze-{version}-windows-x64"
    packages = []
    for kind, path, suffix in (("msi", msi, ".msi"), ("portable", portable, "-portable.zip")):
        if (path.name != stem + suffix or path.is_symlink() or not path.is_file() or
                not 0 < path.stat().st_size <= 512 * 1024 * 1024):
            raise ValueError("Invalid package: " + kind)
        packages.append(dict(kind=kind, name=path.name, size=path.stat().st_size, sha256=sha(path)))
    data = dict(schema=1, key_id=key_id, repository="scarexx/yokaze", release_id=release_id,
                version=version, channel="prerelease" if "-rc." in version else "stable",
                platform="windows", arch="x64", min_version="0.2.0-rc.1",
                compatibility=dict(client=version, service=version, ipc=ipc), packages=packages)
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def changelog(version, paths):
    # No raw commit messages, account names, checkout paths or repository URLs.
    areas = [
        (("crates/gui/",), "Интерфейс и настройки приложения."),
        (("crates/host/", "crates/ipc/", "vendor/"), "Сетевой движок и связь клиента со службой."),
        (("crates/updater/",), "Проверка обновлений. Автоматическая установка не подтверждена."),
        (("packaging/", ".github/workflows/"), "Проверки сборки, portable ZIP и MSI."),
        (("docs/", "tests/"), "Документация и проверочные сценарии."),
    ]
    lines = [f"# Yokaze {version} · Windows x64", "", "Изменённые части относительно RC1:", ""]
    lines.extend("- " + title for prefixes, title in areas if any(p.startswith(prefixes) for p in paths))
    lines += ["", "Кандидат для проверки, не подписанный релиз.",
              "Для перехода с RC1 пока нужна ручная установка. Сохраните прежний комплект.",
              "Проверки работы на реальной сети и отката проводятся отдельно."]
    return "\n".join(lines) + "\n"


def prebuilt_archive(directory, target, root=ROOT):
    """Package local release outputs without executing any of them."""
    spec = importlib.util.spec_from_file_location("yokaze_builder", root / "tests/build_windows_bundle.py")
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    sources = {n: directory / n for n in FILES}
    sources["THIRD_PARTY.md"] = root / "docs/THIRD_PARTY.md"
    for name, path in sources.items():
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 512 * 1024 * 1024:
            raise ValueError(f"Bad prebuilt input: {name}")
        if path.suffix in (".exe", ".dll"):
            builder.require_amd64_pe(path)
    if sha(sources["wintun.dll"]) != builder.WINTUN_SHA256:
        raise ValueError("Not the pinned AMD64 Wintun")
    if sha(sources["yokaze-service.exe"]).encode() not in sources["yokaze.exe"].read_bytes():
        raise ValueError("GUI service pin does not match packaged service")
    with zipfile.ZipFile(target, "x", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(sources):
            z.write(sources[name], name)
    return sources


def test_snapshot_commit(ref, root=ROOT):
    current = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if not re.fullmatch(r"[a-f0-9]{8}", ref) or not current.startswith(ref):
        raise ValueError("Test stamp must equal the first eight characters of the checked-out SHA")
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=root):
        raise ValueError("Test snapshot needs a clean source checkout")
    return current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    parser.add_argument("--wix", default="wix")
    parser.add_argument("--test-prebuilt", action="store_true", help="Package existing EXEs without starting them")
    parser.add_argument("--test-commit", help="Eight-character checkout SHA for TEST-UNSIGNED names")
    parser.add_argument("--offline", action="store_true", help="Require cached Wintun and Cargo dependencies")
    parser.add_argument("--check-project", action="store_true", help="Only check version, IPC and lock")
    parser.add_argument("--draft-id", type=int, help="Positive GitHub release ID, not a workflow run ID")
    parser.add_argument("--key-id", help="Public key identifier, never a secret")
    parser.add_argument("--changelog", type=Path, help="Write draft Russian notes outside release assets")
    args = parser.parse_args()
    version, ipc = project(ROOT, args.tag)
    if args.test_prebuilt or args.test_commit is not None:
        if (not args.test_prebuilt or args.test_commit is None or not args.offline or
                args.check_project or args.changelog is not None or
                args.draft_id is not None or args.key_id is not None or
                version not in ("0.2.0-rc.1", "0.2.0-rc.2")):
            parser.error("Prebuilt test pairs require both test flags and --offline, and cannot produce release metadata")
        commit = test_snapshot_commit(args.test_commit)
    else:
        commit = None
    if args.changelog:
        base = "f4d59917b4b0fe8e619e60af02f4fdd6356d9f2c"
        run("git", "merge-base", "--is-ancestor", base, "HEAD")
        delta = subprocess.check_output(["git", "diff", "--name-only", "-z", base, "HEAD"], cwd=ROOT)
        paths = delta.decode("utf-8", "replace").split("\0")
        with args.changelog.open("x", encoding="utf-8", newline="\n") as f:
            f.write(changelog(version, paths))
    if args.check_project:
        print(f"Workspace and lock match {version}, IPC {ipc}")
        return
    if (args.draft_id is None) != (args.key_id is None):
        parser.error("--draft-id and --key-id must be provided together")
    out = TARGET / ("TEST-UNSIGNED" if commit else "dist")
    if out.exists():
        raise FileExistsError(f"Refusing to overwrite {out}; use a fresh CARGO_TARGET_DIR")
    numeric = msi_version(version)
    if args.offline:
        os.environ["CARGO_NET_OFFLINE"] = "true"
    if commit is None:
        prepare(args.offline)
        run(sys.executable, "tests/build_windows_bundle.py")
        run(sys.executable, ".agents/skills/yokaze-bundle/scripts/verify.py",
            "--release", BIN, "--zip", ARCHIVE)
    elif not TARGET.is_dir():
        raise FileNotFoundError(f"Expected a prebuilt target folder: {TARGET}")
    with tempfile.TemporaryDirectory(dir=TARGET, prefix="rc-") as work:
        stage = Path(work) / "payload"
        stage.mkdir()
        sources = {n: BIN / n for n in FILES}
        sources["THIRD_PARTY.md"] = ROOT / "docs/THIRD_PARTY.md"
        built = Path(work) / "dist"
        built.mkdir()
        name = f"yokaze-{version}-windows-x64"
        if commit is not None:
            name = f"yokaze-{version}-{args.test_commit}-windows-x64-TEST-UNSIGNED"
        portable = built / (name + "-portable.zip")
        if commit is not None:
            sources = prebuilt_archive(BIN, portable)
        else:
            shutil.copyfile(ARCHIVE, portable)
        stage_archive(portable, stage, sources)
        installer = built / (name + ".msi")
        run(args.wix, "build", "packaging/windows.wxs", "-arch", "x64",
            "-d", "Bundle=" + str(stage), "-d", "Version=" + numeric,
            "-intermediateFolder", Path(work) / "wix-obj", "-pdbtype", "none", "-o", installer)
        run("powershell.exe", "-NoProfile", "-NonInteractive", "-File", ROOT / "packaging/check_msi.ps1",
            "-Installer", installer, "-Payload", stage, "-Version", numeric)
        assets = [portable, installer]
        if commit is not None:
            (built / "TEST-ONLY.txt").write_text(
                "TEST ONLY - NOT A SIGNED RELEASE OR UPDATE\n"
                f"Reference source checkout: {commit}\n"
                "EXEs packaged from existing local target; no compile or binary launch in this step.\n"
                "Checkout SHA does not attest binary build provenance. Match it with the build receipt.\n"
                "No installation, tunnel, Authenticode or signature check was performed.\n", encoding="ascii")
        if args.draft_id is not None:
            draft = built / "update-manifest.json"
            draft.write_bytes(manifest(version, ipc, args.draft_id, args.key_id, installer, portable))
            assets.append(draft)
            print("UNSIGNED draft: not suitable for updates; no signature or publication performed")
        (built / "SHA256SUMS.txt").write_bytes("".join(
            f"{sha(path)}  {path.name}\n" for path in assets).encode("ascii"))
        built.rename(out)


if __name__ == "__main__":
    main()
