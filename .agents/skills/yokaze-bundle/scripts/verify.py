"""Read-only comparison against the current yokaze Windows bundler."""
import argparse
import hashlib
from pathlib import Path
import re
import sys
import zipfile


def digest(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(chunk)
    return h.hexdigest()


def filehash(path):
    with path.open("rb") as stream:
        return digest(stream)


def check(release, bundle):
    builder = Path("tests/build_windows_bundle.py").read_text(encoding="utf-8")
    pin = re.search(r'(?m)^WINTUN_SHA256\s*=\s*["\x27]([a-fA-F0-9]{64})', builder)
    files = {n: release / n for n in ("yokaze.exe", "yokaze-service.exe", "yokaze-cli.exe",
                                     "wintun.dll", "WINTUN-LICENSE.txt")}
    files["THIRD_PARTY.md"] = Path("docs/THIRD_PARTY.md")
    errors = []
    hashes = {}
    print("Release:", release.resolve())
    for name, path in files.items():
        if not path.is_file() or not path.stat().st_size:
            errors.append("Missing or empty " + name)
        else:
            hashes[name] = filehash(path)
    if not pin or hashes.get("wintun.dll") != pin[1].lower():
        errors.append("Check DLL and bundler pin")
    if "yokaze.exe" in hashes and "yokaze-service.exe" in hashes:
        if hashes["yokaze-service.exe"].encode() not in files["yokaze.exe"].read_bytes():
            errors.append("Bundler's service SHA-256 marker missing in GUI")
    if not bundle.is_file():
        return errors + ["Missing archive " + str(bundle)]
    print(bundle.resolve(), filehash(bundle))
    with zipfile.ZipFile(bundle) as z:
        names = z.namelist()
        if len(set(n.casefold() for n in names)) != len(names) or set(names) != set(files):
            errors.append("Unexpected, missing or duplicate archive entries")
        for name, value in hashes.items():
            if names.count(name) != 1:
                continue
            if z.getinfo(name).file_size != files[name].stat().st_size:
                errors.append("Size differs: " + name)
                continue
            with z.open(name) as stream:
                if digest(stream) != value:
                    errors.append("Hash differs: " + name)
                    continue
            print("MATCH", name, value)
    return errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, default=Path("target/release"))
    parser.add_argument("--zip", type=Path)
    args = parser.parse_args()
    try:
        problems = check(args.release, args.zip or args.release / "yokaze-windows-x64.zip")
    except (OSError, zipfile.BadZipFile, RuntimeError) as err:
        sys.exit(str(err))
    if problems:
        sys.exit("\n".join(problems))
    print("Consistent with local files. Signature and installation not tested.")
