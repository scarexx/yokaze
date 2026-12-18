"""Read-only inventory of an existing local x64 bundle. Never installs it."""
import argparse
import hashlib
from pathlib import Path
import re
import stat
import struct
import subprocess
import zipfile

from release import FILES, ROOT, manifest, msi_version, sha

MAX_ASSET = 512 * 1024 * 1024
MAX_MANIFEST = 32 * 1024
WINTUN_SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
PE_FILES = {"yokaze.exe", "yokaze-cli.exe", "yokaze-service.exe", "wintun.dll"}


def asset_paths(root, version, test_commit=None):
    msi_version(version)
    if test_commit is None:
        stem = f"yokaze-{version}-windows-x64"
    else:
        if not re.fullmatch(r"[a-f0-9]{7,40}", test_commit):
            raise ValueError("Invalid lowercase test commit id")
        stem = f"yokaze-{version}-{test_commit}-windows-x64-TEST-UNSIGNED"
    return root / (stem + ".msi"), root / (stem + "-portable.zip")


def checksums(checksums_file, assets):
    if (checksums_file.is_symlink() or not checksums_file.is_file() or
            not 0 < checksums_file.stat().st_size <= 4096):
        raise ValueError("Invalid SHA256SUMS.txt")
    allowed = {asset.name: asset for asset in assets}
    for line in checksums_file.read_text("ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([a-z0-9.-]+)", line, re.I | re.ASCII)
        if match is None or match[2] not in allowed:
            raise ValueError("Unexpected or duplicate SHA256SUMS entry")
        path = allowed.pop(match[2])
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_ASSET:
            raise ValueError("Invalid asset: " + path.name)
        if sha(path) != match[1].lower():
            raise ValueError("Bad SHA256: " + path.name)
    if allowed:
        raise ValueError("Missing SHA256SUMS entry")


def amd64(stream, name):
    dos = stream.read(64)
    if len(dos) != 64 or dos[:2] != b"MZ":
        raise ValueError("Missing DOS header: " + name)
    offset, = struct.unpack_from("<I", dos, 60)
    if not 64 <= offset <= 1024 * 1024:
        raise ValueError("Invalid PE header offset: " + name)
    stream.seek(offset)
    pe = stream.read(26)
    if (len(pe) != 26 or pe[:4] != b"PE\0\0" or
            struct.unpack_from("<H", pe, 4)[0] != 0x8664 or
            struct.unpack_from("<H", pe, 20)[0] < 2 or
            struct.unpack_from("<H", pe, 24)[0] != 0x20B):
        raise ValueError("Expected AMD64 PE32+: " + name)


def digest_and_contains(reader, expected=None):
    """Scan all bytes (including CRC). A service pin may straddle a chunk."""
    h = hashlib.sha256()
    previous = b""
    found = expected is None
    for data in iter(lambda: reader.read(1024 * 1024), b""):
        h.update(data)
        if not found:
            found = expected in previous + data
            previous = data[-(len(expected) - 1):]
    return h.hexdigest(), found


def portable_inventory(path):
    sizes = {}
    hashes = {}
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        if len(entries) != len(FILES) or set(z.namelist()) != FILES:
            raise ValueError("Unexpected, duplicate or missing portable files")
        sizes = {e.filename: e.file_size for e in entries}
        if sum(sizes.values()) > MAX_ASSET:
            raise ValueError("Portable payload too large")
        for entry in entries:
            if (not entry.file_size or entry.orig_filename != entry.filename or
                    stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)):
                raise ValueError("Not a regular nonempty entry: " + entry.filename)
            if entry.filename in PE_FILES:
                with z.open(entry) as stream:
                    amd64(stream, entry.filename)
        order = ["yokaze-service.exe", "yokaze.exe"] + sorted(FILES - {"yokaze-service.exe", "yokaze.exe"})
        for name in order:
            expected = hashes["yokaze-service.exe"].encode("ascii") if name == "yokaze.exe" else None
            with z.open(name) as stream:
                hashes[name], present = digest_and_contains(stream, expected)
            if not present:
                raise ValueError("GUI service pin does not match packaged service")
    if hashes["wintun.dll"] != WINTUN_SHA256:
        raise ValueError("Not the pinned AMD64 Wintun")
    return sizes


def check_msi(msi, version, sizes):
    # Reuse the packaging metadata checker without unpacking or installing.
    encoded_sizes = ";".join(f"{name}:{sizes[name]}" for name in sorted(sizes))
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                    ROOT / "packaging/check_msi.ps1", "-Installer", msi,
                    "-Sizes", encoded_sizes, "-Version", msi_version(version)], check=True)


def compare_unsigned(path, expected):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_MANIFEST:
        raise ValueError("Invalid unsigned manifest file")
    if path.read_bytes() != expected:
        raise ValueError("Unsigned manifest bytes differ from package hashes or release binding")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, choices=("0.2.0-rc.1", "0.2.0-rc.2"))
    parser.add_argument("--assets", required=True, type=Path)
    parser.add_argument("--test-commit", help="Only audit the SHA-stamped TEST-UNSIGNED pair")
    parser.add_argument("--draft-id", type=int)
    parser.add_argument("--key-id")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write-unsigned", type=Path)
    mode.add_argument("--check-unsigned", type=Path)
    args = parser.parse_args()
    unsigned = args.write_unsigned if args.write_unsigned is not None else args.check_unsigned
    if unsigned is not None:
        if args.version != "0.2.0-rc.2" or args.test_commit is not None:
            parser.error("An unsigned manifest requires an RC2 pair with exact release names")
        if args.draft_id is None or args.key_id is None:
            parser.error("Unsigned manifest mode requires --draft-id and --key-id")
        if unsigned.name != "update-manifest.json":
            parser.error("Expected update-manifest.json as the manifest basename")
    elif args.draft_id is not None or args.key_id is not None:
        parser.error("--draft-id and --key-id require an unsigned manifest mode")
    sums = args.assets.resolve() / "SHA256SUMS.txt"
    msi, portable = asset_paths(sums.parent, args.version, args.test_commit)
    checksums(sums, (msi, portable))
    sizes = portable_inventory(portable)
    check_msi(msi, args.version, sizes)
    print(f"PASS {args.version}: checked checksums, portable files, PE, Wintun hash, service pin and MSI metadata.")
    print("No CAB extraction, signature check, installation, or runtime test performed.")
    if unsigned is not None:
        expected = manifest(args.version, 1, args.draft_id, args.key_id, msi, portable)
        if args.write_unsigned is not None:
            with unsigned.open("xb") as f:
                f.write(expected)
        else:
            compare_unsigned(unsigned, expected)
        print("Matched exact signable bytes only. No signing or trust verification performed.")


if __name__ == "__main__":
    main()
