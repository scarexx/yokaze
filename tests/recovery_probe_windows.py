"""Exercise no-op recovery and refusal to consume a foreign journal on Windows."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from smoke_windows import PROCESS_OPTIONS


def run(options, directory):
    config = directory / "network.local.json"
    journal = directory / "lease.local.json"
    config.write_text(json.dumps({
        "backend": {"mode": "wintun", "dll": str(directory / "missing.dll"), "uplink_index": 1,
                    "routes": {"journal": str(journal), "addresses": ["198.18.0.2/30"],
                               "routes": ["192.0.2.0/24"]}},
        "core_profile": str(directory / "missing.local.json"),
    }), encoding="utf-8")
    command = [options.cli, "recover-network", config]
    empty = subprocess.run(command, **PROCESS_OPTIONS, check=True, timeout=5)
    assert json.loads(empty.stdout)["lease_clear"] and not journal.exists()
    foreign = json.dumps({"version": 1, "luid": 0, "changes": [], "dns": None}).encode()
    journal.write_bytes(foreign)
    other = subprocess.run(command, **PROCESS_OPTIONS, timeout=5)
    assert other.returncode and "different adapter or version" in other.stderr
    assert journal.read_bytes() == foreign
    return {"scope": "read_only_windows_no_applied_lease", "no_journal_no_op": True,
            "foreign_journal_preserved": True, "requires_service_or_dll": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    with TemporaryDirectory(prefix="yokaze-recovery-") as temporary:
        result = run(arguments, Path(temporary))
    arguments.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
