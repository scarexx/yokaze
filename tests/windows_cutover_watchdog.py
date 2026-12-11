"""Independent lab watchdog for an explicitly authorized tunnel cutover."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import ssl
import subprocess
from tempfile import NamedTemporaryFile
import time
from urllib.parse import urlsplit

import httpx
import psutil


def load_plan(path):
    with path.open("rb") as stream:
        data = stream.read(16385)
    if len(data) > 16384:
        raise ValueError("watchdog plan is oversized")
    plan = json.loads(data)
    probes = plan["probes"]
    if not isinstance(probes, list) or not 1 <= len(probes) <= 8:
        raise ValueError("supply one or more controlled HTTPS probes")
    for probe in probes:
        url = urlsplit(probe["url"])
        if url.scheme != "https" or not url.hostname or "@" in url.netloc or url.query or url.fragment:
            raise ValueError("supply a credential-free HTTPS URL")
        digest = probe["sha256"]
        if len(digest) != 64 or any(letter not in "0123456789abcdef" for letter in digest):
            raise ValueError("invalid expected probe SHA-256")
    commands = plan["restore_commands"]
    if not isinstance(commands, list) or not 1 <= len(commands) <= 6:
        raise ValueError("supply at least one restoration command")
    for args in commands:
        if not isinstance(args, list) or not args or not all(isinstance(arg, str) for arg in args):
            raise ValueError("each restoration command requires an executable and literal arguments")
        executable = Path(args[0])
        if not executable.is_absolute() or executable.suffix.lower() != ".exe" or not executable.is_file():
            raise ValueError("restoration requires existing, absolute .exe paths")
    return plan


def probe_all(client, probes):
    for probe in probes:
        digest = sha256()
        remaining = 512 * 1024
        deadline = time.monotonic() + 3
        try:
            with client.stream("GET", probe["url"], headers={"accept-encoding": "identity", "cache-control": "no-cache"}) as response:
                if response.status_code != 200:
                    return False
                for chunk in response.iter_raw():
                    remaining -= len(chunk)
                    if remaining < 0 or time.monotonic() > deadline:
                        return False
                    digest.update(chunk)
        except httpx.HTTPError:
            return False
        if digest.hexdigest() != probe["sha256"]:
            return False
    return True


def publish(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        temporary.write(json.dumps(state, indent=2).encode() + b"\n")
        pending = Path(temporary.name)
    try:
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)


def restore(commands):
    outcomes = []
    for args in commands:
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=30, check=False)
            outcomes.append({"exit_code": result.returncode})
        except (OSError, subprocess.TimeoutExpired) as error:
            outcomes.append({"error": type(error).__name__})
    return outcomes


def monitor(options, plan, target):
    context = ssl.create_default_context(cafile=plan.get("ca_file"))
    state = {"mode": "armed" if options.allow_restore else "observe", "restoration_exercised": False}
    with httpx.Client(verify=context, trust_env=False, timeout=2, follow_redirects=False) as client:
        if not target.is_running() or not all(probe_all(client, plan["probes"]) for _ in range(2)):
            publish(options.report, {**state, "state": "refused_baseline"})
            return 2
        publish(options.report, {**state, "state": "ready"})
        consecutive = 0
        deadline = time.monotonic() + options.duration
        while time.monotonic() < deadline:
            if not target.is_running():
                reason = "watched_process_exited"
                break
            healthy = probe_all(client, plan["probes"])
            consecutive = 0 if healthy else consecutive + 1
            if consecutive >= options.failures:
                reason = "https_continuity_failed"
                break
            time.sleep(options.interval)
        else:
            # Expiry is a rollback trigger in armed mode, even when connectivity is good.
            # This keeps a test cutover bounded if the initiating process disappears.
            reason = "cutover_lease_expired"
        state["reason"] = reason
        if options.allow_restore:
            publish(options.report, {**state, "state": "restoring"})
            outcomes = restore(plan["restore_commands"])
            reachable = any(probe_all(client, plan["probes"]) for _ in range(3))
            succeeded = reachable and all(item.get("exit_code") == 0 for item in outcomes)
            publish(options.report, {**state, "restoration_exercised": True, "state": "restored" if succeeded else "restore_failed",
                                     "probe_reachable_after_restore": reachable, "commands": outcomes})
            return 0 if succeeded else 3
        publish(options.report, {**state, "state": "finished"})
        return 0 if reason == "cutover_lease_expired" else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--duration", type=float, default=120)
    parser.add_argument("--interval", type=float, default=1)
    parser.add_argument("--failures", type=int, default=3)
    parser.add_argument("--allow-restore", action="store_true", help="execute the local plan on failure or lease expiry")
    options = parser.parse_args()
    if not 0.1 <= options.interval <= 5 or not 1 <= options.duration <= 1800 or not 1 <= options.failures <= 10:
        parser.error("invalid watchdog interval, duration or threshold")
    try:
        plan = load_plan(options.plan)
        target = psutil.Process(options.pid)
    except (OSError, ValueError, KeyError, psutil.Error):
        parser.error("invalid watchdog setup")
    return monitor(options, plan, target)


if __name__ == "__main__":
    raise SystemExit(main())
