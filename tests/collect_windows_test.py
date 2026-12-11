"""Run yokaze checks and save reports without copying profiles or credentials."""

import argparse
import csv
from datetime import datetime
import getpass
import hashlib
import json
from pathlib import Path
from queue import Empty
import subprocess
import sys
import tempfile
from threading import Thread
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

from smoke_windows import PROCESS_OPTIONS, ready_line, stop


def run(command, timeout=30):
    return subprocess.run(command, **PROCESS_OPTIONS, timeout=timeout)


def automatic(args, output):
    def check(name, command, timeout):
        result = run(command, timeout)
        (output / f"{name}.log").write_text(result.stdout + result.stderr, encoding="utf-8")
        return result.returncode == 0

    scripts = Path(__file__).resolve().parent
    passed = {
        "signed_wintun_dll": check("wintun", [args.bin_dir / "yokaze-service.exe", "--verify-wintun",
                                               args.bin_dir / "wintun.dll"], 10),
        "ipc_and_http": check("smoke", [sys.executable, "-B", scripts / "smoke_windows.py",
                                         "--bin-dir", args.bin_dir], 90),
    }
    if args.xray:
        passed["continuity_100_plus_100"] = check("continuity", [
            sys.executable, "-B", scripts / "network_continuity_windows.py", "--xray", args.xray,
            "--bin-dir", args.bin_dir, "--flow-check", "--report", output / "continuity.json",
        ], 210)
    return {"scope": "loopback_and_dll_validation", "checks": passed, "passed": all(passed.values())}


def snapshot():
    # Keep only counts and hashes. Raw addresses and adapter labels stay out of the report.
    script = r"""
$ErrorActionPreference = 'Stop'
@{
    routes = @(Get-NetRoute | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,Protocol |
        Sort-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,Protocol)
    dns = @(Get-DnsClientServerAddress | Select-Object InterfaceIndex,AddressFamily,ServerAddresses |
        Sort-Object InterfaceIndex,AddressFamily)
    adapters = @(Get-NetAdapter | Select-Object ifIndex,Status | Sort-Object ifIndex)
} | ConvertTo-Json -Depth 6 -Compress
"""
    try:
        result = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], 18)
        if result.returncode:
            return None
        return {key: {"count": len(rows), "sha256": hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()}
                for key, rows in json.loads(result.stdout).items()}
    except (ValueError, subprocess.TimeoutExpired):
        return None


def system_proxy_config(folder):
    core = folder / "core.json"
    path = folder / "network.json"
    core.write_text(json.dumps({
        "inbounds": [{"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 0}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }), encoding="utf-8")
    path.write_text(json.dumps({"backend": {"mode": "system_proxy"}, "core_profile": str(core)}), encoding="utf-8")
    return path


def manual(args, output, config_path):
    config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    mode = config["backend"]["mode"]
    if mode not in {"system_proxy", "wintun"} or config.get("control"):
        raise ValueError("Use a System Proxy or Wintun configuration without a control file")
    if mode == "wintun" and not args.isolated_wintun:
        raise ValueError("Wintun testing requires an isolated Windows host and --isolated-wintun")
    who = run(["whoami.exe", "/user", "/fo", "csv", "/nh"])
    if who.returncode:
        raise RuntimeError("could not read the Windows caller SID")
    sid = next(csv.reader([who.stdout.strip()]))[1]
    pipe = f"yokaze-manual-{uuid4().hex}"
    report = {"scope": mode, "before": snapshot(), "checks": {}}
    run_args = [args.bin_dir / "yokaze-service.exe", "--foreground", "--pipe", pipe,
                "--network-config", config_path, "--control-sid", sid]
    service = subprocess.Popen(run_args, **PROCESS_OPTIONS)
    client = [args.bin_dir / "yokaze-cli.exe", "--pipe", pipe, "--server-pid", str(service.pid)]

    def collect_lines(stream, name):
        # Service output may refer to a real profile. Record counts without the original lines.
        for _ in stream:
            report["service_output"][name] += 1

    def control(label, *command):
        try:
            result = run([*client, *command], 35)
            if result.returncode == 0:
                status = json.loads(result.stdout)
                report["checks"][label] = {key: status.get(key) for key in (
                    "network", "protection", "rollback_pending", "uplink_index", "proxy_address")}
                return status
            report["checks"][label] = {"exit_code": result.returncode}
        except (ValueError, subprocess.TimeoutExpired):
            report["checks"][label] = {"error": "timeout_or_invalid_reply"}
        return {}

    report["service_output"] = {"stdout_lines_after_ready": 0, "stderr_lines": 0}
    stderr = Thread(target=collect_lines, args=(service.stderr, "stderr_lines"), daemon=True)
    stderr.start()
    requested = False
    healthy = False
    clean = False
    try:
        try:
            report["checks"]["ipc_ready"] = ready_line(service) == "IPC_READY"
        except Empty:
            report["checks"]["ipc_ready"] = False
        if not report["checks"]["ipc_ready"]:
            return report
        Thread(target=collect_lines, args=(service.stdout, "stdout_lines_after_ready"), daemon=True).start()
        requested = True
        state = control("connect", "connect", *(["--outbound", args.outbound] if args.outbound else []))
        healthy = state.get("network") == "connected"
        if not healthy:
            return report
        report["connected"] = snapshot()
        if state.get("proxy_address"):
            print(f"HTTP proxy: {state['proxy_address']}")
        print(f'GUI (PowerShell): & "{args.bin_dir / "yokaze.exe"}" --pipe {pipe}')
        print(f"Service PID: {service.pid}")
        if not args.non_interactive:
            input("Run your checks and press Enter to disconnect and save the report. ")
        control("diagnostics", "diagnostics")
        return report
    except (KeyboardInterrupt, EOFError):
        report["interrupted"] = True
        return report
    finally:
        if requested:
            disconnected = control("disconnect", "disconnect")
            clean = disconnected.get("network") == "disconnected" and disconnected.get("rollback_pending") is False
        if mode == "system_proxy" or clean or not requested:
            stop(service)
            stderr.join(timeout=3)
        elif service.poll() is None:
            report["service_left_running"] = True
            print(f"Disconnect was not confirmed. Service PID {service.pid} was left running.")
        report["after"] = snapshot()
        report["snapshot_matches_before"] = None if report["before"] is None or report["after"] is None else report["before"] == report["after"]
        report["passed"] = healthy and clean
        (output / "manual.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch_profile(args):
    target = args.fetch_profile.resolve()
    if target.exists():
        raise ValueError("Choose a new profile file")
    if not sys.stdin.isatty():
        raise ValueError("Open an interactive terminal to enter the subscription URL")
    link = getpass.getpass("Remnawave subscription URL: ").strip()
    try:
        parsed = urlsplit(link)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError()
        request = Request(link, headers={"User-Agent": "mihomo", "Accept": "application/yaml, text/yaml, */*"})
        with build_opener(NoRedirect()).open(request, timeout=20) as response:
            payload = response.read((2 << 20) + 1)
        if len(payload) > (2 << 20):
            raise ValueError()
    except Exception:
        raise ValueError("Subscription download failed or returned an unsupported response") from None
    with tempfile.TemporaryDirectory(prefix="yokaze-subscription-") as temporary:
        candidate = Path(temporary) / "candidate.yaml"
        candidate.write_bytes(payload)
        result = run([args.bin_dir / "yokaze-cli.exe", "preview-profile", candidate], 12)
        if result.returncode or not json.loads(result.stdout).get("vless"):
            raise ValueError("Subscription did not return a readable Mihomo YAML with VLESS nodes")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as file:
        file.write(payload)
    print(f"Local profile saved at {target}")


def main():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=root / "bin")
    parser.add_argument("--logs", type=Path, default=root / "logs")
    parser.add_argument("--xray", type=Path, help="Optional independent Go Xray comparison executable")
    parser.add_argument("--manual", action="store_true", help="Start a dedicated foreground test service")
    parser.add_argument("--config", type=Path, help="Operator-owned local network.json for manual mode")
    parser.add_argument("--outbound", help="Optional outbound to select in manual mode")
    parser.add_argument("--isolated-wintun", action="store_true", help="Enable Wintun on an isolated test host")
    parser.add_argument("--non-interactive", action="store_true", help="Connect and disconnect without waiting for input")
    parser.add_argument("--fetch-profile", type=Path, help="Fetch a subscription into a new local YAML file")
    args = parser.parse_args()
    args.bin_dir = args.bin_dir.resolve()
    if args.fetch_profile:
        fetch_profile(args)
        return 0
    output = args.logs.resolve() / f"{datetime.now():%Y-%m-%d_%H-%M-%S}_{uuid4().hex[:8]}"
    output.mkdir(parents=True)
    print(f"Logs: {output}", flush=True)
    if args.manual:
        with tempfile.TemporaryDirectory(prefix="yokaze-manual-") as temporary:
            result = manual(args, output, args.config.resolve() if args.config else system_proxy_config(Path(temporary)))
    else:
        result = automatic(args, output)
    (output / "summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError) as error:
        # Avoid echoing raw exceptions from profile parsing or URL processing.
        if isinstance(error, json.JSONDecodeError):
            raise SystemExit("Invalid local JSON configuration") from None
        raise SystemExit(str(error)) from None
