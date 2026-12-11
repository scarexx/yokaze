"""Compare DIRECT and loopback HTTP CONNECT through the same controlled VLESS peer."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

import psutil

from smoke_windows import PROCESS_OPTIONS, ready_line, stop
from soak_windows import PRESETS, resource_trends, resources
from vless_interop_windows import HOST, command, unused_port, wait_for_port


def write(directory, name, config):
    result = directory / name
    result.write_text(json.dumps(config), encoding="utf-8")
    return result


@contextmanager
def process(args):
    with subprocess.Popen(args, **PROCESS_OPTIONS) as child:
        try:
            yield child
        finally:
            stop(child)


def idle(pid):
    monitored = psutil.Process(pid)
    monitored.cpu_percent()
    readings = []
    for _ in range(3):
        time.sleep(0.5)
        readings.append(resources(monitored))
    return resource_trends(readings)


def run(options, directory, measurement=None, peer_command=None):
    target_ports = f"{options.https_port},{options.tcp_port}"
    peer_port, user = unused_port(), str(uuid4())
    peer_config = write(directory, "peer.local.json", {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": HOST, "port": peer_port, "protocol": "vless",
                      "settings": {"decryption": "none", "clients": [{"id": user}]}}],
        "outbounds": [{"protocol": "blackhole", "tag": "blocked"}, {
            "protocol": "freedom", "tag": "fixture", "settings": {"finalRules": [{
                "action": "allow", "network": "tcp", "ip": [f"{HOST}/32"], "port": target_ports,
            }]},
        }],
        "routing": {"rules": [{"type": "field", "network": "tcp", "ip": [f"{HOST}/32"],
                               "port": target_ports, "outboundTag": "fixture"}]},
    })

    def measure(label, address=None, pid=None):
        if measurement is not None:
            data = measurement(label, address, pid)
            print(f"{label} {json.dumps({'pass': data['pass']})}", flush=True)
            return data
        baseline = idle(pid) if pid else None
        report = directory / f"{label}.json"
        url = f"{HOST}:{options.https_port}"
        args = [sys.executable, "-B", Path(__file__).with_name("soak_windows.py"),
                "--duration", options.duration, "--origin", f"https://{url}", "--ca", options.ca,
                "--tcp", f"{HOST}:{options.tcp_port}", "--ws", f"wss://{url}/echo",
                "--every", str(options.every), "--idle", str(options.idle), "--dns", "localhost", HOST,
                "--report", report]
        if options.seconds:
            args += ["--seconds", str(options.seconds)]
        if address:
            args += ["--proxy", f"http://{address}", "--pid", str(pid)]
        else:
            args += ["--udp", f"{HOST}:{options.udp_port}"]
        result = subprocess.run(args, **PROCESS_OPTIONS, timeout=(options.seconds or PRESETS[options.duration]) + 90)
        if not report.exists():
            raise RuntimeError(f"{label} measurement did not produce its report")
        data = json.loads(report.read_text(encoding="utf-8"))
        data["idle_resources"] = baseline
        data["exit_code"] = result.returncode
        print(f"{label} {result.stdout.strip()}", flush=True)
        return data

    results = {}
    launch_peer = peer_command(peer_port, options.tcp_port, user, directory) if peer_command else [options.xray, "run", "-c", peer_config]
    with process(launch_peer) as peer:
        wait_for_port(peer, peer_port)
        for label in options.cases:
            if label == "direct":
                results[label] = measure(label)
                continue
            native = label.startswith("yokaze")
            port = 0 if native else unused_port()
            inbound = {"listen": HOST, "port": port, "protocol": "http"}
            outbound = {"tag": "vless", "protocol": "vless", "settings": {"address": HOST,
                        "port": peer_port, "id": user, "encryption": "none"}}
            if label == "xray":
                core = write(directory, "xray.local.json", {"log": {"loglevel": "warning"},
                             "inbounds": [inbound], "outbounds": [outbound]})
                launch = [options.xray, "run", "-c", core]
            elif label == "mihomo":
                profile = write(directory, "mihomo.local.yaml", {
                    "mixed-port": port, "bind-address": HOST, "allow-lan": False, "mode": "rule", "log-level": "warning",
                    "proxies": [{"name": "fixture", "type": "vless", "server": HOST, "port": peer_port,
                                 "uuid": user, "network": "tcp", "udp": False}],
                    "rules": ["MATCH,fixture"],
                })
                launch = [options.mihomo, "-d", directory, "-f", profile]
            else:
                core = write(directory, "core.local.json", {"inbounds": [inbound], "outbounds": [outbound]})
                profile = write(directory, "network.local.json", {"backend": {"mode": "system_proxy"},
                                "core_profile": str(core)})
                launch = [options.bin_dir / "yokaze-service.exe", "--foreground", "--pipe",
                          f"yokaze-bench-{uuid4().hex}", "--network-config", profile]
                if label != "yokaze":
                    launch += ["--io-workers", label.removeprefix("yokaze-")]
            with process(launch) as proxy:
                if native:
                    ready_line(proxy)
                    address = ready_line(proxy)
                    if not address.startswith("SYSTEM_PROXY_READY "):
                        raise RuntimeError("Yokaze did not announce the loopback proxy")
                    address = address.removeprefix("SYSTEM_PROXY_READY ")
                else:
                    wait_for_port(proxy, port)
                    address = f"{HOST}:{port}"
                results[label] = measure(label, address, proxy.pid)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--mihomo", type=Path)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/release"))
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--cases", nargs="+", default=["direct", "xray", "mihomo", "yokaze"],
                        choices=("direct", "xray", "mihomo", "yokaze"))
    parser.add_argument("--duration", choices=PRESETS, default="10m")
    parser.add_argument("--seconds", type=int)
    parser.add_argument("--every", type=float, default=30)
    parser.add_argument("--idle", type=float, default=60)
    parser.add_argument("--https-port", type=int, default=18443)
    parser.add_argument("--tcp-port", type=int, default=18444)
    parser.add_argument("--udp-port", type=int, default=18445)
    parser.add_argument("--report", type=Path, required=True)
    options = parser.parse_args()
    if "mihomo" in options.cases and not options.mihomo:
        parser.error("--mihomo is required when measuring Mihomo")
    with TemporaryDirectory(prefix="yokaze-bench-") as temporary:
        data = run(options, Path(temporary))
    report = {"schema": 1, "scope": "loopback_tcp_vless_and_explicit_http_proxy",
              "system": platform.system(), "architecture": platform.machine(), "logical_cpus": psutil.cpu_count(),
              "reference_xray": command([options.xray, "version"]).splitlines()[0],
              "reference_mihomo": command([options.mihomo, "-v"]).splitlines()[0] if options.mihomo else None,
              "cases": data}
    options.report.parent.mkdir(parents=True, exist_ok=True)
    options.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if all(case["pass"] for case in data.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
