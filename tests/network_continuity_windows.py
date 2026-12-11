"""Use the production lifecycle in System Proxy mode against two independent VLESS carriers."""

import argparse
import http.client
import json
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit
from uuid import uuid4

from smoke_windows import PROCESS_OPTIONS, ready_line, run_status, stop, wait_for_window
from vless_interop_windows import HOST, SERVER_NAME, SHORT_ID, command, reality_keys, tls_cover, wait_for_port


def crash_check(args, profile_file, fixture):
    pipe = f"nexus-crash-check-{uuid4().hex}"
    service_command = [args.bin_dir / "vpn-service.exe", "--foreground", "--pipe", pipe,
                       "--network-config", profile_file]

    def proxy_ready(service):
        ipc, proxy = ready_line(service), ready_line(service)
        assert ipc.startswith("IPC_READY"), ipc
        assert proxy.startswith("SYSTEM_PROXY_READY "), proxy
        assert run_status(args.bin_dir / "vpn-cli.exe", pipe)["network"] == "connected"
        return proxy.removeprefix("SYSTEM_PROXY_READY ")

    def probe(proxy):
        connection = http.client.HTTPConnection(proxy, timeout=5)
        try:
            connection.request("GET", f"{fixture}bytes/1024")
            response = connection.getresponse()
            assert response.status == 200 and len(response.read()) == 1024, response.status
        finally:
            connection.close()

    with subprocess.Popen([args.bin_dir / "nexus-net-lab.exe", "--observe-ms", "12000"],
                          **PROCESS_OPTIONS) as monitor:
        try:
            assert ready_line(monitor) == "MONITOR_READY"
            started = time.monotonic()
            with subprocess.Popen(service_command, **PROCESS_OPTIONS) as service:
                try:
                    proxy = proxy_ready(service)
                    probe(proxy)
                    with subprocess.Popen([args.bin_dir / "vpn.exe", "--pipe", pipe],
                                          **PROCESS_OPTIONS) as gui:
                        try:
                            wait_for_window(gui)
                        finally:
                            stop(gui)
                    gui_exit_ms = round((time.monotonic() - started) * 1000)
                    assert run_status(args.bin_dir / "vpn-cli.exe", pipe)["network"] == "connected"
                    probe(proxy)
                finally:
                    stop(service)
                service_exit_ms = round((time.monotonic() - started) * 1000)
                try:
                    probe(proxy)
                except OSError:
                    pass
                else:
                    raise AssertionError("the terminated service still accepts HTTP requests")
            with subprocess.Popen(service_command, **PROCESS_OPTIONS) as replacement:
                try:
                    probe(proxy_ready(replacement))
                    restart_ms = round((time.monotonic() - started) * 1000)
                    assert monitor.poll() is None, "direct probes stopped before the service recovered"
                finally:
                    stop(replacement)
            output, error = monitor.communicate(timeout=20)
            if monitor.returncode:
                raise RuntimeError(error)
            report = json.loads(output)
            assert all(report[protocol]["lost"] == 0 for protocol in ("tcp", "udp", "dns")), report
            return {"gui_exit_ms": gui_exit_ms, "service_exit_ms": service_exit_ms,
                    "service_restarted_ms": restart_ms, **report}
        finally:
            stop(monitor)


def run(args, folder):
    profile_file = folder / "network.json"
    xray_file = folder / "core.json"
    server_file = folder / "peer.json"
    private, public = reality_keys(args.xray)
    with tls_cover(args.xray, folder) as cover_port, subprocess.Popen(
        [args.bin_dir / "cdn-lab.exe", "serve"], **PROCESS_OPTIONS
    ) as origin:
        try:
            fixture = ready_line(origin)
            origin_port = urlsplit(fixture).port
            # Keep both port reservations live until both distinct numbers are allocated.
            with socket.create_server((HOST, 0)) as raw, socket.create_server((HOST, 0)) as xhttp:
                ports = [raw.getsockname()[1], xhttp.getsockname()[1]]
            user = str(uuid4())
            inbounds, outbounds = [], []
            for tag, port in zip(("nexus-raw", "nexus-xhttp"), ports, strict=True):
                client = {"network": "raw", "security": "none"}
                server = client.copy()
                if tag == "nexus-xhttp":
                    xhttp_settings = {"network": "xhttp", "security": "reality",
                                      "xhttpSettings": {"mode": "stream-one", "path": "/nexus"}}
                    client = {**xhttp_settings, "realitySettings": {
                        "serverName": SERVER_NAME, "fingerprint": "chrome",
                        "publicKey": public, "shortId": SHORT_ID,
                    }}
                    server = {**xhttp_settings, "realitySettings": {
                        "target": f"{HOST}:{cover_port}", "serverNames": [SERVER_NAME],
                        "privateKey": private, "shortIds": [SHORT_ID],
                    }}
                inbounds.append({
                    "listen": HOST, "port": port, "protocol": "vless",
                    "settings": {"decryption": "none", "clients": [{"id": user}]},
                    "streamSettings": server,
                })
                outbounds.append({
                    "tag": tag, "protocol": "vless",
                    "settings": {"address": HOST, "port": port, "id": user, "encryption": "none"},
                    "streamSettings": client,
                })
            server_file.write_text(json.dumps({
                "log": {"loglevel": "warning"},
                "inbounds": inbounds,
                "outbounds": [{"tag": "blocked", "protocol": "blackhole"}, {
                    "tag": "fixture", "protocol": "freedom", "settings": {"finalRules": [{
                        "action": "allow", "network": "tcp", "ip": [f"{HOST}/32"], "port": str(origin_port),
                    }]},
                }],
                "routing": {"rules": [{
                    "type": "field", "network": "tcp", "ip": [f"{HOST}/32"],
                    "port": str(origin_port), "outboundTag": "fixture",
                }]},
            }), encoding="utf-8")
            xray_file.write_text(json.dumps({
                "inbounds": [{"tag": "http", "protocol": "http", "listen": HOST, "port": 0}],
                "outbounds": outbounds,
                "routing": {
                    "balancers": [{"tag": "nodes", "selector": ["nexus-"], "strategy": {"type": "random"}}],
                    "rules": [{"type": "field", "inboundTag": ["http"], "balancerTag": "nodes"}],
                },
            }), encoding="utf-8")
            profile_file.write_text(json.dumps({
                "backend": {"mode": "system_proxy"}, "core_profile": str(xray_file),
                "selector": "nodes", "health_url": f"{fixture}bytes/1024",
            }), encoding="utf-8")
            with subprocess.Popen([args.xray, "run", "-c", server_file], **PROCESS_OPTIONS) as reference:
                try:
                    for port in ports:
                        wait_for_port(reference, port)
                    result = subprocess.run(
                        [args.bin_dir / "nexus-net-lab.exe", profile_file, "nexus-raw", "nexus-xhttp",
                         "--cycles", str(args.cycles), "--switches", str(args.switches)],
                        **PROCESS_OPTIONS, timeout=160,
                    )
                    print(result.stdout.strip())
                    if result.returncode:
                        raise RuntimeError(result.stderr)
                    report = json.loads(result.stdout)
                    assert report["cycle_pairs"] == args.cycles, report
                    assert report["transitions"]["switches"] == args.switches, report
                    assert all(report[protocol]["lost"] == 0 for protocol in ("tcp", "udp", "dns")), report
                    if args.crash_check:
                        report["crash_check"] = crash_check(args, profile_file, fixture)
                        print(json.dumps({"crash_check": report["crash_check"]}))
                    return report
                finally:
                    stop(reference)
        finally:
            stop(origin)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    parser.add_argument("--cycles", type=int, default=100)
    parser.add_argument("--switches", type=int, default=100)
    parser.add_argument("--crash-check", action="store_true", help="requires an interactive desktop")
    parser.add_argument("--report", type=Path)
    options = parser.parse_args()
    options.xray = options.xray.resolve()
    options.bin_dir = options.bin_dir.resolve()
    version = command([options.xray, "version"]).splitlines()[0]
    with TemporaryDirectory(prefix="nexus-network-") as directory:
        report = {"backend": "system_proxy", "reference": version, **run(options, Path(directory))}
    if options.report:
        options.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
