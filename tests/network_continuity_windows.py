"""Use the production lifecycle in System Proxy mode against two independent VLESS carriers."""

import argparse
from contextlib import closing, contextmanager
import csv
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
from threading import Event, Thread
from urllib.parse import urlsplit
from uuid import uuid4

from smoke_windows import PROCESS_OPTIONS, ready_line, run_status, stop, wait_for_window
from vless_interop_windows import HOST, SERVER_NAME, SHORT_ID, command, reality_keys, tls_cover, wait_for_port


@contextmanager
def flow_origin():
    gate = Event()
    body = bytes(range(256)) * 2048

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle(self):
            try:
                super().handle()
            except ConnectionResetError:
                self.close_connection = True

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.path == "/held":
                self.wfile.write(body[:16384])
                self.wfile.flush()
                if not gate.wait(25):
                    return
                self.wfile.write(body[16384:])
            else:
                self.wfile.write(body)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer((HOST, 0), Origin) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port, gate, body
        finally:
            gate.set()
            server.shutdown()
            thread.join(timeout=5)


def flow_check(args, profile_file, fixture_port, gate, expected, access_log):
    cli = args.bin_dir / "yokaze-cli.exe"
    sid = next(csv.reader([command(["whoami.exe", "/user", "/fo", "csv", "/nh"])]))[1]
    pipe = f"yokaze-flow-check-{uuid4().hex}"
    service_command = [args.bin_dir / "yokaze-service.exe", "--foreground", "--pipe", pipe,
                       "--network-config", profile_file, "--control-sid"]
    if args.io_workers is not None:
        service_command[1:1] = ["--io-workers", str(args.io_workers)]
    with subprocess.Popen([*service_command, "S-1-5-19" if sid == "S-1-5-18" else "S-1-5-18"],
                          **PROCESS_OPTIONS) as denied_service:
        try:
            assert ready_line(denied_service) == "IPC_READY"
            denied = subprocess.run([cli, "--pipe", pipe, "--server-pid", str(denied_service.pid), "diagnostics"],
                                    **PROCESS_OPTIONS, timeout=10)
            assert denied.returncode and "operation is not authorized" in denied.stderr, denied.stderr
        finally:
            stop(denied_service)

    with subprocess.Popen([*service_command, sid], **PROCESS_OPTIONS) as service:
        def control(*operation, pid=service.pid, success=True):
            result = subprocess.run([cli, "--pipe", pipe, "--server-pid", str(pid), *operation],
                                    **PROCESS_OPTIONS, timeout=35)
            if success:
                assert result.returncode == 0, result.stderr
                return json.loads(result.stdout)
            assert result.returncode != 0, result.stdout
            return result.stderr

        try:
            assert ready_line(service) == "IPC_READY"
            assert "trusted service" in control("diagnostics", pid=os.getpid(), success=False)
            assert control("profiles")["profiles"] == ["default"]
            assert "unknown profile" in control("use-profile", "unlisted", success=False)
            assert control("use-profile", "default")["profile"] == "default"
            state = control("connect", "--outbound", "yokaze-raw")
            assert state["network"] == "connected" and state["outbound"] == "yokaze-raw", state
            address = state["proxy_address"]
            with closing(http.client.HTTPConnection(address, timeout=10)) as old:
                old.set_tunnel(HOST, fixture_port)
                old.request("GET", "/held")
                response = old.getresponse()
                original_socket = old.sock
                front = response.read(16384)
                assert response.status == 200 and front == expected[:16384]
                switched = control("select", "yokaze-xhttp")
                assert switched["outbound"] == "yokaze-xhttp" and switched["proxy_address"] == address
                with closing(http.client.HTTPConnection(address, timeout=10)) as new:
                    new.set_tunnel(HOST, fixture_port)
                    new.request("GET", "/fresh")
                    fresh = new.getresponse()
                    new_body = fresh.read()
                    assert fresh.status == 200
                gate.set()
                old_body = front + response.read()
                assert old.sock is original_socket
                old.request("GET", "/same-connection")
                again = old.getresponse()
                assert again.status == 200 and again.read() == expected and old.sock is original_socket
            expected_hash = hashlib.sha256(expected).hexdigest()
            old_hash, new_hash = (hashlib.sha256(data).hexdigest() for data in (old_body, new_body))
            assert len(old_body) == len(new_body) == len(expected) and old_hash == new_hash == expected_hash
            records = [line for line in access_log.read_text(encoding="utf-8").splitlines()
                       if f"{HOST}:{fixture_port} " in line and "accepted" in line]
            assert len(records) == 2 and "[yokaze-raw -> fixture]" in records[0] and "[yokaze-xhttp -> fixture]" in records[1], records
            assert control("disconnect")["network"] == "disconnected"
            return {"scope": "proxied_tcp_loopback", "old_transport": "VLESS RAW", "new_transport": "XHTTP stream-one + REALITY",
                    "held_connection_survived": True, "same_socket_followup": True, "first_bytes_before_switch": len(front),
                    "old_response_bytes": len(old_body), "new_response_bytes": len(new_body), "sha256": expected_hash,
                    "unauthorized_sid_rejected": True, "mismatched_pipe_pid_rejected": True}
        finally:
            gate.set()
            stop(service)


def crash_check(args, profile_file, fixture):
    pipe = f"nexus-crash-check-{uuid4().hex}"
    service_command = [args.bin_dir / "yokaze-service.exe", "--foreground", "--pipe", pipe,
                       "--network-config", profile_file]
    if args.io_workers is not None:
        service_command[1:1] = ["--io-workers", str(args.io_workers)]

    def proxy_ready(service):
        ipc, proxy = ready_line(service), ready_line(service)
        assert ipc.startswith("IPC_READY"), ipc
        assert proxy.startswith("SYSTEM_PROXY_READY "), proxy
        assert run_status(args.bin_dir / "yokaze-cli.exe", pipe)["network"] == "connected"
        return proxy.removeprefix("SYSTEM_PROXY_READY ")

    def probe(proxy):
        connection = http.client.HTTPConnection(proxy, timeout=5)
        try:
            connection.request("GET", f"{fixture}bytes/1024")
            response = connection.getresponse()
            assert response.status == 200 and len(response.read()) == 1024, response.status
        finally:
            connection.close()

    with subprocess.Popen([args.bin_dir / "yokaze-net-lab.exe", "--observe-ms", "12000"],
                          **PROCESS_OPTIONS) as monitor:
        try:
            assert ready_line(monitor) == "MONITOR_READY"
            started = time.monotonic()
            with subprocess.Popen(service_command, **PROCESS_OPTIONS) as service:
                try:
                    proxy = proxy_ready(service)
                    probe(proxy)
                    with subprocess.Popen([args.bin_dir / "yokaze.exe", "--pipe", pipe],
                                          **PROCESS_OPTIONS) as gui:
                        try:
                            wait_for_window(gui)
                        finally:
                            stop(gui)
                    gui_exit_ms = round((time.monotonic() - started) * 1000)
                    assert run_status(args.bin_dir / "yokaze-cli.exe", pipe)["network"] == "connected"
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
    access_log = folder / "access.log"
    private, public = reality_keys(args.xray)
    with flow_origin() as (fixture_port, gate, body), tls_cover(args.xray, folder) as cover_port, subprocess.Popen(
        [args.bin_dir / "yokaze-cdn-lab.exe", "serve"], **PROCESS_OPTIONS
    ) as origin:
        try:
            fixture = ready_line(origin)
            origin_port = urlsplit(fixture).port
            origin_ports = f"{origin_port},{fixture_port}"
            # Keep both port reservations live until both distinct numbers are allocated.
            with socket.create_server((HOST, 0)) as raw, socket.create_server((HOST, 0)) as xhttp:
                ports = [raw.getsockname()[1], xhttp.getsockname()[1]]
            user = str(uuid4())
            inbounds, outbounds = [], []
            for tag, port in zip(("yokaze-raw", "yokaze-xhttp"), ports, strict=True):
                client = {"network": "raw", "security": "none"}
                server = client.copy()
                if tag == "yokaze-xhttp":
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
                    "tag": tag, "listen": HOST, "port": port, "protocol": "vless",
                    "settings": {"decryption": "none", "clients": [{"id": user}]},
                    "streamSettings": server,
                })
                outbounds.append({
                    "tag": tag, "protocol": "vless",
                    "settings": {"address": HOST, "port": port, "id": user, "encryption": "none"},
                    "streamSettings": client,
                })
            server_file.write_text(json.dumps({
                "log": {"loglevel": "warning", "access": str(access_log)},
                "inbounds": inbounds,
                "outbounds": [{"tag": "blocked", "protocol": "blackhole"}, {
                    "tag": "fixture", "protocol": "freedom", "settings": {"finalRules": [{
                        "action": "allow", "network": "tcp", "ip": [f"{HOST}/32"], "port": origin_ports,
                    }]},
                }],
                "routing": {"rules": [{
                    "type": "field", "network": "tcp", "ip": [f"{HOST}/32"],
                    "port": origin_ports, "outboundTag": "fixture",
                }]},
            }), encoding="utf-8")
            xray_file.write_text(json.dumps({
                "inbounds": [{"tag": "http", "protocol": "http", "listen": HOST, "port": 0}],
                "outbounds": outbounds,
                "routing": {
                    "balancers": [{"tag": "nodes", "selector": ["yokaze-"], "strategy": {"type": "random"}}],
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
                        [args.bin_dir / "yokaze-net-lab.exe", profile_file, "yokaze-raw", "yokaze-xhttp",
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
                    if args.flow_check:
                        report["flow_check"] = flow_check(args, profile_file, fixture_port, gate, body, access_log)
                        print(json.dumps({"flow_check": report["flow_check"]}))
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
    parser.add_argument("--flow-check", action="store_true", help="validate active HTTP tunnels, selected carriers and IPC controls")
    parser.add_argument("--io-workers", type=int, choices=range(1, 17),
                        help="Tokio workers for the foreground service used by flow and crash checks")
    parser.add_argument("--report", type=Path)
    options = parser.parse_args()
    options.xray = options.xray.resolve()
    options.bin_dir = options.bin_dir.resolve()
    version = command([options.xray, "version"]).splitlines()[0]
    with TemporaryDirectory(prefix="nexus-network-") as directory:
        report = {"backend": "system_proxy", "reference": version, **run(options, Path(directory))}
    if options.io_workers is not None:
        report["foreground_service_workers"] = options.io_workers
    if options.report:
        options.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
