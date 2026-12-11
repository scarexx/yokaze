"""Use a separately supplied Go Xray server to verify the Rust client on loopback."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
from urllib.parse import urlsplit
from uuid import uuid4

from smoke_windows import PROCESS_OPTIONS, ready_line, stop


HOST = "127.0.0.1"
SERVER_NAME = "cover.example"
SHORT_ID = "0123456789abcdef"


def command(args):
    return subprocess.run(args, **PROCESS_OPTIONS, check=True, timeout=15).stdout


def reality_keys(xray):
    lines = command([xray, "x25519"]).splitlines()
    private = next(line.split(": ", 1)[1] for line in lines if line.startswith("PrivateKey: "))
    public = next(line.split(": ", 1)[1] for line in lines if line.startswith("Password (PublicKey): "))
    return private, public


@contextmanager
def tls_cover(xray, folder):
    certificate = json.loads(command([xray, "tls", "cert", f"-domain={SERVER_NAME}", "-expire=1h"]))
    cert_path = folder / "cert.pem"
    key_path = folder / "key.pem"
    cert_path.write_text("\n".join(certificate["certificate"]) + "\n", encoding="ascii")
    # Xray v26.11.9 emits an EC key with an RSA PEM label in JSON output.
    key_path.write_text("\n".join(certificate["key"]).replace("RSA PRIVATE KEY", "EC PRIVATE KEY") + "\n",
                        encoding="ascii")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2"])
    context.load_cert_chain(cert_path, key_path)
    with socket.create_server((HOST, 0)) as listener:
        listener.settimeout(0.25)
        done = threading.Event()

        def listen():
            while not done.is_set():
                try:
                    stream, _ = listener.accept()
                    with stream:
                        stream.settimeout(0.5)
                        with context.wrap_socket(stream, server_side=True) as tls:
                            tls.recv(1)
                except (TimeoutError, ssl.SSLError, ConnectionError):
                    continue

        worker = threading.Thread(target=listen, daemon=True)
        worker.start()
        try:
            yield listener.getsockname()[1]
        finally:
            done.set()
            worker.join(timeout=2)


def unused_port():
    with socket.create_server((HOST, 0)) as listener:
        return listener.getsockname()[1]


def wait_for_port(process, port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(process.communicate())
        try:
            with socket.create_connection((HOST, port), timeout=0.25):
                return
        except (ConnectionError, TimeoutError):
            time.sleep(0.05)
    raise TimeoutError("reference server did not start")


def check_case(lab, xray, folder, origin, private, public, cover_port, label, mode, use_reality, compare_go):
    port = unused_port()
    destination_port = urlsplit(origin).port
    user_id = str(uuid4())
    network = "xhttp" if mode else "raw"
    stream = {"network": network, "security": "reality" if use_reality else "none"}
    client = {"id": user_id}
    profile = {"name": "local", "type": "vless", "server": HOST, "port": port, "uuid": user_id}
    if use_reality:
        stream["realitySettings"] = {
            "target": f"{HOST}:{cover_port}", "serverNames": [SERVER_NAME],
            "privateKey": private, "shortIds": [SHORT_ID],
        }
        profile.update(tls=True, servername=SERVER_NAME)
        profile["client-fingerprint"] = "chrome"
        profile["reality-opts"] = {"public-key": public, "short-id": SHORT_ID}
        if not mode:
            profile["flow"] = client["flow"] = "xtls-rprx-vision"
    if mode:
        carrier = {"mode": mode, "path": "/test"}
        stream["xhttpSettings"] = carrier
        profile.update(network="xhttp")
        profile["xhttp-opts"] = carrier
    configuration = {
        "log": {"loglevel": "info"},
        "inbounds": [{
            "listen": HOST, "port": port, "protocol": "vless",
            "settings": {"decryption": "none", "clients": [client]},
            "streamSettings": stream,
        }],
        "outbounds": [{"tag": "blocked", "protocol": "blackhole"}, {
            "tag": "fixture", "protocol": "freedom",
            "settings": {"finalRules": [{
                "action": "allow", "network": "tcp", "ip": [f"{HOST}/32"], "port": str(destination_port),
            }]},
        }],
        "routing": {"rules": [{
            "type": "field", "network": "tcp", "ip": [f"{HOST}/32"],
            "port": str(destination_port), "outboundTag": "fixture",
        }]},
    }
    server_file = folder / "server.json"
    profile_file = folder / "profile.yaml"
    server_file.write_text(json.dumps(configuration), encoding="utf-8")
    profile_file.write_text(json.dumps({"proxies": [profile]}), encoding="utf-8")
    runs = []
    with subprocess.Popen([xray, "run", "-c", server_file], **PROCESS_OPTIONS) as server:
        try:
            wait_for_port(server, port)
            for expected, timeout_ms in [(9, 2500), (0, 120)] if mode == "packet-up" else [(9, 2500)]:
                probe = subprocess.run(
                    [lab, "probe", "--origin", origin, "--label", label, "--vless-profile", profile_file,
                     "--node", "local", "--timeout-ms", str(timeout_ms)],
                    **PROCESS_OPTIONS, timeout=45,
                )
                rows = [json.loads(line) for line in probe.stdout.splitlines()]
                print(label, timeout_ms, rows[-1:] or probe.stderr)
                if expected == 9:
                    assert probe.returncode == 0 and rows[-1]["successes"] == 9, rows
                else:
                    assert probe.returncode == 2 and rows[-1]["timeouts"] == 9, rows
                    assert any(0 < row["received_bytes"] < row["expected_bytes"] for row in rows[:-1]), rows
                runs.append({"case": label, "client": "yokaze", "timeout_ms": timeout_ms, "rows": rows})
            if compare_go:
                proxy_port = unused_port()
                client_stream = {"network": network, "security": stream["security"]}
                if mode:
                    client_stream["xhttpSettings"] = stream["xhttpSettings"]
                if use_reality:
                    client_stream["realitySettings"] = {"serverName": SERVER_NAME, "fingerprint": "chrome",
                                                        "publicKey": public, "shortId": SHORT_ID}
                client_file = folder / "go-client.local.json"
                client_file.write_text(json.dumps({
                    "log": {"loglevel": "warning"},
                    "inbounds": [{"listen": HOST, "port": proxy_port, "protocol": "socks"}],
                    "outbounds": [{"protocol": "vless", "streamSettings": client_stream,
                                   "settings": {"address": HOST, "port": port, "encryption": "none", **client}}],
                }), encoding="utf-8")
                with ExitStack() as cleanup:
                    proxy = cleanup.enter_context(subprocess.Popen([xray, "run", "-c", client_file], **PROCESS_OPTIONS))
                    cleanup.callback(stop, proxy)
                    wait_for_port(proxy, proxy_port)
                    result = subprocess.run([lab, "probe", "--origin", origin, "--label", label,
                                             "--proxy", f"socks5://{HOST}:{proxy_port}", "--fresh", "--timeout-ms", "2500"],
                                            **PROCESS_OPTIONS, timeout=45)
                    rows = [json.loads(line) for line in result.stdout.splitlines()]
                    assert result.returncode == 0 and rows[-1]["successes"] == 9, rows
                    print(f"go-xray {label}", rows[-1], flush=True)
                    runs.append({"case": label, "client": "go-xray", "timeout_ms": 2500, "rows": rows})
        except Exception:
            stop(server)
            stdout, stderr = server.communicate()
            print(stdout, stderr)
            raise
        finally:
            stop(server)
    return runs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", required=True, type=Path)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    parser.add_argument("--report", type=Path, help="Write measurements as JSON")
    parser.add_argument("--compare-go", action="store_true", help="compare the Go client against the same peer")
    args = parser.parse_args()
    binaries = args.bin_dir.resolve()
    lab = binaries / "yokaze-cdn-lab.exe"
    xray = args.xray.resolve()
    version = command([xray, "version"]).splitlines()[0]
    print(version)
    report = {"reference": version, "tail_delay_ms": 260, "runs": []}
    with TemporaryDirectory(prefix="nexus-vless-") as directory:
        folder = Path(directory)
        private, public = reality_keys(xray)
        with tls_cover(xray, folder) as port:
            with subprocess.Popen([lab, "serve", "--tail-delay-ms", "260"], **PROCESS_OPTIONS) as fixture:
                try:
                    origin = ready_line(fixture)
                    for label, mode, reality in [
                        ("raw", None, False),
                        ("raw-reality-vision", None, True),
                        ("xhttp-stream-one-reality", "stream-one", True),
                        ("xhttp-stream-up-reality", "stream-up", True),
                        ("xhttp-packet-up-reality", "packet-up", True),
                    ]:
                        report["runs"].extend(
                            check_case(lab, xray, folder, origin, private, public, port, label, mode, reality, args.compare_go)
                        )
                finally:
                    stop(fixture)
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
