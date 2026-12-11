"""Short loopback-only IPC smoke. Does not lease WinINet or touch adapters, DNS or WFP."""
import csv
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4


def exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        assert chunk
        data += chunk
    return data


def main(binaries):
    sid = next(csv.reader([subprocess.check_output(
        ["whoami.exe", "/user", "/fo", "csv", "/nh"], text=True
    )]))[1]
    pipe = "yokaze-alpha-" + uuid4().hex
    with tempfile.TemporaryDirectory() as root, socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(4)
        folder = Path(root)

        def save(name, value):
            path = folder / name
            path.write_text(json.dumps(value), encoding="utf-8")
            return str(path)

        secret = "private-" + uuid4().hex
        node_id = uuid4()
        profile = save("profile.yaml", {
            "proxies": [{"name": secret, "type": "vless", "server": "127.0.0.1",
                         "uuid": str(node_id), "port": server.getsockname()[1]}],
            "proxy-groups": [{"name": "manual", "type": "select", "proxies": [secret]}],
            "rules": ["DOMAIN,fixture.invalid,manual", "MATCH,REJECT"],
        })
        core = save("core.json", {
            "inbounds": [{"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 0}],
            "outbounds": [{"tag": "deny", "protocol": "blackhole"}],
        })
        config = save("config.json", {
            "backend": {"mode": "system_proxy"}, "core_profile": core,
            "settings": str(folder / "settings.json"), "remnawave": {"profile": profile},
        })
        command = [binaries / "yokaze-service.exe", "--foreground", "--pipe", pipe,
                   "--network-config", config, "--control-sid", sid]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                              creationflags=subprocess.CREATE_NO_WINDOW) as service:
            try:
                assert service.stdout.readline().strip() == "IPC_READY"

                def control(*args):
                    raw = subprocess.check_output(
                        [binaries / "yokaze-cli.exe", "--pipe", pipe, "--server-pid",
                         str(service.pid), *args], timeout=10)
                    return json.loads(raw) if raw else None

                assert control("diagnostics")["network"] == "disconnected"
                prefs = control("preferences", "--gaming", "true", "--auto-connect", "false")
                assert prefs["details"]["gaming"] and json.loads((folder / "settings.json").read_text())["gaming"]
                connected = control("connect")
                assert connected["network"] == "connected" and connected["protection"] == "inactive"
                assert control("groups")["details"]["members"][0]["resolved"] == secret
                port = int(connected["proxy_address"].split(":")[-1])
                with socket.create_connection(("127.0.0.1", port), timeout=4) as client:
                    client.sendall(b"CONNECT fixture.invalid:443 HTTP/1.1\r\nHost: fixture.invalid:443\r\n\r\n")
                    assert b"200" in client.recv(4096)
                    client.sendall(b"alpha")
                    peer, _ = server.accept()
                    with peer:
                        peer.settimeout(4)
                        header = exact(peer, 18)
                        assert header[1:17] == node_id.bytes
                        exact(peer, header[-1])
                        assert exact(peer, 4) == b"\x01\x01\xbb\x02"
                        assert exact(peer, exact(peer, 1)[0]) == b"fixture.invalid"
                        assert exact(peer, 5) == b"alpha"
                        peer.sendall(b"\x00\x00accepted")
                        assert exact(client, 8) == b"accepted"
                        page = control("connections")["details"]
                        flow, = page["connections"]
                        assert flow["destination"] == "fixture.invalid" and flow["active"]
                        assert flow["sent"] >= 5 and flow["received"] >= 8
                        report = folder / "export.json"
                        control("export-diagnostics", report)
                        exported = report.read_text()
                        assert any(e["operation"]=="connect" and e["success"] for e in json.loads(exported)["events"])
                        assert not any(key in exported for key in [secret, "fixture.invalid", str(node_id)])
                        control("close-connection", str(page["session"]), str(flow["id"]))
                        for _ in range(10):
                            if not control("connections")["details"]["connections"]:
                                break
                            time.sleep(.05)
                        else:
                            raise AssertionError("connection not closed")
                assert control("disconnect")["network"] == "disconnected"
            finally:
                service.terminate()
    print("PASS loopback HTTP CONNECT, Remnawave, VLESS, IPC, preferences, accounting, export, close")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "target/release").resolve())
