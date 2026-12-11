"""Exercise the independent watchdog against a local TLS fixture and a disposable process."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
import time

from smoke_windows import PROCESS_OPTIONS, stop
from soak_windows import pattern


def wait_ready(watchdog, report):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if watchdog.poll() is not None:
            raise RuntimeError("watchdog exited before it reported readiness")
        if report.exists() and json.loads(report.read_bytes())["state"] == "ready":
            return
        time.sleep(0.05)
    raise TimeoutError("watchdog readiness did not arrive")


@contextmanager
def switchable_probe(certificate, marker):
    message = b"watchdog controlled probe\n"

    class Probe(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if marker.exists() else 503)
            self.send_header("Content-Length", str(len(message)))
            self.end_headers()
            self.wfile.write(message)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Probe) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, certificate.with_suffix(".key"))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            marker.touch()
            yield server.server_port, sha256(message).hexdigest()
        finally:
            server.shutdown()
            worker.join(timeout=2)


def run_case(options, folder, scenario, health=None):
    report, plan, marker = (folder / f"{item}.json" for item in ("report", "plan", "marker"))
    marker.unlink(missing_ok=True)
    report.unlink(missing_ok=True)
    url = f"https://127.0.0.1:{options.port}/body/262144"
    digest = sha256(pattern(262144)).hexdigest()
    if health is not None:
        port, digest, health_marker = health
        url = f"https://127.0.0.1:{port}/health"
    if scenario == "bad_initial_probe":
        digest = "0" * 64
    plan.write_text(json.dumps({
        "probes": [{"url": url, "sha256": digest}], "ca_file": str(options.ca),
        "restore_commands": [[sys.executable, "-B", "-c",
                              "from pathlib import Path; import sys; [Path(name).touch() for name in sys.argv[1:]]",
                              str(marker), *([str(health_marker)] if health is not None else [])]],
    }), encoding="utf-8")
    with subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(20)"], **PROCESS_OPTIONS) as service:
        args = [sys.executable, "-B", Path(__file__).with_name("windows_cutover_watchdog.py"), "--plan", plan,
                "--pid", str(service.pid), "--report", report, "--duration", "5" if health is not None else "2",
                "--interval", "0.1"]
        if scenario != "observe":
            args.append("--allow-restore")
        try:
            with subprocess.Popen(args, **PROCESS_OPTIONS) as watchdog:
                try:
                    if scenario == "process_exit":
                        wait_ready(watchdog, report)
                        stop(service)
                    if health is not None:
                        wait_ready(watchdog, report)
                        health_marker.unlink()
                    exit_code = watchdog.wait(timeout=15)
                finally:
                    stop(watchdog)
        finally:
            stop(service)
    result = json.loads(report.read_bytes())
    restored = scenario in ("process_exit", "lease_expiry", "https_loss")
    assert marker.exists() == restored, result
    if restored:
        assert exit_code == 0 and result["state"] == "restored", result
        expected = {"process_exit": "watched_process_exited", "lease_expiry": "cutover_lease_expired",
                    "https_loss": "https_continuity_failed"}[scenario]
        assert result["reason"] == expected, result
    elif scenario == "bad_initial_probe":
        assert exit_code == 2 and result["state"] == "refused_baseline", result
    else:
        assert exit_code == 0 and result["state"] == "finished", result
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--port", type=int, default=18443)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    with TemporaryDirectory(prefix="yokaze-watchdog-test-") as temporary:
        folder = Path(temporary)
        outcomes = {case: run_case(arguments, folder, case)
                    for case in ("bad_initial_probe", "observe", "process_exit", "lease_expiry")}
        marker = folder / "probe-ready"
        with switchable_probe(arguments.ca, marker) as (port, digest):
            outcomes["https_loss"] = run_case(arguments, folder, "https_loss", (port, digest, marker))
    arguments.report.write_text(json.dumps({"scope": "local_tls_and_disposable_process", "cases": outcomes}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed": len(outcomes)}))
