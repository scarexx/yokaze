"""Open a separate Windows browser through an existing yokaze subscription."""

import argparse
from contextlib import closing
from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import subprocess
import tempfile
from threading import Event, Thread
from time import monotonic
from uuid import uuid4


PROBE_INTERVAL_SECONDS = 2
PROBE_SOCKET_TIMEOUT_SECONDS = 4


def browser_executable():
    paths = (Path(os.environ[name]) for name in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")
             if os.environ.get(name))
    for base in paths:
        for path in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"):
            candidate = base / path
            if candidate.is_file():
                return candidate
    raise ValueError("Установленный Edge или Chrome не найден.")


def check_https(port, timeout=14):
    start = monotonic()
    with closing(http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout)) as proxy:
        proxy.set_tunnel("example.com", 443)
        proxy.request("GET", "/")
        response = proxy.getresponse()
        body = response.read(65_537)
        if response.status != 200 or not 1 <= len(body) <= 65_536:
            raise ValueError("Тестовый HTTPS-ответ через прокси не прошёл проверку.")
        if response.length not in (0, None):
            raise ValueError("Тестовый HTTPS-ответ пришёл не полностью.")
        return {"status": response.status, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                "duration_ms": round(1000 * (monotonic() - start))}


class ProbeResults:
    def __init__(self):
        self.sent = 0
        self.received = 0
        self.last_success_ms = 0  # Successful startup probe at the monitor's origin.
        self.longest_reply_gap_ms = 0
        self.outages = []
        self.current = None

    def record(self, sample):
        self.sent += 1
        if sample["ok"]:
            self.received += 1
            finished = sample["completed_ms"]
            self.longest_reply_gap_ms = max(self.longest_reply_gap_ms, finished - self.last_success_ms)
            self.last_success_ms = finished
            if self.current is not None:
                self.outages.append({**self.current, "recovered_ms": finished,
                                     "duration_ms": finished - self.current["started_ms"]})
                self.current = None
        else:
            if self.current is None:
                self.current = {"started_ms": sample["started_ms"], "first_failure_ms": sample["completed_ms"],
                                "last_success_before_ms": self.last_success_ms, "failed_probes": 0}
            self.current["failed_probes"] += 1

    def summarize(self, elapsed_ms):
        outages = self.outages.copy()
        if self.current is not None:
            outages.append({**self.current, "recovered_ms": None,
                            "observed_ms_at_stop": elapsed_ms - self.current["started_ms"]})
        return {"duration_ms": elapsed_ms, "sent": self.sent, "received": self.received,
                "failed": self.sent - self.received, "longest_reply_gap_ms": self.longest_reply_gap_ms,
                "longest_recovered_outage_ms": max((item["duration_ms"] for item in self.outages), default=0),
                "outages": outages}


def monitor_https(probe, stop, abort_probe, results, path, origin, interval=PROBE_INTERVAL_SECONDS):
    def offset():
        return round(1000 * (monotonic() - origin))

    observed = ProbeResults()
    try:
        with path.open("w", encoding="utf-8", buffering=1) as log:
            while not stop.is_set():
                started = monotonic()
                sample = {"sample": observed.sent + 1, "started_ms": round(1000 * (started - origin))}
                try:
                    sample.update(ok=True, **probe())
                except TimeoutError:
                    sample.update(ok=False, error="timeout")
                except OSError:
                    sample.update(ok=False, error="socket_or_tls")
                except http.client.HTTPException:
                    sample.update(ok=False, error="http_protocol_or_incomplete_response")
                except ValueError:
                    sample.update(ok=False, error="unexpected_http_response")
                if abort_probe.is_set():
                    break
                sample["completed_ms"] = offset()
                sample["duration_ms"] = sample["completed_ms"] - sample["started_ms"]
                log.write(json.dumps(sample) + "\n")
                observed.record(sample)
                stop.wait(max(0, interval - (monotonic() - started)))
    except OSError:
        results["error"] = "probe_log_write_failed"
    finally:
        results.update(observed.summarize(offset()))


def run(root, profile, observe_seconds, report, summary):
    browser = None if observe_seconds is not None else browser_executable()
    print("Проверяю узлы подписки…", flush=True)
    with subprocess.Popen([root / "bin" / "yokaze-cli.exe", "browser-proxy", profile],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, creationflags=subprocess.CREATE_NO_WINDOW) as child:
        messages = Queue()

        def read_output():
            for line in child.stdout:
                messages.put(line.rstrip())
            messages.put(None)

        Thread(target=read_output, daemon=True).start()
        stop_probes = Event()
        abort_probe = Event()
        monitor = None
        observations = {}
        try:
            deadline = monotonic() + 120
            while True:
                try:
                    line = messages.get(timeout=max(0.0, deadline - monotonic()))
                except Empty:
                    raise ValueError("Вышло время проверки узлов подписки.") from None
                if line is None:
                    raise ValueError("Рабочий VLESS-узел не найден. Результаты проверок записаны в лог.")
                ready = re.fullmatch(r"BROWSER_PROXY_READY 127\.0\.0\.1:(\d{1,5})", line)
                if ready:
                    port = int(ready[1])
                    break
                if re.fullmatch(r"BROWSER_(?:CANDIDATES \d+|NODE \d+ [a-zA-Z0-9_ ()]+)", line):
                    report["node_checks"].append(line.removeprefix("BROWSER_"))
            report["https"] = check_https(port)
            print("Готово. HTTPS через узел работает.", flush=True)
            report["continuity"] = {"interval_ms": PROBE_INTERVAL_SECONDS * 1000,
                                    "socket_timeout_ms": PROBE_SOCKET_TIMEOUT_SECONDS * 1000,
                                    "samples_file": "probes.jsonl"}
            monitor = Thread(target=monitor_https,
                             args=(lambda: check_https(port, PROBE_SOCKET_TIMEOUT_SECONDS), stop_probes, abort_probe,
                                   observations, summary.with_name("probes.jsonl"), monotonic()), daemon=True)
            monitor.start()
            if browser:
                profile_dir = tempfile.mkdtemp(prefix="yokaze-test-browser-")
                subprocess.Popen([browser, f"--user-data-dir={profile_dir}",
                                  f"--proxy-server=http://127.0.0.1:{port}", "--disable-quic",
                                  "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
                                  "--new-window", "https://example.com/"])
                report["browser_launched"] = True
                report["manual_state"] = "running"
                summary.write_text(json.dumps(report, indent=2), encoding="utf-8")
                print("В фоне проверяю HTTPS через прокси примерно каждые 2 секунды.", flush=True)
                try:
                    input("Тестируй сайты в новом окне. Когда закончишь, вернись сюда и нажми Enter. ")
                except (KeyboardInterrupt, EOFError):
                    report["interrupted"] = True
                report["manual_state"] = "finished"
            else:
                stop_probes.wait(observe_seconds)
        finally:
            stop_probes.set()
            if monitor is not None:
                monitor.join(timeout=8)
                if monitor.is_alive():
                    abort_probe.set()
            child.stdin.close()
            try:
                report["proxy_exit"] = child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.terminate()
                report["proxy_exit"] = child.wait(timeout=8)
            if monitor is not None:
                monitor.join(timeout=2)
                if monitor.is_alive():
                    report["continuity"]["error"] = "monitor_did_not_finish"
                else:
                    report["continuity"].update(observations)
                    if abort_probe.is_set():
                        report["continuity"]["error"] = "monitor_stopped_during_probe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--check-only", action="store_true", help="Test HTTPS without opening a browser")
    parser.add_argument("--observe-seconds", type=int, default=8, help="Run this long with --check-only")
    args = parser.parse_args()
    if not 1 <= args.observe_seconds <= 600:
        parser.error("--observe-seconds must be between 1 and 600")
    root = Path(__file__).resolve().parent.parent
    candidates = [root / "profiles/remnawave.local.yaml", root.parent.parent / "profiles/remnawave.local.yaml"]
    profile = args.profile or next((path for path in candidates if path.is_file()), None)
    output = root / "logs" / f"browser_{datetime.now():%Y-%m-%d_%H-%M-%S}_{uuid4().hex[:8]}"
    output.mkdir(parents=True)
    summary = output / "summary.json"
    report = {"scope": "browser_vless_https", "node_checks": [], "browser_launched": False, "passed": False}
    try:
        if profile is None or not profile.is_file():
            raise ValueError("Локальный YAML подписки не найден.")
        run(root, profile.resolve(), args.observe_seconds if args.check_only else None, report, summary)
        continuity = report.get("continuity", {})
        report["passed"] = (report.get("proxy_exit") == 0 and continuity.get("received", 0) > 0
                            and continuity.get("failed") == 0 and not continuity.get("error"))
        if "sent" in continuity:
            print(f"Ответы через прокси: {continuity['received']}/{continuity['sent']}. "
                  f"Паузы с ошибками: {len(continuity['outages'])}.")
    except ValueError as error:
        print(error)
        report["error"] = "setup_or_proxy_check_failed"
    except (OSError, http.client.HTTPException, subprocess.TimeoutExpired):
        print("Не удалось запустить браузер или получить HTTPS-ответ через узел.")
        report["error"] = "browser_or_https_failed"
    finally:
        summary.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Лог: {summary}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
