"""Deterministic outage accounting and fault injection for the browser monitor."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest

from test_browser_windows import ProbeResults, monitor_https


def sample(ok, started, completed):
    return {"ok": ok, "started_ms": started, "completed_ms": completed}


class BrowserMonitorTest(unittest.TestCase):
    def test_outage_and_recovery_window(self):
        observations = ProbeResults()
        for item in (sample(True, 0, 100), sample(False, 2000, 6000),
                     sample(False, 6000, 6100), sample(True, 8000, 8150)):
            observations.record(item)
        report = observations.summarize(9000)
        self.assertEqual((report["received"], report["sent"], report["failed"]), (2, 4, 2))
        self.assertEqual(report["longest_reply_gap_ms"], 8050)
        self.assertEqual(report["outages"], [{"started_ms": 2000, "first_failure_ms": 6000,
            "last_success_before_ms": 100, "failed_probes": 2, "recovered_ms": 8150, "duration_ms": 6150}])

    def test_open_outage_does_not_claim_recovery(self):
        observations = ProbeResults()
        observations.record(sample(False, 2000, 6000))
        outage = observations.summarize(6500)["outages"][0]
        self.assertIsNone(outage["recovered_ms"])
        self.assertEqual(outage["observed_ms_at_stop"], 4500)

    def test_monitor_saves_failed_and_recovered_probes(self):
        outcomes = iter(("ok", "timeout", "reset", "recovered"))
        stop, abort_probe = Event(), Event()

        def probe():
            match next(outcomes):
                case "timeout":
                    raise TimeoutError()
                case "reset":
                    raise ConnectionResetError()
                case "recovered":
                    stop.set()
            return {"status": 200}

        with TemporaryDirectory() as folder:
            path = Path(folder) / "probes.jsonl"
            results = {}
            monitor_https(probe, stop, abort_probe, results, path, monotonic(), interval=0.005)
            recorded = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([entry.get("error") for entry in recorded], [None, "timeout", "socket_or_tls", None])
        self.assertEqual(results["outages"][0]["failed_probes"], 2)
        self.assertIsNotNone(results["outages"][0]["recovered_ms"])

    def test_forced_teardown_does_not_count_as_an_outage(self):
        stop, abort_probe = Event(), Event()

        def interrupted_probe():
            stop.set()
            abort_probe.set()
            raise ConnectionResetError()

        with TemporaryDirectory() as folder:
            path = Path(folder) / "probes.jsonl"
            results = {}
            monitor_https(interrupted_probe, stop, abort_probe, results, path, monotonic())
            self.assertEqual(path.read_text(encoding="utf-8"), "")
        self.assertEqual(results["sent"], 0)
        self.assertEqual(results["outages"], [])


if __name__ == "__main__":
    unittest.main()
