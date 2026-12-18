"""Fast regression checks for the actual localhost A/B harness."""
from __future__ import annotations

import unittest
from unittest.mock import patch

import net01_fair_ab as model
import net01_fair_socket_ab as lab


class SocketABTests(unittest.TestCase):
    def test_frame_validation_requires_exact_identity_size_and_bytes(self):
        p1, p2, *_ = lab.trace_for(lab.SCENARIOS[0], lab.SEEDS[0])
        expected = {p.uid: lab.packet_bytes(p) for p in (p1, p2)}
        raw = expected[p1.uid]
        self.assertEqual(lab.identify(raw, expected), p1.uid)
        for bad in (b"", raw[:-1], raw + b"x", b"X" + raw[1:], raw[:-1] + bytes([raw[-1] ^ 1])):
            with self.subTest(bad=bad[:12]):
                self.assertIsNone(lab.identify(bad, expected))
        self.assertIsNone(lab.identify(raw, {p2.uid: expected[p2.uid]}))

    def test_same_trace_same_budget_and_order_counterbalanced(self):
        def mock_run(trace, policy, scenario, seed):
            return {
                "offered_trace_sha256": model.fingerprint(trace), "policy": policy, "kernel_socket_buffer_bytes": {},
                "invalid_or_unexpected": 0, "total_echo_duplicates": 0, "peer_ingress_duplicates": 0,
                "stage_counts": {"send_errors": 0, "echo_send_errors": 0},
            }
        with patch.object(lab, "run_variant", side_effect=mock_run) as run:
            result = lab.experiment(pairs=4)
        self.assertEqual(run.call_count, 16)
        self.assertTrue(result["integrity_ok"])
        self.assertEqual(result["rate_mbit_s"], model.SHAPER_BITS_PER_US)
        self.assertEqual(result["queue_packets"], model.MAX_QUEUE_PACKETS)
        self.assertEqual(result["queue_bytes"], model.MAX_QUEUE_BYTES)
        self.assertEqual(result["token_burst_packets"], model.TOKEN_BURST_PACKETS)
        for scenario in lab.SCENARIOS:
            trials = [p for p in result["paired_trials"] if p["scenario"] == scenario]
            self.assertEqual([p["order"] for p in trials], [("fifo", "fair"), ("fair", "fifo")] * 2)
            for trial in trials:
                comparable_trace = lab.trace_for(scenario, trial["seed"])
                for variant in trial["variants"]:
                    self.assertEqual(variant["offered_trace_sha256"], model.fingerprint(comparable_trace))
                self.assertTrue(all(0 <= p.arrival_us < lab.OFFER_US for p in comparable_trace))

    def test_cli_keeps_integrity_failure_report_and_uses_nonzero_exit(self):
        with patch.object(lab, "experiment", return_value={"integrity_ok": False}):
            with patch("builtins.print") as printed:
                self.assertEqual(lab.main(["--pairs", "2", "--json-out", "-"]), 1)
        self.assertIn('"integrity_ok": false', printed.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
