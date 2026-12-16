"""Deterministic accounting checks for the socket-only NET-01 fixture."""
import unittest

import net01_udp_lab as lab


class CodecAndMetrics(unittest.TestCase):
    def test_reordered_and_duplicate_ids_are_not_missing(self):
        arrival = [(lab.PROBE, 3), (lab.PROBE, 1), (lab.PROBE, 3),
                   (lab.BULK, 8), (lab.PROBE, 2)]
        self.assertEqual(lab.sequence_stats(arrival, set(arrival), lab.PROBE),
                         {"unique": 3, "duplicates": 1, "out_of_order": 2})

    def test_frame_integrity_and_empty_latency(self):
        key = (lab.PROBE, 42)
        data = lab.make_frame(key)
        self.assertEqual(lab.read_frame(data, {key: data}), key)
        self.assertIsNone(lab.read_frame(data[:-1], {key: data}))
        self.assertIsNone(lab.read_frame(data, {}))
        self.assertIsNone(lab.percentile_ms([])["p99_ms"])
        self.assertEqual(lab.percentile_ms([1_000_000, 2_000_000])["p95_ms"], 2.0)


    def test_loss_fails_the_steady_control(self):
        sample = {"stage_counts": {"missing_after_drain": 0},
                  "invalid_or_unexpected_frames": 0, "ingress_duplicates": 0,
                  "per_stream": {"interactive": {"duplicates": 0}}}
        self.assertTrue(lab.steady_control_passed(sample))
        sample["stage_counts"]["missing_after_drain"] = 1
        self.assertFalse(lab.steady_control_passed(sample))


class LocalFixture(unittest.IsolatedAsyncioTestCase):
    async def test_gated_socket_overflow_reconciles_exactly(self):
        for excess in (15, 35):
            with self.subTest(excess=excess):
                run = await lab.run_profile(lab.Profile("unit-gate", 0, gated_excess=excess))
                counts = run["stage_counts"]
                self.assertEqual(counts["received_unique"], lab.QUEUE_DEPTH)
                self.assertEqual(counts["queue_full"], excess)
                self.assertEqual(counts["missing_after_drain"], excess)
                self.assertEqual(counts["return_boundary_unexplained"], 0)
                self.assertEqual(counts["forward_boundary_unexplained"], 0)


if __name__ == "__main__":
    unittest.main()