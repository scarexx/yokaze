import unittest

from soak_windows import outage_windows, percentiles


class SoakMeasurements(unittest.TestCase):
    def test_outage_without_recovery_has_no_upper_bracket(self):
        history = [{"at_seconds": seconds, "ok": ok} for seconds, ok in [(0, True), (1, False), (2, False)]]
        self.assertEqual(outage_windows(history), [{"first_failed_at_seconds": 1,
                                                   "observed_ms": 1000, "surrounding_success_window_ms": None}])

    def test_brackets_distinguish_a_single_failed_probe_from_a_continuous_outage(self):
        history = [{"at_seconds": seconds, "ok": ok} for seconds, ok in [(0, True), (1, False), (2, True)]]
        self.assertEqual(outage_windows(history), [{"first_failed_at_seconds": 1,
                                                   "observed_ms": 0, "surrounding_success_window_ms": 2000}])

    def test_percentiles_use_nearest_rank_on_small_samples(self):
        self.assertEqual(percentiles([6, 2, 1, 4]), {"p50": 2, "p95": 6, "p99": 6})
        self.assertIsNone(percentiles([]))


if __name__ == "__main__":
    unittest.main()
