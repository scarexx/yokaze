"""Invariants for the isolated NET-01 scheduler model."""
import unittest

import net01_fair_ab as ab


class SchedulerModel(unittest.TestCase):
    def test_all_variants_have_same_global_admission_for_a_simultaneous_burst(self):
        trace = [ab.Packet(i, "bulk_a", 0, ab.MAX_PAYLOAD) for i in range(47)]
        for policy, pacing in ab.VARIANTS:
            with self.subTest(policy=policy, pacing=pacing):
                delivered, drops, queue = ab.run(trace, policy, pacing)
                self.assertEqual([p.packet.uid for p in delivered], list(range(32)))
                self.assertEqual([p.uid for p in drops], list(range(32, 47)))
                self.assertEqual(queue.peak_packets, ab.MAX_QUEUE_PACKETS)
                self.assertEqual(queue.peak_bytes, ab.MAX_QUEUE_BYTES)

    def test_fair_can_serve_an_admitted_small_flow_earlier_without_reservations(self):
        trace = [ab.Packet(i, "bulk_a", 0, ab.MAX_PAYLOAD) for i in range(5)]
        trace += [ab.Packet(5, "interactive", 1, 128)]
        fifo, fifo_drops, _ = ab.run(trace, "fifo", "fixed")
        fair, fair_drops, _ = ab.run(trace, "fair", "fixed")
        self.assertFalse(fifo_drops)
        self.assertFalse(fair_drops)
        self.assertEqual(fifo[-1].packet.uid, 5)
        self.assertEqual(fair[1].packet.uid, 5)
        self.assertLess(fair[1].finish_us, fifo[-1].finish_us)

    def test_fixed_earliest_send_has_no_idle_credit(self):
        trace = [ab.Packet(i, "bulk_a", 100_000, ab.MAX_PAYLOAD) for i in range(12)]
        fixed, _, _ = ab.run(trace, "fifo", "fixed")
        burst, _, _ = ab.run(trace, "fifo", "burst_credit")
        first_gap = fixed[1].start_us - fixed[0].start_us
        self.assertGreaterEqual(first_gap, ab.ceildiv(trace[0].wire_bytes * 8, ab.SHAPER_BITS_PER_US))
        self.assertLess(burst[1].start_us - burst[0].start_us, first_gap)
        state = 0
        bound = ab.TOKEN_BURST_PACKETS * (ab.MAX_PAYLOAD + ab.IPV4_UDP_BYTES) * 8
        for item in burst:
            state += item.packet.wire_bytes * 8
            self.assertLessEqual(state, bound + (item.start_us - trace[0].arrival_us) * ab.SHAPER_BITS_PER_US)

    def test_same_seed_is_reproducible_and_packet_bytes_conserve(self):
        trace = ab.make_trace("bursty_overload", 643)
        self.assertEqual(ab.fingerprint(trace), ab.fingerprint(ab.make_trace("bursty_overload", 643)))
        inputs = sum(p.payload_bytes for p in trace)
        for policy, pacing in ab.VARIANTS:
            delivered, drops, queue = ab.run(trace, policy, pacing)
            self.assertEqual(len(delivered) + len(drops), len(trace))
            self.assertEqual(sum(p.packet.payload_bytes for p in delivered)
                             + sum(p.payload_bytes for p in drops), inputs)
            self.assertLessEqual(queue.peak_packets, ab.MAX_QUEUE_PACKETS)
            self.assertLessEqual(queue.peak_bytes, ab.MAX_QUEUE_BYTES)


if __name__ == "__main__":
    unittest.main()