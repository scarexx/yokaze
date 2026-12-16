"""Synthetic NET-01 A/B: factorial FIFO/fair and burst-credit/fixed pacing.

A deterministic virtual queue and clock, with no sockets, system changes, or VPN.
All four variants share an offered packet trace, global tail-drop limits and rates.
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
from dataclasses import asdict, dataclass
from hashlib import sha256
import heapq
import json
from pathlib import Path
from random import Random
import sys

OFFER_US = 8_000_000
SHAPER_BITS_PER_US = 6
EGRESS_BITS_PER_US = 20
IPV4_UDP_BYTES = 28
MAX_PAYLOAD = 1200
MAX_QUEUE_PACKETS = 32
MAX_QUEUE_BYTES = MAX_QUEUE_PACKETS * (MAX_PAYLOAD + IPV4_UDP_BYTES)
TOKEN_BURST_PACKETS = 4
FLOW_NAMES = ("interactive", "bulk_a", "bulk_b")
SCENARIOS = {
    "headroom": ((110, 1), (110, 1)),
    "bursty_near_capacity": ((330, 15), (190, 1)),
    "bursty_overload": ((700, 35), (300, 15)),
}
VARIANTS = (
    ("fifo", "burst_credit"),
    ("fair", "burst_credit"),
    ("fifo", "fixed"),
    ("fair", "fixed"),
)


def ceildiv(numerator: int, denominator: int) -> int:
    return (numerator + denominator - 1) // denominator


@dataclass(frozen=True)
class Packet:
    uid: int
    flow: str
    arrival_us: int
    payload_bytes: int

    @property
    def wire_bytes(self) -> int:
        return self.payload_bytes + IPV4_UDP_BYTES


def make_trace(scenario: str, seed: int) -> list[Packet]:
    rng = Random(seed)
    specs = [(50, 1, 128), *[(rate, burst, MAX_PAYLOAD) for rate, burst in SCENARIOS[scenario]]]
    packets: list[Packet] = []
    for flow, (rate, burst, size) in zip(FLOW_NAMES, specs):
        phase = rng.randrange(2000)
        batches: dict[int, int] = {}
        for n in range(OFFER_US * rate // 1_000_000):
            batch = n // burst
            if batch not in batches:
                batches[batch] = rng.randrange(-300, 301)
            at = batch * burst * 1_000_000 // rate + (n % burst) * 20 + phase + batches[batch]
            at = max(0, min(OFFER_US - 1, at))
            packets.append(Packet(len(packets), flow, at, size))
    return sorted(packets, key=lambda p: (p.arrival_us, p.uid))


def fingerprint(trace: list[Packet]) -> str:
    compact = json.dumps([(p.uid, p.flow, p.arrival_us, p.payload_bytes) for p in trace],
                         separators=(",", ":"))
    return sha256(compact.encode("ascii")).hexdigest()


class Queue:
    """Shared tail-drop admission. Fair mode uses self-clocked byte finish tags."""

    def __init__(self, policy: str) -> None:
        self.policy = policy
        self.fifo: deque[Packet] = deque()
        self.heap: list[tuple[int, int, Packet]] = []
        self.finish: dict[str, int] = {}
        self.virtual = 0
        self.bytes = 0
        self.peak_bytes = 0
        self.peak_packets = 0

    def __len__(self) -> int:
        return len(self.fifo) if self.policy == "fifo" else len(self.heap)

    def offer(self, packet: Packet) -> bool:
        if len(self) == MAX_QUEUE_PACKETS or self.bytes + packet.wire_bytes > MAX_QUEUE_BYTES:
            return False
        if self.policy == "fifo":
            self.fifo.append(packet)
        else:
            finish = max(self.virtual, self.finish.get(packet.flow, 0)) + packet.wire_bytes
            self.finish[packet.flow] = finish
            heapq.heappush(self.heap, (finish, packet.uid, packet))
        self.bytes += packet.wire_bytes
        self.peak_bytes = max(self.peak_bytes, self.bytes)
        self.peak_packets = max(self.peak_packets, len(self))
        return True

    def peek(self) -> Packet:
        return self.fifo[0] if self.policy == "fifo" else self.heap[0][2]

    def take(self) -> Packet:
        if self.policy == "fifo":
            packet = self.fifo.popleft()
        else:
            tag, _, packet = heapq.heappop(self.heap)
            self.virtual = max(tag, self.virtual)
        self.bytes -= packet.wire_bytes
        return packet


class Gate:
    """One average rate; either a small token bucket or no idle credit at all."""

    def __init__(self, pacing: str) -> None:
        self.pacing = pacing
        self.limit_bits = TOKEN_BURST_PACKETS * (MAX_PAYLOAD + IPV4_UDP_BYTES) * 8
        self.credit = self.limit_bits
        self.last_us = 0
        self.next_us = 0

    def _refill(self, now_us: int) -> None:
        self.credit = min(self.limit_bits, self.credit + (now_us - self.last_us) * SHAPER_BITS_PER_US)
        self.last_us = now_us

    def ready_at(self, packet: Packet, now_us: int) -> int:
        if self.pacing == "fixed":
            return max(now_us, self.next_us)
        self._refill(now_us)
        return now_us + ceildiv(max(0, packet.wire_bytes * 8 - self.credit), SHAPER_BITS_PER_US)

    def consume(self, packet: Packet, now_us: int) -> None:
        assert self.ready_at(packet, now_us) == now_us
        bits = packet.wire_bytes * 8
        if self.pacing == "fixed":
            self.next_us = now_us + ceildiv(bits, SHAPER_BITS_PER_US)
        else:
            self.credit -= bits


@dataclass(frozen=True)
class Delivery:
    packet: Packet
    start_us: int
    finish_us: int


def run(trace: list[Packet], policy: str, pacing: str) -> tuple[list[Delivery], list[Packet], Queue]:
    queue = Queue(policy)
    gate = Gate(pacing)
    now = 0
    egress_ready = 0
    cursor = 0
    drops: list[Packet] = []
    deliveries: list[Delivery] = []
    while cursor < len(trace) or queue:
        if not queue:
            now = max(now, trace[cursor].arrival_us)
        # Admission precedes service on an equal timestamp for every variant.
        while cursor < len(trace) and trace[cursor].arrival_us <= now:
            if not queue.offer(trace[cursor]):
                drops.append(trace[cursor])
            cursor += 1
        if not queue:
            continue
        candidate = queue.peek()
        earliest = max(egress_ready, gate.ready_at(candidate, now))
        if earliest > now:
            now = min(earliest, trace[cursor].arrival_us) if cursor < len(trace) else earliest
            continue
        packet = queue.take()
        gate.consume(packet, now)
        egress_ready = now + ceildiv(packet.wire_bytes * 8, EGRESS_BITS_PER_US)
        deliveries.append(Delivery(packet, now, egress_ready))
    assert len(deliveries) + len(drops) == len(trace)
    assert sum(d.packet.payload_bytes for d in deliveries) + sum(p.payload_bytes for p in drops) == sum(
        p.payload_bytes for p in trace)
    assert all(a.finish_us <= b.start_us for a, b in zip(deliveries, deliveries[1:]))
    return deliveries, drops, queue


def quantiles(samples_us: list[int]) -> dict:
    values = sorted(samples_us)
    return {
        "samples": len(values),
        **{f"p{p}_ms": (values[ceildiv(p * len(values), 100) - 1] / 1000 if values else None)
           for p in (50, 95, 99)},
        "max_ms": values[-1] / 1000 if values else None,
    }


def mbps(bytes_: int, interval_us: int) -> float:
    return round((bytes_ * 8) / max(interval_us, 1), 5)


def report(trace: list[Packet], policy: str, pacing: str) -> dict:
    deliveries, drops, queue = run(trace, policy, pacing)
    offered = Counter(p.flow for p in trace)
    lost = Counter(p.flow for p in drops)
    drain_us = max(0, deliveries[-1].finish_us - OFFER_US)
    assert drain_us < 500_000, "fixture backlog did not drain within model's safety tail"
    per_flow = {}
    for flow in FLOW_NAMES:
        delivered = [d for d in deliveries if d.packet.flow == flow]
        latency = [d.finish_us - d.packet.arrival_us for d in delivered]
        gaps = [b.finish_us - a.finish_us for a, b in zip(delivered, delivered[1:])]
        per_flow[flow] = {
            "offered": offered[flow], "dropped_at_shared_admission": lost[flow],
            "delivered_after_drain": len(delivered),
            "goodput_mbit_s_during_offer": mbps(
                sum(d.packet.payload_bytes for d in delivered if d.finish_us <= OFFER_US), OFFER_US),
            "one_way_model_latency": quantiles(latency),
            "model_queue_wait": quantiles([d.start_us - d.packet.arrival_us for d in delivered]),
            "model_delay_jitter_abs_successive": quantiles([abs(b - a) for a, b in zip(latency, latency[1:])]),
            "model_inter_delivery_gap": quantiles(gaps),
        }
        assert len(delivered) + lost[flow] == offered[flow]
    return {
        "queue_policy": policy,
        "pacing": pacing,
        "offered_trace_sha256": fingerprint(trace),
        "total_offered_packets": len(trace),
        "total_offered_payload_bytes": sum(p.payload_bytes for p in trace),
        "total_dropped_packets": len(drops),
        "total_dropped_payload_bytes": sum(p.payload_bytes for p in drops),
        "queue_peak_packets": queue.peak_packets,
        "queue_peak_bytes": queue.peak_bytes,
        "drain_tail_ms": drain_us / 1000,
        "total_goodput_mbit_s_during_offer": mbps(
            sum(d.packet.payload_bytes for d in deliveries if d.finish_us <= OFFER_US), OFFER_US),
        "total_goodput_mbit_s_including_drain": mbps(
            sum(d.packet.payload_bytes for d in deliveries), OFFER_US + drain_us),
        "per_flow": per_flow,
    }


def measure(seeds: list[int]) -> dict:
    trials = []
    for scenario in SCENARIOS:
        for seed in seeds:
            trace = make_trace(scenario, seed)
            variants = [report(trace, policy, pacing) for policy, pacing in VARIANTS]
            assert len({v["offered_trace_sha256"] for v in variants}) == 1
            trials.append({"scenario": scenario, "seed": seed, "variants": variants})
    return {
        "schema": "yokaze.net01.synthetic-fair-ab.v1",
        "scope": "deterministic one-way UDP queue model; no sockets, VPN, real packets or TCP feedback",
        "source_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "parameters": {
            "offer_us": OFFER_US, "shaper_mbit_s": SHAPER_BITS_PER_US,
            "egress_mbit_s": EGRESS_BITS_PER_US, "token_burst_packets": TOKEN_BURST_PACKETS,
            "queue_waiting_packets": MAX_QUEUE_PACKETS, "queue_waiting_bytes": MAX_QUEUE_BYTES,
            "shared_tail_drop": True, "ipv4_udp_overhead_bytes": IPV4_UDP_BYTES,
            "scenarios_bulk_rate_burst_pairs": SCENARIOS,
            "interactive_pps": 50, "interactive_payload_bytes": 128, "bulk_payload_bytes": MAX_PAYLOAD,
        },
        "tcp_goodput_mbit_s": None,
        "trials": trials,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, nargs="+", default=[643, 1019, 1777])
    parser.add_argument("--json-out", default="-")
    args = parser.parse_args()
    if len(args.seeds) > 8 or len(set(args.seeds)) != len(args.seeds) or any(
        s < 0 or s >= (1 << 32) for s in args.seeds
    ):
        parser.error("choose one to eight distinct seeds from 0 to 2^32-1")
    result = measure(args.seeds)
    raw = json.dumps(result, indent=2) + "\n"
    if args.json_out == "-":
        sys.stdout.write(raw)
    else:
        with Path(args.json_out).open("x", encoding="utf-8") as out:
            out.write(raw)
        print(f"{len(result['trials'])} paired traces, four variants each; report: {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())