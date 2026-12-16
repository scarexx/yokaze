"""NET-01 lab: numbered UDP over localhost, one bounded fixture queue and an optional TCP load.
This is not a VPN/Discord test. The real userspace queues have a separate Rust fixture.
"""
from __future__ import annotations

import argparse
import asyncio
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import math
from pathlib import Path
import platform
import socket
import struct
import sys
import time

HOST = "127.0.0.1"
QUEUE_DEPTH = 32
PROBE_PPS = 50
FRAME = struct.Struct("!4sBI")
MAGIC = b"YK01"
PROBE = 0
BULK = 1
RUN_SECONDS = 1.40
SOCKET_SETTLE_SECONDS = 0.75
STAGE_DEADLINE_SECONDS = 5
TCP_CHUNK = bytes(range(256)) * 256
TCP_CHUNKS = 38
TCP_RESULT = struct.Struct("!Q32s")
Key = tuple[int, int]


@dataclass(frozen=True)
class Profile:
    name: str
    bulk_rate: int
    burst: int = 1
    worker_delay_ms: int = 0
    tcp_background: bool = False
    gated_excess: int = 0


PROFILES = (
    Profile("steady_320", 320),
    Profile("burst_15_at_600", 600, 15),
    Profile("burst_35_at_1000", 1000, 35),
    Profile("slow_consumer_at_1000", 1000, worker_delay_ms=4),
    Profile("mixed_tcp_at_600", 600, 15, tcp_background=True),
    Profile("gated_fill_plus_15", 0, gated_excess=15),
    Profile("gated_fill_plus_35", 0, gated_excess=35),
)


def make_frame(key: Key) -> bytes:
    stream, seq = key
    length = 128 if stream == PROBE else 1200
    return FRAME.pack(MAGIC, stream, seq) + bytes([seq % 251]) * (length - FRAME.size)


def read_frame(packet: bytes, expected: dict[Key, bytes]) -> Key | None:
    if len(packet) < FRAME.size:
        return None
    magic, stream, seq = FRAME.unpack_from(packet)
    key = (stream, seq)
    return key if magic == MAGIC and expected.get(key) == packet else None


def percentile_ms(samples_ns: list[int]) -> dict:
    ordered = sorted(samples_ns)
    if not ordered:
        return {"samples": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None, "max_ms": None}
    return {
        "samples": len(ordered),
        **{f"p{p}_ms": round(ordered[math.ceil(p * len(ordered) / 100) - 1] / 1e6, 4)
           for p in (50, 95, 99)},
        "max_ms": round(ordered[-1] / 1e6, 4),
    }


def sequence_stats(arrival: list[Key], delivered: set[Key], stream: int) -> dict:
    high = -1
    seen: set[int] = set()
    reordered = 0
    duplicates = 0
    for channel, seq in arrival:
        if channel != stream:
            continue
        if seq in seen:
            duplicates += 1
            continue
        if seq < high:
            reordered += 1
        high = max(high, seq)
        seen.add(seq)
    assert len(seen) == sum(channel == stream for channel, _ in delivered)
    return {"unique": len(seen), "duplicates": duplicates, "out_of_order": reordered}


def plan(profile: Profile) -> list[tuple[float, Key]]:
    if profile.gated_excess:
        return [(0.0, (BULK, n)) for n in range(QUEUE_DEPTH + profile.gated_excess)]
    items = [(n / PROBE_PPS, (PROBE, n)) for n in range(int(RUN_SECONDS * PROBE_PPS))]
    count = int(RUN_SECONDS * profile.bulk_rate)
    items += [
        ((n // profile.burst) * profile.burst / profile.bulk_rate, (BULK, n))
        for n in range(count)
    ]
    # Both streams use separate sequence spaces. Runs repeat the same schedule.
    return sorted(items)


def udp_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, 0))
    sock.setblocking(False)
    return sock


async def stop_task(task: asyncio.Task) -> None:
    if not task.done():
        task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


async def tcp_load() -> dict:
    expected = sha256(TCP_CHUNK * TCP_CHUNKS).digest()
    total = len(TCP_CHUNK) * TCP_CHUNKS
    start = end = 0

    async def consume(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        remaining = total
        digest = sha256()
        try:
            while remaining:
                data = await reader.readexactly(min(remaining, 65536))
                digest.update(data)
                remaining -= len(data)
            writer.write(TCP_RESULT.pack(total, digest.digest()))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    accepted = asyncio.get_running_loop().create_future()

    def on_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if accepted.done():
            writer.close()
            return
        accepted.set_result((reader, writer))

    async with await asyncio.start_server(on_connect, HOST, 0) as server:
        local_addr = server.sockets[0].getsockname()
        reader, writer = await asyncio.open_connection(*local_addr)
        consumer = None
        try:
            consumer = asyncio.create_task(consume(*await accepted))
            start = time.perf_counter_ns()
            for _ in range(TCP_CHUNKS):
                writer.write(TCP_CHUNK)
                await writer.drain()
                await asyncio.sleep(0.035)
            end = time.perf_counter_ns()
            observed, digest = TCP_RESULT.unpack(await reader.readexactly(TCP_RESULT.size))
            if observed != total or digest != expected:
                raise RuntimeError("TCP background payload failed byte/digest checks")
            await consumer
        finally:
            writer.close()
            await writer.wait_closed()
            if consumer is not None:
                await stop_task(consumer)
            elif accepted.done() and not accepted.cancelled():
                _, accepted_writer = accepted.result()
                accepted_writer.close()
                await accepted_writer.wait_closed()
            else:
                accepted.cancel()
    return {"bytes_verified": total, "sha256_verified": True,
            "begin_ns": start, "end_ns": end,
            "goodput_mbit_s": round(total * 8000 / (end - start), 3)}


def stages_for(stream: int, maps: dict[str, set[Key]]) -> dict[str, int]:
    return {name: sum(key[0] == stream for key in keys) for name, keys in maps.items()}


async def run_profile(profile: Profile) -> dict:
    queue: asyncio.Queue = asyncio.Queue(QUEUE_DEPTH)
    gate = asyncio.Event()
    if not profile.gated_excess:
        gate.set()
    notice = asyncio.Event()
    expected = {key: make_frame(key) for _, key in plan(profile)}
    client = udp_socket()
    peer = udp_socket()
    client_addr = client.getsockname()
    peer_addr = peer.getsockname()
    sent: dict[Key, int] = {}
    errors: set[Key] = set()
    observed_ingress: set[Key] = set()
    admitted: set[Key] = set()
    queue_drops: set[Key] = set()
    echoed: set[Key] = set()
    echo_errors: set[Key] = set()
    delivered: dict[Key, int] = {}
    arrival: list[Key] = []
    queue_wait: dict[Key, int] = {}
    ingress_duplicates = 0
    invalid = 0
    queue_peak = 0
    loop = asyncio.get_running_loop()
    bg_task: asyncio.Task | None = None
    bg: dict | None = None
    now = time.perf_counter_ns
    cpu_start = time.process_time_ns()

    async def ingress() -> None:
        nonlocal invalid, ingress_duplicates, queue_peak
        while True:
            frame, address = await loop.sock_recvfrom(peer, 1500)
            key = read_frame(frame, expected)
            if key is None or address != client_addr:
                invalid += 1
                continue
            if key in observed_ingress:
                ingress_duplicates += 1
                continue
            # This fixture counts first admission. Kernel/socket losses are the
            # difference of measured boundaries, not inferred queue-full events.
            observed_ingress.add(key)
            try:
                queue.put_nowait((key, frame, now()))
                admitted.add(key)
                queue_peak = max(queue_peak, queue.qsize())
            except asyncio.QueueFull:
                queue_drops.add(key)
            notice.set()

    async def consume() -> None:
        await gate.wait()
        while True:
            key, frame, queued_at = await queue.get()
            queue_wait[key] = now() - queued_at
            try:
                if profile.worker_delay_ms:
                    await asyncio.sleep(profile.worker_delay_ms / 1000)
                try:
                    if await loop.sock_sendto(peer, frame, client_addr) != len(frame):
                        echo_errors.add(key)
                    else:
                        echoed.add(key)
                except OSError:
                    echo_errors.add(key)
            finally:
                queue.task_done()

    async def echo_receipt() -> None:
        nonlocal invalid
        while True:
            frame, address = await loop.sock_recvfrom(client, 1500)
            key = read_frame(frame, expected)
            if key is None or address != peer_addr:
                invalid += 1
                continue
            delivered.setdefault(key, now())
            arrival.append(key)
            notice.set()

    async def observed(predicate, timeout_s: float) -> bool:
        until = loop.time() + timeout_s
        while not predicate():
            notice.clear()
            remaining = until - loop.time()
            if remaining <= 0:
                return False
            try:
                await asyncio.wait_for(notice.wait(), remaining)
            except TimeoutError:
                return predicate()
        return True

    in_task = asyncio.create_task(ingress())
    out_task = asyncio.create_task(consume())
    echo_task = asyncio.create_task(echo_receipt())
    tasks = [in_task, out_task, echo_task]
    if profile.tcp_background:
        bg_task = asyncio.create_task(tcp_load())
        tasks.append(bg_task)

    wall_start = now()
    send_start = now()
    origin = loop.time()
    try:
        for offset, key in plan(profile):
            delay = origin + offset - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            start = now()
            try:
                if await loop.sock_sendto(client, expected[key], peer_addr) != len(expected[key]):
                    errors.add(key)
                else:
                    sent[key] = start
            except OSError:
                errors.add(key)
            if profile.gated_excess:
                if key in errors or not await observed(lambda: key in observed_ingress, 1.0):
                    raise RuntimeError("gated fixture did not confirm datagram at ingress")
        send_end = now()
        all_ingress = await observed(lambda: sent.keys() <= observed_ingress, SOCKET_SETTLE_SECONDS)
        # Freeze admission before draining; input losses remain attributed to the
        # socket/path boundary, including any after the observation window.
        await stop_task(in_task)
        gate.set()
        await asyncio.wait_for(queue.join(), STAGE_DEADLINE_SECONDS)
        all_echoes = await observed(lambda: echoed <= delivered.keys(), SOCKET_SETTLE_SECONDS)
        await stop_task(echo_task)
        if bg_task is not None:
            bg = await asyncio.wait_for(bg_task, STAGE_DEADLINE_SECONDS)
    finally:
        for task in tasks:
            task.cancel()
        try:
            await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 2)
        finally:
            client.close()
            peer.close()
    wall_end = now()

    tx = set(sent)
    rx = observed_ingress
    recv = set(delivered)
    kernel_forward = tx - rx
    kernel_return = echoed - recv
    assert rx <= tx and recv <= echoed and echoed <= admitted
    assert admitted.isdisjoint(queue_drops) and admitted | queue_drops == rx
    assert set(queue_wait) == admitted and echoed.isdisjoint(echo_errors)
    assert echoed | echo_errors == admitted and tx.isdisjoint(errors)
    assert tx | errors == expected.keys()
    missing = set(expected) - recv
    assert (errors | kernel_forward | queue_drops | echo_errors | kernel_return) == missing
    if profile.gated_excess:
        assert len(queue_drops) == profile.gated_excess and queue_peak == QUEUE_DEPTH
        assert all_ingress and all_echoes and len(recv) == QUEUE_DEPTH and not invalid

    counts = {
        "offered": set(expected), "socket_send_confirmed": tx, "ingress_unique": rx,
        "queue_accepted": admitted, "echo_send_confirmed": echoed, "received_unique": recv,
        "send_errors": errors, "forward_boundary_unexplained": kernel_forward,
        "queue_full": queue_drops, "echo_send_errors": echo_errors,
        "return_boundary_unexplained": kernel_return, "missing_after_drain": missing,
    }
    per_stream = {}
    send_span = max(send_end - send_start, 1)
    wall_span = max(wall_end - wall_start, 1)
    for stream, name in [(PROBE, "interactive"), (BULK, "background_udp")]:
        arrivals = sorted(delivered[key] for key in recv if key[0] == stream)
        rtts = [delivered[key] - sent[key] for key in sorted(recv) if key[0] == stream]
        per_stream[name] = {
            **stages_for(stream, counts), **sequence_stats(arrival, recv, stream),
            "target_packets_per_s": None if profile.gated_excess else (
                PROBE_PPS if stream == PROBE else profile.bulk_rate),
            "socket_submissions_per_s": round(
                sum(key[0] == stream for key in tx) * 1e9 / send_span, 2),
            "echo_payload_goodput_mbit_s_including_drain": round(
                sum(len(expected[key]) for key in recv if key[0] == stream) * 8000 / wall_span, 4),
            "rtt": percentile_ms(rtts),
            "rtt_jitter_abs_successive": percentile_ms([abs(b - a) for a, b in zip(rtts, rtts[1:])]),
            "received_gap": percentile_ms([b - a for a, b in zip(arrivals, arrivals[1:])]),
            "fixture_queue_wait": percentile_ms([wait for key, wait in queue_wait.items() if key[0] == stream]),
        }
    if bg is not None:
        probes = [stamp for key, stamp in sent.items() if key[0] == PROBE]
        bg["overlap_with_udp_send_ms"] = round(
            max(0, min(bg.pop("end_ns"), send_end) - max(bg.pop("begin_ns"), send_start)) / 1e6, 3)
        if not bg["overlap_with_udp_send_ms"] or not probes:
            raise RuntimeError("mixed TCP workload did not overlap UDP")
    return {
        "profile": asdict(profile), "fixture_queue_depth": QUEUE_DEPTH, "peak_queue_depth": queue_peak,
        "socket_receive_ended_by_deadline": {"forward": not all_ingress, "return": not all_echoes},
        "stage_counts": {key: len(values) for key, values in counts.items()},
        "per_stream": per_stream, "tcp_background": bg,
        "ingress_duplicates": ingress_duplicates, "invalid_or_unexpected_frames": invalid,
        "wall_s_including_drain": round((wall_end - wall_start) / 1e9, 6),
        "python_process_cpu_s": round((time.process_time_ns() - cpu_start) / 1e9, 6),
        "socket_submissions_per_s": round(len(tx) * 1e9 / send_span, 2),
        "echo_payload_goodput_mbit_s_including_drain": round(
            sum(len(expected[key]) for key in recv) * 8000 / (wall_end - wall_start), 4),
    }


def win_process_peak_working_set() -> int | None:
    """Lifetime peak of the Python harness, not VPN memory or a per-trial peak."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (field, ctypes.c_size_t) for field in ("peak_working", "working", "peak_paged",
            "paged", "peak_nonpaged", "nonpaged", "pagefile", "peak_pagefile")]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    fn = psapi.GetProcessMemoryInfo
    fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    fn.restype = wintypes.BOOL
    data = Counters()
    data.cb = ctypes.sizeof(data)
    return int(data.peak_working) if fn(kernel.GetCurrentProcess(), ctypes.byref(data), data.cb) else None


def steady_control_passed(result: dict) -> bool:
    return (
        result["stage_counts"]["missing_after_drain"] == 0
        and result["invalid_or_unexpected_frames"] == 0
        and result["ingress_duplicates"] == 0
        and all(metrics["duplicates"] == 0 for metrics in result["per_stream"].values())
    )


async def measure(repeats: int) -> dict:
    results = []
    for profile in PROFILES:
        for trial in range(1, repeats + 1):
            result = await asyncio.wait_for(run_profile(profile), 14)
            results.append({"trial": trial, **result})
    steady = [t for t in results if t["profile"]["name"] == "steady_320"]
    failures = [t["trial"] for t in steady if not steady_control_passed(t)]
    return {
        "schema": "yokaze.net01.socket-lab.v1",
        "source_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "pass": len(steady) == repeats and not failures,
        "steady_control": {"trials": len(steady), "failed_trials": failures},
        "scope": "fixture localhost UDP queue and separate local TCP; not VPN, AWG, WireGuard or Discord",
        "platform": platform.system(), "python": platform.python_version(),
        "timing": {"trial_repeats": repeats, "offered_duration_s": RUN_SECONDS,
                   "probe_target_pps": PROBE_PPS, "observation_window_s_per_socket": SOCKET_SETTLE_SECONDS,
                   "percentiles": "nearest rank", "jitter": "absolute difference of successive delivered RTTs ordered by sequence",
                   "queue_wait": "fixture ingress admission until dequeue; separate from RTT"},
        "python_lifetime_peak_working_set_bytes": win_process_peak_working_set(),
        "conservation_verified_all_trials": True,
        "trials": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, choices=range(1, 6), default=3)
    parser.add_argument("--json-out", default="-", help="write new file, or '-' for stdout")
    args = parser.parse_args(argv)
    measurement = asyncio.run(measure(args.repeats))
    report = json.dumps(measurement, indent=2) + "\n"
    if args.json_out == "-":
        sys.stdout.write(report)
    else:
        dest = Path(args.json_out)
        with dest.open("x", encoding="utf-8") as out:
            out.write(report)
        status = "passed" if measurement["pass"] else "failed"
        print(f"{len(PROFILES) * args.repeats} trials; steady control {status}; report: {dest}")
    return 0 if measurement["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())