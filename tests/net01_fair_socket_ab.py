"""Real localhost UDP peer A/B for NET-01: FIFO vs fair; same burst-credit shaper.

A separate peer process owns the queue. Nothing opens or changes a VPN, native
driver, interface, route, policy, or external address.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import queue as thread_queue
import socket
import struct
import subprocess
import sys
import threading
import time

import net01_fair_ab as model
import net01_udp_lab as socket_lab

percentile_ms = socket_lab.percentile_ms

HOST = "127.0.0.1"
OFFER_US = 3_000_000
SCENARIOS = ("bursty_near_capacity", "bursty_overload")
SEEDS = (643, 1019, 1777, 509)
HEADER = struct.Struct("!4sI")
MAGIC = b"YQ01"
IO_TIMEOUT = 0.05
SETTLE_TIMEOUT = 0.5
PROCESS_TIMEOUT = 8.0


def trace_for(scenario: str, seed: int) -> list[model.Packet]:
    return [p for p in model.make_trace(scenario, seed) if p.arrival_us < OFFER_US]


def packet_bytes(packet: model.Packet) -> bytes:
    return HEADER.pack(MAGIC, packet.uid) + bytes([packet.uid % 251]) * (packet.payload_bytes - HEADER.size)


def identify(data: bytes, expected: dict[int, bytes]) -> int | None:
    if len(data) < HEADER.size:
        return None
    magic, uid = HEADER.unpack_from(data)
    return uid if magic == MAGIC and expected.get(uid) == data else None


def bound_udp() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, 0))
    sock.settimeout(IO_TIMEOUT)
    return sock


def kernel_sizes(sock: socket.socket) -> dict[str, int]:
    return {name: sock.getsockopt(socket.SOL_SOCKET, opt) for name, opt in
            (("recv", socket.SO_RCVBUF), ("send", socket.SO_SNDBUF))}


def now() -> int:
    return time.perf_counter_ns()


def us() -> int:
    return now() // 1000


def wait_until_ns(at: int) -> None:
    while (remaining := at - now()) > 0:
        time.sleep(remaining / 1e9)


def read_line(proc: subprocess.Popen, timeout: float) -> dict:
    assert proc.stdout is not None
    result: thread_queue.Queue = thread_queue.Queue(maxsize=1)

    def read() -> None:
        try:
            result.put(json.loads(proc.stdout.readline()))
        except Exception as error:
            result.put(error)

    threading.Thread(target=read, daemon=True).start()
    try:
        item = result.get(timeout=timeout)
    except thread_queue.Empty as error:
        raise TimeoutError("localhost peer did not report within its deadline") from error
    if isinstance(item, Exception):
        raise RuntimeError("invalid localhost peer response") from item
    if not isinstance(item, dict):
        raise RuntimeError("unexpected localhost peer response type")
    if "error" in item:
        raise RuntimeError(f"localhost peer: {item['error']}")
    return item


def peer_run(policy: str, scenario: str, seed: int, client_port: int) -> None:
    expected_trace = trace_for(scenario, seed)
    trace = {p.uid: p for p in expected_trace}
    frames = {uid: packet_bytes(p) for uid, p in trace.items()}
    fifo = model.Queue(policy)
    gate = model.Gate("burst_credit")
    cv = threading.Condition()
    stop_input = False
    input_done = False
    errors: list[str] = []
    accepted_at: dict[int, int] = {}
    ingress: set[int] = set()
    overflow: set[int] = set()
    echoes: set[int] = set()
    echo_errors: set[int] = set()
    queue_wait: dict[str, list[int]] = {f: [] for f in model.FLOW_NAMES}
    ingress_duplicates = 0
    invalid = 0
    dispatch_max_late_ns = 0

    with bound_udp() as sock:
        sock.connect((HOST, client_port))

        def receive() -> None:
            nonlocal input_done, ingress_duplicates, invalid
            try:
                while True:
                    with cv:
                        if stop_input:
                            return
                    try:
                        raw = sock.recv(1500)
                    except TimeoutError:
                        continue
                    at = now()
                    uid = identify(raw, frames)
                    with cv:
                        if stop_input:
                            return
                        if uid is None:
                            invalid += 1
                            continue
                        if uid in ingress:
                            ingress_duplicates += 1
                            continue
                        ingress.add(uid)
                        if fifo.offer(trace[uid]):
                            accepted_at[uid] = at
                        else:
                            overflow.add(uid)
                        cv.notify_all()
            except Exception as error:
                with cv:
                    errors.append(f"ingress {type(error).__name__}")
                    cv.notify_all()
            finally:
                with cv:
                    input_done = True
                    cv.notify_all()

        def dispatch() -> None:
            nonlocal dispatch_max_late_ns
            egress_ready = 0
            previous_due_ns: int | None = None
            try:
                while True:
                    with cv:
                        cv.wait_for(lambda: fifo or input_done or errors)
                        if errors or (input_done and not fifo):
                            return
                        at_us = us()
                        candidate = fifo.peek()
                        due = max(egress_ready, gate.ready_at(candidate, at_us))
                        if due <= at_us:
                            packet = fifo.take()
                            gate.consume(packet, at_us)
                            egress_ready = at_us + model.ceildiv(packet.wire_bytes * 8, model.EGRESS_BITS_PER_US)
                            stamp = now()
                            queue_wait[packet.flow].append(stamp - accepted_at[packet.uid])
                            if previous_due_ns is not None:
                                dispatch_max_late_ns = max(dispatch_max_late_ns, stamp - previous_due_ns)
                            previous_due_ns = None
                        else:
                            packet = None
                            previous_due_ns = due * 1000
                    if packet is None:
                        # Do not busy spin or lock ingress while the real clock
                        # waits. New arrivals can change selection at next poll.
                        wait_until_ns(due * 1000)
                        continue
                    try:
                        size = sock.send(frames[packet.uid])
                    except OSError:
                        size = 0
                    if size == len(frames[packet.uid]):
                        echoes.add(packet.uid)
                    else:
                        echo_errors.add(packet.uid)
            except Exception as error:
                with cv:
                    errors.append(f"egress {type(error).__name__}")
                    cv.notify_all()

        rx = threading.Thread(target=receive, daemon=True)
        tx = threading.Thread(target=dispatch, daemon=True)
        cpu_begin = time.process_time_ns()
        rx.start()
        tx.start()
        print(json.dumps({
            "ready_port": sock.getsockname()[1], "trace_sha256": model.fingerprint(expected_trace),
            "socket_buffer_bytes": kernel_sizes(sock),
        }), flush=True)
        instruction = json.loads(sys.stdin.readline())
        sent_count = instruction["sent_count"]
        if not isinstance(sent_count, int) or not 0 <= sent_count <= len(frames):
            raise ValueError("invalid local send count")
        with cv:
            all_ingress = cv.wait_for(lambda: len(ingress) >= sent_count or errors, SETTLE_TIMEOUT)
            stop_input = True
            cv.notify_all()
        rx.join(1)
        tx.join(3)
        if rx.is_alive() or tx.is_alive():
            raise RuntimeError("localhost peer did not drain before deadline")
        if errors:
            raise RuntimeError("; ".join(errors))
        assert set(accepted_at) | overflow == ingress
        assert set(accepted_at).isdisjoint(overflow)
        assert echoes | echo_errors == set(accepted_at)
        print(json.dumps({
            "ingress": sorted(ingress), "overflow": sorted(overflow), "echoed": sorted(echoes),
            "echo_errors": sorted(echo_errors), "ingress_duplicates": ingress_duplicates,
            "invalid": invalid, "queue_wait_ns": queue_wait,
            "queue_peak_packets": fifo.peak_packets, "queue_peak_bytes": fifo.peak_bytes,
            "pacing_max_wake_lateness_ms": round(dispatch_max_late_ns / 1e6, 4),
            "peer_python_cpu_s": round((time.process_time_ns() - cpu_begin) / 1e9, 5),
            "all_ingress_before_deadline": bool(all_ingress),
        }), flush=True)


def run_variant(trace: list[model.Packet], policy: str, scenario: str, seed: int) -> dict:
    by_id = {p.uid: p for p in trace}
    frames = {uid: packet_bytes(p) for uid, p in by_id.items()}
    sent: dict[int, int] = {}
    send_errors: set[int] = set()
    arrived: dict[int, int] = {}
    receive_order: list[int] = []
    invalid = 0
    late_ns: list[int] = []
    cv = threading.Condition()
    stop = threading.Event()
    all_echo = False
    with bound_udp() as client:
        proc = subprocess.Popen(
            [sys.executable, "-B", str(Path(__file__).resolve()), "--peer", policy,
             "--scenario", scenario, "--seed", str(seed), "--client-port", str(client.getsockname()[1])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        receiver = None
        try:
            boot = read_line(proc, PROCESS_TIMEOUT)
            if boot["trace_sha256"] != model.fingerprint(trace):
                raise RuntimeError("peer does not use the same offered trace")
            port = int(boot["ready_port"])
            if not 1 <= port <= 65535:
                raise ValueError("invalid localhost peer port")
            client.connect((HOST, port))
            client_kernel_sizes = kernel_sizes(client)

            def collect() -> None:
                nonlocal invalid
                while not stop.is_set():
                    try:
                        data = client.recv(1500)
                    except TimeoutError:
                        continue
                    except OSError:
                        return
                    at = now()
                    uid = identify(data, frames)
                    with cv:
                        if uid is None:
                            invalid += 1
                            continue
                        arrived.setdefault(uid, at)
                        receive_order.append(uid)
                        cv.notify_all()

            receiver = threading.Thread(target=collect, daemon=True)
            receiver.start()
            origin = now() + 25_000_000
            for packet in trace:
                target = origin + packet.arrival_us * 1000
                wait_until_ns(target)
                at = now()
                late_ns.append(at - target)
                try:
                    size = client.send(frames[packet.uid])
                except OSError:
                    size = 0
                if size == len(frames[packet.uid]):
                    sent[packet.uid] = at
                else:
                    send_errors.add(packet.uid)
            final_send = now()
            assert proc.stdin is not None
            proc.stdin.write(json.dumps({"sent_count": len(sent)}) + "\n")
            proc.stdin.flush()
            observed = read_line(proc, PROCESS_TIMEOUT)
            echo_ack = set(observed["echoed"])
            with cv:
                all_echo = cv.wait_for(lambda: echo_ack <= arrived.keys(), SETTLE_TIMEOUT)
            if proc.wait(timeout=2):
                raise RuntimeError("localhost peer exited unsuccessfully")
        finally:
            stop.set()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
            if receiver is not None:
                receiver.join(1)
                if receiver.is_alive():
                    raise RuntimeError("localhost receiver failed to stop")
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    stream.close()

    tx = set(sent)
    rx = set(observed["ingress"])
    overflow = set(observed["overflow"])
    recv = set(arrived)
    echo_errors = set(observed["echo_errors"])
    missing_fwd = tx - rx
    missing_return = echo_ack - recv
    assert rx <= tx and recv <= echo_ack
    assert overflow | echo_ack | echo_errors == rx
    assert len(overflow) + len(echo_ack) + len(echo_errors) == len(rx)
    expected_missing = send_errors | missing_fwd | overflow | echo_errors | missing_return
    assert len(expected_missing) == len(by_id) - len(recv)
    assert set(by_id) - recv == expected_missing

    counts = {
        "offered": set(by_id), "socket_send_confirmed": tx, "peer_received_unique": rx,
        "peer_queue_full": overflow, "peer_echo_confirmed": echo_ack, "received_unique": recv,
        "send_errors": send_errors, "forward_boundary_unexplained": missing_fwd,
        "echo_send_errors": echo_errors, "return_boundary_unexplained": missing_return,
        "missing_after_drain": expected_missing,
    }
    per_flow = {}
    seen: set[int] = set()
    highest: dict[str, int] = {}
    reordered = {flow: 0 for flow in model.FLOW_NAMES}
    offered_position = {packet.uid: index for index, packet in enumerate(trace)}
    for uid in receive_order:
        if uid not in seen:
            seen.add(uid)
            flow = by_id[uid].flow
            pos = offered_position[uid]
            newest = highest.get(flow, -1)
            if pos < newest:
                reordered[flow] += 1
            highest[flow] = max(newest, pos)
    for flow in model.FLOW_NAMES:
        ids = sorted(uid for uid in recv if by_id[uid].flow == flow)
        at = sorted(arrived[uid] for uid in ids)
        rtt = [arrived[uid] - sent[uid] for uid in ids]
        # Scope goodput to the same offered window; late arrivals remain counted
        # in loss accounting and RTT after drain, not in this numerator.
        within = sum(by_id[uid].payload_bytes for uid in ids if arrived[uid] <= origin + OFFER_US * 1000)
        per_flow[flow] = {
            **{name: sum(by_id[uid].flow == flow for uid in keys) for name, keys in counts.items()},
            "socket_receive_reordered": reordered[flow],
            "rtt": percentile_ms(rtt),
            "rtt_jitter_abs_successive": percentile_ms([abs(a - b) for a, b in zip(rtt, rtt[1:])]),
            "receive_gap": percentile_ms([b - a for a, b in zip(at, at[1:])]),
            "peer_queue_wait": percentile_ms(observed["queue_wait_ns"][flow]),
            "payload_bytes_received_during_offer": within,
            "goodput_mbit_s_during_offer": round(within * 8 / OFFER_US, 4),
        }
    return {
        "policy": policy, "offered_trace_sha256": boot["trace_sha256"],
        "actual_send_span_ms": round((final_send - origin) / 1e6, 4),
        "send_lateness": percentile_ms(late_ns),
        "stage_counts": {name: len(keys) for name, keys in counts.items()},
        "total_goodput_mbit_s_during_offer": round(
            sum(p["payload_bytes_received_during_offer"] for p in per_flow.values()) * 8 / OFFER_US, 4),
        "kernel_socket_buffer_bytes": {"client": client_kernel_sizes, "peer": boot["socket_buffer_bytes"]},
        "total_echo_duplicates": len(receive_order) - len(recv),
        "peer_ingress_duplicates": observed["ingress_duplicates"],
        "invalid_or_unexpected": invalid + observed["invalid"],
        "peer_queue_peak_packets": observed["queue_peak_packets"],
        "peer_queue_peak_bytes": observed["queue_peak_bytes"],
        "peer_max_wake_lateness_ms": observed["pacing_max_wake_lateness_ms"],
        "peer_python_cpu_s": observed["peer_python_cpu_s"],
        "forward_observed_before_deadline": observed["all_ingress_before_deadline"],
        "returns_observed_before_deadline": bool(all_echo),
        "per_flow": per_flow,
    }


def experiment(pairs: int) -> dict:
    trials = []
    for scenario in SCENARIOS:
        for number, seed in enumerate(SEEDS[:pairs], start=1):
            trace = trace_for(scenario, seed)
            order = ("fifo", "fair") if number % 2 else ("fair", "fifo")
            variants = [run_variant(trace, policy, scenario, seed) for policy in order]
            assert variants[0]["offered_trace_sha256"] == variants[1]["offered_trace_sha256"]
            assert variants[0]["kernel_socket_buffer_bytes"] == variants[1]["kernel_socket_buffer_bytes"]
            trials.append({"scenario": scenario, "pair": number, "seed": seed, "order": order, "variants": variants})
    integrity_ok = all(
        trial["invalid_or_unexpected"] == trial["total_echo_duplicates"]
        == trial["peer_ingress_duplicates"] == trial["stage_counts"]["send_errors"]
        == trial["stage_counts"]["echo_send_errors"] == 0
        for pair in trials for trial in pair["variants"]
    )
    return {
        "schema": "yokaze.net01.loopback-fair-ab.v1",
        "integrity_ok": integrity_ok,
        "platform": platform.system(),
        "python": platform.python_version(),
        "shared_model_sha256": sha256(Path(model.__file__).read_bytes()).hexdigest(),
        "percentile_helper_sha256": sha256(Path(socket_lab.__file__).read_bytes()).hexdigest(),
        "source_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "scope": "real localhost UDP, independent peer processes, fixture shaper; no VPN/TUN/remote/TCP",
        "rate_mbit_s": model.SHAPER_BITS_PER_US, "egress_cap_mbit_s": model.EGRESS_BITS_PER_US,
        "token_burst_packets": model.TOKEN_BURST_PACKETS, "queue_packets": model.MAX_QUEUE_PACKETS,
        "queue_bytes": model.MAX_QUEUE_BYTES, "offer_us": OFFER_US, "paired_trials": trials,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pairs", type=int, choices=(2, 4), default=4)
    parser.add_argument("--json-out", default="-")
    parser.add_argument("--peer", choices=("fifo", "fair"), help=argparse.SUPPRESS)
    parser.add_argument("--scenario", choices=SCENARIOS, help=argparse.SUPPRESS)
    parser.add_argument("--seed", type=int, choices=SEEDS, help=argparse.SUPPRESS)
    parser.add_argument("--client-port", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.peer:
        if not args.scenario or args.seed is None or not 1 <= (args.client_port or 0) <= 65535:
            parser.error("invalid internal loopback peer args")
        try:
            peer_run(args.peer, args.scenario, args.seed, args.client_port)
        except Exception as error:
            print(json.dumps({"error": str(error)}), flush=True)
            return 1
        return 0
    data = experiment(args.pairs)
    if args.json_out == "-":
        print(json.dumps(data, indent=2))
    else:
        with Path(args.json_out).open("x", encoding="utf-8") as file:
            json.dump(data, file, indent=2)
            file.write("\n")
        print(f"{len(data['paired_trials'])} AB/BA pairs on localhost; {args.json_out}")
    return 0 if data["integrity_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())