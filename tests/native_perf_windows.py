"""Repeated loopback benchmarks with fixed workloads and rotated client order."""

import argparse
import asyncio
from contextlib import AsyncExitStack, suppress
from hashlib import sha256
import json
from pathlib import Path
import platform
import random
import re
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import httpx
import psutil

from benchmark_windows import idle, run
from soak_windows import SIZES, echo_tcp, https_request, open_tcp, pattern, percentiles, resources
from vless_interop_windows import HOST, command


CLIENTS = ("direct", "xray", "mihomo", "yokaze", "yokaze-2", "yokaze-4")
PROTOCOLS = ("HTTP/1.1", "HTTP/2")
BULK = 8 * 1024 * 1024
CHUNK = bytes(range(256)) * 256


def echo_command(peer_port, destination_port, user, directory):
    config = directory / "echo.local.json"
    config.write_text(json.dumps({"listen_port": peer_port, "destination_port": destination_port,
                                  "fixture_uuid": user}), encoding="utf-8")
    return [sys.executable, "-B", Path(__file__).with_name("perf_echo_peer.py"), config]


def port_budget():
    output = subprocess.run(["netsh.exe", "int", "ipv4", "show", "dynamicport", "tcp"],
                            capture_output=True, check=True, timeout=10).stdout
    limits = re.findall(rb":\s*(\d+)\s*$", output, re.MULTILINE)
    if len(limits) != 2:
        raise ValueError("could not read the IPv4 ephemeral TCP allocation")
    start, count = map(int, limits)
    active = {conn.laddr.port for conn in psutil.net_connections(kind="tcp4")
              if conn.laddr and start <= conn.laddr.port < start + count}
    return start, count, len(active)


def wait_for_port_budget(additional, seconds):
    deadline = time.monotonic() + seconds
    while True:
        start, capacity, occupied = port_budget()
        if occupied + additional <= int(capacity * 0.75):
            return {"start": start, "capacity": capacity, "occupied": occupied, "estimated_new": additional}
        if time.monotonic() >= deadline:
            return None
        time.sleep(2)


def orders(clients, repeat, seed):
    first = list(clients)
    random.Random(seed).shuffle(first)
    for index in range(repeat):
        pivot = index % len(first)
        yield first[pivot:] + first[:pivot]


def snapshot(pid):
    if not pid:
        return None
    process = psutil.Process(pid)
    with process.oneshot():
        cpu = process.cpu_times()
        switches = process.num_ctx_switches()
        io = process.io_counters()
        return {"at": time.monotonic(), "cpu_s": cpu.user + cpu.system,
                "context_switches": switches.voluntary + switches.involuntary,
                "io_operations": io.read_count + io.write_count,
                "threads": {item.id: item.user_time + item.system_time for item in process.threads()},
                "rss_bytes": process.memory_info().rss}


def profile(before, after):
    if before is None or after is None:
        return None
    duration = after["at"] - before["at"]
    cpu = after["cpu_s"] - before["cpu_s"]
    thread_times = sorted((value - before["threads"].get(tid, 0) for tid, value in after["threads"].items()), reverse=True)
    return {"window_s": round(duration, 3), "cpu_s": round(cpu, 4), "cpu_pct_of_one_core": round(100 * cpu / duration, 3),
            "context_switch_delta": after["context_switches"] - before["context_switches"],
            "process_io_delta": after["io_operations"] - before["io_operations"],
            "thread_cpu_s_descending": [round(value, 4) for value in thread_times],
            "rss_delta_bytes": after["rss_bytes"] - before["rss_bytes"]}


async def close_channels(channels):
    for _, writer in channels:
        writer.close()

    async def close(writer):
        with suppress(OSError):
            await writer.wait_closed()

    for position in range(0, len(channels), 128):
        await asyncio.gather(*(close(writer) for _, writer in channels[position:position + 128]))


async def bulk_echo(channel):
    reader, writer = channel

    async def write():
        for _ in range(BULK // len(CHUNK)):
            writer.write(CHUNK)
            await writer.drain()

    async def read():
        observed = sha256()
        remaining = BULK
        while remaining:
            data = await reader.read(min(remaining, len(CHUNK)))
            if not data:
                raise ConnectionError("TCP bulk echo ended early")
            observed.update(data)
            remaining -= len(data)
        if observed.digest() != sha256(CHUNK * (BULK // len(CHUNK))).digest():
            raise ValueError("TCP bulk echo differs from the payload")

    start = time.monotonic()
    async with asyncio.TaskGroup() as group:
        group.create_task(read())
        group.create_task(write())
    return BULK * 8 / (time.monotonic() - start) / 1e6


async def held_work(options, proxy, pid, connection_counts):
    peer = (HOST, options.tcp_port)
    timeout = options.timeout
    channels, connect_times = [], []
    idle_rss = await asyncio.to_thread(lambda: psutil.Process(pid).memory_info().rss) if pid else None
    report = {}
    local_ports = None
    if options.scale_only:
        start, available, occupied = await asyncio.to_thread(port_budget)
        # One ephemeral socket per proxied flow. Keep ample headroom for the
        # existing VPN and other applications even if every flow opens at once.
        if start - 1024 < max(connection_counts) or occupied + max(connection_counts) > int(available * 0.75):
            raise RuntimeError("insufficient ephemeral port headroom for this ramp")
        local_ports = iter(range(start - 1, 1023, -1))

    async def establish():
        begin = time.monotonic()
        for _ in range(32):
            source = (HOST, next(local_ports)) if local_ports is not None else None
            try:
                channel = await asyncio.wait_for(open_tcp(peer, proxy, source), timeout)
                break
            except OSError as error:
                if local_ports is None or getattr(error, "winerror", None) not in (10013, 10048):
                    raise
        else:
            raise ConnectionError("could not bind a free loopback client port")
        channels.append(channel)
        await asyncio.wait_for(echo_tcp(channel, b"yokaze!!"), timeout)
        connect_times.append((time.monotonic() - begin) * 1000)

    async def check(channel):
        return await asyncio.wait_for(echo_tcp(channel, b"stillup!"), timeout)

    try:
        reached = 0
        for target in connection_counts:
            start = time.monotonic()
            while reached < target:
                step = min(64, target - reached)
                attempts = await asyncio.gather(*(establish() for _ in range(step)), return_exceptions=True)
                errors = [type(result).__name__ for result in attempts if isinstance(result, BaseException)]
                if errors:
                    report[str(target)] = {"pass": False, "connected": len(connect_times), "error_types": sorted(set(errors))}
                    return report
                reached += step
            measured = await asyncio.to_thread(resources, psutil.Process(pid)) if pid else None
            bulk = await asyncio.wait_for(bulk_echo(channels[0]), timeout)
            failures = 0
            for position in range(0, len(channels), 128):
                batch = await asyncio.gather(*(check(item) for item in channels[position:position + 128]), return_exceptions=True)
                failures += sum(isinstance(item, BaseException) for item in batch)
            report[str(target)] = {"pass": failures == 0, "connected": len(channels), "failed_held_checks": failures,
                                   "elapsed_s": round(time.monotonic() - start, 3),
                                   "connect_and_first_echo_ms": percentiles(connect_times), "tcp_echo_mbps_one_direction": round(bulk, 3),
                                   "resources": measured, "rss_bytes_per_held_flow":
                                   round((measured["rss_bytes"] - idle_rss) / target, 1) if measured else None}
    finally:
        await close_channels(channels)
    return report


async def web_work(options, proxy, pid, expected):
    result = {version: {str(size): [] for size in SIZES} for version in PROTOCOLS}
    ctx = ssl.create_default_context(cafile=options.ca)
    root = f"https://{HOST}:{options.https_port}"
    async with AsyncExitStack() as stack:
        clients = {version: await stack.enter_async_context(httpx.AsyncClient(
            http2=version == "HTTP/2", proxy=proxy, verify=ctx, trust_env=False,
            timeout=httpx.Timeout(options.timeout))) for version in PROTOCOLS}

        async def batch(store):
            async def download(version, size):
                row = await asyncio.wait_for(https_request(clients[version], root, size, expected[size], version), options.timeout)
                if store:
                    row["mbps"] = round(size * 8 / row["last_byte_ms"] / 1000, 3)
                    result[version][str(size)].append(row)

            requests = [(version, size) for version in PROTOCOLS for size in SIZES]
            if options.serial:
                for version, size in requests:
                    await download(version, size)
            else:
                await asyncio.gather(*(download(version, size) for version, size in requests))

        for _ in range(options.warmup):
            await batch(False)
        before = await asyncio.to_thread(snapshot, pid)
        for batch_index in range(options.batches):
            if batch_index:
                await asyncio.sleep(options.spacing)
            await batch(True)
        after = await asyncio.to_thread(snapshot, pid)
    summary = {version: {size: {name: percentiles([row[name] for row in rows])
                               for name in ("mbps", "ttfb_ms", "last_byte_ms")}
                         for size, rows in sizes.items()} for version, sizes in result.items()}
    return {"counts": {version: {size: len(rows) for size, rows in sizes.items()} for version, sizes in result.items()},
            "summary": summary, "profile": profile(before, after)}


async def udp_work(port, timeout):
    samples, received = [], 0
    count, width, body = 512, 16, CHUNK[:1192]
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.setblocking(False)
        await loop.sock_connect(stream, (HOST, port))
        start = time.monotonic()
        for offset in range(0, count, width):
            pending = {}
            for sequence in range(offset, offset + width):
                pending[sequence] = time.monotonic()
                await asyncio.wait_for(loop.sock_sendall(stream, sequence.to_bytes(8, "big") + body), timeout)
            try:
                async with asyncio.timeout(min(0.5, timeout)):
                    while pending:
                        payload = await loop.sock_recv(stream, 2048)
                        if payload[8:] != body:
                            raise ValueError("unexpected UDP echo payload")
                        began = pending.pop(int.from_bytes(payload[:8], "big"), None)
                        if began is not None:
                            received += 1
                            samples.append((time.monotonic() - began) * 1000)
            except TimeoutError:
                pass
        elapsed = time.monotonic() - start
    return {"sent": count, "received": received, "loss": count - received, "rtt_ms": percentiles(samples),
            "payload_bytes": len(body) + 8, "window": width,
            "received_payload_mbps": round(received * (len(body) + 8) * 8 / elapsed / 1e6, 3)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", type=Path, required=True)
    parser.add_argument("--mihomo", type=Path)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--cases", nargs="+", choices=CLIENTS, default=list(CLIENTS))
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--seed", type=int, default=4261)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--batches", type=int, default=5)
    parser.add_argument("--spacing", type=float, default=0.1)
    parser.add_argument("--serial", action="store_true", help="download all six objects sequentially")
    parser.add_argument("--connections", type=int, nargs="*", default=(), help="optional escalating held TCP counts")
    parser.add_argument("--scale-only", action="store_true", help="use a synthetic VLESS peer for large loopback TCP ramps")
    parser.add_argument("--https-port", type=int, default=18443)
    parser.add_argument("--tcp-port", type=int, default=18444)
    parser.add_argument("--udp-port", type=int, default=18445)
    parser.add_argument("--timeout", type=float, default=15)
    parser.add_argument("--port-cooldown", type=float, default=180,
                        help="maximum seconds to wait for spare ephemeral ports before each case")
    parser.add_argument("--report", type=Path, required=True)
    options = parser.parse_args()
    if "mihomo" in options.cases and not options.mihomo:
        parser.error("--mihomo is required when measuring Mihomo")
    if not 1 <= options.repeat <= 20 or not 1 <= options.batches <= 40 or not 1 <= options.warmup <= 10:
        parser.error("repeat, warmup or batches are out of range")
    if not 0 <= options.spacing <= 60 or not 1 <= options.timeout <= 60:
        parser.error("spacing or timeout is out of range")
    if not 0 <= options.port_cooldown <= 300:
        parser.error("port cooldown is out of range")
    if list(options.connections) != sorted(set(options.connections)) or any(not 1 <= count <= 10000 for count in options.connections):
        parser.error("connection counts must increase and stay between 1 and 10,000")
    if options.scale_only and (not options.connections or "direct" in options.cases):
        parser.error("--scale-only requires held connection counts and proxy cases")
    if not options.scale_only and any(count > 1000 for count in options.connections):
        parser.error("ramps above 1,000 use --scale-only to preserve ephemeral port headroom")
    expected = {size: sha256(pattern(size)).digest() for size in SIZES}

    def measure(label, address, pid):
        proxy = f"http://{address}" if address else None
        connections = max(options.connections, default=0)
        multiplier = 1 if options.scale_only or not proxy else 3
        reservation = connections * multiplier + (0 if options.scale_only else 128)
        admission = wait_for_port_budget(reservation, options.port_cooldown)
        if admission is None:
            return {"pass": False, "failure_type": "EphemeralPortHeadroom"}
        result = {"pass": False, "idle": idle(pid) if pid else None, "port_admission": admission}

        async def workload():
            if not options.scale_only:
                result["https"] = await web_work(options, proxy, pid, expected)
            if options.connections:
                result["tcp"] = await held_work(options, proxy, pid, options.connections)
            if label == "direct" and options.connections:
                result["native_udp"] = await udp_work(options.udp_port, options.timeout)
            return all(track["pass"] for track in result.get("tcp", {}).values()) and result.get("native_udp", {}).get("loss", 0) == 0

        try:
            result["pass"] = asyncio.run(workload())
        except Exception as error:
            result["failure_type"] = type(error).__name__
        return result

    rounds = []
    for selection in orders(options.cases, options.repeat, options.seed):
        options.cases = selection
        with TemporaryDirectory(prefix="yokaze-native-perf-") as temporary:
            rounds.append({"order": selection, "clients": run(options, Path(temporary), measure,
                                                               echo_command if options.scale_only else None)})
    scope = "synthetic_loopback_vless_echo" if options.scale_only else "controlled_loopback_vless_raw_http_connect"
    report = {"schema": 1, "scope": scope, "platform": platform.system(),
              "logical_cpus": psutil.cpu_count(), "warmup": options.warmup, "batches": options.batches,
              "batch_spacing_s": options.spacing, "parallel_batch": not options.serial, "held_connections": options.connections,
              "seed": options.seed, "xray": command([options.xray, "version"]).splitlines()[0],
              "mihomo": command([options.mihomo, "-v"]).splitlines()[0] if options.mihomo else None,
              "rounds": rounds}
    options.report.parent.mkdir(parents=True, exist_ok=True)
    options.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if all(case["pass"] for group in rounds for case in group["clients"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
