"""Layer 3 production datapath benchmark suite for Yokaze vs reference cores.

Runs isolated loopback benchmarks (127.0.0.1:0 + ephemeral foreground named pipes)
without mutating Windows routes, DNS, WinINet proxy settings, or WFP filters.
Every transferred byte is verified by exact length and SHA-256 digest.
"""

from __future__ import annotations

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import platform
import queue
import re
import shutil
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
from uuid import UUID, uuid4

# The isolated socket lab does not need psutil, profiles, executable discovery
# or a foreground service. Dispatch before loading the full benchmark.
if __name__ == "__main__" and sys.argv[1:2] == ["--net01"]:
    from net01_udp_lab import main as net01_main

    raise SystemExit(net01_main(sys.argv[2:]))

if __name__ == "__main__" and sys.argv[1:2] == ["--net01-socket-ab"]:
    from net01_fair_socket_ab import main as net01_ab_main

    raise SystemExit(net01_ab_main(sys.argv[2:]))

import psutil


HOST = "127.0.0.1"
CHUNK_SIZE = 65536
BASE_BLOCK = bytes((idx * 31 + idx // 251) % 251 for idx in range(CHUNK_SIZE))

PROCESS_OPTIONS = dict(
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
)

WORKLOAD_MODES = {
    "quick": {
        "single_bytes": 32 * 1024 * 1024,
        "single_rounds": 3,
        "multi_16_each_bytes": 4 * 1024 * 1024,
        "multi_64_each_bytes": 2 * 1024 * 1024,
        "latency_connects": 200,
        "rate_connects": 240,
        "rate_concurrency": 24,
        "udp_packets": 256,
    },
    "full": {
        "single_bytes": 128 * 1024 * 1024,
        "single_rounds": 5,
        "multi_16_each_bytes": 16 * 1024 * 1024,
        "multi_64_each_bytes": 8 * 1024 * 1024,
        "latency_connects": 300,
        "rate_connects": 600,
        "rate_concurrency": 32,
        "udp_packets": 1024,
    },
}


class IntegrityError(RuntimeError):
    """Raised when a response has unexpected length, HTTP status, or SHA-256."""


def stream_block(seed: int, block_index: int, length: int = CHUNK_SIZE) -> bytes:
    """Deterministic position-tagged block so truncation or reordering always alters SHA-256."""
    tag = struct.pack(">QQ", seed & 0xFFFFFFFFFFFFFFFF, block_index & 0xFFFFFFFFFFFFFFFF)
    if length <= 16:
        return tag[:length]
    return tag + BASE_BLOCK[16:length]


def expected_stream_sha256(total_bytes: int, seed: int) -> bytes:
    digest = sha256()
    remaining = total_bytes
    block_index = 0
    while remaining > 0:
        take = min(CHUNK_SIZE, remaining)
        digest.update(stream_block(seed, block_index, take))
        remaining -= take
        block_index += 1
    return digest.digest()


def percentiles(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    ordered = sorted(values)
    return {
        f"p{p}": round(ordered[max(0, math.ceil(p * len(ordered) / 100) - 1)], 3)
        for p in (50, 95, 99)
    }


def unused_port() -> int:
    with socket.create_server((HOST, 0)) as listener:
        return listener.getsockname()[1]


def ready_line(process: subprocess.Popen[str], timeout: float = 15.0) -> str:
    lines: queue.Queue[str | BaseException] = queue.Queue(maxsize=1)

    def reader() -> None:
        try:
            assert process.stdout is not None
            lines.put(process.stdout.readline().strip())
        except BaseException as exc:  # pragma: no cover - defensive pipe guard
            lines.put(exc)

    threading.Thread(target=reader, daemon=True).start()
    item = lines.get(timeout=timeout)
    if isinstance(item, BaseException):
        raise item
    return item


def stop_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


@contextmanager
def managed_process(args: list[str | Path]):
    str_args = [str(item) for item in args]
    with subprocess.Popen(str_args, **PROCESS_OPTIONS) as child:
        try:
            yield child
        finally:
            stop_process(child)


def wait_for_port(process: subprocess.Popen[str], port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(f"process exited early ({process.returncode}): {stdout} {stderr}")
        try:
            with socket.create_connection((HOST, port), timeout=0.25):
                return
        except (ConnectionError, TimeoutError, OSError):
            time.sleep(0.05)
    raise TimeoutError(f"listener on {HOST}:{port} did not become ready within {timeout}s")


def port_budget() -> tuple[int, int, int]:
    output = subprocess.run(
        ["netsh.exe", "int", "ipv4", "show", "dynamicport", "tcp"],
        capture_output=True,
        check=True,
        timeout=10,
    ).stdout
    limits = re.findall(rb":\s*(\d+)\s*$", output, re.MULTILINE)
    if len(limits) != 2:
        raise ValueError("could not parse IPv4 dynamic TCP port range")
    start, count = map(int, limits)
    active = {
        conn.laddr.port
        for conn in psutil.net_connections(kind="tcp4")
        if conn.laddr and start <= conn.laddr.port < start + count
    }
    return start, count, len(active)


def ensure_port_headroom(required_ports: int, timeout: float = 45.0) -> dict[str, int]:
    deadline = time.monotonic() + timeout
    while True:
        start, capacity, occupied = port_budget()
        if occupied + required_ports <= int(capacity * 0.80):
            return {
                "range_start": start,
                "capacity": capacity,
                "occupied": occupied,
                "reserved_estimate": required_ports,
            }
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"insufficient ephemeral TCP port headroom: occupied={occupied}, "
                f"required={required_ports}, capacity={capacity}"
            )
        time.sleep(1.0)


def configure_fast_socket(sock: socket.socket) -> None:
    with suppress(OSError):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with suppress(OSError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 524288)
    with suppress(OSError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 524288)


# ---------------------------------------------------------------------------
# Subprocess 1: High-speed Multi-threaded TCP + UDP Reference Origin Server
# ---------------------------------------------------------------------------


def _handle_origin_tcp_client(conn: socket.socket) -> None:
    try:
        configure_fast_socket(conn)
        conn.settimeout(30.0)
        buf = bytearray()
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
                if len(buf) > 32768:
                    return
            header_end = buf.index(b"\r\n\r\n") + 4
            head_bytes = bytes(buf[:header_end])
            del buf[:header_end]

            first_line = head_bytes.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = first_line.split(" ")
            if len(parts) < 2:
                return
            method, path = parts[0], parts[1]
            keep_alive = b"connection: close" not in head_bytes.lower()

            if method == "GET" and path.startswith("/ping/"):
                nonce = path.removeprefix("/ping/").encode("ascii")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    + f"Content-Length: {len(nonce)}\r\n".encode("ascii")
                    + (b"Connection: keep-alive\r\n\r\n" if keep_alive else b"Connection: close\r\n\r\n")
                    + nonce
                )
                conn.sendall(resp)
            elif method == "GET" and (path.startswith("/stream/") or path.startswith("/truncated/")):
                truncated = path.startswith("/truncated/")
                segs = path.strip("/").split("/")
                if len(segs) != 3:
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    return
                total_bytes = int(segs[1])
                seed = int(segs[2])
                header = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/octet-stream\r\n"
                    b"Cache-Control: no-store\r\n"
                    + f"Content-Length: {total_bytes}\r\n".encode("ascii")
                    + (
                        b"Connection: close\r\n\r\n"
                        if truncated or not keep_alive
                        else b"Connection: keep-alive\r\n\r\n"
                    )
                )
                conn.sendall(header)
                emit_bytes = max(0, total_bytes - 4096) if truncated else total_bytes
                remaining = emit_bytes
                block_index = 0
                batch = bytearray()
                while remaining > 0:
                    take = min(CHUNK_SIZE, remaining)
                    batch.extend(stream_block(seed, block_index, take))
                    remaining -= take
                    block_index += 1
                    if len(batch) >= 262144 or remaining == 0:
                        conn.sendall(batch)
                        batch.clear()
                if truncated:
                    return
            else:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return

            if not keep_alive:
                return
    except (OSError, ValueError):
        pass
    finally:
        with suppress(OSError):
            conn.close()


def run_origin_worker() -> int:
    tcp_listener = socket.create_server((HOST, 0), backlog=512)
    tcp_port = tcp_listener.getsockname()[1]
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind((HOST, 0))
    udp_port = udp_sock.getsockname()[1]

    def udp_loop() -> None:
        while True:
            try:
                data, addr = udp_sock.recvfrom(65535)
                udp_sock.sendto(data, addr)
            except OSError:
                break

    threading.Thread(target=udp_loop, daemon=True).start()
    print(json.dumps({"tcp_port": tcp_port, "udp_port": udp_port}), flush=True)

    pool = ThreadPoolExecutor(max_workers=160, thread_name_prefix="origin-tcp")
    try:
        while True:
            client, _ = tcp_listener.accept()
            pool.submit(_handle_origin_tcp_client, client)
    except KeyboardInterrupt:
        return 0
    finally:
        with suppress(OSError):
            tcp_listener.close()
        with suppress(OSError):
            udp_sock.close()
        pool.shutdown(wait=False)
    return 0


# ---------------------------------------------------------------------------
# Subprocess 2: High-speed Multi-threaded Local VLESS RAW Reference Peer
# ---------------------------------------------------------------------------


def _read_exact(sock: socket.socket, length: int, scratch: bytearray) -> bytes:
    while len(scratch) < length:
        chunk = sock.recv(max(4096, length - len(scratch)))
        if not chunk:
            raise EOFError("unexpected EOF during VLESS header read")
        scratch.extend(chunk)
    out = bytes(scratch[:length])
    del scratch[:length]
    return out


def _pump_half(src: socket.socket, dst: socket.socket) -> None:
    buf = bytearray(262144)
    view = memoryview(buf)
    try:
        while True:
            n = src.recv_into(view)
            if n <= 0:
                break
            dst.sendall(view[:n])
    except OSError:
        pass
    finally:
        with suppress(OSError):
            dst.shutdown(socket.SHUT_WR)


def _handle_vless_peer_client(
    client_sock: socket.socket,
    expected_uuid: bytes,
    allowed_origin_port: int,
) -> None:
    upstream_sock: socket.socket | None = None
    try:
        configure_fast_socket(client_sock)
        client_sock.settimeout(15.0)
        scratch = bytearray()
        fixed = _read_exact(client_sock, 18, scratch)
        if fixed[0] != 0x00 or fixed[1:17] != expected_uuid:
            return
        addons_len = fixed[17]
        if addons_len:
            _read_exact(client_sock, addons_len, scratch)
        cmd_port_atyp = _read_exact(client_sock, 4, scratch)
        command = cmd_port_atyp[0]
        dst_port = int.from_bytes(cmd_port_atyp[1:3], "big")
        atyp = cmd_port_atyp[3]
        if atyp == 0x01:
            dst_host = socket.inet_ntoa(_read_exact(client_sock, 4, scratch))
        elif atyp == 0x02:
            dlen = _read_exact(client_sock, 1, scratch)[0]
            dst_host = _read_exact(client_sock, dlen, scratch).decode("ascii", errors="strict")
        elif atyp == 0x03:
            dst_host = socket.inet_ntop(socket.AF_INET6, _read_exact(client_sock, 16, scratch))
        else:
            return

        # Strict loopback fixture destination allowlist (never an open proxy).
        if command != 0x01 or dst_host not in (HOST, "localhost") or dst_port != allowed_origin_port:
            return

        upstream_sock = socket.create_connection((HOST, allowed_origin_port), timeout=10.0)
        configure_fast_socket(upstream_sock)
        client_sock.settimeout(60.0)
        upstream_sock.settimeout(60.0)

        if scratch:
            upstream_sock.sendall(scratch)
            scratch.clear()

        client_sock.sendall(b"\x00\x00")

        uplink = threading.Thread(target=_pump_half, args=(client_sock, upstream_sock), daemon=True)
        uplink.start()
        _pump_half(upstream_sock, client_sock)
        uplink.join(timeout=5.0)
    except (OSError, EOFError, UnicodeDecodeError):
        pass
    finally:
        if upstream_sock is not None:
            with suppress(OSError):
                upstream_sock.close()
        with suppress(OSError):
            client_sock.close()


def run_vless_peer_worker(config_path: Path) -> int:
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    expected_uuid = UUID(cfg["uuid"]).bytes
    allowed_origin_port = int(cfg["allowed_origin_port"])

    listener = socket.create_server((HOST, 0), backlog=512)
    listen_port = listener.getsockname()[1]
    print(json.dumps({"vless_port": listen_port}), flush=True)

    pool = ThreadPoolExecutor(max_workers=220, thread_name_prefix="vless-peer")
    try:
        while True:
            client, _ = listener.accept()
            pool.submit(_handle_vless_peer_client, client, expected_uuid, allowed_origin_port)
    except KeyboardInterrupt:
        return 0
    finally:
        with suppress(OSError):
            listener.close()
        pool.shutdown(wait=False)
    return 0


# ---------------------------------------------------------------------------
# Async Benchmark Workloads & Telemetry
# ---------------------------------------------------------------------------


class ProcessTelemetrySampler:
    """Samples Working Set RAM and tracks exact CPU seconds + OS peak working set."""

    def __init__(self, pid: int, interval_s: float = 0.05) -> None:
        self.process = psutil.Process(pid)
        self.interval_s = interval_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples_wset: list[int] = []
        self.os_peak_wset: int = 0
        self.idle_wset_bytes: int = 0

    def capture_idle(self) -> None:
        time.sleep(0.15)
        info = self.process.memory_info()
        self.idle_wset_bytes = info.rss
        self.samples_wset.append(info.rss)
        self.os_peak_wset = max(self.os_peak_wset, getattr(info, "peak_wset", info.rss))

    def cpu_seconds(self) -> float:
        times = self.process.cpu_times()
        return float(times.user + times.system)

    def start(self) -> None:
        self.capture_idle()

        def loop() -> None:
            while not self._stop.wait(self.interval_s):
                try:
                    info = self.process.memory_info()
                    self.samples_wset.append(info.rss)
                    self.os_peak_wset = max(self.os_peak_wset, getattr(info, "peak_wset", info.rss))
                except psutil.Error:
                    break

        self._thread = threading.Thread(target=loop, daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, float]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        with suppress(psutil.Error):
            info = self.process.memory_info()
            self.samples_wset.append(info.rss)
            self.os_peak_wset = max(self.os_peak_wset, getattr(info, "peak_wset", info.rss))
        sampled_peak = max(self.samples_wset, default=self.idle_wset_bytes)
        effective_peak = max(sampled_peak, self.os_peak_wset)
        return {
            "idle_working_set_mib": round(self.idle_wset_bytes / (1024 * 1024), 2),
            "sampled_peak_working_set_mib": round(sampled_peak / (1024 * 1024), 2),
            "peak_working_set_mib": round(effective_peak / (1024 * 1024), 2),
            "samples_collected": len(self.samples_wset),
        }


async def open_proxied_tcp(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(proxy_host, proxy_port, limit=524288)
    sock = writer.get_extra_info("socket")
    if sock is not None:
        configure_fast_socket(sock)
    authority = f"{target_host}:{target_port}"
    try:
        writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
        await writer.drain()
        reply = await reader.readuntil(b"\r\n\r\n")
        status_tokens = reply.split(b"\r\n", 1)[0].split(b" ", 2)
        if len(status_tokens) < 2 or status_tokens[1] != b"200":
            raise ConnectionError(f"HTTP CONNECT failed: {reply!r}")
        return reader, writer
    except BaseException:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()
        raise


async def close_stream(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with suppress(OSError):
        await writer.wait_closed()


async def download_and_verify_stream(
    proxy_host: str,
    proxy_port: int,
    origin_port: int,
    size: int,
    seed: int,
    expected_digest: bytes,
    endpoint_prefix: str = "stream",
    timeout: float = 45.0,
) -> tuple[int, float]:
    """Downloads `size` bytes via HTTP CONNECT and verifies exact byte count + SHA-256."""

    async def _transfer() -> tuple[int, float]:
        reader, writer = await open_proxied_tcp(proxy_host, proxy_port, HOST, origin_port)
        try:
            req = (
                f"GET /{endpoint_prefix}/{size}/{seed} HTTP/1.1\r\n"
                f"Host: {HOST}:{origin_port}\r\n"
                "Accept-Encoding: identity\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            started = time.perf_counter()
            writer.write(req)
            await writer.drain()

            raw_headers = await reader.readuntil(b"\r\n\r\n")
            header_lines = raw_headers.decode("ascii", errors="replace").split("\r\n")
            status_parts = header_lines[0].split(" ", 2)
            if len(status_parts) < 2 or status_parts[1] != "200":
                raise IntegrityError(f"unexpected HTTP status: {header_lines[0]}")

            declared_length: int | None = None
            for line in header_lines[1:]:
                if line.lower().startswith("content-length:"):
                    declared_length = int(line.split(":", 1)[1].strip())
                    break
            if declared_length != size:
                raise IntegrityError(f"Content-Length mismatch: got {declared_length}, expected {size}")

            digest = sha256()
            received = 0
            while True:
                chunk = await reader.read(262144)
                if not chunk:
                    break
                received += len(chunk)
                if received > size:
                    raise IntegrityError(f"oversized stream: received {received} > {size}")
                digest.update(chunk)

            elapsed = time.perf_counter() - started
            if received != size:
                raise IntegrityError(
                    f"truncated HTTP 200 body: received {received} bytes, expected {size}"
                )
            if digest.digest() != expected_digest:
                raise IntegrityError("SHA-256 mismatch on completed stream")
            return received, elapsed
        finally:
            await close_stream(writer)

    return await asyncio.wait_for(_transfer(), timeout=timeout)


async def verify_truncation_invariant(
    proxy_host: str,
    proxy_port: int,
    origin_port: int,
) -> bool:
    """Asserts that an HTTP 200 response truncated before Content-Length is caught as IntegrityError."""
    size = 65536
    seed = 9001
    expected = expected_stream_sha256(size, seed)
    try:
        await download_and_verify_stream(
            proxy_host,
            proxy_port,
            origin_port,
            size,
            seed,
            expected,
            endpoint_prefix="truncated",
            timeout=10.0,
        )
    except IntegrityError:
        return True
    raise AssertionError("truncated HTTP 200 stream was NOT rejected by the benchmark verifier")


async def measure_udp_reference_baseline(udp_port: int, count: int) -> dict[str, object]:
    """Verifies the local multi-threaded UDP reference echo server with SHA-256 payload checks."""
    payload_body = BASE_BLOCK[:1192]
    loop = asyncio.get_running_loop()
    rtts_ms: list[float] = []
    received = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        await loop.sock_connect(sock, (HOST, udp_port))
        started = time.perf_counter()
        window = 16
        for base in range(0, count, window):
            batch_len = min(window, count - base)
            sent_at: dict[int, tuple[float, bytes]] = {}
            for offset in range(batch_len):
                seq = base + offset
                pkt = seq.to_bytes(8, "big") + payload_body
                sent_at[seq] = (time.perf_counter(), sha256(pkt).digest())
                await asyncio.wait_for(loop.sock_sendall(sock, pkt), timeout=5.0)
            while sent_at:
                reply = await asyncio.wait_for(loop.sock_recv(sock, 2048), timeout=5.0)
                seq = int.from_bytes(reply[:8], "big")
                if seq not in sent_at:
                    raise IntegrityError(f"unexpected UDP sequence {seq}")
                t0, exp_hash = sent_at.pop(seq)
                if sha256(reply).digest() != exp_hash:
                    raise IntegrityError("UDP echo SHA-256 mismatch")
                received += 1
                rtts_ms.append((time.perf_counter() - t0) * 1000.0)
        elapsed = time.perf_counter() - started

    if received != count:
        raise IntegrityError(f"UDP packet loss: received {received}/{count}")
    total_bytes = received * (len(payload_body) + 8)
    return {
        "packets": count,
        "received": received,
        "loss": 0,
        "mbps": round(total_bytes * 8 / elapsed / 1e6, 2),
        "rtt_ms": percentiles(rtts_ms),
    }


async def measure_concurrent_streams(
    proxy_host: str,
    proxy_port: int,
    origin_port: int,
    concurrency: int,
    bytes_per_stream: int,
    seed_base: int,
) -> dict[str, object]:
    # Precompute expected SHA-256 digests outside the timed transfer window.
    specs = [
        (seed_base + idx, expected_stream_sha256(bytes_per_stream, seed_base + idx))
        for idx in range(concurrency)
    ]
    started = time.perf_counter()
    results = await asyncio.gather(
        *(
            download_and_verify_stream(
                proxy_host,
                proxy_port,
                origin_port,
                bytes_per_stream,
                seed,
                digest,
                timeout=90.0,
            )
            for seed, digest in specs
        )
    )
    wall_elapsed = time.perf_counter() - started
    total_bytes = sum(item[0] for item in results)
    expected_total = concurrency * bytes_per_stream
    if total_bytes != expected_total:
        raise IntegrityError(f"multi-stream byte mismatch: {total_bytes} != {expected_total}")
    aggregate_mbps = total_bytes * 8 / wall_elapsed / 1e6
    return {
        "streams": concurrency,
        "bytes_per_stream": bytes_per_stream,
        "total_verified_bytes": total_bytes,
        "elapsed_s": round(wall_elapsed, 4),
        "throughput_mbps": round(aggregate_mbps, 2),
        "sha256_verified_streams": concurrency,
    }


async def measure_rapid_connects(
    proxy_host: str,
    proxy_port: int,
    origin_port: int,
    sequential_count: int,
    burst_count: int,
    burst_concurrency: int,
) -> dict[str, object]:
    async def one_connect(seq: int) -> float:
        nonce = f"ykz-{seq:06d}".encode("ascii")
        t0 = time.perf_counter()
        reader, writer = await open_proxied_tcp(proxy_host, proxy_port, HOST, origin_port)
        try:
            req = (
                f"GET /ping/ykz-{seq:06d} HTTP/1.1\r\n"
                f"Host: {HOST}:{origin_port}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            body = await reader.readexactly(len(nonce))
            if body != nonce:
                raise IntegrityError(f"rapid connect echo mismatch: {body!r} != {nonce!r}")
            return (time.perf_counter() - t0) * 1000.0
        finally:
            await close_stream(writer)

    # Warmup 8 connects so lazy pools/JIT paths are initialized.
    for w_idx in range(8):
        await asyncio.wait_for(one_connect(w_idx), timeout=10.0)

    # 1. Sequential connect setup latency distribution (200+ connects).
    seq_latencies: list[float] = []
    seq_start = time.perf_counter()
    for idx in range(sequential_count):
        ms = await asyncio.wait_for(one_connect(1000 + idx), timeout=15.0)
        seq_latencies.append(ms)
    seq_elapsed = time.perf_counter() - seq_start

    # 2. Pipelined burst connections/sec across 200+ rapid connects.
    sem = asyncio.Semaphore(burst_concurrency)
    burst_latencies: list[float] = []

    async def guarded_connect(idx: int) -> None:
        async with sem:
            ms = await asyncio.wait_for(one_connect(10000 + idx), timeout=20.0)
            burst_latencies.append(ms)

    burst_start = time.perf_counter()
    await asyncio.gather(*(guarded_connect(idx) for idx in range(burst_count)))
    burst_elapsed = time.perf_counter() - burst_start

    return {
        "sequential_connects": sequential_count,
        "latency_ms": percentiles(seq_latencies),
        "sequential_connects_per_sec": round(sequential_count / seq_elapsed, 2),
        "burst_connects": burst_count,
        "burst_concurrency": burst_concurrency,
        "burst_latency_ms": percentiles(burst_latencies),
        "connections_per_sec": round(burst_count / burst_elapsed, 2),
    }


async def execute_core_workload(
    label: str,
    proxy_address: str,
    pid: int,
    origin_tcp_port: int,
    mode_cfg: dict[str, int],
) -> dict[str, object]:
    proxy_host, proxy_port_s = proxy_address.rsplit(":", 1)
    proxy_port = int(proxy_port_s)

    sampler = ProcessTelemetrySampler(pid)
    sampler.start()
    try:
        # 0. Negative truncation check: HTTP 200 with truncated body MUST fail hard.
        truncation_caught = await verify_truncation_invariant(proxy_host, proxy_port, origin_tcp_port)

        # Warmup transfer (4 MiB) before recording throughput & CPU delta.
        warm_size = 4 * 1024 * 1024
        await download_and_verify_stream(
            proxy_host,
            proxy_port,
            origin_tcp_port,
            warm_size,
            42,
            expected_stream_sha256(warm_size, 42),
        )

        # Precompute single-stream digests outside CPU/throughput window.
        single_size = mode_cfg["single_bytes"]
        single_rounds = mode_cfg["single_rounds"]
        single_specs = [
            (100 + r, expected_stream_sha256(single_size, 100 + r))
            for r in range(single_rounds)
        ]

        cpu_before = sampler.cpu_seconds()
        total_bulk_bytes = 0

        # 1. Single-stream TCP throughput (Mbps) with full SHA-256 verification.
        single_mbps_samples: list[float] = []
        for seed, digest in single_specs:
            nbytes, elapsed = await download_and_verify_stream(
                proxy_host,
                proxy_port,
                origin_tcp_port,
                single_size,
                seed,
                digest,
                timeout=90.0,
            )
            total_bulk_bytes += nbytes
            single_mbps_samples.append(round(nbytes * 8 / elapsed / 1e6, 2))

        # 2. Multi-stream concurrent TCP throughput across 16 and 64 parallel streams.
        multi_16 = await measure_concurrent_streams(
            proxy_host,
            proxy_port,
            origin_tcp_port,
            16,
            mode_cfg["multi_16_each_bytes"],
            seed_base=1000,
        )
        total_bulk_bytes += int(multi_16["total_verified_bytes"])

        multi_64 = await measure_concurrent_streams(
            proxy_host,
            proxy_port,
            origin_tcp_port,
            64,
            mode_cfg["multi_64_each_bytes"],
            seed_base=2000,
        )
        total_bulk_bytes += int(multi_64["total_verified_bytes"])

        cpu_after = sampler.cpu_seconds()
        cpu_delta_ms = max(0.0, (cpu_after - cpu_before) * 1000.0)
        gib_transferred = total_bulk_bytes / (1024 ** 3)
        cpu_ms_per_gib = round(cpu_delta_ms / gib_transferred, 2) if gib_transferred > 0 else 0.0

        # 3. Connection setup latency (p50, p95, p99 ms) & connections/sec across 200+ connects.
        connect_stats = await measure_rapid_connects(
            proxy_host,
            proxy_port,
            origin_tcp_port,
            sequential_count=mode_cfg["latency_connects"],
            burst_count=mode_cfg["rate_connects"],
            burst_concurrency=mode_cfg["rate_concurrency"],
        )
    finally:
        memory_stats = sampler.stop()

    ordered_single = sorted(single_mbps_samples)
    median_single = ordered_single[len(ordered_single) // 2]

    return {
        "core": label,
        "pass": True,
        "truncation_invariant_verified": truncation_caught,
        "single_stream_tcp": {
            "transfer_bytes": single_size,
            "rounds": single_rounds,
            "samples_mbps": single_mbps_samples,
            "median_mbps": median_single,
            "peak_mbps": max(ordered_single),
            "sha256_verified": True,
        },
        "multi_stream_16_tcp": multi_16,
        "multi_stream_64_tcp": multi_64,
        "connection_setup": connect_stats,
        "resources": {
            **memory_stats,
            "bulk_verified_bytes": total_bulk_bytes,
            "bulk_cpu_ms": round(cpu_delta_ms, 2),
            "cpu_ms_per_gib": cpu_ms_per_gib,
        },
    }


# ---------------------------------------------------------------------------
# Core Launchers & Discovery
# ---------------------------------------------------------------------------


def default_bin_dir() -> Path:
    root = Path(__file__).resolve().parents[1]
    release = root / "target" / "release"
    if (release / "yokaze-service.exe").is_file():
        return release
    return root / "target" / "debug"


def discover_external_binary(
    explicit: str | None,
    env_var: str,
    exe_names: tuple[str, ...],
    auto_detect: bool,
) -> Path | None:
    if explicit and explicit != "auto":
        candidate = Path(explicit).expanduser().resolve()
        if not candidate.is_file():
            raise FileNotFoundError(f"configured binary not found: {candidate}")
        return candidate
    if not auto_detect and explicit != "auto":
        return None
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        candidate = Path(env_val).expanduser().resolve()
        if candidate.is_file():
            return candidate
    for name in exe_names:
        found = shutil.which(name)
        if found:
            return Path(found).resolve()
    if explicit == "auto":
        raise FileNotFoundError(
            f"requested comparison binary ({exe_names[0]}) was not found in {env_var} or PATH"
        )
    return None


def query_version(args: list[str | Path]) -> str:
    res = subprocess.run([str(x) for x in args], **PROCESS_OPTIONS, check=True, timeout=10)
    first = (res.stdout or res.stderr).splitlines()
    return first[0].strip() if first else "unknown"


@contextmanager
def launch_core_under_test(
    label: str,
    folder: Path,
    vless_port: int,
    vless_uuid: str,
    bin_dir: Path,
    io_workers: int,
    xray_bin: Path | None,
    mihomo_bin: Path | None,
):
    if label == "yokaze":
        core_path = folder / "yokaze-core.local.json"
        core_path.write_text(
            json.dumps(
                {
                    "inbounds": [{"listen": HOST, "port": 0, "protocol": "http"}],
                    "outbounds": [
                        {
                            "tag": "vless",
                            "protocol": "vless",
                            "settings": {
                                "address": HOST,
                                "port": vless_port,
                                "id": vless_uuid,
                                "encryption": "none",
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        net_path = folder / "yokaze-network.local.json"
        net_path.write_text(
            json.dumps({"backend": {"mode": "system_proxy"}, "core_profile": str(core_path)}),
            encoding="utf-8",
        )
        pipe_name = f"yokaze-bench-{uuid4().hex[:16]}"
        cmd = [
            bin_dir / "yokaze-service.exe",
            "--foreground",
            "--pipe",
            pipe_name,
            "--network-config",
            net_path,
            "--io-workers",
            str(io_workers),
        ]
        with managed_process(cmd) as proc:
            first = ready_line(proc)
            if first != "IPC_READY":
                raise RuntimeError(f"unexpected Yokaze startup line: {first!r}")
            second = ready_line(proc)
            if not second.startswith("SYSTEM_PROXY_READY "):
                raise RuntimeError(f"Yokaze did not announce loopback HTTP proxy: {second!r}")
            yield second.removeprefix("SYSTEM_PROXY_READY ").strip(), proc.pid
    elif label == "xray":
        assert xray_bin is not None
        port = unused_port()
        cfg = folder / "xray-client.local.json"
        cfg.write_text(
            json.dumps(
                {
                    "log": {"loglevel": "warning"},
                    "inbounds": [{"listen": HOST, "port": port, "protocol": "http"}],
                    "outbounds": [
                        {
                            "tag": "vless",
                            "protocol": "vless",
                            "settings": {
                                "vnext": [
                                    {
                                        "address": HOST,
                                        "port": vless_port,
                                        "users": [{"id": vless_uuid, "encryption": "none"}],
                                    }
                                ]
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with managed_process([xray_bin, "run", "-c", cfg]) as proc:
            wait_for_port(proc, port)
            yield f"{HOST}:{port}", proc.pid
    elif label == "mihomo":
        assert mihomo_bin is not None
        port = unused_port()
        mihomo_dir = folder / "mihomo-home"
        mihomo_dir.mkdir(parents=True, exist_ok=True)
        cfg = mihomo_dir / "config.yaml"
        cfg.write_text(
            json.dumps(
                {
                    "mixed-port": port,
                    "bind-address": HOST,
                    "allow-lan": False,
                    "mode": "rule",
                    "log-level": "warning",
                    "tun": {"enable": False},
                    "dns": {"enable": False},
                    "proxies": [
                        {
                            "name": "bench-peer",
                            "type": "vless",
                            "server": HOST,
                            "port": vless_port,
                            "uuid": vless_uuid,
                            "network": "tcp",
                            "udp": False,
                        }
                    ],
                    "rules": ["MATCH,bench-peer"],
                }
            ),
            encoding="utf-8",
        )
        with managed_process([mihomo_bin, "-d", mihomo_dir, "-f", cfg]) as proc:
            wait_for_port(proc, port)
            yield f"{HOST}:{port}", proc.pid
    else:  # pragma: no cover
        raise ValueError(f"unknown core label: {label}")


def format_comparison_table(results: list[dict[str, object]]) -> str:
    headers = [
        "Core",
        "1-Stream (Mbps)",
        "16-Stream (Mbps)",
        "64-Stream (Mbps)",
        "p50 / p95 / p99 (ms)",
        "Conn/s",
        "Peak RAM (MiB)",
        "CPU ms/GiB",
    ]
    rows: list[list[str]] = []
    for item in results:
        single = item["single_stream_tcp"]
        m16 = item["multi_stream_16_tcp"]
        m64 = item["multi_stream_64_tcp"]
        conn = item["connection_setup"]
        lat = conn["latency_ms"]
        res = item["resources"]
        rows.append(
            [
                str(item["core"]),
                f"{single['median_mbps']:.1f}",
                f"{m16['throughput_mbps']:.1f}",
                f"{m64['throughput_mbps']:.1f}",
                f"{lat['p50']:.2f} / {lat['p95']:.2f} / {lat['p99']:.2f}",
                f"{conn['connections_per_sec']:.1f}",
                f"{res['peak_working_set_mib']:.2f}",
                f"{res['cpu_ms_per_gib']:.1f}",
            ]
        )

    widths = [
        max(len(headers[col]), *(len(row[col]) for row in rows))
        for col in range(len(headers))
    ]

    def fmt_row(cols: list[str]) -> str:
        cells = [
            cols[idx].ljust(widths[idx]) if idx == 0 else cols[idx].rjust(widths[idx])
            for idx in range(len(cols))
        ]
        return "| " + " | ".join(cells) + " |"

    sep = "|-" + "-|-".join("-" * w for w in widths) + "-|"
    lines = [fmt_row(headers), sep] + [fmt_row(r) for r in rows]
    return "\n".join(lines)


def assert_benchmark_invariants(item: dict[str, object], mode_cfg: dict[str, int]) -> None:
    if not item.get("truncation_invariant_verified"):
        raise AssertionError(f"{item['core']}: truncation invariant check did not pass")
    single = item["single_stream_tcp"]
    if single["median_mbps"] <= 0 or not single["sha256_verified"]:
        raise AssertionError(f"{item['core']}: invalid single-stream throughput result: {single}")
    for key, expected_streams in (("multi_stream_16_tcp", 16), ("multi_stream_64_tcp", 64)):
        block = item[key]
        if block["sha256_verified_streams"] != expected_streams or block["throughput_mbps"] <= 0:
            raise AssertionError(f"{item['core']}: invalid {key} result: {block}")
    conn = item["connection_setup"]
    if conn["sequential_connects"] < 200 or conn["burst_connects"] < 200:
        raise AssertionError(f"{item['core']}: fewer than 200 rapid connects executed")
    if conn["connections_per_sec"] <= 0:
        raise AssertionError(f"{item['core']}: non-positive connections/sec")
    res = item["resources"]
    if res["peak_working_set_mib"] <= 0:
        raise AssertionError(f"{item['core']}: missing peak working set telemetry")


def run_benchmark_suite(args: argparse.Namespace) -> dict[str, object]:
    mode_cfg = WORKLOAD_MODES[args.mode]
    bin_dir = args.bin_dir.resolve()
    service_exe = bin_dir / "yokaze-service.exe"
    if not service_exe.is_file():
        raise FileNotFoundError(f"yokaze-service.exe not found in {bin_dir}")

    auto_detect = not args.no_auto_compare
    xray_bin = discover_external_binary(
        args.compare_xray, "YOKAZE_XRAY_BIN", ("xray.exe", "xray"), auto_detect
    )
    mihomo_bin = discover_external_binary(
        args.compare_mihomo, "YOKAZE_MIHOMO_BIN", ("mihomo.exe", "mihomo"), auto_detect
    )

    cores_to_run = ["yokaze"]
    if xray_bin is not None:
        cores_to_run.append("xray")
    if mihomo_bin is not None:
        cores_to_run.append("mihomo")

    # Estimate ephemeral loopback ports per rapid-connect storm (3 sockets per proxied flow).
    required_ports = (mode_cfg["latency_connects"] + mode_cfg["rate_connects"] + 96) * 3
    admission = ensure_port_headroom(min(required_ports, 4096))

    with TemporaryDirectory(prefix="yokaze-core-bench-") as tmp_root:
        folder = Path(tmp_root)
        ephemeral_uuid = str(uuid4())

        origin_cmd = [sys.executable, "-B", Path(__file__).resolve(), "--internal-origin-worker"]
        with managed_process(origin_cmd) as origin_proc:
            origin_info = json.loads(ready_line(origin_proc))
            origin_tcp_port = int(origin_info["tcp_port"])
            origin_udp_port = int(origin_info["udp_port"])

            udp_baseline = asyncio.run(
                measure_udp_reference_baseline(origin_udp_port, mode_cfg["udp_packets"])
            )

            peer_cfg_path = folder / "vless-peer.local.json"
            peer_cfg_path.write_text(
                json.dumps({"uuid": ephemeral_uuid, "allowed_origin_port": origin_tcp_port}),
                encoding="utf-8",
            )
            peer_cmd = [
                sys.executable,
                "-B",
                Path(__file__).resolve(),
                "--internal-vless-worker",
                peer_cfg_path,
            ]
            with managed_process(peer_cmd) as peer_proc:
                peer_info = json.loads(ready_line(peer_proc))
                vless_port = int(peer_info["vless_port"])

                core_results: list[dict[str, object]] = []
                for label in cores_to_run:
                    ensure_port_headroom(1500)
                    with launch_core_under_test(
                        label=label,
                        folder=folder,
                        vless_port=vless_port,
                        vless_uuid=ephemeral_uuid,
                        bin_dir=bin_dir,
                        io_workers=args.io_workers,
                        xray_bin=xray_bin,
                        mihomo_bin=mihomo_bin,
                    ) as (proxy_address, core_pid):
                        measured = asyncio.run(
                            execute_core_workload(
                                label=label,
                                proxy_address=proxy_address,
                                pid=core_pid,
                                origin_tcp_port=origin_tcp_port,
                                mode_cfg=mode_cfg,
                            )
                        )
                        assert_benchmark_invariants(measured, mode_cfg)
                        core_results.append(measured)

    table = format_comparison_table(core_results)
    print(f"\n=== Yokaze Layer 3 Datapath Benchmark ({args.mode} mode) ===")
    print(f"Binary directory : {bin_dir}")
    print(f"Tokio I/O workers: {args.io_workers}")
    print(
        f"UDP echo baseline: {udp_baseline['mbps']} Mbps "
        f"({udp_baseline['received']}/{udp_baseline['packets']} pkts, 0 loss)"
    )
    print(
        f"Reference Xray   : {query_version([xray_bin, 'version']) if xray_bin else 'skipped (not in PATH / YOKAZE_XRAY_BIN)'}"
    )
    print(
        f"Reference Mihomo : {query_version([mihomo_bin, '-v']) if mihomo_bin else 'skipped (not in PATH / YOKAZE_MIHOMO_BIN)'}"
    )
    print()
    print(table)
    print()

    return {
        "schema": 1,
        "suite": "core_benchmark_suite",
        "mode": args.mode,
        "scope": "isolated_loopback_http_connect_to_vless_raw",
        "host_network_mutated": False,
        "system": {
            "os": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "logical_cpus": psutil.cpu_count(logical=True),
            "physical_cpus": psutil.cpu_count(logical=False),
        },
        "configuration": {
            "bin_dir": str(bin_dir),
            "io_workers": args.io_workers,
            "workload": mode_cfg,
            "port_admission": admission,
            "reference_xray": query_version([xray_bin, "version"]) if xray_bin else None,
            "reference_mihomo": query_version([mihomo_bin, "-v"]) if mihomo_bin else None,
        },
        "udp_reference_baseline": udp_baseline,
        "results": {str(row["core"]): row for row in core_results},
        "pass": all(bool(row["pass"]) for row in core_results),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=tuple(WORKLOAD_MODES), default="quick")
    parser.add_argument("--bin-dir", type=Path, default=default_bin_dir())
    parser.add_argument("--io-workers", type=int, default=4)
    parser.add_argument("--json-out", type=Path, help="Optional path to write JSON benchmark report")
    parser.add_argument(
        "--compare-xray",
        nargs="?",
        const="auto",
        default=None,
        help="Compare against Go xray.exe (path, or omit value to use YOKAZE_XRAY_BIN / PATH)",
    )
    parser.add_argument(
        "--compare-mihomo",
        nargs="?",
        const="auto",
        default=None,
        help="Compare against mihomo.exe (path, or omit value to use YOKAZE_MIHOMO_BIN / PATH)",
    )
    parser.add_argument(
        "--no-auto-compare",
        action="store_true",
        help="Disable automatic discovery of xray/mihomo from env vars or PATH",
    )
    parser.add_argument("--internal-origin-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--internal-vless-worker", type=Path, help=argparse.SUPPRESS)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.internal_origin_worker:
        return run_origin_worker()
    if args.internal_vless_worker:
        return run_vless_peer_worker(args.internal_vless_worker)
    if not 1 <= args.io_workers <= 32:
        parser.error("--io-workers must be between 1 and 32")

    report = run_benchmark_suite(args)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote JSON benchmark report to {args.json_out}")
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
