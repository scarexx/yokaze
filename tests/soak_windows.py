"""Exercise controlled HTTPS, TCP, WebSocket, UDP and DNS endpoints."""

import argparse
import asyncio
from collections import defaultdict
from contextlib import AsyncExitStack, suppress
from hashlib import sha256
from ipaddress import ip_address
import json
import math
from pathlib import Path
import socket
import ssl
import time
from urllib.parse import urlsplit

import httpx
import psutil
from websockets.asyncio.client import connect as websocket_connect


PRESETS = {"10m": 600, "30m": 1800, "2h": 7200, "8h": 28800, "24h": 86400}
SIZES = (262144, 1048576, 4194304)


def pattern(size):
    return bytes((offset * 31 + offset // 251) % 251 for offset in range(size))


def percentiles(values):
    if not values:
        return None
    ordered = sorted(values)
    return {f"p{p}": round(ordered[math.ceil(p * len(ordered) / 100) - 1], 3)
            for p in (50, 95, 99)}


class Measurements:
    def __init__(self):
        self.started = time.monotonic()
        self.tracks = defaultdict(list)
        self.resources = []

    def record(self, name, begin, ok=False, **fields):
        ended = time.monotonic()
        self.tracks[name].append({"at_seconds": begin - self.started,
                                  "elapsed_ms": (ended - begin) * 1000, "ok": ok, **fields})

    async def probe(self, name, action, timeout):
        begin = time.monotonic()
        try:
            self.record(name, begin, True, **await asyncio.wait_for(action(), timeout))
            return True
        except (TimeoutError, httpx.TimeoutException):
            self.record(name, begin, failure="timeout")
        except IntegrityError:
            self.record(name, begin, failure="integrity")
        except Exception as error:
            self.record(name, begin, failure=type(error).__name__)
        return False

    def report(self):
        tracks = {}
        for name, samples in self.tracks.items():
            ok = [item for item in samples if item["ok"]]
            failed = [item for item in samples if not item["ok"]]
            timeouts = sum(item.get("failure") == "timeout" for item in failed)
            outages = outage_windows(sorted(samples, key=lambda item: item["at_seconds"]))
            sample_count = len(samples)
            tracks[name] = {
                "samples": sample_count, "successes": len(ok), "failures": len(failed),
                "success_rate": len(ok) / sample_count, "timeout_rate": timeouts / sample_count,
                "failure_types": dict(sorted((kind, sum(item["failure"] == kind for item in failed))
                                             for kind in {item["failure"] for item in failed})),
                "latency_ms": percentiles([item["elapsed_ms"] for item in ok]),
                "ttfb_ms": percentiles([item["ttfb_ms"] for item in ok if "ttfb_ms" in item]),
                "last_byte_ms": percentiles([item["last_byte_ms"] for item in ok if "last_byte_ms" in item]),
                "connect_ms": percentiles([item["connect_ms"] for item in ok if "connect_ms" in item]),
                "response_mbps": percentiles([item["body_bytes"] * 8 / (item["last_byte_ms"] * 1000)
                                               for item in ok if "body_bytes" in item]),
                "body_bytes": sum(item.get("body_bytes", 0) for item in ok),
                "outages": outages,
                "max_observed_failure_span_ms": max((item["observed_ms"] for item in outages), default=0),
            }
        return tracks


def outage_windows(samples):
    """Estimate brackets from probe timestamps. Never interpolate availability."""
    previous_ok = first_failed = last_failed = None
    windows = []

    def finish(next_ok):
        windows.append({
            "first_failed_at_seconds": round(first_failed, 3),
            "observed_ms": round(1000 * (last_failed - first_failed), 3),
            "surrounding_success_window_ms": round(1000 * (next_ok - previous_ok), 3)
            if previous_ok is not None and next_ok is not None else None,
        })

    for item in samples:
        when = item["at_seconds"]
        if item["ok"]:
            if first_failed is not None:
                finish(when)
                first_failed = last_failed = None
            previous_ok = when
        else:
            if first_failed is None:
                first_failed = when
            last_failed = when
    if first_failed is not None:
        finish(None)
    return windows


class IntegrityError(Exception):
    pass


async def https_request(client, root, size, expected, version):
    started = time.monotonic()
    digest, count, first = sha256(), 0, None
    async with client.stream("GET", f"{root}/body/{size}", headers={"accept-encoding": "identity"}) as response:
        response.raise_for_status()
        if response.http_version != version:
            raise IntegrityError()
        async for chunk in response.aiter_raw():
            if first is None:
                first = time.monotonic()
            digest.update(chunk)
            count += len(chunk)
            if count > size:
                raise IntegrityError()
        last = time.monotonic()
    if count != size or digest.digest() != expected:
        raise IntegrityError()
    return {"body_bytes": count, "ttfb_ms": (first - started) * 1000,
            "last_byte_ms": (last - started) * 1000}


async def open_tcp(peer, proxy, local_addr=None):
    if not proxy:
        return await asyncio.open_connection(*peer, local_addr=local_addr)
    settings = urlsplit(proxy)
    reader, writer = await asyncio.open_connection(settings.hostname, settings.port, local_addr=local_addr)
    host, port = peer
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    try:
        writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
        await writer.drain()
        reply = await reader.readuntil(b"\r\n\r\n")
        if reply.split(b" ", 2)[1] != b"200":
            raise ConnectionError("CONNECT failed")
        return reader, writer
    except BaseException:
        writer.close()
        raise


async def echo_tcp(channel, nonce):
    reader, writer = channel
    writer.write(nonce)
    await writer.drain()
    if await reader.readexactly(len(nonce)) != nonce:
        raise IntegrityError()
    return {}


async def echo_ws(channel, nonce):
    await channel.send(nonce)
    if await channel.recv() != nonce:
        raise IntegrityError()
    return {}


async def sample_udp(peer, nonce):
    family = socket.AF_INET6 if ip_address(peer[0]).version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        await loop.sock_connect(sock, peer)
        await loop.sock_sendall(sock, nonce)
        if await loop.sock_recv(sock, 128) != nonce:
            raise IntegrityError()
    return {}


async def sample_dns(host, expected):
    results = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if ip_address(expected) not in {ip_address(item[4][0]) for item in results}:
        raise IntegrityError()
    return {}


def resources(process):
    with process.oneshot():
        result = {"cpu_percent": process.cpu_percent(), "rss_bytes": process.memory_info().rss,
                  "threads": process.num_threads()}
        if hasattr(process, "num_handles"):
            result["handles"] = process.num_handles()
    try:
        connections = process.net_connections(kind="inet")
        result["established_tcp"] = sum(conn.status == psutil.CONN_ESTABLISHED for conn in connections)
        result["inet_sockets"] = len(connections)
    except psutil.AccessDenied:
        pass
    return result


def resource_trends(samples):
    valid = [sample for sample in samples if "rss_bytes" in sample]
    fields = ("cpu_percent", "rss_bytes", "handles", "threads", "established_tcp", "inet_sockets")
    trends = {}
    for field in fields:
        values = [sample[field] for sample in valid if field in sample]
        if values:
            trends[field] = {"start": values[0], "end": values[-1], "peak": max(values),
                             "delta": round(values[-1] - values[0], 3), "distribution": percentiles(values)}
    return trends


async def run(options):
    expected = {size: sha256(pattern(size)).digest() for size in SIZES}
    recording = Measurements()
    reconnects, sessions, lost_channels = defaultdict(int), defaultdict(int), defaultdict(int)
    tls = ssl.create_default_context(cafile=options.ca)
    deadline = recording.started + (options.seconds or PRESETS[options.duration])
    idle_at = recording.started + (deadline - recording.started) / 2
    stop = asyncio.Event()
    paused = asyncio.Event()
    pause_started = asyncio.Event()

    async def wait(seconds):
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), seconds)

    async def pace(seconds):
        await wait(seconds)
        if not paused.is_set():
            return
        await pause_started.wait()
        while paused.is_set() and not stop.is_set():
            await wait(0.1)

    async def sample_resources():
        try:
            process = psutil.Process(options.pid)
            process.cpu_percent()
            while not stop.is_set():
                await wait(1)
                if not stop.is_set():
                    reading = await asyncio.to_thread(resources, process)
                    recording.resources.append({"at_seconds": round(time.monotonic() - recording.started, 3), **reading})
        except psutil.Error as error:
            recording.resources.append({"failure": type(error).__name__})

    async def held(name, opener, echo, closer):
        channel = None
        sequence = 0
        try:
            while not stop.is_set():
                async def heartbeat():
                    nonlocal channel
                    opened = None
                    if channel is None:
                        begin = time.monotonic()
                        channel = await opener()
                        opened = (time.monotonic() - begin) * 1000
                        sessions[name] += 1
                        reconnects[name] += sessions[name] > 1
                    result = await echo(channel, sequence.to_bytes(8, "big"))
                    if opened is not None:
                        result["connect_ms"] = opened
                    return result

                if not await recording.probe(name, heartbeat, options.timeout) and channel is not None:
                    lost_channels[name] += 1
                    with suppress(Exception):
                        await asyncio.wait_for(closer(channel), 1)
                    channel = None
                sequence += 1
                await pace(options.heartbeat)
        finally:
            if channel is not None:
                with suppress(Exception):
                    await asyncio.wait_for(closer(channel), 1)

    async def close_tcp(channel):
        channel[1].close()
        await channel[1].wait_closed()

    async def auxiliary(name, operation):
        sequence = 0
        while not stop.is_set():
            await recording.probe(name, lambda: operation(sequence), options.timeout)
            sequence += 1
            await pace(options.heartbeat)

    async with AsyncExitStack() as stack:
        clients = {version: await stack.enter_async_context(httpx.AsyncClient(
            http2=version == "HTTP/2", proxy=options.proxy, verify=tls,
            trust_env=False, timeout=options.timeout)) for version in ("HTTP/1.1", "HTTP/2")}

        async def batch(prefix=""):
            tasks = []
            for version, client in clients.items():
                for size in SIZES:
                    async def request(client=client, size=size, version=version):
                        return await https_request(client, options.origin, size, expected[size], version)
                    tasks.append(recording.probe(f"{prefix}{version}:{size}", request, options.timeout))
            await asyncio.gather(*tasks)

        async def http_rounds():
            while time.monotonic() < deadline:
                if time.monotonic() >= idle_at and not pause_started.is_set():
                    paused.set()
                    pause_started.set()
                    await wait(options.idle)
                    # The prior client pools are closed to force new TCP/TLS sessions.
                    for version, client in clients.items():
                        await client.aclose()
                        clients[version] = await stack.enter_async_context(httpx.AsyncClient(
                            http2=version == "HTTP/2", proxy=options.proxy, verify=tls,
                            trust_env=False, timeout=options.timeout))
                    paused.clear()
                    await batch("after_idle:")
                else:
                    await batch()
                await wait(min(options.every, max(0, deadline - time.monotonic())))

        async def fresh_tcp(_sequence):
            begin = time.monotonic()
            channel = await open_tcp(options.tcp, options.proxy)
            elapsed = (time.monotonic() - begin) * 1000
            try:
                await echo_tcp(channel, b"yokaze!!")
                return {"connect_ms": elapsed}
            finally:
                await close_tcp(channel)

        async def open_ws():
            return await websocket_connect(options.ws, ssl=tls, proxy=options.proxy,
                                           ping_interval=None, close_timeout=1)

        jobs = []
        if options.tcp:
            jobs.extend([held("tcp_held", lambda: open_tcp(options.tcp, options.proxy), echo_tcp, close_tcp),
                         auxiliary("tcp_new", fresh_tcp)])
        if options.ws:
            jobs.append(held("websocket", open_ws, echo_ws, lambda websocket: websocket.close()))
        if options.udp:
            jobs.append(auxiliary("udp_native", lambda seq: sample_udp(options.udp, seq.to_bytes(8, "big"))))
        if options.dns:
            jobs.append(auxiliary("system_resolver", lambda _: sample_dns(*options.dns)))
        if options.pid:
            jobs.append(sample_resources())
        background = [asyncio.create_task(task) for task in jobs]
        try:
            await http_rounds()
        finally:
            stop.set()
            paused.clear()
            pause_started.set()
            await asyncio.gather(*background)

    tracks = recording.report()
    udp = tracks.get("udp_native")
    return {"schema": 1, "duration_seconds": round(time.monotonic() - recording.started, 3),
            "traffic_path": "explicit_http_proxy" if options.proxy else "system_routes",
            "idle_seconds_requested": options.idle, "tracks": tracks, "reconnects": dict(reconnects),
            "lost_held_channels": dict(lost_channels),
            "udp_no_echo": udp["failures"] if udp else None,
            "xudp_verified": False, "resource_trends": resource_trends(recording.resources),
            "resource_samples": recording.resources,
            "pass": bool(tracks) and all(track["failures"] == 0 for track in tracks.values())
            and all(f"after_idle:{version}:{size}" in tracks for version in ("HTTP/1.1", "HTTP/2") for size in SIZES)}


def parse_address(value):
    fields = urlsplit(f"//{value}")
    if not fields.hostname or not fields.port or fields.username or fields.path:
        raise argparse.ArgumentTypeError("expected HOST:PORT")
    return fields.hostname, fields.port


def loopback(host):
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def validate(options, parser):
    for value, scheme in ((options.origin, "https"), (options.ws, "wss"), (options.proxy, "http")):
        if value is None:
            continue
        url = urlsplit(value)
        if url.scheme != scheme or not url.hostname or "@" in url.netloc or url.query or url.fragment:
            parser.error(f"expected a credential-free {scheme} URL")
        if scheme == "http" and (not loopback(url.hostname) or not url.port or url.path not in ("", "/")):
            parser.error("explicit proxy must be a loopback HTTP listener with a port")
        if not loopback(url.hostname) and not options.authorize_remote:
            parser.error("remote endpoints require --authorize-remote")
    if any(peer and not loopback(peer[0]) for peer in (options.tcp, options.udp)) and not options.authorize_remote:
        parser.error("remote endpoints require --authorize-remote")
    if options.udp:
        try:
            ip_address(options.udp[0])
        except ValueError:
            parser.error("UDP requires a numeric peer address")
    if options.dns:
        if not loopback(options.dns[0]) and not options.authorize_remote:
            parser.error("remote names require --authorize-remote")
        try:
            ip_address(options.dns[1])
        except ValueError:
            parser.error("DNS expected answer must be an IP address")
    duration = options.seconds or PRESETS[options.duration]
    if not (1 <= options.every <= duration / 4 and 0.1 <= options.heartbeat <= 10
            and 0.1 <= options.timeout <= 60 and 0.1 <= options.idle < duration / 4):
        parser.error("intervals, idle and timeout are outside the allowed range")
    options.origin = options.origin.rstrip("/")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", choices=PRESETS, default="10m")
    parser.add_argument("--seconds", type=int, help="short local validation override")
    parser.add_argument("--origin", required=True, help="HTTPS root serving the deterministic /body/ endpoints")
    parser.add_argument("--ca", help="private test CA in PEM format")
    parser.add_argument("--proxy", help="explicit loopback HTTP proxy")
    parser.add_argument("--ws", help="WSS binary echo endpoint")
    parser.add_argument("--tcp", type=parse_address, help="long and fresh TCP binary echo peer")
    parser.add_argument("--udp", type=parse_address, help="native UDP binary echo peer via system routes")
    parser.add_argument("--dns", nargs=2, metavar=("NAME", "EXPECTED_IP"), help="system resolver probe")
    parser.add_argument("--authorize-remote", action="store_true", help="confirm authority over all supplied endpoints")
    parser.add_argument("--pid", type=int, help="process to observe for resource growth")
    parser.add_argument("--every", type=float, default=30, help="seconds between parallel download batches")
    parser.add_argument("--heartbeat", type=float, default=1)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--idle", type=float, default=60, help="seconds to pause all test traffic halfway through")
    parser.add_argument("--report", type=Path, required=True)
    options = parser.parse_args()
    validate(options, parser)
    report = asyncio.run(run(options))
    options.report.parent.mkdir(parents=True, exist_ok=True)
    options.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"pass": report["pass"], "tracks": len(report["tracks"]), "seconds": report["duration_seconds"]}))
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
