"""Start a controlled loopback fixture for soak_windows.py and reference clients."""

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from hypercorn.asyncio import serve
from hypercorn.config import Config

from soak_windows import SIZES, pattern


def certificate(folder):
    folder.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Yokaze local soak fixture")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    cert_file, key_file = folder / "soak.pem", folder / "soak.key"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_file, key_file


def fixture_app():
    bodies = {f"/body/{size}": pattern(size) for size in SIZES}

    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                await send({"type": f'{message["type"]}.complete'})
                if message["type"] == "lifespan.shutdown":
                    return
        if scope["type"] == "websocket":
            if scope["path"] != "/echo":
                await send({"type": "websocket.close", "code": 1008})
                return
            await receive()
            await send({"type": "websocket.accept"})
            while True:
                message = await receive()
                if message["type"] == "websocket.disconnect":
                    return
                await send({"type": "websocket.send", "bytes": message.get("bytes") or b""})
        body = bodies.get(scope["path"])
        status = 200 if body is not None else 404
        body = body or b""
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-length", str(len(body)).encode("ascii"))]})
        for offset in range(0, len(body), 65536):
            await send({"type": "http.response.body", "body": body[offset:offset + 65536], "more_body": True})
        await send({"type": "http.response.body", "body": b""})

    return app


async def tcp_echo(reader, writer):
    try:
        while data := await reader.read(4096):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.transport.sendto(data, address)


async def run(options):
    config = Config()
    config.bind = [f"127.0.0.1:{options.https_port}"]
    config.certfile, config.keyfile = map(str, certificate(options.folder))
    config.alpn_protocols = ["h2", "http/1.1"]
    config.keep_alive_timeout = 90
    origin = fixture_app()
    server = await asyncio.start_server(tcp_echo, "127.0.0.1", options.tcp_port)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(UdpEcho, local_addr=("127.0.0.1", options.udp_port),
                                                        family=socket.AF_INET)
    try:
        async with server:
            await serve(origin, config)
    finally:
        transport.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--https-port", type=int, default=18443)
    parser.add_argument("--tcp-port", type=int, default=18444)
    parser.add_argument("--udp-port", type=int, default=18445)
    asyncio.run(run(parser.parse_args()))
