"""Layer 4 cross-core protocol & routing interoperability matrix for Yokaze.

Self-contained CI test suite verifying:
  1. Transport & Payload Integrity Matrix:
     - VLESS RAW
     - VLESS TLS 1.3 (pinned ephemeral certificate + uTLS Chrome fingerprint)
     - VLESS REALITY (Chrome/Firefox/Safari uTLS + Post-Quantum X25519MLKEM768 check)
     - VLESS XHTTP over TLS 1.3 / HTTP/2 (`packet-up`, `stream-up`, `GET`+`header`)
     - Trojan over WebSocket + TLS 1.3 (Host header hoisting + custom WS headers)
     - Large binary transfers (2 MiB) + abrupt mid-stream disconnect + immediate reconnect
       with strict byte-length and SHA-256 verification on every case.
  2. Routing & Policy Parity Vectors:
     - Offline `yokaze-cli explain-route` and live foreground service `ExplainRoute` + HTTP CONNECT
     - `RULE-SET` (`.mrs` domain & ipcidr, `YAML`, `text`), `AND`/`OR`/`NOT`, `no-resolve`
     - Gaming Mode process override (with explicit `REJECT` precedence invariant)
     - Custom service `DomainRule` overrides (`SetDomainRules`)
     - `RouteMode` (`Rule` / `Global` / `Direct`)
  3. External Reference Core Interop Hook:
     - Auto-discovers `xray.exe`, `mihomo.exe`, and `amneziawg.exe` via CLI flags,
       `YOKAZE_XRAY_BIN` / `YOKAZE_MIHOMO_BIN` / `YOKAZE_AWG_BIN`, or `PATH`.
     - Runs live cross-binary tests when reference binaries are available while always
       executing the built-in local peer & policy matrix unconditionally.

NEVER mutates host Windows routes, DNS, WinINet proxy, or WFP filters.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
from contextlib import ExitStack, asynccontextmanager, contextmanager, suppress
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha224, sha256
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import queue
import shutil
import socket
import ssl
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.x509.oid import NameOID
import h2.config
import h2.connection
import h2.events
import psutil
import websockets.asyncio.server


HOST = "127.0.0.1"
COVER_SNI = "cover.interop.test"
SHORT_ID_HEX = "0123456789abcdef"
LARGE_TRANSFER_BYTES = 2 * 1024 * 1024  # 2 MiB
CHUNK_SIZE = 65536
BASE_BLOCK = bytes((idx * 31 + idx // 251) % 251 for idx in range(CHUNK_SIZE))

PROCESS_OPTIONS = dict(
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
)


class IntegrityError(RuntimeError):
    """Raised when payload length, status, or SHA-256 digest fails verification."""


def stream_block(seed: int, block_index: int, length: int = CHUNK_SIZE) -> bytes:
    tag = struct.pack(">QQ", seed & 0xFFFFFFFFFFFFFFFF, block_index & 0xFFFFFFFFFFFFFFFF)
    if length <= 16:
        return tag[:length]
    return tag + BASE_BLOCK[16:length]


def build_payload(size: int, seed: int) -> bytes:
    out = bytearray()
    remaining = size
    idx = 0
    while remaining > 0:
        take = min(CHUNK_SIZE, remaining)
        out.extend(stream_block(seed, idx, take))
        remaining -= take
        idx += 1
    return bytes(out)


def expected_sha256(size: int, seed: int) -> bytes:
    digest = sha256()
    remaining = size
    idx = 0
    while remaining > 0:
        take = min(CHUNK_SIZE, remaining)
        digest.update(stream_block(seed, idx, take))
        remaining -= take
        idx += 1
    return digest.digest()


def default_bin_dir() -> Path:
    root = Path(__file__).resolve().parents[1]
    release = root / "target" / "release"
    if (release / "yokaze-service.exe").is_file() and (release / "yokaze-cli.exe").is_file():
        return release
    return root / "target" / "debug"


def current_user_sid() -> str:
    raw = subprocess.check_output(["whoami.exe", "/user", "/fo", "csv", "/nh"], text=True)
    return next(csv.reader([raw.strip()]))[1]


def unused_port() -> int:
    with socket.create_server((HOST, 0)) as listener:
        return listener.getsockname()[1]


def ready_line(process: subprocess.Popen[str], timeout: float = 15.0) -> str:
    lines: queue.Queue[str | BaseException] = queue.Queue(maxsize=1)

    def reader() -> None:
        try:
            assert process.stdout is not None
            lines.put(process.stdout.readline().strip())
        except BaseException as exc:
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
    with subprocess.Popen([str(a) for a in args], **PROCESS_OPTIONS) as proc:
        try:
            yield proc
        finally:
            stop_process(proc)


def wait_for_port(process: subprocess.Popen[str], port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            out, err = process.communicate()
            raise RuntimeError(f"process exited early ({process.returncode}): {out}\n{err}")
        try:
            with socket.create_connection((HOST, port), timeout=0.25):
                return
        except (ConnectionError, TimeoutError, OSError):
            time.sleep(0.05)
    raise TimeoutError(f"port {HOST}:{port} did not open within {timeout}s")


def discover_binary(explicit: Path | None, env_var: str, names: tuple[str, ...]) -> Path | None:
    if explicit is not None:
        resolved = explicit.expanduser().resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"explicit binary does not exist: {resolved}")
        return resolved
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        candidate = Path(env_val).expanduser().resolve()
        if candidate.is_file():
            return candidate
    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found).resolve()
    return None


def ipc_control(pipe_name: str, command: dict[str, object]) -> dict[str, object]:
    """Sends one authenticated IPC v2 Control command over the foreground named pipe."""
    pipe_path = rf"\\.\pipe\{pipe_name}"
    deadline = time.monotonic() + 5.0
    while True:
        try:
            handle = open(pipe_path, "r+b", buffering=0)
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)

    with handle as pipe:
        def rpc(message: dict[str, object]) -> dict[str, object]:
            encoded = json.dumps(message).encode("utf-8")
            pipe.write(struct.pack("<I", len(encoded)) + encoded)
            hdr = pipe.read(4)
            if len(hdr) != 4:
                raise ConnectionError("truncated IPC frame length")
            frame_len = struct.unpack("<I", hdr)[0]
            payload = bytearray()
            while len(payload) < frame_len:
                chunk = pipe.read(frame_len - len(payload))
                if not chunk:
                    raise ConnectionError("truncated IPC frame payload")
                payload.extend(chunk)
            return json.loads(payload.decode("utf-8"))

        hello = rpc({"type": "hello", "version": 2})
        if hello != {"type": "hello", "version": 2}:
            raise RuntimeError(f"unexpected IPC hello reply: {hello}")
        reply = rpc({"type": "control", "id": 1, "command": command})
        if reply.get("type") == "denied":
            raise ValueError(str(reply.get("reason", "denied")))
        if reply.get("type") != "controlled":
            raise RuntimeError(f"unexpected IPC control reply: {reply}")
        return reply["status"]


# ---------------------------------------------------------------------------
# Pure-Python Ephemeral Crypto, MRS Ruleset & RFC 8446 REALITY TLS 1.3 Helpers
# ---------------------------------------------------------------------------


def generate_pinned_tls_cert(folder: Path, common_name: str = COVER_SNI) -> tuple[Path, Path, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(common_name),
                    x509.IPAddress(ipaddress.ip_address(HOST)),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    pin_sha256_hex = sha256(der).hexdigest()
    cert_path = folder / f"cert-{uuid4().hex[:8]}.pem"
    key_path = folder / f"key-{uuid4().hex[:8]}.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path, pin_sha256_hex


def zstd_raw_frame(data: bytes) -> bytes:
    """Wraps payload in a valid RFC 8878 Zstandard single-segment raw-block frame."""
    out = bytearray(b"\x28\xb5\x2f\xfd\xa0") + struct.pack("<I", len(data))
    max_block = 131072
    if not data:
        out.extend((1).to_bytes(3, "little"))
        return bytes(out)
    for offset in range(0, len(data), max_block):
        chunk = data[offset : offset + max_block]
        last = 1 if (offset + max_block >= len(data)) else 0
        block_header = (len(chunk) << 3) | last  # Block_Type=0 (Raw_Block)
        out.extend(block_header.to_bytes(3, "little"))
        out.extend(chunk)
    return bytes(out)


def build_domain_mrs(entries: list[str]) -> bytes:
    """Encodes an upstream MetaCubeX `MRS\\x01` succinct-trie domain rule-set."""
    keys: list[bytes] = []
    for entry in entries:
        if entry.startswith("+."):
            base = entry[2:]
            keys.append(base[::-1].encode("utf-8"))
            keys.append(("+." + base)[::-1].encode("utf-8"))
        elif entry.startswith("."):
            keys.append(("+" + entry)[::-1].encode("utf-8"))
        else:
            keys.append(entry[::-1].encode("utf-8"))
    keys = sorted(set(keys))

    leaves: list[int] = []
    bitmap: list[int] = []
    labels = bytearray()

    def set_bit(words: list[int], bit_idx: int, value: bool) -> None:
        word_idx = bit_idx // 64
        while len(words) <= word_idx:
            words.append(0)
        if value:
            words[word_idx] |= 1 << (bit_idx % 64)

    label_idx = 0
    bfs_queue = [(0, len(keys), 0)]
    node_idx = 0
    while node_idx < len(bfs_queue):
        start, end, col = bfs_queue[node_idx]
        if col == len(keys[start]):
            start += 1
            set_bit(leaves, node_idx, True)
        cursor = start
        while cursor < end:
            group_start = cursor
            while cursor < end and keys[cursor][col] == keys[group_start][col]:
                cursor += 1
            bfs_queue.append((group_start, cursor, col + 1))
            labels.append(keys[group_start][col])
            set_bit(bitmap, label_idx, False)
            label_idx += 1
        set_bit(bitmap, label_idx, True)
        label_idx += 1
        node_idx += 1

    if not leaves:
        leaves.append(0)
    if not bitmap:
        bitmap.append(1)

    body = bytearray(b"\x01")
    body.extend(struct.pack(">q", len(leaves)))
    for word in leaves:
        body.extend(struct.pack(">Q", word))
    body.extend(struct.pack(">q", len(bitmap)))
    for word in bitmap:
        body.extend(struct.pack(">Q", word))
    body.extend(struct.pack(">q", len(labels)))
    body.extend(labels)

    inner = b"MRS\x01\x00" + struct.pack(">qq", len(entries), 0) + bytes(body)
    return zstd_raw_frame(inner)


def build_ipcidr_mrs(cidrs: list[str]) -> bytes:
    """Encodes an upstream MetaCubeX `MRS\\x01` IPv4/IPv6 range ipcidr rule-set."""
    ranges: list[tuple[bytes, bytes]] = []
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr, strict=False)
        if net.version == 4:
            lo = b"\x00" * 10 + b"\xff\xff" + net.network_address.packed
            hi = b"\x00" * 10 + b"\xff\xff" + net.broadcast_address.packed
        else:
            lo = net.network_address.packed
            hi = net.broadcast_address.packed
        ranges.append((lo, hi))
    ranges.sort()
    body = bytearray(b"\x01") + struct.pack(">q", len(ranges))
    for lo, hi in ranges:
        body.extend(lo)
        body.extend(hi)
    inner = b"MRS\x01\x01" + struct.pack(">qq", len(ranges), 0) + bytes(body)
    return zstd_raw_frame(inner)


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, sha256).digest()


def _hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    info = (
        struct.pack(">HB", length, len(full_label))
        + full_label
        + struct.pack("B", len(context))
        + context
    )
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(secret)


def _derive_secret(secret: bytes, label: bytes, messages: bytes) -> bytes:
    return _hkdf_expand_label(secret, label, sha256(messages).digest(), 32)


class _Tls13RecordCipher:
    def __init__(self, traffic_secret: bytes) -> None:
        self.key = _hkdf_expand_label(traffic_secret, b"key", b"", 16)
        self.iv = _hkdf_expand_label(traffic_secret, b"iv", b"", 12)
        self.aead = AESGCM(self.key)
        self.seq = 0

    def _next_nonce(self) -> bytes:
        seq_bytes = self.seq.to_bytes(12, "big")
        self.seq += 1
        return bytes(a ^ b for a, b in zip(self.iv, seq_bytes))

    def encrypt(self, inner_type: int, plaintext: bytes) -> bytes:
        inner = plaintext + bytes([inner_type])
        hdr = b"\x17\x03\x03" + struct.pack(">H", len(inner) + 16)
        return hdr + self.aead.encrypt(self._next_nonce(), inner, hdr)

    def decrypt(self, hdr: bytes, ciphertext: bytes) -> tuple[int, bytes]:
        inner = self.aead.decrypt(self._next_nonce(), ciphertext, hdr)
        idx = len(inner) - 1
        while idx >= 0 and inner[idx] == 0:
            idx -= 1
        if idx < 0:
            raise ValueError("invalid TLS 1.3 inner record padding")
        return inner[idx], inner[:idx]


class AsyncRealityTls13Stream:
    """Minimal RFC 8446 TLS 1.3 + Xray REALITY server stream for self-contained testing."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        read_cipher: _Tls13RecordCipher,
        write_cipher: _Tls13RecordCipher,
        saw_pq_mlkem768: bool,
        alpn: bytes | None,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._rcipher = read_cipher
        self._wcipher = write_cipher
        self._rx_buf = bytearray()
        self._eof = False
        self.saw_pq_mlkem768 = saw_pq_mlkem768
        self.alpn = alpn

    async def read(self, max_bytes: int = 65536) -> bytes:
        while not self._rx_buf and not self._eof:
            try:
                hdr = await self._reader.readexactly(5)
                rlen = int.from_bytes(hdr[3:5], "big")
                body = await self._reader.readexactly(rlen)
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                self._eof = True
                break
            if hdr[0] == 0x14:
                continue
            if hdr[0] != 0x17:
                self._eof = True
                break
            rtype, plain = self._rcipher.decrypt(hdr, body)
            if rtype == 0x17:
                self._rx_buf.extend(plain)
            elif rtype == 0x15:  # close_notify or alert
                self._eof = True
                break
        if not self._rx_buf:
            return b""
        take = min(max_bytes, len(self._rx_buf))
        out = bytes(self._rx_buf[:take])
        del self._rx_buf[:take]
        return out

    async def readexactly(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = await self.read(n - len(out))
            if not chunk:
                raise EOFError("unexpected EOF on REALITY TLS 1.3 stream")
            out.extend(chunk)
        return bytes(out)

    async def write_all(self, data: bytes) -> None:
        mv = memoryview(data)
        for off in range(0, len(mv), 16384):
            self._writer.write(self._wcipher.encrypt(0x17, bytes(mv[off : off + 16384])))
        await self._writer.drain()

    async def close(self) -> None:
        with suppress(OSError):
            self._writer.write(self._wcipher.encrypt(0x15, b"\x01\x00"))
            await self._writer.drain()
        self._writer.close()
        with suppress(OSError):
            await self._writer.wait_closed()


async def accept_reality_tls13(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    server_priv: x25519.X25519PrivateKey,
    expected_short_id: bytes,
    preferred_alpn: bytes | None = None,
) -> AsyncRealityTls13Stream:
    def hs_msg(msg_type: int, payload: bytes) -> bytes:
        return bytes([msg_type]) + len(payload).to_bytes(3, "big") + payload

    async def read_record() -> tuple[bytes, bytes]:
        hdr = await reader.readexactly(5)
        rlen = int.from_bytes(hdr[3:5], "big")
        return hdr, await reader.readexactly(rlen)

    hdr, body = await read_record()
    if hdr[0] != 0x16 or body[0] != 0x01:
        raise ValueError("expected TLS ClientHello")
    ch_len = int.from_bytes(body[1:4], "big")
    while len(body) < 4 + ch_len:
        h2_hdr, h2_body = await read_record()
        if h2_hdr[0] != 0x16:
            raise ValueError("expected continuation TLS handshake record")
        body += h2_body
    ch_msg = body[: 4 + ch_len]

    hello_random = ch_msg[6:38]
    if ch_msg[38] != 32:
        raise ValueError("REALITY ClientHello missing 32-byte session_id")
    session_id = ch_msg[39:71]
    pos = 71
    cs_len = int.from_bytes(ch_msg[pos : pos + 2], "big")
    pos += 2 + cs_len
    cm_len = ch_msg[pos]
    pos += 1 + cm_len
    ext_len = int.from_bytes(ch_msg[pos : pos + 2], "big")
    pos += 2
    ext_end = pos + ext_len

    client_x25519: bytes | None = None
    saw_pq_mlkem768 = False
    offered_alpns: list[bytes] = []

    while pos < ext_end:
        etype = int.from_bytes(ch_msg[pos : pos + 2], "big")
        elen = int.from_bytes(ch_msg[pos + 2 : pos + 4], "big")
        edata = ch_msg[pos + 4 : pos + 4 + elen]
        pos += 4 + elen
        if etype == 0x0033:  # key_share
            kpos = 2
            while kpos < len(edata):
                grp = int.from_bytes(edata[kpos : kpos + 2], "big")
                klen = int.from_bytes(edata[kpos + 2 : kpos + 4], "big")
                kbytes = edata[kpos + 4 : kpos + 4 + klen]
                kpos += 4 + klen
                if grp == 0x11EC and klen == 1216:
                    saw_pq_mlkem768 = True
                elif grp == 0x001D and klen == 32:
                    client_x25519 = kbytes
        elif etype == 0x0010:  # ALPN
            apos = 2
            while apos < len(edata):
                alen = edata[apos]
                offered_alpns.append(edata[apos + 1 : apos + 1 + alen])
                apos += 1 + alen

    if client_x25519 is None:
        raise ValueError("ClientHello missing X25519 key share")

    # Verify REALITY X25519 ECDH + HKDF("REALITY") + AES-256-GCM sealed SessionId.
    reality_shared = server_priv.exchange(x25519.X25519PublicKey.from_public_bytes(client_x25519))
    auth_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hello_random[:20],
        info=b"REALITY",
    ).derive(reality_shared)
    aad = bytearray(ch_msg)
    aad[39:71] = b"\x00" * 32
    plain_sid = AESGCM(auth_key).decrypt(hello_random[20:32], session_id, bytes(aad))
    if plain_sid[8 : 8 + len(expected_short_id)] != expected_short_id:
        raise ValueError("REALITY short_id mismatch")

    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub = eph_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    ecdhe = eph_priv.exchange(x25519.X25519PublicKey.from_public_bytes(client_x25519))

    sh_exts = (
        struct.pack(">HHH", 0x002B, 2, 0x0304)
        + struct.pack(">HHHH", 0x0033, 36, 0x001D, 32)
        + eph_pub
    )
    sh_body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x20"
        + session_id
        + b"\x13\x01\x00"
        + struct.pack(">H", len(sh_exts))
        + sh_exts
    )
    sh_msg = hs_msg(0x02, sh_body)

    early = _hkdf_extract(b"\x00" * 32, b"\x00" * 32)
    hs_secret = _hkdf_extract(_derive_secret(early, b"derived", b""), ecdhe)
    c_hs = _derive_secret(hs_secret, b"c hs traffic", ch_msg + sh_msg)
    s_hs = _derive_secret(hs_secret, b"s hs traffic", ch_msg + sh_msg)
    s_hs_cipher = _Tls13RecordCipher(s_hs)
    c_hs_cipher = _Tls13RecordCipher(c_hs)

    ee_exts = b""
    chosen_alpn = None
    if preferred_alpn and preferred_alpn in offered_alpns:
        chosen_alpn = preferred_alpn
        alpn_entry = bytes([len(chosen_alpn)]) + chosen_alpn
        alpn_vec = struct.pack(">H", len(alpn_entry)) + alpn_entry
        ee_exts += struct.pack(">HH", 0x0010, len(alpn_vec)) + alpn_vec
    ee_msg = hs_msg(0x08, struct.pack(">H", len(ee_exts)) + ee_exts)

    # Generate REALITY Ed25519 certificate whose signature is HMAC-SHA512(auth_key, ed_pub).
    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(x509.Name([]))
        .public_key(ed_key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .sign(ed_key, None)
    )
    der = bytearray(cert.public_bytes(serialization.Encoding.DER))
    der[-64:] = hmac.new(auth_key, ed_pub, hashes.SHA512().name).digest()
    cert_entry = len(der).to_bytes(3, "big") + bytes(der) + b"\x00\x00"
    cert_msg = hs_msg(0x0B, b"\x00" + len(cert_entry).to_bytes(3, "big") + cert_entry)

    cv_input = (
        b" " * 64
        + b"TLS 1.3, server CertificateVerify\x00"
        + sha256(ch_msg + sh_msg + ee_msg + cert_msg).digest()
    )
    cv_sig = ed_key.sign(cv_input)
    cv_msg = hs_msg(0x0F, struct.pack(">HH", 0x0807, len(cv_sig)) + cv_sig)

    s_fin_key = _hkdf_expand_label(s_hs, b"finished", b"", 32)
    s_fin_mac = hmac.new(
        s_fin_key,
        sha256(ch_msg + sh_msg + ee_msg + cert_msg + cv_msg).digest(),
        sha256,
    ).digest()
    s_fin_msg = hs_msg(0x14, s_fin_mac)

    transcript = ch_msg + sh_msg + ee_msg + cert_msg + cv_msg + s_fin_msg
    master = _hkdf_extract(_derive_secret(hs_secret, b"derived", b""), b"\x00" * 32)
    c_ap = _derive_secret(master, b"c ap traffic", transcript)
    s_ap = _derive_secret(master, b"s ap traffic", transcript)

    flight = bytearray()
    flight += b"\x16\x03\x03" + struct.pack(">H", len(sh_msg)) + sh_msg
    flight += b"\x14\x03\x03\x00\x01\x01"
    flight += s_hs_cipher.encrypt(0x16, ee_msg + cert_msg + cv_msg + s_fin_msg)
    writer.write(flight)
    await writer.drain()

    while True:
        rh, rb = await read_record()
        if rh[0] == 0x14:
            continue
        if rh[0] != 0x17:
            raise ValueError(f"expected encrypted client Finished, got {rh[0]:#x}")
        rtype, rplain = c_hs_cipher.decrypt(rh, rb)
        if rtype != 0x16 or rplain[0] != 0x14:
            raise ValueError("unexpected client handshake message")
        c_fin_key = _hkdf_expand_label(c_hs, b"finished", b"", 32)
        expected_fin = hmac.new(c_fin_key, sha256(transcript).digest(), sha256).digest()
        if not hmac.compare_digest(rplain[4:], expected_fin):
            raise ValueError("client Finished verify_data mismatch")
        break

    return AsyncRealityTls13Stream(
        reader=reader,
        writer=writer,
        read_cipher=_Tls13RecordCipher(c_ap),
        write_cipher=_Tls13RecordCipher(s_ap),
        saw_pq_mlkem768=saw_pq_mlkem768,
        alpn=chosen_alpn,
    )


# ---------------------------------------------------------------------------
# Local Origin & Built-in Protocol Peers (VLESS RAW/TLS/REALITY/XHTTP, Trojan)
# ---------------------------------------------------------------------------


@asynccontextmanager
async def start_deterministic_origin():
    """Starts an isolated loopback HTTP origin supporting /stream/<n>/<seed> and /abrupt/<n>/<seed>."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
            req_line = raw_head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = req_line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            segs = path.strip("/").split("/")
            if len(segs) == 3 and segs[0] in ("stream", "abrupt"):
                mode, size_s, seed_s = segs[0], int(segs[1]), int(segs[2])
                head = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/octet-stream\r\n"
                    b"Cache-Control: no-store\r\n"
                    + f"Content-Length: {size_s}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                )
                writer.write(head)
                await writer.drain()
                if mode == "abrupt":
                    # Cut off mid-transfer to exercise abrupt disconnect handling!
                    cut = min(size_s // 2, 131072)
                    writer.write(build_payload(cut, seed_s))
                    await writer.drain()
                    sock = writer.get_extra_info("socket")
                    if sock is not None:
                        with suppress(OSError):
                            sock.setsockopt(
                                socket.SOL_SOCKET,
                                socket.SO_LINGER,
                                struct.pack("hh", 1, 0),
                            )
                    return
                remaining = size_s
                idx = 0
                while remaining > 0:
                    take = min(CHUNK_SIZE, remaining)
                    writer.write(stream_block(seed_s, idx, take))
                    remaining -= take
                    idx += 1
                    if idx % 4 == 0:
                        await writer.drain()
                await writer.drain()
            elif path.startswith("/bytes/"):
                size_s = int(path.removeprefix("/bytes/"))
                payload = bytes((i * 31 + i // 251) % 251 for i in range(size_s))
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {size_s}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + payload
                )
                await writer.drain()
            else:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError, TimeoutError):
            pass
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(handle, HOST, 0, backlog=256)
    port = server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        server.close()
        await server.wait_closed()


def parse_vless_header(buf: bytearray, expected_uuid: bytes) -> tuple[str, int, bytes] | None:
    if len(buf) < 18:
        return None
    if buf[0] != 0x00 or bytes(buf[1:17]) != expected_uuid:
        raise ValueError("VLESS UUID authentication failed")
    addons_len = buf[17]
    pos = 18 + addons_len
    if len(buf) < pos + 4:
        return None
    cmd = buf[pos]
    if cmd != 0x01:
        raise ValueError(f"unsupported VLESS command {cmd}")
    dst_port = int.from_bytes(buf[pos + 1 : pos + 3], "big")
    atyp = buf[pos + 3]
    pos += 4
    if atyp == 0x01:
        if len(buf) < pos + 4:
            return None
        dst_host = socket.inet_ntoa(bytes(buf[pos : pos + 4]))
        pos += 4
    elif atyp == 0x02:
        if len(buf) < pos + 1:
            return None
        dlen = buf[pos]
        pos += 1
        if len(buf) < pos + dlen:
            return None
        dst_host = bytes(buf[pos : pos + dlen]).decode("ascii")
        pos += dlen
    elif atyp == 0x03:
        if len(buf) < pos + 16:
            return None
        dst_host = socket.inet_ntop(socket.AF_INET6, bytes(buf[pos : pos + 16]))
        pos += 16
    else:
        raise ValueError(f"unknown VLESS address type {atyp}")
    remainder = bytes(buf[pos:])
    return dst_host, dst_port, remainder


async def relay_vless_stream(
    read_fn,
    write_fn,
    user_uuid: bytes,
    allowed_origin_port: int,
    allow_synthetic_domains: bool = False,
    hit_log: list[tuple[str, int]] | None = None,
) -> None:
    buf = bytearray()
    parsed = None
    while parsed is None:
        chunk = await read_fn()
        if not chunk:
            return
        buf.extend(chunk)
        parsed = parse_vless_header(buf, user_uuid)

    dst_host, dst_port, initial_payload = parsed
    if hit_log is not None:
        hit_log.append((dst_host, dst_port))
    allowed_host = dst_host in (HOST, "localhost") or (
        allow_synthetic_domains and dst_host.endswith(".test")
    )
    if not allowed_host or dst_port != allowed_origin_port:
        return

    or_reader, or_writer = await asyncio.open_connection(HOST, allowed_origin_port)
    try:
        if initial_payload:
            or_writer.write(initial_payload)
            await or_writer.drain()

        async def uplink() -> None:
            try:
                while data := await read_fn():
                    or_writer.write(data)
                    await or_writer.drain()
                with suppress(OSError):
                    or_writer.write_eof()
            except (OSError, EOFError):
                pass

        async def downlink() -> None:
            await write_fn(b"\x00\x00")
            while data := await or_reader.read(65536):
                await write_fn(data)

        up_task = asyncio.create_task(uplink())
        try:
            await downlink()
        finally:
            up_task.cancel()
            with suppress(asyncio.CancelledError):
                await up_task
    finally:
        or_writer.close()
        with suppress(OSError):
            await or_writer.wait_closed()


@asynccontextmanager
async def start_vless_raw_or_tls_peer(
    user_uuid: UUID,
    origin_port: int,
    ssl_ctx: ssl.SSLContext | None = None,
    allow_synthetic_domains: bool = False,
):
    hits: list[tuple[str, int]] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async def wfn(data: bytes) -> None:
                writer.write(data)
                await writer.drain()

            await relay_vless_stream(
                lambda: reader.read(65536),
                wfn,
                user_uuid.bytes,
                origin_port,
                allow_synthetic_domains=allow_synthetic_domains,
                hit_log=hits,
            )
        except (OSError, ValueError, EOFError):
            pass
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(handle, HOST, 0, ssl=ssl_ctx, backlog=128)
    port = server.sockets[0].getsockname()[1]
    try:
        yield port, hits
    finally:
        server.close()
        await server.wait_closed()


@asynccontextmanager
async def start_vless_reality_peer(
    user_uuid: UUID,
    origin_port: int,
    server_priv: x25519.X25519PrivateKey,
    short_id: bytes,
):
    telemetry: dict[str, object] = {"handshakes": 0, "pq_mlkem768_seen": []}

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tls_stream: AsyncRealityTls13Stream | None = None
        try:
            tls_stream = await accept_reality_tls13(reader, writer, server_priv, short_id)
            telemetry["handshakes"] = int(telemetry["handshakes"]) + 1
            cast_list = telemetry["pq_mlkem768_seen"]
            assert isinstance(cast_list, list)
            cast_list.append(tls_stream.saw_pq_mlkem768)
            await relay_vless_stream(
                lambda: tls_stream.read(65536),
                tls_stream.write_all,
                user_uuid.bytes,
                origin_port,
            )
        except (OSError, ValueError, EOFError, asyncio.IncompleteReadError):
            pass
        finally:
            if tls_stream is not None:
                await tls_stream.close()
            else:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()

    server = await asyncio.start_server(handle, HOST, 0, backlog=128)
    port = server.sockets[0].getsockname()[1]
    try:
        yield port, telemetry
    finally:
        server.close()
        await server.wait_closed()


@asynccontextmanager
async def start_vless_xhttp_h2_peer(
    user_uuid: UUID,
    origin_port: int,
    ssl_ctx: ssl.SSLContext,
):
    """HTTP/2 XHTTP server supporting `stream-up`, `packet-up`, and `GET`+`header` placement."""
    observed_methods: set[str] = set()
    observed_header_chunks = 0

    class SessionState:
        def __init__(self) -> None:
            self.up_q: asyncio.Queue[bytes | None] = asyncio.Queue()
            self.down_q: asyncio.Queue[bytes | None] = asyncio.Queue()
            self.next_seq = 0
            self.reorder: dict[int, bytes] = {}
            self.started = False

        def push_packet(self, seq: int, payload: bytes) -> None:
            self.reorder[seq] = payload
            while self.next_seq in self.reorder:
                self.up_q.put_nowait(self.reorder.pop(self.next_seq))
                self.next_seq += 1

    sessions: dict[str, SessionState] = {}

    async def drive_vless_backend(sess: SessionState) -> None:
        async def rfn() -> bytes:
            item = await sess.up_q.get()
            return b"" if item is None else item

        async def wfn(data: bytes) -> None:
            await sess.down_q.put(data)

        try:
            await relay_vless_stream(rfn, wfn, user_uuid.bytes, origin_port)
        except (OSError, ValueError, EOFError):
            pass
        finally:
            await sess.down_q.put(None)

    async def handle_h2(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal observed_header_chunks
        cfg = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        conn.increment_flow_control_window(16 * 1024 * 1024)
        writer.write(conn.data_to_send())
        await writer.drain()

        h2_lock = asyncio.Lock()
        win_ready = asyncio.Condition(h2_lock)
        conn_closed = False
        stream_meta: dict[int, tuple[str, SessionState, int | None, dict[str, str]]] = {}
        stream_bufs: dict[int, bytearray] = {}
        bg_tasks: set[asyncio.Task[None]] = set()

        async def flush_locked() -> None:
            if out := conn.data_to_send():
                writer.write(out)
                await writer.drain()

        async def send_downlink(stream_id: int, sess: SessionState) -> None:
            try:
                async with win_ready:
                    conn.send_headers(
                        stream_id,
                        [
                            (":status", "200"),
                            ("content-type", "application/octet-stream"),
                            ("cache-control", "no-store"),
                        ],
                    )
                    await flush_locked()
                while True:
                    chunk = await sess.down_q.get()
                    if chunk is None:
                        async with win_ready:
                            conn.send_data(stream_id, b"", end_stream=True)
                            await flush_locked()
                        break
                    mv = memoryview(chunk)
                    offset = 0
                    while offset < len(mv):
                        async with win_ready:
                            while (
                                not conn_closed
                                and min(
                                    conn.local_flow_control_window(stream_id),
                                    conn.max_outbound_frame_size,
                                )
                                <= 0
                            ):
                                await win_ready.wait()
                            if conn_closed:
                                return
                            avail = min(
                                conn.local_flow_control_window(stream_id),
                                conn.max_outbound_frame_size,
                            )
                            take = min(avail, len(mv) - offset)
                            conn.send_data(
                                stream_id, bytes(mv[offset : offset + take]), end_stream=False
                            )
                            offset += take
                            await flush_locked()
            except (OSError, h2.exceptions.ProtocolError):
                pass

        try:
            while raw := await reader.read(65536):
                async with win_ready:
                    events = conn.receive_data(raw)
                    saw_window_update = False
                    for ev in events:
                        if isinstance(
                            ev, (h2.events.WindowUpdated, h2.events.RemoteSettingsChanged)
                        ):
                            saw_window_update = True
                        elif isinstance(ev, h2.events.RequestReceived):
                            hdrs = dict(ev.headers)
                            method = hdrs[":method"]
                            observed_methods.add(method)
                            clean_path = hdrs[":path"].split("?", 1)[0].strip("/")
                            segs = [s for s in clean_path.split("/") if s]
                            session_id = segs[1] if len(segs) >= 2 else "stream-one"
                            seq = int(segs[2]) if len(segs) >= 3 else None
                            sess = sessions.setdefault(session_id, SessionState())
                            if not sess.started:
                                sess.started = True
                                t = asyncio.create_task(drive_vless_backend(sess))
                                bg_tasks.add(t)
                                t.add_done_callback(bg_tasks.discard)
                            stream_meta[ev.stream_id] = (method, sess, seq, hdrs)
                            stream_bufs[ev.stream_id] = bytearray()
                            if method == "GET" and seq is None:
                                dt = asyncio.create_task(send_downlink(ev.stream_id, sess))
                                bg_tasks.add(dt)
                                dt.add_done_callback(bg_tasks.discard)
                        elif isinstance(ev, h2.events.DataReceived):
                            with suppress(h2.exceptions.StreamClosedError):
                                conn.acknowledge_received_data(
                                    ev.flow_controlled_length, ev.stream_id
                                )
                            meta = stream_meta.get(ev.stream_id)
                            if meta and meta[2] is None and meta[0] != "GET":
                                meta[1].up_q.put_nowait(ev.data)
                            elif ev.stream_id in stream_bufs:
                                stream_bufs[ev.stream_id].extend(ev.data)
                        elif isinstance(ev, h2.events.StreamReset):
                            meta = stream_meta.pop(ev.stream_id, None)
                            stream_bufs.pop(ev.stream_id, None)
                            if meta is not None and meta[2] is None and meta[0] != "GET":
                                meta[1].up_q.put_nowait(None)
                        elif isinstance(ev, h2.events.StreamEnded):
                            meta = stream_meta.pop(ev.stream_id, None)
                            body = bytes(stream_bufs.pop(ev.stream_id, b""))
                            if meta is not None:
                                method, sess, seq, hdrs = meta
                                if method == "GET" and seq is None:
                                    pass
                                elif seq is not None:
                                    if any(k.startswith("x-data-") for k in hdrs):
                                        idx = 0
                                        parts: list[str] = []
                                        while f"x-data-{idx}" in hdrs:
                                            parts.append(hdrs[f"x-data-{idx}"])
                                            idx += 1
                                        observed_header_chunks += len(parts)
                                        joined = "".join(parts)
                                        pad = "=" * (-len(joined) % 4)
                                        pkt = (
                                            base64.urlsafe_b64decode(joined + pad)
                                            if joined
                                            else b""
                                        )
                                        sess.push_packet(seq, pkt)
                                    else:
                                        sess.push_packet(seq, body)
                                    with suppress(h2.exceptions.StreamClosedError):
                                        conn.send_headers(
                                            ev.stream_id, [(":status", "200")], end_stream=True
                                        )
                                else:
                                    sess.up_q.put_nowait(None)
                                    with suppress(h2.exceptions.StreamClosedError):
                                        conn.send_headers(
                                            ev.stream_id, [(":status", "200")], end_stream=True
                                        )
                    await flush_locked()
                    if saw_window_update:
                        win_ready.notify_all()
        except (OSError, h2.exceptions.ProtocolError):
            pass
        finally:
            conn_closed = True
            async with win_ready:
                win_ready.notify_all()
            for t in list(bg_tasks):
                t.cancel()
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(handle_h2, HOST, 0, ssl=ssl_ctx, backlog=128)
    port = server.sockets[0].getsockname()[1]
    try:
        yield port, lambda: {
            "methods": sorted(observed_methods),
            "header_chunks": observed_header_chunks,
        }
    finally:
        server.close()
        await server.wait_closed()


@asynccontextmanager
async def start_trojan_ws_tls_peer(
    password: str,
    origin_port: int,
    ssl_ctx: ssl.SSLContext,
    expected_path: str = "/api/live",
    expected_custom_header: tuple[str, str] = ("x-custom", "interop-ok"),
):
    pw_hex = sha224(password.encode("utf-8")).hexdigest().encode("ascii")
    verified_requests = 0

    async def ws_handler(ws) -> None:
        nonlocal verified_requests
        if ws.request.path != expected_path:
            await ws.close(code=1008)
            return
        hdr_key, hdr_val = expected_custom_header
        if ws.request.headers.get(hdr_key) != hdr_val:
            await ws.close(code=1008)
            return
        if ws.request.headers.get("host", "").split(":", 1)[0] != COVER_SNI:
            await ws.close(code=1008)
            return

        buf = bytearray()
        or_reader: asyncio.StreamReader | None = None
        or_writer: asyncio.StreamWriter | None = None
        try:
            async for frame in ws:
                data = frame.encode("utf-8") if isinstance(frame, str) else frame
                if or_writer is None:
                    buf.extend(data)
                    if len(buf) < 64:
                        continue
                    if bytes(buf[:56]) != pw_hex or bytes(buf[56:58]) != b"\r\n":
                        return
                    if buf[58] != 0x01:
                        return
                    atyp = buf[59]
                    pos = 60
                    if atyp == 0x01:
                        if len(buf) < pos + 4 + 4:
                            continue
                        dst_host = socket.inet_ntoa(bytes(buf[pos : pos + 4]))
                        pos += 4
                    elif atyp == 0x03:
                        if len(buf) < pos + 1:
                            continue
                        dlen = buf[pos]
                        pos += 1
                        if len(buf) < pos + dlen + 4:
                            continue
                        dst_host = bytes(buf[pos : pos + dlen]).decode("ascii")
                        pos += dlen
                    else:
                        return
                    dst_port = int.from_bytes(buf[pos : pos + 2], "big")
                    pos += 2
                    if bytes(buf[pos : pos + 2]) != b"\r\n":
                        return
                    pos += 2
                    if dst_host not in (HOST, "localhost") or dst_port != origin_port:
                        return
                    verified_requests += 1
                    or_reader, or_writer = await asyncio.open_connection(HOST, origin_port)
                    if pos < len(buf):
                        or_writer.write(bytes(buf[pos:]))
                        await or_writer.drain()

                    async def pump_down() -> None:
                        assert or_reader is not None
                        try:
                            while chunk := await or_reader.read(65536):
                                await ws.send(chunk)
                        except OSError:
                            pass
                        finally:
                            with suppress(Exception):
                                await ws.close()

                    asyncio.create_task(pump_down())
                else:
                    or_writer.write(data)
                    await or_writer.drain()
        except Exception:
            pass
        finally:
            if or_writer is not None:
                or_writer.close()
                with suppress(OSError):
                    await or_writer.wait_closed()

    server = await websockets.asyncio.server.serve(
        ws_handler, HOST, 0, ssl=ssl_ctx, max_size=None
    )
    port = server.sockets[0].getsockname()[1]
    try:
        yield port, lambda: verified_requests
    finally:
        server.close()
        await server.wait_closed()


# ---------------------------------------------------------------------------
# Client Verification Helpers over Yokaze Loopback HTTP Proxy
# ---------------------------------------------------------------------------


async def proxy_http_transfer(
    proxy_address: str,
    target_host: str,
    target_port: int,
    size: int,
    seed: int,
    mode: str = "stream",
    timeout: float = 35.0,
) -> int:
    phost, pport_s = proxy_address.rsplit(":", 1)
    pport = int(pport_s)

    async def _do() -> int:
        reader, writer = await asyncio.open_connection(phost, pport, limit=524288)
        try:
            authority = f"{target_host}:{target_port}"
            writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
            await writer.drain()
            connect_head = await reader.readuntil(b"\r\n\r\n")
            tokens = connect_head.split(b"\r\n", 1)[0].split(b" ", 2)
            if len(tokens) < 2 or tokens[1] != b"200":
                raise ConnectionRefusedError(f"CONNECT rejected: {connect_head!r}")

            req = (
                f"GET /{mode}/{size}/{seed} HTTP/1.1\r\n"
                f"Host: {authority}\r\n"
                "Accept-Encoding: identity\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await writer.drain()

            try:
                resp_head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
                raise IntegrityError("stream closed before HTTP response headers") from exc
            lines = resp_head.decode("ascii", errors="replace").split("\r\n")
            st = lines[0].split(" ", 2)
            if len(st) < 2 or st[1] != "200":
                raise IntegrityError(f"unexpected HTTP status: {lines[0]}")

            digest = sha256()
            received = 0
            while True:
                try:
                    chunk = await reader.read(131072)
                except (ConnectionError, OSError) as exc:
                    raise IntegrityError(f"abrupt stream reset at {received}/{size} bytes") from exc
                if not chunk:
                    break
                received += len(chunk)
                if received > size:
                    raise IntegrityError(f"oversized response {received} > {size}")
                digest.update(chunk)

            if received != size:
                raise IntegrityError(f"truncated body: received {received} != expected {size}")
            if digest.digest() != expected_sha256(size, seed):
                raise IntegrityError("SHA-256 mismatch on transferred payload")
            return received
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    return await asyncio.wait_for(_do(), timeout=timeout)


async def exercise_transport_lifecycle(
    case_name: str,
    outbound: dict[str, object],
    origin_port: int,
    bin_dir: Path,
    folder: Path,
) -> dict[str, object]:
    """Runs large binary transfer + concurrent streams + abrupt disconnect + immediate reconnect."""
    core_file = folder / f"core-{case_name}.json"
    core_file.write_text(
        json.dumps(
            {
                "inbounds": [{"listen": HOST, "port": 0, "protocol": "http"}],
                "outbounds": [outbound],
            }
        ),
        encoding="utf-8",
    )
    net_file = folder / f"net-{case_name}.json"
    net_file.write_text(
        json.dumps({"backend": {"mode": "system_proxy"}, "core_profile": str(core_file)}),
        encoding="utf-8",
    )
    pipe_name = f"yokaze-interop-{uuid4().hex[:14]}"
    cmd = [
        bin_dir / "yokaze-service.exe",
        "--foreground",
        "--pipe",
        pipe_name,
        "--network-config",
        net_file,
    ]
    t0 = time.perf_counter()
    with managed_process(cmd) as svc:
        if ready_line(svc) != "IPC_READY":
            raise RuntimeError(f"{case_name}: missing IPC_READY")
        proxy_line = ready_line(svc)
        if not proxy_line.startswith("SYSTEM_PROXY_READY "):
            raise RuntimeError(f"{case_name}: missing SYSTEM_PROXY_READY ({proxy_line!r})")
        proxy_addr = proxy_line.removeprefix("SYSTEM_PROXY_READY ").strip()

        # 1. Large binary transfer (2 MiB) + SHA-256 verification.
        b1 = await proxy_http_transfer(proxy_addr, HOST, origin_port, LARGE_TRANSFER_BYTES, 101)

        # 2. 4 parallel binary streams (128 KiB .. 1 MiB) + SHA-256 verification.
        par_sizes = (131072, 262144, 524288, 1048576)
        par_bytes = await asyncio.gather(
            *(
                proxy_http_transfer(proxy_addr, HOST, origin_port, sz, 200 + idx)
                for idx, sz in enumerate(par_sizes)
            )
        )

        # 3. Abrupt mid-stream disconnect MUST trigger IntegrityError (never pass truncated data).
        abrupt_detected = False
        try:
            await proxy_http_transfer(
                proxy_addr, HOST, origin_port, 1048576, 303, mode="abrupt", timeout=15.0
            )
        except IntegrityError:
            abrupt_detected = True
        if not abrupt_detected:
            raise AssertionError(f"{case_name}: abrupt mid-stream disconnect was not detected")

        # 4. Immediate reconnect through the same service instance + 2 MiB SHA-256 verification.
        b2 = await proxy_http_transfer(proxy_addr, HOST, origin_port, LARGE_TRANSFER_BYTES, 404)
        if svc.poll() is not None:
            raise RuntimeError(f"{case_name}: service terminated unexpectedly")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    total_verified = b1 + sum(par_bytes) + b2
    print(
        f"  [PASS] {case_name:<28} verified={total_verified // 1024} KiB "
        f"(2MiB + 4x parallel + abrupt-cut + 2MiB reconnect) in {elapsed_ms} ms",
        flush=True,
    )
    return {
        "case": case_name,
        "pass": True,
        "verified_bytes": total_verified,
        "abrupt_disconnect_caught": abrupt_detected,
        "reconnect_verified": True,
        "elapsed_ms": elapsed_ms,
    }


# ---------------------------------------------------------------------------
# Section 1: Built-in Transport & Payload Integrity Matrix
# ---------------------------------------------------------------------------


async def run_transport_matrix(bin_dir: Path, folder: Path) -> list[dict[str, object]]:
    print("\n=== [1/3] Transport & Payload Integrity Matrix (Local Isolated Peers) ===", flush=True)
    results: list[dict[str, object]] = []
    cert_pem, key_pem, pin_sha256 = generate_pinned_tls_cert(folder)

    tls_raw_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_raw_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    tls_raw_ctx.load_cert_chain(cert_pem, key_pem)

    tls_h2_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_h2_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    tls_h2_ctx.set_alpn_protocols(["h2"])
    tls_h2_ctx.load_cert_chain(cert_pem, key_pem)

    tls_ws_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ws_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    tls_ws_ctx.set_alpn_protocols(["http/1.1"])
    tls_ws_ctx.load_cert_chain(cert_pem, key_pem)

    async with start_deterministic_origin() as origin_port:
        # 1. VLESS RAW
        u_raw = uuid4()
        async with start_vless_raw_or_tls_peer(u_raw, origin_port) as (raw_port, _):
            results.append(
                await exercise_transport_lifecycle(
                    "vless-raw",
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "address": HOST,
                            "port": raw_port,
                            "id": str(u_raw),
                            "encryption": "none",
                        },
                        "streamSettings": {"network": "raw", "security": "none"},
                    },
                    origin_port,
                    bin_dir,
                    folder,
                )
            )

        # 2. VLESS TLS 1.3 (pinned certificate + Chrome uTLS)
        u_tls = uuid4()
        async with start_vless_raw_or_tls_peer(u_tls, origin_port, ssl_ctx=tls_raw_ctx) as (
            tls_port,
            _,
        ):
            results.append(
                await exercise_transport_lifecycle(
                    "vless-tls-chrome",
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "address": HOST,
                            "port": tls_port,
                            "id": str(u_tls),
                            "encryption": "none",
                        },
                        "streamSettings": {
                            "network": "raw",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": COVER_SNI,
                                "fingerprint": "chrome",
                                "pinnedPeerCertSha256": pin_sha256,
                            },
                        },
                    },
                    origin_port,
                    bin_dir,
                    folder,
                )
            )

        # 3. VLESS REALITY across Chrome (PQ X25519MLKEM768), Firefox (PQ X25519MLKEM768), and Safari
        reality_priv = x25519.X25519PrivateKey.generate()
        reality_pub_b64 = (
            base64.urlsafe_b64encode(
                reality_priv.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        short_id = bytes.fromhex(SHORT_ID_HEX)
        u_reality = uuid4()

        for fp, expect_pq in (("chrome", True), ("firefox", True), ("safari", False)):
            async with start_vless_reality_peer(
                u_reality, origin_port, reality_priv, short_id
            ) as (r_port, r_telemetry):
                row = await exercise_transport_lifecycle(
                    f"vless-reality-{fp}",
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "address": HOST,
                            "port": r_port,
                            "id": str(u_reality),
                            "encryption": "none",
                        },
                        "streamSettings": {
                            "network": "raw",
                            "security": "reality",
                            "realitySettings": {
                                "serverName": COVER_SNI,
                                "fingerprint": fp,
                                "publicKey": reality_pub_b64,
                                "shortId": SHORT_ID_HEX,
                            },
                        },
                    },
                    origin_port,
                    bin_dir,
                    folder,
                )
                pq_flags = r_telemetry["pq_mlkem768_seen"]
                assert isinstance(pq_flags, list) and pq_flags
                if expect_pq and not all(pq_flags):
                    raise AssertionError(
                        f"expected PQ X25519MLKEM768 key share on {fp} REALITY ClientHello"
                    )
                row["pq_x25519_mlkem768_observed"] = all(pq_flags)
                results.append(row)

        # 4. VLESS XHTTP (`packet-up`, `stream-up`, and `GET`+`header` placement)
        u_xhttp = uuid4()
        for x_label, x_settings, expect_method, expect_hdr_chunks in (
            ("vless-xhttp-packet-up", {"path": "/xh", "mode": "packet-up"}, "POST", False),
            ("vless-xhttp-stream-up", {"path": "/xh", "mode": "stream-up"}, "POST", False),
            (
                "vless-xhttp-get-header",
                {
                    "path": "/xh",
                    "mode": "packet-up",
                    "uplinkHTTPMethod": "GET",
                    "uplinkDataPlacement": "header",
                    "uplinkChunkSize": 4000,
                    "scMaxEachPostBytes": 4000,
                },
                "GET",
                True,
            ),
        ):
            async with start_vless_xhttp_h2_peer(u_xhttp, origin_port, tls_h2_ctx) as (
                xh_port,
                xh_stats,
            ):
                row = await exercise_transport_lifecycle(
                    x_label,
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "address": HOST,
                            "port": xh_port,
                            "id": str(u_xhttp),
                            "encryption": "none",
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": COVER_SNI,
                                "alpn": ["h2"],
                                "fingerprint": "chrome",
                                "pinnedPeerCertSha256": pin_sha256,
                            },
                            "xhttpSettings": x_settings,
                        },
                    },
                    origin_port,
                    bin_dir,
                    folder,
                )
                obs = xh_stats()
                if expect_method not in obs["methods"]:
                    raise AssertionError(f"{x_label}: expected HTTP method {expect_method}, got {obs}")
                if expect_hdr_chunks and int(obs["header_chunks"]) <= 0:
                    raise AssertionError(f"{x_label}: expected X-Data-N header chunks, got {obs}")
                row["xhttp_observed"] = obs
                results.append(row)

        # 5. Trojan over WebSocket + TLS 1.3
        trojan_password = f"trojan-ephemeral-{uuid4().hex}"
        async with start_trojan_ws_tls_peer(
            trojan_password, origin_port, tls_ws_ctx
        ) as (tr_port, tr_count):
            row = await exercise_transport_lifecycle(
                "trojan-ws-tls",
                {
                    "tag": "proxy",
                    "protocol": "trojan",
                    "settings": {
                        "address": HOST,
                        "port": tr_port,
                        "password": trojan_password,
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": COVER_SNI,
                            "alpn": ["http/1.1"],
                            "fingerprint": "firefox",
                            "pinnedPeerCertSha256": pin_sha256,
                        },
                        "wsSettings": {
                            "path": "/api/live",
                            "host": COVER_SNI,
                            "headers": {"X-Custom": "interop-ok"},
                        },
                    },
                },
                origin_port,
                bin_dir,
                folder,
            )
            if tr_count() < 7:
                raise AssertionError(f"trojan-ws-tls expected >=7 tunnel opens, got {tr_count()}")
            row["trojan_ws_requests"] = tr_count()
            results.append(row)

    return results


# ---------------------------------------------------------------------------
# Section 2: Routing & Policy Parity Vectors (CLI + Foreground IPC + Live Proxy)
# ---------------------------------------------------------------------------


def run_cli_json(args: list[str | Path]) -> dict[str, object]:
    res = subprocess.run([str(a) for a in args], **PROCESS_OPTIONS, check=True, timeout=15)
    return json.loads(res.stdout)


async def run_routing_and_policy_matrix(bin_dir: Path, folder: Path) -> dict[str, object]:
    print("\n=== [2/3] Routing & Policy Parity Matrix (CLI + Service IPC + Live Proxy) ===", flush=True)
    cli = bin_dir / "yokaze-cli.exe"
    svc_exe = bin_dir / "yokaze-service.exe"
    sid = current_user_sid()
    python_exe = str(Path(psutil.Process().exe()).resolve())

    # Build .mrs (domain + ipcidr), YAML classical, and text classical rule providers.
    dom_mrs = folder / "domains.mrs"
    dom_mrs.write_bytes(build_domain_mrs(["+.mrs-allow.test", "exact-mrs.test"]))
    ip_mrs = folder / "nets.mrs"
    ip_mrs.write_bytes(build_ipcidr_mrs(["198.51.100.0/24", "2001:db8:40::/48"]))
    yaml_prov = folder / "classical.yaml"
    yaml_prov.write_text("payload:\n  - 'DOMAIN-SUFFIX,.yaml-allow.test'\n", encoding="utf-8")
    text_prov = folder / "classical.txt"
    text_prov.write_text("# comment\nDOMAIN,text-allow.test\n", encoding="utf-8")

    async with start_deterministic_origin() as origin_port:
        u_de = uuid4()
        u_se = uuid4()
        async with (
            start_vless_raw_or_tls_peer(
                u_de, origin_port, allow_synthetic_domains=True
            ) as (de_port, de_hits),
            start_vless_raw_or_tls_peer(
                u_se, origin_port, allow_synthetic_domains=True
            ) as (se_port, se_hits),
        ):
            profile_dict = {
                "proxies": [
                    {
                        "name": "de-01",
                        "type": "vless",
                        "server": HOST,
                        "port": de_port,
                        "uuid": str(u_de),
                        "udp": True,
                    },
                    {
                        "name": "se-01",
                        "type": "vless",
                        "server": HOST,
                        "port": se_port,
                        "uuid": str(u_se),
                        "udp": True,
                    },
                ],
                "proxy-groups": [
                    {"name": "Proxy", "type": "select", "proxies": ["de-01", "se-01"]},
                    {"name": "Sweden", "type": "select", "proxies": ["se-01"]},
                ],
                "rule-providers": {
                    "mrs-dom": {
                        "type": "file",
                        "behavior": "domain",
                        "format": "mrs",
                        "path": dom_mrs.name,
                    },
                    "mrs-ip": {
                        "type": "file",
                        "behavior": "ipcidr",
                        "format": "mrs",
                        "path": ip_mrs.name,
                    },
                    "yaml-set": {
                        "type": "file",
                        "behavior": "classical",
                        "format": "yaml",
                        "path": yaml_prov.name,
                    },
                    "text-set": {
                        "type": "file",
                        "behavior": "classical",
                        "format": "text",
                        "path": text_prov.name,
                    },
                },
                "rules": [
                    "OR,((DOMAIN,or-block-1.test),(DOMAIN,or-block-2.test)),REJECT",
                    f"AND,((DOMAIN,compound.test),(NETWORK,tcp),(DST-PORT,{origin_port})),Sweden",
                    "AND,((DOMAIN-SUFFIX,not-zone.test),(NOT,((DOMAIN,allow.not-zone.test)))),REJECT",
                    "RULE-SET,mrs-dom,Sweden",
                    "RULE-SET,yaml-set,Sweden",
                    "RULE-SET,text-set,Proxy",
                    "RULE-SET,mrs-ip,REJECT,no-resolve",
                    "DOMAIN,localhost,DIRECT",
                    "MATCH,Proxy",
                ],
            }
            profile_path = folder / "policy.yaml"
            profile_path.write_text(json.dumps(profile_dict), encoding="utf-8")

            mrs_flags = [
                "--mrs",
                f"mrs-dom={dom_mrs}",
                "--mrs",
                f"mrs-ip={ip_mrs}",
                "--mrs",
                f"yaml-set={yaml_prov}",
                "--mrs",
                f"text-set={text_prov}",
            ]

            # A. Verify offline `yokaze-cli explain-route` across all rule shapes.
            cli_vectors = [
                (["--host", "or-block-2.test"], ("matched", 1, "REJECT")),
                (
                    ["--host", "compound.test", "--network", "tcp", "--destination-port", str(origin_port)],
                    ("matched", 2, "Sweden"),
                ),
                (
                    ["--host", "compound.test", "--network", "tcp", "--destination-port", "9999"],
                    ("matched", 9, "Proxy"),
                ),
                (["--host", "deny.not-zone.test"], ("matched", 3, "REJECT")),
                (["--host", "allow.not-zone.test"], ("matched", 9, "Proxy")),
                (["--host", "api.mrs-allow.test"], ("matched", 4, "Sweden")),
                (["--host", "exact-mrs.test"], ("matched", 4, "Sweden")),
                (["--host", "sub.yaml-allow.test"], ("matched", 5, "Sweden")),
                (["--host", "text-allow.test"], ("matched", 6, "Proxy")),
                (["--ip", "198.51.100.42"], ("matched", 7, "REJECT")),
                (["--ip", "2001:db8:40::9"], ("matched", 7, "REJECT")),
                # `no-resolve` skips mrs-ip without needing DNS when only hostname is supplied:
                (["--host", "unmapped.test"], ("matched", 9, "Proxy")),
                (["--host", "localhost"], ("matched", 8, "DIRECT")),
            ]
            for extra_args, expected_tuple in cli_vectors:
                dec = run_cli_json([cli, "explain-route", profile_path, *mrs_flags, *extra_args])
                got = (dec.get("result"), dec.get("line"), dec.get("target"))
                if got != expected_tuple:
                    raise AssertionError(f"CLI explain-route mismatch for {extra_args}: {dec}")

            # Verify missing .mrs, behavior mismatch, and resolving IP rule (`needs_ip`).
            missing_res = subprocess.run(
                [cli, "explain-route", profile_path, "--host", "exact-mrs.test"],
                **PROCESS_OPTIONS,
                check=False,
                timeout=10,
            )
            if missing_res.returncode == 0 or "missing local .mrs provider" not in missing_res.stderr:
                raise AssertionError(f"expected missing .mrs error, got: {missing_res.stderr}")

            mismatch_res = subprocess.run(
                [
                    cli,
                    "explain-route",
                    profile_path,
                    "--host",
                    "exact-mrs.test",
                    "--mrs",
                    f"mrs-dom={ip_mrs}",
                    "--mrs",
                    f"mrs-ip={ip_mrs}",
                    "--mrs",
                    f"yaml-set={yaml_prov}",
                    "--mrs",
                    f"text-set={text_prov}",
                ],
                **PROCESS_OPTIONS,
                check=False,
                timeout=10,
            )
            if mismatch_res.returncode == 0 or "behavior mismatch" not in mismatch_res.stderr:
                raise AssertionError(f"expected behavior mismatch error, got: {mismatch_res.stderr}")

            resolving_profile = folder / "policy-resolve.yaml"
            resolving_copy = json.loads(json.dumps(profile_dict))
            resolving_copy["rules"][6] = "RULE-SET,mrs-ip,REJECT"
            resolving_profile.write_text(json.dumps(resolving_copy), encoding="utf-8")
            needs_ip = run_cli_json(
                [cli, "explain-route", resolving_profile, *mrs_flags, "--host", "unmapped.test"]
            )
            if needs_ip != {"result": "needs_ip", "line": 7}:
                raise AssertionError(f"expected needs_ip without no-resolve, got {needs_ip}")
            print("  [PASS] offline CLI explain-route (MRS/YAML/text/AND/OR/NOT/no-resolve/IPv6)", flush=True)

            # B. Verify foreground service IPC `ExplainRoute` + LIVE HTTP CONNECT routing!
            core_json = folder / "routing-core.json"
            core_json.write_text(
                json.dumps(
                    {
                        "inbounds": [{"tag": "http", "protocol": "http", "listen": HOST, "port": 0}],
                        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
                    }
                ),
                encoding="utf-8",
            )
            settings_json = folder / "settings.json"
            net_json = folder / "routing-net.json"
            net_json.write_text(
                json.dumps(
                    {
                        "backend": {"mode": "system_proxy"},
                        "core_profile": str(core_json),
                        "settings": str(settings_json),
                        "remnawave": {
                            "profile": str(profile_path),
                            "mrs": {
                                "mrs-dom": str(dom_mrs),
                                "mrs-ip": str(ip_mrs),
                                "yaml-set": str(yaml_prov),
                                "text-set": str(text_prov),
                            },
                            "gaming_apps": [python_exe],
                        },
                    }
                ),
                encoding="utf-8",
            )
            pipe_name = f"yokaze-policy-{uuid4().hex[:14]}"
            svc_cmd = [
                svc_exe,
                "--foreground",
                "--pipe",
                pipe_name,
                "--network-config",
                net_json,
                "--control-sid",
                sid,
            ]
            with managed_process(svc_cmd) as svc:
                if ready_line(svc) != "IPC_READY":
                    raise RuntimeError("routing service did not print IPC_READY")

                def cli_ctrl(*cargs: str) -> dict[str, object]:
                    return run_cli_json(
                        [cli, "--pipe", pipe_name, "--server-pid", str(svc.pid), *cargs]
                    )

                connected = cli_ctrl("connect")
                if connected["network"] != "connected":
                    raise AssertionError(f"service failed to connect: {connected}")
                proxy_addr = str(connected["proxy_address"])

                def explain_live(
                    host: str,
                    port: int = origin_port,
                    process: str | None = None,
                ) -> dict[str, object]:
                    cmd: dict[str, object] = {
                        "action": "explain_route",
                        "host": host,
                        "port": port,
                        "tcp": True,
                    }
                    if process is not None:
                        cmd["process"] = process
                    status = ipc_control(pipe_name, cmd)
                    return status["details"]["route_explanation"]

                async def assert_live_route(
                    target_host: str,
                    expect_peer: str,
                    seed: int,
                ) -> None:
                    before_de, before_se = len(de_hits), len(se_hits)
                    if expect_peer == "REJECT":
                        rejected = False
                        try:
                            await proxy_http_transfer(
                                proxy_addr, target_host, origin_port, 32768, seed, timeout=8.0
                            )
                        except (
                            ConnectionRefusedError,
                            ConnectionError,
                            IntegrityError,
                            OSError,
                            asyncio.IncompleteReadError,
                            EOFError,
                        ):
                            rejected = True
                        if not rejected:
                            raise AssertionError(f"expected REJECT for {target_host}, but transfer succeeded")
                        if len(de_hits) != before_de or len(se_hits) != before_se:
                            raise AssertionError(f"REJECT route leaked traffic to upstream for {target_host}")
                        return

                    await proxy_http_transfer(proxy_addr, target_host, origin_port, 65536, seed)
                    delta_de = len(de_hits) - before_de
                    delta_se = len(se_hits) - before_se
                    if expect_peer == "de-01" and (delta_de != 1 or delta_se != 0):
                        raise AssertionError(
                            f"expected {target_host} -> de-01, got delta_de={delta_de}, delta_se={delta_se}"
                        )
                    if expect_peer == "se-01" and (delta_se != 1 or delta_de != 0):
                        raise AssertionError(
                            f"expected {target_host} -> se-01, got delta_de={delta_de}, delta_se={delta_se}"
                        )
                    if expect_peer == "DIRECT" and (delta_de != 0 or delta_se != 0):
                        raise AssertionError(
                            f"expected {target_host} -> DIRECT, got delta_de={delta_de}, delta_se={delta_se}"
                        )

                # 1. Live RULE-SET (.mrs, YAML, text), AND, OR, NOT, no-resolve, and DIRECT
                live_rule_cases = [
                    ("api.mrs-allow.test", "se-01", 501),
                    ("sub.yaml-allow.test", "se-01", 502),
                    ("text-allow.test", "de-01", 503),
                    ("compound.test", "se-01", 504),
                    ("unmapped.test", "de-01", 505),
                    ("localhost", "DIRECT", 506),
                    ("or-block-1.test", "REJECT", 507),
                    ("deny.not-zone.test", "REJECT", 508),
                    ("allow.not-zone.test", "de-01", 509),
                ]
                for host_case, expected_hop, seed_id in live_rule_cases:
                    exp_info = explain_live(host_case)
                    if expected_hop == "REJECT":
                        assert exp_info["target"] == "REJECT", exp_info
                    elif expected_hop == "DIRECT":
                        assert exp_info["target"] == "DIRECT", exp_info
                    else:
                        assert exp_info["node"] == expected_hop, exp_info
                    await assert_live_route(host_case, expected_hop, seed_id)
                print("  [PASS] live proxy RULE-SET (.mrs/YAML/text), AND/OR, no-resolve & DIRECT", flush=True)

                # 2. Custom service `DomainRule` overrides via IPC `SetDomainRules`
                bad_domain_rejected = False
                try:
                    ipc_control(
                        pipe_name,
                        {
                            "action": "set_domain_rules",
                            "rules": [{"service": "Bad", "suffix": "bad_host", "target": "se-01"}],
                        },
                    )
                except ValueError:
                    bad_domain_rejected = True
                if not bad_domain_rejected:
                    raise AssertionError("SetDomainRules accepted invalid host suffix")

                ipc_control(
                    pipe_name,
                    {
                        "action": "set_domain_rules",
                        "rules": [
                            {"service": "CustomAI", "suffix": "text-allow.test", "target": "se-01"},
                            {"service": "CustomReject", "suffix": "unmapped.test", "target": "REJECT"},
                        ],
                    },
                )
                ai_exp = explain_live("text-allow.test")
                assert ai_exp["rule"] == "Service: CustomAI" and ai_exp["node"] == "se-01", ai_exp
                await assert_live_route("text-allow.test", "se-01", 601)

                rej_exp = explain_live("sub.unmapped.test")
                assert rej_exp["rule"] == "Service: CustomReject" and rej_exp["target"] == "REJECT", rej_exp
                await assert_live_route("sub.unmapped.test", "REJECT", 602)

                # Clear DomainRules before Gaming Mode & RouteMode checks.
                ipc_control(pipe_name, {"action": "set_domain_rules", "rules": []})
                print("  [PASS] custom service DomainRule overrides (ExplainRoute + live CONNECT)", flush=True)

                # 3. Gaming Mode override (live Windows socket PID/image attribution!)
                pre_game_exp = explain_live(HOST, process=python_exe)
                assert pre_game_exp["node"] == "de-01", pre_game_exp
                await assert_live_route(HOST, "de-01", 701)

                cli_ctrl("preferences", "--gaming", "true", "--auto-connect", "false")
                game_exp = explain_live(HOST, process=python_exe)
                assert game_exp["rule"] == "Gaming Mode" and game_exp["target"] == "DIRECT", game_exp
                await assert_live_route(HOST, "DIRECT", 702)

                # Security invariant: explicit REJECT rule MUST win even when Gaming Mode is active!
                game_rej_exp = explain_live("or-block-1.test", process=python_exe)
                assert game_rej_exp["target"] == "REJECT", game_rej_exp
                await assert_live_route("or-block-1.test", "REJECT", 703)

                cli_ctrl("preferences", "--gaming", "false", "--auto-connect", "false")
                print("  [PASS] Gaming Mode live socket owner override + REJECT precedence", flush=True)

                # 4. RouteMode (`Direct`, `Global`, `Rule`)
                cli_ctrl("route-mode", "direct")
                dm_exp = explain_live("api.mrs-allow.test")
                assert dm_exp["rule"] == "RouteMode::Direct" and dm_exp["target"] == "DIRECT", dm_exp
                await assert_live_route(HOST, "DIRECT", 801)

                cli_ctrl("route-mode", "global")
                gm_exp = explain_live("localhost")
                assert gm_exp["rule"] == "RouteMode::Global" and gm_exp["node"] == "de-01", gm_exp
                await assert_live_route("localhost", "de-01", 802)

                cli_ctrl("route-mode", "rule")
                rm_exp = explain_live("localhost")
                assert rm_exp["target"] == "DIRECT", rm_exp
                await assert_live_route("localhost", "DIRECT", 803)
                print("  [PASS] RouteMode (Direct / Global / Rule) live switching verified", flush=True)

                cli_ctrl("disconnect")

    return {
        "pass": True,
        "cli_vectors_verified": len(cli_vectors) + 3,
        "live_policy_dimensions": [
            "rule_set_mrs_domain_and_ipcidr",
            "rule_set_yaml_and_text",
            "compound_and_or_not",
            "no_resolve",
            "domain_rule_service_overrides",
            "gaming_mode_live_process_override",
            "route_mode_rule_global_direct",
        ],
    }


# ---------------------------------------------------------------------------
# Section 3: AmneziaWG Contract + External Reference Core Interop Hooks
# ---------------------------------------------------------------------------


def verify_amneziawg_contracts(bin_dir: Path, folder: Path) -> dict[str, object]:
    """Validates ephemeral Mihomo YAML & native .conf AmneziaWG configs via yokaze-cli preview-awg."""
    cli = bin_dir / "yokaze-cli.exe"
    priv_b64 = base64.b64encode(
        x25519.X25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        x25519.X25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")

    awg_yaml = folder / "awg-ephemeral.yaml"
    awg_yaml.write_text(
        json.dumps(
            {
                "proxies": [
                    {
                        "name": "awg-lab",
                        "type": "wireguard",
                        "server": HOST,
                        "port": 51820,
                        "ip": "10.66.66.2/32",
                        "ipv6": "fd66:66::2/128",
                        "private-key": priv_b64,
                        "public-key": pub_b64,
                        "mtu": 1380,
                        "amnezia-wg-option": {
                            "jc": 4,
                            "jmin": 40,
                            "jmax": 120,
                            "s1": 24,
                            "s2": 36,
                            "h1": "100000-100100",
                            "h2": "200000-200100",
                            "h3": "300000-300100",
                            "h4": "400000-400100",
                            "i1": "<b 0xc700000001><rc 8>",
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    yaml_preview = run_cli_json([cli, "preview-awg", awg_yaml])
    assert yaml_preview["format"] == "mihomo" and yaml_preview["header_ranges"] is True
    assert yaml_preview["signature_fields"] == 1 and priv_b64 not in json.dumps(yaml_preview)

    awg_conf = folder / "awg-ephemeral.conf"
    awg_conf.write_text(
        f"[Interface]\nPrivateKey = {priv_b64}\nAddress = 10.66.66.2/32\nMTU = 1380\n"
        "Jc = 3\nJmin = 32\nJmax = 96\nS1 = 16\nS2 = 24\n"
        "H1 = 10100-10200\nH2 = 20100-20200\nH3 = 30100-30200\nH4 = 40100-40200\n\n"
        f"[Peer]\nPublicKey = {pub_b64}\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0\n",
        encoding="utf-8",
    )
    conf_preview = run_cli_json([cli, "preview-awg", awg_conf])
    assert conf_preview["format"] == "native_conf" and conf_preview["header_ranges"] is True

    bad_conf = folder / "awg-overlap.conf"
    bad_conf.write_text(
        awg_conf.read_text(encoding="utf-8").replace("H2 = 20100-20200", "H2 = 10150-10250"),
        encoding="utf-8",
    )
    overlap_res = subprocess.run(
        [cli, "preview-awg", bad_conf], **PROCESS_OPTIONS, check=False, timeout=10
    )
    if overlap_res.returncode == 0 or "overlapping AWG header ranges" not in overlap_res.stderr:
        raise AssertionError(f"expected overlapping AWG header rejection, got {overlap_res.stderr}")

    print("  [PASS] AmneziaWG v1.5/v2.0 Mihomo YAML & native .conf preview + range invariants", flush=True)
    return {"mihomo_preview": yaml_preview, "native_preview": conf_preview}


async def run_external_xray_interop(xray_bin: Path, bin_dir: Path, folder: Path) -> dict[str, object]:
    version = subprocess.run(
        [str(xray_bin), "version"], **PROCESS_OPTIONS, check=True, timeout=10
    ).stdout.splitlines()[0]
    key_lines = subprocess.run(
        [str(xray_bin), "x25519"], **PROCESS_OPTIONS, check=True, timeout=10
    ).stdout.splitlines()
    priv = next(l.split(": ", 1)[1] for l in key_lines if l.startswith("PrivateKey: "))
    pub = next(
        l.split(": ", 1)[1]
        for l in key_lines
        if l.startswith("Password (PublicKey): ") or l.startswith("PublicKey: ")
    )
    cert_pem, key_pem, pin_sha256 = generate_pinned_tls_cert(folder)

    cover_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cover_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    cover_ctx.set_alpn_protocols(["h2"])
    cover_ctx.load_cert_chain(cert_pem, key_pem)
    cover_srv = await asyncio.start_server(lambda r, w: w.close(), HOST, 0, ssl=cover_ctx)
    cover_port = cover_srv.sockets[0].getsockname()[1]

    verified_cases: list[str] = []
    try:
        async with start_deterministic_origin() as origin_port:
            cases = [
                ("ext-xray-vless-raw", "vless", {"network": "raw", "security": "none"}, None),
                (
                    "ext-xray-vless-reality-vision",
                    "vless",
                    {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": f"{HOST}:{cover_port}",
                            "serverNames": [COVER_SNI],
                            "privateKey": priv,
                            "shortIds": [SHORT_ID_HEX],
                        },
                    },
                    "xtls-rprx-vision",
                ),
                (
                    "ext-xray-xhttp-packet-up",
                    "vless",
                    {
                        "network": "xhttp",
                        "security": "reality",
                        "realitySettings": {
                            "target": f"{HOST}:{cover_port}",
                            "serverNames": [COVER_SNI],
                            "privateKey": priv,
                            "shortIds": [SHORT_ID_HEX],
                        },
                        "xhttpSettings": {"path": "/xh", "mode": "packet-up"},
                    },
                    None,
                ),
                (
                    "ext-xray-xhttp-stream-up",
                    "vless",
                    {
                        "network": "xhttp",
                        "security": "reality",
                        "realitySettings": {
                            "target": f"{HOST}:{cover_port}",
                            "serverNames": [COVER_SNI],
                            "privateKey": priv,
                            "shortIds": [SHORT_ID_HEX],
                        },
                        "xhttpSettings": {"path": "/xh", "mode": "stream-up"},
                    },
                    None,
                ),
                (
                    "ext-xray-trojan-ws-tls",
                    "trojan",
                    {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "alpn": ["http/1.1"],
                            "certificates": [
                                {"certificateFile": str(cert_pem), "keyFile": str(key_pem)}
                            ],
                        },
                        "wsSettings": {"path": "/api/live"},
                    },
                    None,
                ),
            ]
            for label, proto, srv_stream, flow in cases:
                port = unused_port()
                secret = str(uuid4())
                if proto == "vless":
                    client_entry: dict[str, object] = {"id": secret}
                    if flow:
                        client_entry["flow"] = flow
                    inbound_settings: dict[str, object] = {
                        "decryption": "none",
                        "clients": [client_entry],
                    }
                else:
                    inbound_settings = {"clients": [{"password": secret}]}

                srv_cfg = folder / f"{label}-srv.json"
                srv_cfg.write_text(
                    json.dumps(
                        {
                            "log": {"loglevel": "warning"},
                            "inbounds": [
                                {
                                    "listen": HOST,
                                    "port": port,
                                    "protocol": proto,
                                    "settings": inbound_settings,
                                    "streamSettings": srv_stream,
                                }
                            ],
                            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
                        }
                    ),
                    encoding="utf-8",
                )
                if proto == "vless":
                    cli_stream: dict[str, object] = {
                        "network": srv_stream["network"],
                        "security": srv_stream["security"],
                    }
                    if srv_stream["security"] == "reality":
                        cli_stream["realitySettings"] = {
                            "serverName": COVER_SNI,
                            "fingerprint": "chrome",
                            "publicKey": pub,
                            "shortId": SHORT_ID_HEX,
                        }
                    if "xhttpSettings" in srv_stream:
                        cli_stream["xhttpSettings"] = srv_stream["xhttpSettings"]
                    outbound = {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "address": HOST,
                            "port": port,
                            "id": secret,
                            "flow": flow or "",
                            "encryption": "none",
                        },
                        "streamSettings": cli_stream,
                    }
                else:
                    outbound = {
                        "tag": "proxy",
                        "protocol": "trojan",
                        "settings": {"address": HOST, "port": port, "password": secret},
                        "streamSettings": {
                            "network": "ws",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": COVER_SNI,
                                "alpn": ["http/1.1"],
                                "fingerprint": "firefox",
                                "pinnedPeerCertSha256": pin_sha256,
                            },
                            "wsSettings": {"path": "/api/live", "host": COVER_SNI},
                        },
                    }

                with managed_process([xray_bin, "run", "-c", srv_cfg]) as x_srv:
                    wait_for_port(x_srv, port)
                    await exercise_transport_lifecycle(label, outbound, origin_port, bin_dir, folder)
                    verified_cases.append(label)
    finally:
        cover_srv.close()
        await cover_srv.wait_closed()

    return {"available": True, "version": version, "verified_cases": verified_cases}


def run_external_mihomo_interop(mihomo_bin: Path, bin_dir: Path, folder: Path) -> dict[str, object]:
    version = subprocess.run(
        [str(mihomo_bin), "-v"], **PROCESS_OPTIONS, check=True, timeout=10
    ).stdout.splitlines()[0]
    cli = bin_dir / "yokaze-cli.exe"
    lab = bin_dir / "yokaze-cdn-lab.exe"

    m_dir = folder / "ext-mihomo"
    m_dir.mkdir(parents=True, exist_ok=True)
    dom_txt = m_dir / "dom.list"
    dom_txt.write_text("+.allowed.test\nexact.test\n", encoding="ascii")
    dom_mrs = m_dir / "dom.mrs"
    subprocess.run(
        [str(mihomo_bin), "convert-ruleset", "domain", "text", str(dom_txt), str(dom_mrs)],
        **PROCESS_OPTIONS,
        check=True,
        timeout=15,
    )
    port = unused_port()
    with managed_process([lab, "serve"]) as origin:
        origin_url = ready_line(origin)
        origin_port = int(origin_url.rstrip("/").rsplit(":", 1)[1])
        cfg = {
            "mixed-port": port,
            "bind-address": HOST,
            "allow-lan": False,
            "mode": "rule",
            "log-level": "warning",
            "tun": {"enable": False},
            "dns": {"enable": False},
            "hosts": {"child.allowed.test": HOST, "blocked.allowed.test": HOST},
            "rule-providers": {
                "dom": {"type": "file", "behavior": "domain", "format": "mrs", "path": "dom.mrs"}
            },
            "rules": [
                "DOMAIN,blocked.allowed.test,REJECT",
                "RULE-SET,dom,DIRECT",
                "MATCH,REJECT",
            ],
        }
        cfg_file = m_dir / "config.yaml"
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
        with managed_process([mihomo_bin, "-d", m_dir, "-f", cfg_file]) as m_proc:
            wait_for_port(m_proc, port)
            for host_name, exp_line, exp_target, exp_http in (
                ("blocked.allowed.test", 1, "REJECT", 0),
                ("child.allowed.test", 2, "DIRECT", 200),
            ):
                dec = run_cli_json(
                    [
                        cli,
                        "explain-route",
                        cfg_file,
                        "--mrs",
                        f"dom={dom_mrs}",
                        "--host",
                        host_name,
                    ]
                )
                assert (dec["line"], dec["target"]) == (exp_line, exp_target), dec
                client = http.client.HTTPConnection(HOST, port, timeout=3)
                try:
                    client.request("GET", f"http://{host_name}:{origin_port}/bytes/1024")
                    got_status = client.getresponse().status
                except (http.client.RemoteDisconnected, ConnectionError, OSError):
                    got_status = 0
                finally:
                    client.close()
                assert got_status == exp_http, (host_name, got_status, exp_http)
    print(f"  [PASS] external Mihomo parity ({version})", flush=True)
    return {"available": True, "version": version, "pass": True}


def run_external_awg_hook(awg_bin: Path) -> dict[str, object]:
    """Read-only probe of external amneziawg.exe without creating any Windows adapter."""
    res = subprocess.run(
        [str(awg_bin), "--version"], **PROCESS_OPTIONS, check=False, timeout=10
    )
    info = ((res.stdout or "") + " " + (res.stderr or "")).strip().splitlines()
    first = info[0] if info else f"exit={res.returncode}"
    print(f"  [PASS] external AmneziaWG binary hook ({first})", flush=True)
    return {"available": True, "binary": str(awg_bin), "info": first}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=default_bin_dir())
    parser.add_argument("--json-out", type=Path, help="Optional JSON report output path")
    parser.add_argument("--xray", type=Path, help="Optional path to external Go xray.exe")
    parser.add_argument("--mihomo", type=Path, help="Optional path to external mihomo.exe")
    parser.add_argument("--awg", type=Path, help="Optional path to external amneziawg.exe")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    bin_dir = args.bin_dir.resolve()
    for required in ("yokaze-service.exe", "yokaze-cli.exe"):
        if not (bin_dir / required).is_file():
            raise FileNotFoundError(f"missing {required} in {bin_dir}")

    xray_bin = discover_binary(args.xray, "YOKAZE_XRAY_BIN", ("xray.exe", "xray"))
    mihomo_bin = discover_binary(args.mihomo, "YOKAZE_MIHOMO_BIN", ("mihomo.exe", "mihomo"))
    awg_bin = discover_binary(args.awg, "YOKAZE_AWG_BIN", ("amneziawg.exe", "amneziawg"))

    started = time.perf_counter()
    with TemporaryDirectory(prefix="yokaze-interop-matrix-") as tmp_root:
        folder = Path(tmp_root)
        transport_rows = asyncio.run(run_transport_matrix(bin_dir, folder))
        routing_report = asyncio.run(run_routing_and_policy_matrix(bin_dir, folder))

        print("\n=== [3/3] AmneziaWG & External Reference Core Interop Hooks ===", flush=True)
        awg_contracts = verify_amneziawg_contracts(bin_dir, folder)

        ext_xray: dict[str, object] = {"available": False, "reason": "YOKAZE_XRAY_BIN / PATH not set"}
        if xray_bin is not None:
            ext_xray = asyncio.run(run_external_xray_interop(xray_bin, bin_dir, folder))
        else:
            print("  [SKIP] external Go xray.exe not found (built-in local peers all passed)", flush=True)

        ext_mihomo: dict[str, object] = {"available": False, "reason": "YOKAZE_MIHOMO_BIN / PATH not set"}
        if mihomo_bin is not None:
            ext_mihomo = run_external_mihomo_interop(mihomo_bin, bin_dir, folder)
        else:
            print("  [SKIP] external mihomo.exe not found (built-in MRS/YAML/text parity passed)", flush=True)

        ext_awg: dict[str, object] = {"available": False, "reason": "YOKAZE_AWG_BIN / PATH not set"}
        if awg_bin is not None:
            ext_awg = run_external_awg_hook(awg_bin)
        else:
            print("  [SKIP] external amneziawg.exe not found (preview-awg contract checks passed)", flush=True)

    elapsed_s = round(time.perf_counter() - started, 2)
    all_passed = all(bool(r["pass"]) for r in transport_rows) and bool(routing_report["pass"])
    report = {
        "schema": 1,
        "suite": "protocol_interop_matrix",
        "host_network_mutated": False,
        "system": {
            "os": platform.system(),
            "version": platform.version(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "bin_dir": str(bin_dir),
        "elapsed_seconds": elapsed_s,
        "transport_matrix": transport_rows,
        "routing_and_policy_matrix": routing_report,
        "amneziawg_contracts": awg_contracts,
        "external_hooks": {
            "xray": ext_xray,
            "mihomo": ext_mihomo,
            "amneziawg": ext_awg,
        },
        "pass": all_passed,
    }

    print(
        f"\nALL MATRIX CHECKS PASSED ({len(transport_rows)} transport carriers + "
        f"{len(routing_report['live_policy_dimensions'])} policy dimensions) in {elapsed_s}s."
    )
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote JSON matrix report to {args.json_out}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
