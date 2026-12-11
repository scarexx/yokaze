"""Local synthetic VLESS RAW echo for scaling without another outbound socket per flow."""

import argparse
import asyncio
from contextlib import suppress
import json
from pathlib import Path
from uuid import UUID


async def authenticate(reader, token, port):
    async with asyncio.timeout(2):
        header = await reader.readexactly(18)
        if header[:1] != b"\x00" or header[1:17] != token or header[17] != 0:
            return False
        # TCP command, destination port, IPv4 type and the single allowed fixture address.
        return await reader.readexactly(8) == b"\x01" + port.to_bytes(2, "big") + b"\x01\x7f\x00\x00\x01"


async def run(config):
    token = UUID(config["fixture_uuid"]).bytes

    async def echo(reader, writer):
        try:
            if not await authenticate(reader, token, config["destination_port"]):
                return
            writer.write(b"\x00\x00")
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except (OSError, EOFError):
            pass
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(echo, "127.0.0.1", config["listen_port"], backlog=512)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    asyncio.run(run(json.loads(parser.parse_args().config.read_bytes())))
