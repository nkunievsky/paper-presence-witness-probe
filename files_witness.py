"""Bounded independent measurement of twenty short Gemini MPC-TLS sessions."""
import asyncio
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
from cryptography.hazmat.primitives.asymmetric import ed25519
from probe import BIND, DOMAIN, KIND, digest, encoded, native, raw, save, server_identity

async def run(directory):
    ctx, pem = server_identity(directory)
    signing = ed25519.Ed25519PrivateKey.generate()
    client_hex = os.environ["CLIENT_KEY"]
    client = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(client_hex))
    ready = dict(run_id=os.environ["GITHUB_RUN_ID"], run_attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                 client_key=client_hex, notary_key=raw(signing.public_key()).hex(), tls_certificate=pem)
    ready["bytes_per_edition"] = int(os.environ["BENCH_SIZE"])
    records = []
    done = asyncio.Event()
    busy = False

    async def handle(reader, writer):
        nonlocal busy
        acquired = False
        try:
            challenge = secrets.token_bytes(32)
            writer.write(challenge)
            await writer.drain()
            client.verify(await asyncio.wait_for(reader.readexactly(64), 10), DOMAIN + challenge)
            if busy or len(records) == 5:
                return
            busy = acquired = True
            writer.write(b"OK")
            await writer.drain()
            start = time.monotonic()
            body = await native(os.environ["MEASURED_WITNESS"], "witness", reader, writer)
            seconds = time.monotonic() - start
            body.update(kind=KIND, attempt=challenge[:16].hex(), provider="gemini")
            rss, user, system = Path(os.environ["METRICS"]).read_text().split()
            records.append(dict(session=dict(body=body, signature=signing.sign(encoded(body)).hex()),
                                max_rss_kib=int(rss), user_s=float(user), system_s=float(system),
                                wall_s=round(seconds, 3)))
            if len(records) == 5:
                save("receipt.json", dict(purpose="files-benchmark", ready_sha256=digest(Path("ready.json").read_bytes()),
                                         sessions=records, bytes_per_edition=ready["bytes_per_edition"]))
                done.set()
        except Exception as exc:
            # Diagnostics contain only a type and the native exit code, never wire bytes.
            print("Session failed", type(exc).__name__, "after", len(records), "completed", flush=True)
        finally:
            if acquired:
                busy = False
            writer.close()

    server = await asyncio.start_server(handle, BIND, 0, ssl=ctx, ssl_handshake_timeout=12)
    async with server:
        port = server.sockets[0].getsockname()[1]
        tunnel = await asyncio.create_subprocess_exec(os.environ["CF"], "tunnel", "--no-autoupdate",
                   "--protocol", "http2", "--url", f"tcp://{BIND}:{port}", stderr=asyncio.subprocess.PIPE)
        try:
            async with asyncio.timeout(50):
                while line := await tunnel.stderr.readline():
                    m = re.search(rb"https://[a-z0-9-]+\.trycloudflare\.com\b", line)
                    if m:
                        ready["url"] = m.group().decode()
                        break
                else:
                    raise RuntimeError("No Quick Tunnel URL")
            async def drain():
                while await tunnel.stderr.readline():
                    pass
            logs = asyncio.create_task(drain())
            save("ready.json",ready)
            await asyncio.wait_for(done.wait(), 950)
        finally:
            if tunnel.returncode is None:
                tunnel.terminate()
                await tunnel.wait()

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(run(Path(temp)))
