"""One ordered five-session Gemini witness. No caller checkout or transcript plaintext."""
import asyncio
import os
from pathlib import Path
import re
import secrets
import tempfile

from cryptography.hazmat.primitives.asymmetric import ed25519
from probe import BIND, KIND, digest, encoded, native, raw, save, server_identity

PURPOSE = "paper-presence-gemini-files-v1"
DOMAIN = PURPOSE.encode() + b"\x00"


async def run(directory):
    ctx, pem = server_identity(directory)
    signing = ed25519.Ed25519PrivateKey.generate()
    client_hex = os.environ["CLIENT_KEY"]
    client = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(client_hex))
    identity = dict(purpose=PURPOSE, provider="gemini", repository=os.environ["GITHUB_REPOSITORY"],
                    repository_id=os.environ["GITHUB_REPOSITORY_ID"], run_id=os.environ["GITHUB_RUN_ID"],
                    run_attempt=os.environ["GITHUB_RUN_ATTEMPT"], notary_key=raw(signing.public_key()).hex())
    ready = dict(identity, client_key=client_hex, tls_certificate=pem)
    records = []
    signed = [asyncio.Event() for _ in range(5)]
    done = asyncio.get_running_loop().create_future()
    active = False

    async def handle(reader, writer):
        nonlocal active
        owner = False
        try:
            challenge = secrets.token_bytes(32)
            writer.write(challenge)
            await writer.drain()
            packet = await asyncio.wait_for(reader.readexactly(66), 15)
            cmd = packet[:2]
            client.verify(packet[2:], DOMAIN + challenge + cmd)
            index = cmd[1]
            # A separate authenticated read channel keeps control bytes out
            # of the Rust MPC stream. The final record travels in the artifact.
            if cmd[:1] == b"R" and index < 4:
                await asyncio.wait_for(signed[index].wait(), 45)
                writer.write(encoded(records[index]) + b"\n")
                await writer.drain()
                return
            if cmd[:1] != b"S" or index != len(records) or index >= 5 or active or done.done():
                return
            owner = active = True
            writer.write(b"OK")
            await writer.drain()
            body = await native("transport/target/release/paper-presence-tls", "witness", reader, writer)
            body.update(kind=KIND, attempt=challenge[:16].hex(), provider="gemini")
            records.append(dict(body=body, signature=signing.sign(encoded(body)).hex()))
            signed[index].set()
            if len(records) == 5:
                save("receipt.json", dict(identity, sessions=records,
                                          ready_sha256=digest(Path("ready.json").read_bytes())))
                done.set_result(None)
        except Exception:
            if owner and not done.done():
                done.set_exception(RuntimeError("Authorized MPC exchange did not complete"))
        finally:
            if owner:
                active = False
            writer.close()

    server = await asyncio.start_server(handle, BIND, 0, ssl=ctx, ssl_handshake_timeout=12)
    async with server:
        port = server.sockets[0].getsockname()[1]
        tunnel = await asyncio.create_subprocess_exec(
            os.environ["CF"], "tunnel", "--no-autoupdate", "--protocol", "http2", "--url",
            f"tcp://{BIND}:{port}", stderr=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL)
        try:
            async with asyncio.timeout(50):
                while line := await tunnel.stderr.readline():
                    match = re.search(rb"https://[a-z0-9-]+\.trycloudflare\.com\b", line)
                    if match:
                        ready["url"] = match.group().decode()
                        break
                else:
                    raise RuntimeError("No Quick Tunnel URL")

            async def drain():
                while await tunnel.stderr.readline():
                    pass

            logs = asyncio.create_task(drain())
            save("ready.json", ready)
            await asyncio.wait_for(done, 850)
        finally:
            if tunnel.returncode is None:
                tunnel.terminate()
            await tunnel.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(run(Path(temp)))
