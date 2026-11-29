"""Credential-free MPC transport probe. Run only with newly generated test keys."""
import argparse
import asyncio
import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

HOST = "generativelanguage.googleapis.com"
KIND = "paper-presence/latex-continuity/1"
DOMAIN = b"paper-presence-connectivity-probe-v1\x00"
BIND = "127.0.0.1"


def encoded(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def raw(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def save(path, obj):
    path = Path(path)
    stage = path.with_suffix(".tmp")
    stage.write_bytes(encoded(obj) + b"\n")
    stage.replace(path)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def client_identity(path):
    key = ed25519.Ed25519PrivateKey.generate()
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                  serialization.NoEncryption()))
    print(raw(key.public_key()).hex())


def server_identity(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness.invalid")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=2)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("witness.invalid")]), False)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (directory / "tls.pem").write_bytes(pem + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(directory / "tls.pem")
    return ctx, pem.decode()


async def pump(reader, writer):
    while block := await reader.read(65536):
        writer.write(block)
        await writer.drain()


async def native(binary, mode, reader, writer, wire=b"", host=HOST):
    # The Rust binary requires TCP_NODELAY, so an AF_UNIX socketpair won't work.
    with socket.create_server((BIND, 0)) as listener:
        with closing(socket.create_connection(listener.getsockname())) as inherited:
            bridge, _ = listener.accept()
            process = await asyncio.create_subprocess_exec(
                binary, mode, str(inherited.fileno()), host, pass_fds=(inherited.fileno(),),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    bridge.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    bridge.setblocking(False)
    local_reader, local_writer = await asyncio.open_connection(sock=bridge)
    outgoing = asyncio.create_task(pump(local_reader, writer))
    async def incoming():
        try:
            await pump(reader, local_writer)
        finally:
            if local_writer.can_write_eof():
                local_writer.write_eof()
    incoming_task = asyncio.create_task(incoming())
    try:
        out, _ = await asyncio.wait_for(process.communicate(wire), 310)
        if process.returncode:
            raise RuntimeError(f"Rust {mode} exited {process.returncode}")
        await asyncio.wait_for(outgoing, 8)
        return json.loads(out)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
        for task in (incoming_task, outgoing):
            task.cancel()
        await asyncio.gather(incoming_task, outgoing, return_exceptions=True)
        local_writer.close()


async def serve(args, directory):
    ctx, pem = server_identity(directory)
    key = ed25519.Ed25519PrivateKey.generate()
    client = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.client_key))
    done = asyncio.get_running_loop().create_future()
    claimed = False
    ready = dict(run_id=os.environ.get("GITHUB_RUN_ID", "local"),
                 run_attempt=os.environ.get("GITHUB_RUN_ATTEMPT", "1"), client_key=args.client_key,
                 notary_key=raw(key.public_key()).hex(), tls_certificate=pem)
    hosts = {"gemini": HOST, "openai": "api.openai.com", "claude": "api.anthropic.com"}
    provider = args.provider or "gemini"
    if args.provider:
        ready.update(repository=os.environ["GITHUB_REPOSITORY"], repository_id=os.environ["GITHUB_REPOSITORY_ID"],
                     provider=provider, purpose="paper-presence-continuity-v1")
    async def session(reader, writer):
        nonlocal claimed
        try:
            challenge = secrets.token_bytes(32)
            writer.write(challenge)
            await writer.drain()
            signature = await asyncio.wait_for(reader.readexactly(64), 10)
            client.verify(signature, DOMAIN + challenge)
            if claimed:
                return
            claimed = True
            writer.write(b"OK")
            await writer.drain()
            record = await native(args.binary, "witness", reader, writer, host=hosts[provider])
            record.update(kind=KIND, provider=provider, attempt=challenge[:16].hex())
            receipt = dict(body=record, signature=key.sign(encoded(record)).hex())
            save(args.receipt, dict(session=receipt, ready_sha256=digest(Path(args.ready).read_bytes()),
                                    notary_key=ready["notary_key"], run_id=ready["run_id"],
                                    run_attempt=ready["run_attempt"], purpose=ready.get("purpose", "transport-probe")))
            done.set_result(None)
        except Exception as exc:
            # Only the authenticated session can finish this one-shot job.
            if isinstance(exc, RuntimeError) and claimed and not done.done():
                done.set_exception(exc)
        finally:
            writer.close()
    server = await asyncio.start_server(session, BIND, 0, ssl=ctx, ssl_handshake_timeout=10)
    async with server:
        port = server.sockets[0].getsockname()[1]
        tunnel = None
        try:
            if args.cloudflared:
                tunnel = await asyncio.create_subprocess_exec(args.cloudflared, "tunnel", "--no-autoupdate",
                    "--protocol", "http2", "--url", f"tcp://{BIND}:{port}",
                    stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)
                async with asyncio.timeout(45):
                    while line := await tunnel.stderr.readline():
                        match = re.search(rb"https://[a-z0-9-]+\.trycloudflare\.com\b", line)
                        if match:
                            ready["url"] = match.group().decode()
                            break
                    else:
                        raise RuntimeError("Quick Tunnel exited before announcing hostname")
                async def drain_logs():
                    while await tunnel.stderr.readline():
                        pass
                logs = asyncio.create_task(drain_logs())
            else:
                ready["port"] = port
            save(args.ready, ready)
            await asyncio.wait_for(done, 420)
        finally:
            if tunnel and tunnel.returncode is None:
                tunnel.terminate()
                await tunnel.wait()


def request(challenge):
    return (f"GET /v1beta/models HTTP/1.1\r\nHost: {HOST}\r\nX-Probe-Nonce: {challenge[:16].hex()}"
            "\r\nAccept: application/json\r\nConnection: close\r\n\r\n").encode()


async def prove(args):
    ready = json.loads(Path(args.ready).read_bytes())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=ready["tls_certificate"])
    key = ed25519.Ed25519PrivateKey.from_private_bytes(Path(args.key).read_bytes())
    if raw(key.public_key()).hex() != ready["client_key"]:
        raise ValueError("Dispatch client identity mismatch")
    reader, writer = await asyncio.open_connection(BIND, args.port or ready["port"],
        ssl=ctx, server_hostname="witness.invalid", ssl_handshake_timeout=15)
    try:
        challenge = await asyncio.wait_for(reader.readexactly(32), 10)
        writer.write(key.sign(DOMAIN + challenge))
        await writer.drain()
        if await reader.readexactly(2) != b"OK":
            raise ValueError("Witness did not accept client")
        wire = request(challenge)
        result = await native(args.binary, "prove", reader, writer, wire)
        response = bytes.fromhex(result["response"])
        status = response.split(b"\r\n", 1)[0].decode("ascii")
        if not re.fullmatch(r"HTTP/1\.[01] [1-5]\d\d(?: [^\r\n]*)?", status):
            raise ValueError("Missing HTTP status")
        expected = dict(attempt=challenge[:16].hex(), host=HOST, kind=KIND, provider="gemini")
        for side, data in (("sent", wire), ("received", response)):
            salt = bytes.fromhex(result["blinders"][side])
            if len(salt) != 16:
                raise ValueError("Invalid transcript blinder")
            expected[side] = digest(data + salt)
            expected[side + "_bytes"] = len(data)
        save(args.expected, dict(body=expected, status=status))
        print(status, len(wire), len(response), flush=True)
    finally:
        writer.close()


def check(args):
    ready_bytes = Path(args.ready).read_bytes()
    ready = json.loads(ready_bytes)
    receipt = json.loads(Path(args.receipt).read_bytes())
    session = receipt["session"]
    ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(ready["notary_key"])).verify(
        bytes.fromhex(session["signature"]), encoded(session["body"]))
    if (receipt["ready_sha256"] != digest(ready_bytes) or receipt["purpose"] != "transport-probe"
            or any(receipt[k] != ready[k] for k in ("run_id", "run_attempt", "notary_key"))
            or session["body"] != json.loads(Path(args.expected).read_bytes())["body"]):
        raise ValueError("Receipt or transcript opening mismatch")
    print("Witness signature and both complete transcript openings verified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    commands.add_parser("key").add_argument("key")
    server = commands.add_parser("serve")
    server.add_argument("--provider", choices=["gemini", "openai", "claude"])
    server.add_argument("--cloudflared")
    server.add_argument("--client-key", required=True)
    for command in (server, commands.add_parser("client"), commands.add_parser("check")):
        command.add_argument("--ready", required=True)
        if command.prog.endswith("client"):
            command.add_argument("--key", required=True)
            command.add_argument("--port", type=int)
        if not command.prog.endswith("check"):
            command.add_argument("--binary", required=True)
        if not command.prog.endswith("client"):
            command.add_argument("--receipt", required=True)
        if command is not server:
            command.add_argument("--expected", required=True)
    args = parser.parse_args()
    if args.mode == "key":
        client_identity(args.key)
    elif args.mode == "serve":
        with tempfile.TemporaryDirectory() as temp:
            asyncio.run(serve(args, Path(temp)))
    elif args.mode == "client":
        asyncio.run(prove(args))
    else:
        check(args)
