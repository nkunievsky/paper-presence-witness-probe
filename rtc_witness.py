"""Connect one direct data channel to the same loopback-only Files witness."""
import asyncio
import json
import logging
import os
from pathlib import Path
import tempfile

from cryptography.fernet import Fernet
from gemini_continuity import run
from probe import save, digest, encoded
from rtc_channel import Channel, LABEL, peer, description, describe


async def serve(port, ready, done):
    packet = json.loads(os.environ.pop("RTC_OFFER"))
    if packet["client"] != ready["client_key"] or packet["provider"] != ready["provider"]:
        raise ValueError("Offer identity mismatch")
    cipher = Fernet(packet["key"].encode("ascii"))
    pc = peer()
    opened = asyncio.get_running_loop().create_future()

    @pc.on("datachannel")
    def accept(dc):
        if (opened.done() or dc.label != LABEL or not dc.ordered
                or dc.maxRetransmits is not None or dc.maxPacketLifeTime is not None):
            dc.close()
            return
        opened.set_result(Channel(dc, port))

    try:
        await pc.setRemoteDescription(description(packet["offer"], "offer"))
        await pc.setLocalDescription(await pc.createAnswer())
        answer = cipher.encrypt(encoded(dict(run=ready["run_id"], answer=describe(pc.localDescription))))
        Path("answer.bin").write_bytes(answer)
        ready.update(transport=LABEL, answer_sha256=digest(answer))
        save("ready.json", ready)
        link = await asyncio.wait_for(opened, 75)
        Path("channel-open").touch()
        async with asyncio.timeout(700):
            while not Path("rust-ready").exists():
                if link.worker.done():
                    raise ConnectionError()
                await asyncio.sleep(.25)
        link.signal(b"built")
        finished, _ = await asyncio.wait((done, link.worker), timeout=930, return_when=asyncio.FIRST_COMPLETED)
        if done not in finished:
            raise ConnectionError()
        done.result()
        # The attested receipt is already durable. Closing a data channel must not
        # discard a completed comparison if the desktop misses the last frame.
        link.signal(b"receipt")
        await link.expect(b"ack", 15)
    finally:
        if opened.done() and not opened.cancelled():
            await opened.result().close()
        await pc.close()


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    try:
        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory), os.environ["FILE_PROVIDER"], direct=serve))
    except Exception:
        raise SystemExit(1) from None
    finally:
        Path("rtc-stopped").touch()
