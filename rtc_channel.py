"""Fixed-destination WebRTC channel shared by the desktop and the pinned Files witness."""
import asyncio
from contextlib import suppress
from ipaddress import IPv4Address
import re

from aiortc import RTCConfiguration, RTCIceServer, RTCPeerConnection, RTCSessionDescription

LABEL = "pohw-files-direct-v1"
MAX_FRAME = 16384
MAX_STREAMS = 36
LOOPBACK = "127.0.0.1"


def peer():
    return RTCPeerConnection(RTCConfiguration(iceServers=[RTCIceServer("stun:stun.l.google.com:19302")]))


def describe(description):
    """Send only parameters needed for one ordered data channel. Never send local addresses."""
    out = {"routes": []}
    for line in description.sdp.splitlines():
        for attr in ("ice-ufrag", "ice-pwd", "setup"):
            if line.startswith("a=" + attr + ":"):
                out[attr] = line.split(":", 1)[1]
        if line.startswith("a=fingerprint:sha-256 "):
            out["fingerprint"] = line.split()[1]
        if line.startswith("a=candidate:"):
            parts = line.split()
            if parts[2].lower() == "udp" and parts[7] == "srflx" and ":" not in parts[4]:
                ip = IPv4Address(parts[4])
                if ip.is_global and not ip.is_multicast:
                    route = [str(ip), int(parts[5])]
                    if route not in out["routes"]:
                        out["routes"].append(route)
    if not out["routes"]:
        raise ConnectionError("No public IPv4 candidate for direct WebRTC")
    return out


def description(params, kind):
    """Reconstruct a data-only SDP from typed fields. No peer-supplied SDP, DNS names or relay URLs."""
    if (kind not in ("offer", "answer") or not isinstance(params, dict)
            or set(params) != {"setup", "ice-ufrag", "ice-pwd", "fingerprint", "routes"}
            or params["setup"] != ("actpass" if kind == "offer" else "active")
            or not re.fullmatch(r"[a-zA-Z0-9+/]{4,64}", params["ice-ufrag"])
            or not re.fullmatch(r"[a-zA-Z0-9+/]{22,128}", params["ice-pwd"])
            or not re.fullmatch(r"([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}", params["fingerprint"])
            or not isinstance(params["routes"], list) or not 1 <= len(params["routes"]) <= 8):
        raise ValueError("Unsupported direct connection parameters")
    lines = ["v=0", "o=- 1 1 IN IP4 0.0.0.0", "s=-", "t=0 0", "a=group:BUNDLE 0",
             "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0",
             "a=mid:0", "a=sctp-port:5000", "a=max-message-size:262144"]
    for n, (address, port) in enumerate(params["routes"], 1):
        ip = IPv4Address(address)
        if (str(ip) != address or not ip.is_global or ip.is_multicast
                or type(port) is not int or not 1024 <= port <= 65535):
            raise ValueError("Invalid public UDP candidate")
        lines.append(f"a=candidate:{n} 1 udp 1694498815 {ip} {port} typ srflx raddr 0.0.0.0 rport 0")
    lines.extend(["a=end-of-candidates", "a=ice-ufrag:" + params["ice-ufrag"],
                  "a=ice-pwd:" + params["ice-pwd"], "a=fingerprint:sha-256 " + params["fingerprint"],
                  "a=setup:" + params["setup"]])
    return RTCSessionDescription(sdp="\r\n".join(lines) + "\r\n", type=kind)


class Channel:
    """Multiplex inner TLS sessions. The runner's only destination is its own fixed witness port."""

    def __init__(self, dc, witness_port=None):
        self.dc = dc
        self.port = witness_port
        self.writers = {}
        self.next_id = 0
        self.tasks = set()
        self.inbox = asyncio.Queue(512)
        self.signals = asyncio.Queue(3)
        dc.on("message", self.enqueue)
        dc.on("close", lambda: self.enqueue(None))
        self.worker = asyncio.create_task(self.read())

    def enqueue(self, frame):
        if ((frame is not None and (not isinstance(frame, bytes) or len(frame) > MAX_FRAME))
                or self.inbox.full()):
            self.dc.close()
            self.worker.cancel()
        else:
            self.inbox.put_nowait(frame)

    async def expect(self, signal, timeout):
        pending = asyncio.create_task(self.signals.get())
        try:
            done, _ = await asyncio.wait((pending, self.worker), timeout=timeout,
                                         return_when=asyncio.FIRST_COMPLETED)
            if pending not in done or pending.result() != signal:
                raise ConnectionError("The direct GitHub witness did not confirm the exchange")
        finally:
            pending.cancel()

    def signal(self, value):
        self.dc.send(b"\x00" + value)

    async def pump(self, stream, reader):
        try:
            while self.dc.readyState == "open":
                while self.dc.bufferedAmount > 512 * 1024 and self.dc.readyState == "open":
                    await asyncio.sleep(.003)
                data = await reader.read(MAX_FRAME - 2)
                if not data:
                    break
                self.dc.send(stream + b"D" + data)
        except (OSError, RuntimeError):
            pass
        finally:
            if self.dc.readyState == "open":
                self.dc.send(stream + b"F")

    async def accept(self, reader, writer):
        if self.port or self.next_id >= MAX_STREAMS or self.worker.done():
            writer.close()
            return
        self.next_id += 1
        stream = bytes([self.next_id])
        self.writers[stream] = writer
        self.dc.send(stream + b"S")
        await self.pump(stream, reader)

    async def read(self):
        try:
            while True:
                frame = await self.inbox.get()
                if frame is None or len(frame) < 2:
                    return
                stream, kind, data = frame[:1], frame[1:2], frame[2:]
                if stream == b"\x00":
                    if self.signals.full() or frame[1:] not in (b"built", b"receipt", b"ack"):
                        return
                    self.signals.put_nowait(frame[1:])
                elif kind == b"S":
                    if (not self.port or self.next_id >= MAX_STREAMS or data
                            or stream != bytes([self.next_id + 1])):
                        return
                    self.next_id += 1
                    reader, writer = await asyncio.open_connection(LOOPBACK, self.port)
                    self.writers[stream] = writer
                    task = asyncio.create_task(self.pump(stream, reader))
                    self.tasks.add(task)
                    task.add_done_callback(self.tasks.discard)
                elif stream not in self.writers:
                    return
                elif kind == b"D":
                    writer = self.writers[stream]
                    if not writer.is_closing():
                        with suppress(OSError):
                            writer.write(data)
                            await writer.drain()
                elif kind == b"F" and not data:
                    self.writers.pop(stream).close()
                else:
                    return
        finally:
            for writer in self.writers.values():
                writer.close()
            for task in list(self.tasks):
                task.cancel()

    async def close(self):
        self.worker.cancel()
        await asyncio.gather(self.worker, *self.tasks, return_exceptions=True)
        self.dc.close()
