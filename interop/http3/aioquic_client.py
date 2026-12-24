#!/usr/bin/env python3
"""HTTP/3 checks of interop/http3/run.py with aioquic, against the proxy.

Prints one line per check: `ok <check>` or `FAILED <check>: <reason>`; the driver checks the
access log of the proxy as well. Needs aioquic (requirements.txt beside this file).

    python3 -I aioquic_client.py --base https://a.test:PORT --ca cert.pem --name aioquic
"""

import argparse
import asyncio
import hashlib
import sys
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived, ResetReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated

MB = 1 << 20
HOST = "a.test"
H3_REQUEST_CANCELLED = 0x010C  # RFC 9114, 8.1
CHECK_BUDGET = 120  # seconds per check


def pattern(n):
    unit = bytes((i * 7) % 256 for i in range(65536))
    return (unit * (n // len(unit) + 1))[:n]


def sha(data):
    return hashlib.sha256(data).hexdigest()


class CheckFailed(Exception):
    pass


def describe(event):
    """The fields of a QUIC event that tell why it came (not the data)."""
    names = ("error_code", "frame_type", "reason_phrase", "stream_id")
    return " ".join(f"{n}={getattr(event, n)!r}" for n in names if hasattr(event, n))


class Answer:
    def __init__(self):
        self.headers = {}
        self.trailers = {}
        self.body = bytearray()

    @property
    def status(self):
        return int(self.headers.get(b":status", b"0"))


class Http(QuicConnectionProtocol):
    """One HTTP/3 connection; each request has a queue that the events of its stream go to."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3 = H3Connection(self._quic)
        self._queues = {}

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            for queue in self._queues.values():
                queue.put_nowait(event)
        for ev in self._h3.handle_event(event):
            queue = self._queues.get(ev.stream_id)
            if queue is not None and isinstance(ev, (HeadersReceived, DataReceived, ResetReceived)):
                queue.put_nowait(ev)

    async def start(self, method, path, body=b"", trailers=None):
        """Sends a request. With `trailers`, they are sent after the body, as a last HEADERS frame."""
        stream_id = self._quic.get_next_available_stream_id()
        self._queues[stream_id] = asyncio.Queue()
        headers = [
            (b":method", method.encode()),
            (b":scheme", b"https"),
            (b":authority", f"{HOST}".encode()),
            (b":path", path.encode()),
            (b"user-agent", b"uniproxy-interop-aioquic"),
        ]
        if body and trailers is None:  # with trailers the body is chunked: no Content-Length
            headers.append((b"content-length", str(len(body)).encode()))
        last_is_body = trailers is None
        self._h3.send_headers(stream_id, headers, end_stream=not body and last_is_body)
        if body:
            self._h3.send_data(stream_id, body, end_stream=last_is_body)
        if trailers is not None:
            self._h3.send_headers(stream_id, trailers, end_stream=True)
        self.transmit()
        return stream_id

    async def read(self, stream_id):
        """The whole answer of a request, read to the end of its stream."""
        queue = self._queues[stream_id]
        answer = Answer()
        try:
            while True:
                ev = await queue.get()
                if isinstance(ev, ConnectionTerminated):
                    raise CheckFailed(f"the connection was closed: {describe(ev)}")
                if isinstance(ev, ResetReceived):
                    raise CheckFailed(f"the proxy reset the stream with code {getattr(ev, 'error_code', '?')}")
                if isinstance(ev, HeadersReceived):
                    target = answer.trailers if ev.is_trailers else answer.headers
                    target.update(dict(ev.headers))
                elif isinstance(ev, DataReceived):
                    answer.body += ev.data
                if ev.stream_ended:
                    return answer
        finally:
            self._queues.pop(stream_id, None)

    async def call(self, method, path, body=b"", trailers=None):
        return await self.read(await self.start(method, path, body, trailers))

    def cancel(self, stream_id):
        """The client leaves: both directions of the request are terminated (RFC 9114, 8.1)."""
        self._h3.terminate_request(stream_id, error_code=H3_REQUEST_CANCELLED)
        self._queues.pop(stream_id, None)
        self.transmit()


class Checks:
    def __init__(self, conn, name, open_conn):
        self.conn, self.name, self.open_conn = conn, name, open_conn

    def path(self, rel):
        return f"/{self.name}/{rel}"

    async def expect(self, rel, want):
        a = await self.conn.call("GET", self.path(rel))
        if a.status != 200 or bytes(a.body) != want.encode():
            raise CheckFailed(f"status {a.status}, body {bytes(a.body[:120])!r}, want {want!r}")

    async def get(self):
        await self.expect("get", f"ok GET {self.path('get')}")

    async def head(self):
        a = await self.conn.call("HEAD", self.path("head"))
        if a.status != 200 or a.body:
            raise CheckFailed(f"status {a.status}, {len(a.body)} bytes of body")

    async def post_5mb(self):
        body = pattern(5 * MB)
        a = await self.conn.call("POST", self.path("post-5mb"), body=body)
        want = f"len={len(body)} sha256={sha(body)}"
        if a.status != 200 or bytes(a.body) != want.encode():
            raise CheckFailed(f"status {a.status}, body {bytes(a.body[:120])!r}, want {want!r}")

    async def download_20mb(self):
        want = 20 * MB
        a = await self.conn.call("GET", self.path(f"download-20mb?size={want}"))
        if a.status != 200 or len(a.body) != want:
            raise CheckFailed(f"status {a.status}, {len(a.body)} bytes of {want}")
        got = a.headers.get(b"x-body-sha256", b"").decode()
        if got != sha(a.body):
            raise CheckFailed(f"sha256 {sha(a.body)}, the server said {got}")

    async def concurrent_50(self):
        async def one(i):
            await self.expect(f"concurrent-50/{i}", f"ok GET {self.path(f'concurrent-50/{i}')}")

        results = await asyncio.gather(*(one(i) for i in range(50)), return_exceptions=True)
        failed = [r for r in results if isinstance(r, BaseException)]
        if failed:
            raise CheckFailed(f"{len(failed)} of 50: {failed[0]}")

    async def cancel(self):
        stream_id = await self.conn.start("GET", self.path(f"cancel?size={20 * MB}"))
        got = 0
        queue = self.conn._queues[stream_id]
        while got < 64 * 1024:
            ev = await queue.get()
            if isinstance(ev, DataReceived):
                got += len(ev.data)
        others = [asyncio.ensure_future(self.conn.call("GET", self.path(f"cancel/other/{i}")))
                  for i in range(3)]
        await asyncio.sleep(0)  # the others are sent before the cancel
        self.conn.cancel(stream_id)
        answers = await asyncio.gather(*others, return_exceptions=True)
        for i, a in enumerate(answers):
            want = f"ok GET {self.path(f'cancel/other/{i}')}"
            if isinstance(a, BaseException) or a.status != 200 or bytes(a.body) != want.encode():
                raise CheckFailed(f"a request next to the cancelled one: {a}")

    async def trailers(self):
        body = b"with trailers"
        # The proxy takes the trailers of a request only from HTTP/2 servers and drops them for an
        # HTTP/1.1 backend, on purpose (crates/uniproxy-http/src/server_conn.rs, takes_trailers): the
        # check is that the body arrives whole and that the backend saw no trailer.
        a = await self.conn.call("POST", self.path("trailers"), body=body,
                                 trailers=[(b"x-check-trailer", f"from-{self.name}".encode())])
        want = f"len={len(body)} sha256={sha(body)}"
        saw = a.headers.get(b"x-backend-saw", b"").decode()
        if a.status != 200 or bytes(a.body) != want.encode():
            raise CheckFailed(f"status {a.status}, the backend got {bytes(a.body[:120])!r}, want {want!r}")
        if not saw.endswith("trailers="):
            raise CheckFailed(f"the backend saw trailers: {saw!r}")

    async def idle(self):
        await self.expect("idle/1", f"ok GET {self.path('idle/1')}")
        await asyncio.sleep(4)
        await self.expect("idle/2", f"ok GET {self.path('idle/2')}")

    async def reload(self):
        # The driver sends SIGHUP to the proxy while this request waits in the backend. The old
        # connection then gets GOAWAY, and RFC 9114 5.2 bars new requests on it: the next one goes
        # on a new connection.
        await self.expect("reload?ms=4000", f"ok GET {self.path('reload')}")
        async with self.open_conn() as conn:
            await Checks(conn, self.name, self.open_conn).expect("reload/after", f"ok GET {self.path('reload/after')}")


# No HEAD here: aioquic 1.10 closes the connection on a HEAD answer with Content-Length, which RFC 9114
# 4.1.2 allows; go/head covers it.
CHECKS = ["get", "post-5mb", "download-20mb", "concurrent-50", "cancel", "trailers", "idle", "reload"]


FRESH = ("reload",)  # leaves its connection (GOAWAY); it gets its own


@asynccontextmanager
async def open_conn_factory(args):
    url = urlsplit(args.base)
    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=HOST)
    configuration.load_verify_locations(args.ca)

    @asynccontextmanager
    async def open_conn():
        async with connect("127.0.0.1", url.port, configuration=configuration, create_protocol=Http) as conn:
            yield conn

    yield open_conn


async def run_one(checks, name):
    method = getattr(checks, name.replace("-", "_"))
    try:
        await asyncio.wait_for(method(), CHECK_BUDGET)
        print(f"ok {name}", flush=True)
        return 0
    except Exception as e:  # a timeout or a closed connection is a failed check too
        print(f"FAILED {name}: {str(e) or type(e).__name__}", flush=True)
        return 1


async def run(args):
    failed = 0
    async with open_conn_factory(args) as open_conn:
        async with open_conn() as shared:
            for name in CHECKS:
                if name in FRESH:
                    async with open_conn() as conn:
                        failed += await run_one(Checks(conn, args.name, open_conn), name)
                else:
                    failed += await run_one(Checks(shared, args.name, open_conn), name)
    return failed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="https://host:port of the proxy")
    ap.add_argument("--ca", required=True, help="PEM file of the certificate the proxy presents")
    ap.add_argument("--name", default="aioquic", help="first part of every path")
    args = ap.parse_args()
    failed = asyncio.run(run(args))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
