"""The backend behind the proxy, and the page that Chrome loads. Standard library only.

Paths are /<client>/<check>[/...][?query]. The check decides the answer:

  page               the HTML page for Chrome (its fetches are relative to it)
  post-5mb, trailers a POST is answered with its length and SHA-256; `trailers` with the value of
                     the trailer X-Check-Trailer that came after the body
  any with ?size=N   N bytes (at most 64 MiB), X-Body-SHA256 names their SHA-256
  any with ?ms=N     answered after N ms; counted in `inflight` while it waits
  anything else      "ok <method> <path>"

Requests are answered as HTTP/1.0 and closed: the proxy is what is tested, not keep-alive here.
"""

import hashlib
import html
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 64 << 20
PATTERN = bytes((i * 7) % 256 for i in range(65536))
TRAILER = "x-check-trailer"

_big = {}
_big_lock = threading.Lock()


def big(size):
    """The bytes of a body of `size` and their SHA-256 (cached: the same bytes are sent again)."""
    with _big_lock:
        if size not in _big:
            data = (PATTERN * (size // len(PATTERN) + 1))[:size]
            _big[size] = (data, hashlib.sha256(data).hexdigest())
        return _big[size]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Handler(BaseHTTPRequestHandler):
    server_version = "interop-backend"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass  # the driver reports; the backend stays quiet

    def do_GET(self):
        self.serve(send_body=True)

    def do_HEAD(self):
        self.serve(send_body=False)

    def do_POST(self):
        self.serve(send_body=True)

    def serve(self, send_body):
        url = urlsplit(self.path)
        parts = url.path.split("/")
        check = parts[2] if len(parts) > 2 else ""
        query = parse_qs(url.query)
        body, trailer = (self.read_body() if self.command == "POST" else (b"", None))
        headers = {}
        ctype = "text/plain; charset=utf-8"
        try:
            if check == "page":
                payload = PAGE.replace("__PREFIX__", "/".join(parts[:2]) + "/").encode()
                ctype = "text/html; charset=utf-8"
            elif self.command == "POST" and check == "trailers":
                payload = ("trailer=" + (trailer if trailer is not None else "none")).encode()
            elif self.command == "POST":
                payload = f"len={len(body)} sha256={sha256(body)}".encode()
            elif "size" in query:
                size = int(query["size"][0])
                if not 0 <= size <= MAX_BODY:
                    raise ValueError("size")
                payload, digest = big(size)
                headers["X-Body-SHA256"] = digest
                ctype = "application/octet-stream"
            else:
                if "ms" in query:
                    self.wait(int(query["ms"][0]))
                payload = f"ok {self.command} {url.path}".encode()
        except ValueError:
            self.send_error(400)
            return
        ctype_header = ("Content-Type", ctype)
        self.send_response(200)
        self.send_header(*ctype_header)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if send_body:
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass  # the client has left; that is the point of some checks

    def wait(self, ms):
        self.server.backend.enter()
        try:
            time.sleep(min(ms, 60000) / 1000)
        finally:
            self.server.backend.leave()

    def read_body(self):
        """The body and the value of the trailer X-Check-Trailer, if the body came chunked."""
        if "chunked" not in self.headers.get("Transfer-Encoding", "").lower():
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body")
            return self.rfile.read(n), None
        chunks, total = [], 0
        while True:
            size = int(self.rfile.readline(1024).split(b";")[0].strip(), 16)
            if size == 0:
                break
            total += size
            if total > MAX_BODY:
                raise ValueError("body")
            chunks.append(self.rfile.read(size))
            self.rfile.readline(2)  # the CRLF after the data
        trailer = None
        while True:
            line = self.rfile.readline(8192)
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.decode("latin-1").partition(":")
            if name.strip().lower() == TRAILER:
                trailer = value.strip()
        return b"".join(chunks), trailer


class Backend:
    """Serves in a thread of the driver; `inflight` counts the requests that wait with ?ms=."""

    def __init__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.backend = self
        self.port = self.server.server_address[1]
        self.inflight = 0
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def enter(self):
        with self._lock:
            self.inflight += 1

    def leave(self):
        with self._lock:
            self.inflight -= 1


# The page of the browser checks. Its requests go to the same origin, relative to the page.
PAGE = """<!doctype html>
<meta charset="utf-8">
<title>interop http3</title>
<pre id="result">running</pre>
<script>
(async () => {
  const prefix = "__PREFIX__";
  const hex = (buf) => Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
  const sha = async (bytes) => hex(await crypto.subtle.digest("SHA-256", bytes));
  const hop = (path) => {
    const e = performance.getEntriesByName(new URL(path, location.href).href).pop();
    return e ? e.nextHopProtocol : "none";
  };
  const checks = [];
  const check = async (name, fn) => {
    try {
      const r = await fn();
      checks.push({name, ok: r === true, reason: r === true ? "" : String(r)});
    } catch (e) {
      checks.push({name, ok: false, reason: String(e)});
    }
  };
  const text = async (path, init) => {
    const r = await fetch(path, init);
    return {status: r.status, body: await r.text()};
  };
  await check("get", async () => {
    const r = await text("get");
    return r.status === 200 && r.body === "ok GET " + prefix + "get" ? true : "status " + r.status + " body " + r.body;
  });
  await check("post-5mb", async () => {
    const n = 5 * 1024 * 1024;
    const body = new Uint8Array(n);
    for (let i = 0; i < n; i++) body[i] = (i * 7) % 256;
    const want = "len=" + n + " sha256=" + await sha(body);
    const r = await text("post-5mb", {method: "POST", body});
    return r.status === 200 && r.body === want ? true : "got " + r.body.slice(0, 120);
  });
  await check("download-4mb", async () => {
    const r = await fetch("download?size=4194304");
    const buf = await r.arrayBuffer();
    const want = r.headers.get("X-Body-SHA256");
    if (r.status !== 200) return "status " + r.status;
    if (buf.byteLength !== 4194304) return "length " + buf.byteLength;
    return (await sha(buf)) === want ? true : "sha256 differs";
  });
  const protocols = {
    page: performance.getEntriesByType("navigation")[0].nextHopProtocol,
    get: hop("get"), "post-5mb": hop("post-5mb"), "download-4mb": hop("download?size=4194304"),
  };
  document.getElementById("result").textContent = JSON.stringify({checks, protocols});
})();
</script>
"""
