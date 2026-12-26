#!/usr/bin/env python3
"""Certificates from Pebble, the test authority of Let's Encrypt, which comes and looks for itself.

The fake authorities of the tests say what we think that an authority says. This one is strict, and written by those who
run the real one. The whole program asks it for certificates in every way: http-01, tls-alpn-01, dns-01 with a webhook, and
on demand at the first handshake. Then each site is visited over HTTPS, and its certificate is checked.

Usage: scripts/pebble.py target/release/uniproxy        (Linux with Docker; nothing else may use the ports below)
"""

import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

PEBBLE = "ghcr.io/letsencrypt/pebble:2.10.3"
DNS = "ghcr.io/letsencrypt/pebble-challtestsrv:2.10.3"
# What Pebble looks at (its own test configuration), and where it listens.
HTTP, TLS, DIRECTORY, ROOTS = 5002, 5001, 14000, 15000
RESOLVER, RECORDS, HELPER, ADMIN = 8053, 8055, 5555, 9099
PATIENCE = 90
WAYS = {"http.pebble-check.net": "http-01", "alpn.pebble-check.net": "tls-alpn-01", "dns.pebble-check.net": "dns-01"}
WILD, DEMAND, STRANGER = "*.wild.pebble-check.net", "shop.customers.pebble-check.net", "stranger.customers.pebble-check.net"


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def post(port, path, body):
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", json.dumps(body).encode(), {"Content-Type": "application/json"})
    return urllib.request.urlopen(request, timeout=5).read()


class Helper(http.server.BaseHTTPRequestHandler):
    """The operator's side: writes TXT records (webhook), says who may have a certificate (ask), and is the server of the sites."""

    asked = []

    def do_POST(self):
        record = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/present":
            post(RECORDS, "/set-txt", {"host": record["fqdn"], "value": record["value"]})
        elif self.path == "/cleanup":
            post(RECORDS, "/clear-txt", {"host": record["fqdn"]})
        self.answer(200, b"")

    def do_GET(self):
        if self.path.startswith("/check?domain="):
            name = self.path.split("=", 1)[1]
            Helper.asked.append(name)
            return self.answer(200 if name == DEMAND else 404, b"")
        self.answer(200, b"the site")

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def config(storage):
    def section(way, more=""):
        return f"{{ ca: \"https://localhost:{DIRECTORY}/dir\", email: ops@pebble-check.net, challenge: {way}{more} }}"

    hook = f', dns_provider: {{ webhook: {{ url: "http://127.0.0.1:{HELPER}" }} }}, dns_check: false, dns_delay: 1s'
    to = f'to: "127.0.0.1:{HELPER}", health: off'
    return f"""\
listen: {{ http: "127.0.0.1:{HTTP}", https: "127.0.0.1:{TLS}", admin: "127.0.0.1:{ADMIN}" }}
# Where the records are to be seen: the DNS of the world knows nothing of them.
dns: {{ servers: ["127.0.0.1:{RESOLVER}"] }}
tls:
  storage: {storage}
  on_demand: {{ ask: "http://127.0.0.1:{HELPER}/check", wait: 60s }}
acme:
  web: {section("http-01")}
  alpn: {section("tls-alpn-01")}
  dns: {section("dns-01", hook)}
sites:
  http.pebble-check.net: {{ {to}, tls: {{ acme: web }} }}
  alpn.pebble-check.net: {{ {to}, tls: {{ acme: alpn }} }}
  dns.pebble-check.net: {{ {to}, tls: {{ acme: dns }} }}
  "{WILD}": {{ {to}, tls: {{ acme: dns }} }}
  "*.customers.pebble-check.net": {{ {to}, tls: {{ acme: web, on_demand: true }} }}
"""


def visit(name, roots, timeout):
    """The certificate that the site `name` shows, after it has been checked, and an answer over it."""
    context = ssl.create_default_context(cadata=roots)
    with socket.create_connection(("127.0.0.1", TLS), timeout=timeout) as raw, context.wrap_socket(raw, server_hostname=name) as s:
        cert = s.getpeercert()
        s.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
        answer = b""
        while piece := s.recv(4096):
            answer += piece
        if b" 200 " not in answer.split(b"\r\n", 1)[0] or not answer.endswith(b"the site"):
            raise ValueError(f"{name}: {answer[:200]}")
        return cert


def until(what, attempt):
    end, last = time.monotonic() + PATIENCE, None
    while time.monotonic() < end:
        try:
            return attempt()
        except (OSError, ValueError) as e:
            last = e
            time.sleep(0.5)
    raise SystemExit(f"{what}: {last}")


def main():
    program = os.path.abspath(sys.argv[1])
    names = [f"uniproxy-pebble-{os.getpid()}", f"uniproxy-pebble-dns-{os.getpid()}"]
    threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", HELPER), Helper).serve_forever, daemon=True).start()
    proxy = None
    with tempfile.TemporaryDirectory() as dir:
        try:
            docker("run", "-d", "--name", names[1], "--network", "host", DNS, "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "")
            docker("run", "-d", "--name", names[0], "--network", "host", "-e", "PEBBLE_VA_NOSLEEP=1", PEBBLE, "-config", "/test/config/pebble-config.json", "-strict", "-dnsserver", f"127.0.0.1:{RESOLVER}")
            ca = os.path.join(dir, "ca.pem")
            docker("cp", f"{names[0]}:/test/certs/pebble.minica.pem", ca)
            trusted = ssl.create_default_context(cafile=ca)
            until("Pebble", lambda: urllib.request.urlopen(f"https://localhost:{DIRECTORY}/dir", context=trusted, timeout=5).read())
            roots = urllib.request.urlopen(f"https://localhost:{ROOTS}/roots/0", context=trusted, timeout=5).read().decode()
            path = os.path.join(dir, "uniproxy.yaml")
            with open(path, "w", encoding="utf-8") as f:
                f.write(config(os.path.join(dir, "state")))
            proxy = subprocess.Popen([program, "-c", path], stdout=subprocess.DEVNULL, env={**os.environ, "UNIPROXY_ACME_CA_ROOT": ca})
            print("| Проверка | Имя | Результат |\n|---|---|---|")
            for name, way in [*WAYS.items(), ("a.wild.pebble-check.net", "dns-01, `*.`")]:
                cert = until(f"{way}: {name}", lambda name=name: visit(name, roots, 5))
                print(f"| {way} | {name} | {', '.join(n for _, n in cert['subjectAltName'])} |", flush=True)
            began = time.monotonic()
            visit(DEMAND, roots, 70)
            print(f"| по первому обращению | {DEMAND} | за {time.monotonic() - began:.1f} с |", flush=True)
            visit(DEMAND, roots, 5)
            try:
                visit(STRANGER, roots, 20)
                raise SystemExit("a stranger has got a certificate")
            except (OSError, ssl.SSLError):
                print(f"| чужое имя | {STRANGER} | отказано |", flush=True)
            if Helper.asked.count(DEMAND) != 1 or STRANGER not in Helper.asked:
                raise SystemExit(f"asked about {Helper.asked}")
        finally:
            if proxy:
                proxy.terminate()
                proxy.wait(20)
            for name in names:
                if sys.exc_info()[0]:
                    said = subprocess.run(["docker", "logs", "--tail", "60", name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
                    print(f"== {name}\n{said[-6000:]}", file=sys.stderr)
                subprocess.run(["docker", "rm", "-fv", name], capture_output=True)


if __name__ == "__main__":
    main()
