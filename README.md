# UniProxy

A reverse proxy and load balancer in Rust. The goal is all of HAProxy's functionality with a
simpler configuration, memory safety, and more speed.

> **Status: early.** Not ready for production. The configuration format still changes. About 73% of the
> 2035 keywords in HAProxy's documentation are covered; the exact state of each one is in
> [docs/parity.md](docs/parity.md). A first security review has been worked through; no outside party has
> audited it.

## What works

- HTTP/1.1, HTTP/2 and HTTP/3 to clients, HTTP/1.1 and HTTP/2 to servers (gRPC with trailers and
  streaming both ways), FastCGI, uwsgi and SCGI servers, WebSocket, raw TCP, unix sockets
- UDP (DNS, syslog, game servers, WireGuard, QUIC passed through): sessions that a flood of forged
  addresses cannot push out, and that go on over a reload
- Files from the disk as a web server: ranges, conditions, precompressed files, listings, several names to try
- Server-side includes, signed links that expire, a cookie that tells visitors apart
- TLS with SNI, automatic certificates (ACME) with wildcards over DNS (Cloudflare, RFC 2136, acme-dns, webhook) and
  for IP addresses, certificates on demand for the domains of customers, certificates of its own for internal
  names, client certificates (mTLS), TLS to servers
- Routing by host, path, method, header and query; several ports, each with sites, limits and rules of its own
- HAProxy ACLs, sample fetches and converters; `http-request`, `http-response`,
  `http-after-response` and `tcp-request` rules; stick tables
- Country, city or network of a client from a MaxMind database (`.mmdb`), in every rule and log line
- Load balancing with queues, weights, slow start, backup servers, cookie persistence, retries
- Health checks: TCP, UDP, DNS, HTTP/1.1, HTTP/2, gRPC, FastCGI, scripted sequences, agent, live traffic
- Compression (Brotli, gzip), response cache in memory and on disk, error pages, rate and bandwidth limits
- The cache hides a slow or dead server: old answers while it is away or while they are renewed, one request for
  many waiting clients, large files in pieces
- Texts replaced in the bodies of answers, as they pass
- Mirroring: copies of the requests, or of a share of them, for other servers; the client never waits for them
- Distributed tracing with OpenTelemetry: W3C trace context, spans over OTLP/HTTP
- Runtime API (HAProxy's commands; servers added and removed while running), Prometheus metrics,
  web UI; HAProxy's statistics page on a site, behind its login
- Pieces of configuration that are written once and used in many places (`snippets`, `import`)
- Access log in any format, syslog, log rings; receives syslog over UDP and TCP and passes it on
- Master/worker process: reload without dropping connections, restart after a crash
- One address for several machines (VRRP version 3, as keepalived): when one dies or is stopped, another
  one has the address after a few seconds
- Overload protection: exact connection limits; when all places are taken, idle connections make
  room for new clients
- `uniproxy-import`: translates an `haproxy.cfg` or a `Caddyfile`, in the order in which Caddy runs its directives

Linux is the target; macOS works and is meant for development. FreeBSD has code paths but is not
tested yet.

## Try it

```sh
cargo build --release
target/release/uniproxy --to 127.0.0.1:3000      # everything on :8080 goes to your app
```

With a configuration file (`./uniproxy.yaml` is found by itself):

```sh
cat > uniproxy.yaml <<'YAML'
listen: { http: ":8080" }
sites:
  localhost:
    tls: off
    to: ["127.0.0.1:3000", "127.0.0.1:3001"]
YAML
target/release/uniproxy
```

On a server run it as a service: [contrib/uniproxy.service](contrib/uniproxy.service) starts it with the
machine, and again if it should ever end or hang.

`uniproxy --check` validates the configuration without starting; `kill -HUP` reloads it without
dropping connections. All keys are in
[docs/config.md](docs/config.md) (Russian); [docs/config.schema.json](docs/config.schema.json)
gives completion in editors.

## Speed

Thousands of requests per second on one ARM core of a GitHub runner, medians of three rounds
(commit c45f593, 2026-12-26). None of them writes an access log, but in the row that says so. The best of
a row is bold, also when the difference is within the noise:

| | UniProxy | nginx 1.30 | HAProxy 3.5 | Envoy | Traefik | Caddy |
|---|---|---|---|---|---|---|
| HTTP/1.1, 1 site | **74.4** | 70.8 | 60.8 | 29.5 | 23.6 | 18.2 |
| HTTP/2, 1 site | **100.1** | 60.9 | 54.5 | 26.7 | 15.2 | 11.3 |
| HTTP/3 | **85.3** | 77.5 | 56.8 | — | — | 10.3 |
| HTTP/1.1, 500 sites | **66.6** | 61.9 | 50.3 | 22.0 | 16.7 | 8.5 |
| HTTP/2, 500 sites | **77.1** | 44.3 | 36.8 | 19.5 | 11.9 | 6.1 |
| 64 KB files of a server, 500 sites | **30.0** | 29.6 | 12.7 | 12.0 | 11.2 | 6.7 |
| HTTP/1.1, 500 sites, access log | **39.5** | 20.0 | 21.4 | 6.3 | 4.6 | 0.8 |
| TCP | **69.2** | 62.0 | 56.2 | 25.8 | 47.7 | — |
| HTTPS, HTTP/1.1 | **50.1** | 32.9 | 29.7 | 10.9 | 10.1 | 8.4 |
| HTTPS, HTTP/2 | **66.1** | 41.7 | 28.2 | 13.1 | 7.2 | 6.2 |
| HTTPS, 64 KB files of a server | **12.7** | 8.6 | 5.9 | 4.2 | 4.9 | 4.4 |
| HTTP/3, 64 KB files of a server | **11.8** | 4.3 | 7.5 | — | — | 3.9 |
| HTTPS, a connection for each request | **6.2** | 2.0 | 1.7 | 2.7 | 2.2 | 1.9 |
| 1 KB from the disk, HTTP/1.1 | **169.7** | 123.6 | — | — | — | 27.6 |
| 16 KB from the disk, HTTP/1.1 | **111.1** | 93.4 | — | — | — | 21.1 |
| 64 KB from the disk, HTTP/1.1 | 81.7 | **83.4** | — | — | — | 16.5 |
| 1 KB from the disk, HTTP/2 | **246.6** | 102.1 | — | — | — | 14.8 |
| 64 KB from the disk, HTTPS | **20.7** | 17.3 | — | — | — | 12.8 |

Each group of rows ran on a machine of its own: compare within a row, not between rows.
Differences of a few percent are within the noise of a shared runner. The slowest 1% of the answers
come sooner from nginx in two rows: 64 KB files of a server after 9.6 ms against 13.6 ms, HTTP/3 after
11.3 ms against 12.0 ms. A full TLS handshake costs all of them the same.

The `bench` workflow repeats the comparison, also with Caddy, Traefik and Envoy; `bench/run.sh`
runs it in Docker on your machine: measure on your own hardware before drawing conclusions.

## Safety

- `unsafe` is allowed in one crate, `uniproxy-io` (system calls); each block states why it is sound.
- Every parser of network input has a fuzz target (`scripts/fuzz.sh`).
- `difftest/` sends the same malformed and smuggling requests to HAProxy and UniProxy and
  compares what the server behind them receives.
- `scripts/endure.py` kills the worker and the servers, breaks the configuration and fills the disk
  under load, and counts every answer that is lost, cut or somebody else's.
- Defaults are in [docs/security-defaults.md](docs/security-defaults.md).

Report a vulnerability privately: see [SECURITY.md](SECURITY.md).

## Development

```sh
cargo install cargo-nextest --locked
scripts/check.sh              # build, all tests, clippy: run before every commit
scripts/test-linux.sh         # the tests in a Linux container
scripts/fuzz.sh 60            # every fuzz target for a minute (needs nightly and cargo-fuzz)
```

## License

GPL-2.0-or-later, as HAProxy. Parts of UniProxy (hash functions, fingerprints, health check
packets, built-in error pages) follow HAProxy's source code. UniProxy is an independent project,
not affiliated with HAProxy Technologies or the HAProxy authors.
