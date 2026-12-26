# UniProxy

A reverse proxy and load balancer in Rust. The goal is all of HAProxy's functionality with a
simpler configuration, memory safety, and more speed.

> **Status: early.** Not ready for production. The configuration format still changes. About 73% of the
> 2035 keywords in HAProxy's documentation are covered; the exact state of each one is in
> [docs/parity.md](docs/parity.md). A first security review has been worked through; no outside party has
> audited it.

## What works

- HTTP/1.1, HTTP/2 and HTTP/3 to clients, HTTP/1.1 and HTTP/2 to servers (gRPC with trailers and
  streaming both ways), FastCGI servers, WebSocket, raw TCP, unix sockets
- Files from the disk as a web server: ranges, conditions, precompressed files, listings
- TLS with SNI, automatic certificates (ACME), client certificates (mTLS), TLS to servers
- Routing by host, path, method, header and query
- HAProxy ACLs, sample fetches and converters; `http-request`, `http-response`,
  `http-after-response` and `tcp-request` rules; stick tables
- Load balancing with queues, weights, slow start, backup servers, cookie persistence, retries
- Health checks: TCP, HTTP/1.1, HTTP/2, gRPC, FastCGI, scripted sequences, agent, live traffic
- Compression (Brotli, gzip), response cache, error pages, rate and bandwidth limits
- Runtime API (HAProxy's commands; servers added and removed while running), Prometheus metrics,
  web UI
- Access log in any format, syslog, log rings; receives syslog over UDP and TCP and passes it on
- Master/worker process: reload without dropping connections, restart after a crash
- Overload protection: exact connection limits; when all places are taken, idle connections make
  room for new clients
- `uniproxy-import`: translates an `haproxy.cfg`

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
(commit fc2db14, 2026-12-23):

| | UniProxy | nginx 1.30 | HAProxy 3.5 |
|---|---|---|---|
| HTTP/1.1, 1 site | 45.2 | 42.5 | 35.7 |
| HTTP/2, 1 site | 43.5 | 34.4 | 28.6 |
| HTTP/1.1, 500 sites | 66.4 | 59.5 | 48.3 |
| HTTP/2, 500 sites | 48.5 | 43.0 | 37.2 |
| 64 KB files, 500 sites | 22.2 | **26.4** | 12.7 |
| HTTP/1.1, 500 sites, access log | 68.0 | 55.3 | 47.3 |
| TCP | 101.7 | 98.9 | 92.2 |
| HTTPS, HTTP/1.1 | 30.9 | 22.2 | 19.0 |
| HTTPS, HTTP/2 | 34.6 | 32.8 | 19.0 |
| HTTPS, 64 KB files | 7.9 | 6.9 | 4.0 |
| HTTPS, a connection for each request | 4.9 | 1.7 | 1.4 |

Each group of rows ran on a machine of its own: compare within a row, not between rows.
Differences of a few percent are within the noise of a shared runner. nginx passes on 64 KB files
faster when they are not encrypted, and the slowest 1% of them arrive sooner (10 ms against 14 ms).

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
