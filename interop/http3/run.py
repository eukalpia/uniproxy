#!/usr/bin/env python3
"""HTTP/3 interop: clients that others have written talk to UniProxy over QUIC.

Clients: headless Chrome (forced QUIC, then HTTP/3 found through alt-svc), quic-go (go/) and
aioquic (aioquic_client.py). The driver makes a certificate, starts a backend and the proxy
(HTTPS and HTTP/3 on one port, access log as JSON lines), runs the clients one after another and
checks each request in the proxy's access log: a check passes only if the client reports it ok
and the log shows HTTP/3.0 for its requests. Everything it starts is stopped, also on error.

The alt-svc check of Chrome reads the net log: it passes when Chrome started a QUIC connection to
the host and port that the proxy advertised. With `--advertise off` the proxy sends no Alt-Svc,
and that check must fail: the proof that it measures what it says.

Usage, from the repository root (the binary must be built):
    python3 interop/http3/run.py target/debug/uniproxy
    python3 interop/http3/run.py target/debug/uniproxy --clients go,aioquic
    python3 interop/http3/run.py target/debug/uniproxy --python .venv/bin/python
    python3 interop/http3/run.py target/debug/uniproxy --clients chrome-alt --advertise off

Needs: openssl, go (for the quic-go client), Chrome (CHROME=/path or google-chrome on PATH), and
a Python with aioquic (requirements.txt) for the aioquic client. Results: interop/http3/results/.
Exit status 1 if any check failed.
"""

import argparse
import base64
import hashlib
import html
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")
sys.path.insert(0, HERE)

from backend import Backend  # noqa: E402  (the backend is a module beside this file)

HOST = "a.test"
CHECKS = ["get", "head", "post-5mb", "download-20mb", "concurrent-50", "cancel", "trailers", "idle", "reload"]
CLIENTS = ["chrome-forced", "chrome-alt", "go", "aioquic"]
# aioquic 1.10 closes the connection on a HEAD answer with Content-Length (RFC 9114 4.1.2 allows it);
# go/head covers HEAD.
AIOQUIC_CHECKS = [c for c in CHECKS if c != "head"]
HTTP3 = "HTTP/3.0"
# The fields of a line of the access log; %HV is the HTTP version, which the stock json format lacks.
LOG_FORMAT = ('{"client":"%ci","method":"%HM","path":"%HP","version":"%HV",'
              '"status":"%ST","termination":"%ts"}')
RESULT_RE = re.compile(r"^(ok|FAILED) ([a-z0-9-]+)(?:: (.*))?$")
TIMEOUT = {"chrome-forced": 300, "chrome-alt": 300, "go": 900, "aioquic": 900}


class Stop(Exception):
    """A failure that ends the run: nothing after it can be checked."""


# ------------------------------------------------------------------ processes

def run_capture(cmd, timeout, cwd=None, stdin=None, raw=False, env=None):
    """Runs a command in its own process group. Returns (exit code or None, stdout, stderr); the
    output is text unless `raw`."""
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.PIPE if stdin is not None else None,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
        code = proc.returncode
    except subprocess.TimeoutExpired:
        kill_group(proc)
        out, err = proc.communicate()
        code = None
    try:
        os.killpg(proc.pid, signal.SIGKILL)  # what the command started and left behind
    except ProcessLookupError:
        pass
    if raw:
        return code, out, err.decode("utf-8", "replace")
    return code, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def kill_group(proc, grace=20):
    """Stops the process (TERM, so that it finishes what is in flight), then whatever it started:
    the rest of its process group, killed."""
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_listening(port, proc, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        if proc.poll() is not None:
            raise Stop(f"the proxy has exited with {proc.returncode}, see proxy.log")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise Stop(f"the proxy does not listen on port {port} after {timeout} s")
            time.sleep(0.1)


# ------------------------------------------------------------------ certificate

def openssl(*args, stdin=None):
    code, out, err = run_capture(["openssl", *args], timeout=60, stdin=stdin, raw=True)
    if code != 0:
        raise Stop(f"openssl {args[0]}: {err.strip()[-400:]}")
    return out


def make_certificate(work):
    """A CA and a certificate for HOST signed by it. Returns (cert path, pem path with the key,
    SPKI hash, CA certificate path)."""
    ca_key, ca, key, csr, cert, pem = (os.path.join(work, n) for n in
                                       ("ca-key.pem", "ca.pem", "key.pem", "a.csr", "cert.pem", "a.pem"))
    ext = os.path.join(work, "ext.cnf")
    with open(ext, "w") as f:
        f.write(f"subjectAltName=DNS:{HOST}\nbasicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca, "-days", "2",
            "-subj", "/CN=uniproxy interop CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", f"/CN={HOST}")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-out", cert,
            "-days", "2", "-extfile", ext)
    # Chrome takes the hash of the SubjectPublicKeyInfo: SHA-256 of its DER, in base64.
    _, pub, _ = run_capture(["openssl", "x509", "-in", cert, "-pubkey", "-noout"], timeout=60)
    code, der, err = run_capture(["openssl", "pkey", "-pubin", "-outform", "DER"], timeout=60,
                                 stdin=pub.encode(), raw=True)
    if code != 0 or not der:
        raise Stop(f"openssl pkey: {err.strip()}")
    spki = base64.b64encode(hashlib.sha256(der).digest()).decode()
    with open(pem, "wb") as out:
        for name in (cert, key):
            with open(name, "rb") as f:
                out.write(f.read())
    return cert, pem, spki, ca


# ------------------------------------------------------------------ proxy

def write_config(work, port, backend_port, pem, access, advertise):
    path = os.path.join(work, "uniproxy.yaml")
    http3 = "on" if advertise == "on" else "{ advertise: off }"
    with open(path, "w") as f:
        f.write(f"""listen: {{ http: off, https: "127.0.0.1:{port}", http3: {http3} }}
log: {{ access: "{access}", format: '{LOG_FORMAT}' }}
sites:
  {HOST}:
    to: "127.0.0.1:{backend_port}"
    health: off
    tls: {{ cert: "{pem}", key: "{pem}" }}
""")
    return path


class Proxy:
    def __init__(self, binary, config, log_path):
        self.binary, self.config, self.log_path = binary, config, log_path
        self.proc = None
        self._log = None

    def start(self):
        self._log = open(self.log_path, "w")
        self.proc = subprocess.Popen([self.binary, "-c", self.config], stdout=self._log,
                                     stderr=subprocess.STDOUT, start_new_session=True)

    def stop(self):
        if self.proc is not None:
            kill_group(self.proc)
        if self._log is not None:
            self._log.close()


class ReloadWatch:
    """Sends SIGHUP to the master once a request with ?ms= waits in the backend: the reload comes
    while a slow request is under way."""

    def __init__(self, backend, pid):
        self.fired = False
        self._backend, self._pid = backend, pid
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self._stop.is_set():
            if self._backend.inflight > 0:
                os.kill(self._pid, signal.SIGHUP)
                self.fired = True
                return
            self._stop.wait(0.01)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(5)


# ------------------------------------------------------------------ access log

def read_log(path):
    """The lines of the access log that are JSON; a line that is not is skipped."""
    entries = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    pass
    except FileNotFoundError:
        pass
    return entries


def matching(entries, client, check):
    """The entries for /<client>/<check>, also /<client>/<check>/... (the query is not logged)."""
    prefix = f"/{client}/{check}"
    return [e for e in entries if e.get("path") == prefix or str(e.get("path", "")).startswith(prefix + "/")]


def wait_log(path, client, names, timeout=20):
    """Reads the log until every name has a line: the proxy writes a line when a request ends."""
    deadline = time.monotonic() + timeout
    while True:
        entries = read_log(path)
        if all(matching(entries, client, n) for n in names) or time.monotonic() > deadline:
            return entries
        time.sleep(0.2)


def log_problem(entries, client, check, mode):
    """None if the log shows the check over HTTP/3: mode 'all' (every request) or 'any' (one)."""
    versions = [str(e.get("version")) for e in matching(entries, client, check)]
    if not versions:
        return f"the access log has no request for /{client}/{check}"
    if mode == "all":
        other = sorted(set(versions) - {HTTP3})
        return f"the access log shows {', '.join(other)} for /{client}/{check}" if other else None
    return None if HTTP3 in versions else f"the access log shows {', '.join(sorted(set(versions)))} only"


def parse_lines(text):
    """`ok <check>` and `FAILED <check>: <reason>` lines of a client -> {check: (ok, reason)}."""
    found = {}
    for line in text.splitlines():
        m = RESULT_RE.match(line.strip())
        if m:
            found[m.group(2)] = (m.group(1) == "ok", m.group(3) or "")
    return found


# ------------------------------------------------------------------ clients

def build_go(work):
    binary = os.path.join(work, "h3-go")
    go = shutil.which("go") or "/usr/local/go/bin/go"
    code, _, err = run_capture([go, "build", "-o", binary, "."], timeout=900, cwd=os.path.join(HERE, "go"))
    if code != 0:
        raise Stop(f"go build: {err.strip()[-800:]}")
    return binary


def find_chrome():
    cand = os.environ.get("CHROME")
    if cand:
        return cand
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    if os.path.exists(mac):
        return mac
    raise Stop("no Chrome: set CHROME or put google-chrome on PATH")


def run_chrome(ctx, client, forced):
    """Headless Chrome loads the page and prints the DOM. Returns (result dict or None, output).

    Both runs take the certificate by its SPKI hash, as the flag is for. The forced run adds
    --origin-to-force-quic-on; the other run must find HTTP/3 through Alt-Svc on its own."""
    profile = os.path.join(ctx.work, f"profile-{client}")
    cmd = [find_chrome(), "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run",
           f"--user-data-dir={profile}",
           f"--host-resolver-rules=MAP {HOST} 127.0.0.1"]
    cmd.append(f"--ignore-certificate-errors-spki-list={ctx.spki}")
    if forced:
        cmd.append(f"--origin-to-force-quic-on={HOST}:{ctx.port}")
    # The net log says what Chrome did with the Alt-Svc header; it is kept with the results.
    cmd += [f"--log-net-log={os.path.join(RESULTS, client + '.netlog.json')}",
            "--net-log-capture-mode=Default"]
    cmd += ["--virtual-time-budget=60000", "--dump-dom", f"https://{HOST}:{ctx.port}/{client}/page"]
    code, out, err = run_capture(cmd, timeout=TIMEOUT[client])
    with open(os.path.join(RESULTS, f"{client}.dom.html"), "w") as f:
        f.write(out)
    with open(os.path.join(RESULTS, f"{client}.stderr.txt"), "w") as f:
        f.write(err)
    m = re.search(r'<pre id="result">(.*?)</pre>', out, re.S)
    if not m:
        return None, f"exit {code}; no result in the DOM\n{err[-2000:]}"
    return json.loads(html.unescape(m.group(1))), err


def run_command(ctx, client, cmd, reload):
    """A client that prints `ok`/`FAILED` lines; the proxy is reloaded while it runs if `reload`."""
    watch = ReloadWatch(ctx.backend, ctx.proxy.proc.pid) if reload else None
    if watch:
        watch.__enter__()
    try:
        code, out, err = run_capture(cmd, timeout=TIMEOUT[client])
    finally:
        if watch:
            watch.__exit__(None, None, None)
    text = out + ("\n" + err if err.strip() else "") + ("" if code is not None else "\ntimeout")
    with open(os.path.join(RESULTS, f"{client}.txt"), "w") as f:
        f.write(text)
    return parse_lines(out), watch.fired if watch else True, code, err


class Ctx:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def check_plain(ctx, client, cmd, names, report):
    """quic-go and aioquic: the checks of the client, each also in the access log over HTTP/3."""
    results, reloaded, code, err = run_command(ctx, client, cmd, reload=True)
    entries = wait_log(ctx.access, client, names)
    for name in names:
        ok, reason = results.get(name, (False, f"no result from the client (exit {code}): {err.strip()[-300:]}"))
        if ok and name == "reload" and not reloaded:
            ok, reason = False, "the reload was never sent: no slow request reached the backend"
        if ok:
            problem = log_problem(entries, client, name, "all")
            ok, reason = (problem is None), (problem or "")
        report(f"{client}/{name}", ok, reason)


# What the alt-svc check rests on. Confirmed in the net log of the run that was green on this branch
# (chrome-alt.netlog.json, the table of constants in it): an Alt-Svc `quic a.test:PORT` is seen
# (HTTP_STREAM_JOB_CONTROLLER_ALT_SVC_FOUND), Chrome starts the QUIC job (HTTP_STREAM_JOB with type
# "alternative", using_quic), and in the earlier run where the handshake failed the QUIC session closed
# with QUIC_TLS_CERTIFICATE_UNKNOWN (199) and the job reported ERR_QUIC_PROTOCOL_ERROR (-356). The same
# certificate passes in the forced run (chrome-forced) with the SPKI flag. NOT confirmed: the
# ERR_QUIC_CERT_ROOT_NOT_KNOWN (-380) of a private root; it appears only in the table of names of the
# net log, never as a value, and the rule that Chrome takes QUIC only from known roots comes from a
# proto-quic mailing-list thread, not from the source. So the check asks only what the proxy's
# alt-svc can prove: that Chrome tried QUIC to the advertised host and port. The proof is the run
# with `--advertise off`, where this check must fail.
def quic_attempts(netlog, port):
    """(number of QUIC connections Chrome started to HOST:port as an alternative, Alt-Svc values
    it saw). The job of a connection is the event HTTP_STREAM_JOB with type "alternative"."""
    try:
        with open(netlog, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return 0, []
    names = {v: k for k, v in data.get("constants", {}).get("logEventTypes", {}).items()}
    attempts, found = 0, []
    for event in data.get("events", []):
        params = event.get("params") or {}
        if not isinstance(params, dict):
            continue
        kind = names.get(event.get("type"))
        if kind == "HTTP_STREAM_JOB" and params.get("type") == "alternative" and params.get("using_quic") \
                and params.get("destination") == f"https://{HOST}:{port}":
            attempts += 1
        elif kind == "HTTP_STREAM_JOB_CONTROLLER_ALT_SVC_FOUND":
            found.append(params.get("alt_svc"))
    return attempts, found


def check_chrome(ctx, client, forced, report):
    dom, err = run_chrome(ctx, client, forced)
    names = ["page", "get", "post-5mb", "download-4mb"] if forced else ["get", "post-5mb", "download-4mb"]
    entries = wait_log(ctx.access, client, names)
    if dom is None:
        for name in names:
            report(f"{client}/{name}", False, f"Chrome: {err.strip()[-400:]}")
        return
    js = {c["name"]: c for c in dom.get("checks", [])}
    hops = dom.get("protocols", {})
    if forced:
        if hops.get("page") != "h3":
            report(f"{client}/page", False, f"the page came over {hops.get('page')}")
        else:
            problem = log_problem(entries, client, "page", "all")
            report(f"{client}/page", problem is None, problem or "")
    for name in ("get", "post-5mb", "download-4mb"):
        c = js.get(name, {"ok": False, "reason": "not run by the page"})
        ok, reason = c["ok"], c["reason"]
        if ok and forced:
            problem = log_problem(entries, client, name, "all")
            ok, reason = problem is None, problem or ""
        report(f"{client}/{name}", ok, reason)
    if not forced:
        # What the proxy's Alt-Svc makes Chrome do: a QUIC connection to that host and port.
        attempts, found = quic_attempts(os.path.join(RESULTS, f"{client}.netlog.json"), ctx.port)
        report(f"{client}/alt-svc-tried", attempts > 0,
               f"the net log has no QUIC connection to {HOST}:{ctx.port}; Alt-Svc seen: {found or 'none'}")


def run_client(ctx, client, report):
    if client.startswith("chrome"):
        check_chrome(ctx, client, client == "chrome-forced", report)
    elif client == "go":
        if not hasattr(ctx, "go_binary"):
            ctx.go_binary = build_go(ctx.work)
        check_plain(ctx, client, [ctx.go_binary, "-base", ctx.base, "-host", HOST, "-ca", ctx.ca,
                                  "-name", "go"], CHECKS, report)
    elif client == "aioquic":
        check_plain(ctx, client, [ctx.python, "-I", os.path.join(HERE, "aioquic_client.py"),
                                  "--base", ctx.base, "--ca", ctx.ca, "--name", "aioquic"], AIOQUIC_CHECKS, report)


# ------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser(description="HTTP/3 interop of UniProxy with Chrome, quic-go and aioquic.")
    ap.add_argument("binary", help="the uniproxy binary, for example target/debug/uniproxy")
    ap.add_argument("--clients", default=",".join(CLIENTS), help="comma-separated subset of: " + ", ".join(CLIENTS))
    ap.add_argument("--python", default=sys.executable, help="interpreter with aioquic installed")
    ap.add_argument("--advertise", choices=("on", "off"), default="on",
                    help="off: the proxy sends no Alt-Svc (listen.http3.advertise: off), for the proof")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory")
    args = ap.parse_args()

    wanted = [c for c in args.clients.split(",") if c]
    unknown = [c for c in wanted if c not in CLIENTS]
    if unknown:
        ap.error("unknown clients: " + ", ".join(unknown))
    binary = os.path.abspath(args.binary)
    shutil.rmtree(RESULTS, ignore_errors=True)
    os.makedirs(RESULTS)

    lines, failures = [], []

    def report(name, ok, reason=""):
        line = f"{name}: ok" if ok else f"{name}: FAILED: {reason}"
        print(line, flush=True)
        lines.append(line)
        if not ok:
            failures.append(name)

    work = tempfile.mkdtemp(prefix="interop-http3-")
    backend = Backend()
    backend.start()
    proxy = None
    access = None
    try:
        cert, pem, spki, ca = make_certificate(work)
        port = free_port()
        access = os.path.join(work, "access.jsonl")
        config = write_config(work, port, backend.port, pem, access, args.advertise)
        code, out, err = run_capture([binary, "-c", config, "--check"], timeout=60)
        if code != 0:
            raise Stop(f"the configuration does not check: {(out + err).strip()[-600:]}")
        proxy = Proxy(binary, config, os.path.join(RESULTS, "proxy.log"))
        proxy.start()
        wait_listening(port, proxy.proc)
        ctx = Ctx(work=work, backend=backend, proxy=proxy, port=port, cert=cert, ca=ca, spki=spki,
                  access=access, base=f"https://127.0.0.1:{port}", python=args.python)
        for client in wanted:
            try:
                run_client(ctx, client, report)
            except Stop as e:
                report(client, False, str(e))
            except Exception as e:  # one client's failure does not stop the others
                report(client, False, repr(e))
    except Stop as e:
        report("setup", False, str(e))
    except Exception as e:  # the run must end with a report and the processes stopped
        report("setup", False, repr(e))
    finally:
        if proxy is not None:
            proxy.stop()
        backend.stop()
        if access and os.path.exists(access):
            shutil.copy(access, os.path.join(RESULTS, "access.jsonl"))
        with open(os.path.join(RESULTS, "summary.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
        if args.keep:
            print(f"kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)

    print(f"{len(lines) - len(failures)} ok, {len(failures)} failed", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
