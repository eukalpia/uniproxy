#!/usr/bin/env python3
"""Ломает прокси под нагрузкой и считает, что потеряно.

    scripts/endure.py target/release/uniproxy [--seconds 30] [--only reload,crash] [--connections 48]

За прокси стоят три сервера. Клиенты шлют GET и POST со своим номером, по HTTP и HTTPS; сервер отвечает
телом, которое зависит от номера, и записывает каждый полученный POST. Поэтому видно всё: ответ, который
не пришёл, оборван или чужой, POST, который выполнен дважды или пропал, хотя клиенту сказано «готово».
Сценарий не прошёл, если нарушено то, что прокси обещает в этом случае (см. SCENARIOS).
"""

import argparse
import asyncio
import collections
import multiprocessing
import os
import random
import re
import resource
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import zlib

PATIENCE = 15  # столько секунд клиент ждёт ответа, потом считает его пропавшим


def body_of(ident, size):
    return (ident.encode() * (size // len(ident) + 1))[:size]


async def read_message(reader):
    """Голова и тело сообщения; None, если соединение закрыто до первого байта."""
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as e:
        if not e.partial:
            return None
        raise
    lines = head.decode("latin-1").split("\r\n")
    fields = {n.strip().lower(): v.strip() for n, _, v in (line.partition(":") for line in lines[1:] if line)}
    if fields.get("transfer-encoding") == "chunked":
        body = b""
        while True:
            size = int((await reader.readuntil(b"\r\n")).strip(), 16)
            body += await reader.readexactly(size)
            await reader.readexactly(2)
            if not size:
                break
    else:
        body = await reader.readexactly(int(fields.get("content-length", 0)))
    return lines[0], fields, body


# --- сервер за прокси ---

def backend(port, journal):
    log = os.open(journal, os.O_WRONLY | os.O_CREAT | os.O_APPEND)

    async def serve(reader, writer):
        try:
            while True:
                got = await read_message(reader)
                if got is None:
                    break
                method, target, _ = got[0].split(" ")
                path, _, size = target.partition("?")
                ident = path[1:]
                if method == "POST":
                    os.write(log, (ident + "\n").encode())
                if random.random() < 0.3:
                    await asyncio.sleep(random.random() / 100)
                body = body_of(ident, int(size or 2))
                writer.write(b"HTTP/1.1 200 OK\r\nx-id: %s\r\nx-sum: %d\r\ncontent-length: %d\r\n\r\n" % (ident.encode(), zlib.crc32(got[2]), len(body)) + body)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def run():
        server = await asyncio.start_server(serve, "127.0.0.1", port, backlog=1024)
        await server.serve_forever()

    signal.signal(signal.SIGINT, signal.SIG_IGN)
    asyncio.run(run())


# --- клиенты ---

class Tally:
    """Что стало с запросами одного процесса."""

    def __init__(self):
        self.good, self.posts, self.longest = 0, [], 0.0
        self.bad = []  # (когда, что, метод, какая дверь, не было ли на соединении ещё ни одного ответа)


async def exchange(streams, tally, ident, rng, door, fresh):
    """Один запрос. Возвращает, годится ли соединение для следующего."""
    reader, writer = streams
    post, size = rng.random() < 0.3, rng.choice((2, 300, 5000, 70000))
    sent = os.urandom(rng.choice((1, 2000, 40000))) if post else b""
    head = "%s /%s?%d HTTP/1.1\r\nhost: a.test\r\n" % ("POST" if post else "GET", ident, size)
    head += "content-length: %d\r\n\r\n" % len(sent) if post else "\r\n"
    began = time.time()

    def lost(what):
        tally.bad.append((time.time(), what, "POST" if post else "GET", door, fresh))
        return False

    try:
        writer.write(head.encode() + sent)
        await writer.drain()
        got = await asyncio.wait_for(read_message(reader), PATIENCE)
    except asyncio.TimeoutError:
        return lost("нет ответа")
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        return lost("ответ оборван")
    except (OSError, ValueError):
        return lost("соединение оборвано")
    if got is None:
        return lost("соединение закрыто без ответа")
    line, fields, body = got
    tally.longest = max(tally.longest, time.time() - began)
    status = line.split(" ")[1]
    if status != "200":
        lost(status)
    elif fields.get("x-id") != ident or body != body_of(ident, size) or fields.get("x-sum") != str(zlib.crc32(sent)):
        return lost("ЧУЖОЙ ОТВЕТ")
    else:
        tally.good += 1
        if post:
            tally.posts.append(ident)
    return fields.get("connection", "").lower() != "close"


async def person(number, ports, until, tally):
    """Клиент: соединение за соединением, в каждом несколько запросов."""
    rng, count = random.Random(number), 0
    tls = ssl.create_default_context()
    tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
    # Каждый третий идёт по HTTPS, а если есть третья дверь, то каждый третий — в неё.
    door = {0: 1, 1: 2 if len(ports) > 2 else 0}.get(number % 3, 0)
    secure = door == 1
    while time.time() < until:
        began = time.time()
        try:
            opened = asyncio.open_connection("127.0.0.1", ports[door], ssl=tls if secure else None, server_hostname="a.test" if secure else None)
            streams = await asyncio.wait_for(opened, PATIENCE)
        except (OSError, asyncio.TimeoutError) as e:
            tally.bad.append((time.time(), "нет соединения: %s" % type(e).__name__, "-", door, True))
            await asyncio.sleep(0.05)
            continue
        tally.longest = max(tally.longest, time.time() - began)
        for turn in range(rng.choice((1, 5, 50))):
            count += 1
            if time.time() >= until or not await exchange(streams, tally, "c%d-%d" % (number, count), rng, door, not turn):
                break
            await asyncio.sleep(rng.random() / 200)
        streams[1].close()


def crowd(numbers, ports, until, out):
    tally = Tally()

    async def run():
        await asyncio.gather(*(person(n, ports, until, tally) for n in numbers))

    asyncio.run(run())
    out.send((tally.good, tally.posts, tally.longest, tally.bad))


# --- стенд ---

def resident(pid):
    """Мегабайты процесса в памяти. (Без `ps` там, где можно: его трубу унаследовали бы клиенты.)"""
    try:
        with open(f"/proc/{pid}/statm") as f:
            return int(f.read().split()[1]) * resource.getpagesize() / 2**20
    except (OSError, IndexError):
        if os.path.exists("/proc/self"):
            return None
    seen = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return int(seen) / 1024 if seen else None


def free_ports(n):
    held = [socket.socket() for _ in range(n)]
    for s in held:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


class Stand:
    def __init__(self, args, where, extra="", files=None, log=None, third_door=False):
        self.args, self.where = args, where
        self.http, self.https, self.third, *self.origins = free_ports(6)
        self.logs = os.path.join(where, "logs")
        os.mkdir(self.logs)
        self.wrong = []  # что ломающий заметил сам
        self.shut = []  # когда третьей двери не было: [с, до]
        self.journal = os.path.join(where, "posts")
        self.backends = [None] * 3
        for i in range(3):
            self.start_backend(i)
        key, cert = os.path.join(where, "key.pem"), os.path.join(where, "cert.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-pkeyopt", "ec_param_enc:named_curve", "-nodes", "-days", "2",
                        "-subj", "/CN=a.test", "-addext", "subjectAltName=DNS:a.test", "-keyout", key, "-out", cert], check=True, capture_output=True)
        self.config = os.path.join(where, "uniproxy.yaml")
        self.text = (
            f"listen: {{ http: \"127.0.0.1:{self.http}\", https: \"127.0.0.1:{self.https}\" }}\n"
            f"log: {{ access: \"{log or os.path.join(self.logs, 'access.log')}\" }}\n{extra}"
            f"sites:\n  a.test:\n    http: serve\n    tls: {{ cert: \"{cert}\", key: \"{key}\" }}\n"
            f"    to: [{', '.join(chr(34) + '127.0.0.1:%d' % p + chr(34) for p in self.origins)}]\n"
            "    timeouts: { request: 1s, connect: 500ms }\n"
            "    health: { path: /health, every: 200ms, timeout: 300ms, rise: 1, fall: 2 }\n")
        self.ports, self.two_doors = (self.http, self.https), self.text
        if third_door:
            self.ports += (self.third,)
            self.text += (f"tcp:\n  - listen: \"127.0.0.1:{self.third}\"\n"
                          f"    to: [{', '.join(chr(34) + '127.0.0.1:%d' % p + chr(34) for p in self.origins)}]\n")
        self.write(self.text)

        def limits():
            if files:
                resource.setrlimit(resource.RLIMIT_NOFILE, (files, files))

        self.proxy = subprocess.Popen([args.program, "-c", self.config, "--threads", "2"], stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True, preexec_fn=limits)
        self.lines, self.worker, self.kills, self.memory = [], None, 0, []
        self.serving = threading.Event()
        threading.Thread(target=self.listen, daemon=True).start()
        while not self.serving.wait(0.1) and self.proxy.poll() is None:
            pass
        if self.proxy.poll() is not None:
            raise SystemExit("прокси не запустился:\n" + "".join(self.lines))
        threading.Thread(target=self.weigh, daemon=True).start()

    def write(self, text):
        with open(self.config + ".new", "w") as f:
            f.write(text)
        os.replace(self.config + ".new", self.config)

    def start_backend(self, i):
        self.backends[i] = multiprocessing.Process(target=backend, args=(self.origins[i], self.journal), daemon=True)
        self.backends[i].start()

    def listen(self):
        for line in self.proxy.stderr:
            self.lines.append(line)
            found = re.search(r"running worker (\d+)|worker (\d+) started|reloaded: worker (\d+) replaces", line)
            if found:
                self.worker = int(next(filter(None, found.groups())))
                self.serving.set()

    def weigh(self):
        while self.proxy.poll() is None:
            seen = resident(self.worker)
            if seen:
                self.memory.append(seen)
            time.sleep(0.5)

    def reload(self):
        self.proxy.send_signal(signal.SIGHUP)

    def until_said(self, what, before):
        """Ждёт, пока мастер скажет это больше `before` раз."""
        since = time.time()
        while self.said(what) <= before:
            if time.time() - since > PATIENCE:
                return self.wrong.append(f"за {PATIENCE} с не сказано «{what}»")
            time.sleep(0.01)

    def reload_to(self, text):
        before = self.said("reloaded: worker ")
        self.write(text)
        self.reload()
        self.until_said("reloaded: worker ", before)

    def is_forgiven(self, when, what, _, door, fresh):
        """В дверь, которой в это время не было, никто войти и не мог: ему отказывает система, а того, кто стоял
        в очереди, она отпускает. Кого прокси уже начал обслуживать, тот обслужен до конца."""
        refused = what.startswith("нет соединения: Connection") or what in ("соединение оборвано", "соединение закрыто без ответа")
        return door == 2 and fresh and refused and any(a <= when <= b for a, b in self.shut)

    def crash(self):
        self.kills += 1
        os.kill(self.worker, signal.SIGKILL)

    def said(self, what):
        return sum(what in line for line in self.lines)

    def end(self):
        self.proxy.send_signal(signal.SIGTERM)
        try:
            code = self.proxy.wait(45)
        except subprocess.TimeoutExpired:
            self.proxy.kill()
            code = "не остановился"
        for b in self.backends:
            b.kill()
        return code


# --- что ломаем: (стенд, до какого времени) ---

def every(pause, until):
    while time.time() + pause < until:
        time.sleep(pause)
        yield


def steady(stand, until):
    time.sleep(max(0, until - time.time()))


def reload(stand, until):
    for i, _ in enumerate(every(1.0, until)):
        if i % 4 == 3:  # недописанный файл: перезагрузки нет, всё работает дальше
            stand.write(stand.text[: len(stand.text) // 2] + "\n  : [")
            stand.reload()
            time.sleep(0.3)
            stand.write(stand.text)
        stand.reload()


def crash(stand, until):
    for i, _ in enumerate(every(2.0, until)):
        if i % 2:  # и в файле в это время черновик
            stand.write("sites:\n  a.te")
        stand.crash()
    stand.write(stand.text)


def doors(stand, until):
    """Порт убран из конфига, через секунду он там снова. Тем, кто в других дверях, до этого нет дела."""
    for _ in every(1.0, until - 2):
        began = time.time()
        stand.reload_to(stand.two_doors)
        while True:
            try:
                socket.create_connection(("127.0.0.1", stand.third), 1).close()
            except ConnectionRefusedError:
                break
            except TimeoutError:
                pass  # пакет попал на сокет, который как раз закрывается; ядро повторит его только через секунду
            except OSError as e:
                stand.wrong.append(f"порт, которого нет в конфиге, не закрыт: {type(e).__name__}")
                break
            if time.time() - began > 5:
                stand.wrong.append("порт, которого нет в конфиге, всё ещё открыт")
                break
            time.sleep(0.01)
        time.sleep(0.5)
        stand.reload_to(stand.text)
        stand.shut.append((began, time.time() + 0.1))
    time.sleep(max(0, until - time.time()))


def lost_logs(stand, until):
    """Каталога журнала нет как раз тогда, когда рабочий процесс падает."""
    for _ in every(2.0, until):
        os.rename(stand.logs, stand.logs + ".gone")
        before = stand.said(" started")
        stand.crash()
        stand.until_said(" started", before)
        os.rename(stand.logs + ".gone", stand.logs)


def backends(stand, until):
    for i, _ in enumerate(every(2.0, until)):
        stand.backends[i % 3].kill()
        stand.backends[i % 3].join()
        time.sleep(0.8)
        stand.start_backend(i % 3)


def hang(stand, until):
    for i, _ in enumerate(every(2.0, until)):
        os.kill(stand.backends[i % 3].pid, signal.SIGSTOP)
        time.sleep(1.5)
        os.kill(stand.backends[i % 3].pid, signal.SIGCONT)


def crowded(stand, until):
    """Чужие соединения занимают все места: недописанные запросы и те, кто не читает ответ."""
    held = []
    for i, _ in enumerate(every(0.5, until - 6)):
        for n in range(60):
            s = socket.socket()
            s.settimeout(0.2)
            try:
                s.connect(("127.0.0.1", stand.http))
                s.send(b"GET /slow HTTP/1.1\r\nhost: a.te" if n % 2 else b"GET /s-%d?70000 HTTP/1.1\r\nhost: a.test\r\n\r\n" % n * 20)
                held.append(s)
            except OSError:
                s.close()
        for s in held[:-400]:
            s.close()
        held = held[-400:]
    for s in held:
        s.close()
    time.sleep(max(0, until - time.time()))


def everything(stand, until):
    others = [threading.Thread(target=f, args=(stand, until)) for f in (backends, crowded)]
    for t in others:
        t.start()
    for i, _ in enumerate(every(3.0, until)):
        stand.crash() if i % 3 == 2 else stand.reload()
    for t in others:
        t.join()


class Scenario:
    def __init__(self, what, breaks, allowed, **stand):
        self.what, self.breaks, self.allowed, self.stand = what, breaks, allowed, stand


# `allowed(стенд, соединений, секунд)`: сколько запросов может пропасть. Ноль — ни одного.
SCENARIOS = {
    "steady": Scenario("обычная работа", steady, lambda s, c, t: 0),
    "reload": Scenario("перезагрузка каждую секунду, иногда с испорченным файлом", reload, lambda s, c, t: 0),
    # Обрываются только запросы, которые шли в этот миг: не больше одного на соединение.
    "crash": Scenario("рабочий процесс убит каждые 2 с", crash, lambda s, c, t: s.kills * c),
    "doors": Scenario("порт убран из конфига и возвращён, снова и снова", doors, lambda s, c, t: 0, third_door=True),
    "lost-logs": Scenario("рабочий процесс убит, а каталога журнала нет", lost_logs, lambda s, c, t: s.kills * c),
    "backends": Scenario("сервер за прокси убит каждые 2 с", backends, lambda s, c, t: t / 2.8 * c / 3),
    "hang": Scenario("сервер за прокси завис на 1,5 с", hang, lambda s, c, t: t / 3.5 * c),
    "crowded": Scenario("сотни чужих соединений, которые ничего не делают", crowded, lambda s, c, t: 0),
    "full-disk": Scenario("диск журнала полон", steady, lambda s, c, t: 0, log="/dev/full"),
    "everything": Scenario("всё сразу", everything, lambda s, c, t: s.kills * c * 2 + t / 2.8 * c / 3),
}


def play(name, args):
    scenario, wrong = SCENARIOS[name], []
    with tempfile.TemporaryDirectory(prefix="endure-") as where:
        stand = Stand(args, where, **scenario.stand)
        until = time.time() + args.seconds
        pipes, crowds = [], []
        for part in range(4):
            mine, theirs = multiprocessing.Pipe(False)
            p = multiprocessing.Process(target=crowd, args=(range(part, args.connections, 4), stand.ports, until, theirs))
            p.start()
            pipes.append(mine)
            crowds.append(p)
        scenario.breaks(stand, until)
        good, posts, longest, bad = 0, [], 0.0, []
        for pipe, p in zip(pipes, crowds):
            g, some, most, lost = pipe.recv()
            good, posts, longest, bad = good + g, posts + some, max(longest, most), bad + lost
            p.join()
        bad = [b for b in bad if not stand.is_forgiven(*b)]
        code = stand.end()
        done = collections.Counter(open(stand.journal).read().split()) if os.path.exists(stand.journal) else {}
        allowed = int(scenario.allowed(stand, args.connections, args.seconds))
        kinds = collections.Counter(what for _, what, *_ in bad)
        twice, never = [i for i, n in done.items() if n > 1], [i for i in posts if i not in done]
        checks = [
            (len(bad) > allowed, f"пропало {len(bad)}, можно {allowed}"),
            (kinds["ЧУЖОЙ ОТВЕТ"], f"чужих ответов: {kinds['ЧУЖОЙ ОТВЕТ']}"),
            (twice, f"POST выполнен дважды: {len(twice)}"),
            (never, f"POST потерян, а клиенту сказано «готово»: {len(never)}"),
            (kinds["нет ответа"], f"без ответа за {PATIENCE} с: {kinds['нет ответа']}"),
            (good < 100, f"всего {good} удачных запросов"),
            (stand.said("panicked"), f"паник: {stand.said('panicked')}"),
            (stand.said(" exited (") != stand.kills, f"процесс упал сам: {stand.said(' exited (') - stand.kills}"),
            (code != 0, f"код выхода: {code}"),
        ]
        weights = stand.memory[len(stand.memory) // 4:]
        early, late = (statistics.median(part) if part else 0 for part in (weights[: len(weights) // 3], weights[-(len(weights) // 3 or 1):]))
        if name == "steady" and args.seconds >= 60:
            checks.append((late > early * 1.1 + 5, f"память растёт: {early:.0f} → {late:.0f} МБ"))
        wrong = [text for failed, text in checks if failed] + sorted(set(stand.wrong))
        row = f"| {scenario.what} | {good} | {len(bad)} | {allowed} | {longest * 1000:.0f} | {early:.0f} → {late:.0f} | {'; '.join(wrong) or 'да'} |"
        print(row, flush=True)
        if kinds:
            by_method = collections.Counter(f"{method} {what}" for _, what, method, *_ in bad)
            print("  <!-- " + ", ".join(f"{what}: {n}" for what, n in by_method.most_common()) + " -->", flush=True)
        if wrong:
            print("".join(stand.lines[-40:]), file=sys.stderr, flush=True)
    return not wrong


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("program")
    p.add_argument("--seconds", type=int, default=30, help="на каждый сценарий")
    p.add_argument("--connections", type=int, default=48)
    p.add_argument("--only", default="")
    args = p.parse_args()
    args.program = os.path.abspath(args.program)
    names = [n for n in args.only.split(",") if n] or [n for n in SCENARIOS if n != "full-disk" or os.path.exists("/dev/full")]
    print("| Что делаем | Удачных | Пропало | Можно | Самый долгий, мс | Память, МБ | Обещание выполнено |\n|---|---|---|---|---|---|---|", flush=True)
    good = [play(name, args) for name in names]
    sys.exit(not all(good))


if __name__ == "__main__":
    main()
