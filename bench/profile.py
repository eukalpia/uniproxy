#!/usr/bin/env python3
"""Цена одного запроса у нескольких версий: инструкции процессора и системные вызовы.

  python3 bench/profile.py [--only "64 КБ,HTTPS"] e287105 HEAD > report.md

В отличие от запросов в секунду, эти числа почти не зависят от машины и соседей по ней: разница в
процент — уже разница в коде. Инструкции считает callgrind (только код прокси, без ядра), вызовы —
strace. Первая версия — точка отсчёта итогов. Дальше для каждой версии печатается, какой код подорожал
и подешевел сильнее всего против предыдущей: по функциям исходного текста, а не программы, где почти
всё встроено в одну. В конце — самый дорогой код последней версии и те её строки, которые копируют
память (большие значения, переданные из рук в руки), и места, которые её просят (их считает dhat). --only: только сценарии, в названии которых
есть одно из этих слов. Нужны Linux, cargo, nginx, h2load, openssl, strace и valgrind; на GitHub это
workflow profile.
"""
import bisect
import collections
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIGIN, HTTP, TCP, HTTPS = 9000, 9080, 9090, 9443
REQUESTS = 20000

BACKEND = f"""
daemon off; worker_processes 1; pid nginx.pid; error_log stderr crit;
events {{ worker_connections 4096; }}
http {{
  access_log off; keepalive_requests 100000000; default_type text/plain;
  server {{
    listen 127.0.0.1:{ORIGIN}; root .;
    location / {{ return 200 "Hello, World!"; }}
    location = /64k {{ sendfile on; tcp_nopush on; }}
  }}
}}
"""
PROXY = f"""
listen: {{ http: ":{HTTP}", https: ":{HTTPS}" }}
log: {{ access: %s }}
sites:
  secure.test:
    tls: {{ cert: site.crt, key: site.key }}
    to: ["127.0.0.1:{ORIGIN}"]
    health: off
  localhost:
    tls: off
    to: ["127.0.0.1:{ORIGIN}"]
    health: off
%stcp:
  - {{ listen: ":{TCP}", to: ["127.0.0.1:{ORIGIN}"], health: off }}
"""
# Сайт с файлами: его нет у версий, которые не умеют отдавать их с диска.
FILES = """  files.test:
    tls: off
    files: %s
"""
FROM_DISK = f"--connect-to=127.0.0.1:{HTTP}"
# Название, журнал, аргументы h2load.
SCENARIOS = [
    ("HTTP/1.1", "off", ["--h1", "-c", "64", f"http://localhost:{HTTP}/"]),
    ("HTTP/1.1 с журналом", "stdout", ["--h1", "-c", "64", f"http://localhost:{HTTP}/"]),
    ("HTTP/2", "off", ["-c", "16", "-m", "10", f"http://localhost:{HTTP}/"]),
    ("TCP", "off", ["--h1", "-c", "64", f"http://localhost:{TCP}/"]),
    ("Файл 64 КБ", "off", ["--h1", "-c", "64", f"http://localhost:{HTTP}/64k"]),
    ("С диска 1 КБ", "off", ["--h1", "-c", "64", FROM_DISK, "http://files.test/1k"]),
    ("С диска 64 КБ", "off", ["--h1", "-c", "64", FROM_DISK, "http://files.test/64k"]),
    ("С диска 1 КБ, HTTP/2", "off", ["-c", "16", "-m", "10", FROM_DISK, "http://files.test/1k"]),
    ("HTTPS, HTTP/1.1", "off", ["--h1", "-c", "64", f"--connect-to=127.0.0.1:{HTTPS}", "https://secure.test/"]),
    ("HTTPS, HTTP/2", "off", ["-c", "16", "-m", "10", f"--connect-to=127.0.0.1:{HTTPS}", "https://secure.test/"]),
    ("HTTPS, файл 64 КБ", "off", ["--h1", "-c", "64", f"--connect-to=127.0.0.1:{HTTPS}", "https://secure.test/64k"]),
]


def prepare(tmp):
    """Файлы бэкенда и сертификат."""
    with open(os.path.join(tmp, "nginx.conf"), "w", encoding="utf-8") as f:
        f.write(BACKEND)
    os.mkdir(os.path.join(tmp, "www"))
    for name, size in [("64k", 65536), ("www/64k", 65536), ("www/1k", 1024)]:
        with open(os.path.join(tmp, name), "wb") as f:
            f.write(b"x" * size)
    os.chmod(tmp, 0o755)  # рабочий процесс nginx — другой пользователь, если нас запустил root
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-subj", "/CN=secure.test", "-addext", "subjectAltName=DNS:secure.test",
                    "-keyout", os.path.join(tmp, "site.key"), "-out", os.path.join(tmp, "site.crt")], check=True, capture_output=True)


def note(text):
    print(text, file=sys.stderr, flush=True)


def build(ref, tmp):
    """Собирает версию и возвращает (короткий хеш, путь к программе), или None, если она не собирается."""
    rev = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", ref], check=True, capture_output=True, text=True).stdout.strip()
    src, out = os.path.join(tmp, "src"), os.path.join(tmp, f"uniproxy-{rev}")
    shutil.rmtree(src, ignore_errors=True)
    os.makedirs(src)
    archive = subprocess.Popen(["git", "-C", ROOT, "archive", rev], stdout=subprocess.PIPE)
    # -m: у файлов время распаковки, а не коммита. Иначе cargo примет их за уже собранные файлы
    # предыдущей версии: они лежат на том же месте и старше её сборки.
    subprocess.run(["tar", "-x", "-m", "-C", src], stdin=archive.stdout, check=True)
    note(f"сборка {rev}")
    # Имена функций нужны отчёту, на сам код они не влияют.
    env = dict(os.environ, CARGO_PROFILE_RELEASE_DEBUG="line-tables-only", CARGO_TARGET_DIR=os.path.join(tmp, "target"))
    if subprocess.run(["cargo", "build", "-q", "--release", "--locked", "-p", "uniproxy"], cwd=src, env=env).returncode:
        note(f"{rev} не собирается: пропущена")
        return None
    shutil.copy(os.path.join(tmp, "target", "release", "uniproxy"), out)
    return rev, out


def until_up(port):
    for _ in range(600):
        try:
            with urllib.request.urlopen(f"http://localhost:{port}/", timeout=5) as r:
                if r.status == 200:
                    return
        except OSError:
            time.sleep(0.1)
    sys.exit(f"порт {port} не отвечает")


def load(args, n):
    done = subprocess.run(["h2load", "-n", str(n), *args], capture_output=True, text=True)
    if f"{n} succeeded" not in done.stdout:
        sys.exit(f"h2load: {done.stdout}{done.stderr}")


class Running:
    """Прокси в одном потоке; `wrap` — программа, под которой он идёт."""

    def __init__(self, tmp, binary, log, wrap=()):
        config = os.path.join(tmp, "uniproxy.yaml")
        for files in (FILES % os.path.join(tmp, "www"), ""):
            with open(config, "w", encoding="utf-8") as f:
                f.write(PROXY % (log, files))
            if subprocess.run([binary, "-c", config, "--check"], capture_output=True).returncode == 0:
                break
        self.child = subprocess.Popen([*wrap, binary, "-c", config, "--threads", "1", "--no-supervisor"], stdout=subprocess.DEVNULL)
        until_up(HTTP)
        until_up(TCP)

    def __enter__(self):
        return self.child.pid

    def __exit__(self, *_):
        self.child.send_signal(signal.SIGTERM)
        try:
            self.child.wait(20)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()


def few(args):
    """Та же нагрузка, но мало запросов сразу: под callgrind прокси в десятки раз медленнее, и от
    большой пачки версии до d69cbb9 сочли бы себя перегруженными и стали бы рвать соединения."""
    most = {"-c": "8", "-m": "2"}
    return [most.get(before, arg) for before, arg in zip(["", *args], args)]


def syscalls(tmp, binary, log, args):
    """Системные вызовы на запрос, по именам."""
    out = os.path.join(tmp, "strace.txt")
    with Running(tmp, binary, log) as pid:
        load(args, 2000)
        tracer = subprocess.Popen(["strace", "-c", "-f", "-o", out, "-p", str(pid)], stderr=subprocess.DEVNULL)
        time.sleep(1)
        load(args, REQUESTS)
        tracer.send_signal(signal.SIGINT)
        tracer.wait()
    found = {}
    with open(out, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"\s*[\d.]+\s+[\d.]+\s+\d+\s+(\d+)\s+(?:\d+\s+)?(\w+)$", line)
            if m and m.group(2) != "total":
                found[m.group(2)] = int(m.group(1)) / REQUESTS
    return found


def lines_of(dump):
    """Собственная цена каждой строки исходного текста: {(файл, строка): инструкции}. Встроенный код
    записан на свой файл, в какую бы функцию он ни попал. И копирования памяти: {(функция программы,
    файл, строка): [сколько раз, инструкции]}."""
    found, files, functions, copies = collections.Counter(), {}, {}, collections.defaultdict(lambda: [0, 0])
    path, at, called, declared, inside, callee, times = "?", 0, False, None, "?", "?", 0
    with open(dump, encoding="utf-8", errors="replace") as f:
        for line in f:
            if m := re.match(r"(fl|fi|fe|cfi|cfl)=\((\d+)\)(?: (.*))?$", line):
                kind, number, name = m.groups()
                if name:
                    files[number] = name.strip()
                if kind[0] == "f":
                    path = files[number]
            elif m := re.match(r"(fn|cfn)=\((\d+)\)(?: (.*))?$", line):
                kind, number, name = m.groups()
                if name:
                    functions[number] = name.strip()
                if kind == "fn":
                    inside = functions[number]
                else:
                    callee = functions[number]
            elif line.startswith("calls="):
                called = True  # следующая строка — цена вызванного, а не самой функции
                times = int(re.match(r"calls=(\d+)", line).group(1))
            elif m := re.match(r"([+-]?\d+|\*)(?: (\d+))?\s*$", line):
                where, cost = m.groups()
                at = at if where == "*" else at + int(where) if where[0] in "+-" else int(where)
                if not called:
                    found[path, at] += int(cost or 0)
                elif re.search("memcpy|memmove", callee):
                    copy = copies[inside, path, at]
                    copy[0] += times
                    copy[1] += int(cost or 0)
                called = False
            elif m := re.match(r"totals: (\d+)", line):
                declared = int(m.group(1))
    if declared is None or abs(sum(found.values()) - declared) > declared / 1000:
        sys.exit(f"{dump}: сумма по строкам {sum(found.values())}, а всего {declared}")
    return found, copies


class Sources:
    """Имена функций по файлу и строке."""

    def __init__(self, tmp, rev):
        self.root, self.rev, self.known = os.path.join(tmp, "src") + "/", rev, {}

    def text(self, path):
        if path.startswith(self.root):
            # На диске уже другая версия.
            shown = subprocess.run(["git", "-C", ROOT, "show", f"{self.rev}:{path[len(self.root):]}"], capture_output=True, text=True)
            return shown.stdout
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def name(self, path, line):
        if path not in self.known:
            starts = [(n, m.group(1)) for n, l in enumerate(self.text(path).splitlines(), 1) if (m := re.match(r"\s*(?:[\w()]+ )*fn (\w+)", l))]
            short = re.sub(r"^.*/(?:registry/src/[^/]+|library|rustc/[^/]+)/", "", path.removeprefix(self.root))
            self.known[path] = short, [n for n, _ in starts], [name for _, name in starts]
        short, numbers, names = self.known[path]
        i = bisect.bisect_right(numbers, line) - 1
        return f"{short} {names[i]}" if i >= 0 else short


def instructions(tmp, rev, binary, log, args):
    """Инструкции на запрос: всего и по функциям; самые дорогие копирования памяти."""
    prefix = os.path.join(tmp, "callgrind.out")
    for old in os.listdir(tmp):
        if old.startswith("callgrind.out"):
            os.remove(os.path.join(tmp, old))
    with Running(tmp, binary, log, ["valgrind", "-q", "--tool=callgrind", f"--callgrind-out-file={prefix}"]) as pid:
        load(few(args), 2000)
        subprocess.run(["callgrind_control", "-z", str(pid)], check=True, stdout=subprocess.DEVNULL)
        load(few(args), REQUESTS)
        subprocess.run(["callgrind_control", "-d", str(pid)], check=True, stdout=subprocess.DEVNULL)
    dump = min((f for f in os.listdir(tmp) if f.startswith("callgrind.out.")), key=lambda f: int(f.rsplit(".", 1)[1]))
    (lines, copies), sources, found = lines_of(os.path.join(tmp, dump)), Sources(tmp, rev), collections.Counter()
    for (path, line), cost in lines.items():
        found[sources.name(path, line)] += cost / REQUESTS
    dearest = sorted(copies.items(), key=lambda c: -c[1][1])[:40]
    copied = [(cost / REQUESTS, n / REQUESTS, f"{sources.name(path, line)}:{line}", inside) for (inside, path, line), (n, cost) in dearest]
    return sum(lines.values()) / REQUESTS, found, copied


def allocations(tmp, binary, log, args):
    """Кто сколько раз на запрос просит память: [(раз, байт, места в коде от ближнего к дальнему)]."""
    out = os.path.join(tmp, "dhat.json")
    with Running(tmp, binary, log, ["valgrind", "-q", "--tool=dhat", "--num-callers=40", "--fullpath-after=", f"--dhat-out-file={out}"]):
        load(few(args), REQUESTS)
    with open(out, encoding="utf-8") as f:
        seen = json.load(f)
    # "0x1234: имя функции (/путь/файл.rs:12)"
    ours = [m and f"{m[1]}" for m in (re.search(r"/crates/uniproxy-([^)]*:\d+)\)$", frame) for frame in seen["ftbl"])]
    places = collections.defaultdict(lambda: [0, 0])
    for point in seen["pps"]:
        place = places[tuple(list(dict.fromkeys(ours[i] for i in point["fs"] if ours[i]))[:4])]
        place[0] += point["tbk"] / REQUESTS
        place[1] += point["tb"] / REQUESTS
    return sorted(((n, size, where) for where, (n, size) in places.items() if n > 0.05), reverse=True)


def table(head, rows):
    print("| " + " | ".join(head) + " |\n|" + "---|" * len(head))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def against(value, base):
    return f"{value:.2f}" if value < 100 else f"{value:.0f}" if value == base or not base else f"{value:.0f} ({100 * (value / base - 1):+.1f}%)"


def main():
    refs, only = sys.argv[1:], [""]
    if refs[:1] == ["--only"]:
        only, refs = [w.strip().lower() for w in refs[1].split(",")], refs[2:]
    scenarios = [s for s in SCENARIOS if any(w in s[0].lower() for w in only)]
    if not refs or not scenarios:
        sys.exit(__doc__)
    with tempfile.TemporaryDirectory(prefix="uniproxy-profile.") as tmp:
        built = [b for b in (build(ref, tmp) for ref in refs) if b]
        if not built:
            sys.exit("ни одна версия не собралась")
        prepare(tmp)
        origin = subprocess.Popen(["nginx", "-p", tmp, "-c", os.path.join(tmp, "nginx.conf")])
        try:
            until_up(ORIGIN)
            totals = []
            for title, log, args in scenarios:
                note(title)
                calls = [syscalls(tmp, binary, log, args) for _, binary in built]
                costs = [instructions(tmp, rev, binary, log, args) for rev, binary in built]
                totals.append((title, calls, costs, allocations(tmp, built[-1][1], log, args)))
        finally:
            origin.terminate()
            origin.wait()
    names = [rev for rev, _ in built]
    print("Инструкций процессора на запрос, без ядра:\n")
    table(["Сценарий", *names], [[t, *(against(c[0], costs[0][0]) for c in costs)] for t, _, costs, _ in totals])
    print("Системных вызовов на запрос:\n")
    for title, calls, *_ in totals:
        seen = sorted({n for c in calls for n in c}, key=lambda n: -max(c.get(n, 0) for c in calls))
        rows = [[f"`{n}`", *(f"{c.get(n, 0):.3f}" for c in calls)] for n in seen if max(c.get(n, 0) for c in calls) >= 0.01]
        table([title, *names], [["всего", *(f"{sum(c.values()):.3f}" for c in calls)], *rows])
    for title, _, costs, asked in totals:
        for before, rev, (_, base, _), (_, funcs, _) in zip(names, names[1:], costs, costs[1:]):
            changed = sorted({*funcs, *base}, key=lambda n: -abs(funcs[n] - base[n]))[:25]
            print(f"{title}, {before} → {rev}, инструкций на запрос:\n")
            table(["было", "стало", "разница", "код"], [[f"{base[n]:.0f}", f"{funcs[n]:.0f}", f"{funcs[n] - base[n]:+.0f}", f"`{n}`"] for n in changed])
        print(f"{title}, самое дорогое в {names[-1]}:\n")
        table(["инструкций", "код"], [[f"{cost:.0f}", f"`{n}`"] for n, cost in costs[-1][1].most_common(40)])
        print(f"{title}, кто копирует память в {names[-1]}:\n")
        table(["инструкций", "раз", "код", "внутри"], [[f"{cost:.0f}", f"{n:.2f}", f"`{code}`", f"`{inside[:150]}`"] for cost, n, code, inside in costs[-1][2]])
        print(f"{title}, кто просит память в {names[-1]}, всего {sum(n for n, *_ in asked):.2f} раза на запрос:\n")
        table(["раз", "байт", "код"], [[f"{n:.2f}", f"{size:.0f}", " ← ".join(f"`{w}`" for w in where) or "?"] for n, size, where in asked])


if __name__ == "__main__":
    main()
