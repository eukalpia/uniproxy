#!/usr/bin/env python3
"""Таблица сравнения версий из сырых результатов bench/run.sh (Markdown в stdout).

  python3 bench/ab.py base=runs/base-1,runs/base-2 head=runs/head-1,runs/head-2 haproxy=...

Каждый каталог — копия bench/results/raw/<дата>-<host>-<метка>. Прогоны версий должны
чередоваться на одной машине: сравниваются медианы, в скобках разброс.
"""
import os
import re
import statistics
import sys

SCENARIOS = [
    ("h1_1site", "1 сайт, HTTP/1.1"),
    ("h1_500", "500 сайтов, HTTP/1.1"),
    ("h2_1site", "1 сайт, HTTP/2"),
    ("h2_500", "500 сайтов, HTTP/2"),
    ("file64k_500", "500 сайтов, файл 64 КБ"),
    ("h1_500_log", "500 сайтов, HTTP/1.1, с журналом"),
    ("tcp_1site", "L4 (TCP)"),
    ("tls_h1", "HTTPS, HTTP/1.1"),
    ("tls_h2", "HTTPS, HTTP/2"),
    ("tls_64k", "HTTPS, файл 64 КБ"),
    ("tls_close", "HTTPS, соединение на каждый запрос"),
    ("tls_handshake", "полное рукопожатие TLS 1.3"),
    ("h3", "HTTP/3"),
    ("h3_64k", "HTTP/3, файл 64 КБ"),
    ("disk_1k", "файл с диска 1 КБ, HTTP/1.1"),
    ("disk_16k", "файл с диска 16 КБ, HTTP/1.1"),
    ("disk_64k", "файл с диска 64 КБ, HTTP/1.1"),
    ("disk_10m", "файл с диска 10 МБ, HTTP/1.1"),
    ("h2_disk_1k", "файл с диска 1 КБ, HTTP/2"),
    ("tls_disk_64k", "файл с диска 64 КБ, HTTPS"),
]
UNITS = {"us": 0.001, "ms": 1.0, "s": 1000.0, "": 1.0}


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def rps(text):
    m = re.search(r"Requests/sec:\s+([\d.]+)", text)
    return float(m.group(1)) if m else None


def p99(text):
    m = re.search(r"^\s+99(?:\.00)?%\s+(?:in\s+)?([\d.]+)\s*(us|ms|s)", text, re.M)
    return float(m.group(1)) * UNITS[m.group(2)] if m else None


def values(dirs, scenario, get):
    found = []
    for d in dirs:
        for run in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            v = get(read(os.path.join(d, run, scenario + ".txt")))
            if v is not None:
                found.append(v)
    return found


def cell(vals, fmt):
    if not vals:
        return "—"
    mid = fmt(statistics.median(vals))
    return mid if len(vals) == 1 else "%s (%s–%s)" % (mid, fmt(min(vals)), fmt(max(vals)))


def thousands(v):
    return "%.1f тыс." % (v / 1000)


def main():
    sides = []
    for arg in sys.argv[1:]:
        name, _, dirs = arg.partition("=")
        sides.append((name, dirs.split(",")))
    if not sides:
        sys.exit(__doc__)
    first = sides[0]
    head = ["Сценарий"]
    for name, _ in sides:
        head += ["%s, запр./с" % name, "p99, мс"]
        if name != first[0]:
            head.insert(-1, "к %s" % first[0])
    print("| " + " | ".join(head) + " |")
    print("|" + "---|" * len(head))
    for key, title in SCENARIOS:
        if not any(values(dirs, key, rps) for _, dirs in sides):
            continue  # another part of the set (run.sh --only)
        base = values(first[1], key, rps)
        row = [title]
        for name, dirs in sides:
            r = values(dirs, key, rps)
            row.append(cell(r, thousands))
            if name != first[0]:
                ok = r and base
                row.append("%+.1f%%" % (100 * (statistics.median(r) / statistics.median(base) - 1)) if ok else "—")
            row.append(cell(values(dirs, key, p99), lambda v: "%.2f" % v))
        print("| " + " | ".join(row) + " |")


if __name__ == "__main__":
    main()
