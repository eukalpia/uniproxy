#!/usr/bin/env python3
"""Разбор сырого вывода wrk/oha и запись таблиц результатов (bench/run.sh).

  python3 bench/report.py --raw <каталог прокси> --out <файл.md>            # подробный отчёт одного прокси
  python3 bench/report.py --raw <каталог A> --raw <каталог B> --out <файл>  # таблица сравнения (колонка на прокси)

Каталог прокси: meta.txt (key=value) и run1/, run2/, ... (по одному на повтор прогона).
В каждом run*/: <ячейка>.txt (вывод инструмента или строка NOT_IMPLEMENTED), cpu_<ячейка>.txt,
mem.txt (VmRSS и docker stats после 500-сайтового прогона), load.txt (loadavg хоста до прогона).
Таблица: медиана по повторам и разброс (min-max). Код 1, если в каком-либо прогоне нет ответов,
есть non-2xx или ошибки сокетов.
"""
import argparse
import glob
import os
import re
import statistics
import sys

CELLS = [
    ("h1_1site", "1 сайт, HTTP/1.1"),
    ("h1_500", "500 сайтов, HTTP/1.1"),
    ("h2_1site", "1 сайт, HTTP/2 (h2c)"),
    ("h2_500", "500 сайтов, HTTP/2 (h2c)"),
    ("file64k_500", "500 сайтов, файл 64 КБ"),
    ("h1_500_log", "500 сайтов, HTTP/1.1, с журналом"),
    ("tcp_1site", "1 сайт, L4 (TCP), HTTP/1.1 keep-alive"),
    ("tls_h1", "1 сайт, HTTPS, HTTP/1.1"),
    ("tls_h2", "1 сайт, HTTPS, HTTP/2"),
    ("tls_64k", "1 сайт, HTTPS, файл 64 КБ"),
    ("tls_close", "1 сайт, HTTPS, соединение на каждый запрос"),
    ("tls_handshake", "полное рукопожатие TLS 1.3"),
    ("disk_1k", "файл с диска 1 КБ, HTTP/1.1"),
    ("disk_16k", "файл с диска 16 КБ, HTTP/1.1"),
    ("disk_64k", "файл с диска 64 КБ, HTTP/1.1"),
    ("disk_10m", "файл с диска 10 МБ, HTTP/1.1"),
    ("h2_disk_1k", "файл с диска 1 КБ, HTTP/2"),
    ("tls_disk_64k", "файл с диска 64 КБ, HTTPS"),
]
UNIT_MS = {"us": 0.001, "ms": 1.0, "s": 1000.0}
NA = "не реализовано"
ABSENT = "—"
MARK = "NOT_IMPLEMENTED"


def read(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def parse_wrk(text):
    r = {"rps": None, "p99_ms": None, "non2xx": 0, "sock_err": 0, "deadline": 0, "requests": 0}
    m = re.search(r"^Requests/sec:\s+([\d.]+)", text, re.M)
    if m:
        r["rps"] = float(m.group(1))
    m = re.search(r"^\s*99%\s+([\d.]+)(us|ms|s)\s*$", text, re.M)
    if m:
        r["p99_ms"] = float(m.group(1)) * UNIT_MS[m.group(2)]
    m = re.search(r"Non-2xx or 3xx responses:\s+(\d+)", text)
    if m:
        r["non2xx"] = int(m.group(1))
    m = re.search(r"Socket errors: connect (\d+), read (\d+), write (\d+), timeout (\d+)", text)
    if m:
        r["sock_err"] = sum(int(x) for x in m.groups())
    m = re.search(r"^\s*(\d+) requests in", text, re.M)
    if m:
        r["requests"] = int(m.group(1))
    return r


def parse_oha(text):
    """oha (HTTP/2, h2c): rps, non-2xx, ошибки сокетов. p99 в таблице только для HTTP/1.1.

    «aborted due to deadline» - запросы, не завершённые к концу прогона: считаем отдельно.
    """
    r = {"rps": None, "p99_ms": None, "non2xx": 0, "sock_err": 0, "deadline": 0, "requests": 0}
    m = re.search(r"^\s*Requests/sec:\s+([\d.]+)", text, re.M)
    if m:
        r["rps"] = float(m.group(1))
    status = re.search(r"Status code distribution:\n(.*?)(?:\n\n|\Z)", text, re.S)
    if status:
        for code, n in re.findall(r"^\s*\[(\d+)\] (\d+) responses", status.group(1), re.M):
            r["requests"] += int(n)
            if not code.startswith("2"):
                r["non2xx"] += int(n)
    errs = re.search(r"Error distribution:\n(.*?)(?:\n\n|\Z)", text, re.S)
    if errs:
        for n, what in re.findall(r"^\s*\[(\d+)\] (.+)$", errs.group(1), re.M):
            if what.strip() == "aborted due to deadline":
                r["deadline"] += int(n)
            else:
                r["sock_err"] += int(n)
    return r


def problems(r):
    out = []
    if not r or not r["rps"]:
        out.append("нет ответов")
    if r and r["non2xx"]:
        out.append(f"non-2xx: {r['non2xx']}")
    if r and r["sock_err"]:
        out.append(f"ошибки сокетов: {r['sock_err']}")
    return out


def fmt_int(v):
    return f"{v:,.0f}".replace(",", " ")


def load_dir(path):
    """Читает каталог одного прокси и возвращает словарь с агрегатами по ячейкам."""
    meta = {}
    for line in (read(os.path.join(path, "meta.txt")) or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip()] = v.strip()
    runs = sorted(glob.glob(os.path.join(path, "run*")),
                  key=lambda p: int(re.sub(r"\D", "", os.path.basename(p)) or 0))
    cells = {}
    failures = []
    details = []
    for key, label in CELLS:
        c = {"label": label, "state": ABSENT, "rps": [], "p99": [], "errs": 0, "deadline": 0}
        for run in runs:
            raw = read(os.path.join(run, f"{key}.txt"))
            if raw is None:
                continue
            name = os.path.basename(run)
            details.append((label, name, raw))
            if raw.startswith(MARK):
                c["state"] = NA
                continue
            c["state"] = "ok"
            parse = parse_oha if key.startswith("h2_") else parse_wrk
            r = parse(raw)
            c["rps"].append(r["rps"])
            if r["p99_ms"] is not None:
                c["p99"].append(r["p99_ms"])
            c["errs"] += r["non2xx"] + r["sock_err"]
            c["deadline"] += r.get("deadline", 0)
            for p in problems(r):
                failures.append(f"{meta.get('proxy', '?')}: {label} ({name}): {p}")
        if c["errs"]:
            failures.append(f"{meta.get('proxy', '?')}: {label}: суммарно ошибок {c['errs']}")
        cells[key] = c
    rss, dstats = [], []
    for run in runs:
        mem = read(os.path.join(run, "mem.txt")) or ""
        m = re.search(r"VmRSS:\s+(\d+) kB", mem)
        if m:
            rss.append(int(m.group(1)) / 1024)
        m = re.search(r"^docker_stats=(.*)$", mem, re.M)
        if m:
            dstats.append(m.group(1).strip())
    return {"path": path, "meta": meta, "runs": runs, "cells": cells, "rss": rss,
            "dstats": dstats, "failures": failures, "details": details}


def rps_cell(c):
    if c["state"] == NA:
        return NA
    if c["state"] != "ok":
        return ABSENT
    vals = [v for v in c["rps"] if v is not None]
    if not vals:
        return ABSENT
    return f"{fmt_int(statistics.median(vals))} ({fmt_int(min(vals))}–{fmt_int(max(vals))})"


def p99_cell(c):
    if c["state"] == NA:
        return NA
    if c["state"] != "ok" or not c["p99"]:
        return ABSENT
    return f"{statistics.median(c['p99']):.2f} мс ({min(c['p99']):.2f}–{max(c['p99']):.2f})"


def mem_cell(d):
    if not d["rss"]:
        return ABSENT
    return f"{statistics.median(d['rss']):.1f} МиБ ({min(d['rss']):.1f}–{max(d['rss']):.1f})"


def params_block(d, out):
    meta = d["meta"]
    out.append("## Параметры\n")
    for k, label in [
        ("repeats", "повторов прогона"),
        ("duration", "длительность одного прогона, с (после прогрева 5 с)"),
        ("connections", "соединений (wrk -c / oha -c)"),
        ("threads", "потоков клиента (-t)"),
        ("cpuset", "cpuset"),
        ("host_cpus", "CPU хоста / Docker VM"),
        ("client_tools", "клиент"),
        ("proxy_version", "прокси"),
        ("backend_version", "бэкенд"),
        ("direct", "режим"),
    ]:
        if k in meta:
            out.append(f"- {label}: {meta[k]}")
    out.append("")


def render_detail(d):
    meta = d["meta"]
    proxy = meta.get("proxy", "?")
    out = [f"# Стенд: {proxy}, {meta.get('date', '?')}, {meta.get('host', '?')}\n"]
    params_block(d, out)
    out.append("## Результаты\n")
    out.append(f"| Сценарий | {proxy}: запр./с, медиана (min–max) | p99 мс, медиана (min–max) | ошибки (сумма) |")
    out.append("|---|---:|---:|---:|")
    for key, label in CELLS:
        c = d["cells"][key]
        errs = str(c["errs"]) if c["state"] == "ok" else ABSENT
        if c["state"] == "ok" and c["deadline"]:
            errs += f" (не завершено к концу прогона: {c['deadline']})"
        if c["state"] == NA:
            errs = ABSENT
        out.append(f"| {label} | {rps_cell(c)} | {p99_cell(c)} | {errs} |")
    out.append(f"| Память, 500 сайтов, Pss всех процессов | {mem_cell(d)} | | |")
    out.append("")
    out.append("docker stats после прогона 500 сайтов (MEM включает page cache): "
               + ("; ".join(d["dstats"]) if d["dstats"] else ABSENT) + ".\n")
    out.append("## Проверки\n")
    if d["failures"]:
        out.append("ПРОВЕРКА НЕ ПРОЙДЕНА:\n")
        out += [f"- {f}" for f in d["failures"]]
    else:
        out.append("Все ячейки с результатами: ответы есть, non-2xx = 0, ошибок сокетов = 0.")
    out.append("")
    out.append("## Загрузка и CPU\n")
    for run in d["runs"]:
        name = os.path.basename(run)
        load = (read(os.path.join(run, "load.txt")) or "").strip()
        out.append(f"### {name}: loadavg хоста до прогона: {load or ABSENT}\n")
        for key, label in CELLS:
            cpu = read(os.path.join(run, f"cpu_{key}.txt"))
            if cpu and cpu.strip():
                out.append(f"- {label}:")
                out.append("  ```")
                out += [f"  {ln}" for ln in cpu.strip().splitlines()]
                out.append("  ```")
        out.append("")
    out.append("## Сырой вывод инструментов\n")
    for label, name, raw in d["details"]:
        out.append(f"<details><summary>{label}, {name}</summary>\n")
        out.append("```")
        out.append(raw.rstrip())
        out.append("```\n</details>\n")
    return out


def render_comparison(dirs):
    first = dirs[0]["meta"]
    title_proxies = ", ".join(d["meta"].get("proxy", "?") for d in dirs)
    out = [f"# Сравнение прокси: {title_proxies}, {first.get('date', '?')}, {first.get('host', '?')}\n"]
    out.append("Запр./с: медиана по повторам, в скобках min–max. p99: медиана, в скобках min–max.")
    out.append("«не реализовано» — функция ещё не есть в прокси; «—» — сценарий не запускался.\n")
    for k in ("repeats", "duration", "connections", "threads"):
        vals = {d["meta"].get(k) for d in dirs}
        if len(vals) > 1:
            out.append(f"ВНИМАНИЕ: параметр {k} различается между прокси: {sorted(vals)}\n")
    head = "| Сценарий | " + " | ".join(
        f"{d['meta'].get('proxy', '?')}: запр./с | {d['meta'].get('proxy', '?')}: p99" for d in dirs) + " |"
    out.append(head)
    out.append("|---|" + "---:|---:|" * len(dirs))
    for key, label in CELLS:
        row = [label]
        for d in dirs:
            c = d["cells"][key]
            row += [rps_cell(c), p99_cell(c)]
        out.append("| " + " | ".join(row) + " |")
    row = ["Память, 500 сайтов, Pss всех процессов"]
    for d in dirs:
        row += [mem_cell(d), ""]
    out.append("| " + " | ".join(row) + " |")
    out.append("")
    out.append("## Проверки\n")
    fails = [f for d in dirs for f in d["failures"]]
    if fails:
        out.append("ПРОВЕРКА НЕ ПРОЙДЕНА:\n")
        out += [f"- {f}" for f in fails]
    else:
        out.append("Все ячейки с результатами во всех прогонах: ответы есть, non-2xx = 0, ошибок сокетов = 0.")
    out.append("")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", action="append", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    dirs = [load_dir(p) for p in args.raw]
    if len(dirs) == 1:
        out = render_detail(dirs[0])
    else:
        out = render_comparison(dirs)
        for d in dirs:
            out.append(f"\n---\n")
            out += render_detail(d)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    print(f"wrote {args.out}", file=sys.stderr)
    fails = [f for d in dirs for f in d["failures"]]
    for f in fails:
        print(f"FAIL: {f}", file=sys.stderr)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
