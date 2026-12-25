#!/usr/bin/env python3
"""Differential-тест HTTP/1.1: HAProxy 3.2 против UniProxy на одном и том же корпусе.

Запуск (из корня репозитория):
    python3 difftest/run.py                 # полный прогон: up, все кейсы, down -v, отчёт
    python3 difftest/run.py --limit 20      # первые 20 кейсов (проверка стенда)
    python3 difftest/run.py --only chunk    # кейсы, в имени которых есть "chunk"

Для каждого кейса сырые байты отправляются каждому прокси на отдельном соединении (клиент
шлёт байты и читает ответы; SHUT_WR только если прокси молчит и ждёт продолжения). Эхо-бэкенд логирует точные
байты каждого соединения, которое к нему пришло. Эти байты разбираются здесь же, как их
понял бы бэкенд (parse_backend), и сравниваются семантически.

Классы результата (на кейс):
  agree  — одинаковая семантика того, что получил бэкенд (включая «ничего не получил»)
  a      — UniProxy строже: HAProxy переслал запрос, UniProxy нет
  b      — UniProxy мягче: UniProxy переслал запрос, HAProxy нет (расследовать)
  c      — оба переслали, но бэкенд видит разные запросы (высокий приоритет)
Отдельно помечаются пересланные запросы с неоднозначным обрамлением (ambiguous): даже при
совпадении у двух прокси такой запрос опасен для бэкенда, который понимает его иначе.

Результаты: difftest/results/<дата>.md (по-русски) и .json.
Стенд: difftest/compose.yaml. Контейнеры снимаются по завершении (down -v), если не задан --keep.
"""
import argparse
import base64
import concurrent.futures
import datetime
import json
import os
import re
import socket
import subprocess
import sys
import time
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
COMPOSE = os.path.join(HERE, "compose.yaml")
CORPUS = os.path.join(HERE, "corpus")
RESULTS = os.path.join(HERE, "results")
WORK = os.path.join(HERE, "work")
LOGS = {
    "haproxy": os.path.join(WORK, "echo-haproxy", "echo.jsonl"),
    "uniproxy": os.path.join(WORK, "echo-uniproxy", "echo.jsonl"),
}
PORTS = {"haproxy": 18081, "uniproxy": 18082}
SETTLE = 0.6         # сек после ответа клиенту: эхо пишет лог до ответа, это запас на поздние соединения
IDLE_TIMEOUT = 1.0   # сек тишины до первого SHUT_WR (keep-alive прокси молчат после ответа)
CLIENT_TIMEOUT = 2.5 # сек ожидания EOF после SHUT_WR

# Заголовки, которые прокси вправе менять по определению (hop-by-hop и служебные для прокси).
HOP_BY_HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade",
              "proxy-authorization", "proxy-authenticate"}
PROXY_ADDED = {"via", "forwarded", "x-real-ip", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
               "x-forwarded-port", "x-forwarded-server"}
FRAMING = {"content-length", "transfer-encoding"}   # их различие проявляется в теле/границах, не здесь
# Признаки неоднозначного обрамления: пересланный запрос с ними опасен, даже если прокси согласны.
AMBIGUOUS_FLAGS = {"te+cl", "cl-conflict", "cl-list", "obs-fold", "bare-lf", "bare-cr", "ws-before-colon",
                   "bad-name-byte", "leading-blank"}
TOKEN_RE = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
DIGITS_RE = re.compile(rb"[0-9]+")
HEX_RE = re.compile(rb"[0-9A-Fa-f]+")
STATUS_RE = re.compile(rb"HTTP/1\.[01] (\d{3})")


# ------------------------------------------------------------------ backend view (reference parser)
def _line(data, pos):
    """Одна строка с LF (CRLF или голый LF). None, если LF ещё не пришёл."""
    i = data.find(b"\n", pos)
    if i < 0:
        return None
    raw = data[pos:i]
    bare = not raw.endswith(b"\r")
    if not bare:
        raw = raw[:-1]
    return raw, i + 1, bare


def _unparsed(n, why):
    return {"kind": "unparsed", "n": n, "why": why}


def _dechunk(data, pos):
    """Тело chunked. Возвращает (body, pos, trailers, anomalies, err) или (None, pos, None, anomalies, err)."""
    body = bytearray()
    anomalies = set()
    n = len(data)
    while True:
        r = _line(data, pos)
        if r is None:
            return None, pos, None, anomalies, "incomplete-chunk-size"
        line, pos, bare = r
        if bare:
            anomalies.add("bare-lf")
        size_s = line.split(b";", 1)[0]
        if not HEX_RE.fullmatch(size_s):
            return None, pos, None, anomalies, "bad-chunk-size: %r" % line[:24]
        size = int(size_s, 16)
        if size == 0:
            trailers = []
            while True:
                r = _line(data, pos)
                if r is None:
                    return None, pos, None, anomalies, "incomplete-trailer"
                line, pos, bare = r
                if bare:
                    anomalies.add("bare-lf")
                if line == b"":
                    return bytes(body), pos, trailers, anomalies, None
                if b":" not in line or line[:1] in (b" ", b"\t"):
                    return None, pos, None, anomalies, "bad-trailer: %r" % line[:24]
                trailers.append(line.decode("latin-1").lower())
        if pos + size > n:
            return None, pos, None, anomalies, "incomplete-chunk-data"
        body += data[pos:pos + size]
        pos += size
        if data[pos:pos + 2] == b"\r\n":
            pos += 2
        elif data[pos:pos + 1] == b"\n":
            pos += 1
            anomalies.add("bare-lf")
        else:
            return None, pos, None, anomalies, "bad-chunk-crlf"


def parse_backend(data):
    """Как бэкенд интерпретирует байты одного соединения: список запросов и «нераспознанных» остатков.

    Правила (типичный строгий бэкенд по RFC 9112): Transfer-Encoding приоритетнее Content-Length
    (при обоих заголовках ставится пометка te+cl); TE, последняя кодировка которого не chunked,
    и CL с нечисловым или противоречивым значением дают нераспознанный остаток; LF без CR
    принимается с пометкой bare-lf; пустые строки перед request-line пропускаются.
    """
    items = []
    pos = 0
    n = len(data)
    while pos < n:
        anomalies = set()
        start = pos
        r = _line(data, pos)
        if r is None:
            items.append(_unparsed(n - pos, "incomplete-request-line"))
            break
        line, npos, bare = r
        while line == b"" and npos < n:
            anomalies.add("leading-blank")
            pos = npos
            r = _line(data, pos)
            if r is None:
                break
            line, npos, bare = r
        if line == b"":
            items.append(_unparsed(n - pos, "only-blank-lines"))
            break
        if bare:
            anomalies.add("bare-lf")
        if b"\r" in line:
            anomalies.add("bare-cr")
        parts = line.split(b" ")
        if len(parts) != 3 or not parts[0] or not parts[2].startswith(b"HTTP/"):
            items.append(_unparsed(n - start, "bad-request-line: %r" % line[:40]))
            break
        method, target, version = parts
        pos = npos
        headers = []
        head_ok = False
        while True:
            r = _line(data, pos)
            if r is None:
                break
            line, npos, bare = r
            if bare:
                anomalies.add("bare-lf")
            if line == b"":
                pos = npos
                head_ok = True
                break
            if b"\r" in line:
                anomalies.add("bare-cr")
            if line[:1] in (b" ", b"\t"):
                anomalies.add("obs-fold")
                if not headers:
                    items.append(_unparsed(n - start, "obs-fold-first"))
                    return items
                k, v = headers[-1]
                headers[-1] = (k, v + b" " + line.strip(b" \t"))
                pos = npos
                continue
            c = line.find(b":")
            if c <= 0:
                items.append(_unparsed(n - start, "bad-header-line: %r" % line[:40]))
                return items
            name = line[:c]
            if name != name.rstrip(b" \t"):
                anomalies.add("ws-before-colon")
                name = name.rstrip(b" \t")
            if not TOKEN_RE.fullmatch(name):
                anomalies.add("bad-name-byte")
            headers.append((name.lower(), line[c + 1:].strip(b" \t")))
            pos = npos
        if not head_ok:
            items.append(_unparsed(n - start, "incomplete-head"))
            break

        te = [v for k, v in headers if k == b"transfer-encoding"]
        cl = [v for k, v in headers if k == b"content-length"]
        body = b""
        trailers = []
        truncated = False
        err = None
        if te:
            if cl:
                anomalies.add("te+cl")
            codings = [c.strip(b" \t").lower() for v in te for c in v.split(b",")]
            nonempty = [c for c in codings if c]
            if not nonempty or nonempty[-1] != b"chunked":
                items.append(_unparsed(n - start, "te-not-chunked: %r" % b",".join(te)[:40]))
                break
            body, pos2, trailers, an, err = _dechunk(data, pos)
            anomalies |= an
            if err:
                items.append(_unparsed(n - start, err))
                break
            pos = pos2
            trailers = trailers or []
        elif cl:
            vals = [x.strip(b" \t") for v in cl for x in v.split(b",")]
            if len(vals) > 1:
                anomalies.add("cl-list")
            if not all(DIGITS_RE.fullmatch(x) for x in vals):
                items.append(_unparsed(n - start, "bad-cl: %r" % b",".join(cl)[:40]))
                break
            if len(set(vals)) != 1:
                anomalies.add("cl-conflict")
                items.append(_unparsed(n - start, "cl-conflict: %r" % b",".join(cl)[:40]))
                break
            length = int(vals[0])
            if pos + length > n:
                body = data[pos:]
                truncated = True
                pos = n
            else:
                body = data[pos:pos + length]
                pos += length

        items.append({
            "kind": "req",
            "method": method.decode("latin-1"),
            "target": target.decode("latin-1"),
            "version": version.decode("latin-1"),
            "headers": [(k.decode("latin-1"), v.decode("latin-1")) for k, v in headers],
            "body_hex": body.hex(),
            "trailers": trailers,
            "truncated": truncated,
            "anomalies": sorted(anomalies),
        })
    return items


def path_of(target):
    """Нормализация target для сравнения: absolute-form сводится к path+query."""
    if target.lower().startswith(("http://", "https://")):
        sp = urlsplit(target)
        return (sp.path or "/") + (("?" + sp.query) if sp.query else "")
    return target


def sig(item):
    if item["kind"] == "unparsed":
        return ["unparsed", item["why"].split(":")[0]]
    return ["req", item["method"], path_of(item["target"]), item["version"],
            [v for k, v in item["headers"] if k == "host"], item["body_hex"], item["trailers"], item["truncated"]]


def header_view(item):
    """Пересланные заголовки без hop-by-hop, служебных прокси и framing (информативно)."""
    if item["kind"] != "req":
        return []
    return sorted((k, v) for k, v in item["headers"]
                   if k not in HOP_BY_HOP and k not in PROXY_ADDED and k not in FRAMING and not k.startswith("x-forwarded"))


# ------------------------------------------------------------------ client and log
def http_exchange(port, data):
    """Шлём сырые байты и читаем ответы как обычный клиент, без преждевременного SHUT_WR.

    Фаза 1: соединение открыто, ждём ответы, пока не наступит IDLE_TIMEOUT тишины или EOF.
    Фаза 2 (только если прокси всё ещё ждёт что-то, например тело): SHUT_WR, ждём EOF.
    SHUT_WR раньше времени меняет поведение HAProxy: он отбрасывает уже буферизованный
    второй запрос в конвейере (проверено на 2026-11-25, см. отчёт). Поэтому сначала не закрываем.
    """
    out = bytearray()
    flags = []
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        try:
            if data:
                s.sendall(data)
        except OSError as e:
            flags.append("send-error:%s" % type(e).__name__)

        def drain(timeout):
            s.settimeout(timeout)
            while len(out) < (1 << 20):
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    return "timeout"
                except OSError as e:
                    flags.append("recv-error:%s" % type(e).__name__)
                    return "error"
                if not chunk:
                    return "eof"
                out.extend(chunk)
            return "big"

        if drain(IDLE_TIMEOUT) == "timeout":
            flags.append("half-closed")
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            if drain(CLIENT_TIMEOUT) == "timeout":
                flags.append("timeout")
    finally:
        s.close()
    return bytes(out), flags


def read_new(path, offset):
    """Новые строки лога после байтового смещения offset."""
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            raw = f.read()
    except FileNotFoundError:
        return [], offset
    end = raw.rfind(b"\n")
    if end < 0:
        return [], offset
    entries = [json.loads(l) for l in raw[:end + 1].splitlines() if l.strip()]
    return entries, offset + end + 1


def run_side(name, data, state):
    off = state["offset"]
    resp, flags = http_exchange(PORTS[name], data)
    time.sleep(SETTLE)
    entries, state["offset"] = read_new(LOGS[name], off)
    statuses = [int(m.group(1)) for m in STATUS_RE.finditer(resp)]
    final = [c for c in statuses if c >= 200]
    conns = [base64.b64decode(e["b64"]) for e in entries]
    backend_items = []
    per_conn = []
    for c in conns:
        if c:
            items = parse_backend(c)
            per_conn.append(items)
            backend_items += items
    forwarded = any(conns)
    if forwarded and any(c >= 400 for c in final):
        decision = "partial"
    elif forwarded:
        decision = "forward"
    elif any(c >= 400 for c in final):
        decision = "reject"
    else:
        decision = "no-response"
    return {
        "decision": decision,
        "statuses": final,
        "client_resp_b64": base64.b64encode(resp[:4096]).decode("ascii"),
        "client_flags": flags,
        "backend_conns": [{"n": len(c), "reason": e["reason"], "b64": e["b64"]} for c, e in zip(conns, entries)],
        "backend_items": backend_items,
        "backend_items_per_conn": per_conn,
    }


# ------------------------------------------------------------------ classification
def classify(h, u):
    hs = [sig(i) for i in h["backend_items"]]
    us = [sig(i) for i in u["backend_items"]]
    notes = []
    if h["decision"] != u["decision"]:
        notes.append("решение: HAProxy=%s, UniProxy=%s" % (h["decision"], u["decision"]))
    if not hs and not us:
        bucket = "agree"
    elif not hs:
        bucket = "b"
        notes.append("UniProxy переслал то, что HAProxy не переслал")
    elif not us:
        bucket = "a"
        notes.append("UniProxy не переслал то, что переслал HAProxy")
    elif hs == us:
        bucket = "agree"
        if [header_view(i) for i in h["backend_items"]] != [header_view(i) for i in u["backend_items"]]:
            notes.append("семантика совпала, заголовки различаются (информативно)")
    else:
        bucket = "c"
        notes.append("бэкенд видит разные запросы: HAProxy=%d элемент(ов), UniProxy=%d" % (len(hs), len(us)))
    for side, res in (("HAProxy", h), ("UniProxy", u)):
        if res["decision"] in ("forward", "partial") and any(
                c >= 500 for c in res["statuses"]):
            notes.append("%s: 5xx при пересылке" % side)
    for side, res in (("HAProxy", h), ("UniProxy", u)):
        if not res["backend_items"] and any(c in (502, 503, 504) for c in res["statuses"]) and (
                (u if side == "HAProxy" else h)["backend_items"]):
            notes.append("%s: 502/503/504 без пересылки, возможно сбой стенда, проверить вручную" % side)
    ambiguous = {}
    for side, res in (("haproxy", h), ("uniproxy", u)):
        flags = sorted({a for i in res["backend_items"] if i["kind"] == "req" for a in i["anomalies"]} & AMBIGUOUS_FLAGS)
        if "te+cl" in {a for i in res["backend_items"] if i["kind"] == "req" for a in i["anomalies"]}:
            flags = sorted(set(flags) | {"te+cl"})
        if flags:
            ambiguous[side] = flags
    return bucket, notes, ambiguous


# ------------------------------------------------------------------ stack
def compose(*args, check=True, capture=False):
    return subprocess.run(["docker", "compose", "-f", COMPOSE, *args], check=check,
                          capture_output=capture, text=True)


def wait_port(port, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.5)
    return False


def smoke(name, state):
    """Проверяем, что путь прокси -> эхо работает, прежде чем гонять корпус."""
    for _ in range(30):
        r = run_side(name, b"GET / HTTP/1.1\r\nHost: t.test\r\n\r\n", state)
        if r["decision"] == "forward" and r["statuses"] == [200]:
            return r
        time.sleep(1)
    raise SystemExit("стенд не отвечает для %s: %r" % (name, r))


def esc(b):
    out = []
    for x in b:
        if x == 0x5C:
            out.append("\\\\")
        elif x == 0x0D:
            out.append("\\r")
        elif x == 0x0A:
            out.append("\\n")
        elif x == 0x09:
            out.append("\\t")
        elif 0x20 <= x < 0x7F:
            out.append(chr(x))
        else:
            out.append("\\x%02x" % x)
    return "".join(out)


def bucket_label(b):
    return {"agree": "совпадение", "a": "a: UniProxy строже", "b": "b: UniProxy мягче", "c": "c: разная интерпретация"}[b]


def summarize_items(items):
    out = []
    for i in items:
        if i["kind"] == "unparsed":
            out.append("нераспознано (%d байт): %s" % (i["n"], i["why"]))
        else:
            fl = (" [%s]" % ",".join(i["anomalies"])) if i["anomalies"] else ""
            body = bytes.fromhex(i["body_hex"])
            out.append("%s %s %s, тело %d байт%s%s" % (i["method"], i["target"], i["version"], len(body),
                                                 " (обрезано)" if i["truncated"] else "", fl))
    return out or ["(бэкенд ничего не получил)"]


def write_report(date, cases, rows, args, versions):
    counts = {"agree": 0, "a": 0, "b": 0, "c": 0}
    for r in rows:
        counts[r["bucket"]] += 1
    amb_agree = [r for r in rows if r["bucket"] == "agree" and (r["ambiguous"].get("haproxy") or r["ambiguous"].get("uniproxy"))]
    cat_tab = {}
    for r in rows:
        t = cat_tab.setdefault(r["category"], {"agree": 0, "a": 0, "b": 0, "c": 0})
        t[r["bucket"]] += 1

    L = []
    L.append("# Differential-тест HTTP/1.1: HAProxy %s против UniProxy" % versions["haproxy"])
    L.append("")
    L.append("Дата прогона: %s. Кейсов: %d. Скрипт: `difftest/run.py`, корпус: `difftest/corpus/` (сгенерирован `difftest/gen_corpus.py`)." % (date, len(rows)))
    L.append("")
    L.append("UniProxy: %s. Стенд: `difftest/compose.yaml`, два эхо-бэкенда (по одному на прокси), порт HAProxy 8081, UniProxy 8082 внутри контейнеров." % versions["uniproxy"])
    L.append("")
    L.append("## Итоги")
    L.append("")
    L.append("| Класс | Кейсов | Смысл |")
    L.append("|---|---:|---|")
    L.append("| c: разная интерпретация | %d | оба переслали, бэкенд видит разные запросы (высокий приоритет) |" % counts["c"])
    L.append("| b: UniProxy мягче | %d | UniProxy переслал то, что HAProxy отверг (расследовать) |" % counts["b"])
    L.append("| a: UniProxy строже | %d | HAProxy переслал, UniProxy отверг (документировать) |" % counts["a"])
    L.append("| совпадение | %d | семантика того, что получил бэкенд, одинакова |" % counts["agree"])
    L.append("| из совпадений: пересланы с неоднозначным обрамлением | %d | оба прокси переслали запрос с признаками ambiguity |" % len(amb_agree))
    L.append("")
    L.append("## Разбивка по категориям")
    L.append("")
    L.append("| Категория | совпад. | a | b | c |")
    L.append("|---|---:|---:|---:|---:|")
    for cat in sorted(cat_tab):
        t = cat_tab[cat]
        L.append("| %s | %d | %d | %d | %d |" % (cat, t["agree"], t["a"], t["b"], t["c"]))
    L.append("")

    def block(bucket, title, intro):
        L.append("## %s" % title)
        L.append("")
        L.append(intro)
        L.append("")
        sel = [r for r in rows if r["bucket"] == bucket]
        if not sel:
            L.append("Нет.")
            L.append("")
            return
        for r in sel:
            L.append("### `%s`" % r["case"])
            L.append("")
            L.append("- Файл: `%s`" % r["file"])
            L.append("- Пометка корпуса: %s" % (r["note"] or "-"))
            L.append("- HAProxy: %s; статусы клиента: %s" % (r["haproxy"]["decision"], r["haproxy"]["statuses"] or "-"))
            L.append("  - бэкенд получил (по соединениям: %d): %s" % (len(r["haproxy_per_conn"]), " || ".join("[" + "; ".join(summarize_items(c)) + "]" for c in r["haproxy_per_conn"]) or "ничего"))
            L.append("- UniProxy: %s; статусы клиента: %s" % (r["uniproxy"]["decision"], r["uniproxy"]["statuses"] or "-"))
            L.append("  - бэкенд получил (по соединениям: %d): %s" % (len(r["uniproxy_per_conn"]), " || ".join("[" + "; ".join(summarize_items(c)) + "]" for c in r["uniproxy_per_conn"]) or "ничего"))
            for n in r["notes"]:
                L.append("- примечание: %s" % n)
            if r["ambiguous"]:
                L.append("- признаки неоднозначности: %s" % json.dumps(r["ambiguous"], ensure_ascii=False))
            raw = r["raw_bytes"]
            shown = esc(raw[:700])
            L.append("")
            L.append("Сырые байты (`%d` байт%s):" % (len(raw), ", показаны первые 700" if len(raw) > 700 else ""))
            L.append("")
            L.append("```")
            L.append(shown)
            L.append("```")
            L.append("")

    block("c", "Находки класса c (HIGH)",
          "Оба прокси переслали, но бэкенд видит разные запросы. Это прямой путь к request smuggling.")
    block("b", "Находки класса b (расследовать)",
          "UniProxy пересылает то, что HAProxy отвергает. Возможная уязвимость, если бэкенд понимает запрос иначе.")
    L.append("## Класс a: UniProxy строже")
    L.append("")
    L.append("Документируется, не дефект. Список кейсов (имя, статус UniProxy):")
    L.append("")
    sel = [r for r in rows if r["bucket"] == "a"]
    if sel:
        L.append("| Кейс | HAProxy | UniProxy | Пометка |")
        L.append("|---|---|---|---|")
        for r in sel:
            st = r["uniproxy"]["statuses"] or r["uniproxy"]["client_flags"]
            L.append("| `%s` | %s | %s | %s |" % (r["case"], r["haproxy"]["decision"], st, r["note"] or ""))
    else:
        L.append("Нет.")
    L.append("")
    L.append("## Совпадения с признаками неоднозначного обрамления")
    L.append("")
    if amb_agree:
        L.append("Оба прокси переслали запрос, бэкенд интерпретирует его одинаково, но обрамление неоднозначно. Такой запрос не должен уходить на бэкенд вообще.")
        L.append("")
        for r in amb_agree:
            L.append("- `%s`: %s" % (r["case"], json.dumps(r["ambiguous"], ensure_ascii=False)))
    else:
        L.append("Нет.")
    L.append("")
    L.append("## Полная таблица")
    L.append("")
    L.append("| Кейс | HAProxy | UniProxy | Класс |")
    L.append("|---|---|---|---|")
    for r in rows:
        hs = ",".join(str(c) for c in r["haproxy"]["statuses"]) or "-"
        us = ",".join(str(c) for c in r["uniproxy"]["statuses"]) or "-"
        L.append("| `%s` | %s (%s) | %s (%s) | %s |" % (
            r["case"], r["haproxy"]["decision"], hs, r["uniproxy"]["decision"], us, r["bucket"]))
    L.append("")
    return "\n".join(L) + "\n"


def new_differences(rows):
    """Сколько опасных расхождений (b и c: бэкенд UniProxy получил не то, что бэкенд HAProxy)
    нет в known.json. Каждое печатается; известные объяснены там же."""
    with open(os.path.join(HERE, "known.json"), encoding="utf-8") as f:
        known = json.load(f)
    # Двусмысленный запрос, который переслали оба, тоже находка: согласие двух прокси не делает его ясным
    # для сервера.
    suspect = lambda r: r["bucket"] in ("b", "c") or r["ambiguous"].get("uniproxy")
    fresh = [r for r in rows if suspect(r) and r["case"].split("-", 1)[1] not in known]
    for r in fresh:
        what = r["notes"] + ["неоднозначно: " + ", ".join(r["ambiguous"]["uniproxy"])] if r["ambiguous"].get("uniproxy") else r["notes"]
        print("НОВОЕ РАСХОЖДЕНИЕ [%s] %s: %s" % (r["bucket"], r["case"], "; ".join(what)), file=sys.stderr)
    return 1 if fresh else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--limit", type=int, default=0, help="только первые N кейсов")
    ap.add_argument("--only", default="", help="подстрока в имени кейса")
    ap.add_argument("--keep", action="store_true", help="не снимать стенд после прогона")
    ap.add_argument("--no-up", action="store_true", help="стенд уже поднят, не пересобирать и не поднимать")
    args = ap.parse_args()

    files = sorted(f for f in os.listdir(CORPUS) if f.endswith(".http"))
    if args.only:
        files = [f for f in files if args.only in f]
    if args.limit:
        files = files[:args.limit]
    index = json.load(open(os.path.join(CORPUS, "index.json"), encoding="utf-8"))

    os.makedirs(RESULTS, exist_ok=True)
    for d in ("echo-haproxy", "echo-uniproxy"):
        os.makedirs(os.path.join(WORK, d), exist_ok=True)
    if not args.no_up:
        for p in LOGS.values():
            if os.path.exists(p):
                os.remove(p)
        compose("up", "-d", "--build")

    date = datetime.date.today().isoformat()
    states = {"haproxy": {"offset": 0}, "uniproxy": {"offset": 0}}
    rows = []
    try:
        if not (wait_port(PORTS["haproxy"]) and wait_port(PORTS["uniproxy"])):
            raise SystemExit("порты прокси не открылись")
        for name in PORTS:
            smoke(name, states[name])
        print("стенд готов, кейсов: %d" % len(files), file=sys.stderr)

        def go(fname):
            with open(os.path.join(CORPUS, fname), "rb") as f:
                data = f.read()
            stem = fname[:-5]
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                fh = ex.submit(run_side, "haproxy", data, states["haproxy"])
                fu = ex.submit(run_side, "uniproxy", data, states["uniproxy"])
                h, u = fh.result(), fu.result()
            bucket, notes, ambiguous = classify(h, u)
            info = index.get(stem, {})
            return {
                "case": stem,
                "file": os.path.join("difftest", "corpus", fname),
                "category": info.get("category", ""),
                "note": info.get("note", ""),
                "raw_bytes": data,
                "bucket": bucket,
                "notes": notes,
                "ambiguous": ambiguous,
                "haproxy": {k: h[k] for k in ("decision", "statuses", "client_flags", "backend_conns")},
                "uniproxy": {k: u[k] for k in ("decision", "statuses", "client_flags", "backend_conns")},
                "haproxy_items_raw": h["backend_items"],
                "haproxy_per_conn": h["backend_items_per_conn"],
                "uniproxy_per_conn": u["backend_items_per_conn"],
                "uniproxy_items_raw": u["backend_items"],
            }

        for i, fname in enumerate(files, 1):
            rows.append(go(fname))
            if i % 25 == 0:
                print("  %d/%d" % (i, len(files)), file=sys.stderr)
    finally:
        if not args.keep:
            compose("down", "-v", check=False)

    versions = {"haproxy": "3.2", "uniproxy": "uniproxy-difftest (сборка из bench/proxies/uniproxy/Dockerfile)"}
    try:
        hv = subprocess.run(["docker", "run", "--rm", "haproxy:3.2", "haproxy", "-v"], capture_output=True, text=True, check=False)
        m = re.search(r"HAProxy version (\S+)", hv.stdout + hv.stderr)
        if m:
            versions["haproxy"] = m.group(1)
    except OSError:
        pass
    try:
        rev = subprocess.run(["git", "-C", REPO, "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=False)
        if rev.returncode == 0:
            versions["uniproxy"] = "git %s, " % rev.stdout.strip() + versions["uniproxy"]
    except OSError:
        pass

    base = os.path.join(RESULTS, date)
    if args.only or args.limit:
        base += "-partial"
    with open(base + ".json", "w", encoding="utf-8") as f:
        out = []
        for r in rows:
            d = {k: v for k, v in r.items() if k not in ("raw_bytes", "haproxy_items_raw", "uniproxy_items_raw", "haproxy_per_conn", "uniproxy_per_conn")}
            d["raw_b64"] = base64.b64encode(r["raw_bytes"]).decode("ascii")
            d["haproxy"]["backend_items"] = r["haproxy_items_raw"]
            d["uniproxy"]["backend_items"] = r["uniproxy_items_raw"]
            d["haproxy"]["backend_items_per_conn"] = r["haproxy_per_conn"]
            d["uniproxy"]["backend_items_per_conn"] = r["uniproxy_per_conn"]
            out.append(d)
        json.dump({"date": date, "versions": versions, "cases": out}, f, ensure_ascii=False, indent=1)
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write(write_report(date, files, rows, args, versions))
    counts = {k: sum(1 for r in rows if r["bucket"] == k) for k in ("agree", "a", "b", "c")}
    print("готово: %s; отчёт %s.md" % (counts, base), file=sys.stderr)
    sys.exit(new_differences(rows))


if __name__ == "__main__":
    main()
