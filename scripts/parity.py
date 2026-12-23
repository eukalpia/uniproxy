#!/usr/bin/env python3
"""UniProxy parity inventory generated from the HAProxy manuals.

Extracts every keyword documented in reference/haproxy/doc/configuration.txt
and reference/haproxy/doc/management.txt, merges it with the hand-written
status file docs/parity-status.yaml and renders docs/parity.md.

Usage (stdlib only, Python 3.9+):
    python3 -I scripts/parity.py            # regenerate docs/parity.md
    python3 -I scripts/parity.py --check    # validate status file keys
    python3 -I scripts/parity.py --list     # print the extracted inventory

Only keyword names and section numbers are stored; no HAProxy prose is copied.
"""

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC_DIR = os.path.join(ROOT, "reference", "haproxy", "doc")
CONF_PATH = os.path.join(DOC_DIR, "configuration.txt")
MGMT_PATH = os.path.join(DOC_DIR, "management.txt")
STATUS_PATH = os.path.join(ROOT, "docs", "parity-status.yaml")
OUT_PATH = os.path.join(ROOT, "docs", "parity.md")

# Category id, Russian title, HAProxy section label. Order is render order.
CATEGORIES = [
    ("global", "Глобальная секция (3.x)", "3.x"),
    ("proxy", "Ключевые слова proxy (4.1 / 4.2)", "4.1, 4.2"),
    ("action", "Действия правил (4.3 / 4.4)", "4.3, 4.4"),
    ("bind", "Опции bind (5.1)", "5.1"),
    ("server", "Опции server и default-server (5.2)", "5.2"),
    ("resolvers", "Секция resolvers (5.3.2)", "5.3.2"),
    ("cache", "Кеш (6.2)", "6.2"),
    ("acl-flag", "Флаги ACL (7.1)", "7.1"),
    ("acl-match", "Методы сопоставления ACL, -m (7.1.x)", "7.1.1-7.1.6"),
    ("converter", "Конвертеры (7.3.1)", "7.3.1"),
    ("fetch-internal", "Выборки: внутреннее состояние (7.3.2)", "7.3.2"),
    ("fetch-l4", "Выборки: уровень 4 (7.3.3)", "7.3.3"),
    ("fetch-l5", "Выборки: уровень 5 (7.3.4)", "7.3.4"),
    ("fetch-l6", "Выборки: буфер, уровень 6 (7.3.5)", "7.3.5"),
    ("fetch-l7", "Выборки: HTTP, уровень 7 (7.3.6)", "7.3.6"),
    ("fetch-dev", "Выборки: для разработчиков (7.3.7)", "7.3.7"),
    ("predef-acl", "Предопределённые ACL (7.4)", "7.4"),
    ("log-alias", "Псевдонимы log-format, % (8.2.6)", "8.2.6"),
    ("filter", "Фильтры (9.x)", "9.x"),
    ("fcgi", "FastCGI-приложения (10.x)", "10.x"),
    ("fcgi-param", "Параметры FastCGI по умолчанию (10.2)", "10.2"),
    ("stick-table", "Stick-таблицы (11.1)", "11.1"),
    ("peers", "Секция peers (11.2)", "11.2"),
    ("traces", "Секция traces (12.1)", "12.1"),
    ("userlist", "Секция userlist (12.2)", "12.2"),
    ("mailers", "Секция mailers (12.3)", "12.3"),
    ("http-errors", "Секция http-errors (12.4)", "12.4"),
    ("rings", "Секция ring (12.5)", "12.5"),
    ("log-forward", "Секция log-forward (12.6)", "12.6"),
    ("crt-store", "Хранилище сертификатов (12.7)", "12.7"),
    ("acme", "Секция acme (12.8)", "12.8"),
    ("healthcheck", "Секция healthcheck (12.9)", "12.9"),
    ("http-hardening", "HTTP hardening (12.10)", "12.10"),
    ("cli", "Команды runtime API (management 9.3)", "mgmt 9.3"),
    ("master-cli", "Команды master CLI (management 9.4.1)", "mgmt 9.4.1"),
]
CATEGORY_IDS = [c[0] for c in CATEGORIES]

# Column order of the 4.3 actions matrix (QUIC, TCP, HTTP rule sets).
RULESET_NAMES = ["QUIC Ini", "TCP RqCon", "TCP RqSes", "TCP RqCnt", "TCP RsCnt",
                 "HTTP Req", "HTTP Res", "HTTP Aft"]

HEADING_RE = re.compile(r"^(\d+(?:\.\d+)*)\.\s+(\S.*?)\s*$")
UNDERLINE_RE = re.compile(r"^-{3,}\s*$")
NAME_RE = re.compile(r"^[a-z][a-z0-9_.+-]*$")


class Manual(object):
    """A text manual split into numbered sections."""

    def __init__(self, path, label):
        self.label = label
        with open(path, encoding="utf-8", errors="replace") as fh:
            self.lines = fh.read().split("\n")
        self.headings = []
        for i in range(len(self.lines) - 1):
            line = self.lines[i]
            if line[:1].isspace() or not line:
                continue
            m = HEADING_RE.match(line)
            if m and UNDERLINE_RE.match(self.lines[i + 1]):
                self.headings.append((i, m.group(1)))

    def span(self, number):
        """Line range [start, end) of a section, including its subsections."""
        found = None
        for k, (idx, num) in enumerate(self.headings):
            if num == number:
                if found is not None:
                    raise ValueError("duplicate heading %s in %s" % (number, self.label))
                found = k
        if found is None:
            raise ValueError("heading %s not found in %s" % (number, self.label))
        start = self.headings[found][0] + 2
        end = len(self.lines)
        for idx, num in self.headings[found + 1:]:
            if num != number and not num.startswith(number + "."):
                end = idx
                break
        return start, end


def leading_words(text, allow_at=False):
    """Keyword made of the leading lowercase words of a definition line.

    Stops at the first token that is not a plain lowercase word, or at the
    first token that carries an argument (<arg>, [opt], (x), {a|b}).
    With allow_at, a token made only of '@' characters (master CLI prefixes)
    is accepted as a keyword.
    """
    words = []
    for tok in text.split():
        cut = re.search(r"[(<\[{|#]", tok)
        base = tok[: cut.start()] if cut else tok
        if allow_at and base in ("@", "@@"):
            words.append(base)
            break
        if not NAME_RE.match(base):
            break
        words.append(base)
        if cut:
            break
    return " ".join(words)


def column0_definitions(manual, number, allow_at=False, allow_blank=False):
    """Keyword definitions: runs of column-0 lines that share an indented description.

    The manual writes one description under one or more signatures, e.g.
    "tcp-check send <data>" followed by "tcp-check send-lf <fmt>" and then the
    indented text. A run of non-blank column-0 lines is a definition block only
    when the line right after the run is indented. With allow_blank, blank
    lines may separate the run from its description (used for section 4.2 only,
    where prose paragraphs would otherwise be mistaken for signatures).
    """
    start, end = manual.span(number)
    lines = manual.lines
    out = []
    i = start
    while i < end:
        line = lines[i]
        if not line or line[0] in " \t":
            i += 1
            continue
        j = i
        while j < end and lines[j] and lines[j][0] not in " \t":
            j += 1
        k = j
        if allow_blank:
            while k < end and not lines[k].strip():
                k += 1
        if k < end and lines[k].startswith("  ") and lines[k].strip():
            for k2 in range(i, j):
                name = leading_words(lines[k2], allow_at)
                if name:
                    out.append((name, k2 + 1, lines[k2].strip()))
        i = j
    return out


def signature_definitions(manual, number):
    """Section-introducing signatures such as "crt-store [<name>]" or "acme <name>".

    These are followed by prose after a blank line, so the block rule above
    does not see them. Accepted only when the line is short, starts a
    lowercase keyword, has no sentence punctuation and any argument starts with
    "<" or "[".
    """
    start, end = manual.span(number)
    lines = manual.lines
    out = []
    for i in range(start, end):
        line = lines[i]
        if not line or line[0] in " \t" or not line[0].islower():
            continue
        if line.rstrip().endswith((".", ",", ":")):
            continue
        toks = line.split()
        if len(toks) > 5:
            continue
        name = leading_words(line)
        if not name:
            continue
        rest = toks[len(name.split()):]
        if rest and rest[0][0] not in "<[":
            continue
        k = i + 1
        while k < end and not lines[k].strip():
            k += 1
        if k < end:
            out.append((name, i + 1, line.strip()))
    return out


def bullet_items(manual, number):
    start, end = manual.span(number)
    out = []
    for i in range(start, end):
        # Keyword bullets stand alone on their line (optionally "(deprecated)").
        # Value bullets such as "- none   <description>" carry text after the name.
        m = re.match(r"^ {3}- ([a-z0-9][a-z0-9_.+-]*)(?: \(deprecated\))?\s*$", manual.lines[i])
        if m:
            out.append((m.group(1), i + 1, manual.lines[i].strip()))
    return out


def table_rows(manual, number, header_re, name_fn):
    """Rows of a text table that follows a header matching header_re."""
    start, end = manual.span(number)
    out = []
    lines = manual.lines
    i = start
    while i < end:
        if header_re.match(lines[i]):
            j = i + 1
            while j < end and not UNDERLINE_RE.match(lines[j]) and not re.match(r"^\s*[-+=]{3,}", lines[j]):
                j += 1
            j += 1
            while j < end and lines[j].strip():
                if re.match(r"^\s*[-+=]{3,}", lines[j]):
                    break
                if lines[j].startswith("-- "):
                    j += 1
                    continue
                name = name_fn(lines[j])
                if name:
                    out.append((name, j + 1, lines[j].strip()))
                j += 1
            i = j
        else:
            i += 1
    return out


def first_token_before_paren(line):
    tok = line.strip().split()
    if not tok:
        return ""
    cut = re.search(r"[(<\[{|#]", tok[0])
    return tok[0][: cut.start()] if cut else tok[0]


def matrix_rows(manual, number, header_pat):
    """Rows of a keyword/flags matrix: (name, line, raw). Flag columns are checked loosely."""
    start, end = manual.span(number)
    out = []
    lines = manual.lines
    for i in range(start, end):
        if not re.match(header_pat, lines[i]):
            continue
        for j in range(i + 1, end):
            line = lines[j]
            if not line.strip():
                if out:
                    break
                continue
            if re.match(r"^\s*[-+=]{3,}", line) or re.match(r"^\s*-- ", line):
                continue
            m = re.match(r"^(\S.*?)\s{2,}(.*)$", line)
            if not m:
                continue
            name, rest = m.group(1).strip(), m.group(2)
            if not re.match(r"^[-X ()!*|]+$", rest):
                continue
            out.append((name, j + 1, line.strip()))
        break
    return out


def proxy_name(name, known):
    """Map a 4.2 definition onto a canonical 4.1 matrix name when possible."""
    words = name.split()
    for k in range(len(words), 0, -1):
        prefix = " ".join(words[:k])
        for variant in (prefix, re.sub(r"^(no|default) ", "", prefix)):
            if variant in known:
                return variant
    return re.sub(r"^(no|default) ", "", name)


# Names where the manual's signature adds a literal argument to the keyword.
NAME_FIX = {
    "filter-api default": "filter-api",
    "master-worker no-exit-on-failure": "master-worker",
    "log global": "log",
    "log-stderr global": "log-stderr",
    "stick-table type": "stick-table",
}


def normalize_name(name):
    """Canonical keyword: drop "no "/"default " prefixes and literal trailers."""
    name = NAME_FIX.get(name, name)
    if name.endswith(" id") and name.startswith("filter-config"):
        name = name[: -len(" id")]
    name = re.sub(r"^(no|default) (?=\S)", "", name)
    return name


def dedupe(items):
    seen = {}
    for name, line, raw in items:
        if name not in seen:
            seen[name] = (name, line, raw)
    return list(seen.values())


def build_inventory():
    conf = Manual(CONF_PATH, "configuration.txt")
    mgmt = Manual(MGMT_PATH, "management.txt")
    inv = {}

    def add(cat, items, label, section):
        for name, line, raw in items:
            if not name:
                continue
            name = normalize_name(name)
            key = cat + "/" + name
            if key not in inv:
                inv[key] = {"category": cat, "keyword": name, "source": label,
                            "section": section, "line": line}

    # 3. global: bullet lists (3.x), plus any column-0 definitions.
    gl = bullet_items(conf, "3") + column0_definitions(conf, "3")
    add("global", dedupe(gl), "configuration.txt", "3.x")

    # 4.1 matrix + 4.2 definitions. Matrix names are canonical; 4.2 lines
    # such as "no option foo" or "balance url_param" are mapped onto the
    # longest matrix name that prefixes them (with "no "/"default " dropped).
    matrix = matrix_rows(conf, "4.1", r"^\s*keyword\s+defaults\s+frontend")
    add("proxy", matrix, "configuration.txt", "4.1")
    known = set(name for name, _, _ in matrix)
    defs = []
    for name, line, raw in column0_definitions(conf, "4.2", allow_blank=True):
        defs.append((proxy_name(name, known), line, raw))
    add("proxy", dedupe(defs), "configuration.txt", "4.2")

    # 4.3 actions matrix (8 ruleset flags) + 4.4 definitions. Action names are
    # single words; the first word of the definition is the action.
    actions = [(n.split()[0], l, r) for n, l, r in matrix_rows(conf, "4.3", r"^\s*keyword\s+QUIC")]
    add("action", actions, "configuration.txt", "4.3")
    # Rule sets an action may be used in, from the 4.3 flag columns (in matrix order).
    for name, _, raw in actions:
        flags = raw.split()[-8:]
        sets = [RULESET_NAMES[i] for i, f in enumerate(flags) if f == "X"]
        key = "action/" + name
        if key in inv and sets:
            inv[key]["section"] = "4.3: " + ", ".join(sets)
    add("action", dedupe([(n.split()[0], l, r) for n, l, r in column0_definitions(conf, "4.4")]),
        "configuration.txt", "4.4")

    add("bind", dedupe(column0_definitions(conf, "5.1")), "configuration.txt", "5.1")
    add("server", dedupe(column0_definitions(conf, "5.2")), "configuration.txt", "5.2")
    add("resolvers", dedupe(column0_definitions(conf, "5.3.2")), "configuration.txt", "5.3.2")
    add("cache", dedupe(column0_definitions(conf, "6.2")), "configuration.txt", "6.2")

    # 7.x ACL flags, matching methods and fetch/converter tables.
    add("converter", dedupe(table_rows(conf, "7.3.1", re.compile(r"^\s*keyword\s+input type\s+output type"),
                                       first_token_before_paren)),
        "configuration.txt", "7.3.1")
    fetch_hdr = re.compile(r"^\s*keyword\s+output type\s*$")
    for num, cat in [("7.3.2", "fetch-internal"), ("7.3.3", "fetch-l4"), ("7.3.4", "fetch-l5"),
                     ("7.3.5", "fetch-l6"), ("7.3.6", "fetch-l7"), ("7.3.7", "fetch-dev")]:
        add(cat, dedupe(table_rows(conf, num, fetch_hdr, first_token_before_paren)),
            "configuration.txt", num)
    upper_re = re.compile(r"^[A-Z][A-Z0-9_.]*$")
    add("predef-acl", dedupe(table_rows(conf, "7.4", re.compile(r"^ACL name\s+Equivalent"),
                                        lambda l: l.split()[0] if l.split() and upper_re.match(l.split()[0]) else "")),
        "configuration.txt", "7.4")

    # 8.2.6 log-format alias table.
    alias_re = re.compile(r"^\s*\|[^|]*\|\s*(%[A-Za-z][A-Za-z0-9_]*)\s*\|")
    s, e = conf.span("8.2.6")
    alias_items = []
    for i in range(s, e):
        m = alias_re.match(conf.lines[i])
        if m:
            alias_items.append((m.group(1), i + 1, conf.lines[i].strip()))
    add("log-alias", dedupe(alias_items), "configuration.txt", "8.2.6")

    # 9.x filters, 10.x FastCGI, 11.x stick-tables and peers, 12.x other sections.
    add("filter", dedupe(column0_definitions(conf, "9")), "configuration.txt", "9.x")
    add("fcgi", dedupe(column0_definitions(conf, "10")), "configuration.txt", "10.x")
    add("stick-table", dedupe(column0_definitions(conf, "11.1")), "configuration.txt", "11.1")
    add("peers", dedupe(column0_definitions(conf, "11.2") + signature_definitions(conf, "11.2")),
        "configuration.txt", "11.2")
    for num, cat in [("12.1", "traces"), ("12.2", "userlist"), ("12.3", "mailers"),
                     ("12.4", "http-errors"), ("12.5", "rings"), ("12.6", "log-forward"),
                     ("12.7", "crt-store"), ("12.8", "acme"), ("12.9", "healthcheck"),
                     ("12.10", "http-hardening")]:
        defs = column0_definitions(conf, num) + signature_definitions(conf, num)
        add(cat, dedupe(defs), "configuration.txt", num)

    # 7.1 ACL flags: lines "   -i : ..." inside the flag list of 7.1.
    start, end = conf.span("7.1")
    flags = []
    for i in range(start, end):
        m = re.match(r"^ {3}(-[-a-zA-Z]) : ", conf.lines[i])
        if m:
            flags.append((m.group(1), i + 1, conf.lines[i].strip()))
    add("acl-flag", dedupe(flags), "configuration.txt", "7.1")

    # 7.1 matching methods: every "-m <name>" form in section 7.1 (body and 7.1.x).
    methods = []
    s0, e0 = conf.span("7.1")
    for i in range(s0, e0):
        for m in re.finditer(r"-m ([a-z]+)\b", conf.lines[i]):
            methods.append((m.group(1), i + 1, conf.lines[i].strip()))
    add("acl-match", dedupe(methods), "configuration.txt", "7.1.x")

    # 10.2 FastCGI default parameters: upper-case names in the first table column.
    fcgi_params = []
    s0, e0 = conf.span("10.2")
    for i in range(s0, e0):
        m = re.match(r"^\s*\|\s*([A-Z][A-Z0-9_]+)\s*\|", conf.lines[i])
        if m:
            fcgi_params.append((m.group(1), i + 1, conf.lines[i].strip()))
    add("fcgi-param", dedupe(fcgi_params), "configuration.txt", "10.2")

    # 11.1 stick-table arguments ("  - name") and stored data types, plus the
    # key types listed under "type" ("     * name").
    st = []
    s0, e0 = conf.span("11.1")
    for i in range(s0, e0):
        line = conf.lines[i]
        m = re.match(r"^ {2}- ([a-z][a-z0-9_.+-]*)", line) or re.match(r"^ {5}\* ([a-z][a-z0-9_.+-]*)\b", line)
        if m:
            st.append((m.group(1), i + 1, line.strip()))
    add("stick-table", dedupe(st), "configuration.txt", "11.1")

    # management.txt: runtime commands (9.3) and master CLI commands (9.4.1).
    add("cli", dedupe(column0_definitions(mgmt, "9.3")), "management.txt", "9.3")
    add("master-cli", dedupe(column0_definitions(mgmt, "9.4.1", allow_at=True)), "management.txt", "9.4.1")
    return inv


STATUSES = ("done", "partial", "replaced", "n/a")
WEIGHT = {"done": 1.0, "partial": 0.5, "replaced": 1.0}
TEST_ATTR_RE = re.compile(r"#\[(?:tokio::)?(?:test|rt_test)\b")
FN_RE = re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
# `тест a`, `тесты a, b и c`.
TEST_NAME = r"[A-Za-z_][A-Za-z0-9_]*(?![\w/.:-])"
TEST_CITE_RE = re.compile(r"тест(?:ы)?:?\s+(%s(?:(?:\s*,\s*|\s+и\s+)%s)*)" % (TEST_NAME, TEST_NAME))


def parse_status(path):
    """Reads the status subset: one "key": block per keyword, 2-space nested scalars."""
    entries = {}
    current = None
    key_re = re.compile(r'^"((?:[^"\\]|\\.)*)":\s*$')
    field_re = re.compile(r"^  (status|ours|note):\s*(.*)$")
    with open(path, encoding="utf-8") as fh:
        for no, raw in enumerate(fh, 1):
            line = raw.rstrip("\n").rstrip()
            if not line or line.lstrip().startswith("#"):
                continue
            m = key_re.match(line)
            if m:
                key = json.loads('"%s"' % m.group(1))
                if key in entries:
                    raise ValueError("%s:%d: duplicate key %s" % (path, no, key))
                entries[key] = {"line": no}
                current = key
                continue
            m = field_re.match(line)
            if not m or current is None:
                raise ValueError("%s:%d: cannot parse line: %r" % (path, no, line))
            name, value = m.group(1), m.group(2)
            if name in entries[current]:
                raise ValueError("%s:%d: duplicate field %s" % (path, no, name))
            if name == "status":
                if value not in STATUSES:
                    raise ValueError("%s:%d: bad status %r" % (path, no, value))
                entries[current]["status"] = value
            else:
                if not value.startswith('"'):
                    raise ValueError("%s:%d: %s must be a double-quoted string" % (path, no, name))
                try:
                    entries[current][name] = json.loads(value)
                except ValueError:
                    raise ValueError("%s:%d: bad string literal for %s" % (path, no, name))
            if name == "status" and value not in STATUSES:
                raise ValueError("%s:%d: bad status" % (path, no))
    return entries


def test_names():
    """Names of test functions in the crates: tests/ files and #[test] items in src."""
    names = set()
    crates = os.path.join(ROOT, "crates")
    for dirpath, _, files in os.walk(crates):
        for fn in files:
            if not fn.endswith(".rs"):
                continue
            path = os.path.join(dirpath, fn)
            in_tests = os.sep + "tests" + os.sep in path
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().split("\n")
            for i, line in enumerate(lines):
                m = FN_RE.match(line)
                if not m:
                    continue
                window = lines[max(0, i - 2):i]
                if in_tests or any(TEST_ATTR_RE.search(w) for w in window):
                    names.add(m.group(1))
    return names


def check_status(inv, status, tests):
    errors = []
    for key in sorted(status, key=lambda k: status[k]["line"]):
        entry = status[key]
        line = entry["line"]
        if key not in inv:
            errors.append("%s:%d: %r is not a keyword in the HAProxy docs (typo?)" % (STATUS_NAME, line, key))
        st = entry.get("status")
        if st is None:
            errors.append("%s:%d: %r has no status" % (STATUS_NAME, line, key))
            continue
        if st in ("done", "partial", "replaced") and not entry.get("ours"):
            errors.append("%s:%d: %r needs an 'ours' value" % (STATUS_NAME, line, key))
        if st in ("replaced", "n/a") and not entry.get("note"):
            errors.append("%s:%d: %r needs a 'note' explaining the status" % (STATUS_NAME, line, key))
        ours = entry.get("ours", "")
        for path in re.findall(r"(?:crates|scripts|docs|difftest)/[\w./-]+\.(?:rs|py|sh|md)", ours + " " + entry.get("note", "")):
            if not os.path.exists(os.path.join(ROOT, path)):
                errors.append("%s:%d: %r cites %s which does not exist" % (STATUS_NAME, line, key, path))
        for name in (n for cited in TEST_CITE_RE.findall(ours) for n in re.split(r"\s*,\s*|\s+и\s+", cited)):
            if name not in tests:
                errors.append("%s:%d: %r cites test %r which does not exist" % (STATUS_NAME, line, key, name))
        if st == "done":
            cited = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", ours))
            if not (cited & tests):
                errors.append("%s:%d: %r is done but cites no existing test" % (STATUS_NAME, line, key))
    return errors


def percent(counts):
    denom = counts["total"] - counts["n/a"]
    if denom == 0:
        return None
    score = counts["done"] + 0.5 * counts["partial"] + counts["replaced"]
    return 100.0 * score / denom


def fmt_pct(value):
    return "—" if value is None else "%.1f%%" % value


def md(text):
    return (text or "").replace("|", "\\|").replace("\n", " ")


def build_rows(inv, status):
    """Per category: list of (keyword, section, line, status, ours, note), in doc order."""
    rows = {}
    for key, v in inv.items():
        st = status.get(key, {})
        rows.setdefault(v["category"], []).append((
            v["keyword"], v["section"], v["line"],
            st.get("status", "todo"), st.get("ours", ""), st.get("note", ""),
        ))
    for cat in rows:
        rows[cat].sort(key=lambda r: (r[2], r[0]))
    return rows


def count(rows):
    c = {"total": len(rows), "done": 0, "partial": 0, "replaced": 0, "n/a": 0, "todo": 0}
    for r in rows:
        c[r[3]] += 1
    return c


def render(inv, status):
    rows = build_rows(inv, status)
    out = []
    out.append("# Паритет UniProxy с HAProxy")
    out.append("")
    out.append("<!-- Файл создан scripts/parity.py. Не редактировать вручную: правьте docs/parity-status.yaml. -->")
    out.append("")
    out.append("Источник списка: `reference/haproxy/doc/configuration.txt` и `management.txt`. "
               "Статусы: `docs/parity-status.yaml`. Список ключевых слов получен из документации HAProxy "
               "автоматически; статусы проставлены вручную по коду репозитория.")
    out.append("")
    out.append("## Сводка")
    out.append("")
    out.append("Прогресс: готово = 1, частично = 0.5, заменено = 1, н/п не учитывается. "
               "Знаменатель — всё, кроме н/п.")
    out.append("")
    out.append("| Раздел | Всего | Готово | Частично | Заменено | Н/П | Todo | Прогресс |")
    out.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    total = {"total": 0, "done": 0, "partial": 0, "replaced": 0, "n/a": 0, "todo": 0}
    for cat, title, section in CATEGORIES:
        c = count(rows.get(cat, []))
        for k in total:
            total[k] += c[k]
        out.append("| %s | %d | %d | %d | %d | %d | %d | %s |" % (
            md(title), c["total"], c["done"], c["partial"], c["replaced"],
            c["n/a"], c["todo"], fmt_pct(percent(c))))
    out.append("| **Итого** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%s** |" % (
        total["total"], total["done"], total["partial"], total["replaced"], total["n/a"],
        total["todo"], fmt_pct(percent(total))))
    out.append("")
    out.append("## Обозначения статусов")
    out.append("")
    out.append("- `done` — реализовано и покрыто тестом (имя теста в колонке «Наш эквивалент»).")
    out.append("- `partial` — реализована часть поведения; в примечании написано, чего не хватает.")
    out.append("- `replaced` — осознанно заменено другим решением; в колонке указано чем.")
    out.append("- `n/a` — неприменимо: ОС-специфика или проприетарная библиотека; причина в примечании.")
    out.append("- `todo` — не реализовано. Всё, что не записано в `docs/parity-status.yaml`, имеет статус `todo`.")
    out.append("")
    for cat, title, section in CATEGORIES:
        out.append("## %s" % title)
        out.append("")
        out.append("Раздел HAProxy: %s. Ключ категории: `%s`." % (section, cat))
        out.append("")
        out.append("| Ключевое слово | Раздел HAProxy | Статус | Наш эквивалент | Примечание |")
        out.append("|---|---|---|---|---|")
        for kw, sec, line, st, ours, note in rows.get(cat, []):
            out.append("| `%s` | %s (стр. %d) | %s | %s | %s |" % (
                md(kw), md(sec), line, st, md(ours), md(note)))
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


STATUS_NAME = "docs/parity-status.yaml"


def main(argv):
    parser = argparse.ArgumentParser(description="Generate the HAProxy parity inventory and report.")
    parser.add_argument("--check", action="store_true",
                        help="validate docs/parity-status.yaml against the docs and exit non-zero on errors")
    parser.add_argument("--list", action="store_true", help="print the extracted inventory")
    args = parser.parse_args(argv)
    inv = build_inventory()
    if args.list:
        for cat in CATEGORY_IDS:
            names = sorted(v["keyword"] for v in inv.values() if v["category"] == cat)
            print("%s (%d): %s" % (cat, len(names), " | ".join(names)))
        return 0
    try:
        status = parse_status(STATUS_PATH)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    errors = check_status(inv, status, test_names())
    if errors:
        for e in errors:
            print(e, file=sys.stderr)
        print("%d error(s) in %s" % (len(errors), STATUS_NAME), file=sys.stderr)
        return 1
    if args.check:
        print("ok: %d keywords, %d statuses" % (len(inv), len(status)))
        return 0
    text = render(inv, status)
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        fh.write(text)
    rows = build_rows(inv, status)
    total = count([r for cat in rows for r in rows[cat]])
    print("wrote %s: %d keywords, done %d, partial %d, replaced %d, n/a %d, todo %d, progress %s" % (
        os.path.relpath(OUT_PATH, ROOT), total["total"], total["done"], total["partial"],
        total["replaced"], total["n/a"], total["todo"], fmt_pct(percent(total))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
