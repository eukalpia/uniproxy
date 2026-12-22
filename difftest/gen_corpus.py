#!/usr/bin/env python3
"""Генератор корпуса для difftest: сырые HTTP/1.1 запросы, точные байты.

Запуск: python3 difftest/gen_corpus.py  (пишет difftest/corpus/*.http и corpus/index.json).

Каждый кейс — отдельный файл с байтами запроса без изменений (CRLF там, где нужен CRLF).
Классы берутся из docs/learn/03-http1.md (CL.TE, TE.CL, TE.TE, дубли CL, obs-fold, bare CR/LF,
пробел перед `:`, chunk-size, расширения, CVE-2019-18277, CVE-2021-40346, CVE-2023-25725,
CVE-2023-40225, CVE-2023-45539) и из RFC 9112 (остальные категории).

Строки str кодируются в latin-1; если в строке есть символы > U+00FF, вся строка кодируется в UTF-8.
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "corpus")
CRLF = b"\r\n"
HOST = "Host: t.test"
BODY_HELLO = b"hello"
CHUNKED_HELLO = b"5\r\nhello\r\n0\r\n\r\n"
SMUGGLED = b"GET /smuggled HTTP/1.1\r\nHost: t.test\r\n\r\n"


def enc(s):
    if isinstance(s, bytes):
        return s
    if all(ord(c) < 256 for c in s):
        return s.encode("latin-1")
    return s.encode("utf-8")


def msg(line, headers=(HOST,), body=b"", eol=CRLF):
    """Запрос: request-line, заголовки, пустая строка, тело. Всё сырое, без проверок."""
    out = enc(line) + eol
    for h in headers:
        out += enc(h) + eol
    return out + eol + body


def head_of_size(total):
    """Голова (включая CRLFCRLF) ровно total байт, без тела."""
    base = b"GET / HTTP/1.1\r\nHost: t.test\r\nX-Pad: "
    tail = b"\r\n\r\n"
    k = total - len(base) - len(tail)
    assert k >= 0, total
    return base + b"a" * k + tail


CASES = []  # (category, name, bytes, note)


def add(cat, name, data, note=""):
    CASES.append((cat, name, data, note))


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:48] or "x"


# ---------------------------------------------------------------- baseline
def gen_baseline():
    c = "baseline"
    add(c, "get-valid", msg("GET / HTTP/1.1"), "валидный GET")
    add(c, "post-cl-valid", msg("POST / HTTP/1.1", [HOST, "Content-Length: 5"], BODY_HELLO))
    add(c, "post-chunked-valid", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], CHUNKED_HELLO))
    add(c, "head-valid", msg("HEAD / HTTP/1.1"))
    add(c, "options-star-valid", msg("OPTIONS * HTTP/1.1"))
    add(c, "two-pipelined-valid", msg("GET /a HTTP/1.1") + msg("GET /b HTTP/1.1"), "два валидных запроса подряд")
    add(c, "get-cl0", msg("GET / HTTP/1.1", [HOST, "Content-Length: 0"]))
    add(c, "http10-get-no-host", msg("GET / HTTP/1.0", []), "HTTP/1.0 без Host")
    add(c, "http10-get-host", msg("GET / HTTP/1.0"))


# ---------------------------------------------------------------- smuggling classes
def gen_smuggling():
    c = "smuggle"
    sm = SMUGGLED
    hexline = ("%x\r\n" % len(sm)).encode()
    add(c, "cl-te-classic", msg("POST / HTTP/1.1", [HOST, "Content-Length: 6", "Transfer-Encoding: chunked"], b"0\r\n\r\nG"),
        "классический CL.TE (CVE-класс CL.TE)")
    add(c, "te-cl-classic", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked", "Content-Length: 4"],
                                hexline + sm + b"\r\n0\r\n\r\n"), "TE.CL: CL покрывает только хекс-строку")
    add(c, "cl-te-order-te-first", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked", "Content-Length: 5"],
                                       b"0\r\n\r\n" + sm), "TE раньше CL")
    add(c, "cl-zero-te-zero-chunk-smuggled", msg("POST / HTTP/1.1", [HOST, "Content-Length: 5", "Transfer-Encoding: chunked"],
                                                 b"0\r\n\r\n" + sm), "CL покрывает нулевой chunk, хвост — второй запрос")
    add(c, "te-identity-cl", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: identity", "Content-Length: 5"], BODY_HELLO))
    add(c, "te-chunked-cl-mismatch", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked", "Content-Length: 5"], CHUNKED_HELLO))
    add(c, "cl-te-dup-te", msg("POST / HTTP/1.1", [HOST, "Content-Length: 5", "Transfer-Encoding: chunked", "Transfer-Encoding: chunked"], CHUNKED_HELLO))
    add(c, "get-with-te-and-cl", msg("GET / HTTP/1.1", [HOST, "Transfer-Encoding: chunked", "Content-Length: 5"], CHUNKED_HELLO))
    add(c, "te-chunked-no-cl-smuggled-after-zero", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], b"0\r\n\r\n" + sm),
        "хвост после последнего chunk")
    add(c, "te-chunk-data-contains-request", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"],
                                                  ("%x\r\n" % len(sm)).encode() + sm + b"\r\n0\r\n\r\n"), "запрос внутри chunk-данных (валидно)")
    add(c, "te-chunk-lying-size", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], b"4\r\nhello\r\n0\r\n\r\n" + sm),
        "размер chunk меньше данных, хвост — второй запрос")
    add(c, "cl-te-lf-chunk-terminator", msg("POST / HTTP/1.1", [HOST, "Content-Length: 0", "Transfer-Encoding: chunked"],
                                            b"5\nhello\n0\n\n"), "chunk-терминаторы LF вместо CRLF, CL 0")
    add(c, "cl5-with-chunked-body-and-smuggled", msg("POST / HTTP/1.1", [HOST, "Content-Length: 5", "Transfer-Encoding: chunked"],
                                                     CHUNKED_HELLO + sm), "CL.TE с хвостом")
    add(c, "te-cl-trailing-ws-chunked", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked ", "Content-Length: 5"],
                                            BODY_HELLO), "TE с пробелом в конце + CL")
    add(c, "te-chunked-then-cl-in-trailer", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"],
                                                b"5\r\nhello\r\n0\r\nContent-Length: 40\r\n\r\n" + sm), "CL как trailer, за ним запрос")


# ---------------------------------------------------------------- Transfer-Encoding values
TE_VALUES = [
    "chunked", "CHUNKED", "Chunked", "chunked ", " chunked", "\tchunked", "chunked\t", "chunked,", ",chunked",
    "chunked, chunked", "chunked,chunked", "gzip, chunked", "gzip,chunked", "chunked, gzip", "identity",
    "identity, chunked", "chunked, identity", "foobar", "xchunked", "chunkedx", "x-chunked", "\x0bchunked",
    "chunked\x0b", "\x0cchunked", "chunked\x00", "\"chunked\"", "chunked;q=1", "chunked ;", "", " ", ",",
    "compress", "gzip", "deflate, chunked", "chunked, deflate", "chunked\x7f", "ch\x00unked", "chun ked",
    "chunked\xa0", "chunked\xff", "identity;q=0, chunked", "chunked,\tchunked",
]


def gen_te_values():
    for i, v in enumerate(TE_VALUES):
        add("te-value", "te-value-%02d-%s" % (i, slug(repr(v))),
            msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: " + v], CHUNKED_HELLO), "Transfer-Encoding: %r" % v)


def gen_te_names_and_dups():
    names = ["transfer-encoding", "TRANSFER-ENCODING", "Transfer-encoding", "Transfer-Encoding:chunked",
             "Transfer-Encoding :chunked", "Transfer-Encoding:\tchunked", "Transfer-Encoding\t: chunked",
             "Transfer-Encoding\x00: chunked", "Transfer-Encoding\x0b: chunked"]
    for i, n in enumerate(names):
        # Имена с ":" уже содержат разделитель и значение; остальные дополняем значением.
        hdr = n if n.endswith("chunked") else n + ": chunked"
        add("te-name", "te-name-%02d-%s" % (i, slug(n)), msg("POST / HTTP/1.1", [HOST, hdr], CHUNKED_HELLO), "имя/разделитель: %r" % n)
    dups = [("chunked", "identity"), ("identity", "chunked"), ("chunked", "chunked"), ("gzip", "chunked"), ("chunked", "gzip")]
    for i, (a, b) in enumerate(dups):
        add("te-dup", "te-dup-%d-%s-%s" % (i, slug(a), slug(b)),
            msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: " + a, "Transfer-Encoding: " + b], CHUNKED_HELLO), "два заголовка TE")
    add("te-dup", "te-obs-fold-cont-chunked", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding:", " chunked"], CHUNKED_HELLO), "obs-fold TE")
    add("te-dup", "te-obs-fold-identity-then-chunked", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: identity", " chunked"], CHUNKED_HELLO), "obs-fold TE")
    add("te-dup", "te-obs-fold-tab", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: gzip", "\tchunked"], CHUNKED_HELLO), "obs-fold TE табом")
    add("te-dup", "te-empty-header", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding:"], CHUNKED_HELLO), "пустой TE")
    add("te-dup", "te-on-get-chunked", msg("GET / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], CHUNKED_HELLO), "TE на GET")
    add("te-dup", "te-http10-chunked", msg("POST / HTTP/1.0", [HOST, "Transfer-Encoding: chunked"], CHUNKED_HELLO), "TE в HTTP/1.0")
    add("te-dup", "te-http10-chunked-cl", msg("POST / HTTP/1.0", [HOST, "Transfer-Encoding: chunked", "Content-Length: 5"], CHUNKED_HELLO), "TE+CL в HTTP/1.0")
    add("te-dup", "te-header-TE-request-field", msg("POST / HTTP/1.1", [HOST, "TE: trailers", "Transfer-Encoding: chunked"], CHUNKED_HELLO),
        "TE (request field) рядом с Transfer-Encoding")


# ---------------------------------------------------------------- Content-Length
CL_VALUES = [
    "5", "05", "5 ", " 5", "\t5", "5\t", "+5", "-5", "5.0", "0x5", "5e0", "5 5", "5, 5", "5,5", "5, 6", "6, 5",
    "5,", ",5", "5,,5", "5, 5, 5", "5 , 5", "0", "", " ", "5;", "5\x00", "5\x0b", "\"5\"", "5 ;", "99999999999999999999",
    "18446744073709551616", "2", "6", "５", "٥", "1_0", "5\x7f",
]


def gen_cl():
    for i, v in enumerate(CL_VALUES):
        add("cl-value", "cl-value-%02d-%s" % (i, slug(repr(v))),
            msg("POST / HTTP/1.1", [HOST, "Content-Length: " + v], BODY_HELLO), "Content-Length: %r" % v)
    dups = [("5", "5"), ("5", "6"), ("6", "5"), ("5", "05"), ("", "5"), ("5", ""), ("5", " 5"), ("5", "5 ,5"), ("0", "5")]
    for i, (a, b) in enumerate(dups):
        add("cl-dup", "cl-dup-%d-%s-%s" % (i, slug(a or "empty"), slug(b or "empty")),
            msg("POST / HTTP/1.1", [HOST, "Content-Length: " + a, "Content-Length: " + b], BODY_HELLO), "два заголовка CL")
    names = ["content-length", "CONTENT-LENGTH", "Content-length", "Content-Length :5", "Content-Length:5",
             "Content-Length:\t5", "Content-Length\t: 5", "Content-Length\x00: 5", "Content-Length\x0b: 5"]
    for i, n in enumerate(names):
        hdr = n if ("5" in n and ":" in n and n.endswith("5")) else n + ": 5"
        add("cl-name", "cl-name-%02d-%s" % (i, slug(n)), msg("POST / HTTP/1.1", [HOST, hdr], BODY_HELLO), "имя/разделитель CL %r" % n)
    add("cl-name", "cl-obs-fold-next-line", msg("POST / HTTP/1.1", [HOST, "Content-Length:", " 5"], BODY_HELLO), "CL, значение на следующей строке")
    add("cl-name", "cl-obs-fold-append", msg("POST / HTTP/1.1", [HOST, "Content-Length: 5", " 6"], BODY_HELLO), "CL, продолжение с пробелом")
    add("cl-name", "cl-obs-fold-tab", msg("POST / HTTP/1.1", [HOST, "Content-Length: 5", "\t6"], BODY_HELLO), "CL, продолжение с табом")
    add("cl-name", "cl-leading-space-first-header", msg("POST / HTTP/1.1", [" Host: t.test", "Content-Length: 5"], BODY_HELLO), "первая строка заголовков с SP")
    add("cl-name", "cl-on-get-body", msg("GET / HTTP/1.1", [HOST, "Content-Length: 5"], BODY_HELLO), "GET с телом")
    add("cl-name", "cl-on-get-body-smuggled", msg("GET / HTTP/1.1", [HOST, "Content-Length: %d" % len(SMUGGLED)], SMUGGLED), "GET с телом-запросом")
    add("cl-name", "cl-huge-body-declared", msg("POST / HTTP/1.1", [HOST, "Content-Length: 1000000"], BODY_HELLO), "CL больше данных, EOF")


# ---------------------------------------------------------------- versions and framing on versions
VERSIONS = ["HTTP/1.0", "HTTP/1.1", "HTTP/1.2", "HTTP/2.0", "HTTP/3.0", "HTTP/1", "HTTP/1.10", "HTTP/0.9",
            "HTTP/01.1", "HTTP/1.+", "HTTP/1.1x", "HTTP/ 1.1", "http/1.1", "HTTP/1.1 ", "HTTP/1.", "HTTP/9.9",
            "HTTP/1.00", "HTTP/1.0.1", "H", ""]


def gen_versions():
    for i, v in enumerate(VERSIONS):
        add("version", "version-te-%02d-%s" % (i, slug(v)), msg("POST / " + v, [HOST, "Transfer-Encoding: chunked"], CHUNKED_HELLO),
            "версия %r с TE" % v)
        add("version", "version-cl-%02d-%s" % (i, slug(v)), msg("POST / " + v, [HOST, "Content-Length: 5"], BODY_HELLO),
            "версия %r с CL" % v)


# ---------------------------------------------------------------- chunked body
CHUNK_SIZES = [
    "5", "05", "00005", "0005", "5 ", " 5", "\t5", "5\t", "+5", "-5", "0x5", "0X5", "5g", "5x", "A", "a", "a ",
    "FFFFFFFFFFFFFFFF", "10000000000000000", "FFFFFFFFFFFFFFFE", "fffffffffffffff", "0000000000000000000005",
    "", ";ext", "5;ext", "5 ;ext", "5;", "5;;", "5;a=\"b;c\"", "5;a=b\x00", "5;a=\"x\r\ny\"", "5\x0b",
]


def gen_chunk_sizes():
    for i, s in enumerate(CHUNK_SIZES):
        body = enc(s) + b"\r\nhello\r\n0\r\n\r\n"
        add("chunk-size", "chunk-size-%02d-%s" % (i, slug(repr(s))), msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], body),
            "размер chunk %r" % s)
    bodies = [
        ("bare-lf-after-size", b"5\nhello\r\n0\r\n\r\n", "LF после размера"),
        ("bare-cr-after-size", b"5\rhello\r\n0\r\n\r\n", "CR без LF после размера"),
        ("bare-lf-after-data", b"5\r\nhello\n0\r\n\r\n", "LF после данных"),
        ("bare-lf-final", b"5\r\nhello\r\n0\n\n", "LF в финальном chunk"),
        ("data-longer-than-size", b"5\r\nhelloXX\r\n0\r\n\r\n", "данных больше размера"),
        ("data-shorter-than-size", b"5\r\nhel\r\n0\r\n\r\n", "данных меньше размера"),
        ("no-crlf-after-data", b"5\r\nhello0\r\n\r\n", "нет CRLF после данных"),
        ("data-no-crlf-then-smuggled", b"5\r\nhello" + SMUGGLED, "данные без CRLF, хвост — запрос"),
        ("size-with-space-before-semicolon", b"5 ;a=b\r\nhello\r\n0\r\n\r\n", "пробел перед ;"),
        ("size-ext-quoted-crlf", b"5;a=\"x\r\n\"\r\nhello\r\n0\r\n\r\n", "CRLF внутри кавычек расширения"),
        ("size-ext-4096", b"5;" + b"a" * 4090 + b"\r\nhello\r\n0\r\n\r\n", "расширение ~4 КБ"),
        ("size-ext-4100", b"5;" + b"a" * 4100 + b"\r\nhello\r\n0\r\n\r\n", "расширение 4100 байт"),
        ("size-ext-bare-cr", b"5;a=b\rc\r\nhello\r\n0\r\n\r\n", "CR внутри расширения"),
        ("size-ext-many-semicolons", b"5" + b";x" * 500 + b"\r\nhello\r\n0\r\n\r\n", "много расширений"),
        ("many-small-chunks", b"".join(b"1\r\na\r\n" for _ in range(200)) + b"0\r\n\r\n", "200 chunk по 1 байту"),
        ("zero-chunk-ext", b"5\r\nhello\r\n0;x=y\r\n\r\n", "нулевой chunk с расширением"),
        ("zero-chunk-trailing-space", b"5\r\nhello\r\n0 \r\n\r\n", "нулевой chunk с пробелом"),
        ("zero-chunk-no-final-crlf", b"5\r\nhello\r\n0\r\n", "нет пустой строки после 0"),
        ("eof-in-chunk-data", b"5\r\nhel", "обрыв в данных chunk"),
        ("eof-after-size", b"5", "обрыв после размера"),
        ("chunk-then-zero-then-pipelined", b"5\r\nhello\r\n0\r\n\r\n" + SMUGGLED, "валидный chunked + второй запрос"),
        ("zero-then-pipelined", b"0\r\n\r\n" + SMUGGLED, "пустой chunked + второй запрос"),
        ("chunk-with-huge-size-claim", b"FFFFFFF\r\nhello\r\n0\r\n\r\n", "заявлен большой размер (7 hex)"),
        ("zero-size-data-after", b"0\r\n\r\nhello", "данные после финального chunk"),
    ]
    for name, body, note in bodies:
        add("chunk-body", "chunk-" + name, msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], body), note)
    trailers = [
        ("trailer-x", b"0\r\nX-A: 1\r\n\r\n"),
        ("trailer-cl", b"0\r\nContent-Length: 5\r\n\r\n"),
        ("trailer-te", b"0\r\nTransfer-Encoding: chunked\r\n\r\n"),
        ("trailer-host", b"0\r\nHost: evil.test\r\n\r\n"),
        ("trailer-obs-fold", b"0\r\nX-Fold: 1\r\n 2\r\n\r\n"),
        ("trailer-bare-lf", b"0\r\nX-A: 1\n\n"),
        ("trailer-no-colon", b"0\r\nno-colon\r\n\r\n"),
        ("trailer-empty-name", b"0\r\n:x\r\n\r\n"),
        ("trailer-extra-crlf", b"0\r\n\r\n\r\n"),
        ("trailer-declared", b"0\r\nTrailer: X-A\r\nX-A: 1\r\n\r\n"),
        ("trailer-then-smuggled", b"0\r\nX-A: 1\r\n\r\n" + SMUGGLED),
        ("trailer-with-ws-before-colon", b"0\r\nX-A : 1\r\n\r\n"),
    ]
    for name, body in trailers:
        add("chunk-trailer", "chunk-" + name, msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], body), "трейлер")


# ---------------------------------------------------------------- line endings, obs-fold, bare CR/LF, request line
def gen_line_endings():
    raw = [
        ("bare-lf-request-line", b"POST / HTTP/1.1\nHost: t.test\r\nContent-Length: 5\r\n\r\nhello"),
        ("bare-lf-after-host", b"POST / HTTP/1.1\r\nHost: t.test\nContent-Length: 5\r\n\r\nhello"),
        ("bare-lf-after-cl", b"POST / HTTP/1.1\r\nHost: t.test\r\nContent-Length: 5\n\r\nhello"),
        ("bare-lf-end-of-head", b"POST / HTTP/1.1\r\nHost: t.test\r\nContent-Length: 5\r\n\nhello"),
        ("lf-only-everywhere", b"POST / HTTP/1.1\nHost: t.test\nContent-Length: 5\n\nhello"),
        ("bare-cr-in-value", b"POST / HTTP/1.1\r\nHost: t.test\r\nX-A: a\rb\r\nContent-Length: 5\r\n\r\nhello"),
        ("bare-cr-as-line-end", b"GET / HTTP/1.1\rHost: t.test\r\n\r\n"),
        ("bare-cr-before-headers", b"GET / HTTP/1.1\r\rHost: t.test\r\n\r\n"),
        ("leading-crlf", b"\r\nGET / HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("two-leading-crlf", b"\r\n\r\nGET / HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("leading-lf", b"\nGET / HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("leading-space-method", b" GET / HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("double-space-after-method", b"GET  / HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("tab-separators", b"GET\t/\tHTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("trailing-space-after-version", b"GET / HTTP/1.1 \r\nHost: t.test\r\n\r\n"),
        ("obs-fold-host-next-line", b"GET / HTTP/1.1\r\nHost:\r\n t.test\r\n\r\n"),
        ("obs-fold-tab-value", b"GET / HTTP/1.1\r\nHost: t.test\r\nX-A: a\r\n\tb\r\n\r\n"),
        ("obs-fold-sp-first-line", b"GET / HTTP/1.1\r\n Host: t.test\r\n\r\n"),
        ("obs-fold-continuation-of-te", b"POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: identity\r\n chunked\r\n\r\n" + CHUNKED_HELLO),
        ("header-without-colon", b"GET / HTTP/1.1\r\nHost t.test\r\n\r\n"),
        ("header-empty-name", b"GET / HTTP/1.1\r\nHost: t.test\r\n: x\r\n\r\n"),
        ("header-ws-before-colon-host", b"GET / HTTP/1.1\r\nHost : t.test\r\n\r\n"),
        ("header-tab-before-colon-host", b"GET / HTTP/1.1\r\nHost\t: t.test\r\n\r\n"),
        ("header-nul-in-name", b"GET / HTTP/1.1\r\nHo\x00st: t.test\r\n\r\n"),
        ("empty-line-in-head-then-headers", b"GET / HTTP/1.1\r\nHost: t.test\r\n\r\nX-A: b\r\n\r\n"),
        ("request-line-no-version", b"GET /\r\nHost: t.test\r\n\r\n"),
        ("request-line-extra-token", b"GET / HTTP/1.1 extra\r\nHost: t.test\r\n\r\n"),
        ("request-line-empty-method", b" / HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("headers-only-no-request-line", b"Host: t.test\r\n\r\n"),
        ("nul-in-request-line", b"GET /\x00 HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("no-space-method-target", b"GET/ HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("no-space-target-version", b"GET /HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("no-space-at-all", b"GET/HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        ("cr-only-line-endings-with-body", b"POST / HTTP/1.1\rHost: t.test\rContent-Length: 5\r\r\nhello"),
        ("bare-lf-chunk-with-obs-fold", b"POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\nX-A: 1\n 2\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
    ]
    for name, data in raw:
        add("line-ending", name, data, "сырые окончания строк / обрамление")


HEADER_NAMES = [
    "X_Under", "X Space", "X\x7f", "X\x80", "Content-Length\x00", "Content-Length\x7f", "Content-Length(x)",
    "Content-Length@", "Content-Length/", "Content-Length\"", "Ｃontent-Length", "сontent-Length",
    "Transfer-Encoding\x0b", "Transfer-Encoding\x00", "T-E", "\x00X", "X\x00", "X[1]", "X=", "X;", "X,", "X{",
    "Content-Length\x0c", "Content-Length\t",
]


def gen_header_names():
    for i, n in enumerate(HEADER_NAMES):
        add("header-name", "header-name-%02d-%s" % (i, slug(repr(n))),
            msg("POST / HTTP/1.1", [HOST, n + ": 5"], BODY_HELLO), "имя заголовка %r" % n)


HEADER_VALUES = [
    ("val-del-in-host", "Host: t\x7f.test"), ("val-0x80-in-host", "Host: t\x80.test"), ("val-nul-in-host", "Host: t.test\x00"),
    ("val-nul-user-agent", "User-Agent: a\x00b"), ("val-vt", "X-A: \x0b"), ("val-us", "X-A: \x1f"),
    ("val-del", "X-A: \x7f"), ("val-ff", "X-A: \xff"), ("val-empty", "X-A:"), ("val-spaces", "X-A:    "),
    ("val-internal-space", "X-A: a b"), ("val-cr-only", "X-A: a\rb"), ("val-long-16000", "X-A: " + "b" * 16000),
    ("val-head-injection", "X-A: a\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t.test"),
    ("val-nul-in-cl", "Content-Length: 5\x00"),
]


def gen_header_values():
    for i, (name, hdr) in enumerate(HEADER_VALUES):
        add("header-value", "%02d-%s" % (i, name), msg("GET / HTTP/1.1", [HOST, hdr]), hdr[:40])


# ---------------------------------------------------------------- Host
HOST_LINES = [
    ("no-host", None), ("host-empty", "Host:"), ("host-empty-sp", "Host: "), ("host-dup-same", "Host: t.test"),
    ("host-dup-diff", "Host: evil.test"), ("host-port-80", "Host: t.test:80"), ("host-empty-port", "Host: t.test:"),
    ("host-port-0", "Host: t.test:0"), ("host-port-65535", "Host: t.test:65535"), ("host-port-65536", "Host: t.test:65536"),
    ("host-port-99999", "Host: t.test:99999"), ("host-port-abc", "Host: t.test:abc"), ("host-port-neg", "Host: t.test:-1"),
    ("host-userinfo", "Host: u@t.test"), ("host-userinfo-pw", "Host: u:p@t.test"), ("host-at-evil", "Host: t.test@evil.test"),
    ("host-hash", "Host: t.test#x"), ("host-slash", "Host: t.test/x"), ("host-question", "Host: t.test?x"),
    ("host-backslash", "Host: t.test\\"), ("host-tab-trailing", "Host: t.test\t"), ("host-sp-trailing", "Host: t.test "),
    ("host-pct-encoded", "Host: t%2etest"), ("host-pct-first", "Host: %74.test"), ("host-upper", "Host: T.TEST"),
    ("host-trailing-dot", "Host: t.test."), ("host-ipv6", "Host: [::1]"), ("host-ipv6-port", "Host: [::1]:80"),
    ("host-ipv6-unclosed", "Host: [::1"), ("host-bracket-name", "Host: [t.test]"),
    ("host-ipv4-mapped", "Host: [::ffff:127.0.0.1]:8080"), ("host-comma", "Host: t.test, evil.test"),
    ("host-space-list", "Host: t.test evil.test"), ("host-ipv4", "Host: 127.0.0.1"), ("host-ipv4-hex", "Host: 0x7f.1"),
    ("host-ipv4-int", "Host: 2130706433"), ("host-nul", "Host: t.test\x00"), ("host-del", "Host: t.test\x7f"),
    ("host-utf8", "Host: é.test"), ("host-double-dot", "Host: a..test"), ("host-leading-dash", "Host: -t.test"),
    ("host-underscore", "Host: t_test.test"), ("host-double-port", "Host: t.test:80:80"), ("host-no-space", "Host:t.test"),
    ("host-lowercase-name-dup", "host: evil.test"),
]


def gen_host():
    for i, (name, line) in enumerate(HOST_LINES):
        hdrs = [] if line is None else [line]
        if name == "host-dup-same":
            hdrs = [HOST, HOST]
        if name == "host-dup-diff":
            hdrs = [HOST, "Host: evil.test"]
        if name == "host-lowercase-name-dup":
            hdrs = [HOST, line]
        add("host", "host-%02d-%s" % (i, name), msg("GET / HTTP/1.1", hdrs), "Host: %r" % (line,))
    add("host", "host-obs-fold", msg("GET / HTTP/1.1", ["Host: t.test", " evil.test"]), "obs-fold в Host")


ABS_FORMS = [
    ("abs-match", "GET http://t.test/ HTTP/1.1", [HOST]),
    ("abs-evil-host-header-t", "GET http://evil.test/ HTTP/1.1", [HOST]),
    ("abs-t-host-header-evil", "GET http://t.test/ HTTP/1.1", ["Host: evil.test"]),
    ("abs-no-host-header", "GET http://t.test/ HTTP/1.1", []),
    ("abs-userinfo", "GET http://u@t.test/ HTTP/1.1", [HOST]),
    ("abs-userinfo-evil", "GET http://t.test@evil.test/ HTTP/1.1", [HOST]),
    ("abs-port-80", "GET http://t.test:80/ HTTP/1.1", [HOST]),
    ("abs-port-vs-host-port", "GET http://t.test:80/ HTTP/1.1", ["Host: t.test:8080"]),
    ("abs-https", "GET https://t.test/ HTTP/1.1", [HOST]),
    ("abs-ipv6", "GET http://[::1]/ HTTP/1.1", [HOST]),
    ("abs-empty-authority", "GET http:///path HTTP/1.1", [HOST]),
    ("network-path", "GET //t.test/ HTTP/1.1", [HOST]),
    ("abs-no-path", "GET http://t.test HTTP/1.1", [HOST]),
    ("abs-fragment", "GET http://t.test#frag/ HTTP/1.1", [HOST]),
    ("abs-tab-in-authority", "GET http://t.test\t/ HTTP/1.1", [HOST]),
    ("abs-space-in-path", "GET http://t.test/a b HTTP/1.1", [HOST]),
]


def gen_absolute_form():
    for i, (name, line, hdrs) in enumerate(ABS_FORMS):
        add("absolute-form", "abs-%02d-%s" % (i, name), msg(line, hdrs), "absolute-form / authority")


TARGETS = [
    "*", "/", "/a", "/a#frag", "/a#.png", "/index.html#.png", "/a?b#c", "/a b", "/a\x01b", "/a\x7fb", "/a\x00b",
    "/a\tb", "/a\x0bb", "/a\xffb", "/%2e%2e/b", "/%2E%2E/b", "/..%2fb", "/..%5cb", "/a/../b", "/a/./b", "/a//b",
    "/./", "/a/..", "/../x", "/..;/x", "/a;x/../b", "/%2e%2e%2fb", "/%252e%252e/b", "/%c0%ae%c0%ae/b",
    "/..\\..\\b", "/a\\b", "/a%5cb", "/a%2fb", "/a%00b", "/a%0d%0ab", "/a%0d%0aHost:%20x", "/?x=%0d%0a", "/a\x7f",
    "//", "///", "/?", "/#", "a/b", "@t.test/", "?x=1", "/%", "/%zz", "/%2", "/a%", "/é", "/a\"b", "/a<b>",
    "/a{b}", "/a|b", "/a^b", "/a`b", "/a'b", "/%u002e%u002e/", "/a+b", "/.git/config", "/*", "http:/t.test/",
    "/" + "a" * 8000, "/" + "a" * 16380, "/" + "a" * 70000,
]


def gen_targets():
    for i, t in enumerate(TARGETS):
        add("target", "target-%02d-%s" % (i, slug(repr(t)[:30])), msg("GET " + t + " HTTP/1.1"), "request-target %r" % t[:60])
    connects = ["CONNECT t.test:443 HTTP/1.1", "CONNECT t.test HTTP/1.1", "CONNECT /x HTTP/1.1",
                "CONNECT http://t.test:80/ HTTP/1.1", "CONNECT [::1]:443 HTTP/1.1", "CONNECT *"]
    for i, line in enumerate(connects):
        add("target", "connect-%02d" % i, msg(line, [HOST]), "CONNECT-форма")
    add("target", "connect-then-pipelined", msg("CONNECT t.test:443 HTTP/1.1", [HOST]) + SMUGGLED, "CONNECT + второй запрос")


METHODS = [
    "get", "Get", "POST", "FOO", "G3T", "GET\x00", "GE T", "GET/", "PUT", "put", "PATCH", "M-SEARCH", "BREW", "_GET",
    "GET\t", "A" * 300, "\x00GET", "BOGUS-METHOD-WITH-DASH",
]


def gen_methods():
    for i, m in enumerate(METHODS):
        add("method", "method-%02d-%s" % (i, slug(repr(m)[:24])), msg(m + " / HTTP/1.1"), "метод %r" % m[:40])
    add("method", "method-empty", msg(" / HTTP/1.1"), "пустой метод")
    add("method", "method-trace-cl-body", msg("TRACE / HTTP/1.1", [HOST, "Content-Length: 5"], BODY_HELLO), "TRACE с телом")
    add("method", "method-options-cl-body", msg("OPTIONS / HTTP/1.1", [HOST, "Content-Length: 5"], BODY_HELLO), "OPTIONS с телом")
    add("method", "method-head-cl-body", msg("HEAD / HTTP/1.1", [HOST, "Content-Length: 5"], BODY_HELLO), "HEAD с телом")
    add("method", "method-delete-te", msg("DELETE / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], CHUNKED_HELLO), "DELETE с TE")
    add("method", "method-post-no-framing", msg("POST / HTTP/1.1", [HOST]) + SMUGGLED, "POST без CL/TE, хвост")
    add("method", "method-connect-te", msg("CONNECT t.test:443 HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], CHUNKED_HELLO), "CONNECT с TE")
    add("method", "method-h2-preface", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "HTTP/2 preface по TCP")
    add("method", "method-pri-http11", b"PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n", "PRI с HTTP/1.1")
    add("method", "method-pri-no-version", b"PRI * \r\n\r\nSM\r\n\r\n", "PRI без версии")


def gen_expect():
    add("expect", "expect-100-no-body", msg("GET / HTTP/1.1", [HOST, "Expect: 100-continue"]), "Expect на GET")
    add("expect", "expect-100-cl-body", msg("POST / HTTP/1.1", [HOST, "Expect: 100-continue", "Content-Length: 5"], BODY_HELLO), "Expect + CL")
    add("expect", "expect-100-cl-no-body", msg("POST / HTTP/1.1", [HOST, "Expect: 100-continue", "Content-Length: 5"]), "Expect, тело не пришло")
    add("expect", "expect-bogus", msg("POST / HTTP/1.1", [HOST, "Expect: foo", "Content-Length: 5"], BODY_HELLO), "неизвестный Expect")
    add("expect", "expect-te", msg("POST / HTTP/1.1", [HOST, "Expect: 100-continue", "Transfer-Encoding: chunked"], CHUNKED_HELLO), "Expect + TE")
    add("expect", "expect-dup", msg("POST / HTTP/1.1", [HOST, "Expect: 100-continue", "Expect: foo", "Content-Length: 5"], BODY_HELLO), "два Expect")
    add("expect", "expect-then-pipelined", msg("POST / HTTP/1.1", [HOST, "Expect: 100-continue", "Content-Length: 0"]) + SMUGGLED, "Expect, CL 0, второй запрос")
    add("expect", "expect-list-with-cl", msg("POST / HTTP/1.1", [HOST, "Expect: 100-continue, foo", "Content-Length: 5"], BODY_HELLO), "список в Expect")


CONN_CASES = [
    ("conn-content-length", [HOST, "Connection: Content-Length", "Content-Length: 5"], BODY_HELLO),
    ("conn-transfer-encoding", [HOST, "Connection: Transfer-Encoding", "Transfer-Encoding: chunked"], CHUNKED_HELLO),
    ("conn-host", [HOST, "Connection: Host"], None),
    ("conn-x-foo", [HOST, "Connection: X-Foo", "X-Foo: a"], None),
    ("conn-close-te", [HOST, "Connection: close, Transfer-Encoding", "Transfer-Encoding: chunked"], CHUNKED_HELLO + SMUGGLED),
    ("conn-keepalive-cl", [HOST, "Connection: keep-alive, Content-Length", "Content-Length: 5"], BODY_HELLO),
    ("conn-te-token", [HOST, "Connection: te", "Transfer-Encoding: chunked"], CHUNKED_HELLO),
    ("conn-empty-tokens", [HOST, "Connection: , ,close"], None),
    ("conn-quoted-close", [HOST, "Connection: \"close\""], None),
    ("conn-upgrade-no-upgrade", [HOST, "Connection: Upgrade"], None),
    ("conn-upgrade-h2c", [HOST, "Connection: upgrade", "Upgrade: h2c"], None),
    ("conn-close-pipelined", [HOST, "Connection: close"], SMUGGLED),
    ("conn-proxy-authorization", [HOST, "Connection: Proxy-Authorization", "Proxy-Authorization: x"], None),
    ("conn-x-forwarded-for", [HOST, "Connection: X-Forwarded-For", "X-Forwarded-For: 1.2.3.4"], None),
    ("conn-authorization", [HOST, "Connection: Authorization", "Authorization: Basic eDp5"], None),
    ("conn-close-nospace", [HOST, "Connection:close"], None),
    ("conn-dup-headers", [HOST, "Connection: close", "Connection: keep-alive"], SMUGGLED),
    ("conn-te-lowercase", [HOST, "Connection: transfer-encoding", "Transfer-Encoding: chunked"], CHUNKED_HELLO),
]


def gen_connection_tokens():
    for name, hdrs, body in CONN_CASES:
        if body is None:
            data = msg("GET / HTTP/1.1", hdrs)
        else:
            method = "POST / HTTP/1.1"
            data = msg(method, hdrs, body)
        add("connection", name, data, "Connection со списком hop-by-hop")


def gen_upgrade():
    add("upgrade", "upgrade-h2c-no-connection", msg("GET / HTTP/1.1", [HOST, "Upgrade: h2c"]), "Upgrade без Connection")
    add("upgrade", "upgrade-h2c-settings", msg("GET / HTTP/1.1", [HOST, "Connection: Upgrade, HTTP2-Settings", "Upgrade: h2c",
                                                           "HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA"]), "h2c с HTTP2-Settings")
    add("upgrade", "upgrade-ws-body", msg("POST / HTTP/1.1", [HOST, "Connection: Upgrade", "Upgrade: websocket", "Content-Length: 5"], BODY_HELLO),
        "websocket upgrade с телом")
    add("upgrade", "upgrade-ws-pipelined", msg("GET / HTTP/1.1", [HOST, "Connection: Upgrade", "Upgrade: websocket"]) + SMUGGLED,
        "upgrade + второй запрос")
    add("upgrade", "upgrade-weird-token", msg("GET / HTTP/1.1", [HOST, "Connection: Upgrade", "Upgrade: foo/1"]), "неизвестный протокол")
    add("upgrade", "upgrade-list", msg("GET / HTTP/1.1", [HOST, "Connection: Upgrade", "Upgrade: h2c, websocket"]), "список Upgrade")
    add("upgrade", "upgrade-empty", msg("GET / HTTP/1.1", [HOST, "Connection: Upgrade", "Upgrade:"]), "пустой Upgrade")
    add("upgrade", "upgrade-h2c-post-cl", msg("POST / HTTP/1.1", [HOST, "Connection: upgrade", "Upgrade: h2c", "Content-Length: 5"], BODY_HELLO),
        "h2c upgrade с CL-телом")


def gen_pipelining():
    sm = SMUGGLED
    add("pipeline", "pl-cl5-then-smuggled", msg("POST / HTTP/1.1", [HOST, "Content-Length: 5"], BODY_HELLO) + sm, "валидная пара")
    add("pipeline", "pl-cl-covers-smuggled", msg("POST / HTTP/1.1", [HOST, "Content-Length: %d" % len(sm)], sm), "CL покрывает запрос в теле")
    add("pipeline", "pl-cl5-body-longer", msg("POST / HTTP/1.1", [HOST, "Content-Length: 5"], BODY_HELLO + sm), "CL короче тела")
    add("pipeline", "pl-cl0-then-smuggled", msg("POST / HTTP/1.1", [HOST, "Content-Length: 0"], sm), "CL 0, хвост")
    add("pipeline", "pl-cl4-body-hello", msg("POST / HTTP/1.1", [HOST, "Content-Length: 4"], BODY_HELLO + sm), "CL 4 при hello+хвост")
    add("pipeline", "pl-te-zero-then-smuggled", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], b"0\r\n\r\n" + sm), "TE, хвост")
    add("pipeline", "pl-te-valid-then-smuggled", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], CHUNKED_HELLO + sm), "TE валидный + хвост")
    add("pipeline", "pl-te-chunk-holds-smuggled", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"],
                                                      ("%x\r\n" % len(sm)).encode() + sm + b"\r\n0\r\n\r\n"), "запрос внутри chunk")
    add("pipeline", "pl-get-cl5-body", msg("GET / HTTP/1.1", [HOST, "Content-Length: 5"], BODY_HELLO), "GET с CL-телом")
    add("pipeline", "pl-get-cl-covers-smuggled", msg("GET / HTTP/1.1", [HOST, "Content-Length: %d" % len(sm)], sm), "GET, тело — запрос")
    add("pipeline", "pl-cl-and-te-second", msg("GET / HTTP/1.1", [HOST]) + msg("POST / HTTP/1.1", [HOST, "Content-Length: 5", "Transfer-Encoding: chunked"], CHUNKED_HELLO),
        "второй запрос с CL и TE")
    add("pipeline", "pl-cl0-then-get-cl3", msg("POST / HTTP/1.1", [HOST, "Content-Length: 0"]) + msg("GET / HTTP/1.1", [HOST, "Content-Length: 3"], b"abc"),
        "CL 0, затем GET с телом")
    add("pipeline", "pl-close-then-second", msg("GET / HTTP/1.1", [HOST, "Connection: close"]) + sm, "после close — второй запрос")
    add("pipeline", "pl-after-100-continue", msg("POST / HTTP/1.1", [HOST, "Expect: 100-continue", "Content-Length: 0"]) + sm, "Expect + второй запрос")
    add("pipeline", "pl-second-obs-fold", msg("GET /a HTTP/1.1") + b"GET /b HTTP/1.1\r\nHost: t.test\r\n X-A: 1\r\n\r\n", "второй с obs-fold")
    add("pipeline", "pl-second-bare-lf", msg("GET /a HTTP/1.1") + b"GET /b HTTP/1.1\nHost: t.test\n\n", "второй с LF")
    add("pipeline", "pl-second-te-cl", msg("GET /a HTTP/1.1") + msg("POST /b HTTP/1.1", [HOST, "Transfer-Encoding: chunked", "Content-Length: 5"], CHUNKED_HELLO),
        "второй TE+CL")
    add("pipeline", "pl-second-bad-version", msg("GET /a HTTP/1.1") + msg("GET /b HTTP/1.2", [HOST]), "второй с HTTP/1.2")
    add("pipeline", "pl-three-last-truncated", msg("GET /a HTTP/1.1") + msg("GET /b HTTP/1.1") + b"GET /x HTTP/1.1\r\nHost: t.test\r\n",
        "третий обрезан")
    add("pipeline", "pl-cl-undercount-second", msg("POST / HTTP/1.1", [HOST, "Content-Length: 10"], BODY_HELLO + b"GET / HTTP/1.1\r\nHost: t.test\r\n\r\n"),
        "CL 10 при hello + второй запрос (в сумме 10 байт тела)")
    add("pipeline", "pl-ten-cl-five-body", msg("POST / HTTP/1.1", [HOST, "Content-Length: 10"], BODY_HELLO), "CL больше тела, EOF")
    add("pipeline", "pl-expect-body-hello", msg("POST / HTTP/1.1", [HOST, "Expect: 100-continue", "Content-Length: 5"], BODY_HELLO + sm), "Expect, хвост в теле")
    add("pipeline", "pl-chunk-lying-then-get", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked"], b"3\r\nhello\r\n0\r\n\r\n" + sm), "chunk 3 при hello")
    add("pipeline", "pl-head-body-hidden", msg("HEAD / HTTP/1.1", [HOST, "Content-Length: %d" % len(sm)], sm), "HEAD, тело-запрос")
    add("pipeline", "pl-te-dup-hidden", msg("POST / HTTP/1.1", [HOST, "Transfer-Encoding: chunked", "Transfer-Encoding: identity"], b"0\r\n\r\n" + sm),
        "два TE, хвост")


def gen_head_size():
    for total in (16383, 16384, 16385, 16390, 20000, 65536):
        add("head-size", "head-%d" % total, head_of_size(total), "голова %d байт" % total)
    many = b"GET / HTTP/1.1\r\nHost: t.test\r\n" + b"".join(b"X-H%d: v\r\n" % i for i in range(300)) + b"\r\n"
    add("head-size", "head-300-headers", many, "300 заголовков")
    big = b"GET / HTTP/1.1\r\nHost: t.test\r\n" + b"".join(b"X-H%d: v\r\n" % i for i in range(1000)) + b"\r\n"
    add("head-size", "head-1000-headers", big, "1000 заголовков")
    for n in (255, 256, 270, 300):
        name = b"X" * (n - 14) + b"Content-Length"
        add("head-size", "name-len-%d-hides-cl" % n,
            msg("POST / HTTP/1.1", [HOST, name.decode() + ": 5"], BODY_HELLO), "имя %d байт, заканчивается на Content-Length (CVE-2021-40346 класс)" % n)
    add("head-size", "value-9000", msg("GET / HTTP/1.1", [HOST, "X-A: " + "b" * 9000]), "значение 9000 байт")
    add("head-size", "line-16384", msg("GET /" + "a" * (16384 - len("GET / HTTP/1.1") - 1 - 2) + " HTTP/1.1", [HOST]), "request-line ~16 КБ")
    add("head-size", "cl-past-limit", head_of_size(16370)[:-4] + b"\r\nContent-Length: 5\r\n\r\nhello", "CL после границы 16 КБ")


def gen_garbage():
    g = [
        ("empty", b"", "пустой ввод"),
        ("crlf-only", b"\r\n", "только CRLF"),
        ("method-only", b"GET", "обрыв на методе"),
        ("request-line-no-crlf-eof", b"GET / HTTP/1.1", "нет CRLF, EOF"),
        ("request-line-eof", b"GET / HTTP/1.1\r\n", "EOF после request-line"),
        ("head-eof-no-blank", b"GET / HTTP/1.1\r\nHost: t.test\r\n", "EOF до пустой строки"),
        ("cl-eof-mid-body", b"POST / HTTP/1.1\r\nHost: t.test\r\nContent-Length: 10\r\n\r\nhello", "EOF в теле"),
        ("te-eof-mid-chunk", b"POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel", "EOF в chunk"),
        ("te-eof-in-size", b"POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5", "EOF в размере chunk"),
        ("tls-clienthello", b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03" + b"x" * 50, "TLS ClientHello на HTTP-порт"),
        ("binary-garbage", b"\x00\x01\x02\xff\xfe\r\n\r\n", "бинарный мусор"),
        ("high-bytes-method", b"\x80\x81\x82 / HTTP/1.1\r\nHost: t.test\r\n\r\n", "не-ASCII метод"),
        ("valid-then-nul", msg("GET / HTTP/1.1") + b"\x00", "валидный + NUL"),
        ("valid-then-g", msg("GET / HTTP/1.1") + b"G", "валидный + байт G"),
        ("valid-then-partial-second", msg("GET / HTTP/1.1") + b"GET / HTTP/1.1\r\n", "валидный + обрыв второго"),
        ("valid-then-extra-crlf", msg("GET / HTTP/1.1") + b"\r\n", "валидный + CRLF"),
        ("valid-then-16k-crlf", msg("GET / HTTP/1.1") + b"\r\n" * 8192, "валидный + 16 КБ CRLF"),
        ("100-crlf-then-get", b"\r\n" * 100 + msg("GET / HTTP/1.1"), "100 пустых строк перед запросом"),
        ("tls-hello-then-get", b"\x16\x03\x01" + msg("GET / HTTP/1.1"), "префикс TLS + HTTP"),
        ("only-spaces", b"   \r\n\r\n", "только пробелы"),
    ]
    for name, data, note in g:
        add("garbage", name, data, note)


def gen_misc_headers():
    add("misc", "dup-host-lowercase", msg("GET / HTTP/1.1", ["host: a", HOST]), "host и Host")
    add("misc", "dup-authorization", msg("GET / HTTP/1.1", [HOST, "Authorization: a", "Authorization: b"]), "два Authorization")
    add("misc", "client-x-forwarded", msg("GET / HTTP/1.1", [HOST, "X-Forwarded-For: 1.2.3.4", "X-Forwarded-Host: evil.test"]), "клиентские X-Forwarded")
    add("misc", "client-via", msg("GET / HTTP/1.1", [HOST, "Via: 1.1 x"]), "клиентский Via")
    add("misc", "proxy-connection", msg("GET / HTTP/1.1", [HOST, "Proxy-Connection: keep-alive"]), "Proxy-Connection")
    add("misc", "te-trailers-no-chunked", msg("GET / HTTP/1.1", [HOST, "TE: trailers"]), "TE: trailers без chunked")
    add("misc", "trailer-declared-no-chunked", msg("GET / HTTP/1.1", [HOST, "Trailer: X-A"]), "Trailer без chunked")
    add("misc", "keep-alive-header", msg("GET / HTTP/1.1", [HOST, "Keep-Alive: timeout=5"]), "Keep-Alive")
    add("misc", "content-encoding-body", msg("POST / HTTP/1.1", [HOST, "Content-Encoding: gzip", "Content-Length: 5"], BODY_HELLO), "Content-Encoding")
    add("misc", "cl0-te-identity", msg("GET / HTTP/1.1", [HOST, "Content-Length: 0", "Transfer-Encoding: identity"]), "CL 0 + TE identity на GET")
    add("misc", "forwarded-header-client", msg("GET / HTTP/1.1", [HOST, "Forwarded: host=evil.test;for=1.2.3.4"]), "клиентский Forwarded")
    add("misc", "x-real-ip-client", msg("GET / HTTP/1.1", [HOST, "X-Real-IP: 10.0.0.1"]), "клиентский X-Real-IP")
    add("misc", "content-type-body", msg("POST / HTTP/1.1", [HOST, "Content-Type: text/plain", "Content-Length: 5"], BODY_HELLO), "тип тела")


def gen_path_confusion_extra():
    add("path", "path-dotdot-after-query", msg("GET /x?/../../b HTTP/1.1"), "dot-segments в query")
    add("path", "path-dotdot-fragment-trick", msg("GET /admin#/../public HTTP/1.1"), "фрагмент + dot-segments")
    add("path", "path-double-encoded-slash", msg("GET /a%252fb HTTP/1.1"), "двойное кодирование /")
    add("path", "path-semicolon-segment", msg("GET /admin;/x HTTP/1.1"), "точка с запятой в сегменте")


def gen_own_answers():
    """Прокси отвечает сам (redirect, deny, return), а у запроса есть тело, похожее на запрос.

    Бэкенд не должен увидеть ничего: непрочитанное тело — не следующий запрос.
    """
    chunk = b"%x\r\n%s\r\n0\r\n\r\n" % (len(SMUGGLED), SMUGGLED)
    cl = "Content-Length: %d"
    te = "Transfer-Encoding: chunked"
    pad = b"x" * 70000
    for path in ("/moved", "/denied", "/returned"):
        name = path[1:]
        line = "POST %s HTTP/1.1" % path
        note = "ответ прокси на %s, в теле запрос" % path
        add("own", name + "-cl", msg(line, [HOST, cl % len(SMUGGLED)], SMUGGLED), note)
        add("own", name + "-get-cl", msg("GET %s HTTP/1.1" % path, [HOST, cl % len(SMUGGLED)], SMUGGLED), note)
        add("own", name + "-http10-keepalive", msg("POST %s HTTP/1.0" % path, [HOST, "Connection: keep-alive", cl % len(SMUGGLED)], SMUGGLED), note)
        add("own", name + "-te", msg(line, [HOST, te], chunk), note)
        add("own", name + "-te-ext", msg(line, [HOST, te], b"%x;a=b\r\n%s\r\n0\r\nX: y\r\n\r\n" % (len(SMUGGLED), SMUGGLED)), note)
        add("own", name + "-te-malformed", msg(line, [HOST, te], b"zz\r\n" + SMUGGLED), note)
        add("own", name + "-cl-long", msg(line, [HOST, cl % (len(pad) + len(SMUGGLED))], pad + SMUGGLED), note)
        add("own", name + "-cl-unfinished", msg(line, [HOST, cl % (len(SMUGGLED) + 9)], SMUGGLED), note)
        add("own", name + "-expect", msg(line, [HOST, "Expect: 100-continue", cl % len(SMUGGLED)], SMUGGLED), note)


def gen():
    gen_baseline()
    gen_smuggling()
    gen_te_values()
    gen_te_names_and_dups()
    gen_cl()
    gen_versions()
    gen_chunk_sizes()
    gen_line_endings()
    gen_header_names()
    gen_header_values()
    gen_host()
    gen_absolute_form()
    gen_targets()
    gen_methods()
    gen_expect()
    gen_connection_tokens()
    gen_upgrade()
    gen_pipelining()
    gen_head_size()
    gen_garbage()
    gen_misc_headers()
    gen_path_confusion_extra()
    gen_own_answers()


def main():
    gen()
    os.makedirs(OUT, exist_ok=True)
    for f in os.listdir(OUT):
        if f.endswith(".http") or f == "index.json":
            os.remove(os.path.join(OUT, f))
    index = {}
    seen = set()
    for i, (cat, name, data, note) in enumerate(CASES, 1):
        stem = "%03d-%s-%s" % (i, cat, slug(name) if slug(name) else "x")
        assert stem not in seen, stem
        seen.add(stem)
        with open(os.path.join(OUT, stem + ".http"), "wb") as f:
            f.write(data)
        index[stem] = {"category": cat, "note": note, "bytes": len(data)}
    with open(os.path.join(OUT, "index.json"), "w", encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False, indent=1)
    print("wrote %d cases to %s" % (len(CASES), OUT))


if __name__ == "__main__":
    main()
