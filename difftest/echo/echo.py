#!/usr/bin/env python3
"""Бэкенд difftest: сырой TCP-эхо-логгер.

На каждое соединение читает байты, пока не наступит тишина QUIET секунд после последнего
байта (или EOF от прокси, или истёк MAX). Затем дописывает одну JSON-строку с точными байтами
в ECHO_LOG и отвечает фиксированным валидным ответом. Лог пишется ДО ответа, поэтому к моменту,
когда клиент получил ответ прокси, строка уже на диске.
"""
import base64
import json
import os
import socket
import threading
import time

PORT = 9000
QUIET = 0.3          # секунд тишины после последнего байта
MAX = 5.0            # жёсткий предел на соединение
EMPTY_WAIT = 1.0     # соединение без единого байта: ждём столько и закрываем
LOG = os.environ.get("ECHO_LOG", "/log/echo.jsonl")
# Соединение закрывается после ответа, и ответ об этом говорит. Иначе исход для следующего запроса
# конвейера зависит от того, что HAProxy увидит раньше: конец ответа или закрытие.
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"

_lock = threading.Lock()
_seq = 0


def record(data, peer, reason):
    global _seq
    with _lock:
        _seq += 1
        line = json.dumps({
            "seq": _seq,
            "peer": peer,
            "reason": reason,
            "n": len(data),
            "b64": base64.b64encode(data).decode("ascii"),
        })
        # Открываем на каждую запись: файл можно очищать с хоста между прогонами.
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def handle(conn, peer):
    buf = bytearray()
    reason = "max"
    try:
        conn.settimeout(0.05)
        start = last = time.monotonic()
        while True:
            now = time.monotonic()
            if now - start > MAX:
                reason = "max"
                break
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                idle = now - last
                if buf and idle >= QUIET:
                    reason = "quiet"
                    break
                if not buf and idle >= EMPTY_WAIT:
                    reason = "empty"
                    break
                continue
            if not chunk:
                reason = "eof"
                break
            buf += chunk
            last = time.monotonic()
        record(bytes(buf), peer, reason)
        if buf:
            conn.sendall(RESPONSE)
        conn.shutdown(socket.SHUT_WR)
        # Дочитываем до EOF, чтобы close() не отправил RST поверх непрочитанных байт
        # и не отнял у прокси ответ.
        conn.settimeout(0.5)
        while conn.recv(4096):
            pass
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(128)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, "%s:%d" % addr[:2]), daemon=True).start()


if __name__ == "__main__":
    main()
