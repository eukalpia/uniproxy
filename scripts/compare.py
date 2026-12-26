#!/usr/bin/env python3
"""Whether another server gives the same answers: before one takes the place of the other.

Both are asked for the same addresses at the same time, beginning with `/` of each host and going on with the links of the pages.
Said is what a visitor would notice: the status, where a redirect leads, the type, the cookies, the body, and the fields that
browsers go by. A page that is another one each time (the first server gives it twice) is compared by its size only.

Usage: scripts/compare.py --now 127.0.0.1:443 --next 127.0.0.1:8443 example.com www.example.com/health ...
       --plain     both speak plain HTTP
       --pages N   addresses for each host, 60 if nothing is said
       --field X   one more field of the answer that has to be the same
Ends with 1 if there is a difference. Asks with GET and HEAD only, one address after the other: nothing is changed, and no server is
under load. Certificates are not checked here: the next server may not have any yet.
"""

import argparse
import concurrent.futures
import hashlib
import html.parser
import http.client
import re
import socket
import ssl
import sys
import urllib.parse

FIELDS = ["content-type", "location", "cache-control", "content-encoding", "vary", "content-security-policy", "strict-transport-security",
          "x-frame-options", "x-content-type-options", "referrer-policy", "access-control-allow-origin", "www-authenticate", "content-disposition", "accept-ranges"]
MOST_BODY = 64 * 1024 * 1024


class Links(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        self.found += [value for name, value in attrs if name in ("href", "src") and value]


class Answer:
    def __init__(self, status, fields, body):
        self.status, self.fields, self.body = status, fields, body

    def of(self, name):
        return ", ".join(value.strip() for key, value in self.fields if key.lower() == name)

    def cookies(self):
        """Names and rules; the values are another one for every visitor."""
        def shape(cookie):
            first, *rest = [part.strip() for part in cookie.split(";")]
            rules = sorted(rule.split("=")[0].lower() if rule.lower().startswith("expires") else rule.lower() for rule in rest)
            return f"{first.split('=')[0]} ({'; '.join(rules)})"
        return sorted(shape(value) for key, value in self.fields if key.lower() == "set-cookie")


def ask(server, host, path, method, plain):
    """One request on a connection of its own."""
    address, port = server.rsplit(":", 1)
    with socket.create_connection((address.strip("[]"), int(port)), timeout=20) as raw:
        if plain:
            sock = raw
        else:
            context = ssl._create_unverified_context()
            context.set_alpn_protocols(["http/1.1"])
            sock = context.wrap_socket(raw, server_hostname=host.split(":")[0])
        with sock:
            sock.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: uniproxy-compare\r\nAccept: text/html,*/*\r\nConnection: close\r\n\r\n".encode())
            answer = http.client.HTTPResponse(sock, method=method)
            answer.begin()
            return Answer(answer.status, answer.getheaders(), answer.read(MOST_BODY))


def tried(*args):
    try:
        return ask(*args)
    except (OSError, http.client.HTTPException) as e:
        return f"{type(e).__name__}: {e}"


def differences(now, then, again, fields):
    """What is not the same. `again`: the second answer of the first server."""
    if isinstance(now, str) or isinstance(then, str):
        return [] if isinstance(now, str) and isinstance(then, str) else [("answer", now if isinstance(now, str) else now.status, then if isinstance(then, str) else then.status)]
    out = [("status", now.status, then.status)] if now.status != then.status else []
    for name in fields:
        ours, theirs, once_more = now.of(name), then.of(name), again.of(name) if isinstance(again, Answer) else now.of(name)
        # (What changes from one answer to the next, as a nonce does, says nothing.)
        if ours != theirs and ours == once_more:
            out.append((name, ours or "-", theirs or "-"))
    if now.cookies() != then.cookies():
        out.append(("set-cookie", now.cookies(), then.cookies()))
    is_steady = isinstance(again, Answer) and now.body == again.body
    if is_steady and now.body != then.body:
        out.append(("body", *(f"{len(a.body)} bytes, sha256 {hashlib.sha256(a.body).hexdigest()[:12]}" for a in (now, then))))
    elif not is_steady and abs(len(now.body) - len(then.body)) > max(200, len(now.body) // 10):
        out.append(("size", len(now.body), len(then.body)))
    return out


def links_of(host, path, answer):
    """The paths of the same host that a page names."""
    if not isinstance(answer, Answer):
        return []
    named = [answer.of("location")] if answer.of("location") else []
    if answer.of("content-type").startswith("text/html"):
        links = Links()
        links.feed(answer.body.decode("utf-8", "replace"))
        named += links.found
    out = []
    for link in named:
        url = urllib.parse.urlsplit(urllib.parse.urljoin(f"https://{host}{path}", link))
        # (Whoever follows these would sign somebody out, or begin something.)
        if url.scheme in ("http", "https") and url.netloc == host and not re.search(r"log-?out|sign-?out|delete|remove|unsubscribe", url.path, re.I):
            out.append(urllib.parse.quote(url.path or "/", safe="/%:@!$&'()*+,;=~-._") + (f"?{url.query}" if url.query else ""))
    return out


def main():
    args = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    args.add_argument("--now", required=True, metavar="ADDR:PORT")
    args.add_argument("--next", required=True, metavar="ADDR:PORT")
    args.add_argument("--plain", action="store_true")
    args.add_argument("--pages", type=int, default=60)
    args.add_argument("--field", action="append", default=[])
    args.add_argument("places", nargs="+", metavar="HOST[/PATH]")
    args = args.parse_args()
    fields = FIELDS + [name.lower() for name in args.field]
    hosts = {}
    for place in args.places:
        host, slash, path = place.partition("/")
        hosts.setdefault(host, ["/", "/robots.txt", "/favicon.ico", "/there-is-no-such-page"]).append(slash + path or "/")
    asked = wrong = 0
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for host, begin in hosts.items():
            queue, seen, here = list(dict.fromkeys(begin)), set(), 0
            while queue and len(seen) < args.pages:
                path = queue.pop(0)
                if path in seen:
                    continue
                seen.add(path)
                now, then, again = pool.map(lambda server: tried(server, host, path, "GET", args.plain), (args.now, args.next, args.now))
                found = differences(now, then, again, fields)
                if len(seen) <= 5:
                    heads = list(pool.map(lambda server: tried(server, host, path, "HEAD", args.plain), (args.now, args.next, args.now)))
                    found += [(f"HEAD {name}", a, b) for name, a, b in differences(*heads, fields) if (name, a, b) not in found]
                here += bool(found)
                for name, ours, theirs in found:
                    print(f"{host}{path}\n    {name}: {ours!r}\n    {' ' * len(name)}  {theirs!r}")
                queue += [link for link in links_of(host, path, now) if link not in seen]
            asked, wrong = asked + len(seen), wrong + here
            print(f"{host}: {len(seen)} addresses, {here} with a difference", flush=True)
    print(f"{'DIFFERENT' if wrong else 'the same'}: {asked} addresses of {len(hosts)} hosts, {wrong} with a difference")
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main())
