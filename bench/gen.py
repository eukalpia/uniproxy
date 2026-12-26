#!/usr/bin/env python3
"""Генератор конфигов прокси для стенда bench/.

  python3 bench/gen.py --proxy haproxy --sites 500 --log off --out bench/.gen/haproxy.cfg
  python3 bench/gen.py --proxy uniproxy --sites 500 --log off --out bench/.gen/uniproxy.yaml
  python3 bench/gen.py --proxy haproxy --mode tcp --out bench/.gen/haproxy.cfg
  python3 bench/gen.py --proxy-threads          # число CPU прокси из stand.env

Режимы: http (по умолчанию) — маршрутизация по Host на 1 или 500 сайтов;
tcp — L4-листенер :8090, один бэкенд (сценарий tcp_1site);
tls — один сайт на :8443 с сертификатом /cfg/site.crt и ключом /cfg/site.key (site.pem — оба);
h3 — то же, и на том же порту UDP HTTP/3 (uniproxy, nginx, haproxy, caddy);
files и files-tls — тот же сайт отдаёт файлы с диска, из /cfg/www, без бэкенда (uniproxy, nginx, caddy).

Все бэкенды указывают на nginx (сервис backend, порт 8080). Для haproxy рядом с --out пишется
карта sites.map. Контракт портов: HTTP/1.1 на :8080, h2c на :8081 (только haproxy), TCP на :8090.
Добавить прокси: bench/proxies/<name>/ (Dockerfile + шаблон/сборка), функция в GENERATORS, ветка в run.sh.
"""
import argparse
import os
import sys

import others

HERE = os.path.dirname(os.path.abspath(__file__))
UPSTREAM = "backend:8080"  # сервис nginx в compose.yaml
MAP_NAME = "sites.map"     # имя карты относительно каталога конфига (default-path config)


def cpuset_count(spec: str) -> int:
    n = 0
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            n += int(hi) - int(lo) + 1
        else:
            n += 1
    return n


def read_stand_env() -> dict:
    env = {}
    with open(os.environ.get("STAND_ENV") or os.path.join(HERE, "stand.env"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def gen_haproxy(args, out_dir: str) -> str:
    if args.mode == "tcp":
        with open(os.path.join(HERE, "proxies", "haproxy", "template_tcp.cfg"), encoding="utf-8") as f:
            return f.read().replace("{{THREADS}}", str(args.threads))
    with open(os.path.join(HERE, "proxies", "haproxy", "template.cfg"), encoding="utf-8") as f:
        tpl = f.read()
    log = args.log == "on"
    log_global = "    log stdout format raw local0 info" if log else ""
    log_defaults = "    log global\n    option httplog" if log else ""
    backends = []
    mapping = []
    for i in range(1, args.sites + 1):
        name = f"site{i}"
        mapping.append(f"site{i}.test {name}")
        backends.append(f"backend {name}\n    server origin {UPSTREAM}\n")
    with open(os.path.join(out_dir, MAP_NAME), "w", encoding="utf-8") as f:
        f.write("\n".join(mapping) + "\n")
    return (tpl.replace("{{THREADS}}", str(args.threads))
               .replace("{{LOG_GLOBAL}}", log_global)
               .replace("{{LOG_DEFAULTS}}", log_defaults)
               .replace("{{TLS_BIND}}", ("\n    bind :8443 ssl crt /cfg/site.pem alpn h2,http/1.1" if args.mode in ("tls", "h3") else "")
                        + ("\n    bind quic4@:8443 ssl crt /cfg/site.pem alpn h3" if args.mode == "h3" else ""))
               .replace("{{BACKENDS}}", "\n".join(backends)))


def gen_uniproxy(args, out_dir: str) -> str:
    # Конфиг UniProxy (docs/config.md). tls: off — стенд без TLS; health-проверки по умолчанию.
    # Журнал — как у остальных: по умолчанию UniProxy его пишет, а они здесь нет.
    log = f"log: {{ access: {'stdout' if args.log == 'on' else 'off'} }}\n"
    if args.mode == "tcp":
        return ('listen: { http: ":8080" }\n' + log +
                "tcp:\n"
                '  - listen: ":8090"\n'
                f'    to: ["{UPSTREAM}"]\n')
    if args.mode in ("tls", "h3"):
        h3 = ', http3: ":8443"' if args.mode == "h3" else ""
        return (f'listen: {{ http: ":8080", https: ":8443"{h3} }}\n' + log +
                "tls: { default_cert: /cfg/site.pem }\n"
                "sites:\n  site1.test:\n    tls: { cert: /cfg/site.crt, key: /cfg/site.key }\n"
                f'    to: ["{UPSTREAM}"]\n')
    if args.mode == "files":
        return f'listen: {{ http: ":8080" }}\n{log}sites:\n  site1.test:\n    tls: off\n    files: {others.WWW}\n'
    if args.mode == "files-tls":
        return ('listen: { http: ":8080", https: ":8443" }\n' + log +
                f"sites:\n  site1.test:\n    tls: {{ cert: /cfg/site.crt, key: /cfg/site.key }}\n    files: {others.WWW}\n")
    lines = ['listen: { http: ":8080" }', log.rstrip(), "sites:"]
    for i in range(1, args.sites + 1):
        lines += [f"  site{i}.test:", "    tls: off", f'    to: ["{UPSTREAM}"]']
    return "\n".join(lines) + "\n"


GENERATORS = {
    "haproxy": gen_haproxy,
    "uniproxy": gen_uniproxy,
    **{name: lambda args, out_dir, f=getattr(others, name): f(args, out_dir, UPSTREAM) for name in ("nginx", "caddy", "traefik", "envoy")},
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--proxy-threads", action="store_true", help="напечатать число CPU прокси и выйти")
    ap.add_argument("--client-threads", action="store_true", help="напечатать число CPU клиента и выйти")
    ap.add_argument("--proxy", choices=sorted(GENERATORS))
    ap.add_argument("--mode", choices=["http", "tcp", "tls", "h3", "files", "files-tls"], default="http")
    ap.add_argument("--sites", type=int, choices=[1, 500], default=1)
    ap.add_argument("--log", choices=["on", "off"], default="off")
    ap.add_argument("--out")
    ap.add_argument("--threads", type=int, default=None,
                    help="число потоков прокси; по умолчанию число CPU из CPUSET_PROXY в stand.env")
    args = ap.parse_args()

    if args.proxy_threads:
        print(cpuset_count(read_stand_env()["CPUSET_PROXY"]))
        return 0
    if args.client_threads:
        print(cpuset_count(read_stand_env()["CPUSET_CLIENT"]))
        return 0
    if not args.proxy or not args.out:
        ap.error("нужны --proxy и --out")
    if args.mode.startswith("files") and args.proxy not in ("uniproxy", "nginx", "caddy"):
        ap.error(f"{args.proxy} не отдаёт файлы с диска")
    if args.mode == "h3" and args.proxy not in ("uniproxy", "nginx", "haproxy", "caddy"):
        ap.error(f"{args.proxy}: HTTP/3 на стенде не настроен")
    if args.threads is None:
        args.threads = cpuset_count(read_stand_env()["CPUSET_PROXY"])
    if args.mode != "http":
        args.sites = 1
    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    text = GENERATORS[args.proxy](args, out_dir)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {args.out} (proxy={args.proxy}, mode={args.mode}, sites={args.sites}, "
          f"log={args.log}, threads={args.threads})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
