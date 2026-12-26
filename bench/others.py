"""Конфиги nginx, Caddy, Traefik и Envoy для стенда (см. gen.py).

У каждого прокси то же, что у HAProxy и UniProxy: сайт выбирается по Host, у сайта свой бэкенд,
соединения к бэкенду переиспользуются без тесного предела. Настройки, без которых прокси терял бы
скорость на умолчаниях (число простаивающих соединений, размер буферов, счётчики Envoy), заданы в
его пользу. HTTP/1.1 и h2c — на :8080, TCP — на :8090, HTTPS — на :8443.
"""
import os

CERT, KEY = "/cfg/site.crt", "/cfg/site.key"
WWW = "/cfg/www"  # файлы с диска
IDLE = 4096  # простаивающих соединений к бэкенду: больше, чем одновременных запросов (256 x 10)


def nginx(args, out_dir, upstream):
    head = (f"worker_processes {args.threads};\nworker_rlimit_nofile 262144;\nerror_log /dev/stderr warn;\npid /tmp/nginx.pid;\n"
            "events { worker_connections 65536; multi_accept on; }\n")
    if args.mode == "tcp":
        return head + f"stream {{\n    server {{ listen 8090 reuseport backlog=4096; proxy_pass {upstream}; tcp_nodelay on; }}\n}}\n"
    log = "access_log /dev/stdout combined;" if args.log == "on" else "access_log off;"
    tls = args.mode in ("tls", "h3", "files-tls")
    files = args.mode.startswith("files")
    listen = "listen 8080;" + (" listen 8443 ssl;" if tls else "") + (" listen 8443 quic reuseport;" if args.mode == "h3" else "")
    keys = (f"    ssl_certificate {CERT};\n    ssl_certificate_key {KEY};\n    ssl_protocols TLSv1.2 TLSv1.3;\n"
            "    ssl_session_cache shared:SSL:10m;\n") if tls else ""
    # Как у UniProxy: открытый файл помнят и раз в секунду смотрят, не изменился ли он.
    disk = (f"    sendfile on;\n    tcp_nopush on;\n    open_file_cache max=10000;\n    open_file_cache_valid 1s;\n"
            f"    server {{ {listen} server_name site1.test; root {WWW}; }}\n") if files else ""
    sites = disk or "".join(
        f"    upstream site{i} {{ server {upstream}; keepalive {IDLE}; keepalive_requests 100000000; }}\n"
        f"    server {{ {listen} server_name site{i}.test; location / {{ proxy_pass http://site{i}; }} }}\n"
        for i in range(1, args.sites + 1))
    return (head + "http {\n"
            f"    {log}\n"
            "    http2 on;\n"
            f"{keys}"
            "    tcp_nodelay on;\n"
            "    keepalive_requests 100000000;\n"
            "    server_names_hash_max_size 4096;\n"
            "    proxy_http_version 1.1;\n"
            '    proxy_set_header Connection "";\n'
            "    proxy_set_header Host $host;\n"
            "    proxy_buffer_size 16k;\n"
            "    proxy_buffers 8 16k;\n"
            f"{sites}}}\n")


def caddy(args, out_dir, upstream):
    if args.mode == "tcp":
        raise SystemExit("caddy: TCP нет в стандартной сборке")
    log = "\tlog {\n\t\toutput stdout\n\t}\n" if args.log == "on" else ""
    tls = args.mode in ("tls", "h3", "files-tls")
    scheme, port = ("https", 8443) if tls else ("http", 8080)
    log += f"\ttls {CERT} {KEY}\n" if tls else ""
    disk = f"{scheme}://site1.test:{port} {{\n{log}\troot {WWW}\n\tfile_server\n}}\n" if args.mode.startswith("files") else ""
    sites = disk or "".join(
        f"{scheme}://site{i}.test:{port} {{\n{log}\treverse_proxy {upstream} {{\n\t\ttransport http {{\n"
        f"\t\t\tkeepalive_idle_conns_per_host {IDLE}\n\t\t}}\n\t}}\n}}\n"
        for i in range(1, args.sites + 1))
    more = "\tdefault_sni site1.test\n" if tls else ""
    return f"{{\n\tadmin off\n\tauto_https off\n{more}\tservers :{port} {{\n\t\tprotocols h1 {'h2 h3' if args.mode == 'h3' else 'h2' if tls else 'h2c'}\n\t}}\n}}\n" + sites


def traefik(args, out_dir, upstream):
    if args.mode == "tcp":
        entry = '  tcp: { address: ":8090" }\n'
        routes = ("tcp:\n  routers:\n    all: { rule: \"HostSNI(`*`)\", entryPoints: [tcp], service: origin }\n"
                  f'  services:\n    origin: {{ loadBalancer: {{ servers: [{{ address: "{upstream}" }}] }} }}\n')
    else:
        entry = '  web: { address: ":%d" }\n' % (8443 if args.mode == "tls" else 8080)
        tls = ", tls: {}" if args.mode == "tls" else ""
        every = range(1, args.sites + 1)
        routes = ("http:\n"
                  f"  serversTransports:\n    many: {{ maxIdleConnsPerHost: {IDLE} }}\n"
                  "  routers:\n"
                  + "".join(f'    site{i}: {{ rule: "Host(`site{i}.test`)", entryPoints: [web], service: site{i}{tls} }}\n' for i in every)
                  + "  services:\n"
                  + "".join(f'    site{i}: {{ loadBalancer: {{ serversTransport: many, servers: [{{ url: "http://{upstream}" }}] }} }}\n' for i in every))
    if args.mode == "tls":
        pair = f"{{ certFile: {CERT}, keyFile: {KEY} }}"
        routes += f"tls:\n  certificates: [{pair}]\n  stores: {{ default: {{ defaultCertificate: {pair} }} }}\n"
    with open(os.path.join(out_dir, "traefik-dynamic.yaml"), "w", encoding="utf-8") as f:
        f.write(routes)
    log = "accessLog: {}\n" if args.log == "on" else ""
    return (f"global: {{ checkNewVersion: false, sendAnonymousUsage: false }}\nlog: {{ level: ERROR }}\n{log}entryPoints:\n{entry}"
            "providers:\n  file: { filename: /cfg/traefik-dynamic.yaml }\n")


def envoy(args, out_dir, upstream):
    host, port = upstream.split(":")
    limits = "max_connections: 100000, max_pending_requests: 100000, max_requests: 100000"

    def cluster(name):
        return (f"  - name: {name}\n    type: STRICT_DNS\n    connect_timeout: 5s\n"
                f"    circuit_breakers: {{ thresholds: [{{ {limits} }}] }}\n"
                f"    load_assignment: {{ cluster_name: {name}, endpoints: [{{ lb_endpoints: [{{ endpoint: {{ address: "
                f"{{ socket_address: {{ address: {host}, port_value: {port} }} }} }} }}] }}] }}\n")

    def listener(at, name, kind, config):
        return (f"static_resources:\n  listeners:\n  - name: main\n    address: {{ socket_address: {{ address: 0.0.0.0, port_value: {at} }} }}\n"
                f"    filter_chains:\n    - filters:\n      - name: {name}\n        typed_config:\n"
                f'          "@type": type.googleapis.com/envoy.extensions.filters.network.{kind}\n{config}')

    if args.mode == "tcp":
        config = "          stat_prefix: tcp\n          cluster: origin\n"
        return listener(8090, "envoy.filters.network.tcp_proxy", "tcp_proxy.v3.TcpProxy", config) + "  clusters:\n" + cluster("origin")
    every = range(1, args.sites + 1)
    log = ("          access_log:\n          - name: envoy.access_loggers.stdout\n            typed_config: "
           '{ "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog }\n') if args.log == "on" else ""
    config = ("          stat_prefix: web\n          codec_type: AUTO\n          generate_request_id: false\n" + log
              + "          http_filters:\n          - name: envoy.filters.http.router\n            typed_config: "
              '{ "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router, dynamic_stats: false, suppress_envoy_headers: true }\n'
              "          route_config:\n            name: sites\n            virtual_hosts:\n"
              + "".join(f'            - {{ name: site{i}, domains: ["site{i}.test"], routes: [{{ match: {{ prefix: "/" }}, route: {{ cluster: site{i} }} }}] }}\n'
                        for i in every))
    if args.mode == "tls":
        config += ("      transport_socket:\n        name: envoy.transport_sockets.tls\n        typed_config:\n"
                   '          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n'
                   "          common_tls_context:\n            alpn_protocols: [h2, http/1.1]\n"
                   f"            tls_certificates: [{{ certificate_chain: {{ filename: {CERT} }}, private_key: {{ filename: {KEY} }} }}]\n")
    return (listener(8443 if args.mode == "tls" else 8080, "envoy.filters.network.http_connection_manager", "http_connection_manager.v3.HttpConnectionManager", config)
            + "  clusters:\n" + "".join(cluster(f"site{i}") for i in every))
