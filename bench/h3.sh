#!/usr/bin/env bash
# HTTP/3 with small answers and with files of a server: several versions of UniProxy, nginx and HAProxy, in
# turns on one machine. A core for the proxy, the others for the client (oha) and the origin. Besides the
# speed this tells what a request costs the proxy: its processor time, datagrams and system calls. With
# PROFILE=1 also where the time of the last version and of nginx goes.
# For .github/workflows/profile.yml (needs docker, cgroup v2, perf, strace).
#
# Usage: bench/h3.sh REF ...        ROUNDS=3 PROFILE=1
set -euo pipefail
cd "$(dirname "$0")/.."
NGINX=nginx:1.30.9 HAPROXY=haproxy:3.5.1 # as in bench/proxies
CASES=("small 64 10" "small 64 1" "64k 32 4") # file, connections, requests at once on each
T=$(mktemp -d); mkdir "$T/www"; chmod 755 "$T" "$T/www"
echo -n "hello world" >"$T/www/small"; head -c 65536 /dev/zero | tr '\0' x >"$T/www/64k"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=site.test \
  -addext subjectAltName=DNS:site.test -keyout "$T/key" -out "$T/cert" 2>/dev/null
cat "$T/cert" "$T/key" >"$T/pem"; chmod 644 "$T"/{key,cert,pem}
sudo sysctl -qw net.core.rmem_max=8388608 net.core.wmem_max=8388608 kernel.kptr_restrict=0 kernel.perf_event_paranoid=-1
perf=$(ls /usr/lib/linux-tools*/*/perf /usr/lib/linux-tools-*/perf 2>/dev/null | tail -1 || true)
docker build -q -t h3-client bench/client3 >/dev/null
names=()
trap 'docker stop -t 1 "${names[@]}" >/dev/null' EXIT
serve() { # NAME CPUS IMAGE COMMAND ...
  local name=$1 cpus=$2; shift 2
  docker run -d --rm --name "$name" --cpuset-cpus "$cpus" -v "$T:$T:ro" "$@" >/dev/null
  names+=("$name")
}
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
cat >"$T/origin.conf" <<Y
worker_processes 2; pid /tmp/nginx.pid; error_log stderr crit;
events { worker_connections 4096; }
http { access_log off; keepalive_requests 100000000; default_type text/plain;
  sendfile on; tcp_nopush on; open_file_cache max=100; server { listen 80 reuseport; root $T/www; } }
Y
serve origin 0,2-3 "$NGINX" nginx -c "$T/origin.conf" -g 'daemon off;'
serve client 0,2-3 h3-client
O=$(address origin):80
cat >"$T/uni.yaml" <<Y
listen: { http: off, https: ":443", http3: on }
log: { access: off }
sites:
  site.test:
    tls: { cert: $T/cert, key: $T/key }
    health: off
    to: ["$O"]
Y
cat >"$T/nginx.conf" <<Y
worker_processes 1; pid /tmp/nginx.pid; error_log stderr crit;
events { worker_connections 4096; multi_accept on; }
http { access_log off; keepalive_requests 100000000; tcp_nodelay on;
  ssl_certificate $T/cert; ssl_certificate_key $T/key;
  proxy_http_version 1.1; proxy_set_header Connection ""; proxy_buffer_size 16k; proxy_buffers 8 16k;
  upstream o { server $O; keepalive 4096; keepalive_requests 100000000; }
  server { listen 443 quic reuseport; listen 443 ssl; location / { proxy_pass http://o; } } }
Y
cat >"$T/haproxy.cfg" <<Y
global
    nbthread 1
defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s
    http-reuse always
listen web
    bind quic4@:443 ssl crt $T/pem alpn h3
    server o $O
Y
proxies=()
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none
for ref in "$@"; do
  git worktree add -q --detach "$T/$ref" "$ref"
  (cd "$T/$ref" && CARGO_TARGET_DIR="$PWD/../target" cargo build -q --release --locked -p uniproxy && cp ../target/release/uniproxy "$T/uni-$ref")
  serve "$ref" 1 ubuntu:24.04 "$T/uni-$ref" -c "$T/uni.yaml" --threads 1
  proxies+=("$ref")
done
serve nginx 1 "$NGINX" nginx -c "$T/nginx.conf" -g 'daemon off;'
serve haproxy 1 --user root "$HAPROXY" haproxy -f "$T/haproxy.cfg"
proxies+=(nginx haproxy)
sleep 3
load() { # PROXY SECONDS FILE CONNECTIONS AT_ONCE
  docker exec client oha --no-tui --insecure --http-version 3 --connect-to "site.test:443:$(address "$1"):443" \
    -c "$4" -p "$5" -z "$2s" "https://site.test/$3" >"$T/load"
  # (Requests that the end of the time has cut off are no errors.)
  awk '$1 ~ /^\[[0-9]+\]$/ {all += $2; if ($1 == "[200]") ok = $2} END {if (!ok || ok != all) {print "answers other than 200" > "/dev/stderr"; exit 1}}' "$T/load" || { cat "$T/load" >&2; exit 1; }
}
declare -A stat pid
for name in "${proxies[@]}"; do
  id=$(docker inspect -f '{{.Id}}' "$name")
  stat[$name]=$(find /sys/fs/cgroup -path "*$id*" -name cpu.stat | head -1)
  # The process that works: the youngest.
  pid[$name]=$(docker top "$name" -eo pid | tail -n +2 | sort -n | tail -1)
  load "$name" 1 small 4 2
done
used() { awk '$1 == "usage_usec" {print $2}' "${stat[$1]}"; }
datagrams() { sudo awk '$1 == "Udp:" && $2 ~ /^[0-9]/ {print $2, $5}' "/proc/${pid[$1]}/net/snmp"; }
answers() { awk '$1 == "[200]" {print $2}' "$T/load"; }
for round in $(seq "${ROUNDS:-3}"); do
  for case in "${CASES[@]}"; do
    read -r file conns at_once <<<"$case"
    for name in $(printf '%s\n' "${proxies[@]}" | shuf); do
      before=$(used "$name"); read -r in out < <(datagrams "$name")
      load "$name" 5 "$file" "$conns" "$at_once"
      read -r in2 out2 < <(datagrams "$name")
      awk -v of="$file $conns $at_once $name" -v n="$(answers)" -v us=$(($(used "$name") - before)) -v i=$((in2 - in)) -v o=$((out2 - out)) \
        '/Requests\/sec/ {print of, $2, us / n, i / n, o / n}' "$T/load"
    done
  done
  echo "round $round" >&2
done >"$T/all"
median() { sort -n | awk '{v[NR] = $1} END {print v[int((NR + 1) / 2)]}'; }
echo "| file | connections x requests | version | requests/s, median | processor time of a request, us | datagrams in | out |"
echo "|---|---|---|---|---|---|---|"
for case in "${CASES[@]}"; do
  read -r file conns at_once <<<"$case"
  for name in "${proxies[@]}"; do
    of() { awk -v f="$file" -v c="$conns" -v p="$at_once" -v name="$name" -v n="$1" '$1 == f && $2 == c && $3 == p && $4 == name {print $n}' "$T/all" | median; }
    echo "| $file | $conns x $at_once | $name | $(of 5) | $(of 6) | $(of 7) | $(of 8) |"
  done
done
[ -n "${PROFILE:-}" ] || exit 0
for name in "${@: -1}" nginx; do
  for case in "${CASES[@]}"; do
    read -r file conns at_once <<<"$case"
    echo; echo "## $name, $file, $conns x $at_once"; echo '```'
    load "$name" 12 "$file" "$conns" "$at_once" & l=$!
    sleep 1
    sudo "$perf" record -q -F 4999 -g -e cpu-clock -p "${pid[$name]}" -o "$T/data" -- sleep 7 >/dev/null 2>&1 || true
    wait $l
    load "$name" 5 "$file" "$conns" "$at_once" & l=$!
    sleep 1
    sudo timeout -s INT 2 strace -c -f -p "${pid[$name]}" -o "$T/calls" 2>/dev/null || true
    wait $l
    head -9 "$T/calls"
    report() { sudo "$perf" report --no-children --no-inline -g none -i "$T/data" "$@" 2>/dev/null | grep -v '^#' | grep -v '^$' | sed 's/ *$//' | cut -c1-150; }
    report --sort dso | head -5
    report --percent-limit 0.4 --sort dso,symbol | head -70
    echo '```'
  done
done
