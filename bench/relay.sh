#!/usr/bin/env bash
# Bodies from a server to a client, over HTTP/1.1 and through a TCP tunnel: several versions of UniProxy,
# nginx and HAProxy, in turns on one machine. A core for the proxy, the others for wrk and the origin. Besides
# the speed this tells what a request costs the proxy, which counts when the others are the slower ones.
# For .github/workflows/profile.yml (needs wrk, docker, cgroup v2).
#
# Usage: bench/relay.sh REF ...        SIZES="1 16 64 1024" ROUNDS=5 CONNS=128
set -euo pipefail
cd "$(dirname "$0")/.."
NGINX=nginx:1.30.9 HAPROXY=haproxy:3.5.1 # as in bench/proxies
T=$(mktemp -d); mkdir "$T/www"; chmod 755 "$T" "$T/www"
read -ra sizes <<<"${SIZES:-1 16 64 1024}"
for kb in "${sizes[@]}"; do head -c $((kb * 1024)) /dev/zero | tr '\0' x >"$T/www/$kb"; done
names=()
trap 'docker stop -t 1 "${names[@]}" >/dev/null' EXIT
serve() { # NAME CPUS IMAGE COMMAND ...
  local name=$1 cpus=$2; shift 2
  docker run -d --rm --name "$name" --cpuset-cpus "$cpus" -v "$T:$T:ro" "$@" >/dev/null
  names+=("$name")
}
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
cat >"$T/origin.conf" <<Y
worker_processes 2; pid /tmp/nginx.pid; error_log stderr crit; user root;
events { worker_connections 4096; }
http { access_log off; keepalive_requests 100000000; default_type text/plain;
  sendfile on; tcp_nopush on; open_file_cache max=100; server { listen 80 reuseport; root $T/www; } }
Y
serve origin 0,2-3 "$NGINX" nginx -c "$T/origin.conf" -g 'daemon off;'
O=$(address origin):80
printf 'listen: { http: ":9080", https: off }\nlog: { access: off }\nsites:\n  "*":\n    tls: off\n    health: off\n    to: ["%s"]\ntcp:\n  - listen: ":9090"\n    health: off\n    to: ["%s"]\n' "$O" "$O" >"$T/uni.yaml"
cat >"$T/nginx.conf" <<Y
worker_processes 1; pid /tmp/nginx.pid; error_log stderr crit;
events { worker_connections 4096; multi_accept on; }
http { access_log off; keepalive_requests 100000000; tcp_nodelay on;
  proxy_http_version 1.1; proxy_set_header Connection ""; proxy_buffer_size 16k; proxy_buffers 8 16k;
  upstream o { server $O; keepalive 4096; keepalive_requests 100000000; }
  server { listen 9080; location / { proxy_pass http://o; } } }
stream { server { listen 9090; proxy_pass $O; tcp_nodelay on; } }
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
    option splice-auto
listen http
    bind :9080
    server o $O
listen tcp
    mode tcp
    bind :9090
    server o $O
Y
proxies=()
for ref in "$@"; do
  git worktree add -q --detach "$T/$ref" "$ref"
  (cd "$T/$ref" && CARGO_TARGET_DIR="$PWD/../target" cargo build -q --release --locked -p uniproxy && cp ../target/release/uniproxy "$T/uni-$ref")
  serve "$ref" 1 ubuntu:24.04 "$T/uni-$ref" -c "$T/uni.yaml" --threads 1
  proxies+=("$ref")
done
serve nginx 1 "$NGINX" nginx -c "$T/nginx.conf" -g 'daemon off;'
serve haproxy 1 "$HAPROXY" haproxy -f "$T/haproxy.cfg"
proxies+=(nginx haproxy)
sleep 3
declare -A at stat
for name in "${proxies[@]}"; do
  at[$name]=$(address "$name")
  stat[$name]=$(find /sys/fs/cgroup -path "*$(docker inspect -f '{{.Id}}' "$name")*" -name cpu.stat | head -1)
  for port in 9080 9090; do
    for kb in "${sizes[@]}"; do
      n=$(curl -s "http://${at[$name]}:$port/$kb" | wc -c)
      [ "$n" = $((kb * 1024)) ] || { echo "$name:$port gives $n bytes of $kb KB" >&2; exit 1; }
    done
  done
done
used() { awk '$1 == "usage_usec" {print $2}' "${stat[$1]}"; }
load() { taskset -c 0,2-3 wrk -t 3 -c "${CONNS:-128}" -d "$1" --latency "http://${at[$2]}:$3/$4"; }
for name in "${proxies[@]}"; do load 2 "$name" 9080 "${sizes[0]}" >/dev/null; done
for round in $(seq "${ROUNDS:-5}"); do
  for port in 9080 9090; do
    for kb in "${sizes[@]}"; do
      for name in $(printf '%s\n' "${proxies[@]}" | shuf); do
        before=$(used "$name")
        load 5 "$name" "$port" "$kb" >"$T/load"
        awk -v of="$port $kb $name" -v us=$(($(used "$name") - before)) '
          /requests in/ {n = $1} /Requests\/sec/ {rate = $2} END {print of, rate, us / n}' "$T/load"
      done
    done
  done
  echo "round $round" >&2
done >"$T/all"
median() { sort -n | awk '{v[NR] = $1} END {print v[int((NR + 1) / 2)]}'; }
echo "| | size | version | requests/s, median | processor time of a request, us |"
echo "|---|---|---|---|---|"
for port in 9080 9090; do
  for kb in "${sizes[@]}"; do
    for name in "${proxies[@]}"; do
      of() { awk -v p="$port" -v kb="$kb" -v name="$name" -v n="$1" '$1 == p && $2 == kb && $3 == name {print $n}' "$T/all" | median; }
      echo "| $([ $port = 9080 ] && echo HTTP || echo TCP) | $kb KB | $name | $(of 4) | $(of 5) |"
    done
  done
done
