#!/usr/bin/env bash
# Where the time of a file from the disk goes, the kernel included: UniProxy and nginx, a core each at a
# time, clients on the others. For .github/workflows/profile.yml (needs root, perf, wrk, docker).
#
# Usage: [ORIGIN=1] bench/perf.sh [FILE_KB ...]        default: 1 16 64
# ORIGIN: the files are those of a server, and both pass them on.
set -euo pipefail
cd "$(dirname "$0")/.."
NGINX=nginx:1.30.9 # as in bench/proxies/nginx
sizes=("$@"); [ ${#sizes[@]} -gt 0 ] || sizes=(1 16 64)
T=$(mktemp -d); mkdir "$T/www"; chmod 755 "$T" "$T/www"
for kb in "${sizes[@]}"; do head -c $((kb * 1024)) /dev/zero | tr '\0' x >"$T/www/$kb"; done
cat >"$T/uni.yaml" <<Y
listen: { http: "0.0.0.0:9080", https: off }
log: { access: off }
sites:
  "*":
    tls: off
    files: $T/www
Y
cat >"$T/nginx.conf" <<Y
worker_processes 1; pid /tmp/nginx.pid; error_log stderr crit; user root;
events { worker_connections 4096; }
http { access_log off; keepalive_requests 100000000; default_type text/plain;
  sendfile on; tcp_nopush on; open_file_cache max=10000; open_file_cache_valid 1s;
  server { listen 9081; root $T/www; } }
Y
if [ -n "${ORIGIN:-}" ]; then
  cat >"$T/origin.conf" <<Y
worker_processes 2; pid /tmp/nginx.pid; error_log stderr crit; user root;
events { worker_connections 4096; }
http { access_log off; keepalive_requests 100000000; default_type text/plain;
  sendfile on; tcp_nopush on; open_file_cache max=100; server { listen 9000 reuseport; root $T/www; } }
Y
  sed -i "s|files: .*|health: off\n    to: [\"127.0.0.1:9000\"]|" "$T/uni.yaml"
  cat >"$T/nginx.conf" <<Y
worker_processes 1; pid /tmp/nginx.pid; error_log stderr crit;
events { worker_connections 4096; multi_accept on; }
http { access_log off; keepalive_requests 100000000; tcp_nodelay on;
  proxy_http_version 1.1; proxy_set_header Connection ""; proxy_buffer_size 16k; proxy_buffers 8 16k;
  upstream o { server 127.0.0.1:9000; keepalive 4096; keepalive_requests 100000000; }
  server { listen 9081; location / { proxy_pass http://o; } } }
Y
fi
CARGO_PROFILE_RELEASE_DEBUG=line-tables-only cargo build -q --release --locked -p uniproxy
sudo sysctl -qw kernel.kptr_restrict=0 kernel.perf_event_paranoid=-1
perf=$(ls /usr/lib/linux-tools*/*/perf /usr/lib/linux-tools-*/perf 2>/dev/null | tail -1 || true)
# Both in a container: its filter of system calls costs time as well.
own=(docker run -d --rm --network host --cpuset-cpus 1 -v "$T:$T:ro")
"${own[@]}" --name perf-uni -v "$PWD/target/release:/bin/uni:ro" ubuntu:24.04 /bin/uni/uniproxy -c "$T/uni.yaml" --threads 1 --no-supervisor >/dev/null
"${own[@]}" --name perf-nginx "$NGINX" nginx -c "$T/nginx.conf" -g 'daemon off;' >/dev/null
names=(perf-uni perf-nginx)
trap 'docker stop -t 1 "${names[@]}" >/dev/null' EXIT
if [ -n "${ORIGIN:-}" ]; then
  docker run -d --rm --network host --cpuset-cpus 0,2-3 -v "$T:$T:ro" --name perf-origin "$NGINX" nginx -c "$T/origin.conf" -g 'daemon off;' >/dev/null
  names+=(perf-origin)
fi
sleep 3
uni=$(pgrep -f '^/bin/uni/uniproxy')
for port in 9080 9081; do curl -s -o /dev/null -w "$port: %{http_code}, %{size_download} bytes\n" "127.0.0.1:$port/${sizes[0]}"; done
nginx=$(docker top perf-nginx -eo pid,args | awk '/nginx: worker/ {print $1}')

load() { taskset -c 0,2-3 wrk -t 3 -c "${CONNS:-256}" -d "$1" --latency "http://127.0.0.1:$2/$3" >"$T/load"; }
measure() { # NAME PID PORT FILE
  load 3 "$3" "$4"
  load 12 "$3" "$4" & local l=$!
  sleep 1
  sudo "$perf" record -q -F 4999 -e cpu-clock -p "$2" -o "$T/data" -- sleep 8 >/dev/null 2>&1 || true
  wait $l
  load 5 "$3" "$4" & l=$!
  sleep 1
  sudo timeout -s INT 2 strace -c -f -p "$2" -o "$T/calls" 2>/dev/null || true
  wait $l
  echo "## $1, $4 KB"
  nstat -n
  load 8 "$3" "$4"
  grep -E '^Requests/sec|^ +(50|99)%' "$T/load"
  # Of both ends, which are on this machine.
  local n; n=$(awk '/requests in/ {print $1}' "$T/load")
  nstat | awk -v n="$n" '$1 ~ /^(TcpOutSegs|TcpExtTCPPureAcks|TcpExtTCPHPAcks|TcpExtTCPDelivered|TcpExtDelayedACKs|TcpExtTCPAutoCorking|TcpExtTCPOrigDataSent|IpExtOutOctets)$/ {printf "%s %.3f a request\n", $1, $2 / n}'
  echo '```'
  head -9 "$T/calls"
  report() { sudo "$perf" report --no-children --no-inline -g none -i "$T/data" "$@" 2>/dev/null | grep -v '^#' | grep -v '^$' | sed 's/ *$//' | cut -c1-140; }
  report --sort dso | head -5
  report --percent-limit 0.5 --sort dso,symbol | head -60
  echo "-- outside of the kernel"
  report --percent-limit 0.05 --sort symbol --dsos "$1" | head -90
  if [ "$1" = uniproxy ]; then hottest; fi
  echo '```'
}
# The instructions that take the most of the largest functions, with those before them.
hottest() {
  report --percent-limit 0.8 --sort symbol --dsos uniproxy | sed 's/^ *[0-9.]*%  *\[\.\] //' | head -6 | while read -r of; do
    echo "-- $of"
    sudo "$perf" annotate -i "$T/data" --stdio -l -s "$of" 2>/dev/null | grep -E '^ +[0-9]+\.[0-9]+ ' | sort -rn | head -40 | cut -c1-170 || true
  done
}
for kb in "${sizes[@]}"; do
  measure uniproxy "$uni" 9080 "$kb"
  measure nginx "$nginx" 9081 "$kb"
done
