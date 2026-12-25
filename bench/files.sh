#!/usr/bin/env bash
# Files from the disk over HTTP/1.1: several versions of UniProxy and nginx, in turns on one machine, a
# core for the server and the others for wrk. For .github/workflows/profile.yml (needs wrk, docker).
#
# Usage: bench/files.sh REF ...        SIZES="1 16 64" ROUNDS=7 CONNS=256
set -euo pipefail
cd "$(dirname "$0")/.."
NGINX=nginx:1.30.9 # as in bench/proxies/nginx
T=$(mktemp -d); mkdir "$T/www"; chmod 755 "$T" "$T/www"
read -ra sizes <<<"${SIZES:-1 16 64}"
for kb in "${sizes[@]}"; do head -c $((kb * 1024)) /dev/zero | tr '\0' x >"$T/www/$kb"; done
printf 'listen: { http: ":9080", https: off }\nlog: { access: off }\nsites:\n  "*":\n    tls: off\n    files: %s\n' "$T/www" >"$T/uni.yaml"
cat >"$T/nginx.conf" <<Y
worker_processes 1; pid /tmp/nginx.pid; error_log stderr crit; user root;
events { worker_connections 4096; }
http { access_log off; keepalive_requests 100000000; default_type text/plain;
  sendfile on; tcp_nopush on; open_file_cache max=10000; open_file_cache_valid 1s;
  server { listen 9080; root $T/www; } }
Y
names=()
trap 'docker stop -t 1 "${names[@]}" >/dev/null' EXIT
serve() { # NAME IMAGE COMMAND ...
  local name=$1; shift
  docker run -d --rm --name "$name" --cpuset-cpus 1 -v "$T:$T:ro" "$@" >/dev/null
  names+=("$name")
}
for ref in "$@"; do
  git worktree add -q --detach "$T/$ref" "$ref"
  (cd "$T/$ref" && CARGO_TARGET_DIR="$PWD/../target" cargo build -q --release --locked -p uniproxy && cp ../target/release/uniproxy "$T/uni-$ref")
  serve "$ref" ubuntu:24.04 "$T/uni-$ref" -c "$T/uni.yaml" --threads 1
done
serve nginx "$NGINX" nginx -c "$T/nginx.conf" -g 'daemon off;'
sleep 3
declare -A at
for name in "${names[@]}"; do at[$name]=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name"); done
load() { taskset -c 0,2-3 wrk -t 3 -c "${CONNS:-256}" -d "$1" --latency "http://${at[$2]}:9080/$3"; }
for name in "${names[@]}"; do load 3 "$name" 1 >/dev/null; done
for round in $(seq "${ROUNDS:-7}"); do
  for kb in "${sizes[@]}"; do
    for name in $(printf '%s\n' "${names[@]}" | shuf); do
      load 5 "$name" "$kb" | awk -v of="$kb $name" '/Requests\/sec/ {rate = $2} / 99% / {p = $2} END {print of, rate, p}'
    done
  done
  echo "round $round" >&2
done >"$T/all"
echo "| size | version | requests/s, median | least | most | p99 of the median |"
echo "|---|---|---|---|---|---|"
for kb in "${sizes[@]}"; do
  for name in "${names[@]}"; do
    awk -v kb="$kb" -v name="$name" '$1 == kb && $2 == name {print $3, $4}' "$T/all" | sort -n |
      awk -v of="| $kb KB | $name" '{r[NR] = $1; p[NR] = $2} END {m = int((NR + 1) / 2); print of " | " r[m] " | " r[1] " | " r[NR] " | " p[m] " |"}'
  done
done
