#!/usr/bin/env bash
# Стенд: прогон сценариев против прокси или против nginx напрямую.
#
#   bench/run.sh <haproxy|uniproxy|nginx|caddy|traefik|envoy|nginx-direct> [--duration 30] [--connections 256] [--repeat 1]
#                [--ref HEAD] [--label имя] [--only site,many,log,tcp,tls,h3,files]
#
# nginx-direct бьёт в бэкенд мимо прокси: это потолок стенда.
# --ref REF: коммит UniProxy, который собирается и меряется. --label: имя вместо uniproxy в путях
# результатов (сравнение двух версий: bench/ab.py). STAND_ENV: другой файл раскладки CPU.
# --only: части набора через запятую — один сайт, 500 сайтов, журнал, L4, HTTPS, HTTP/3 (не по умолчанию:
#   клиент собирается несколько минут), файлы с диска.
# --repeat N: весь набор сценариев N раз подряд; в таблице медиана и разброс.
# Результаты:
#   bench/results/<дата>-<host>-<proxy>.md      подробный отчёт прокси;
#   bench/results/<дата>-<host>-comparison.md   таблица сравнения по всем прокси с сырыми данными за эту дату;
#   bench/results/raw/<дата>-<host>-<proxy>/    сырой вывод инструментов (нужен для сравнения).
# Контейнеры остаются запущенными; остановка: docker compose -f bench/compose.yaml -p uniproxy-bench down -v
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$BENCH_DIR/.." && pwd)"
cd "$BENCH_DIR"
mkdir -p .gen # иначе каталог создаст Docker, от имени root

PROXY="${1:?usage: run.sh <haproxy|uniproxy|nginx|caddy|traefik|envoy|nginx-direct> [--duration N] [--connections N] [--repeat N]}"
shift
DURATION=30
CONN=256
REPEAT=1
REF=HEAD
LABEL=""
ONLY=site,many,log,tcp,tls,files
while [[ $# -gt 0 ]]; do
  case "$1" in
    --duration) DURATION="$2"; shift 2 ;;
    --connections) CONN="$2"; shift 2 ;;
    --repeat) REPEAT="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    *) echo "неизвестный аргумент: $1" >&2; exit 2 ;;
  esac
done

set -a
# shellcheck disable=SC1091
. "${STAND_ENV:=$BENCH_DIR/stand.env}"
export STAND_ENV
set +a

# Сборка и конфиг по прокси. Контекст сборки: для uniproxy — корень репозитория.
case "$PROXY" in
  haproxy)
    export PROXY_IMPL=haproxy PROXY_CONTEXT=./proxies/haproxy PROXY_DOCKERFILE=Dockerfile
    CFG_FILE=haproxy.cfg ;;
  uniproxy)
    # Сборка из HEAD: архив коммита + Dockerfile из дерева bench/ (bench пока не закоммичен).
    UNI_SRC="$(mktemp -d "${TMPDIR:-/tmp}/uniproxy-src.XXXXXX")"
    trap 'rm -rf "$UNI_SRC"' EXIT
    git -C "$REPO_DIR" archive "$REF" | tar -x -C "$UNI_SRC"
    mkdir -p "$UNI_SRC/bench/proxies/uniproxy"
    cp "$BENCH_DIR/proxies/uniproxy/Dockerfile" "$BENCH_DIR/proxies/uniproxy/Dockerfile.dockerignore" "$UNI_SRC/bench/proxies/uniproxy/"
    export PROXY_IMPL=uniproxy PROXY_CONTEXT="$UNI_SRC" PROXY_DOCKERFILE="$UNI_SRC/bench/proxies/uniproxy/Dockerfile"
    CFG_FILE=uniproxy.yaml ;;
  nginx | caddy | traefik | envoy)
    export PROXY_IMPL="$PROXY" PROXY_CONTEXT="./proxies/$PROXY" PROXY_DOCKERFILE=Dockerfile
    case "$PROXY" in nginx) CFG_FILE=nginx.conf ;; caddy) CFG_FILE=Caddyfile ;; *) CFG_FILE="$PROXY.yaml" ;; esac ;;
  nginx-direct)
    export PROXY_IMPL=haproxy PROXY_CONTEXT=./proxies/haproxy PROXY_DOCKERFILE=Dockerfile
    CFG_FILE=haproxy.cfg ;;
  *) echo "неизвестный прокси: $PROXY (есть: haproxy, uniproxy, nginx, caddy, traefik, envoy, nginx-direct)" >&2; exit 2 ;;
esac
for part in ${ONLY//,/ }; do
  case "$part" in site | many | log | tcp | tls | h3 | files) ;; *) echo "неизвестная часть: $part (есть: site, many, log, tcp, tls, h3, files)" >&2; exit 2 ;; esac
done
PROXY_THREADS="$(python3 "$BENCH_DIR/gen.py" --proxy-threads)"
export PROXY_THREADS

THREADS="$(python3 "$BENCH_DIR/gen.py" --client-threads)"  # -t для wrk: число CPU клиента. oha: -c соединений, -p 10 на соединение
DC=(docker compose -f "$BENCH_DIR/compose.yaml" -p uniproxy-bench)
STAMP="$(date +%F)"
HOST="$(hostname -s)"
LABEL="${LABEL:-$PROXY}"
OUT="$BENCH_DIR/results/${STAMP}-${HOST}-${LABEL}.md"
COMPARISON="$BENCH_DIR/results/${STAMP}-${HOST}-comparison.md"
RAW="$BENCH_DIR/results/raw/${STAMP}-${HOST}-${LABEL}"
rm -rf "$RAW"
mkdir -p "$RAW"
CUR=""  # каталог текущего прогона

# Порты контракта: 8080 HTTP/1.1 (у UniProxy там же h2c), 8081 h2c у haproxy, 8090 TCP (L4). Бэкенд: backend:8080.
H1_URL="http://proxy:8080/"
TCP_URL="http://proxy:8090/"
TLS_AT=site1.test:8443 # имя прокси в сети стенда: оно же в SNI
H2_AUTH_PORT=8081
WARMUP=5                   # прогрев: та же нагрузка, вывод отбрасывается

log() { echo "[$(date +%H:%M:%S)] $*" >&2; }

# Ждём HTTP 200 по URL с Host: site1.test.
wait_url() { # $1 = URL
  local tries=0 code
  until code="$("${DC[@]}" exec -T client curl -sk -o /dev/null -w '%{http_code}' -H 'Host: site1.test' "$1" 2>/dev/null)" && [[ "$code" == 200 ]]; do
    tries=$((tries + 1))
    if [[ $tries -gt 60 ]]; then log "прокси не ответил 200 на $1"; "${DC[@]}" logs proxy | tail -30 >&2; exit 1; fi
    sleep 0.5
  done
}

# Все сайты маршрутизируются: каждый Host даёт 200 по HTTP/1.1 (и по h2c, если прокси его умеет).
check_routes() { # $1 = число сайтов, $2 = h1 | h1h2
  local n=$1 mode=$2 out
  out="$("${DC[@]}" exec -T client sh -c '
    n='"$n"'; mode='"$mode"'; bad=0
    for i in $(seq 1 $n); do
      c1=$(curl -s -o /dev/null -w "%{http_code}" -H "Host: site$i.test" http://proxy:8080/)
      c2=200
      if [ "$mode" = h1h2 ]; then c2=$(curl -s -o /dev/null -w "%{http_code}" --http2-prior-knowledge -H "Host: site$i.test" http://proxy:'"$H2_AUTH_PORT"'/); fi
      if [ "$c1" != 200 ] || [ "$c2" != 200 ]; then bad=$((bad+1)); echo "site$i h1=$c1 h2=$c2"; fi
    done
    echo "checked=$n mode=$mode bad=$bad"')"
  echo "$out" | tail -1
  if ! echo "$out" | grep -q 'bad=0$'; then
    echo "$out" | head -20 >&2
    log "проверка маршрутов не пройдена"; exit 1
  fi
}

# Запуск прокси с нужным конфигом. $1 = sites (1|500), $2 = log (on|off), $3 = mode (см. gen.py).
start_proxy() {
  python3 "$BENCH_DIR/gen.py" --proxy "$PROXY" --sites "$1" --log "$2" --mode "$3" \
    --out "$BENCH_DIR/.gen/$CFG_FILE"
  "${DC[@]}" up -d --no-build --force-recreate proxy >/dev/null
  case "$3" in tcp) wait_url "$TCP_URL" ;; tls | h3 | files-tls) wait_url "https://$TLS_AT/" ;; *) wait_url "$H1_URL" ;; esac
}

cpu_sample() { # $1 = файл вывода; снимок docker stats в середине прогона
  sleep $((DURATION / 2))
  # shellcheck disable=SC2046
  docker stats --no-stream --format '{{.Name}} CPU {{.CPUPerc}} MEM {{.MemUsage}}' $("${DC[@]}" ps -q) >"$1" 2>&1 || true
}

# Ячейка, которой нет в этом прокси: пишем маркер, в таблице будет «не реализовано».
na_cell() { # $1 = ячейка, $2 = причина
  log "$1: не реализовано ($2)"
  echo "NOT_IMPLEMENTED: $2" >"$CUR/$1.txt"
}

wrk_run() { # $1 = ячейка, $2 = URL, $3 = сайтов, $4 = путь
  local cell=$1 url=$2 sites=$3 path=$4
  log "wrk $cell (sites=$sites path=$path)"
  "${DC[@]}" exec -T -e SITES="$sites" -e REQ_PATH="$path" client \
    wrk -t"$THREADS" -c"$CONN" -d"${WARMUP}s" --latency -s /bench/rotate.lua "$url" >/dev/null 2>&1
  "${DC[@]}" exec -T -e SITES="$sites" -e REQ_PATH="$path" client \
    wrk -t"$THREADS" -c"$CONN" -d"${DURATION}s" --latency -s /bench/rotate.lua "$url" \
    >"$CUR/$cell.txt" 2>&1 &
  local p=$!
  cpu_sample "$CUR/cpu_$cell.txt" &
  local s=$!
  wait "$p"; wait "$s" || true
  grep -E 'Requests/sec|99%' "$CUR/$cell.txt" >&2 || true
}

# HTTP/2 по h2c через oha. Файл URL для N сайтов: .gen/h2-urls-N.txt (в клиенте /cfg).
# --connect-to направляет соединение на proxy:8081; :authority = siteN.test (порт 80 по умолчанию).
h2_urls_file() { # $1 = сайтов, $2 = путь
  local n=$1 f="$BENCH_DIR/.gen/h2-urls-$1.txt" i
  mkdir -p "$BENCH_DIR/.gen"
  : >"$f"
  for ((i = 1; i <= n; i++)); do echo "http://site${i}.test$2" >>"$f"; done
  echo "$f"
}

h2_run() { # $1 = ячейка, $2 = сайтов, $3 = путь (по умолчанию /)
  local cell=$1 sites=$2 connect=() i
  h2_urls_file "$sites" "${3:-/}" >/dev/null
  for ((i = 1; i <= sites; i++)); do connect+=(--connect-to "site${i}.test:80:proxy:${H2_AUTH_PORT}"); done
  log "oha $cell (sites=$sites)"
  local common=(oha --no-tui --http-version 2 -c "$CONN" -p 10 --urls-from-file "/cfg/h2-urls-$sites.txt" "${connect[@]}")
  "${DC[@]}" exec -T client "${common[@]}" -z "${WARMUP}s" >/dev/null 2>&1
  "${DC[@]}" exec -T client "${common[@]}" -z "${DURATION}s" >"$CUR/$cell.txt" 2>&1 &
  local p=$!
  cpu_sample "$CUR/cpu_$cell.txt" &
  local s=$!
  wait "$p"; wait "$s" || true
  grep -E 'Requests/sec|responses' "$CUR/$cell.txt" >&2 || true
}

# Один сайт по HTTPS через oha: $1 = ячейка, дальше свои ключи oha.
tls_oha() {
  local cell=$1; shift
  log "oha $cell"
  local common=(oha --no-tui --insecure -c "$CONN" --connect-to "site1.test:443:$TLS_AT" "$@" https://site1.test/)
  "${DC[@]}" exec -T client "${common[@]}" -z "${WARMUP}s" >/dev/null 2>&1
  "${DC[@]}" exec -T client "${common[@]}" -z "${DURATION}s" >"$CUR/$cell.txt" 2>&1 &
  local p=$!
  cpu_sample "$CUR/cpu_$cell.txt" &
  local s=$!
  wait "$p"; wait "$s" || true
  grep -E 'Requests/sec|responses' "$CUR/$cell.txt" >&2 || true
}

# Полные рукопожатия без запросов: oha и wrk возобновляют сессии, openssl s_time -new — нет.
# 32 процесса, каждый открывает соединения одно за другим.
tls_handshakes() {
  local cell=tls_handshake
  log "openssl s_time $cell"
  "${DC[@]}" exec -T -e AT="$TLS_AT" -e FOR="$DURATION" client sh -c '
    for i in $(seq 32); do openssl s_time -connect "$AT" -new -time "$FOR" 2>/dev/null & done; wait' \
    >"$CUR/$cell.out" 2>&1 &
  local p=$!
  cpu_sample "$CUR/cpu_$cell.txt" &
  local s=$!
  wait "$p"; wait "$s" || true
  # "2048 connections in 10 real seconds, 0 bytes read per connection"
  awk '/connections in .* real seconds/ { n += $1; t = $4 > t ? $4 : t } END { printf "Requests/sec: %.2f\n", t ? n / t : 0 }' \
    "$CUR/$cell.out" | tee "$CUR/$cell.txt" >&2
}

mem_snapshot() { # RSS всех процессов прокси (мастер + рабочий у UniProxy) и docker stats после 500-сайтового прогона
  {
    # Сумма Pss по всем процессам прокси (у UniProxy это мастер и рабочий): страницы общего
    # бинарника делятся между процессами, а не считаются дважды, как в сумме VmRSS.
    # Строка называется VmRSS для report.py; для одного процесса Pss почти равен RSS.
    "${DC[@]}" exec -T proxy sh -c 't=0; for d in /proc/[0-9]*; do case "$(sed -n "s/^Name:[[:space:]]*//p" "$d/status" 2>/dev/null)" in uniproxy|haproxy|nginx|caddy|traefik|envoy) v=$(sed -n "s/^Pss:[[:space:]]*\([0-9]*\).*/\1/p" "$d/smaps_rollup"); t=$((t+${v:-0}));; esac; done; echo "VmRSS: $t kB"'
    echo "docker_stats=$(docker stats --no-stream --format '{{.MemUsage}}' "$("${DC[@]}" ps -q proxy)")"
  } >"$CUR/mem.txt"
}

# ---- сценарии ----

# Части набора (--only); каждая сама поднимает прокси со своим конфигом.

part_site() {
  log "HTTP, 1 сайт"
  start_proxy 1 off http
  check_routes 1 h1h2
  wrk_run h1_1site "$H1_URL" 1 "/"
  h2_run h2_1site 1
}

part_many() {
  log "HTTP, 500 сайтов"
  start_proxy 500 off http
  check_routes 500 h1h2
  wrk_run h1_500 "$H1_URL" 500 "/"
  h2_run h2_500 500
  wrk_run file64k_500 "$H1_URL" 500 "/64k"
  mem_snapshot
}

part_log() {
  # Журнал доступа в stdout у обоих: тот же способ вывода для честного сравнения.
  log "HTTP, 500 сайтов, с журналом"
  start_proxy 500 on http
  check_routes 500 h1
  wrk_run h1_500_log "$H1_URL" 500 "/"
}

part_tcp() {
  if [[ "$PROXY" == caddy ]]; then na_cell tcp_1site "TCP нет в стандартной сборке Caddy"; return; fi
  log "TCP (L4), 1 сайт"
  start_proxy 1 off tcp
  wrk_run tcp_1site "$TCP_URL" 1 "/"
}

part_tls() {
  log "HTTPS, 1 сайт"
  make_cert
  start_proxy 1 off tls
  echo "tls=$("${DC[@]}" exec -T client sh -c "openssl s_client -connect $TLS_AT -servername site1.test -brief </dev/null 2>&1" | grep -E 'Protocol|Ciphersuite|Peer Temp Key|Server Temp Key' | tr '\n' ' ')" | tee -a "$RAW/meta.txt" >&2
  wrk_run tls_h1 "https://$TLS_AT/" 1 "/"
  tls_oha tls_h2 --http-version 2 -p 10
  wrk_run tls_64k "https://$TLS_AT/64k" 1 "/64k"
  tls_oha tls_close --disable-keepalive
  tls_handshakes
}

# Один сайт по HTTP/3: $1 = ячейка, $2 = путь, дальше свои ключи oha.
h3_oha() {
  local cell=$1 path=$2; shift 2
  log "oha $cell"
  local common=(oha --no-tui --insecure --http-version 3 --connect-to "site1.test:443:$TLS_AT" "$@" "https://site1.test$path")
  "${DC[@]}" exec -T client3 "${common[@]}" -z "${WARMUP}s" >/dev/null 2>&1
  "${DC[@]}" exec -T client3 "${common[@]}" -z "${DURATION}s" >"$CUR/$cell.txt" 2>&1 &
  local p=$!
  cpu_sample "$CUR/cpu_$cell.txt" &
  local s=$!
  wait "$p"; wait "$s" || true
  grep -E 'Requests/sec|responses' "$CUR/$cell.txt" >&2 || true
  grep -h 'proxy' "$CUR/cpu_$cell.txt" >&2 || true
}

part_h3() {
  case "$PROXY" in uniproxy | nginx | haproxy | caddy) ;; *)
    for cell in h3 h3_64k; do na_cell "$cell" "HTTP/3 на стенде не настроен"; done
    return ;;
  esac
  log "HTTP/3, 1 сайт"
  make_cert
  "${DC[@]}" --profile h3 up -d --build client3 >/dev/null
  start_proxy 1 off h3
  # Ответы на запросы, а не ошибки: иначе скорость ни о чём не говорит.
  "${DC[@]}" exec -T client3 oha --no-tui --insecure --http-version 3 --connect-to "site1.test:443:$TLS_AT" -n 20 -c 2 https://site1.test/ | tee "$CUR/h3_check.txt" | grep -q '\[200\] 20 responses' ||
    { cat "$CUR/h3_check.txt" >&2; "${DC[@]}" logs proxy | tail -20 >&2; log "HTTP/3 не отвечает"; exit 1; }
  h3_oha h3 / -c 64 -p 10
  h3_oha h3_64k /64k -c 32 -p 4
}

# Файлы с диска, без бэкенда. HAProxy, Traefik и Envoy этого не умеют.
part_files() {
  local cell size
  case "$PROXY" in uniproxy | nginx | caddy) ;; *)
    for cell in disk_1k disk_16k disk_64k disk_10m h2_disk_1k tls_disk_64k; do na_cell "$cell" "файлы с диска: нет"; done
    return ;;
  esac
  log "файлы с диска, 1 сайт"
  mkdir -p .gen/www
  for size in 1024 16384 65536 10485760; do
    [[ -s ".gen/www/$size.txt" ]] || python3 -c 'import sys; sys.stdout.write(("uniproxy bench " * (int(sys.argv[1]) // 15 + 1))[:int(sys.argv[1])])' "$size" >".gen/www/$size.txt"
  done
  cp .gen/www/1024.txt .gen/www/index.html
  chmod -R a+rX .gen/www
  start_proxy 1 off files
  check_routes 1 h1h2
  # Ответ — тот самый файл, а не страница ошибки.
  for size in 1024 16384 65536 10485760; do
    [[ "$("${DC[@]}" exec -T client curl -s -H 'Host: site1.test' "http://proxy:8080/$size.txt" | wc -c | tr -d ' ')" == "$size" ]] || { log "файл $size.txt отдан не целиком"; exit 1; }
  done
  wrk_run disk_1k "$H1_URL" 1 /1024.txt
  wrk_run disk_16k "$H1_URL" 1 /16384.txt
  wrk_run disk_64k "$H1_URL" 1 /65536.txt
  wrk_run disk_10m "$H1_URL" 1 /10485760.txt
  h2_run h2_disk_1k 1 /1024.txt
  make_cert
  start_proxy 1 off files-tls
  wrk_run tls_disk_64k "https://$TLS_AT/" 1 /65536.txt
}

# Сертификат стенда: ECDSA P-256, как у Let's Encrypt. Ключ одноразовый, его читает любой прокси.
make_cert() {
  local gen="$BENCH_DIR/.gen"
  [[ -s "$gen/site.pem" ]] && return
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj /CN=site1.test \
    -addext subjectAltName=DNS:site1.test -keyout "$gen/site.key" -out "$gen/site.crt" 2>/dev/null
  cat "$gen/site.crt" "$gen/site.key" >"$gen/site.pem"
  chmod 644 "$gen"/site.*
}

scenarios() {
  local part
  for part in ${ONLY//,/ }; do "part_$part"; done
}

scenarios_nginx_direct() {
  # Host не важен для nginx; только HTTP/1.1 и файл. Без h2, журнала и TCP.
  wrk_run h1_1site "http://backend:8080/" 1 "/"
  wrk_run h1_500 "http://backend:8080/" 500 "/"
  wrk_run file64k_500 "http://backend:8080/64k" 500 "/64k"
}

# ---- метаданные ----
REV="$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo '?')"
DIRTY="$(git -C "$REPO_DIR" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
{
  echo "proxy=$PROXY"
  echo "date=$STAMP"
  echo "host=$HOST"
  echo "repeats=$REPEAT"
  echo "duration=$DURATION"
  echo "connections=$CONN"
  echo "threads=$THREADS"
  echo "cpuset=клиент $CPUSET_CLIENT / прокси $CPUSET_PROXY ($PROXY_THREADS потоков) / бэкенд $CPUSET_BACKEND"
  echo "host_cpus=macOS $(sysctl -n hw.ncpu 2>/dev/null || echo '?') CPU; Docker VM $(docker info --format '{{.NCPU}}') CPU, $(docker info --format '{{.MemTotal}}') байт"
  echo "client_tools=$("${DC[@]}" exec -T client wrk --version 2>&1 | head -1); oha $("${DC[@]}" exec -T client oha --version | awk '{print $2}')"
  echo "repo=$REV, незакоммиченных изменений в дереве: $DIRTY (сборка прокси берёт дерево на момент запуска)"
} >"$RAW/meta.txt"

log "поднимаю бэкенд и клиент"
"${DC[@]}" up -d --build backend client >/dev/null
echo "backend_version=$("${DC[@]}" exec -T backend nginx -v 2>&1)" >>"$RAW/meta.txt"

case "$PROXY" in
  haproxy)
    "${DC[@]}" up -d --build proxy >/dev/null
    echo "proxy_version=$("${DC[@]}" exec -T proxy haproxy -v | head -1)" >>"$RAW/meta.txt"
    echo "direct=нет (трафик через прокси)" >>"$RAW/meta.txt" ;;
  nginx | caddy | traefik | envoy)
    "${DC[@]}" up -d --build proxy >/dev/null
    echo "proxy_version=$PROXY, $(sed -n 's/^FROM //p' "$BENCH_DIR/proxies/$PROXY/Dockerfile")" >>"$RAW/meta.txt"
    echo "direct=нет (трафик через прокси)" >>"$RAW/meta.txt" ;;
  uniproxy)
    "${DC[@]}" up -d --build proxy >/dev/null
    echo "proxy_version=UniProxy, сборка из коммита $REV (archive HEAD)" >>"$RAW/meta.txt"
    echo "direct=нет (трафик через прокси)" >>"$RAW/meta.txt" ;;
  nginx-direct)
    echo "proxy_version=не запускался" >>"$RAW/meta.txt"
    echo "direct=бэкенд nginx напрямую, без прокси (потолок стенда)" >>"$RAW/meta.txt" ;;
esac

for ((rep = 1; rep <= REPEAT; rep++)); do
  CUR="$RAW/run$rep"
  mkdir -p "$CUR"
  log "=== прогон $rep из $REPEAT ==="
  uptime | sed 's/.*load averages\?: //' >"$CUR/load.txt"
  case "$PROXY" in
    haproxy) scenarios ;;
    # h2c (prior knowledge) у остальных на том же порту, что и HTTP/1.1.
    uniproxy | nginx | caddy | traefik | envoy) H2_AUTH_PORT=8080 scenarios ;;
    nginx-direct) scenarios_nginx_direct ;;
  esac
done

# Подробный отчёт прокси и сравнение со всеми прокси этой даты, у которых есть сырые данные.
python3 "$BENCH_DIR/report.py" --raw "$RAW" --out "$OUT" || log "есть ПРОВЕРКА НЕ ПРОЙДЕНА, см. $OUT"
RAWS=()
for p in haproxy uniproxy nginx caddy traefik envoy nginx-direct; do
  d="$BENCH_DIR/results/raw/${STAMP}-${HOST}-${p}"
  [[ -f "$d/meta.txt" ]] && RAWS+=(--raw "$d")
done
if [[ ${#RAWS[@]} -gt 2 ]]; then
  python3 "$BENCH_DIR/report.py" "${RAWS[@]}" --out "$COMPARISON" || log "сравнение: есть ПРОВЕРКА НЕ ПРОЙДЕНА"
  log "сравнение: $COMPARISON"
fi
log "готово: $OUT"
