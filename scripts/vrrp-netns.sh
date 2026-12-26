#!/usr/bin/env bash
# Two machines that share an address (`vrrp`), each in a network namespace, with a bridge between them and
# a client that asks the shared address fifty times a second, over IPv4 and IPv6. One of them is killed,
# stopped, cut off and brought back; the table says for how long nobody has answered.
#
#   sudo scripts/vrrp-netns.sh target/release/uniproxy
#
# Needs root, ip, python3 and curl; with keepalived installed it also takes the place of one of the two.
# Exit status 1: something took longer than it may, or the address was at the wrong place.
set -euo pipefail

[ $# -eq 1 ] || { sed -n '2,10p' "$0"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "vrrp-netns: only root can make network namespaces" >&2; exit 2; }
PROGRAM=$(realpath "$1")
TMP=$(mktemp -d)
FAILED=0
V4=10.77.0.100 V6=fd77::100 OTHER=10.77.0.101
declare -A PID=()

cleanup() {
  local ns
  for ns in vr-n1 vr-n2 vr-cl vr-lan; do
    # shellcheck disable=SC2046
    kill -9 $(ip netns pids "$ns" 2>/dev/null) 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

in_ns() { ip netns exec "vr-$1" "${@:2}"; }

# until WHAT SECONDS COMMAND...: waits until the command succeeds.
until_true() {
  local what=$1 end=$((SECONDS + $2))
  shift 2
  until "$@"; do
    if [ $SECONDS -ge $end ]; then
      fail "$what"
      return 0
    fi
    sleep 0.05
  done
}

fail() {
  FAILED=1
  echo "FAILED: $*"
  for n in n1 n2; do
    echo "--- $n: the last lines"
    tail -n 25 "$TMP/$n.log" 2>/dev/null || true
    in_ns "$n" curl -s -m 2 http://127.0.0.1:9000/api --data-binary 'show vrrp' || true
    ip -n "vr-$n" -o addr show dev eth0 || true
  done
}

# --- the network ---

for ns in lan n1 n2 cl; do
  ip netns add "vr-$ns"
  ip -n "vr-$ns" link set lo up
done
ip -n vr-lan link add br0 type bridge forward_delay 0 mcast_snooping 0
ip -n vr-lan link set br0 up
number=1
for ns in n1 n2 cl; do
  ip link add eth0 netns "vr-$ns" type veth peer name "p-$ns" netns vr-lan
  ip -n vr-lan link set "p-$ns" master br0
  ip -n vr-lan link set "p-$ns" up
  ip -n "vr-$ns" addr add "10.77.0.$number/24" dev eth0
  ip -n "vr-$ns" addr add "fd77::$number/64" dev eth0 nodad
  ip -n "vr-$ns" link set eth0 up
  number=$((number + 1))
done

# --- what runs in it ---

cat >"$TMP/backend.py" <<'PY'
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Answer(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/slow":
            time.sleep(4)
        body = sys.argv[1].encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

ThreadingHTTPServer(("127.0.0.1", 8081), Answer).serve_forever()
PY

# A line for each question: when it was over, and who has answered (- and why, if nobody has).
cat >"$TMP/client.py" <<'PY'
import socket, sys, time

address, out = sys.argv[1], open(sys.argv[2], "w", buffering=1)
while True:
    began = time.time()
    try:
        with socket.create_connection((address, 80), timeout=0.25) as s:
            s.sendall(b"GET / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n")
            got = b""
            while more := s.recv(4096):
                got += more
        head, _, body = got.partition(b"\r\n\r\n")
        who = body.decode() if b" 200 " in head.split(b"\r\n")[0] else "- " + (head.decode("latin-1").splitlines() or ["nothing"])[0]
    except OSError as e:
        who = f"- {type(e).__name__}"
    now = time.time()
    out.write(f"{now:.3f} {who}\n")
    time.sleep(max(0.0, 0.02 - (now - began)))
PY

# The longest time without an answer since FROM, how many questions had none, and who has answered last.
cat >"$TMP/judge.py" <<'PY'
import sys

since, last, longest, lost, who = float(sys.argv[2]), None, 0.0, 0, "nobody"
for line in open(sys.argv[1]):
    at, _, said = line.rstrip("\n").partition(" ")
    if not said:
        continue  # it is being written
    at = float(at)
    if said.startswith("-"):
        lost += at >= since
        continue
    # (The answer before that time counts as the beginning of a gap.)
    if at >= since and last is not None:
        longest = max(longest, at - max(last, since))
    last, who = at, said
end = float(sys.argv[3])
if last is None or last < end:
    longest = max(longest, end - max(last or since, since))
print(f"{longest:.2f} {lost} {who}")
PY

# config NODE PRIORITY PRIORITY-OF-THE-OTHER-ADDRESS [MORE]
config() {
  cat >"$TMP/$1.yaml" <<YAML
run: { node: $1 }
listen: { http: ":80", admin: "127.0.0.1:9000" }
vrrp:
  web: { interface: eth0, id: 51, priority: $2, addresses: ["$V4/24"]${4:-} }
  web6: { interface: eth0, id: 51, priority: $2, addresses: ["$V6/64", "fe80::77/64"]${4:-} }
  other: { interface: eth0, id: 52, priority: $3, addresses: ["$OTHER/24"]${4:-} }
sites:
  "*":
    tls: off
    to: 127.0.0.1:8081
YAML
}

start() {
  # (`ip netns exec` becomes the program, so this is its number.)
  ip netns exec "vr-$1" "$TMP/$1/uniproxy" -c "$TMP/$1.yaml" --threads 1 >>"$TMP/$1.log" 2>&1 &
  PID[$1]=$!
}

worker() { pgrep -P "${PID[$1]}" | head -n 1; }
has() { [[ "$(ip -n "vr-$1" -o addr show dev eth0)" == *" $2/"* ]]; }
has_not() { ! has "$1" "$2"; }

# at NODE: the addresses are there, and only there.
at() {
  local other=n1
  [ "$1" = n1 ] && other=n2
  has "$1" "$V4" && has "$1" "$V6" && has_not "$other" "$V4" && has_not "$other" "$V6"
}
both() { has n1 "$V4" && has n2 "$V4"; }
state_is() { [[ "$(in_ns "$1" curl -s -m 2 http://127.0.0.1:9000/api --data-binary 'show vrrp web')" == *"state=$2 "* ]]; }
answers() { [[ "$(tail -n 1 "$TMP/v4")" == *" $1" && "$(tail -n 1 "$TMP/v6")" == *" $1" ]]; }

now() { date +%s.%3N; }
WORST=0
# row WHAT FROM LIMIT NODE: what the client has seen since FROM; nobody may have been silent for longer.
row() {
  local family gap lost who end verdict=ok cells=""
  end=$(now)
  for family in v4 v6; do
    read -r gap lost who < <(python3 "$TMP/judge.py" "$TMP/$family" "$2" "$end")
    cells+=" $gap s | $lost |"
    if [ "$who" != "$4" ] || python3 -c "import sys; sys.exit(not $gap > $3)"; then
      verdict="FAILED"
    fi
    WORST=$(python3 -c "print(max($WORST, $gap))")
  done
  echo "| $1 |$cells $3 s | $verdict |"
  if [ "$verdict" != ok ]; then
    fail "$1: $who has answered last, and it should be $4 after $3 s at most"
  fi
}

for n in n1 n2; do
  mkdir "$TMP/$n"
  cp "$PROGRAM" "$TMP/$n/uniproxy"
  in_ns "$n" python3 "$TMP/backend.py" "$n" &
done
config n1 150 100
config n2 100 150
start n1
start n2
until_true "the first one is not the master" 15 at n1
until_true "the second one has not the other address" 15 has n2 "$OTHER"
in_ns cl python3 "$TMP/client.py" "$V4" "$TMP/v4" &
in_ns cl python3 "$TMP/client.py" "$V6" "$TMP/v6" &
until_true "nobody answers" 15 answers n1

echo "| What happens to the machine with the address | IPv4: longest silence | lost | IPv6: longest silence | lost | may be | |"
echo "|---|---|---|---|---|---|---|"

T=$(now)
sleep 5
row "nothing" "$T" 0.5 n1

T=$(now)
kill -9 "$(worker n1)"
sleep 2
kill -HUP "${PID[n1]}"
sleep 3
at n1 || fail "a crash of the worker or a reload has moved the address"
row "its worker is killed, and it is reloaded" "$T" 1 n1

T=$(now)
# shellcheck disable=SC2046
kill -9 "${PID[n1]}" $(pgrep -P "${PID[n1]}")
until_true "the second one does not take over" 10 has n2 "$V4"
until_true "a dead process keeps the address" 10 at n2
until_true "the second one does not answer" 5 answers n2
sleep 1
row "kill -9 of all its processes" "$T" 5 n2

T=$(now)
start n1
until_true "the first one does not come back" 15 at n1
until_true "the first one does not answer" 5 answers n1
sleep 1
row "it comes back, and goes before the other one" "$T" 1 n1

T=$(now)
in_ns cl curl -s -m 20 http://10.77.0.1/slow >"$TMP/slow" &
SLOW=$!
sleep 0.5
kill -TERM "${PID[n1]}"
until_true "the second one does not take over" 5 at n2
# A request to its own address goes on, and is answered.
wait $SLOW || fail "a request to the own address of the machine was cut off"
[ "$(cat "$TMP/slow")" = n1 ] || fail "a request to the own address of the machine had a wrong answer"
wait "${PID[n1]}" || fail "it has ended with an error"
has n1 "$V4" && fail "whoever is stopped leaves the address behind"
sleep 1
row "SIGTERM" "$T" 1 n2

start n1
until_true "the first one does not come back" 15 at n1
until_true "the first one does not answer" 5 answers n1

T=$(now)
mv "$TMP/n1/uniproxy" "$TMP/n1/kept"
printf '#!/bin/sh\nexit 1\n' >"$TMP/n1/uniproxy"
chmod +x "$TMP/n1/uniproxy"
kill -9 "$(worker n1)"
until_true "the second one does not take over from one without a worker" 12 at n2
until_true "the second one does not answer" 5 answers n2
sleep 1
row "its worker cannot start" "$T" 6 n2

T=$(now)
mv "$TMP/n1/kept" "$TMP/n1/uniproxy"
until_true "the first one does not come back with its worker" 30 at n1
until_true "the first one does not answer" 5 answers n1
sleep 1
row "its worker starts again" "$T" 1 n1

T=$(now)
ip -n vr-lan link set p-n1 down
until_true "the second one does not take over from one without a cable" 12 at n2
until_true "one without a cable goes on" 5 state_is n1 initialize
sleep 1
row "its cable is pulled out" "$T" 6 n2

T=$(now)
ip -n vr-lan link set p-n1 up
until_true "the first one does not come back with its cable" 20 at n1
until_true "the first one does not answer" 5 answers n1
sleep 1
row "the cable is back" "$T" 1 n1

T=$(now)
ip -n vr-lan link set p-n1 nomaster
until_true "there are no two masters in a network of two parts" 12 both
until_true "the second one does not answer" 5 answers n2
sleep 1
row "the network falls into two parts" "$T" 5 n2

T=$(now)
ip -n vr-lan link set p-n1 master br0
until_true "two masters do not become one" 5 at n1
until_true "the first one does not answer" 5 answers n1
sleep 3
at n1 || fail "it is not the one master any more"
row "the parts are one again" "$T" 2 n1

# From here on nobody takes the address from another one. (A reload does not move it.)
T=$(now)
config n1 150 100 ", preempt: false"
config n2 100 150 ", preempt: false"
kill -HUP "${PID[n1]}" "${PID[n2]}"
sleep 3
at n1 || fail "a reload has moved the address"
kill -TERM "${PID[n1]}"
wait "${PID[n1]}" || fail "it has ended with an error"
start n1
until_true "the first one does not stand by" 10 state_is n1 backup
sleep 6
at n2 || fail "it was taken from the second one in spite of preempt: false"
row "SIGTERM, and it comes back with preempt: false" "$T" 1 n2

# keepalived in the place of the second one.
if command -v keepalived >/dev/null; then
  config n1 150 100
  kill -HUP "${PID[n1]}"
  kill -TERM "${PID[n2]}"
  wait "${PID[n2]}" || fail "it has ended with an error"
  cat >"$TMP/keepalived.conf" <<CONF
global_defs {
  vrrp_version 3
  router_id n2
}
vrrp_instance web {
  state BACKUP
  interface eth0
  virtual_router_id 51
  priority 100
  advert_int 1
  virtual_ipaddress {
    $V4/24
  }
}
vrrp_instance web6 {
  state BACKUP
  interface eth0
  virtual_router_id 51
  priority 100
  advert_int 1
  virtual_ipaddress {
    fe80::77/64
    $V6/64
  }
}
CONF
  in_ns n2 keepalived --dont-fork --log-console --vrrp --use-file "$TMP/keepalived.conf" --pid "$TMP/k.pid" --vrrp_pid "$TMP/kv.pid" >"$TMP/n2.log" 2>&1 &
  PID[n2]=$!
  until_true "the first one is not the master beside keepalived" 15 at n1
  sleep 5
  at n1 || fail "keepalived does not hear this master"
  state_is n1 master || fail "it is not the master beside keepalived"
  kill -TERM "${PID[n1]}"
  until_true "keepalived does not take over within a second or two" 3 at n2
  wait "${PID[n1]}" || fail "it has ended with an error"
  start n1
  until_true "keepalived does not yield" 15 at n1
  # shellcheck disable=SC2046
  kill -9 "${PID[n1]}" $(pgrep -P "${PID[n1]}")
  until_true "keepalived does not take over from a dead one" 10 at n2
  # It has the higher priority now, and is to be left alone.
  config n1 50 50
  start n1
  until_true "it does not stand by beside keepalived" 10 state_is n1 backup
  sleep 5
  at n2 || fail "it does not hear that keepalived is the master"
  echo
  echo "Beside keepalived ($(keepalived --version 2>&1 | head -n 1)): as with another UniProxy."
else
  echo
  echo "keepalived is not installed: not tried beside it."
fi

echo
echo "The longest silence was $WORST s."
exit $FAILED
