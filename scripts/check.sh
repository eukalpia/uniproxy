#!/usr/bin/env bash
# Gate before every commit: the whole workspace builds, all tests pass, clippy is clean.
# Usage: scripts/check.sh && git commit ...
#        scripts/check.sh --exclude uniproxy-foo   # skip a crate an agent is mid-way through
#        CHECK_LINUX=1 scripts/check.sh            # also the Linux container
# Tests run under cargo-nextest (see .config/nextest.toml); doc tests, which nextest does not
# run, and clippy go at the same time, once everything is built.
set -uo pipefail
cd "$(dirname "$0")/.."
command -v cargo-nextest >/dev/null || { echo "check: cargo-nextest is missing (cargo install cargo-nextest --locked)"; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

scripts/check-tests.sh || exit 1
if ! cargo nextest run --workspace "$@" --no-run >"$tmp/build" 2>&1; then
  grep -E '^error' -A8 "$tmp/build" | head -60
  echo "check: FAILED to build"
  exit 1
fi

cargo nextest run --workspace "$@" --status-level fail --final-status-level fail >"$tmp/tests" 2>&1 &
tests=$!
cargo test --workspace "$@" --doc -q --no-fail-fast >"$tmp/doc" 2>&1 &
doc=$!
cargo clippy --workspace "$@" --all-targets -q >"$tmp/clippy" 2>&1 &
lint=$!
wait $tests; tests_rc=$?
wait $doc; doc_rc=$?
wait $lint

rc=0
if [ $tests_rc -ne 0 ]; then
  grep -E '^ +(FAIL|TIMEOUT|SIG)|panicked|^error' -A4 "$tmp/tests" | head -80
  rc=1
fi
if [ $doc_rc -ne 0 ]; then
  grep -E '^error|FAILED|panicked' -A6 "$tmp/doc" | head -40
  rc=1
fi
warn=$(grep -cE '^(warning|error)' "$tmp/clippy")
if [ "$warn" -ne 0 ]; then
  grep -E '^(warning|error)' -A6 "$tmp/clippy" | head -60
  echo "check: clippy reported $warn issue(s)"
  rc=1
fi
summary=$(grep -E 'Summary' "$tmp/tests" | sed 's/^ *//')
if [ $rc -ne 0 ]; then
  echo "check: FAILED ($summary)"
  exit 1
fi
if [ "${CHECK_LINUX:-0}" = 1 ]; then
  lout=$(scripts/test-linux.sh "$@" -q --no-fail-fast 2>&1)
  lfailed=$(grep 'test result' <<<"$lout" | awk '{f+=$6} END {print f+0}')
  lerr=$(grep -c '^error' <<<"$lout")
  if [ "$lfailed" -ne 0 ] || [ "$lerr" -ne 0 ]; then
    grep -E '^error|FAILED|panicked' -A6 <<<"$lout" | head -40
    echo "check: Linux FAILED (errors=$lerr failed=$lfailed)"
    exit 1
  fi
fi
echo "check: ok ($summary; clippy clean${CHECK_LINUX:+; Linux too})"
