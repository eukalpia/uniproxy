#!/usr/bin/env bash
# Gate before every commit: the whole workspace builds, all tests pass, clippy is clean.
# Usage: scripts/check.sh && git commit ...
#        scripts/check.sh --exclude uniproxy-foo   # skip a crate an agent is mid-way through
set -uo pipefail
cd "$(dirname "$0")/.."
out=$(cargo test --workspace "$@" -q --no-fail-fast 2>&1)
errors=$(grep -c '^error' <<<"$out")
failed=$(grep 'test result' <<<"$out" | awk '{f+=$6} END {print f+0}')
passed=$(grep 'test result' <<<"$out" | awk '{s+=$4} END {print s+0}')
if [ "$errors" -ne 0 ] || [ "$failed" -ne 0 ]; then
  grep -E '^error|FAILED|panicked' -A6 <<<"$out" | head -60
  echo "check: FAILED (errors=$errors failed=$failed passed=$passed)"
  exit 1
fi
warn=$(cargo clippy --workspace "$@" --all-targets -q 2>&1 | grep -cE '^(warning|error)')
if [ "$warn" -ne 0 ]; then
  cargo clippy --workspace "$@" --all-targets -q 2>&1 | grep -E '^(warning|error)' -A6 | head -40
  echo "check: clippy reported $warn issue(s)"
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
echo "check: ok ($passed tests passed, clippy clean${CHECK_LINUX:+, Linux too})"
