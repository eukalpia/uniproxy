#!/usr/bin/env bash
# Runs every fuzz target of the fuzzed crates for N seconds each, with AddressSanitizer.
#
# Usage:
#   scripts/fuzz.sh [SECONDS] [CRATE ...]
#
#   SECONDS   time budget per target, default 60
#   CRATE     crate directory names under crates/ (default: all fuzzed crates)
#
# Needs the nightly toolchain (for -Zsanitizer=address) and cargo-fuzz:
#   rustup toolchain install nightly --profile minimal
#   cargo install cargo-fuzz
#
# Crashes, timeouts and leaks are written to crates/<crate>/fuzz/artifacts/<target>/.
# Exit status is 1 if any target failed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SECS="${1:-60}"
shift || true

if [ "$#" -gt 0 ]; then
    CRATES=("$@")
else
    CRATES=(uniproxy-core uniproxy-config uniproxy-route uniproxy-h1 uniproxy-h2 uniproxy-h2srv uniproxy-dns uniproxy-api uniproxy-spoe)
fi

if ! rustup run nightly rustc -V >/dev/null 2>&1; then
    echo "nightly toolchain not found: rustup toolchain install nightly --profile minimal" >&2
    exit 1
fi

fail=0
for crate in "${CRATES[@]}"; do
    dir="$ROOT/crates/$crate/fuzz"
    if [ ! -f "$dir/Cargo.toml" ]; then
        echo "no fuzz crate in $dir" >&2
        fail=1
        continue
    fi
    for target in $(cd "$dir" && cargo +nightly fuzz list); do
        echo "== $crate/$target (${SECS}s)"
        # -timeout=1: any single input that runs longer than one second is reported.
        if ! (cd "$dir" && cargo +nightly fuzz run "$target" -- \
            -max_total_time="$SECS" -rss_limit_mb=2048 -timeout=1); then
            echo "FAILED: $crate/$target (crash, timeout or leak; see $dir/artifacts/$target)" >&2
            fail=1
        fi
    done
done

exit "$fail"
