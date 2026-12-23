#!/usr/bin/env bash
# Compiles every fuzz target. They are no part of the workspace, so a change of an API that they
# use shows only here; hunting is for scripts/fuzz.sh and the nightly run.
set -uo pipefail
cd "$(dirname "$0")/.."
rc=0
for dir in crates/*/fuzz; do
  cargo check -q --manifest-path "$dir/Cargo.toml" --target-dir target || { echo "check-fuzz: $dir does not compile"; rc=1; }
done
exit $rc
