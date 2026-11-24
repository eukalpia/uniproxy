#!/usr/bin/env bash
# Runs `cargo test` inside a Linux container (epoll backend).
# Usage: scripts/test-linux.sh [cargo test args...]   e.g. scripts/test-linux.sh -p uniproxy-buf
# Without args tests the whole workspace. Builds go to target/linux inside the project.
set -euo pipefail

cd "$(dirname "$0")/.."

args=("$@")
if [ ${#args[@]} -eq 0 ]; then
    args=(--workspace)
fi

exec docker run --rm \
    -v "$PWD":/src -w /src \
    -e CARGO_TARGET_DIR=/src/target/linux \
    -v uniproxy-cargo:/usr/local/cargo/registry \
    rust:1-bookworm \
    cargo test "${args[@]}"
