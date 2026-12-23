#!/usr/bin/env bash
# The integration tests of a crate are modules of one program, tests/all.rs. A file that nothing
# names would never run, and nobody would notice: this tells about it.
set -euo pipefail
cd "$(dirname "$0")/.."
rc=0
for all in crates/*/tests/all.rs; do
  crate=$(dirname "$(dirname "$all")")
  for file in "$crate"/tests/*.rs; do
    name=$(basename "$file" .rs)
    [ "$name" = all ] && continue
    # `mod x;` with a #[path] before it is another file.
    if ! awk -v m="mod $name;" '$0 == m && prev !~ /^#\[path/ {found = 1} {prev = $0} END {exit !found}' "$all" \
      && ! grep -qF "path = \"tests/$name.rs\"" "$crate/Cargo.toml"; then
      echo "check-tests: $file is neither in $all nor a [[test]] in $crate/Cargo.toml"
      rc=1
    fi
  done
done
exit $rc
