#!/usr/bin/env bash
# What the compiler does not tell.
#
# The integration tests of a crate are modules of one program, tests/all.rs. A file that nothing
# names would never run, and nobody would notice. And unsafe code is for uniproxy-io alone.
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
for root in crates/*/src/lib.rs crates/*/src/main.rs; do
  if [ "$root" != crates/uniproxy-io/src/lib.rs ] && ! grep -q '^#!\[forbid(unsafe_code)\]' "$root"; then
    echo "check-tests: $root does not say #![forbid(unsafe_code)]"
    rc=1
  fi
done
exit $rc
