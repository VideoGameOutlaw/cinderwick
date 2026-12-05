#!/bin/sh
# Switches on each planted verifier bug in turn and shows that the soundness
# fuzzer finds an accepted program that faults. Exits non-zero if a bug is missed.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}
cargo build --manifest-path "$root/Cargo.toml" --release -p cinderwick
bin="$target/release/cinderwick"
missed=0
for bug in tnum-add-carry alu32-bounds branch-wrong-side prune-wider-range pkt-not-invalidated null-check-both prune-misc-spill; do
  out=$("$bin" fuzz --programs 5000 --inputs 64 --seed 1 --bug "$bug" --stop || true)
  line=$(printf '%s\n' "$out" | grep -m1 'first violation' || true)
  if [ -n "$line" ]; then
    printf '%-20s caught: %s\n' "$bug" "$(printf '%s\n' "$out" | head -1 | cut -d';' -f1)"
    printf '%-20s   %s\n' "" "$line"
  else
    printf '%-20s MISSED\n' "$bug"
    missed=1
  fi
done
echo "clean verifier:"
"$bin" fuzz --programs 3000 --inputs 64 --seed 1 | head -1
exit $missed
