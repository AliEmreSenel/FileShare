#!/usr/bin/env bash
# Prove what README.md says is proven. It takes hours, and up to 9 GB for each of
# those that are done at once. With names, only those: `check.sh groups::`
set -euo pipefail
cd "$(dirname "$0")/.."

# Without the checks for raw pointers, which this code has none of.
flags=(-Z unstable-options -Z stubbing --no-memory-safety-checks --no-assertion-reach-checks
  --output-format terse --harness-timeout 40m -j "${JOBS:-1}")
for only in "$@"; do flags+=(--harness "$only"); done
crates=(core daemon discovery nat rendezvous bluetooth)
# A proof that never gets as far as what it's about proves nothing, but Kani lets that pass.
cargo kani "${crates[@]/#/-pfileshare-}" --lib "${flags[@]}" | awk '
  { print }
  / cover properties satisfied/ && $2 != $4 { bad = 1; print "It never gets that far." }
  END { exit bad }'
