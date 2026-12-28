#!/usr/bin/env bash
# Prove what README.md says is proven. It takes hours, and up to 9 GB for each of
# those that are done at once. With names, only those: `check.sh groups::`
set -euo pipefail
cd "$(dirname "$0")/.."

# Without the checks for raw pointers, which this code has none of.
flags=(-Z unstable-options -Z stubbing --no-memory-safety-checks --no-assertion-reach-checks
  --output-format terse --harness-timeout 40m -j "${JOBS:-1}")
for only in "$@"; do flags+=(--harness "$only"); done
crates=(core daemon nat rendezvous bluetooth)
cargo kani "${crates[@]/#/-pfileshare-}" --lib "${flags[@]}"
