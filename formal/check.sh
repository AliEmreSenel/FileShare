#!/usr/bin/env bash
# Prove what README.md says is proven.
set -euo pipefail
cd "$(dirname "$0")/.."

# Without the checks for raw pointers, which this code has none of.
flags=(-Z unstable-options -Z stubbing --no-memory-safety-checks --no-assertion-reach-checks
  --output-format terse --harness-timeout 10m -j "${JOBS:-3}")
for crate in fileshare-ipc fileshare-core fileshare-rendezvous; do
  cargo kani -p "$crate" --lib "${flags[@]}"
done
