#!/usr/bin/env bash
# Prove what README.md says is proven: `check.sh kani`, `tamarin`, `engine`,
# `modules` or `server`.
set -euo pipefail
cd "$(dirname "$0")/.."

kani() {
  # Without the checks for raw pointers, which this code has none of.
  local flags=(-Z unstable-options -Z stubbing --no-memory-safety-checks --no-assertion-reach-checks
    --output-format terse --harness-timeout 10m -j "${JOBS:-3}")
  for crate in fileshare-ipc fileshare-core; do
    cargo kani -p "$crate" --lib "${flags[@]}"
  done
}

engine() {
  # Optimised, as these go through hundreds of thousands of states, but with
  # all of its own checks.
  cargo test --config profile.dev.package.fileshare-core.opt-level=2 \
    -p fileshare-core --lib engine::ideal -- --ignored --nocapture --test-threads=1
}

modules() {
  cargo test -p fileshare-daemon --lib module_host::ideal -- \
    --ignored --nocapture --test-threads=1
}

server() {
  cargo test --config profile.dev.package.fileshare-rendezvous.opt-level=2 \
    -p fileshare-rendezvous --lib server::ideal -- --ignored --nocapture --test-threads=1
  cargo test --config profile.dev.package.fileshare-nat.opt-level=2 \
    -p fileshare-nat --lib server::ideal -- --ignored --nocapture
}

# What came of the lemmas in <model>, with these [option]s.
prove() {
  local model=$1
  shift
  tamarin-prover "$@" --derivcheck-timeout=0 "formal/tamarin/$model.spthy" \
    +RTS "-N${CORES:-4}" -RTS | grep -E "^  [a-z_]+ \((all-traces|exists-trace)\)"
}

tamarin() {
  local model out
  for model in files login handshake; do
    echo "== $model"
    out=$(prove "$model" --prove)
    echo "$out"
    if grep -v ": verified" <<<"$out"; then exit 1; fi
  done
  echo "== with a rule missing, it has to find the attack"
  breaks files BARE_SIGNATURES only_what_was_offered_is_accepted falsified
  breaks files UNCHECKED_CHUNKS what_is_stored_was_sent falsified
  breaks login ANY_NAME nobody_else_gets_in_by_name falsified
  breaks handshake UNBOUND_OFFER someone_in_between_makes_it_worse verified
}

# breaks <model> <missing rule> <lemma> <what comes of it>
breaks() {
  prove "$1" "--prove=$3" "-D=$2" --stop-on-trace=SEQDFS | grep "^  $3 .*: $4"
}

"$1"
