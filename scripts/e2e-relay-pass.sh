#!/usr/bin/env bash
# End-to-end check of relay access control with the real binaries. The
# server only relays for holders of a pass from device A. A issues a pass to
# B; a stranger C can then reach B through the relay, but C cannot reach A
# (neither side is authorized).
#
#   cargo build -p fileshare-server -p fileshare-daemon -p fileshare-cli
#   E2E_DIR=/some/disk/dir BIN=target/debug scripts/e2e-relay-pass.sh
set -euo pipefail
BIN=${BIN:-target/debug}; BIN=$(cd "$BIN" && pwd)
S=${E2E_DIR:-$PWD/target/e2e-pass}; PORT=${PORT:-18081}
rm -rf "$S"; mkdir -p "$S"/{srv,a/dl,b/dl,c/dl,src}; cd "$S"
pids=(); cleanup() { kill "${pids[@]}" 2>/dev/null || true; }; trap cleanup EXIT
head -c 2000000 /dev/urandom > src/f.bin
for n in a b c; do cat > $n/config.toml <<T
[transports]
tcp = false
quic = false
ice = false
relay = true
[discovery]
lan = false
mainline = false
kad = false
nostr = false
bluetooth = false
rendezvous = true
rendezvous_servers = ["ws://127.0.0.1:$PORT/v2/ws"]
T
done
daemon() { "$BIN/fileshared" --config $1/config.toml --state-dir "$S/$1/state" --download-dir "$S/$1/dl" --socket "$S/$1/sock" --name node-$1 >> $1/log 2>&1 & pids+=($!); }
fsh() { local n=$1; shift; "$BIN/fsh" --socket "$S/$n/sock" "$@"; }
id_of() { fsh $1 status | awk '/Peer ID/{print $3}'; }
daemon a; daemon b; daemon c; sleep 2
AID=$(id_of a); BID=$(id_of b); CID=$(id_of c)
cat > srv/config.toml <<T
http_bind = "127.0.0.1:$PORT"
data_dir = "$S/srv/data"
[stun]
enabled = false
[rendezvous.relay]
access = "${ACCESS:-pass}"
trusted_issuers = ["$AID"]
daily_bytes_per_peer = 100000000
T
"$BIN/fileshare-server" --config srv/config.toml >> srv/log 2>&1 & pids+=($!)
sleep 6

echo "== A issues a pass to B; B adds it"
PASS=$(fsh a relay pass issue "$BID" --days 7 --daily 50MiB --label e2e 2>/dev/null)
fsh b relay pass add "$PASS"
fsh b relay status | tee b/status.out
grep -q "authorized to relay" b/status.out
[ "${ACCESS:-pass}" != pass ] || fsh c relay status | grep -q "not authorized"

echo "== stranger C -> B (B pays)"
fsh b receive --yes > /dev/null 2>&1 & pids+=($!)
fsh c send --to "$BID" --yes src/f.bin > /dev/null
cmp src/f.bin b/dl/f.bin; echo ok
fsh b --json relay status | python3 -c '
import sys,json; s=json.load(sys.stdin)["servers"][0]["usage"]
assert s["day_bytes"] >= 2000000, s; print("B charged", s["day_bytes"], "of", s["day_limit"])'

echo "== stranger C -> A (nobody authorized) is refused"
fsh a receive --yes > /dev/null 2>&1 & pids+=($!)
ID=$(fsh c --json send --no-wait --to "$AID" src/f.bin | grep -oE '[0-9a-f]{32}')
sleep 10
[ ! -e a/dl/f.bin ] || { echo "FAIL: relayed without authorization"; exit 1; }
grep -q "relay_forbidden" c/log && echo "refused as expected (relay_forbidden)"
echo "PASS"
