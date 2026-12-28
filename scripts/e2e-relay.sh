#!/usr/bin/env bash
# End-to-end check with the real binaries: one fileshare-server and two
# daemons that can only reach each other through the server's relay.
# Pairs by code, sends a folder, then sends a large file while pausing,
# killing the server and killing the receiver daemon, and verifies bytes.
#
#   cargo build -p fileshare-server -p fileshare-daemon -p fileshare-cli
#   E2E_DIR=/some/disk/dir BIN=target/debug scripts/e2e-relay.sh
set -euo pipefail
BIN=${BIN:-target/debug}; BIN=$(cd "$BIN" && pwd)
S=${E2E_DIR:-$PWD/target/e2e}; PORT=${PORT:-18080}; SIZE_MB=${SIZE_MB:-200}
rm -rf "$S"; mkdir -p "$S"/{srv,a/dl,b/dl,src/folder/sub}; cd "$S"
pids=(); cleanup() { kill "${pids[@]}" 2>/dev/null || true; }; trap cleanup EXIT
head -c 3000000 /dev/urandom > src/folder/big.bin; echo hello > src/folder/sub/hi.txt
head -c $((SIZE_MB * 1000000)) /dev/urandom > src/large.bin
cat > srv/config.toml <<T
http_bind = "127.0.0.1:$PORT"
data_dir = "$S/srv/data"
[stun]
enabled = false
T
for n in a b; do cat > $n/config.toml <<T
[transports]
tcp = false
quic = false
ice = false
webrtc = false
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
server() { "$BIN/fileshare-server" --config srv/config.toml >> srv/log 2>&1 & SRV=$!; pids+=($SRV); }
daemon() { "$BIN/fileshared" --config $1/config.toml --state-dir "$S/$1/state" --download-dir "$S/$1/dl" --socket "$S/$1/sock" --name node-$1 >> $1/log 2>&1 & eval "D_$1=$!"; pids+=($!); }
fsh() { local n=$1; shift; "$BIN/fsh" --socket "$S/$n/sock" "$@"; }
server; sleep 1; daemon a; daemon b; sleep 3

echo "== pair by code and send a folder"
fsh b receive --code --yes > b/recv.out 2>&1 & pids+=($!); sleep 3
CODE=$(grep -oE '[0-9]+-[a-z]+-[a-z]+-[a-z]+' b/recv.out | head -1)
fsh a send --to "$CODE" --yes src/folder > /dev/null
sleep 2; cmp src/folder/big.bin b/dl/folder/big.bin; cmp src/folder/sub/hi.txt b/dl/folder/sub/hi.txt; echo ok

echo "== large transfer with pause, server crash and receiver crash"
BID=$(fsh b status | awk '/Peer ID/{print $3}')
fsh b receive --yes > /dev/null 2>&1 & pids+=($!)
ID=$(fsh a --json send --no-wait --to "$BID" src/large.bin | grep -oE '[0-9a-f]{32}')
done_() { fsh b --json show "$ID" 2>/dev/null | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["status"]["state"],d["bytes_done"])' || echo "down"; }
sleep 5; echo "progress: $(done_)"
fsh b pause "$ID" > /dev/null
# What was on its way still arrives.
for _ in $(seq 1 10); do a=$(done_); sleep 1; [ "$a" = "$(done_)" ] && break; done
sleep 3; b=$(done_); echo "paused: $a -> $b"; [ "$a" = "$b" ]; [ "${b%% *}" = active ]
fsh b resume "$ID" > /dev/null; sleep 3
kill $SRV; sleep 5; echo "server down: $(done_)"; server; sleep 8; echo "server back: $(done_)"
kill $D_b; sleep 3; daemon b; sleep 6; echo "receiver restarted: $(done_)"
for _ in $(seq 1 120); do case "$(done_)" in completed*) break;; esac; sleep 2; done
echo "final: $(done_)"; cmp src/large.bin b/dl/large.bin; echo "PASS: byte-identical"
