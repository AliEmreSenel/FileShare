#!/usr/bin/env bash
# End-to-end check of peer relays with the real binaries.
#
# R serves as a relay (serve = "auto": it asks the rendezvous server to dial
# it back before advertising). B is "behind NAT": no direct transports and
# no server relay, only R, which it uses with a pass R issued. Stranger C
# finds B through the rendezvous server and reaches it only through R.
#
#   cargo build -p fileshare-server -p fileshare-daemon -p fileshare-cli
#   E2E_DIR=/some/disk/dir BIN=target/debug scripts/e2e-peer-relay.sh
set -euo pipefail
BIN=${BIN:-target/debug}; BIN=$(cd "$BIN" && pwd)
S=${E2E_DIR:-$PWD/target/e2e-peer}; PORT=${PORT:-18082}; RPORT=${RPORT:-18083}
rm -rf "$S"; mkdir -p "$S"/{srv,r/dl,b/dl,c/dl,src}; cd "$S"
pids=(); cleanup() { kill "${pids[@]}" 2>/dev/null || true; }; trap cleanup EXIT
head -c 3000000 /dev/urandom > src/f.bin
WS="ws://127.0.0.1:$PORT/v2/ws"
cat > srv/config.toml <<T
http_bind = "127.0.0.1:$PORT"
data_dir = "$S/srv/data"
[stun]
enabled = false
T
common() { cat <<T
[discovery]
lan = false
mainline = false
kad = false
nostr = false
bluetooth = false
rendezvous = true
rendezvous_servers = ["$WS"]
T
}
{ echo '[transports]'; echo 'tcp = false'; echo 'quic = false'; echo 'ice = false'; echo 'webrtc = false'; echo 'relay = false'; common
  echo '[relay]'; echo 'serve = "auto"'; echo "listen = \"127.0.0.1:$RPORT\""; echo 'advertise = false'; } > r/config.toml
{ echo '[transports]'; echo 'tcp = false'; echo 'quic = false'; echo 'ice = false'; echo 'webrtc = false'; echo 'relay = false'; common; } > b/config.toml
{ echo '[transports]'; echo 'tcp = false'; echo 'quic = false'; echo 'ice = false'; echo 'webrtc = false'; echo 'relay = true'; common; } > c/config.toml
"$BIN/fileshare-server" --config srv/config.toml >> srv/log 2>&1 & pids+=($!)
daemon() { "$BIN/fileshared" --config $1/config.toml --state-dir "$S/$1/state" --download-dir "$S/$1/dl" --socket "$S/$1/sock" --name node-$1 >> $1/log 2>&1 & eval "D_$1=$!"; pids+=($!); }
fsh() { local n=$1; shift; "$BIN/fsh" --socket "$S/$n/sock" "$@"; }
id_of() { fsh $1 status | awk '/Peer ID/{print $3}'; }
sleep 1; daemon r; daemon b; daemon c; sleep 9
RID=$(id_of r); BID=$(id_of b)

echo "== R serves and is reachable"
fsh r relay status | tee r/status.out | sed -n '/Serving/,/use_relays/p'
grep -q "reachable from the internet" r/status.out
SHARE=$(grep -oE 'wss?://[^"]+#[a-z0-9]+' r/status.out)
[ "$SHARE" = "wss://127.0.0.1:$RPORT/v2/ws#$RID" ]

echo "== R issues B a pass; B uses R"
fsh b relay pass add "$(fsh r relay pass issue "$BID" --days 1 2>/dev/null)" > /dev/null
kill $D_b; sleep 1
{ echo '[transports]'; echo 'tcp = false'; echo 'quic = false'; echo 'ice = false'; echo 'webrtc = false'; echo 'relay = false'; common
  echo '[relay]'; echo "passes = $(python3 -c 'import tomllib,json,sys;print(json.dumps(tomllib.load(open(sys.argv[1],"rb"))["relay"]["passes"]))' b/config.toml)"
  echo "use_relays = [\"$SHARE\"]"; } > b/config.new && mv b/config.new b/config.toml
daemon b; sleep 5
fsh b status | grep -q "relay+wss://127.0.0.1:$RPORT/$RID/$BID" && echo "B advertises its address through R"

echo "== stranger C -> B through R"
fsh b receive --yes > /dev/null 2>&1 & pids+=($!)
fsh c send --to "$BID" --yes src/f.bin > /dev/null
cmp src/f.bin b/dl/f.bin; echo ok
# The bytes went through R, charged to B (the pass holder).
fsh b --json relay status | python3 -c '
import sys,json; st=json.load(sys.stdin)
r=[s for s in st["servers"] if ":'"$RPORT"'" in s["url"]][0]["usage"]
assert r["authorized"] and r["day_bytes"] >= 3000000, r; print("R relayed", r["day_bytes"], "bytes for B")'
echo "PASS"
