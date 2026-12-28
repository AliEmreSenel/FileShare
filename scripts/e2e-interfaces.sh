#!/usr/bin/env bash
# End-to-end check with the real binaries: a device with two network
# interfaces of 10 Mbit/s each sends a file faster than one of them can,
# first directly and then with nothing but a relay. Runs in network
# namespaces of its own, as root or as a user who may create them.
#
#   cargo build -p fileshare-server -p fileshare-daemon -p fileshare-cli
#   E2E_DIR=/some/disk/dir BIN=target/debug scripts/e2e-interfaces.sh
set -euo pipefail
if [ -z "${IN_NS:-}" ]; then
  map=(); [ "$(id -u)" = 0 ] || map=(-Ur)
  IN_NS=1 exec unshare "${map[@]}" -nm "$0" "$@"
fi
BIN=${BIN:-target/debug}; BIN=$(cd "$BIN" && pwd)
S=${E2E_DIR:-$PWD/target/e2e}; SIZE_MB=${SIZE_MB:-30}
pids=(); cleanup() { kill "${pids[@]}" 2>/dev/null || true; }; trap cleanup EXIT

# One switch: a server, `a` with Ethernet and Wi-Fi, and `b`.
mount -t tmpfs none /run; ip link set lo up
ip link add sw type bridge; ip link set sw up; ip addr add 10.9.0.1/24 dev sw
plug() { # device interface address
  ip link add "$1-$2" type veth peer name "$2" netns "$1"
  ip link set "$1-$2" master sw up
  ip netns exec "$1" ip addr add "$3/24" dev "$2"; ip netns exec "$1" ip link set "$2" up
}
for n in a b; do ip netns add $n; ip netns exec $n ip link set lo up; done
plug a eth0 10.9.0.2; plug a wlan0 10.9.0.3; plug b eth0 10.9.0.4
for i in eth0 wlan0; do ip netns exec a tc qdisc add dev $i root netem rate 10mbit limit 200; done

fsh() { local n=$1; shift; "$BIN/fsh" --socket "$S/$n/sock" "$@"; }
sent() { ip netns exec a cat "/sys/class/net/$1/statistics/tx_bytes" 2>/dev/null \
  || ip netns exec a ip -s -j link show "$1" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["stats64"]["tx"]["bytes"])'; }

for direct in true false; do
  echo "== two interfaces, direct: $direct"
  rm -rf "$S"; mkdir -p "$S"/{srv,a/dl,b/dl}
  printf 'http_bind = "10.9.0.1:80"\ndata_dir = "%s"\n[stun]\nenabled = false\n' "$S/srv/data" > "$S/srv/config.toml"
  "$BIN/fileshare-server" --config "$S/srv/config.toml" >> "$S/srv/log" 2>&1 & pids=($!)
  sleep 1
  for n in a b; do
    cat > "$S/$n/config.toml" <<T
[transports]
tcp = false
quic = $direct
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
rendezvous_servers = ["ws://10.9.0.1/v2/ws"]
T
    ip netns exec $n "$BIN/fileshared" --config "$S/$n/config.toml" --state-dir "$S/$n/state" \
      --download-dir "$S/$n/dl" --socket "$S/$n/sock" --name node-$n >> "$S/$n/log" 2>&1 & pids+=($!)
  done
  sleep 3
  head -c $((SIZE_MB * 1000000)) /dev/urandom > "$S/file.bin"
  BID=$(fsh b status | awk '/Peer ID/{print $3}')
  fsh b receive --yes > /dev/null 2>&1 & pids+=($!)
  sleep 1; e=$(sent eth0); w=$(sent wlan0); start=$(date +%s%N)
  ID=$(fsh a --json send --no-wait --to "$BID" "$S/file.bin" | grep -oE '[0-9a-f]{32}')
  for _ in $(seq 1 120); do
    st=$(fsh a --json show "$ID" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["status"]["state"],*[p["transport"]+":"+p.get("via","?") for p in d["paths"]])')
    case "$st" in completed*) break;; esac; sleep 0.5
  done
  took=$(( ($(date +%s%N) - start) / 1000000 )); alone=$((SIZE_MB * 8000 / 10))
  e=$(( ($(sent eth0) - e) / 1000 )); w=$(( ($(sent wlan0) - w) / 1000 ))
  echo "$st; $took ms (one interface needs $alone ms); eth0 $e kB, wlan0 $w kB"
  cmp "$S/file.bin" "$S/b/dl/file.bin"
  [ $((took * 10)) -lt $((alone * 8)) ] || { echo "FAIL: no faster than one interface"; exit 1; }
  kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null || true
done
echo "PASS: both interfaces carried it"
