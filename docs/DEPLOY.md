# Deploying the server

One container serves the web app, the rendezvous/relay/mailbox WebSocket
(`/v2/ws`), STUN (UDP 3478) and TURN (UDP 3479 plus a relay port range).
A TLS reverse proxy on the host terminates HTTPS for the domain.

The web app is at `/`: the same app and the same engine as on phones and
desktops, running in the browser. People can install it (Add to Home Screen, or the install
button in Chrome and Edge), and a link like `https://<host>/#code=<code>`
opens it ready to pair (the code is in the `#` part, which browsers never
send to the server). What comes in is written to the browser's private
storage as it arrives, so large files don't fill memory and go on after a
crash or reload. The device's key and contacts are kept there as well:
clearing the site's data makes it a new device that has to be paired again.

What it can't do is what browsers have no way to: Bluetooth, finding devices
on the local network, connecting to them without the server's help, and
receiving while the page is closed. It runs in one tab at a time, and what's
being sent from it has to be picked again after a reload.

It needs HTTPS (or `localhost`): browsers have threads and private storage
only on secure pages. A proxy has to leave the
`Cross-Origin-Opener-Policy` and `Cross-Origin-Embedder-Policy` headers as
they are, for the threads.

## Run it

```sh
git clone https://github.com/AliEmreSenel/FileShare.git
cd FileShare
cp .env.example .env            # set PUBLIC_HOST, PUBLIC_IP, TURN_SECRET
mkdir -p data && sudo chown 1001:1001 data
docker compose up -d --build
docker compose logs -f          # "issuing TURN logins to clients", "listening"
```

Moving from an older version: stop it and reuse its `data/` directory.
`data/server_identity.key` keeps the server's identity. The upload pages of
the first version are gone, and so are links to files uploaded there; their
database and files stay in `data/` until you delete them.

Firewall: open UDP 3478, 3479 and 49160–49200 to the internet. TCP 8080
stays local to the proxy.

Each device that needs TURN takes one of these ports, a transfer between two of
them two. For more than about 20 such pairs at a time, choose a larger range in
the firewall and in `docker-compose.yml` (`ports` and
`FILESHARE_TURN_RELAY_PORTS`). Docker starts a process for each port, unless its
`userland-proxy` is off.

Updating: `git pull && docker compose up -d --build`.

## Reverse proxy

The proxy must pass WebSocket upgrades on `/v2/ws` and should not buffer or
time out long-lived connections.

Caddy:

```
fs.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

nginx:

```nginx
server {
    listen 443 ssl http2;
    server_name fs.example.org;
    # ssl_certificate ... ; ssl_certificate_key ... ;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        proxy_buffering off;
    }
}
# in the http block:
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
```

`FILESHARE_TRUST_PROXY_HEADERS=true` makes per-IP limits use the address the
proxy reports: the last one in `X-Forwarded-For`, as clients can write the ones
before it. With two proxies in a row, have the one next to the server pass on
the client's (in nginx with the `realip` module). Keep it only while port 8080
is reachable from the proxy alone (the compose file binds it to 127.0.0.1).

`PUBLIC_HOST` has to be the name in the address devices use. The server refuses
logins made for another one, which is how other servers can't log in here in a
device's place.

## Checks

```sh
curl -sI https://fs.example.org/ | head -1                    # 200 (the web app)
# WebSocket upgrade through the proxy: expect "101 Switching Protocols"
curl -si --http1.1 -m 3 -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  https://fs.example.org/v2/ws | head -1
```

Clients get a TURN login automatically after connecting, if TURN runs. What
goes over TURN counts towards the same quotas as other relayed bytes.

Once a minute, if there's something to say, the server logs how many devices
and relay channels there are, how much was relayed and what was refused how
often. `./data` keeps the server's key, mailboxes and what was relayed for whom.

## Settings

Everything in `crates/fileshare-server/config.example.toml` can be set in a
mounted config file (`FILESHARE_CONFIG=/app/config.toml`), and most of it
through `FILESHARE_*` environment variables (listed in
`crates/fileshare-server/src/config.rs`). Common ones:

| Variable | Default | Meaning |
| --- | --- | --- |
| `FILESHARE_RELAY_ACCESS` | `open` | `open`, `allowlist` or `pass` |
| `FILESHARE_RELAY_GLOBAL_BYTES_PER_SEC` | 0 (no cap) | relay bandwidth across all clients |
| `FILESHARE_LIMITS_RELAY_BYTES_PER_SEC` | 5 MiB/s | per client |
| `FILESHARE_RELAY_DAILY_BYTES_PER_PEER` | 0 (no cap) | relayed bytes per client per UTC day |
| `FILESHARE_MAX_CONNECTIONS_PER_IP` | 64 | WebSocket sessions per IP (IPv6 per /64) |
| `FILESHARE_TURN_MAX_ALLOCATIONS` | one for each port | Relayed sockets at once |
| `FILESHARE_TURN_MAX_ALLOCATIONS_PER_IP` | 64 | The same per IP, at most half of all |
| `FILESHARE_TURN_CREDENTIAL_TTL_SECS` | 86400 | lifetime of issued TURN logins |
