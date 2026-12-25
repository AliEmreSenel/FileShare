# syntax=docker/dockerfile:1
# FileShare server: web pages, rendezvous/relay/mailbox (WebSocket), STUN, TURN.

FROM rust:1-bookworm AS builder
# For the web app: the engine as WebAssembly, and the page around it.
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add wasm32-wasip1-threads
COPY --from=node:22-bookworm-slim /usr/local/bin/node /usr/local/bin/
COPY --from=oven/bun:1-debian /usr/local/bin/bun /usr/local/bin/
WORKDIR /app
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    (cd apps/desktop && bun install --frozen-lockfile) \
    && apps/desktop/scripts/build-web.sh \
    && cargo build --release --locked -p fileshare-server \
    && cp target/release/fileshare-server /fileshare-server

FROM gcr.io/distroless/cc-debian12
COPY --from=builder /fileshare-server /app/fileshare-server
WORKDIR /app
# HTTP/WebSocket, STUN, TURN control, TURN relayed sockets.
EXPOSE 8080/tcp 3478/udp 3479/udp 49160-49200/udp
CMD ["./fileshare-server"]
