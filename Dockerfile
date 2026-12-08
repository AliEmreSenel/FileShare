# syntax=docker/dockerfile:1
# FileShare server: web pages, rendezvous/relay/mailbox (WebSocket), STUN, TURN.

FROM rust:1-bookworm AS builder
WORKDIR /app
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked -p fileshare-server \
    && cp target/release/fileshare-server /fileshare-server

FROM gcr.io/distroless/cc-debian12
COPY --from=builder /fileshare-server /app/fileshare-server
WORKDIR /app
# HTTP/WebSocket, STUN, TURN control, TURN relayed sockets.
EXPOSE 8080/tcp 3478/udp 3479/udp 49160-49200/udp
CMD ["./fileshare-server"]
