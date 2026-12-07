# Stage 1: Build
FROM rust:bookworm AS builder
WORKDIR /app
# Install sqlite3 lib required for compilation
RUN apt-get update && apt-get install -y libsqlite3-dev && rm -rf /var/lib/apt/lists/*

# Build release binary for fileshare-server in the Cargo workspace
COPY . .
RUN cargo build --release -p fileshare-server

# Stage 2: Runtime
# We use gcr.io/distroless/cc-debian12 because it includes glibc/sqlite libs
# simpler than fighting with musl/static sqlite for a quick project.
FROM gcr.io/distroless/cc-debian12
COPY --from=builder /app/target/release/fileshare-server /app/fileshare-server
WORKDIR /app
CMD ["./fileshare-server"]
