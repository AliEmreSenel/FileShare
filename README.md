FileShare
=========

Minimal file sharing service written in Rust

Quick start
-----------

- Build locally: `cargo build --release`
- Run locally: `cargo run --release` or `./target/release/fileshare`
- Docker (recommended): `docker compose up --build`

Notes
-----

- The project includes a small web UI in the `templates/` folder.
- See `src/` for the server implementation and configuration options.

One-time upload API
-------------------

The existing upload route can return a one-time download URL as JSON. The
`download_url` is relative to the FileShare server that handled the request.

```sh
curl -H 'Accept: application/json' \
  -F 'ttl=1' \
  -F 'file=@./example.txt' \
  'https://files.example.com/u?one_time=1'
```

Example response:

```json
{
  "download_url": "/d/AbCdEf0123456789",
  "expires_at": 1787690000
}
```

The first successful request to `download_url` consumes a one-time link. It
also shortens the stored expiry to ten minutes after that request when the
original deadline is later. Existing uploads remain reusable and retain their
existing behavior.

Physical cleanup of consumed or expired encrypted files is not implemented
yet; expiry currently controls access only.
