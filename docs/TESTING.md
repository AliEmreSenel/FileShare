# FileShare Network Simulator & Chaos Testing (`fileshare-netsim`)

`crates/fileshare-netsim` is a seedable, in-process packet network simulator and chaos test suite built to verify `fileshare-core` robustness without root privileges or kernel network namespaces.

## Quick Start

Run the standard suite (uses Tokio's paused virtual time; most suites finish in a few seconds):

```bash
cargo test -p fileshare-netsim
```

Run a single test binary:

```bash
cargo test -p fileshare-netsim --test malicious
```

## Replaying a Seed

All network randomness (packet loss, Gilbert-Elliott transitions, jitter, reordering, duplication, bit corruption, truncation, NAT port allocation, and chaos fuzz schedules) is driven by a seeded `ChaCha8Rng` (`SimRng`).

The same seed gives the same network and the same schedule. Not all is the same,
though: the IDs of transfers are random, and what depends on them (such as which
of two goes first) can differ. If a failure doesn't come back, try its seed a few
times.

When a chaos fuzz test fails, it prints the command to try again:

```text
CHAOS FUZZ FAILED — replay with:
FILESHARE_NETSIM_SEED=1234567890 cargo test -p fileshare-netsim --test chaos_fuzz
```

Every scenario in `tests/` also respects `FILESHARE_NETSIM_SEED=<u64>` to override its default seed:

```bash
FILESHARE_NETSIM_SEED=1234567890 cargo test -p fileshare-netsim --test chaos_fuzz chaos_schedule_fuzz_suite
```

## Whatever happens, in a random order

Three tests do random things for a while and say after each what has to be so:

| Test | What it does | Again |
| --- | --- | --- |
| `chaos_schedule_fuzz_suite` (`fileshare-netsim`) | One transfer over a bad network | `FILESHARE_NETSIM_SEED=<seed>` |
| `whatever_happens_to_several_at_once` (`fileshare-core`, `engine/chaos.rs`) | Several transfers among three devices with slow disks, modules and limits: pausing, restarting, cancelling, losing connections… | `FILESHARE_CHAOS_SEED=<seed>`, `FILESHARE_CHAOS_RUNS=<how many>` |
| `tests/people.rs` (`fileshare-daemon`) | Three whole services: adding, blocking, removing, sending, restarting… | the same two |

## Simulator Architecture

| Module | Purpose |
| --- | --- |
| `src/rng.rs` | `SimRng`: thread-safe `ChaCha8Rng` wrapper with deterministic child forks (`fork()`). |
| `src/link.rs` | `LinkProfile`, `LossModel` (`None`, `Iid`, `GilbertElliott`), bandwidth serialization queue, queue tail-drop, MTU enforcement, duplication, reordering, bit corruption, and truncation. |
| `src/nat.rs` | `NatRouter` (`FullCone`, `AddressRestricted`, `PortRestricted`, `SymmetricRandom`, `SymmetricSequential`), hairpinning, mapping expiry timeouts, CGNAT layering, and `FirewallPolicy` (`block_all_udp`, `block_all_tcp`, `stateful_udp_only`). |
| `src/net.rs` | `SimNet`: multi-homed IPv4/IPv6 hosts, interface up/down, IP renumbering/handover, VPN encapsulation (`VpnTunnel` overhead + extra hop latency), partitions & healing, and `BinaryHeap` virtual-time packet scheduler. |
| `src/socket.rs` | `SimUdpSocket` (`quinn::AsyncUdpSocket`), `SimQuicRuntime` (`quinn::Runtime` wired to `tokio::time::Instant`), and `SimTcpStream` / `SimTcpListener` (checksummed ARQ reliable byte stream over `PacketProto::Tcp`). |
| `src/quic.rs` | `SimQuicTransport` (`fileshare_core::transport::Transport`) running real `quinn 0.11` with throwaway self-signed certs (`rcgen`), ALPN `"fileshare/2"`, accept-any TLS verifier, and live `rebind()` for connection migration. |
| `src/relay.rs` | `SimRelayServer` (with `crash()` / `restart()`) and `SimRelayTransport` (`relay://<peer>`) running over `SimTcpStream`. |
| `src/mitm.rs` | `MitmTransport`: drops, replays, reorders, flips and injects bytes, and replays whole recorded sessions. |

## Scenario Coverage

Across all integration tests, transfers use trees containing sizes `0`, `1`, one byte less than a piece, a piece, one more, multi-MB payloads (`~2.2 MiB`), and nested subdirectories of small files. Every completion test asserts:
1. Byte-exact output for every file.
2. Zero leftover `.fileshare-*` staging files or unexpected files in the destination directory.
3. Both devices say that it ended the same way.
4. Canary files outside the destination directory remain untouched.

| Test Suite | Tests & Coverage |
| --- | --- |
| `src/nat.rs` (`--lib`) | `nat_mapping_and_filtering_behaviors`: RFC 4787 mapping & filtering for all 5 NAT kinds. |
| `tests/netsim_unit.rs` | `determinism_same_seed_produces_identical_stats`. |
| `tests/loss_and_impairments.rs` | `loss_50_percent_quic`, `loss_90_percent_completion`, `loss_99_percent_completion`, `tiny_mtu_and_vpn_encapsulation` (QUIC over a VPN with 1200 bytes a packet, and a relay with 300), `a_large_transfer_shares_a_slow_connection`. |
| `tests/mobility_and_partitions.rs` | `address_change_mid_transfer_handover`, `multi_interface_ipv4_ipv6_failover`. |
| `tests/malicious.rs` | Someone in between who drops, replays, flips or adds bytes, or replays a session. A sender that names paths outside the folder or sends something else than it said, and anyone who says whatever they like in any order (`nonsense_harms_nobody_else`). Pairing with a wrong code. |
| `tests/chaos_fuzz.rs` | `chaos_schedule_fuzz_suite` (11 known and 5 random seeds, or the one in `FILESHARE_NETSIM_SEED`: schedules mixing loss, bursty loss, reordering, duplication, corruption, interface flaps, partitions, IP handovers, pause/resume, UDP blocks, and sender/receiver/relay crash/restarts). |
