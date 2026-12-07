# FileShare Network Simulator & Chaos Testing (`fileshare-netsim`)

`crates/fileshare-netsim` is a deterministic, seedable, in-process packet network simulator and chaos test suite built to verify `fileshare-core` robustness without root privileges or kernel network namespaces.

## Quick Start

Run the standard suite (uses Tokio's paused virtual time; most suites finish in a few seconds):

```bash
mkdir -p /mnt/data/fs-scratch/tmp-netsim
export TMPDIR=/mnt/data/fs-scratch/tmp-netsim
CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/mnt/data/cargo-target/fs-netsim \
  cargo test -p fileshare-netsim
```

Run a single test binary:

```bash
CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/mnt/data/cargo-target/fs-netsim \
  cargo test -p fileshare-netsim --test nat_and_relay
```

### Slow Tests (`#[ignore]`)

Tests that exceed ~60 s of wall time in debug builds even under virtual time are marked `#[ignore]`:

- `mobility_and_partitions::partition_1_week_then_heal`: simulates a full 7-day (`604,800 s`) network partition while both `Node`s execute ~20,160 QUIC reconnect handshakes (`~787 s` debug wall time, much faster with `--release`).

Run ignored tests explicitly:

```bash
CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/mnt/data/cargo-target/fs-netsim \
  cargo test -p fileshare-netsim --test mobility_and_partitions -- --ignored
```

Or in release mode for faster CPU execution during long virtual-time outages:

```bash
CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/mnt/data/cargo-target/fs-netsim \
  cargo test --release -p fileshare-netsim --test mobility_and_partitions -- --ignored
```

## Replaying a Seed

All network randomness (packet loss, Gilbert-Elliott transitions, jitter, reordering, duplication, bit corruption, truncation, NAT port allocation, and chaos fuzz schedules) is driven by a seeded `ChaCha8Rng` (`SimRng`).

When a chaos fuzz test fails, it prints the exact replay command:

```text
CHAOS FUZZ FAILED — replay with:
FILESHARE_NETSIM_SEED=1234567890 cargo test -p fileshare-netsim --test chaos_fuzz
```

Every deterministic scenario in `tests/` also respects `FILESHARE_NETSIM_SEED=<u64>` to override its default seed:

```bash
FILESHARE_NETSIM_SEED=1234567890 \
  CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/mnt/data/cargo-target/fs-netsim \
  cargo test -p fileshare-netsim --test chaos_fuzz chaos_schedule_fuzz_suite
```

To replay a single `proptest_random_chaos_seed` failure, pass the same `FILESHARE_NETSIM_SEED=<seed>` to `chaos_schedule_fuzz_suite` (both call `run_fuzz_schedule(seed)`).

## Simulator Architecture

| Module | Purpose |
| --- | --- |
| `src/rng.rs` | `SimRng`: thread-safe `ChaCha8Rng` wrapper with deterministic child forks (`fork()`). |
| `src/link.rs` | `LinkProfile`, `LossModel` (`None`, `Iid`, `GilbertElliott`), bandwidth serialization queue, queue tail-drop, MTU enforcement, duplication, reordering, bit corruption, and truncation. |
| `src/nat.rs` | `NatRouter` (`FullCone`, `AddressRestricted`, `PortRestricted`, `SymmetricRandom`, `SymmetricSequential`), hairpinning, mapping expiry timeouts, CGNAT layering, and `FirewallPolicy` (`block_all_udp`, `block_all_tcp`, `stateful_udp_only`). |
| `src/net.rs` | `SimNet`: multi-homed IPv4/IPv6 hosts, interface up/down, IP renumbering/handover, VPN encapsulation (`VpnTunnel` overhead + extra hop latency), symmetric/group partitions & healing, packet-level MITM hooks, and `BinaryHeap` virtual-time packet scheduler. |
| `src/socket.rs` | `SimUdpSocket` (`quinn::AsyncUdpSocket`), `SimQuicRuntime` (`quinn::Runtime` wired to `tokio::time::Instant`), and `SimTcpStream` / `SimTcpListener` (checksummed ARQ reliable byte stream over `PacketProto::Tcp`). |
| `src/quic.rs` | `SimQuicTransport` (`fileshare_core::transport::Transport`) running real `quinn 0.11` with throwaway self-signed certs (`rcgen`), ALPN `"fileshare/2"`, accept-any TLS verifier, and live `rebind()` for connection migration. |
| `src/relay.rs` | `SimRelayServer` (with `crash()` / `restart()`) and `SimRelayTransport` (`relay://<peer>`) running over `SimTcpStream`. |
| `src/mitm.rs` | `MitmTransport` (drop, replay, reorder, flip, inject bytes + session transcript replay) and `MaliciousServerPeer` (wrong-sender manifest, tampered manifest signature, path traversal, substituted chunk hashes, forged chunk data). |

## Scenario Coverage

Across all integration tests, transfers use trees containing sizes `0`, `1`, `chunk_size - 1`, `chunk_size`, `chunk_size + 1`, multi-MB payloads (`~2.2 MiB`), and nested subdirectories of small files. Every completion test asserts:
1. Byte-exact output for every file.
2. Zero leftover `.fileshare-*` staging files or unexpected files in the destination directory.
3. Consistent terminal states (`Completed` / `Cancelled` / `Failed`) on both peers.
4. Canary files outside the destination directory remain untouched.

| Test Suite | Tests & Coverage |
| --- | --- |
| `src/nat.rs` (`--lib`) | `nat_mapping_and_filtering_behaviors`: RFC 4787 mapping & filtering for all 5 NAT kinds. |
| `tests/netsim_unit.rs` | `determinism_same_seed_produces_identical_stats`, `quic_over_ipv6_and_vpn_encapsulation`, `nat_timeout_and_cgnat_and_udp_firewall`. |
| `tests/loss_and_impairments.rs` | `loss_1_percent_quic`, `loss_10_percent_quic`, `loss_50_percent_quic`, `loss_90_percent_completion`, `loss_99_percent_completion`, `bursty_loss_gilbert_elliott_quic`, `heavy_reordering_and_duplication_quic`, `corruption_and_truncation_quic`, `tiny_mtu_and_vpn_encapsulation` (QUIC 1200B VPN MTU & relay 300B MTU), `bandwidth_throttled_and_congested_queue`, `multi_node_concurrent_transfers`. |
| `tests/nat_and_relay.rs` | `every_nat_pair_via_relay_and_direct_hole_punch` (all 25 `5x5` NAT pairs), `direct_hole_punch_without_relay_between_cone_nats`, `hairpinning_on_vs_off_and_cgnat_hairpin`, `udp_blocked_firewall_forces_relay_fallback`. |
| `tests/mobility_and_partitions.rs` | `address_change_mid_transfer_handover`, `multi_interface_ipv4_ipv6_failover`, `interface_flaps_mid_transfer`, `partition_1_minute_then_heal`, `partition_1_hour_then_heal`, `partition_1_week_then_heal` (`#[ignore]`). |
| `tests/crash_and_control.rs` | `crash_and_restart_sender_and_receiver_randomly`, `crash_and_restart_relay_server_mid_transfer`, `pause_resume_both_sides_during_chaos`, `cancel_from_either_side_during_chaos_cleans_staging`. |
| `tests/malicious.rs` | `packet_level_mitm_drop_replay_flip_inject_reorder`, `stream_level_mitm_tampering_never_corrupts_destination_and_recovers`, `session_replay_attack_is_rejected`, `malicious_server_manifest_and_hash_and_chunk_substitution`, `pake_pairing_over_quic_defeats_mitm_and_wrong_codes`. |
| `tests/chaos_fuzz.rs` | `chaos_schedule_fuzz_suite` (10 deterministic seeds + `FILESHARE_NETSIM_SEED` replay) and `proptest_random_chaos_seed` (5 random schedules mixing loss, bursty loss, reordering, duplication, corruption, interface flaps, partitions, IP handovers, pause/resume, UDP blocks, and sender/receiver/relay crash/restarts). |
