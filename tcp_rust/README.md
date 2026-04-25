# TCP from Scratch — Rust

> Raw-socket TCP implementation in Rust (stable) with the full RFC 793/9293 state machine.

## Build

```bash
cargo build          # debug
cargo build --release
```

**Requirements:** Rust stable (1.70+), Linux kernel ≥ 5.15.  
No async runtime. No `smoltcp`. Only `libc`, `log`, `env_logger`.

## Run Echo Server

```bash
# Setup iptables first
sudo iptables -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP

# Run on eth0 (default) or specify interface
sudo cargo run --bin echo_server -- eth0
```

## Unit Tests (no root required)

```bash
cargo test --test checksum   # Internet checksum tests
cargo test --test buffer     # CircularBuffer tests
```

## Integration Tests (requires root + running server)

```bash
# Terminal 1: start server
sudo cargo run --bin echo_server -- eth0

# Terminal 2: run ignored integration tests
sudo cargo test --test integration -- --ignored --nocapture
```

## Source Map

| File | Purpose |
|------|---------|
| `src/util.rs` | Byte-order helpers, seq arithmetic (RFC 793) |
| `src/tcp_buffer.rs` | 64 KiB circular byte buffer |
| `src/ip.rs` | IPv4 header parse/build + Internet checksum |
| `src/tcp_header.rs` | TCP header parse/build + pseudo-header checksum |
| `src/raw_socket.rs` | **All `unsafe`** — AF_PACKET socket via libc, ARP |
| `src/tcp_connection.rs` | TCB, `TcpState` enum, state machine, RFC 6298 RTO |
| `src/tcp_listener.rs` | Passive open, RX/timer threads, accept() |
| `src/tcp_stream.rs` | `TcpStream` implementing `Read + Write` |
| `src/timer.rs` | One-shot timer utility |
| `src/main.rs` | Echo server entry point |

## Safety

- All `unsafe` code is isolated in `raw_socket.rs` (libc socket/ioctl calls only)
- No raw pointer arithmetic outside raw_socket.rs
- State machine uses `Mutex<Tcb>` — no shared mutable state across connections

## Logging

Set `RUST_LOG` environment variable:

```bash
RUST_LOG=debug sudo cargo run --bin echo_server -- eth0
RUST_LOG=tcp_rust=trace sudo cargo run --bin echo_server -- eth0
```

## Notes

- Requires `CAP_NET_RAW` or root for `AF_PACKET` socket
- Use a real Ethernet interface — loopback uses a 4-byte pseudo-header, not 14-byte Ethernet
- `cargo miri test --test checksum --test buffer` for memory safety verification on unit tests
