# TCP from Scratch — C++23 & Rust

> **A complete TCP/IP stack implementation from first principles**, built over Linux `AF_PACKET` raw sockets — no OS TCP involvement in the protocol logic.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-green.svg)]()

---

## What This Is

Two fully self-contained TCP implementations — one in **C++23**, one in **Rust (stable)** — that implement:

- ✅ Full TCP state machine per **RFC 793 / RFC 9293**
- ✅ Internet checksum (RFC 1071) — computed in software, no offload
- ✅ Retransmission timer per **RFC 6298**
- ✅ Sliding window flow control
- ✅ Delayed ACK (200 ms / every 2 segments)
- ✅ Three-way handshake, data transfer, FIN teardown
- ✅ RST handling, TIME_WAIT, simultaneous close
- ✅ ARP resolution for MAC discovery
- ✅ Out-of-order segment buffering (up to 3)
- ✅ Echo server demo on port 9999
- ✅ Integration tests T1–T10

---

## Architecture

```
┌─────────────────────────────────────┐
│           Application Layer          │  (echo server demo)
├─────────────────────────────────────┤
│         TCP Socket API Layer         │  connect/listen/accept/send/recv/close
├─────────────────────────────────────┤
│        TCP Protocol Engine           │  state machine, timers, retransmit
├──────────────────┬──────────────────┤
│   Send Buffer    │   Recv Buffer     │  circular byte buffers (64 KiB)
├──────────────────┴──────────────────┤
│       IP / Checksum Layer            │  IP header build, TCP checksum
├─────────────────────────────────────┤
│       Raw Socket I/O Layer           │  AF_PACKET SOCK_RAW read/write
└─────────────────────────────────────┘
```

**Threading model** (identical for both languages):
- **RX thread** — reads raw Ethernet frames, demuxes by 4-tuple, dispatches to `TcpConnection`
- **Timer thread** — fires every 100 ms for retransmit and TIME_WAIT expiry
- **Per-connection mutex** — no shared mutable state across connections

---

## Repository Layout

```
TCP-in-Cpp-and-Rust/
├── README.md                       ← you are here
├── .gitignore
├── tcp_implementation_spec.md      ← original specification
├── tcp_cpp/                        ← C++23 implementation
│   ├── CMakeLists.txt
│   ├── README.md
│   ├── src/
│   │   ├── main.cpp               echo server
│   │   ├── raw_socket.{hpp,cpp}   AF_PACKET + ARP
│   │   ├── ip.{hpp,cpp}           IPv4 header + checksum
│   │   ├── tcp_header.{hpp,cpp}   TCP header parse/build + checksum
│   │   ├── tcp_buffer.{hpp,cpp}   CircularBuffer
│   │   ├── tcp_connection.{hpp,cpp} TCB + state machine
│   │   ├── tcp_listener.{hpp,cpp} listen/accept
│   │   ├── tcp_stream.{hpp,cpp}   connect/read/write/close
│   │   ├── timer.hpp              timer thread
│   │   └── util.hpp               logging, byte-swap, seq arithmetic
│   └── tests/
│       ├── checksum_test.cpp
│       ├── buffer_test.cpp
│       └── integration_test.cpp
└── tcp_rust/                       ← Rust implementation
    ├── Cargo.toml
    ├── README.md
    └── src/ + tests/
```

---

## Quick Start

### C++23

```bash
cd tcp_cpp
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)

# Run unit tests
./build/checksum_test
./build/buffer_test

# Run echo server (requires root)
sudo ./build/echo_server eth0
```

### Rust

```bash
cd tcp_rust
cargo build
cargo test --lib      # unit tests (no root needed)

# Run echo server (requires root)
sudo cargo run --bin echo_server -- eth0
```

---

## Required Capabilities

Both implementations require **`CAP_NET_RAW`** (or run as root) to open `AF_PACKET` sockets.

```bash
# Grant capability instead of running as root:
sudo setcap cap_net_raw+eip ./build/echo_server
```

---

## iptables Setup

Prevent the OS kernel from interfering with your test port:

```bash
# Block kernel-generated RSTs for port 9999
sudo iptables -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
sudo iptables -A OUTPUT -p tcp --dport 9999 --tcp-flags RST RST -j DROP

# To undo:
sudo iptables -D OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
sudo iptables -D OUTPUT -p tcp --dport 9999 --tcp-flags RST RST -j DROP
```

---

## Integration Tests (T1–T10)

| # | Test | Pass Criterion |
|---|---|---|
| T1 | Three-way handshake | Connect succeeds, ESTABLISHED |
| T2 | Echo small message | "hello" → "hello" |
| T3 | Echo 1 MB | SHA-256 match, no corruption |
| T4 | Clean close | FIN/ACK exchange, CLOSED |
| T5 | RST handling | Abrupt close → connection torn down |
| T6 | Retransmit | Packet loss via iptables; transfer completes |
| T7 | Checksum rejection | Corrupt byte silently dropped |
| T8 | Simultaneous connect | Two custom-stack peers |
| T9 | 50 sequential connections | No resource leak |
| T10 | TIME_WAIT expiry | Port reusable after 2×MSL (60 s) |

### Running Integration Tests

1. Start the echo server: `sudo ./build/echo_server eth0`  
2. In another terminal: `sudo ./build/integration_test`  
   (or for Rust: `sudo cargo test --test integration -- --ignored`)

### T6 — Packet Loss Simulation

```bash
# Drop every 3rd outgoing TCP packet on port 9999
sudo iptables -A OUTPUT -p tcp --sport 9999 \
  -m statistic --mode nth --every 3 --packet 0 -j DROP
# Run transfer test, then remove rule:
sudo iptables -D OUTPUT -p tcp --sport 9999 \
  -m statistic --mode nth --every 3 --packet 0 -j DROP
```

---

## RFC References

| RFC | Implemented |
|-----|-------------|
| RFC 793 | Full state machine, §3.4 / §3.9 |
| RFC 9293 | Updated TCP spec, header format §3.1 |
| RFC 1122 | Host requirements for TCP §4.2 |
| RFC 6298 | Retransmission timer (SRTT/RTTVAR/RTO) |
| RFC 1071 | Internet checksum algorithm |

---

## Design Highlights

- **Sequence arithmetic is modular (mod 2³²)** — `seq_gt(a,b) := (a−b) mod 2³² < 2³¹ AND a≠b`
- **ISN from `/dev/urandom`** — secure random initial sequence numbers
- **Zero-copy goal** — recv path: kernel → `rcv_buf` in one copy; send path: `snd_buf` → TX frame in one copy
- **No external TCP libraries** — only `libc`, `log`, `env_logger` in Rust; no external deps in C++
- **All Rust `unsafe` isolated** in `raw_socket.rs` (libc socket calls only)

---

## License

MIT
