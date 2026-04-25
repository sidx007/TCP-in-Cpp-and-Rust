# TCP Protocol Implementation from Scratch — Agent Specification

> **Target Agent:** Code-generation / agentic coding assistant  
> **Goal:** Produce two fully working, self-contained TCP stack implementations — one in **C++23** and one in **Rust (stable)** — that run over raw sockets (Linux) without relying on the OS TCP stack for the protocol logic itself.  
> **Operating environment:** Linux (kernel ≥ 5.15), root or `CAP_NET_RAW` capability required.

---

## 0. Orientation — What "from Scratch" Means Here

| In scope | Out of scope |
|---|---|
| Ethernet/IP framing via raw sockets | Writing your own NIC driver |
| Full TCP state machine (RFC 793 + RFC 7323 basics) | QUIC, TLS, HTTP |
| Reliable byte-stream: SYN handshake, data transfer, FIN teardown | Congestion control beyond basic slow-start |
| Checksum computation | IPv6 (do IPv4 only) |
| Retransmission timer | Selective ACK (SACK) |
| Sliding window flow control | ECN, timestamps option |
| A minimal echo-server demo using your own stack | OS-level TCP acceleration (GRO/GSO) |

Both implementations must pass the same black-box integration tests described in §8.

---

## 1. RFC References the Agent Must Internalize

The agent **must** read and implement against these documents:

| RFC | Title | Critical sections |
|---|---|---|
| RFC 793 | Transmission Control Protocol | §3 (functional specification), §3.4 (state machine), §3.9 (event processing) |
| RFC 1122 | Requirements for Internet Hosts | §4.2 (TCP requirements) |
| RFC 6298 | Computing TCP's Retransmission Timer | All |
| RFC 7323 | TCP Extensions (window scaling only) | §2 |
| RFC 9293 | Updated TCP Specification (supersedes 793) | §3.1 header format |

---

## 2. Architecture Overview

Both versions must follow the same layered architecture:

```
┌─────────────────────────────────────┐
│           Application Layer          │  (echo server demo)
├─────────────────────────────────────┤
│         TCP Socket API Layer         │  connect/listen/accept/send/recv/close
├─────────────────────────────────────┤
│        TCP Protocol Engine           │  state machine, timers, retransmit
├──────────────────┬──────────────────┤
│   Send Buffer    │   Recv Buffer     │  circular byte buffers
├──────────────────┴──────────────────┤
│       IP / Checksum Layer            │  IP header build, TCP checksum
├─────────────────────────────────────┤
│       Raw Socket I/O Layer           │  AF_PACKET SOCK_RAW read/write
└─────────────────────────────────────┘
```

### Threading model (same for both languages)

- **One RX thread** — reads raw frames from the NIC in a tight loop, demultiplexes by (src_ip, src_port, dst_ip, dst_port), dispatches `Segment` objects to the matching `TcpConnection` via a lock-free ring or channel.
- **One timer thread** — fires every 100 ms, ticks all active connections for retransmit / TIME_WAIT expiry.
- **Per-connection state** — protected by a mutex (C++) or `Mutex<State>` (Rust); no shared mutable state across connections except the connection table.

---

## 3. Data Structures

### 3.1 TCP Segment (wire format parser/builder)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Acknowledgment Number                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Data |       |C|E|U|A|P|R|S|F|                               |
| Offset|  Rsv  |W|C|R|C|S|S|Y|I|            Window             |
|       |       |R|E|G|K|H|T|N|N|                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Checksum            |         Urgent Pointer        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options (if data offset > 5)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             Data                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Define a `TcpHeader` struct (packed, big-endian) with:
- `src_port: u16`
- `dst_port: u16`
- `seq_num: u32`
- `ack_num: u32`
- `data_offset: u8` (upper 4 bits)
- `flags: u8` — bits: `CWR ECE URG ACK PSH RST SYN FIN`
- `window_size: u16`
- `checksum: u16`
- `urgent_ptr: u16`

Flag constants: `FLAG_FIN=0x01`, `FLAG_SYN=0x02`, `FLAG_RST=0x04`, `FLAG_PSH=0x08`, `FLAG_ACK=0x10`.

### 3.2 TCP State Machine States

```
CLOSED → LISTEN → SYN_RECEIVED → ESTABLISHED → FIN_WAIT_1
                                              ↘ CLOSE_WAIT → LAST_ACK → CLOSED
CLOSED → SYN_SENT → ESTABLISHED
ESTABLISHED → FIN_WAIT_1 → FIN_WAIT_2 → TIME_WAIT → CLOSED
```

Represent as an enum with exactly these variants:
`Closed`, `Listen`, `SynSent`, `SynReceived`, `Established`, `FinWait1`, `FinWait2`, `CloseWait`, `LastAck`, `TimeWait`.

### 3.3 Connection Control Block (TCB)

Each active connection carries:

| Field | Type | Description |
|---|---|---|
| `state` | enum `TcpState` | Current FSM state |
| `local_addr` | (IPv4, u16) | Local IP + port |
| `remote_addr` | (IPv4, u16) | Remote IP + port |
| `snd_una` | u32 | Oldest unacknowledged sequence number |
| `snd_nxt` | u32 | Next sequence number to send |
| `snd_wnd` | u32 | Send window (from remote's advertisement) |
| `snd_buf` | CircularBuffer | Unsent / unacked application data |
| `rcv_nxt` | u32 | Next expected incoming sequence number |
| `rcv_wnd` | u32 | Receive window we advertise |
| `rcv_buf` | CircularBuffer | Delivered-but-not-yet-read data |
| `iss` | u32 | Initial send sequence number (random) |
| `irs` | u32 | Initial receive sequence number |
| `rto` | Duration | Current retransmission timeout (RFC 6298) |
| `srtt` | Duration | Smoothed RTT |
| `rttvar` | Duration | RTT variance |
| `retransmit_queue` | VecDeque<Segment> | Segments awaiting ACK |
| `retransmit_deadline` | Instant | When to fire retransmit timer |

### 3.4 Circular Buffer

Implement a fixed-size (default 65536 bytes) circular byte buffer with:
- `write(&[u8]) -> usize` — appends bytes, returns bytes written
- `read(&mut [u8]) -> usize` — drains bytes into caller's buffer
- `peek(offset, len) -> &[u8]` — zero-copy view without advancing read pointer
- `consume(n: usize)` — advance read pointer by n
- `available_write() -> usize`
- `available_read() -> usize`

---

## 4. Checksum Algorithm

TCP uses the Internet Checksum (RFC 1071) over a **pseudo-header + TCP header + data**:

```
Pseudo-header:
  [ src_ip (4 bytes) | dst_ip (4 bytes) | zero (1 byte) | proto=6 (1 byte) | tcp_length (2 bytes) ]
```

Algorithm:
1. Treat the entire buffer as a sequence of 16-bit big-endian words.
2. Sum all words with carry (wrap around into the sum).
3. If buffer length is odd, pad the last byte with a zero byte on the right.
4. One's complement the final sum → this is the checksum.
5. On verification, include the received checksum field; a correct segment yields `0xFFFF`.

The agent must implement this without using any OS checksum offload.

---

## 5. TCP State Machine — Event Processing

Implement a single function / method:
```
fn process_segment(&mut self, seg: &TcpSegment, tx: &mut dyn PacketSink) -> Result<()>
```

Follow **RFC 9293 §3.10** event processing rules exactly. Below is the required behavior for each state:

### CLOSED
- Any incoming segment → send RST (if not already RST).

### LISTEN
- RST → ignore.
- SYN → allocate new TCB, record IRS=seg.seq, choose ISS randomly, send `SYN+ACK` (seq=ISS, ack=IRS+1), set state=`SynReceived`.
- Other → send RST.

### SYN_SENT
- SYN+ACK where ack=ISS+1 → send ACK, state=`Established`, wake any blocked `connect()` callers.
- RST → signal connect error, state=`Closed`.
- SYN only (simultaneous open) → send SYN+ACK, state=`SynReceived`.

### SYN_RECEIVED
- ACK of our SYN → state=`Established`.
- RST → state=`Listen` (if was passive) or `Closed`.

### ESTABLISHED
- **Receive data:** If seg.seq == rcv_nxt, copy payload into rcv_buf, advance rcv_nxt by payload length, send ACK (delayed ACK: batch within 200 ms or if ≥ 2 full segments received).
- **Out-of-order:** Buffer up to 3 out-of-order segments; send duplicate ACK.
- **Process ACK:** If snd_una < seg.ack ≤ snd_nxt, advance snd_una, remove from retransmit queue, update RTT estimate (RFC 6298), send more data if window allows.
- **FIN received:** Advance rcv_nxt, send ACK, signal EOF to application, state=`CloseWait`.
- **RST:** Signal connection reset, state=`Closed`.

### FIN_WAIT_1
- ACK of our FIN → state=`FinWait2`.
- FIN → send ACK, state=`Closing` (simultaneous close; simplification: treat as `TimeWait` after ACK).

### FIN_WAIT_2
- FIN → send ACK, state=`TimeWait`, start 2×MSL timer (MSL=30 s, so timer=60 s).

### CLOSE_WAIT
- Application calls `close()` → send FIN, state=`LastAck`.

### LAST_ACK
- ACK of our FIN → state=`Closed`, destroy TCB.

### TIME_WAIT
- FIN re-received → resend ACK, restart 2×MSL timer.
- Timer expires → state=`Closed`.

---

## 6. Retransmission Timer (RFC 6298)

On each ACK that advances `snd_una`:
```
R = current RTT sample
if first measurement:
    SRTT = R
    RTTVAR = R / 2
else:
    RTTVAR = (1 - 0.25) * RTTVAR + 0.25 * |SRTT - R|
    SRTT   = (1 - 0.125) * SRTT + 0.125 * R
RTO = max(1s, SRTT + 4 * RTTVAR)
```

On retransmit timeout:
- Back off: `RTO = min(RTO * 2, 60s)`
- Retransmit the oldest unacknowledged segment.
- Maximum 5 retransmits before resetting the connection.

---

## 7. Raw Socket Setup

### Linux — AF_PACKET

```c
// C++ example (Rust equivalent with libc crate)
int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
// Bind to interface:
struct sockaddr_ll addr = { .sll_family=AF_PACKET, .sll_ifindex=if_nametoindex("eth0"), .sll_protocol=htons(ETH_P_IP) };
bind(fd, (struct sockaddr*)&addr, sizeof(addr));
```

**Reading frames:** Each `recvfrom` returns a complete Ethernet frame. Parse:
1. Ethernet header (14 bytes): check `ethertype == 0x0800` (IPv4).
2. IP header (20+ bytes): check `protocol == 6` (TCP), verify IP checksum, parse src/dst IP.
3. TCP header: parse as described in §3.1, verify checksum.

**Writing frames:** Build the full Ethernet frame (fill in correct src/dst MAC from `getifaddrs` / ARP), IP header (set TTL=64, compute IP checksum), TCP header (compute TCP checksum), then `sendto`.

**ARP:** Implement a minimal ARP request/reply to resolve the gateway MAC. Cache results. For same-subnet hosts, resolve the target MAC directly.

### Disabling OS TCP for your test ports

To prevent the OS kernel from interfering with your raw packets (sending RST to segments it doesn't know about):

```bash
# Drop TCP RST sent by kernel for your test port
iptables -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
iptables -A OUTPUT -p tcp --dport 9999 --tcp-flags RST RST -j DROP
```

---

## 8. Public API Surface

Both implementations must expose an identical logical API:

```
// Passive open
TcpListener::bind(addr: &str) -> Result<TcpListener>
TcpListener::accept() -> Result<TcpStream>          // blocks

// Active open  
TcpStream::connect(addr: &str) -> Result<TcpStream>  // blocks until ESTABLISHED

// I/O
TcpStream::read(buf: &mut [u8]) -> Result<usize>     // blocks
TcpStream::write(buf: &[u8]) -> Result<usize>        // blocks
TcpStream::flush() -> Result<()>
TcpStream::shutdown(how: Shutdown) -> Result<()>     // sends FIN

// Metadata
TcpStream::local_addr() -> SocketAddr
TcpStream::peer_addr() -> SocketAddr
```

---

## 9. Project Layout

### C++ Version

```
tcp_cpp/
├── CMakeLists.txt          (C++23, target: Linux, link: pthread)
├── src/
│   ├── main.cpp            (echo server demo — entrypoint)
│   ├── raw_socket.hpp/.cpp (AF_PACKET open/read/write, ARP)
│   ├── ip.hpp/.cpp         (IP header parse/build, checksum)
│   ├── tcp_header.hpp/.cpp (TCP header parse/build, checksum)
│   ├── tcp_buffer.hpp/.cpp (CircularBuffer)
│   ├── tcp_connection.hpp/.cpp (TCB + state machine)
│   ├── tcp_listener.hpp/.cpp   (listen/accept)
│   ├── tcp_stream.hpp/.cpp     (connect/read/write/close)
│   ├── timer.hpp/.cpp      (retransmit + TIME_WAIT timer thread)
│   └── util.hpp            (byte-swap helpers, logging)
└── tests/
    ├── checksum_test.cpp
    ├── buffer_test.cpp
    └── integration_test.cpp
```

**CMakeLists.txt requirements:**
- `set(CMAKE_CXX_STANDARD 23)`
- Enable `-Wall -Wextra -Wpedantic -fsanitize=address,undefined` in Debug.
- Link `pthread`.
- Use `target_include_directories` — no raw `include_directories`.

### Rust Version

```
tcp_rust/
├── Cargo.toml              (edition = "2021", no async runtime — pure std)
├── src/
│   ├── main.rs             (echo server demo — entrypoint)
│   ├── raw_socket.rs       (AF_PACKET via libc crate)
│   ├── ip.rs               (IP header, checksum)
│   ├── tcp_header.rs       (TcpHeader struct, parse/build, checksum)
│   ├── tcp_buffer.rs       (CircularBuffer)
│   ├── tcp_connection.rs   (TCB, TcpState enum, process_segment)
│   ├── tcp_listener.rs     (TcpListener)
│   ├── tcp_stream.rs       (TcpStream — implements Read + Write)
│   ├── timer.rs            (timer thread)
│   └── util.rs             (logging, byteorder helpers)
└── tests/
    ├── checksum.rs
    ├── buffer.rs
    └── integration.rs
```

**Cargo.toml dependencies:**
```toml
[dependencies]
libc = "0.2"
log = "0.4"
env_logger = "0.11"

[dev-dependencies]
# no external test deps required
```

Do **not** use `tokio`, `async-std`, `smoltcp`, or any other networking crate. Use only `std::sync`, `std::thread`, `std::collections`, `libc`.

---

## 10. Echo Server Demo

Both versions must ship with an echo server that:
1. Binds to `0.0.0.0:9999` on interface `eth0`.
2. Accepts one connection at a time (single-threaded accept loop is fine).
3. Reads up to 4096 bytes, writes the same bytes back.
4. Prints to stdout: `[ECHO] <remote_ip>:<port> → <n> bytes`.
5. Handles clean client disconnect (FIN) gracefully.
6. Exits cleanly on `SIGINT` (set `TIME_WAIT` connections to drain).

---

## 11. Integration Tests

The agent must write and pass the following tests. Use the OS TCP stack (`std::net::TcpStream` in Rust / BSD sockets in C++) as the **client** against your custom stack server (or vice versa) to prove end-to-end compatibility.

| # | Test | Pass Criterion |
|---|---|---|
| T1 | **Three-way handshake** | Connect succeeds, state reaches ESTABLISHED |
| T2 | **Echo small message** | Client sends "hello", receives "hello" |
| T3 | **Echo large message (1 MB)** | All bytes received, in order, no corruption (SHA-256 match) |
| T4 | **Clean close** | FIN/ACK exchange completes, state reaches CLOSED |
| T5 | **RST handling** | Abrupt close triggers RST, connection is torn down |
| T6 | **Retransmit** | Drop every 3rd TX packet via iptables; transfer still completes |
| T7 | **Checksum rejection** | Corrupt one byte of checksum; segment must be silently dropped |
| T8 | **Simultaneous connect** | Two custom-stack peers connect to each other |
| T9 | **Multiple sequential connections** | 50 connections one after another, no resource leak |
| T10 | **TIME_WAIT expiry** | After close, same port can be reused after 2×MSL |

---

## 12. Implementation Order (Suggested)

The agent should tackle implementation in this order to enable incremental testing:

1. **Raw socket open + packet capture** — verify you can see TCP packets from a running netcat session.
2. **Ethernet + IP parser** — unit test with captured pcap bytes.
3. **TCP header parser + checksum** — unit test against known-good values.
4. **CircularBuffer** — unit test all edge cases (wrap-around, full, empty).
5. **LISTEN → SYN_RECEIVED → ESTABLISHED** — passive open handshake with `telnet` as client.
6. **Data receive path** — echo data back, test with `telnet`.
7. **Data send path + retransmit queue** — use `TcpStream::write`.
8. **FIN/close** — clean teardown.
9. **Retransmit timer** — inject packet loss, verify recovery.
10. **Active open (connect)** — SYN_SENT path.
11. **Integration tests T1–T10**.

---

## 13. Correctness Requirements & Constraints

- **Sequence number arithmetic is modular (mod 2³²).** Use wrapping arithmetic everywhere — never plain `>` on sequence numbers. Implement `seq_gt(a, b)` and `seq_lt(a, b)` using the RFC 793 definition:
  ```
  seq_gt(a, b) := (a - b) mod 2^32 < 2^31  AND a != b
  ```
- **ISN must be random** — use `/dev/urandom` or `getrandom()`. Do not use `rand()`.
- **Window size must never exceed 65535** unless you implement window scaling (RFC 7323 §2); in that case, cap at 1 GB.
- **Never send a segment with payload > MSS** (use 1460 bytes for Ethernet with IPv4).
- **ACK every received segment** — do not let the remote time out waiting for an ACK.
- **Zero-copy goal:** The receive path should not copy payload bytes more than once (from kernel buffer into rcv_buf). The send path should not copy more than once (from snd_buf into the TX frame).

---

## 14. Logging & Observability

Both implementations must log state transitions at `INFO` level and segment events at `DEBUG` level:

```
[INFO]  [192.168.1.5:9999 ← 192.168.1.10:54321] state: LISTEN → SYN_RECEIVED
[DEBUG] [192.168.1.5:9999 ← 192.168.1.10:54321] RX SYN seq=1234567 wnd=65535
[DEBUG] [192.168.1.5:9999 → 192.168.1.10:54321] TX SYN+ACK seq=7654321 ack=1234568
[INFO]  [192.168.1.5:9999 ← 192.168.1.10:54321] state: SYN_RECEIVED → ESTABLISHED
```

In Rust, use the `log` + `env_logger` crates. In C++, write a minimal thread-safe logger (no external deps).

---

## 15. Platform Notes & Gotchas

| Gotcha | Mitigation |
|---|---|
| Kernel sends RST for unknown connections | `iptables -A OUTPUT -p tcp --sport <port> --tcp-flags RST RST -j DROP` |
| AF_PACKET receives your own TX frames | Filter out frames where src_mac == our_mac |
| IP fragmentation | Set DF bit in IP header; handle ICMP "frag needed" as an error |
| Byte order | All wire fields are big-endian; use `htons`/`ntohs` (C++) or `u16::from_be_bytes` (Rust) consistently |
| Aliasing in packet parsing | In C++, use `memcpy` into structs — never cast `char*` to struct pointer (UB); in Rust, use `bytemuck` or manual field reads |
| Time_Wait port reuse | Track all TIME_WAIT connections; reject new SYNs to the same 4-tuple until expiry |
| Loopback vs Ethernet | Loopback uses a 4-byte header, not 14-byte Ethernet. Test on a real (or virtual) Ethernet interface. |

---

## 16. Deliverables Checklist

The agent must produce all of the following before considering the task complete:

- [ ] `tcp_cpp/` — compilable with `cmake -B build && cmake --build build`
- [ ] `tcp_rust/` — compilable with `cargo build`
- [ ] All integration tests (§11) passing
- [ ] Echo server runnable: `sudo ./tcp_cpp/build/echo_server eth0` / `sudo cargo run --bin echo_server eth0`
- [ ] README.md in each project with: build instructions, required capabilities, iptables commands, test instructions
- [ ] No use of `smoltcp`, OS TCP API, or any library that implements TCP internally
- [ ] AddressSanitizer (C++) / `cargo miri` (Rust) clean on unit tests
- [ ] No `unsafe` in Rust except for the libc raw socket calls (isolate in `raw_socket.rs`)

---

*End of specification.*
