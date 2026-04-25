# TCP from Scratch — C++23

> Raw-socket TCP implementation in C++23 with the full RFC 793/9293 state machine.

## Build

```bash
# Debug (with AddressSanitizer + UBSan)
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)

# Release
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
```

**Requirements:** GCC 13+ or Clang 17+, CMake 3.22+, Linux kernel ≥ 5.15, `pthread`.

## Run Echo Server

```bash
# Setup iptables first (see root README)
sudo iptables -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP

# Start server on eth0 (or change interface)
sudo ./build/echo_server eth0
```

## Unit Tests

```bash
# No root required
./build/checksum_test
./build/buffer_test

# Or via CTest:
cd build && ctest --output-on-failure
```

## Integration Tests

```bash
# Requires root + echo server running
sudo ./build/integration_test
```

## Source Map

| File | Purpose |
|------|---------|
| `src/util.hpp` | Thread-safe logger, byte-swap, seq arithmetic |
| `src/tcp_buffer.{hpp,cpp}` | 64 KiB circular byte buffer |
| `src/ip.{hpp,cpp}` | IPv4 header parse/build + Internet checksum |
| `src/tcp_header.{hpp,cpp}` | TCP header parse/build + pseudo-header checksum |
| `src/raw_socket.{hpp,cpp}` | AF_PACKET socket + ARP resolution |
| `src/tcp_connection.{hpp,cpp}` | TCB, state machine, RFC 6298 timer |
| `src/tcp_listener.{hpp,cpp}` | Passive open, RX/timer threads, accept() |
| `src/tcp_stream.{hpp,cpp}` | Active connect, read/write/shutdown |
| `src/main.cpp` | Echo server entry point |

## Key Constants

| Constant | Value | Meaning |
|----------|-------|---------|
| `TCP_MSS` | 1460 bytes | Max segment size (Ethernet/IPv4) |
| `TCP_BUF_SIZE` | 65536 bytes | Circular buffer size |
| `MAX_RETRIES` | 5 | Max retransmit attempts before RST |
| `DELAYED_ACK_MS` | 200 ms | Delayed ACK timeout |
| `MSL` | 30 s | Maximum Segment Lifetime |
| `TIME_WAIT` | 60 s | 2×MSL for TIME_WAIT state |

## Notes

- Requires `CAP_NET_RAW` or root for `AF_PACKET` socket
- Tested with GCC 13 on Ubuntu 22.04 / 24.04
- Use a real Ethernet interface (not loopback) for full compatibility  
  (loopback has a 4-byte header, not 14-byte Ethernet)
- For testing in a VM: use two VMs on the same virtual network
