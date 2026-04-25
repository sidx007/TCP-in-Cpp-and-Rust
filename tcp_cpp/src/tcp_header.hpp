#pragma once
// tcp_header.hpp — TCP header parse/build and checksum
// Part of: TCP from Scratch (C++23)

#include <cstdint>
#include <cstring>
#include <vector>
#include "ip.hpp"

// ─── Flag constants ────────────────────────────────────────────────────────
static constexpr uint8_t FLAG_FIN = 0x01;
static constexpr uint8_t FLAG_SYN = 0x02;
static constexpr uint8_t FLAG_RST = 0x04;
static constexpr uint8_t FLAG_PSH = 0x08;
static constexpr uint8_t FLAG_ACK = 0x10;
static constexpr uint8_t FLAG_URG = 0x20;
static constexpr uint8_t FLAG_ECE = 0x40;
static constexpr uint8_t FLAG_CWR = 0x80;

static constexpr uint16_t TCP_MSS = 1460; // Ethernet/IPv4 max segment size

#pragma pack(push, 1)
struct TcpHeader {
    uint16_t src_port;      // network byte order
    uint16_t dst_port;      // network byte order
    uint32_t seq_num;       // network byte order
    uint32_t ack_num;       // network byte order
    uint8_t  data_offset;   // upper 4 bits = offset in 32-bit words
    uint8_t  flags;
    uint16_t window_size;   // network byte order
    uint16_t checksum;      // network byte order
    uint16_t urgent_ptr;    // network byte order

    uint8_t  header_len_bytes() const { return (data_offset >> 4) * 4; }
};
#pragma pack(pop)

static_assert(sizeof(TcpHeader) == 20, "TcpHeader must be 20 bytes");

// ─── Pseudo-header for TCP checksum ───────────────────────────────────────
#pragma pack(push, 1)
struct TcpPseudoHeader {
    uint32_t src_ip;     // network byte order
    uint32_t dst_ip;     // network byte order
    uint8_t  zero;
    uint8_t  protocol;   // = 6
    uint16_t tcp_length; // network byte order  (header + data)
};
#pragma pack(pop)

// Compute TCP checksum over pseudo-header + TCP header + payload
uint16_t tcp_checksum(uint32_t src_ip, uint32_t dst_ip,
                      const TcpHeader* hdr,
                      const uint8_t*   payload, size_t payload_len);

// Verify checksum (should be 0xFFFF when including stored checksum field)
bool tcp_checksum_ok(uint32_t src_ip, uint32_t dst_ip,
                     const uint8_t* tcp_segment, size_t seg_len);

// High-level segment representation (after parsing from wire)
struct TcpSegment {
    TcpHeader       hdr;
    const uint8_t*  payload_ptr;   // points into original packet buffer
    size_t          payload_len;

    // Convenience accessors (host byte order)
    uint16_t src_port()    const { return ntohs(hdr.src_port); }
    uint16_t dst_port()    const { return ntohs(hdr.dst_port); }
    uint32_t seq()         const { return ntohl(hdr.seq_num); }
    uint32_t ack()         const { return ntohl(hdr.ack_num); }
    uint16_t window()      const { return ntohs(hdr.window_size); }
    bool     has_flag(uint8_t f) const { return (hdr.flags & f) != 0; }
};

// Parse a TCP segment from a raw buffer (after IP header has been stripped)
bool tcp_parse(const uint8_t* buf, size_t buf_len,
               uint32_t src_ip, uint32_t dst_ip,
               TcpSegment* out);

// Build a TCP segment into an output buffer (buf must be large enough)
// Returns total bytes written (TCP header + payload)
size_t tcp_build(uint8_t* buf,
                 uint32_t src_ip, uint32_t dst_ip,
                 uint16_t src_port, uint16_t dst_port,
                 uint32_t seq, uint32_t ack,
                 uint8_t flags, uint16_t window,
                 const uint8_t* payload, size_t payload_len);
