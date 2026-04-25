#pragma once
// ip.hpp — IPv4 header parse/build and IP checksum
// Part of: TCP from Scratch (C++23)
//
// All wire fields are big-endian (network byte order).
// We use memcpy to avoid type-aliasing UB.

#include <cstdint>
#include <cstring>
#include <netinet/in.h>

static constexpr uint8_t  IP_VERSION_IHL = 0x45; // version=4, IHL=5 (20 bytes)
static constexpr uint8_t  IP_TTL_DEFAULT = 64;
static constexpr uint8_t  IP_PROTO_TCP   = 6;
static constexpr uint16_t IP_DF_FLAG     = 0x4000; // Don't Fragment

// Internet checksum (RFC 1071)
uint16_t internet_checksum(const void* data, size_t len, uint32_t initial_sum = 0);

// Convenience: add two partial checksums (both from internet_checksum)
uint32_t checksum_add(uint32_t a, uint32_t b);

#pragma pack(push, 1)
struct IpHeader {
    uint8_t  version_ihl;    // version (4 bits) + IHL in 32-bit words (4 bits)
    uint8_t  tos;
    uint16_t total_length;   // network byte order
    uint16_t identification; // network byte order
    uint16_t flags_frag;     // network byte order  (bit15=reserved, bit14=DF, bit13=MF)
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;       // network byte order
    uint32_t src_ip;         // network byte order
    uint32_t dst_ip;         // network byte order

    uint8_t  ihl_bytes() const { return (version_ihl & 0x0F) * 4; }
};
#pragma pack(pop)

static_assert(sizeof(IpHeader) == 20, "IpHeader must be 20 bytes");

// Build a minimal IPv4 header (no options) — all network byte order on output
void ip_build(IpHeader* hdr, uint32_t src_ip, uint32_t dst_ip,
              uint16_t payload_len /* TCP segment length */);

// Parse & validate an IPv4 header from a raw buffer.
// Returns pointer into buf (via memcpy into out) if valid IPv4/TCP; null on error.
bool ip_parse(const uint8_t* buf, size_t buf_len, IpHeader* out);
