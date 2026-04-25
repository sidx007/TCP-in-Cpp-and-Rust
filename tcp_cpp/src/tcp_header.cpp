// tcp_header.cpp — TCP header implementation
// Part of: TCP from Scratch (C++23)

#include "tcp_header.hpp"
#include "util.hpp"
#include <cstring>

// ─── TCP Checksum ──────────────────────────────────────────────────────────
uint16_t tcp_checksum(uint32_t src_ip, uint32_t dst_ip,
                      const TcpHeader* hdr,
                      const uint8_t*   payload, size_t payload_len) {
    size_t tcp_len = sizeof(TcpHeader) + payload_len;

    TcpPseudoHeader pseudo{};
    pseudo.src_ip     = src_ip;
    pseudo.dst_ip     = dst_ip;
    pseudo.zero       = 0;
    pseudo.protocol   = IP_PROTO_TCP;
    pseudo.tcp_length = host_to_net16(static_cast<uint16_t>(tcp_len));

    // Sum pseudo-header
    uint32_t sum = 0;
    const uint16_t* p = reinterpret_cast<const uint16_t*>(&pseudo);
    for (size_t i = 0; i < sizeof(pseudo) / 2; ++i) sum += p[i];

    // Sum TCP header (with checksum field zeroed)
    TcpHeader tmp{};
    std::memcpy(&tmp, hdr, sizeof(TcpHeader));
    tmp.checksum = 0;
    const uint16_t* h = reinterpret_cast<const uint16_t*>(&tmp);
    for (size_t i = 0; i < sizeof(TcpHeader) / 2; ++i) sum += h[i];

    // Sum payload
    const uint8_t* d = payload;
    size_t rem = payload_len;
    while (rem > 1) {
        uint16_t word;
        std::memcpy(&word, d, 2);
        sum += word;
        d += 2; rem -= 2;
    }
    if (rem == 1) {
        uint16_t word = static_cast<uint16_t>(*d) << 8;
        sum += word;
    }

    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

bool tcp_checksum_ok(uint32_t src_ip, uint32_t dst_ip,
                     const uint8_t* tcp_segment, size_t seg_len) {
    if (seg_len < sizeof(TcpHeader)) return false;

    TcpHeader hdr{};
    std::memcpy(&hdr, tcp_segment, sizeof(TcpHeader));
    uint16_t stored_checksum = hdr.checksum;
    hdr.checksum = 0;

    const uint8_t* payload = tcp_segment + sizeof(TcpHeader);
    size_t payload_len = seg_len - sizeof(TcpHeader);

    uint16_t calc = tcp_checksum(src_ip, dst_ip, &hdr, payload, payload_len);
    return calc == stored_checksum;
}

// ─── Parse TCP segment ─────────────────────────────────────────────────────
bool tcp_parse(const uint8_t* buf, size_t buf_len,
               uint32_t src_ip, uint32_t dst_ip,
               TcpSegment* out) {
    if (buf_len < sizeof(TcpHeader)) {
        LOG_DEBUG("tcp_parse: buffer too small");
        return false;
    }

    std::memcpy(&out->hdr, buf, sizeof(TcpHeader));
    uint8_t hdr_len = out->hdr.header_len_bytes();
    if (hdr_len < 20 || hdr_len > buf_len) {
        LOG_DEBUG("tcp_parse: invalid data offset %u", hdr_len);
        return false;
    }

    // Verify checksum
    if (!tcp_checksum_ok(src_ip, dst_ip, buf, buf_len)) {
        LOG_DEBUG("tcp_parse: checksum failed — dropping segment");
        return false;
    }

    out->payload_ptr = buf + hdr_len;
    out->payload_len = buf_len - hdr_len;
    return true;
}

// ─── Build TCP segment ─────────────────────────────────────────────────────
size_t tcp_build(uint8_t* buf,
                 uint32_t src_ip, uint32_t dst_ip,
                 uint16_t src_port, uint16_t dst_port,
                 uint32_t seq, uint32_t ack,
                 uint8_t flags, uint16_t window,
                 const uint8_t* payload, size_t payload_len) {
    TcpHeader hdr{};
    hdr.src_port    = host_to_net16(src_port);
    hdr.dst_port    = host_to_net16(dst_port);
    hdr.seq_num     = host_to_net32(seq);
    hdr.ack_num     = host_to_net32(ack);
    hdr.data_offset = (5 << 4); // 5 × 32-bit words = 20 bytes, no options
    hdr.flags       = flags;
    hdr.window_size = host_to_net16(window);
    hdr.checksum    = 0;
    hdr.urgent_ptr  = 0;

    hdr.checksum = tcp_checksum(src_ip, dst_ip, &hdr, payload, payload_len);

    std::memcpy(buf, &hdr, sizeof(TcpHeader));
    if (payload && payload_len > 0) {
        std::memcpy(buf + sizeof(TcpHeader), payload, payload_len);
    }
    return sizeof(TcpHeader) + payload_len;
}
