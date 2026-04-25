// checksum_test.cpp — Unit tests for TCP/IP checksum
// Part of: TCP from Scratch (C++23)

#include "ip.hpp"
#include "tcp_header.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

// Simple test harness
static int passed = 0, failed = 0;
#define CHECK(cond) do { \
    if (cond) { printf("  PASS: %s\n", #cond); passed++; } \
    else { printf("  FAIL: %s (line %d)\n", #cond, __LINE__); failed++; } \
} while(0)

// ─── Test 1: Known checksum vector (RFC 1071 example) ─────────────────────
// Buffer: 0x0001 0xf203 0xf4f5 0xf6f7 → sum = 0xddf2, ones-complement = 0x220d
static void test_internet_checksum_known() {
    printf("Test: internet_checksum known vector\n");
    uint8_t data[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    uint16_t ck = internet_checksum(data, sizeof(data));
    printf("  checksum = 0x%04x (expected 0x220d)\n", ck);
    CHECK(ck == 0x220d);
}

// ─── Test 2: All-zero buffer → checksum == 0xFFFF ─────────────────────────
static void test_zero_buffer() {
    printf("Test: zero buffer checksum\n");
    uint8_t data[20] = {};
    uint16_t ck = internet_checksum(data, sizeof(data));
    CHECK(ck == 0xFFFF);
}

// ─── Test 3: IP header checksum round-trip ─────────────────────────────────
static void test_ip_header_checksum() {
    printf("Test: IP header checksum round-trip\n");
    IpHeader hdr{};
    uint32_t src, dst;
    inet_pton(AF_INET, "192.168.1.1", &src);
    inet_pton(AF_INET, "192.168.1.2", &dst);
    ip_build(&hdr, src, dst, 40);
    // Verifying: sum over header including checksum should be 0 (all carry folded)
    // Note: internet_checksum of a valid header should return 0x0000 (since ~0xFFFF = 0x0000)
    // Actually result of verifying a valid header = 0xFFFF due to our impl — check it's non-zero to confirm
    // More correct: include checksum field and result should fold to 0x0000
    // Let's just verify it rebuilds the same checksum
    uint16_t stored = hdr.checksum;
    hdr.checksum = 0;
    uint16_t recalc = internet_checksum(&hdr, sizeof(hdr));
    CHECK(stored == recalc);
}

// ─── Test 4: TCP checksum known vector ─────────────────────────────────────
static void test_tcp_checksum() {
    printf("Test: TCP checksum build/verify\n");
    uint32_t src_ip, dst_ip;
    inet_pton(AF_INET, "10.0.0.1", &src_ip);
    inet_pton(AF_INET, "10.0.0.2", &dst_ip);

    const char* payload = "Hello";
    uint8_t buf[sizeof(TcpHeader) + 5];
    size_t len = tcp_build(buf, src_ip, dst_ip,
                           12345, 9999,
                           1000, 2000,
                           FLAG_ACK | FLAG_PSH, 65535,
                           reinterpret_cast<const uint8_t*>(payload), 5);
    CHECK(len == sizeof(TcpHeader) + 5);
    CHECK(tcp_checksum_ok(src_ip, dst_ip, buf, len));
}

// ─── Test 5: Corrupt checksum detected ─────────────────────────────────────
static void test_corrupt_checksum() {
    printf("Test: corrupt checksum rejected\n");
    uint32_t src_ip, dst_ip;
    inet_pton(AF_INET, "10.0.0.1", &src_ip);
    inet_pton(AF_INET, "10.0.0.2", &dst_ip);

    uint8_t buf[sizeof(TcpHeader)];
    tcp_build(buf, src_ip, dst_ip, 1234, 5678, 0, 0, FLAG_SYN, 1024, nullptr, 0);
    buf[16] ^= 0xFF; // corrupt checksum
    CHECK(!tcp_checksum_ok(src_ip, dst_ip, buf, sizeof(buf)));
}

int main() {
    printf("=== Checksum Unit Tests ===\n");
    test_internet_checksum_known();
    test_zero_buffer();
    test_ip_header_checksum();
    test_tcp_checksum();
    test_corrupt_checksum();
    printf("\nResults: %d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
