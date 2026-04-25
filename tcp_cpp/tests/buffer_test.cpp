// buffer_test.cpp — Unit tests for CircularBuffer
// Part of: TCP from Scratch (C++23)

#include "tcp_buffer.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include <numeric>

static int passed = 0, failed = 0;
#define CHECK(cond) do { \
    if (cond) { printf("  PASS: %s\n", #cond); passed++; } \
    else { printf("  FAIL: %s (line %d)\n", #cond, __LINE__); failed++; } \
} while(0)

static void test_basic_write_read() {
    printf("Test: basic write/read\n");
    CircularBuffer buf;
    uint8_t data[] = {1, 2, 3, 4, 5};
    size_t w = buf.write(data, 5);
    CHECK(w == 5);
    CHECK(buf.available_read() == 5);
    uint8_t out[5] = {};
    size_t r = buf.read(out, 5);
    CHECK(r == 5);
    CHECK(memcmp(data, out, 5) == 0);
    CHECK(buf.available_read() == 0);
}

static void test_wrap_around() {
    printf("Test: wrap-around\n");
    CircularBuffer buf;
    // Fill almost full
    std::vector<uint8_t> big(TCP_BUF_SIZE - 10, 0xAB);
    buf.write(big.data(), big.size());
    // Read half
    std::vector<uint8_t> tmp(big.size() / 2);
    buf.read(tmp.data(), tmp.size());
    // Write 20 bytes (should wrap)
    uint8_t extra[] = "WRAPAROUND__________";
    buf.write(extra, 20);
    CHECK(buf.available_read() == big.size() / 2 + 20);
    // Read back wrapped portion
    std::vector<uint8_t> rest(big.size() / 2);
    buf.read(rest.data(), rest.size());
    // Verify all 0xAB
    bool ok = true;
    for (auto b : rest) if (b != 0xAB) { ok = false; break; }
    CHECK(ok);
}

static void test_full_empty() {
    printf("Test: full/empty\n");
    CircularBuffer buf;
    CHECK(buf.empty());
    CHECK(!buf.full());
    std::vector<uint8_t> fill(TCP_BUF_SIZE, 0x55);
    size_t w = buf.write(fill.data(), fill.size());
    CHECK(w == TCP_BUF_SIZE);
    CHECK(buf.full());
    CHECK(!buf.empty());
    // Cannot write more
    uint8_t x = 0xFF;
    CHECK(buf.write(&x, 1) == 0);
}

static void test_peek_consume() {
    printf("Test: peek/consume\n");
    CircularBuffer buf;
    uint8_t data[] = {10, 20, 30, 40, 50};
    buf.write(data, 5);
    uint8_t peek_out[3] = {};
    size_t n = buf.peek(1, peek_out, 3); // peek 3 bytes starting at offset 1
    CHECK(n == 3);
    CHECK(peek_out[0] == 20 && peek_out[1] == 30 && peek_out[2] == 40);
    CHECK(buf.available_read() == 5); // peek doesn't consume
    buf.consume(2);
    CHECK(buf.available_read() == 3);
    uint8_t out[3];
    buf.read(out, 3);
    CHECK(out[0] == 30 && out[1] == 40 && out[2] == 50);
}

static void test_sequential_write_read() {
    printf("Test: sequential write/read (stress)\n");
    CircularBuffer buf;
    std::vector<uint8_t> source(1000);
    std::iota(source.begin(), source.end(), 0);

    size_t written_total = 0, read_total = 0;
    std::vector<uint8_t> received;

    while (written_total < source.size()) {
        size_t chunk = std::min((size_t)100, source.size() - written_total);
        written_total += buf.write(source.data() + written_total, chunk);

        uint8_t tmp[50];
        size_t n = buf.read(tmp, sizeof(tmp));
        received.insert(received.end(), tmp, tmp + n);
        read_total += n;
    }
    // Drain remaining
    uint8_t tmp[1024];
    size_t n = buf.read(tmp, sizeof(tmp));
    received.insert(received.end(), tmp, tmp + n);

    CHECK(received.size() == source.size());
    CHECK(received == source);
}

int main() {
    printf("=== CircularBuffer Unit Tests ===\n");
    test_basic_write_read();
    test_wrap_around();
    test_full_empty();
    test_peek_consume();
    test_sequential_write_read();
    printf("\nResults: %d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
