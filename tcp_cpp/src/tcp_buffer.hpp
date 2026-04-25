#pragma once
// tcp_buffer.hpp — Fixed-size circular byte buffer
// Part of: TCP from Scratch (C++23)

#include <cstddef>
#include <cstdint>
#include <array>
#include <cstring>
#include <algorithm>
#include <span>
#include <stdexcept>

static constexpr size_t TCP_BUF_SIZE = 65536; // 64 KiB — matches default window

class CircularBuffer {
public:
    CircularBuffer() : read_(0), write_(0), count_(0) {}

    // Returns bytes written (may be less than len if buffer nearly full)
    size_t write(const uint8_t* data, size_t len);

    // Drains up to len bytes into caller's buffer; returns bytes read
    size_t read(uint8_t* dest, size_t len);

    // Zero-copy peek: copies 'len' bytes starting at logical 'offset' from read head
    // Returns actual bytes peeked (may be less if fewer bytes available)
    size_t peek(size_t offset, uint8_t* dest, size_t len) const;

    // Advance read pointer by n without reading data
    void consume(size_t n);

    size_t available_write() const { return TCP_BUF_SIZE - count_; }
    size_t available_read()  const { return count_; }
    bool   empty()           const { return count_ == 0; }
    bool   full()            const { return count_ == TCP_BUF_SIZE; }

    void reset() { read_ = write_ = count_ = 0; }

private:
    std::array<uint8_t, TCP_BUF_SIZE> buf_{};
    size_t read_{0};
    size_t write_{0};
    size_t count_{0};
};
