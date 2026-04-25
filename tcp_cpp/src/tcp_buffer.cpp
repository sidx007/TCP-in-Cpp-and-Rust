// tcp_buffer.cpp — CircularBuffer implementation
// Part of: TCP from Scratch (C++23)

#include "tcp_buffer.hpp"
#include <cassert>
#include <algorithm>

size_t CircularBuffer::write(const uint8_t* data, size_t len) {
    size_t can_write = std::min(len, available_write());
    if (can_write == 0) return 0;

    // Space from write_ to end of buf
    size_t tail_space = TCP_BUF_SIZE - write_;
    size_t first_chunk = std::min(can_write, tail_space);
    std::memcpy(buf_.data() + write_, data, first_chunk);

    size_t second_chunk = can_write - first_chunk;
    if (second_chunk > 0) {
        std::memcpy(buf_.data(), data + first_chunk, second_chunk);
    }

    write_ = (write_ + can_write) % TCP_BUF_SIZE;
    count_ += can_write;
    return can_write;
}

size_t CircularBuffer::read(uint8_t* dest, size_t len) {
    size_t can_read = std::min(len, available_read());
    if (can_read == 0) return 0;

    size_t tail_avail = TCP_BUF_SIZE - read_;
    size_t first_chunk = std::min(can_read, tail_avail);
    std::memcpy(dest, buf_.data() + read_, first_chunk);

    size_t second_chunk = can_read - first_chunk;
    if (second_chunk > 0) {
        std::memcpy(dest + first_chunk, buf_.data(), second_chunk);
    }

    read_ = (read_ + can_read) % TCP_BUF_SIZE;
    count_ -= can_read;
    return can_read;
}

size_t CircularBuffer::peek(size_t offset, uint8_t* dest, size_t len) const {
    if (offset >= count_) return 0;
    size_t can_peek = std::min(len, count_ - offset);

    size_t start = (read_ + offset) % TCP_BUF_SIZE;
    size_t tail_avail = TCP_BUF_SIZE - start;
    size_t first_chunk = std::min(can_peek, tail_avail);
    std::memcpy(dest, buf_.data() + start, first_chunk);

    size_t second_chunk = can_peek - first_chunk;
    if (second_chunk > 0) {
        std::memcpy(dest + first_chunk, buf_.data(), second_chunk);
    }

    return can_peek;
}

void CircularBuffer::consume(size_t n) {
    size_t actual = std::min(n, count_);
    read_ = (read_ + actual) % TCP_BUF_SIZE;
    count_ -= actual;
}
