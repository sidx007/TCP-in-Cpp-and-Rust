#pragma once
// util.hpp — Thread-safe logging and byte-swap helpers
// Part of: TCP from Scratch (C++23)

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <mutex>
#include <string>
#include <arpa/inet.h>

// ─── Byte-swap helpers ─────────────────────────────────────────────────────
// Use the OS-provided htons/htonl (POSIX, no UB)

inline uint16_t net_to_host16(uint16_t v) { return ntohs(v); }
inline uint32_t net_to_host32(uint32_t v) { return ntohl(v); }
inline uint16_t host_to_net16(uint16_t v) { return htons(v); }
inline uint32_t host_to_net32(uint32_t v) { return htonl(v); }

// ─── Sequence-number arithmetic (RFC 793 §3.3) ─────────────────────────────
// seq_gt(a, b) := (a - b) mod 2^32 < 2^31  AND  a != b

inline bool seq_gt(uint32_t a, uint32_t b) {
    return (a != b) && ((a - b) < 0x80000000u);
}
inline bool seq_lt(uint32_t a, uint32_t b) {
    return seq_gt(b, a);
}
inline bool seq_ge(uint32_t a, uint32_t b) {
    return (a == b) || seq_gt(a, b);
}
inline bool seq_le(uint32_t a, uint32_t b) {
    return (a == b) || seq_lt(a, b);
}

// ─── Logging ───────────────────────────────────────────────────────────────

enum class LogLevel { DEBUG, INFO, WARN, ERROR };

namespace detail {
    inline std::mutex& log_mutex() {
        static std::mutex m;
        return m;
    }
    inline LogLevel& log_level() {
        static LogLevel lv = LogLevel::INFO;
        return lv;
    }
    inline const char* level_str(LogLevel l) {
        switch (l) {
            case LogLevel::DEBUG: return "DEBUG";
            case LogLevel::INFO:  return "INFO ";
            case LogLevel::WARN:  return "WARN ";
            case LogLevel::ERROR: return "ERROR";
        }
        return "?????";
    }
}

inline void set_log_level(LogLevel l) {
    detail::log_level() = l;
}

template<typename... Args>
void log_msg(LogLevel level, const char* fmt, Args&&... args) {
    if (level < detail::log_level()) return;
    std::lock_guard<std::mutex> lk(detail::log_mutex());
    // Timestamp
    timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_info{};
    gmtime_r(&ts.tv_sec, &tm_info);
    char tbuf[32];
    strftime(tbuf, sizeof(tbuf), "%H:%M:%S", &tm_info);
    fprintf(stderr, "[%s.%03ld][%s] ", tbuf, ts.tv_nsec / 1'000'000, detail::level_str(level));
    fprintf(stderr, fmt, std::forward<Args>(args)...);
    fprintf(stderr, "\n");
}

#define LOG_DEBUG(fmt, ...) log_msg(LogLevel::DEBUG, fmt, ##__VA_ARGS__)
#define LOG_INFO(fmt, ...)  log_msg(LogLevel::INFO,  fmt, ##__VA_ARGS__)
#define LOG_WARN(fmt, ...)  log_msg(LogLevel::WARN,  fmt, ##__VA_ARGS__)
#define LOG_ERROR(fmt, ...) log_msg(LogLevel::ERROR, fmt, ##__VA_ARGS__)

// ─── IPv4 address formatting helper ────────────────────────────────────────
inline std::string ip_str(uint32_t ip_be) {
    // ip_be is in network byte order
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_be, buf, sizeof(buf));
    return buf;
}
