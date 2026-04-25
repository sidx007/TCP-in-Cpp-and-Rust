#pragma once
// tcp_listener.hpp — TcpListener: passive open + accept
// Part of: TCP from Scratch (C++23)

#include "tcp_connection.hpp"
#include "raw_socket.hpp"
#include <queue>
#include <mutex>
#include <condition_variable>
#include <memory>
#include <string>
#include <thread>
#include <atomic>
#include <unordered_map>

// Key for the connection table: (src_ip, src_port, dst_ip, dst_port)
struct ConnKey {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    bool operator==(const ConnKey& o) const {
        return src_ip==o.src_ip && dst_ip==o.dst_ip &&
               src_port==o.src_port && dst_port==o.dst_port;
    }
};
struct ConnKeyHash {
    size_t operator()(const ConnKey& k) const {
        size_t h = k.src_ip;
        h ^= (size_t)k.dst_ip   << 16;
        h ^= (size_t)k.src_port << 32;
        h ^= (size_t)k.dst_port << 48;
        return h;
    }
};

// PacketSink backed by a RawSocket
class RawSocketSink : public PacketSink {
public:
    explicit RawSocketSink(RawSocket* sock, MacAddr gw_mac)
        : sock_(sock), gw_mac_(gw_mac) {}

    void send_segment(uint32_t src_ip, uint32_t dst_ip,
                      uint16_t src_port, uint16_t dst_port,
                      uint32_t seq, uint32_t ack,
                      uint8_t flags, uint16_t window,
                      const uint8_t* payload, size_t payload_len) override;
private:
    RawSocket* sock_;
    MacAddr    gw_mac_;
};

class TcpStream; // forward

class TcpListener {
public:
    // bind_addr: "0.0.0.0:9999" or "192.168.1.1:9999"
    static TcpListener bind(const std::string& bind_addr, const std::string& iface = "eth0");

    // Blocks until a new connection is established; returns a TcpStream
    std::unique_ptr<TcpStream> accept();

    void close();
    ~TcpListener() { close(); }

    // Expose for timer thread
    void tick_all();
    RawSocket& raw_socket() { return sock_; }

private:
    TcpListener() = default;

    void rx_thread_func();
    void timer_thread_func();
    void dispatch_segment(const uint8_t* frame, size_t frame_len);

    RawSocket  sock_;
    uint32_t   local_ip_{0};
    uint16_t   local_port_{0};
    MacAddr    gw_mac_{};

    mutable std::mutex table_mtx_;
    std::unordered_map<ConnKey, std::shared_ptr<TcpConnection>, ConnKeyHash> table_;

    // Newly established connections waiting for accept()
    std::mutex              accept_mtx_;
    std::condition_variable accept_cv_;
    std::queue<std::shared_ptr<TcpConnection>> accept_queue_;

    std::thread rx_thread_;
    std::thread timer_thread_;
    std::atomic<bool> running_{false};
};
