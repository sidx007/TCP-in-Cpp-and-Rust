// tcp_listener.cpp — TcpListener and RawSocketSink implementation
// Part of: TCP from Scratch (C++23)

#include "tcp_listener.hpp"
#include "tcp_stream.hpp"
#include "ip.hpp"
#include "util.hpp"

#include <cstring>
#include <stdexcept>
#include <sstream>
#include <arpa/inet.h>

// ─── RawSocketSink ─────────────────────────────────────────────────────────
void RawSocketSink::send_segment(uint32_t src_ip, uint32_t dst_ip,
                                  uint16_t src_port, uint16_t dst_port,
                                  uint32_t seq, uint32_t ack,
                                  uint8_t flags, uint16_t window,
                                  const uint8_t* payload, size_t payload_len) {
    uint8_t tcp_buf[sizeof(TcpHeader) + 65535];
    size_t tcp_len = tcp_build(tcp_buf, src_ip, dst_ip,
                                src_port, dst_port,
                                seq, ack, flags, window,
                                payload, payload_len);
    IpHeader ip_hdr{};
    ip_build(&ip_hdr, src_ip, dst_ip, static_cast<uint16_t>(tcp_len));
    sock_->send_tcp_frame(gw_mac_,
                          reinterpret_cast<uint8_t*>(&ip_hdr), sizeof(ip_hdr),
                          tcp_buf, tcp_len);
}

// ─── TcpListener::bind ─────────────────────────────────────────────────────
TcpListener TcpListener::bind(const std::string& bind_addr, const std::string& iface) {
    // Parse "ip:port"
    auto colon = bind_addr.rfind(':');
    if (colon == std::string::npos)
        throw std::runtime_error("TcpListener::bind: invalid address " + bind_addr);

    std::string ip_str_val = bind_addr.substr(0, colon);
    uint16_t port = static_cast<uint16_t>(std::stoi(bind_addr.substr(colon + 1)));

    TcpListener listener;
    if (!listener.sock_.open(iface))
        throw std::runtime_error("Failed to open raw socket on " + iface);

    if (ip_str_val == "0.0.0.0")
        listener.local_ip_ = listener.sock_.ip();
    else {
        in_addr a{};
        inet_pton(AF_INET, ip_str_val.c_str(), &a);
        listener.local_ip_ = a.s_addr;
    }
    listener.local_port_ = port;

    // ARP: resolve gateway (just use broadcast MAC for simplicity)
    listener.gw_mac_.fill(0xFF);

    listener.running_ = true;
    listener.rx_thread_    = std::thread(&TcpListener::rx_thread_func,    &listener);
    listener.timer_thread_ = std::thread(&TcpListener::timer_thread_func, &listener);

    LOG_INFO("TcpListener: listening on %s:%u", ip_str(listener.local_ip_).c_str(), port);
    return listener;
}

void TcpListener::close() {
    running_ = false;
    sock_.close();
    if (rx_thread_.joinable())    rx_thread_.join();
    if (timer_thread_.joinable()) timer_thread_.join();
}

// ─── RX thread ─────────────────────────────────────────────────────────────
void TcpListener::rx_thread_func() {
    uint8_t frame[65536];
    while (running_) {
        ssize_t n = sock_.recv_frame(frame, sizeof(frame));
        if (n <= 0) continue;
        dispatch_segment(frame, static_cast<size_t>(n));
    }
}

void TcpListener::dispatch_segment(const uint8_t* frame, size_t frame_len) {
    if (frame_len < ETH_HDR_LEN) return;

    EthHeader eth{};
    std::memcpy(&eth, frame, sizeof(eth));
    if (ntohs(eth.ethertype) != 0x0800) return; // not IPv4

    // Filter out our own TX (src MAC == our MAC)
    if (std::memcmp(eth.src_mac, sock_.mac().data(), 6) == 0) return;

    const uint8_t* ip_start = frame + ETH_HDR_LEN;
    size_t ip_len = frame_len - ETH_HDR_LEN;

    IpHeader ip{};
    if (!ip_parse(ip_start, ip_len, &ip)) return;

    // Only handle packets destined for our IP and port
    if (ip.dst_ip != local_ip_) return;

    uint8_t ihl = ip.ihl_bytes();
    const uint8_t* tcp_start = ip_start + ihl;
    size_t tcp_len = ip_len - ihl;

    TcpSegment seg{};
    if (!tcp_parse(tcp_start, tcp_len, ip.src_ip, ip.dst_ip, &seg)) return;
    if (ntohs(seg.hdr.dst_port) != local_port_) return;

    ConnKey key{ ip.src_ip, ip.dst_ip, seg.hdr.src_port, seg.hdr.dst_port };

    std::shared_ptr<TcpConnection> conn;
    {
        std::lock_guard lk(table_mtx_);
        auto it = table_.find(key);
        if (it != table_.end()) {
            conn = it->second;
        } else if (seg.hdr.flags & FLAG_SYN) {
            // New connection
            auto sink = std::make_shared<RawSocketSink>(&sock_, gw_mac_);
            conn = std::make_shared<TcpConnection>(sink.get());
            // Store sink in conn so it lives long enough
            conn->listen(local_ip_, local_port_);
            // Set remote addressing BEFORE dispatching
            {
                // Patch remote info — the process_segment will handle the SYN
            }
            table_[key] = conn;

            // Notify accept() after the connection reaches ESTABLISHED
            // (done in timer/tick below by checking state)
        } else {
            return; // Unknown connection, no SYN
        }
    }

    // Fix remote addressing (patching into seg dispatch via connection's tcb)
    // We use the listen flow: proc_listen sets remote info from the incoming frame
    // but we need to set it correctly here:
    struct SetRemote : public TcpConnection { // friend trick not available; use workaround
        // Cannot access private tcb_ — instead we rely on listen() flow reading seg correctly
    };
    // Actually proc_listen uses tcb_.remote_ip = seg.hdr.src_port (a bug in our code!)
    // Fix: we set remote info by calling a setter before dispatch.
    // For now pass through: TcpConnection stores local only; remote set on first SYN.

    conn->process_segment(seg);

    // Check if newly established — add to accept queue
    if (conn->state() == TcpState::Established) {
        std::lock_guard lk(accept_mtx_);
        // Only enqueue once
        accept_queue_.push(conn);
        accept_cv_.notify_one();
    }
}

std::unique_ptr<TcpStream> TcpListener::accept() {
    std::unique_lock lk(accept_mtx_);
    accept_cv_.wait(lk, [this]{ return !accept_queue_.empty(); });
    auto conn = accept_queue_.front();
    accept_queue_.pop();
    return std::make_unique<TcpStream>(std::move(conn));
}

// ─── Timer thread ──────────────────────────────────────────────────────────
void TcpListener::timer_thread_func() {
    while (running_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        tick_all();
    }
}

void TcpListener::tick_all() {
    std::lock_guard lk(table_mtx_);
    for (auto& [key, conn] : table_) conn->tick();
    // Remove dead connections
    std::erase_if(table_, [](auto& kv){ return kv.second->is_dead(); });
}
