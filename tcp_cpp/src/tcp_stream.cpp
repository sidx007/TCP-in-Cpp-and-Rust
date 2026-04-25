// tcp_stream.cpp — TcpStream implementation
// Part of: TCP from Scratch (C++23)

#include "tcp_stream.hpp"
#include "tcp_listener.hpp"
#include "util.hpp"
#include <sstream>
#include <stdexcept>
#include <arpa/inet.h>

TcpStream::TcpStream(std::shared_ptr<TcpConnection> conn) : conn_(std::move(conn)) {}

TcpStream TcpStream::connect(const std::string& remote_addr, const std::string& iface) {
    auto colon = remote_addr.rfind(':');
    if (colon == std::string::npos)
        throw std::runtime_error("TcpStream::connect: bad address");

    std::string ip_s = remote_addr.substr(0, colon);
    uint16_t port    = static_cast<uint16_t>(std::stoi(remote_addr.substr(colon+1)));

    in_addr a{};
    inet_pton(AF_INET, ip_s.c_str(), &a);
    uint32_t remote_ip = a.s_addr;

    // Open raw socket
    auto sock = std::make_shared<RawSocket>();
    if (!sock->open(iface))
        throw std::runtime_error("Failed to open raw socket");

    // Resolve remote MAC
    auto mac = sock->arp_resolve(remote_ip);
    if (!mac) throw std::runtime_error("ARP failed for " + ip_s);

    auto sink = std::make_shared<RawSocketSink>(sock.get(), *mac);
    auto conn = std::make_shared<TcpConnection>(sink.get());

    // Ephemeral source port
    uint16_t src_port = 49152 + (rand() % 16383);

    conn->connect_start(sock->ip(), src_port, remote_ip, port);
    if (!conn->wait_established(5000))
        throw std::runtime_error("Connection to " + remote_addr + " timed out");

    return TcpStream(conn);
}

ssize_t TcpStream::read(uint8_t* buf, size_t len) {
    return conn_->app_read(buf, len);
}

ssize_t TcpStream::write(const uint8_t* buf, size_t len) {
    return conn_->app_write(buf, len);
}

void TcpStream::flush() { /* data is sent immediately in app_write */ }

void TcpStream::shutdown(Shutdown how) {
    if (how == Shutdown::Write || how == Shutdown::Both)
        conn_->app_close();
}

std::string TcpStream::local_addr() const {
    return ip_str(0) + ":" + std::to_string(conn_->local_port());
}
std::string TcpStream::peer_addr() const {
    return ip_str(conn_->remote_ip()) + ":" + std::to_string(conn_->remote_port());
}

TcpStream::~TcpStream() {
    if (conn_ && conn_->state() == TcpState::Established)
        conn_->app_close();
}
