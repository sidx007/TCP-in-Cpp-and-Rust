#pragma once
// tcp_stream.hpp — TcpStream: active connect + read/write/close
// Part of: TCP from Scratch (C++23)

#include "tcp_connection.hpp"
#include <memory>
#include <string>

enum class Shutdown { Read, Write, Both };

class TcpStream {
public:
    // Construct from an already-established connection (from accept())
    explicit TcpStream(std::shared_ptr<TcpConnection> conn);

    // Active open: "ip:port" — blocks until ESTABLISHED
    static TcpStream connect(const std::string& remote_addr,
                             const std::string& iface = "eth0");

    // I/O
    ssize_t read (uint8_t* buf, size_t len);
    ssize_t write(const uint8_t* buf, size_t len);
    void    flush();
    void    shutdown(Shutdown how);

    // Metadata
    std::string local_addr() const;
    std::string peer_addr()  const;

    ~TcpStream();

private:
    std::shared_ptr<TcpConnection> conn_;
};
