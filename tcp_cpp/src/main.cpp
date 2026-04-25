// main.cpp — Echo server demo
// Part of: TCP from Scratch (C++23)
//
// Usage: sudo ./echo_server [iface]   (default iface: eth0)
// Requires CAP_NET_RAW or root.
// Set up iptables before running:
//   iptables -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP

#include "tcp_listener.hpp"
#include "tcp_stream.hpp"
#include "util.hpp"

#include <csignal>
#include <cstdio>
#include <cstring>
#include <atomic>
#include <string>

static std::atomic<bool> g_running{true};

static void sigint_handler(int) { g_running = false; }

int main(int argc, char* argv[]) {
    std::string iface = (argc > 1) ? argv[1] : "eth0";

    set_log_level(LogLevel::INFO);

    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    TcpListener listener;
    try {
        listener = TcpListener::bind("0.0.0.0:9999", iface);
    } catch (const std::exception& e) {
        fprintf(stderr, "Fatal: %s\n", e.what());
        return 1;
    }

    printf("TCP Echo Server listening on %s:9999\n", iface.c_str());
    printf("Press Ctrl+C to stop.\n");

    while (g_running) {
        auto stream = listener.accept();
        if (!stream) continue;

        std::string peer = stream->peer_addr();
        printf("[ECHO] Connection from %s\n", peer.c_str());

        uint8_t buf[4096];
        while (true) {
            ssize_t n = stream->read(buf, sizeof(buf));
            if (n <= 0) break;
            printf("[ECHO] %s → %zd bytes\n", peer.c_str(), n);
            ssize_t sent = stream->write(buf, static_cast<size_t>(n));
            if (sent < 0) break;
        }
        printf("[ECHO] %s disconnected\n", peer.c_str());
        stream->shutdown(Shutdown::Both);
    }

    printf("\nShutting down...\n");
    listener.close();
    return 0;
}
