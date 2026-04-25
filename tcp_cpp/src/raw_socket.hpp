#pragma once
// raw_socket.hpp — AF_PACKET raw socket I/O and ARP
// Part of: TCP from Scratch (C++23)

#include <cstdint>
#include <cstring>
#include <string>
#include <optional>
#include <unordered_map>
#include <mutex>
#include <vector>

#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>

static constexpr size_t ETH_HDR_LEN  = 14;
static constexpr size_t MAX_FRAME_LEN = 65536;

#pragma pack(push, 1)
struct EthHeader {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ethertype;   // network byte order; 0x0800 = IPv4
};
#pragma pack(pop)

static_assert(sizeof(EthHeader) == 14);

// MAC address (6 bytes)
using MacAddr = std::array<uint8_t, 6>;

// ─── RawSocket class ──────────────────────────────────────────────────────
class RawSocket {
public:
    // Open AF_PACKET socket bound to the named interface (e.g. "eth0")
    // Returns false on failure (sets errno)
    bool open(const std::string& iface);

    void close();
    ~RawSocket() { close(); }

    // Read one Ethernet frame (blocks).
    // Returns number of bytes read, or -1 on error.
    ssize_t recv_frame(uint8_t* buf, size_t buf_len);

    // Send a complete Ethernet frame.
    bool send_frame(const uint8_t* frame, size_t len);

    // Build and send an Ethernet/IP/TCP frame.
    // dst_mac: 6-byte destination MAC
    bool send_tcp_frame(const MacAddr& dst_mac,
                        const uint8_t* ip_hdr,  size_t ip_hdr_len,
                        const uint8_t* tcp_seg, size_t tcp_seg_len);

    // ARP: resolve IPv4 address to MAC on the local subnet.
    // Blocks up to timeout_ms milliseconds.
    std::optional<MacAddr> arp_resolve(uint32_t target_ip, int timeout_ms = 2000);

    // Getters
    int        fd()        const { return fd_; }
    MacAddr    mac()       const { return our_mac_; }
    uint32_t   ip()        const { return our_ip_; }   // network byte order
    int        ifindex()   const { return ifindex_; }
    const std::string& iface() const { return iface_; }

private:
    int         fd_{-1};
    int         ifindex_{0};
    MacAddr     our_mac_{};
    uint32_t    our_ip_{0};   // network byte order
    std::string iface_;

    mutable std::mutex           arp_cache_mtx_;
    std::unordered_map<uint32_t, MacAddr> arp_cache_;

    bool get_iface_info();
    bool send_arp_request(uint32_t target_ip);
    std::optional<MacAddr> wait_arp_reply(uint32_t target_ip, int timeout_ms);
};
