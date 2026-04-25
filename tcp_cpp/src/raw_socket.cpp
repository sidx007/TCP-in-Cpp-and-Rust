// raw_socket.cpp — AF_PACKET socket implementation + ARP
// Part of: TCP from Scratch (C++23)

#include "raw_socket.hpp"
#include "ip.hpp"
#include "util.hpp"

#include <cerrno>
#include <cstring>
#include <cstdio>
#include <stdexcept>

#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_arp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <ifaddrs.h>
#include <poll.h>
#include <arpa/inet.h>

// ─── ARP packet structure ──────────────────────────────────────────────────
#pragma pack(push, 1)
struct ArpPacket {
    uint16_t hw_type;     // 0x0001 = Ethernet
    uint16_t proto_type;  // 0x0800 = IPv4
    uint8_t  hw_len;      // 6
    uint8_t  proto_len;   // 4
    uint16_t operation;   // 1=request, 2=reply
    uint8_t  sender_mac[6];
    uint32_t sender_ip;
    uint8_t  target_mac[6];
    uint32_t target_ip;
};
#pragma pack(pop)

// ─── Open socket ──────────────────────────────────────────────────────────
bool RawSocket::open(const std::string& iface) {
    iface_ = iface;
    fd_ = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd_ < 0) {
        LOG_ERROR("socket(AF_PACKET): %s", strerror(errno));
        return false;
    }
    if (!get_iface_info()) {
        ::close(fd_);
        fd_ = -1;
        return false;
    }

    sockaddr_ll addr{};
    addr.sll_family   = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex  = ifindex_;
    if (bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        LOG_ERROR("bind(AF_PACKET): %s", strerror(errno));
        ::close(fd_);
        fd_ = -1;
        return false;
    }

    LOG_INFO("RawSocket: opened %s ifindex=%d ip=%s mac=%02x:%02x:%02x:%02x:%02x:%02x",
             iface_.c_str(), ifindex_, ip_str(our_ip_).c_str(),
             our_mac_[0], our_mac_[1], our_mac_[2],
             our_mac_[3], our_mac_[4], our_mac_[5]);
    return true;
}

void RawSocket::close() {
    if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
}

// ─── Get interface MAC + IP ────────────────────────────────────────────────
bool RawSocket::get_iface_info() {
    // Get ifindex
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, iface_.c_str(), IFNAMSIZ - 1);
    if (ioctl(fd_, SIOCGIFINDEX, &ifr) < 0) {
        LOG_ERROR("SIOCGIFINDEX(%s): %s", iface_.c_str(), strerror(errno));
        return false;
    }
    ifindex_ = ifr.ifr_ifindex;

    // Get MAC
    if (ioctl(fd_, SIOCGIFHWADDR, &ifr) < 0) {
        LOG_ERROR("SIOCGIFHWADDR(%s): %s", iface_.c_str(), strerror(errno));
        return false;
    }
    std::memcpy(our_mac_.data(), ifr.ifr_hwaddr.sa_data, 6);

    // Get IP via getifaddrs
    ifaddrs* ifa_list = nullptr;
    getifaddrs(&ifa_list);
    for (ifaddrs* ifa = ifa_list; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (iface_ != ifa->ifa_name) continue;
        our_ip_ = reinterpret_cast<sockaddr_in*>(ifa->ifa_addr)->sin_addr.s_addr;
        break;
    }
    if (ifa_list) freeifaddrs(ifa_list);
    return true;
}

// ─── Recv/Send ─────────────────────────────────────────────────────────────
ssize_t RawSocket::recv_frame(uint8_t* buf, size_t buf_len) {
    sockaddr_ll src{};
    socklen_t slen = sizeof(src);
    ssize_t n = recvfrom(fd_, buf, buf_len, 0,
                         reinterpret_cast<sockaddr*>(&src), &slen);
    // Filter out our own TX frames (AF_PACKET echoes them)
    if (n > 0 && src.sll_pkttype == PACKET_OUTGOING) return 0;
    return n;
}

bool RawSocket::send_frame(const uint8_t* frame, size_t len) {
    sockaddr_ll addr{};
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = ifindex_;
    addr.sll_protocol = htons(ETH_P_IP);
    ssize_t sent = sendto(fd_, frame, len, 0,
                          reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (sent < 0) {
        LOG_ERROR("sendto: %s", strerror(errno));
        return false;
    }
    return true;
}

bool RawSocket::send_tcp_frame(const MacAddr& dst_mac,
                               const uint8_t* ip_hdr,  size_t ip_hdr_len,
                               const uint8_t* tcp_seg, size_t tcp_seg_len) {
    uint8_t frame[MAX_FRAME_LEN];
    size_t offset = 0;

    // Ethernet header
    EthHeader eth{};
    std::memcpy(eth.dst_mac, dst_mac.data(), 6);
    std::memcpy(eth.src_mac, our_mac_.data(), 6);
    eth.ethertype = htons(0x0800);
    std::memcpy(frame + offset, &eth, sizeof(eth));
    offset += sizeof(eth);

    std::memcpy(frame + offset, ip_hdr, ip_hdr_len);
    offset += ip_hdr_len;
    std::memcpy(frame + offset, tcp_seg, tcp_seg_len);
    offset += tcp_seg_len;

    return send_frame(frame, offset);
}

// ─── ARP ──────────────────────────────────────────────────────────────────
bool RawSocket::send_arp_request(uint32_t target_ip) {
    uint8_t frame[sizeof(EthHeader) + sizeof(ArpPacket)];

    EthHeader eth{};
    std::memset(eth.dst_mac, 0xFF, 6); // broadcast
    std::memcpy(eth.src_mac, our_mac_.data(), 6);
    eth.ethertype = htons(ETH_P_ARP);
    std::memcpy(frame, &eth, sizeof(eth));

    ArpPacket arp{};
    arp.hw_type    = htons(1);
    arp.proto_type = htons(ETH_P_IP);
    arp.hw_len     = 6;
    arp.proto_len  = 4;
    arp.operation  = htons(1); // request
    std::memcpy(arp.sender_mac, our_mac_.data(), 6);
    arp.sender_ip  = our_ip_;
    std::memset(arp.target_mac, 0, 6);
    arp.target_ip  = target_ip;
    std::memcpy(frame + sizeof(eth), &arp, sizeof(arp));

    sockaddr_ll addr{};
    addr.sll_family  = AF_PACKET;
    addr.sll_ifindex = ifindex_;
    addr.sll_protocol= htons(ETH_P_ARP);
    return sendto(fd_, frame, sizeof(frame), 0,
                  reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) > 0;
}

std::optional<MacAddr> RawSocket::wait_arp_reply(uint32_t target_ip, int timeout_ms) {
    uint8_t buf[MAX_FRAME_LEN];
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeout_ms);

    while (std::chrono::steady_clock::now() < deadline) {
        int remaining_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count());
        if (remaining_ms <= 0) break;

        pollfd pfd{fd_, POLLIN, 0};
        int r = poll(&pfd, 1, remaining_ms);
        if (r <= 0) break;

        ssize_t n = recv(fd_, buf, sizeof(buf), 0);
        if (n < static_cast<ssize_t>(sizeof(EthHeader) + sizeof(ArpPacket))) continue;

        EthHeader eth{};
        std::memcpy(&eth, buf, sizeof(eth));
        if (ntohs(eth.ethertype) != ETH_P_ARP) continue;

        ArpPacket arp{};
        std::memcpy(&arp, buf + sizeof(eth), sizeof(arp));
        if (ntohs(arp.operation) != 2) continue; // not a reply
        if (arp.sender_ip != target_ip) continue;

        MacAddr mac;
        std::memcpy(mac.data(), arp.sender_mac, 6);

        std::lock_guard<std::mutex> lk(arp_cache_mtx_);
        arp_cache_[target_ip] = mac;
        return mac;
    }
    return std::nullopt;
}

std::optional<MacAddr> RawSocket::arp_resolve(uint32_t target_ip, int timeout_ms) {
    // Check cache first
    {
        std::lock_guard<std::mutex> lk(arp_cache_mtx_);
        auto it = arp_cache_.find(target_ip);
        if (it != arp_cache_.end()) return it->second;
    }

    if (!send_arp_request(target_ip)) {
        LOG_ERROR("Failed to send ARP request");
        return std::nullopt;
    }

    auto result = wait_arp_reply(target_ip, timeout_ms);
    if (!result) {
        LOG_ERROR("ARP timeout for %s", ip_str(target_ip).c_str());
    }
    return result;
}
