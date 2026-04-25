// raw_socket.rs — AF_PACKET raw socket I/O and ARP (Linux)
// Part of: TCP from Scratch (Rust)
//
// All unsafe code is isolated in this file (libc calls only).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use std::io;

use libc::{
    AF_PACKET, SOCK_RAW, ETH_P_ALL, ETH_P_IP, ETH_P_ARP,
    sockaddr_ll, IFNAMSIZ, SIOCGIFINDEX, SIOCGIFHWADDR, SIOCGIFADDR,
    ifreq, socket, bind, sendto, recvfrom, close, poll,
    pollfd, POLLIN,
    sockaddr, socklen_t, c_int, c_void,
    AF_INET,
};

use crate::ip::{IpHeader, IP_PROTO_TCP};
use crate::tcp_header::tcp_build;
use crate::util::ip_to_str;

pub type MacAddr = [u8; 6];
pub const ETH_HDR_LEN: usize = 14;
pub const MAX_FRAME:   usize = 65536;

// ─── Ethernet header ───────────────────────────────────────────────────────
pub fn parse_eth(frame: &[u8]) -> Option<([u8;6], [u8;6], u16)> {
    if frame.len() < ETH_HDR_LEN { return None; }
    let dst: [u8;6] = frame[0..6].try_into().ok()?;
    let src: [u8;6] = frame[6..12].try_into().ok()?;
    let etype = u16::from_be_bytes([frame[12], frame[13]]);
    Some((dst, src, etype))
}

pub fn build_eth_frame(dst: &MacAddr, src: &MacAddr, ethertype: u16,
                       payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETH_HDR_LEN + payload.len());
    frame.extend_from_slice(dst);
    frame.extend_from_slice(src);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

// ─── RawSocket ─────────────────────────────────────────────────────────────
pub struct RawSocket {
    fd:        c_int,
    pub ifindex:   i32,
    pub our_mac:   MacAddr,
    pub our_ip:    u32,   // network byte order
    iface:     String,
    arp_cache: HashMap<u32, MacAddr>,
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { close(self.fd); }
        }
    }
}

impl RawSocket {
    pub fn open(iface: &str) -> io::Result<Self> {
        let fd = unsafe {
            socket(AF_PACKET, SOCK_RAW, (ETH_P_ALL as u16).to_be() as c_int)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut sock = RawSocket {
            fd,
            ifindex: 0,
            our_mac: [0u8; 6],
            our_ip: 0,
            iface: iface.to_string(),
            arp_cache: HashMap::new(),
        };

        sock.get_iface_info()?;

        // Bind to interface
        let mut addr: sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family   = AF_PACKET as u16;
        addr.sll_protocol = (ETH_P_ALL as u16).to_be();
        addr.sll_ifindex  = sock.ifindex;

        let ret = unsafe {
            bind(fd,
                 &addr as *const sockaddr_ll as *const sockaddr,
                 std::mem::size_of::<sockaddr_ll>() as socklen_t)
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        log::info!("RawSocket: opened {} ifindex={} ip={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            iface, sock.ifindex, ip_to_str(sock.our_ip),
            sock.our_mac[0], sock.our_mac[1], sock.our_mac[2],
            sock.our_mac[3], sock.our_mac[4], sock.our_mac[5]);

        Ok(sock)
    }

    fn get_iface_info(&mut self) -> io::Result<()> {
        let mut ifr: ifreq = unsafe { std::mem::zeroed() };
        let name_bytes = self.iface.as_bytes();
        let len = name_bytes.len().min(IFNAMSIZ - 1);
        unsafe {
            std::ptr::copy_nonoverlapping(
                name_bytes.as_ptr() as *const libc::c_char,
                ifr.ifr_name.as_mut_ptr(),
                len,
            );
        }

        // SIOCGIFINDEX
        if unsafe { libc::ioctl(self.fd, SIOCGIFINDEX as _, &mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        self.ifindex = unsafe { ifr.ifr_ifru.ifru_ifindex };

        // SIOCGIFHWADDR
        if unsafe { libc::ioctl(self.fd, SIOCGIFHWADDR as _, &mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let sa_data = ifr.ifr_ifru.ifru_hwaddr.sa_data;
            for i in 0..6 {
                self.our_mac[i] = sa_data[i] as u8;
            }
        }

        // SIOCGIFADDR
        if unsafe { libc::ioctl(self.fd, SIOCGIFADDR as _, &mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let sa = &ifr.ifr_ifru.ifru_addr as *const libc::sockaddr
                as *const libc::sockaddr_in;
            self.our_ip = (*sa).sin_addr.s_addr;
        }

        Ok(())
    }

    /// Receive one Ethernet frame. Returns 0 if it's our own TX.
    pub fn recv_frame(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut src: sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut src_len = std::mem::size_of::<sockaddr_ll>() as socklen_t;
        let n = unsafe {
            recvfrom(self.fd,
                     buf.as_mut_ptr() as *mut c_void,
                     buf.len(),
                     0,
                     &mut src as *mut sockaddr_ll as *mut sockaddr,
                     &mut src_len)
        };
        if n < 0 { return Err(io::Error::last_os_error()); }
        // Filter own TX frames (PACKET_OUTGOING = 4)
        if src.sll_pkttype == 4 { return Ok(0); }
        Ok(n as usize)
    }

    /// Send a raw Ethernet frame.
    pub fn send_frame(&self, frame: &[u8]) -> io::Result<()> {
        let mut addr: sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family   = AF_PACKET as u16;
        addr.sll_ifindex  = self.ifindex;
        addr.sll_protocol = (ETH_P_IP as u16).to_be();
        let ret = unsafe {
            sendto(self.fd,
                   frame.as_ptr() as *const c_void,
                   frame.len(),
                   0,
                   &addr as *const sockaddr_ll as *const sockaddr,
                   std::mem::size_of::<sockaddr_ll>() as socklen_t)
        };
        if ret < 0 { return Err(io::Error::last_os_error()); }
        Ok(())
    }

    /// Build and send a TCP frame (Ethernet + IP + TCP).
    pub fn send_tcp_frame(&self, dst_mac: &MacAddr,
                          ip_hdr: &IpHeader, tcp_seg: &[u8]) -> io::Result<()> {
        let mut ip_buf = [0u8; 20];
        ip_hdr.serialize_into(&mut ip_buf);

        let mut payload = Vec::with_capacity(20 + tcp_seg.len());
        payload.extend_from_slice(&ip_buf);
        payload.extend_from_slice(tcp_seg);

        let frame = build_eth_frame(dst_mac, &self.our_mac, 0x0800, &payload);
        self.send_frame(&frame)
    }

    /// ARP resolve: returns cached or sends ARP request and waits for reply.
    pub fn arp_resolve(&mut self, target_ip: u32, timeout_ms: u64) -> Option<MacAddr> {
        if let Some(mac) = self.arp_cache.get(&target_ip) {
            return Some(*mac);
        }
        if self.send_arp_request(target_ip).is_err() {
            log::error!("ARP request failed for {}", ip_to_str(target_ip));
            return None;
        }
        self.wait_arp_reply(target_ip, Duration::from_millis(timeout_ms))
    }

    fn send_arp_request(&self, target_ip: u32) -> io::Result<()> {
        let mut arp = [0u8; 28];
        // hw_type=1 (Ethernet), proto=0x0800, hw_len=6, proto_len=4
        arp[0..2].copy_from_slice(&1u16.to_be_bytes());
        arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
        arp[4] = 6; arp[5] = 4;
        arp[6..8].copy_from_slice(&1u16.to_be_bytes()); // request
        arp[8..14].copy_from_slice(&self.our_mac);
        arp[14..18].copy_from_slice(&self.our_ip.to_ne_bytes());
        // target mac = 0, target ip
        arp[24..28].copy_from_slice(&target_ip.to_ne_bytes());

        let bcast = [0xFF_u8; 6];
        let frame = build_eth_frame(&bcast, &self.our_mac, ETH_P_ARP as u16, &arp);

        let mut addr: sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family  = AF_PACKET as u16;
        addr.sll_ifindex = self.ifindex;
        addr.sll_protocol= (ETH_P_ARP as u16).to_be();
        let ret = unsafe {
            sendto(self.fd,
                   frame.as_ptr() as *const c_void, frame.len(), 0,
                   &addr as *const sockaddr_ll as *const sockaddr,
                   std::mem::size_of::<sockaddr_ll>() as socklen_t)
        };
        if ret < 0 { return Err(io::Error::last_os_error()); }
        Ok(())
    }

    fn wait_arp_reply(&mut self, target_ip: u32, timeout: Duration) -> Option<MacAddr> {
        let deadline = Instant::now() + timeout;
        let mut buf = vec![0u8; MAX_FRAME];
        while Instant::now() < deadline {
            let remaining = (deadline - Instant::now()).as_millis() as i32;
            let mut pfd = pollfd { fd: self.fd, events: POLLIN, revents: 0 };
            let r = unsafe { poll(&mut pfd, 1, remaining) };
            if r <= 0 { break; }

            let n = match self.recv_frame(&mut buf) {
                Ok(n) if n > 0 => n,
                _ => continue,
            };
            let frame = &buf[..n];
            if frame.len() < ETH_HDR_LEN + 28 { continue; }
            let etype = u16::from_be_bytes([frame[12], frame[13]]);
            if etype != ETH_P_ARP as u16 { continue; }

            let arp = &frame[ETH_HDR_LEN..];
            let op = u16::from_be_bytes([arp[6], arp[7]]);
            if op != 2 { continue; } // not reply
            let sender_ip = u32::from_ne_bytes([arp[14],arp[15],arp[16],arp[17]]);
            if sender_ip != target_ip { continue; }

            let mac: MacAddr = arp[8..14].try_into().ok()?;
            self.arp_cache.insert(target_ip, mac);
            return Some(mac);
        }
        None
    }
}
