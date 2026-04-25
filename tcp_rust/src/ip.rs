// ip.rs — IPv4 header and Internet checksum
// Part of: TCP from Scratch (Rust)

use crate::util::*;

pub const IP_PROTO_TCP: u8  = 6;
pub const IP_TTL:       u8  = 64;
pub const IP_DF_FLAG:   u16 = 0x4000;

/// Internet checksum (RFC 1071).
/// Treats `data` as big-endian 16-bit words; odd byte padded with 0.
pub fn internet_checksum(data: &[u8]) -> u16 {
    internet_checksum_partial(data, 0)
}

pub fn internet_checksum_partial(data: &[u8], initial: u32) -> u16 {
    let mut sum: u32 = initial;
    let mut i = 0;
    while i + 1 <= data.len() {
        let word = u16::from_be_bytes([data[i], data[i+1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if data.len() % 2 == 1 {
        sum = sum.wrapping_add((data[data.len()-1] as u32) << 8);
    }
    // Fold 32-bit into 16-bit
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Parsed / built IPv4 header (20 bytes, no options).
#[derive(Clone, Debug)]
pub struct IpHeader {
    pub version_ihl:   u8,
    pub tos:           u8,
    pub total_length:  u16, // host order
    pub identification:u16,
    pub flags_frag:    u16,
    pub ttl:           u8,
    pub protocol:      u8,
    pub checksum:      u16,
    pub src_ip:        u32, // network byte order (as stored on wire)
    pub dst_ip:        u32,
}

impl IpHeader {
    pub const SIZE: usize = 20;

    pub fn ihl_bytes(&self) -> usize {
        ((self.version_ihl & 0x0F) as usize) * 4
    }

    /// Build a minimal IPv4/TCP header. src/dst in network byte order.
    pub fn build(src_ip: u32, dst_ip: u32, tcp_payload_len: usize) -> Self {
        let total = (Self::SIZE + tcp_payload_len) as u16;
        let mut hdr = IpHeader {
            version_ihl:    0x45,
            tos:            0,
            total_length:   total,
            identification: 0,
            flags_frag:     IP_DF_FLAG,
            ttl:            IP_TTL,
            protocol:       IP_PROTO_TCP,
            checksum:       0,
            src_ip,
            dst_ip,
        };
        hdr.checksum = hdr.compute_checksum();
        hdr
    }

    fn compute_checksum(&self) -> u16 {
        let mut buf = [0u8; Self::SIZE];
        self.serialize_into(&mut buf);
        buf[10] = 0; buf[11] = 0; // zero checksum field
        internet_checksum(&buf)
    }

    pub fn serialize_into(&self, buf: &mut [u8]) {
        buf[0]  = self.version_ihl;
        buf[1]  = self.tos;
        write_u16_be(buf, 2,  self.total_length);
        write_u16_be(buf, 4,  self.identification);
        write_u16_be(buf, 6,  self.flags_frag);
        buf[8]  = self.ttl;
        buf[9]  = self.protocol;
        write_u16_be(buf, 10, self.checksum);
        buf[12..16].copy_from_slice(&self.src_ip.to_be_bytes());
        buf[16..20].copy_from_slice(&self.dst_ip.to_be_bytes());
    }

    /// Parse from raw bytes. Returns None if not IPv4/TCP or too short.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::SIZE { return None; }
        let version = buf[0] >> 4;
        if version != 4 { return None; }
        if buf[9] != IP_PROTO_TCP { return None; }

        Some(IpHeader {
            version_ihl:    buf[0],
            tos:            buf[1],
            total_length:   read_u16_be(buf, 2),
            identification: read_u16_be(buf, 4),
            flags_frag:     read_u16_be(buf, 6),
            ttl:            buf[8],
            protocol:       buf[9],
            checksum:       read_u16_be(buf, 10),
            src_ip:         u32::from_be_bytes([buf[12],buf[13],buf[14],buf[15]]),
            dst_ip:         u32::from_be_bytes([buf[16],buf[17],buf[18],buf[19]]),
        })
    }
}
