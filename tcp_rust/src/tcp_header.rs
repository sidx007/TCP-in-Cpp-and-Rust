// tcp_header.rs — TCP header parse/build and checksum
// Part of: TCP from Scratch (Rust)

use crate::ip::internet_checksum_partial;
use crate::util::*;

// Flag constants
pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_PSH: u8 = 0x08;
pub const FLAG_ACK: u8 = 0x10;
pub const FLAG_URG: u8 = 0x20;

pub const TCP_MSS: usize = 1460;
pub const TCP_HEADER_LEN: usize = 20;

/// Parsed TCP header (20 bytes, no options).
#[derive(Clone, Debug)]
pub struct TcpHeader {
    pub src_port:    u16,
    pub dst_port:    u16,
    pub seq_num:     u32,
    pub ack_num:     u32,
    pub data_offset: u8,  // upper 4 bits = words; lower reserved
    pub flags:       u8,
    pub window_size: u16,
    pub checksum:    u16,
    pub urgent_ptr:  u16,
}

impl TcpHeader {
    pub fn header_len_bytes(&self) -> usize {
        ((self.data_offset >> 4) as usize) * 4
    }

    pub fn has_flag(&self, f: u8) -> bool { self.flags & f != 0 }

    pub fn serialize_into(&self, buf: &mut [u8]) {
        write_u16_be(buf, 0,  self.src_port);
        write_u16_be(buf, 2,  self.dst_port);
        write_u32_be(buf, 4,  self.seq_num);
        write_u32_be(buf, 8,  self.ack_num);
        buf[12] = self.data_offset;
        buf[13] = self.flags;
        write_u16_be(buf, 14, self.window_size);
        write_u16_be(buf, 16, self.checksum);
        write_u16_be(buf, 18, self.urgent_ptr);
    }

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < TCP_HEADER_LEN { return None; }
        Some(TcpHeader {
            src_port:    read_u16_be(buf, 0),
            dst_port:    read_u16_be(buf, 2),
            seq_num:     read_u32_be(buf, 4),
            ack_num:     read_u32_be(buf, 8),
            data_offset: buf[12],
            flags:       buf[13],
            window_size: read_u16_be(buf, 14),
            checksum:    read_u16_be(buf, 16),
            urgent_ptr:  read_u16_be(buf, 18),
        })
    }
}

/// Full TCP segment (header + payload reference).
pub struct TcpSegment {
    pub header:      TcpHeader,
    pub payload:     Vec<u8>,
    pub src_ip:      u32,
    pub dst_ip:      u32,
}

impl TcpSegment {
    pub fn src_port(&self) -> u16 { self.header.src_port }
    pub fn dst_port(&self) -> u16 { self.header.dst_port }
    pub fn seq(&self)      -> u32 { self.header.seq_num }
    pub fn ack(&self)      -> u32 { self.header.ack_num }
    pub fn window(&self)   -> u16 { self.header.window_size }
    pub fn flags(&self)    -> u8  { self.header.flags }
    pub fn has_flag(&self, f: u8) -> bool { self.header.has_flag(f) }
}

/// Compute TCP checksum over pseudo-header + header + payload.
pub fn tcp_checksum(src_ip: u32, dst_ip: u32,
                    hdr_bytes: &[u8], payload: &[u8]) -> u16 {
    let tcp_len = (hdr_bytes.len() + payload.len()) as u16;

    // Pseudo-header: src_ip(4) + dst_ip(4) + zero(1) + proto=6(1) + tcp_len(2)
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.to_be_bytes());
    pseudo[4..8].copy_from_slice(&dst_ip.to_be_bytes());
    pseudo[8]  = 0;
    pseudo[9]  = 6; // TCP
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());

    let mut sum: u32 = 0;
    // Sum pseudo-header (12 bytes = 6 words)
    for i in (0..12).step_by(2) {
        sum = sum.wrapping_add(u16::from_be_bytes([pseudo[i], pseudo[i+1]]) as u32);
    }
    // Sum header (checksum field zeroed)
    let mut hdr_copy = hdr_bytes.to_vec();
    hdr_copy[16] = 0; hdr_copy[17] = 0;
    for i in (0..hdr_copy.len()).step_by(2) {
        if i + 1 < hdr_copy.len() {
            sum = sum.wrapping_add(u16::from_be_bytes([hdr_copy[i], hdr_copy[i+1]]) as u32);
        } else {
            sum = sum.wrapping_add((hdr_copy[i] as u32) << 8);
        }
    }
    // Sum payload
    let mut j = 0;
    while j + 1 <= payload.len() {
        sum = sum.wrapping_add(u16::from_be_bytes([payload[j], payload[j+1]]) as u32);
        j += 2;
    }
    if payload.len() % 2 == 1 {
        sum = sum.wrapping_add((payload[payload.len()-1] as u32) << 8);
    }
    while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}

/// Parse and verify a TCP segment from raw bytes.
pub fn tcp_parse(buf: &[u8], src_ip: u32, dst_ip: u32) -> Option<TcpSegment> {
    let hdr = TcpHeader::parse(buf)?;
    let hdr_len = hdr.header_len_bytes();
    if hdr_len < 20 || hdr_len > buf.len() { return None; }

    // Verify checksum
    let calc = tcp_checksum(src_ip, dst_ip, &buf[..hdr_len], &buf[hdr_len..]);
    if calc != 0 && calc != hdr.checksum {
        // Re-verify: include stored checksum in calculation
        let full_calc = {
            let mut b = buf[..hdr_len].to_vec();
            // checksum already in b[16..18]
            tcp_checksum(src_ip, dst_ip, &b, &buf[hdr_len..])
        };
        // A valid packet: checksum over full segment (with stored CK) should yield 0 or match
        // More precisely: our tcp_checksum zeros the field so calc should == stored.
        log::debug!("TCP checksum mismatch: calc={:04x} stored={:04x}", calc, hdr.checksum);
        return None;
    }

    let payload = buf[hdr_len..].to_vec();
    Some(TcpSegment { header: hdr, payload, src_ip, dst_ip })
}

/// Build a TCP segment into a Vec<u8>.
pub fn tcp_build(src_ip: u32, dst_ip: u32,
                 src_port: u16, dst_port: u16,
                 seq: u32, ack: u32,
                 flags: u8, window: u16,
                 payload: &[u8]) -> Vec<u8> {
    let total = TCP_HEADER_LEN + payload.len();
    let mut buf = vec![0u8; total];

    let mut hdr = TcpHeader {
        src_port,
        dst_port,
        seq_num:     seq,
        ack_num:     ack,
        data_offset: (5 << 4), // 5 × 32-bit words
        flags,
        window_size: window,
        checksum:    0,
        urgent_ptr:  0,
    };
    hdr.serialize_into(&mut buf[..TCP_HEADER_LEN]);
    buf[TCP_HEADER_LEN..].copy_from_slice(payload);

    let ck = tcp_checksum(src_ip, dst_ip, &buf[..TCP_HEADER_LEN], payload);
    write_u16_be(&mut buf, 16, ck);
    buf
}
