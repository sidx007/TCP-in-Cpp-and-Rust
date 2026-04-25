// util.rs — Logging helpers and byteorder utilities
// Part of: TCP from Scratch (Rust)

/// Format a network-byte-order IPv4 address to a dotted string.
pub fn ip_to_str(ip_be: u32) -> String {
    let b = ip_be.to_be_bytes(); // already BE from wire, so to_be_bytes gives network order
    // ip_be is stored as u32 in host layout but contains network bytes.
    // We want the bytes in network order (big endian).
    let bytes = ip_be.to_be_bytes();
    format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
}

/// Sequence number greater-than: RFC 793 §3.3
/// seq_gt(a, b) := (a - b) mod 2^32 < 2^31  AND  a != b
#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    seq_gt(b, a)
}

#[inline]
pub fn seq_ge(a: u32, b: u32) -> bool {
    a == b || seq_gt(a, b)
}

#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

/// Read a u16 from a big-endian byte slice at offset.
#[inline]
pub fn read_u16_be(buf: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([buf[offset], buf[offset + 1]])
}

/// Read a u32 from a big-endian byte slice at offset.
#[inline]
pub fn read_u32_be(buf: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([buf[offset], buf[offset+1], buf[offset+2], buf[offset+3]])
}

/// Write a u16 big-endian into a byte slice.
#[inline]
pub fn write_u16_be(buf: &mut [u8], offset: usize, val: u16) {
    let b = val.to_be_bytes();
    buf[offset]   = b[0];
    buf[offset+1] = b[1];
}

/// Write a u32 big-endian into a byte slice.
#[inline]
pub fn write_u32_be(buf: &mut [u8], offset: usize, val: u32) {
    let b = val.to_be_bytes();
    buf[offset..offset+4].copy_from_slice(&b);
}
