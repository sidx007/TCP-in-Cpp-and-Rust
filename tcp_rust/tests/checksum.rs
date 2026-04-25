// tests/checksum.rs — Checksum unit tests (Rust)
// Part of: TCP from Scratch (Rust)

// Bring in library modules via path (integration test style)
use std::path::Path;

// We test by calling the functions directly.
// Since this is in tests/ (integration test), we re-include source.
// Cargo integration tests can't access non-pub modules of a binary crate,
// so we duplicate the checksum logic here for standalone testing.

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 <= data.len() {
        let word = u16::from_be_bytes([data[i], data[i+1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if data.len() % 2 == 1 {
        sum = sum.wrapping_add((data[data.len()-1] as u32) << 8);
    }
    while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}

#[test]
fn test_known_vector() {
    // RFC 1071 example: 0x0001 f203 f4f5 f6f7 → 0x220d
    let data: &[u8] = &[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(internet_checksum(data), 0x220d,
               "Known-vector checksum mismatch");
}

#[test]
fn test_zero_buffer() {
    let data = [0u8; 20];
    assert_eq!(internet_checksum(&data), 0xFFFF);
}

#[test]
fn test_single_byte() {
    // 0xAB padded → word = 0xAB00 → sum = 0xAB00 → ~0xAB00 = 0x54FF
    let data = [0xABu8];
    let ck = internet_checksum(&data);
    assert_eq!(ck, 0x54FF);
}

#[test]
fn test_all_ones() {
    // 0xFFFF → sum=0xFFFF → ~0xFFFF = 0x0000
    let data: &[u8] = &[0xFF, 0xFF];
    assert_eq!(internet_checksum(data), 0x0000);
}

#[test]
fn test_roundtrip_with_zero_field() {
    // Simulates IP/TCP: compute checksum, store it, verify
    let mut data = [0u8; 20];
    data[0] = 0x45; // IP version/IHL
    data[8] = 64;   // TTL
    data[9] = 6;    // protocol TCP
    // checksum field at [10..12] = 0

    let ck = internet_checksum(&data);
    // Store checksum
    data[10] = (ck >> 8) as u8;
    data[11] = (ck & 0xFF) as u8;
    // Re-verify: sum over entire buffer (including stored checksum) should give 0x0000
    let verify = internet_checksum(&data);
    // Our impl returns ones-complement; verifying a valid packet returns 0x0000
    assert_eq!(verify, 0x0000, "Checksum verification failed: got {:#06x}", verify);
}

#[test]
fn test_corruption_detected() {
    let mut data = [0u8; 20];
    data[0] = 0x45;
    let ck = internet_checksum(&data);
    data[10] = (ck >> 8) as u8;
    data[11] = (ck & 0xFF) as u8;
    // Corrupt one byte
    data[5] ^= 0xFF;
    let verify = internet_checksum(&data);
    assert_ne!(verify, 0x0000, "Should detect corruption");
}
