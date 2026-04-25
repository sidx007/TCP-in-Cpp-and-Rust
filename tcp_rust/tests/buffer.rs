// tests/buffer.rs — CircularBuffer unit tests (Rust)
// Part of: TCP from Scratch (Rust)

// Duplicate the CircularBuffer for standalone testing
// (binary crate: integration tests can't use private modules)

const BUF_SIZE: usize = 65536;

struct CircularBuffer {
    buf:   Vec<u8>,
    read:  usize,
    write: usize,
    count: usize,
}

impl CircularBuffer {
    fn new() -> Self {
        CircularBuffer { buf: vec![0u8; BUF_SIZE], read: 0, write: 0, count: 0 }
    }
    fn available_read(&self)  -> usize { self.count }
    fn available_write(&self) -> usize { BUF_SIZE - self.count }
    fn is_empty(&self) -> bool { self.count == 0 }
    fn is_full(&self)  -> bool { self.count == BUF_SIZE }

    fn write_bytes(&mut self, data: &[u8]) -> usize {
        let can = data.len().min(self.available_write());
        if can == 0 { return 0; }
        let tail = BUF_SIZE - self.write;
        let first = can.min(tail);
        self.buf[self.write..self.write+first].copy_from_slice(&data[..first]);
        if can > first {
            self.buf[..can-first].copy_from_slice(&data[first..can]);
        }
        self.write = (self.write + can) % BUF_SIZE;
        self.count += can;
        can
    }

    fn read_bytes(&mut self, dest: &mut [u8]) -> usize {
        let can = dest.len().min(self.available_read());
        if can == 0 { return 0; }
        let tail = BUF_SIZE - self.read;
        let first = can.min(tail);
        dest[..first].copy_from_slice(&self.buf[self.read..self.read+first]);
        if can > first {
            dest[first..can].copy_from_slice(&self.buf[..can-first]);
        }
        self.read = (self.read + can) % BUF_SIZE;
        self.count -= can;
        can
    }

    fn peek(&self, offset: usize, dest: &mut [u8]) -> usize {
        if offset >= self.count { return 0; }
        let can = dest.len().min(self.count - offset);
        let start = (self.read + offset) % BUF_SIZE;
        let tail = BUF_SIZE - start;
        let first = can.min(tail);
        dest[..first].copy_from_slice(&self.buf[start..start+first]);
        if can > first {
            dest[first..can].copy_from_slice(&self.buf[..can-first]);
        }
        can
    }

    fn consume(&mut self, n: usize) {
        let actual = n.min(self.count);
        self.read = (self.read + actual) % BUF_SIZE;
        self.count -= actual;
    }
}

#[test]
fn test_basic_write_read() {
    let mut buf = CircularBuffer::new();
    let data = b"hello world";
    assert_eq!(buf.write_bytes(data), data.len());
    assert_eq!(buf.available_read(), data.len());
    let mut out = vec![0u8; data.len()];
    assert_eq!(buf.read_bytes(&mut out), data.len());
    assert_eq!(&out, data);
    assert!(buf.is_empty());
}

#[test]
fn test_fill_and_empty() {
    let mut buf = CircularBuffer::new();
    let fill = vec![0xABu8; BUF_SIZE];
    assert_eq!(buf.write_bytes(&fill), BUF_SIZE);
    assert!(buf.is_full());
    // Cannot write more
    assert_eq!(buf.write_bytes(&[0x01]), 0);
    let mut out = vec![0u8; BUF_SIZE];
    assert_eq!(buf.read_bytes(&mut out), BUF_SIZE);
    assert!(buf.is_empty());
    assert_eq!(out, fill);
}

#[test]
fn test_wrap_around() {
    let mut buf = CircularBuffer::new();
    // Write 60000 bytes
    let a = vec![0x11u8; 60000];
    buf.write_bytes(&a);
    // Read 50000
    let mut tmp = vec![0u8; 50000];
    buf.read_bytes(&mut tmp);
    // Write 20000 more (wraps around)
    let b = vec![0x22u8; 20000];
    buf.write_bytes(&b);
    // Read remaining 10000 (0x11) + 20000 (0x22)
    let mut out = vec![0u8; 30000];
    buf.read_bytes(&mut out);
    assert!(out[..10000].iter().all(|&x| x == 0x11));
    assert!(out[10000..].iter().all(|&x| x == 0x22));
}

#[test]
fn test_peek_and_consume() {
    let mut buf = CircularBuffer::new();
    buf.write_bytes(&[10, 20, 30, 40, 50]);
    let mut out = [0u8; 3];
    let n = buf.peek(1, &mut out); // peek 3 bytes at offset 1
    assert_eq!(n, 3);
    assert_eq!(out, [20, 30, 40]);
    assert_eq!(buf.available_read(), 5); // unchanged
    buf.consume(2);
    assert_eq!(buf.available_read(), 3);
    let mut out2 = [0u8; 3];
    buf.read_bytes(&mut out2);
    assert_eq!(out2, [30, 40, 50]);
}

#[test]
fn test_sequential_stress() {
    let mut buf = CircularBuffer::new();
    let source: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
    let mut received = Vec::new();
    let mut written = 0;

    while written < source.len() {
        let chunk = 100.min(source.len() - written);
        written += buf.write_bytes(&source[written..written+chunk]);
        let mut tmp = [0u8; 50];
        let n = buf.read_bytes(&mut tmp);
        received.extend_from_slice(&tmp[..n]);
    }
    let mut drain = [0u8; 1024];
    let n = buf.read_bytes(&mut drain);
    received.extend_from_slice(&drain[..n]);

    assert_eq!(received.len(), source.len());
    assert_eq!(received, source);
}
