// tcp_buffer.rs — Fixed-size circular byte buffer
// Part of: TCP from Scratch (Rust)

pub const TCP_BUF_SIZE: usize = 65536; // 64 KiB

pub struct CircularBuffer {
    buf:   Box<[u8; TCP_BUF_SIZE]>,
    read:  usize,
    write: usize,
    count: usize,
}

impl CircularBuffer {
    pub fn new() -> Self {
        Self {
            buf:   Box::new([0u8; TCP_BUF_SIZE]),
            read:  0,
            write: 0,
            count: 0,
        }
    }

    pub fn available_read(&self)  -> usize { self.count }
    pub fn available_write(&self) -> usize { TCP_BUF_SIZE - self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn is_full(&self)  -> bool { self.count == TCP_BUF_SIZE }

    /// Append bytes; returns bytes actually written.
    pub fn write(&mut self, data: &[u8]) -> usize {
        let can_write = data.len().min(self.available_write());
        if can_write == 0 { return 0; }

        let tail_space = TCP_BUF_SIZE - self.write;
        let first = can_write.min(tail_space);
        self.buf[self.write..self.write + first].copy_from_slice(&data[..first]);

        let second = can_write - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&data[first..first + second]);
        }

        self.write = (self.write + can_write) % TCP_BUF_SIZE;
        self.count += can_write;
        can_write
    }

    /// Drain bytes into dest; returns bytes read.
    pub fn read(&mut self, dest: &mut [u8]) -> usize {
        let can_read = dest.len().min(self.available_read());
        if can_read == 0 { return 0; }

        let tail_avail = TCP_BUF_SIZE - self.read;
        let first = can_read.min(tail_avail);
        dest[..first].copy_from_slice(&self.buf[self.read..self.read + first]);

        let second = can_read - first;
        if second > 0 {
            dest[first..first + second].copy_from_slice(&self.buf[..second]);
        }

        self.read  = (self.read + can_read) % TCP_BUF_SIZE;
        self.count -= can_read;
        can_read
    }

    /// Peek `len` bytes at logical `offset` from read head (no consume).
    pub fn peek(&self, offset: usize, dest: &mut [u8]) -> usize {
        if offset >= self.count { return 0; }
        let can_peek = dest.len().min(self.count - offset);

        let start = (self.read + offset) % TCP_BUF_SIZE;
        let tail  = TCP_BUF_SIZE - start;
        let first = can_peek.min(tail);
        dest[..first].copy_from_slice(&self.buf[start..start + first]);

        let second = can_peek - first;
        if second > 0 {
            dest[first..first + second].copy_from_slice(&self.buf[..second]);
        }
        can_peek
    }

    /// Advance read pointer without reading.
    pub fn consume(&mut self, n: usize) {
        let actual = n.min(self.count);
        self.read   = (self.read + actual) % TCP_BUF_SIZE;
        self.count  -= actual;
    }

    pub fn reset(&mut self) {
        self.read  = 0;
        self.write = 0;
        self.count = 0;
    }
}

impl Default for CircularBuffer {
    fn default() -> Self { Self::new() }
}
