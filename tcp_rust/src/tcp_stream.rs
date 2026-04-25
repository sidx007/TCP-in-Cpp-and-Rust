// tcp_stream.rs — TcpStream: Read + Write + shutdown
// Part of: TCP from Scratch (Rust)

use std::sync::Arc;
use std::io::{self, Read, Write};
use crate::tcp_connection::{TcpConnection, TcpState};

pub struct TcpStream {
    conn: Arc<TcpConnection>,
}

impl TcpStream {
    pub fn new(conn: Arc<TcpConnection>) -> Self {
        TcpStream { conn }
    }

    pub fn peer_addr(&self) -> String {
        use crate::util::ip_to_str;
        format!("{}:{}", ip_to_str(self.conn.remote_ip()), self.conn.remote_port())
    }

    pub fn local_addr(&self) -> String {
        use crate::util::ip_to_str;
        format!("{}:{}", ip_to_str(0), self.conn.local_port())
    }

    pub fn shutdown(&self) {
        self.conn.app_close();
    }
}

impl Read for TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(self.conn.app_read(buf))
    }
}

impl Write for TcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.conn.app_write(buf);
        if n == 0 && !buf.is_empty() {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "connection closed"))
        } else {
            Ok(n)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(()) // data is sent immediately in app_write
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if self.conn.state() == TcpState::Established {
            self.conn.app_close();
        }
    }
}
