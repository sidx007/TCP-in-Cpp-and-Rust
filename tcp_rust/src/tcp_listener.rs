// tcp_listener.rs — TcpListener: passive open and connection demux
// Part of: TCP from Scratch (Rust)

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use std::net::Ipv4Addr;

use crate::raw_socket::{RawSocket, MacAddr, ETH_HDR_LEN, MAX_FRAME};
use crate::ip::{IpHeader, IP_PROTO_TCP};
use crate::tcp_header::{tcp_parse, tcp_build, FLAG_RST};
use crate::tcp_connection::{TcpConnection, TcpState, PacketSink};
use crate::tcp_stream::TcpStream;
use crate::util::ip_to_str;

// ─── Connection table key ──────────────────────────────────────────────────
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnKey {
    src_ip:   u32,
    dst_ip:   u32,
    src_port: u16,
    dst_port: u16,
}

// ─── RawSocketSink ────────────────────────────────────────────────────────
struct RawSocketSink {
    sock:    Arc<Mutex<RawSocket>>,
    dst_mac: MacAddr,
}

impl PacketSink for RawSocketSink {
    fn send_segment(&self,
                    src_ip: u32, dst_ip: u32,
                    src_port: u16, dst_port: u16,
                    seq: u32, ack: u32,
                    flags: u8, window: u16, payload: &[u8]) {
        let tcp_seg = tcp_build(src_ip, dst_ip, src_port, dst_port,
                                seq, ack, flags, window, payload);
        let ip_hdr = IpHeader::build(src_ip, dst_ip, tcp_seg.len());
        let sock = self.sock.lock().unwrap();
        if let Err(e) = sock.send_tcp_frame(&self.dst_mac, &ip_hdr, &tcp_seg) {
            log::error!("send_tcp_frame error: {}", e);
        }
    }
}

// ─── Shared state ─────────────────────────────────────────────────────────
struct ListenerState {
    table:        HashMap<ConnKey, Arc<TcpConnection>>,
    accept_queue: Vec<Arc<TcpConnection>>,
    local_ip:     u32,
    local_port:   u16,
    dst_mac:      MacAddr,
    sock:         Arc<Mutex<RawSocket>>,
}

// ─── TcpListener ──────────────────────────────────────────────────────────
pub struct TcpListener {
    state:      Arc<(Mutex<ListenerState>, std::sync::Condvar)>,
    _rx_thread: thread::JoinHandle<()>,
    _timer:     thread::JoinHandle<()>,
}

impl TcpListener {
    /// Bind to addr ("ip:port") on the given interface.
    pub fn bind(bind_addr: &str, iface: &str) -> std::io::Result<Self> {
        let (ip_s, port_s) = bind_addr.rsplit_once(':')
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad addr"))?;
        let port: u16 = port_s.parse()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

        let mut raw = RawSocket::open(iface)?;
        let local_ip = raw.our_ip;

        // Use broadcast MAC as default; ARP resolve can be called on connect
        let dst_mac = [0xFF_u8; 6];

        let sock = Arc::new(Mutex::new(raw));

        let state = ListenerState {
            table: HashMap::new(),
            accept_queue: Vec::new(),
            local_ip,
            local_port: port,
            dst_mac,
            sock: Arc::clone(&sock),
        };

        let shared = Arc::new((Mutex::new(state), std::sync::Condvar::new()));

        // RX thread
        let shared_rx = Arc::clone(&shared);
        let sock_rx = Arc::clone(&sock);
        let rx_thread = thread::spawn(move || {
            rx_loop(shared_rx, sock_rx);
        });

        // Timer thread
        let shared_timer = Arc::clone(&shared);
        let timer_thread = thread::spawn(move || {
            timer_loop(shared_timer);
        });

        log::info!("TcpListener: bound to {}:{}", ip_to_str(local_ip), port);

        Ok(TcpListener {
            state: shared,
            _rx_thread: rx_thread,
            _timer: timer_thread,
        })
    }

    /// Block until a new connection is fully established.
    pub fn accept(&self) -> TcpStream {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        loop {
            if !st.accept_queue.is_empty() {
                let conn = st.accept_queue.remove(0);
                return TcpStream::new(conn);
            }
            st = cv.wait(st).unwrap();
        }
    }
}

// ─── RX loop ──────────────────────────────────────────────────────────────
fn rx_loop(shared: Arc<(Mutex<ListenerState>, std::sync::Condvar)>,
           sock: Arc<Mutex<RawSocket>>) {
    let mut frame = vec![0u8; MAX_FRAME];
    loop {
        let n = {
            let s = sock.lock().unwrap();
            match s.recv_frame(&mut frame) {
                Ok(n) => n,
                Err(e) => { log::error!("recv_frame: {}", e); continue; }
            }
        };
        if n == 0 { continue; }
        dispatch_frame(&shared, &frame[..n]);
    }
}

fn dispatch_frame(shared: &Arc<(Mutex<ListenerState>, std::sync::Condvar)>,
                  frame: &[u8]) {
    if frame.len() < ETH_HDR_LEN { return; }

    // Check ethertype = 0x0800 (IPv4)
    let etype = u16::from_be_bytes([frame[12], frame[13]]);
    if etype != 0x0800 { return; }

    // Filter our own TX: src MAC == our MAC
    {
        let (lock, _) = &**shared;
        let st = lock.lock().unwrap();
        let our_mac = st.sock.lock().unwrap().our_mac;
        if frame[6..12] == our_mac { return; }
    }

    let ip_start = &frame[ETH_HDR_LEN..];
    let ip = match IpHeader::parse(ip_start) {
        Some(h) => h,
        None    => return,
    };

    let ihl = ip.ihl_bytes();
    if ip_start.len() < ihl { return; }
    let tcp_start = &ip_start[ihl..];

    let seg = match tcp_parse(tcp_start, ip.src_ip, ip.dst_ip) {
        Some(s) => s,
        None    => return,
    };

    let (lock, cv) = &**shared;
    let mut st = lock.lock().unwrap();

    if ip.dst_ip != st.local_ip || seg.dst_port() != st.local_port { return; }

    let key = ConnKey {
        src_ip: ip.src_ip, dst_ip: ip.dst_ip,
        src_port: seg.src_port(), dst_port: seg.dst_port(),
    };

    if !st.table.contains_key(&key) {
        // Only accept new SYN
        if seg.flags() & crate::tcp_header::FLAG_SYN == 0 { return; }

        let sock_clone = Arc::clone(&st.sock);
        let dst_mac    = frame[6..12].try_into().unwrap_or([0xFF;6]);
        let sink = Arc::new(RawSocketSink { sock: sock_clone, dst_mac });
        let conn = Arc::new(TcpConnection::new(sink));
        conn.listen(st.local_ip, st.local_port);
        st.table.insert(key, Arc::clone(&conn));
    }

    let conn = Arc::clone(st.table.get(&key).unwrap());
    drop(st); // release lock before calling into connection
    conn.process_segment(&seg);

    // Re-acquire to check if newly established
    let mut st = lock.lock().unwrap();
    if conn.state() == TcpState::Established {
        // Add to accept queue if not already there
        let already = st.accept_queue.iter().any(|c| Arc::ptr_eq(c, &conn));
        if !already {
            st.accept_queue.push(Arc::clone(&conn));
            cv.notify_one();
        }
    }
}

// ─── Timer loop ───────────────────────────────────────────────────────────
fn timer_loop(shared: Arc<(Mutex<ListenerState>, std::sync::Condvar)>) {
    loop {
        thread::sleep(Duration::from_millis(100));
        let (lock, _) = &*shared;
        let st = lock.lock().unwrap();
        let conns: Vec<Arc<TcpConnection>> = st.table.values().cloned().collect();
        drop(st);

        for conn in conns { conn.tick(); }

        // Remove dead connections
        let mut st = lock.lock().unwrap();
        st.table.retain(|_, v| !v.is_dead());
    }
}
