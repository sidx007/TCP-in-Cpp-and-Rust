// tcp_connection.rs — TCB and TCP state machine (RFC 793 / RFC 9293)
// Part of: TCP from Scratch (Rust)

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Condvar};
use std::time::{Duration, Instant};

use crate::tcp_buffer::CircularBuffer;
use crate::tcp_header::*;
use crate::util::*;

// ─── TCP States ────────────────────────────────────────────────────────────
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    TimeWait,
}

impl std::fmt::Display for TcpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

// ─── PacketSink trait ──────────────────────────────────────────────────────
pub trait PacketSink: Send + Sync {
    fn send_segment(&self,
                    src_ip: u32, dst_ip: u32,
                    src_port: u16, dst_port: u16,
                    seq: u32, ack: u32,
                    flags: u8, window: u16,
                    payload: &[u8]);
}

// ─── Retransmit entry ──────────────────────────────────────────────────────
struct RetransmitEntry {
    seq:     u32,
    flags:   u8,
    payload: Vec<u8>,
    sent_at: Instant,
    retries: u32,
}

// ─── Out-of-order segment ─────────────────────────────────────────────────
struct OooSeg {
    seq:     u32,
    payload: Vec<u8>,
}

// ─── TCB (Transmission Control Block) ─────────────────────────────────────
struct Tcb {
    state:       TcpState,
    local_ip:    u32,
    local_port:  u16,
    remote_ip:   u32,
    remote_port: u16,

    // Send
    snd_una:  u32,
    snd_nxt:  u32,
    snd_wnd:  u32,
    iss:      u32,
    snd_buf:  CircularBuffer,

    // Receive
    rcv_nxt:  u32,
    rcv_wnd:  u32,
    irs:      u32,
    rcv_buf:  CircularBuffer,

    // RTT / RTO (RFC 6298)
    srtt:         f64,
    rttvar:       f64,
    rto:          f64,
    rtt_measured: bool,
    rto_deadline: Instant,

    retransmit_queue: VecDeque<RetransmitEntry>,
    ooo_buf:          VecDeque<OooSeg>,

    // TIME_WAIT
    time_wait_deadline: Instant,

    // Delayed ACK
    delayed_ack_pending:  bool,
    delayed_ack_deadline: Instant,
    segs_since_ack:       u32,

    // Close state
    close_requested: bool,
    recv_fin:        bool,
}

impl Tcb {
    fn new() -> Self {
        let far_future = Instant::now() + Duration::from_secs(u64::MAX / 2);
        Tcb {
            state:       TcpState::Closed,
            local_ip:    0, local_port:  0,
            remote_ip:   0, remote_port: 0,
            snd_una: 0, snd_nxt: 0, snd_wnd: 65535, iss: 0,
            snd_buf: CircularBuffer::new(),
            rcv_nxt: 0, rcv_wnd: 65535, irs: 0,
            rcv_buf: CircularBuffer::new(),
            srtt: 0.0, rttvar: 0.0, rto: 1.0, rtt_measured: false,
            rto_deadline: far_future,
            retransmit_queue: VecDeque::new(),
            ooo_buf: VecDeque::new(),
            time_wait_deadline: far_future,
            delayed_ack_pending: false,
            delayed_ack_deadline: far_future,
            segs_since_ack: 0,
            close_requested: false,
            recv_fin: false,
        }
    }
}

// ─── TcpConnection ─────────────────────────────────────────────────────────
pub struct TcpConnection {
    inner:  Mutex<Tcb>,
    cv:     Condvar,
    sink:   Arc<dyn PacketSink>,
}

const MAX_RETRIES: u32  = 5;
const MAX_RTO:     f64  = 60.0;
const MIN_RTO:     f64  = 1.0;
const MSL_SECS:    f64  = 30.0;
const TWO_MSL:     f64  = 2.0 * MSL_SECS;
const DELAYED_ACK_MS: u64 = 200;
const MAX_OOO:     usize  = 3;

impl TcpConnection {
    pub fn new(sink: Arc<dyn PacketSink>) -> Self {
        TcpConnection { inner: Mutex::new(Tcb::new()), cv: Condvar::new(), sink }
    }

    fn random_isn() -> u32 {
        use std::fs::File;
        use std::io::Read;
        let mut buf = [0u8; 4];
        if let Ok(mut f) = File::open("/dev/urandom") {
            let _ = f.read_exact(&mut buf);
        }
        u32::from_ne_bytes(buf)
    }

    fn do_transition(tcb: &mut Tcb, next: TcpState) {
        log::info!("[{}:{} ↔ {}:{}] state: {} → {}",
            ip_to_str(tcb.local_ip),  tcb.local_port,
            ip_to_str(tcb.remote_ip), tcb.remote_port,
            tcb.state, next);
        tcb.state = next;
    }

    fn do_send(&self, tcb: &Tcb, seq: u32, flags: u8, payload: &[u8]) {
        log::debug!("[{}:{} → {}:{}] TX flags={:#04x} seq={} ack={} len={}",
            ip_to_str(tcb.local_ip),  tcb.local_port,
            ip_to_str(tcb.remote_ip), tcb.remote_port,
            flags, seq, tcb.rcv_nxt, payload.len());
        let window = tcb.rcv_wnd.min(65535) as u16;
        self.sink.send_segment(
            tcb.local_ip, tcb.remote_ip,
            tcb.local_port, tcb.remote_port,
            seq, tcb.rcv_nxt, flags, window, payload);
    }

    fn enqueue_retransmit(tcb: &mut Tcb, seq: u32, flags: u8, payload: &[u8]) {
        let e = RetransmitEntry {
            seq, flags, payload: payload.to_vec(),
            sent_at: Instant::now(), retries: 0,
        };
        if tcb.retransmit_queue.is_empty() {
            tcb.rto_deadline = Instant::now() + Duration::from_secs_f64(tcb.rto);
        }
        tcb.retransmit_queue.push_back(e);
    }

    fn update_rtt(tcb: &mut Tcb, sample: f64) {
        if !tcb.rtt_measured {
            tcb.srtt = sample;
            tcb.rttvar = sample / 2.0;
            tcb.rtt_measured = true;
        } else {
            tcb.rttvar = 0.75 * tcb.rttvar + 0.25 * (tcb.srtt - sample).abs();
            tcb.srtt   = 0.875 * tcb.srtt   + 0.125 * sample;
        }
        tcb.rto = (tcb.srtt + 4.0 * tcb.rttvar).max(MIN_RTO).min(MAX_RTO);
    }

    fn process_ack_val(tcb: &mut Tcb, ack: u32, window: u16) {
        tcb.snd_wnd = window as u32;
        while let Some(front) = tcb.retransmit_queue.front() {
            let mut seg_end = front.seq.wrapping_add(front.payload.len() as u32);
            if front.flags & FLAG_SYN != 0 { seg_end = seg_end.wrapping_add(1); }
            if front.flags & FLAG_FIN != 0 { seg_end = seg_end.wrapping_add(1); }
            if seq_le(seg_end, ack) {
                let rtt = front.sent_at.elapsed().as_secs_f64();
                Self::update_rtt(tcb, rtt);
                tcb.retransmit_queue.pop_front();
            } else { break; }
        }
        tcb.snd_una = ack;
        if !tcb.retransmit_queue.is_empty() {
            tcb.rto_deadline = Instant::now() + Duration::from_secs_f64(tcb.rto);
        }
    }

    fn send_pending_data(&self, tcb: &mut Tcb) {
        while tcb.snd_buf.available_read() > 0 &&
              seq_lt(tcb.snd_nxt, tcb.snd_una.wrapping_add(tcb.snd_wnd)) {
            let window_space = tcb.snd_una.wrapping_add(tcb.snd_wnd)
                                   .wrapping_sub(tcb.snd_nxt) as usize;
            let chunk = tcb.snd_buf.available_read()
                          .min(window_space)
                          .min(TCP_MSS);
            if chunk == 0 { break; }
            let mut buf = vec![0u8; chunk];
            let n = tcb.snd_buf.peek(0, &mut buf);
            tcb.snd_buf.consume(n);
            let seq = tcb.snd_nxt;
            tcb.snd_nxt = tcb.snd_nxt.wrapping_add(n as u32);
            self.do_send(tcb, seq, FLAG_ACK | FLAG_PSH, &buf[..n]);
            Self::enqueue_retransmit(tcb, seq, FLAG_ACK | FLAG_PSH, &buf[..n]);
        }
    }

    // ─── Public interface ──────────────────────────────────────────────────
    pub fn listen(&self, local_ip: u32, local_port: u16) {
        let mut tcb = self.inner.lock().unwrap();
        tcb.local_ip   = local_ip;
        tcb.local_port = local_port;
        Self::do_transition(&mut tcb, TcpState::Listen);
    }

    pub fn connect_start(&self, local_ip: u32, local_port: u16,
                         remote_ip: u32, remote_port: u16) {
        let mut tcb = self.inner.lock().unwrap();
        tcb.local_ip   = local_ip;
        tcb.local_port = local_port;
        tcb.remote_ip  = remote_ip;
        tcb.remote_port= remote_port;
        tcb.iss        = Self::random_isn();
        tcb.snd_una    = tcb.iss;
        tcb.snd_nxt    = tcb.iss.wrapping_add(1);
        Self::do_transition(&mut tcb, TcpState::SynSent);
        self.do_send(&tcb, tcb.iss, FLAG_SYN, &[]);
        Self::enqueue_retransmit(&mut tcb, tcb.iss, FLAG_SYN, &[]);
    }

    pub fn wait_established(&self, timeout: Duration) -> bool {
        let tcb = self.inner.lock().unwrap();
        let (tcb, _) = self.cv.wait_timeout_while(tcb, timeout, |t| {
            t.state != TcpState::Established && t.state != TcpState::Closed
        }).unwrap();
        tcb.state == TcpState::Established
    }

    pub fn process_segment(&self, seg: &TcpSegment) {
        let mut tcb = self.inner.lock().unwrap();
        log::debug!("[{}:{} ← {}:{}] RX flags={:#04x} seq={} ack={} len={}",
            ip_to_str(tcb.local_ip),  tcb.local_port,
            ip_to_str(tcb.remote_ip), tcb.remote_port,
            seg.flags(), seg.seq(), seg.ack(), seg.payload.len());

        match tcb.state {
            TcpState::Closed => {
                if seg.flags() & FLAG_RST == 0 {
                    self.do_send(&tcb, 0, FLAG_RST | FLAG_ACK, &[]);
                }
            }
            TcpState::Listen      => self.proc_listen(&mut tcb, seg),
            TcpState::SynSent     => self.proc_syn_sent(&mut tcb, seg),
            TcpState::SynReceived => self.proc_syn_received(&mut tcb, seg),
            TcpState::Established => self.proc_established(&mut tcb, seg),
            TcpState::FinWait1    => self.proc_fin_wait1(&mut tcb, seg),
            TcpState::FinWait2    => self.proc_fin_wait2(&mut tcb, seg),
            TcpState::CloseWait   => { /* app close drives FIN */ }
            TcpState::LastAck     => self.proc_last_ack(&mut tcb, seg),
            TcpState::TimeWait    => self.proc_time_wait(&mut tcb, seg),
        }
        self.cv.notify_all();
    }

    fn proc_listen(&self, tcb: &mut Tcb, seg: &TcpSegment) {
        if seg.has_flag(FLAG_RST) { return; }
        if !seg.has_flag(FLAG_SYN) {
            self.do_send(tcb, 0, FLAG_RST, &[]); return;
        }
        tcb.remote_ip   = seg.src_ip;
        tcb.remote_port = seg.src_port();
        tcb.irs         = seg.seq();
        tcb.rcv_nxt     = seg.seq().wrapping_add(1);
        tcb.iss         = Self::random_isn();
        tcb.snd_una     = tcb.iss;
        tcb.snd_nxt     = tcb.iss.wrapping_add(1);
        tcb.snd_wnd     = seg.window() as u32;
        Self::do_transition(tcb, TcpState::SynReceived);
        self.do_send(tcb, tcb.iss, FLAG_SYN | FLAG_ACK, &[]);
        Self::enqueue_retransmit(tcb, tcb.iss, FLAG_SYN | FLAG_ACK, &[]);
    }

    fn proc_syn_sent(&self, tcb: &mut Tcb, seg: &TcpSegment) {
        if seg.has_flag(FLAG_RST) {
            Self::do_transition(tcb, TcpState::Closed); return;
        }
        if seg.has_flag(FLAG_SYN) && seg.has_flag(FLAG_ACK) {
            if seg.ack() != tcb.iss.wrapping_add(1) {
                self.do_send(tcb, seg.ack(), FLAG_RST, &[]); return;
            }
            tcb.irs     = seg.seq();
            tcb.rcv_nxt = seg.seq().wrapping_add(1);
            Self::process_ack_val(tcb, seg.ack(), seg.window());
            Self::do_transition(tcb, TcpState::Established);
            self.do_send(tcb, tcb.snd_nxt, FLAG_ACK, &[]);
        } else if seg.has_flag(FLAG_SYN) {
            // Simultaneous open
            tcb.irs     = seg.seq();
            tcb.rcv_nxt = seg.seq().wrapping_add(1);
            Self::do_transition(tcb, TcpState::SynReceived);
            self.do_send(tcb, tcb.iss, FLAG_SYN | FLAG_ACK, &[]);
        }
    }

    fn proc_syn_received(&self, tcb: &mut Tcb, seg: &TcpSegment) {
        if seg.has_flag(FLAG_RST) {
            Self::do_transition(tcb, TcpState::Listen); return;
        }
        if seg.has_flag(FLAG_ACK) && seg.ack() == tcb.snd_nxt {
            Self::process_ack_val(tcb, seg.ack(), seg.window());
            Self::do_transition(tcb, TcpState::Established);
        }
    }

    fn proc_established(&self, tcb: &mut Tcb, seg: &TcpSegment) {
        if seg.has_flag(FLAG_RST) {
            Self::do_transition(tcb, TcpState::Closed); return;
        }
        if seg.has_flag(FLAG_ACK) {
            let ack = seg.ack();
            if seq_gt(ack, tcb.snd_una) && seq_le(ack, tcb.snd_nxt) {
                Self::process_ack_val(tcb, ack, seg.window());
                self.send_pending_data(tcb);
            }
        }
        if !seg.payload.is_empty() {
            if seg.seq() == tcb.rcv_nxt {
                let n = tcb.rcv_buf.write(&seg.payload);
                tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(n as u32);
                // Drain OOO
                let mut merged = true;
                while merged {
                    merged = false;
                    if let Some(pos) = tcb.ooo_buf.iter().position(|o| o.seq == tcb.rcv_nxt) {
                        let ooo = tcb.ooo_buf.remove(pos).unwrap();
                        let n = tcb.rcv_buf.write(&ooo.payload);
                        tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(n as u32);
                        merged = true;
                    }
                }
                // Delayed ACK
                tcb.segs_since_ack += 1;
                if tcb.segs_since_ack >= 2 {
                    self.do_send(tcb, tcb.snd_nxt, FLAG_ACK, &[]);
                    tcb.segs_since_ack = 0;
                    tcb.delayed_ack_pending = false;
                } else {
                    tcb.delayed_ack_pending = true;
                    tcb.delayed_ack_deadline = Instant::now() +
                        Duration::from_millis(DELAYED_ACK_MS);
                }
            } else if seq_gt(seg.seq(), tcb.rcv_nxt) {
                if tcb.ooo_buf.len() < MAX_OOO {
                    tcb.ooo_buf.push_back(OooSeg {
                        seq: seg.seq(), payload: seg.payload.clone()
                    });
                }
                self.do_send(tcb, tcb.snd_nxt, FLAG_ACK, &[]);
            }
        }
        if seg.has_flag(FLAG_FIN) {
            tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(1);
            tcb.recv_fin = true;
            self.do_send(tcb, tcb.snd_nxt, FLAG_ACK, &[]);
            Self::do_transition(tcb, TcpState::CloseWait);
        }
    }

    fn proc_fin_wait1(&self, tcb: &mut Tcb, seg: &TcpSegment) {
        if seg.has_flag(FLAG_ACK) && seg.ack() == tcb.snd_nxt {
            Self::process_ack_val(tcb, seg.ack(), seg.window());
            Self::do_transition(tcb, TcpState::FinWait2);
        }
        if seg.has_flag(FLAG_FIN) {
            tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(1);
            self.do_send(tcb, tcb.snd_nxt, FLAG_ACK, &[]);
            Self::do_transition(tcb, TcpState::TimeWait);
            tcb.time_wait_deadline = Instant::now() + Duration::from_secs_f64(TWO_MSL);
        }
    }

    fn proc_fin_wait2(&self, tcb: &mut Tcb, seg: &TcpSegment) {
        if seg.has_flag(FLAG_FIN) {
            tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(1);
            self.do_send(tcb, tcb.snd_nxt, FLAG_ACK, &[]);
            Self::do_transition(tcb, TcpState::TimeWait);
            tcb.time_wait_deadline = Instant::now() + Duration::from_secs_f64(TWO_MSL);
        }
    }

    fn proc_last_ack(&self, tcb: &mut Tcb, seg: &TcpSegment) {
        if seg.has_flag(FLAG_ACK) && seg.ack() == tcb.snd_nxt {
            Self::do_transition(tcb, TcpState::Closed);
        }
    }

    fn proc_time_wait(&self, tcb: &mut Tcb, seg: &TcpSegment) {
        if seg.has_flag(FLAG_FIN) {
            self.do_send(tcb, tcb.snd_nxt, FLAG_ACK, &[]);
            tcb.time_wait_deadline = Instant::now() + Duration::from_secs_f64(TWO_MSL);
        }
    }

    // ─── Timer tick ───────────────────────────────────────────────────────
    pub fn tick(&self) {
        let mut tcb = self.inner.lock().unwrap();
        let now = Instant::now();

        // Delayed ACK
        if tcb.delayed_ack_pending && now >= tcb.delayed_ack_deadline {
            self.do_send(&tcb, tcb.snd_nxt, FLAG_ACK, &[]);
            tcb.delayed_ack_pending = false;
        }

        // TIME_WAIT expiry
        if tcb.state == TcpState::TimeWait && now >= tcb.time_wait_deadline {
            Self::do_transition(&mut tcb, TcpState::Closed);
            self.cv.notify_all();
            return;
        }

        // Retransmit
        if !tcb.retransmit_queue.is_empty() && now >= tcb.rto_deadline {
            let retries = tcb.retransmit_queue[0].retries;
            if retries >= MAX_RETRIES {
                log::warn!("Max retries exceeded — closing connection");
                Self::do_transition(&mut tcb, TcpState::Closed);
                self.cv.notify_all();
                return;
            }
            let seq   = tcb.retransmit_queue[0].seq;
            let flags = tcb.retransmit_queue[0].flags;
            let payload = tcb.retransmit_queue[0].payload.clone();
            tcb.retransmit_queue[0].retries += 1;
            tcb.retransmit_queue[0].sent_at  = now;
            tcb.rto = (tcb.rto * 2.0).min(MAX_RTO);
            tcb.rto_deadline = now + Duration::from_secs_f64(tcb.rto);
            log::info!("Retransmit seq={} attempt={} rto={:.2}s", seq, retries+1, tcb.rto);
            self.do_send(&tcb, seq, flags, &payload);
        }

        // CLOSE_WAIT → send FIN if app requested
        if tcb.state == TcpState::CloseWait && tcb.close_requested {
            tcb.close_requested = false;
            let seq = tcb.snd_nxt;
            tcb.snd_nxt = tcb.snd_nxt.wrapping_add(1);
            self.do_send(&tcb, seq, FLAG_FIN | FLAG_ACK, &[]);
            Self::enqueue_retransmit(&mut tcb, seq, FLAG_FIN | FLAG_ACK, &[]);
            Self::do_transition(&mut tcb, TcpState::LastAck);
        }
        self.cv.notify_all();
    }

    // ─── Application API ──────────────────────────────────────────────────
    pub fn app_read(&self, dest: &mut [u8]) -> usize {
        let mut tcb = self.inner.lock().unwrap();
        loop {
            if tcb.rcv_buf.available_read() > 0 {
                let n = tcb.rcv_buf.read(dest);
                tcb.rcv_wnd = tcb.rcv_buf.available_write() as u32;
                return n;
            }
            if tcb.recv_fin || tcb.state == TcpState::Closed { return 0; }
            tcb = self.cv.wait(tcb).unwrap();
        }
    }

    pub fn app_write(&self, data: &[u8]) -> usize {
        let mut tcb = self.inner.lock().unwrap();
        let mut total = 0;
        while total < data.len() {
            loop {
                if tcb.snd_buf.available_write() > 0 || tcb.state == TcpState::Closed {
                    break;
                }
                tcb = self.cv.wait(tcb).unwrap();
            }
            if tcb.state == TcpState::Closed { break; }
            let n = tcb.snd_buf.write(&data[total..]);
            total += n;
            self.send_pending_data(&mut tcb);
        }
        total
    }

    pub fn app_close(&self) {
        let mut tcb = self.inner.lock().unwrap();
        match tcb.state {
            TcpState::Established => {
                let seq = tcb.snd_nxt;
                tcb.snd_nxt = tcb.snd_nxt.wrapping_add(1);
                self.do_send(&tcb, seq, FLAG_FIN | FLAG_ACK, &[]);
                Self::enqueue_retransmit(&mut tcb, seq, FLAG_FIN | FLAG_ACK, &[]);
                Self::do_transition(&mut tcb, TcpState::FinWait1);
            }
            TcpState::CloseWait => { tcb.close_requested = true; }
            _ => {}
        }
    }

    pub fn state(&self) -> TcpState {
        self.inner.lock().unwrap().state
    }
    pub fn local_port(&self)  -> u16 { self.inner.lock().unwrap().local_port }
    pub fn remote_port(&self) -> u16 { self.inner.lock().unwrap().remote_port }
    pub fn remote_ip(&self)   -> u32 { self.inner.lock().unwrap().remote_ip }
    pub fn is_dead(&self)     -> bool { self.state() == TcpState::Closed }
}
