// tcp_connection.cpp — Full TCP state machine (RFC 793 / RFC 9293)
// Part of: TCP from Scratch (C++23)

#include "tcp_connection.hpp"
#include "util.hpp"
#include <cassert>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <chrono>

using namespace std::chrono_literals;

static constexpr double MSL_SECONDS = 30.0;
static constexpr double TIME_WAIT_TIMEOUT = 2.0 * MSL_SECONDS;
static constexpr int    MAX_RETRIES = 5;
static constexpr double MAX_RTO = 60.0;
static constexpr double MIN_RTO = 1.0;
static constexpr size_t MAX_OOO_SEGS = 3;
static constexpr int    DELAYED_ACK_MS = 200;

const char* tcp_state_name(TcpState s) {
    switch (s) {
        case TcpState::Closed:      return "CLOSED";
        case TcpState::Listen:      return "LISTEN";
        case TcpState::SynSent:     return "SYN_SENT";
        case TcpState::SynReceived: return "SYN_RECEIVED";
        case TcpState::Established: return "ESTABLISHED";
        case TcpState::FinWait1:    return "FIN_WAIT_1";
        case TcpState::FinWait2:    return "FIN_WAIT_2";
        case TcpState::CloseWait:   return "CLOSE_WAIT";
        case TcpState::LastAck:     return "LAST_ACK";
        case TcpState::TimeWait:    return "TIME_WAIT";
    }
    return "UNKNOWN";
}

TcpConnection::TcpConnection(PacketSink* sink) : sink_(sink) {}

// ─── Helpers ───────────────────────────────────────────────────────────────
uint32_t TcpConnection::random_isn() {
    uint32_t v = 0;
    int fd = ::open("/dev/urandom", O_RDONLY);
    if (fd >= 0) { ::read(fd, &v, 4); ::close(fd); }
    return v;
}

void TcpConnection::transition(TcpState next) {
    LOG_INFO("[%s:%u ↔ %s:%u] state: %s → %s",
             ip_str(tcb_.local_ip).c_str(),  tcb_.local_port,
             ip_str(tcb_.remote_ip).c_str(), tcb_.remote_port,
             tcp_state_name(tcb_.state), tcp_state_name(next));
    tcb_.state = next;
    tcb_.cv.notify_all();
}

void TcpConnection::send_ctrl(uint8_t flags, uint32_t seq, uint32_t ack, uint16_t window) {
    send_data(seq, flags, nullptr, 0);
    (void)ack; (void)window; // incorporated inside send_data via tcb_
}

void TcpConnection::send_data(uint32_t seq, uint8_t flags,
                              const uint8_t* data, size_t len) {
    LOG_DEBUG("[%s:%u → %s:%u] TX flags=0x%02x seq=%u ack=%u len=%zu",
              ip_str(tcb_.local_ip).c_str(),  tcb_.local_port,
              ip_str(tcb_.remote_ip).c_str(), tcb_.remote_port,
              flags, seq, tcb_.rcv_nxt, len);
    sink_->send_segment(tcb_.local_ip, tcb_.remote_ip,
                        tcb_.local_port, tcb_.remote_port,
                        seq, tcb_.rcv_nxt, flags,
                        static_cast<uint16_t>(std::min<size_t>(tcb_.rcv_wnd, 65535u)),
                        data, len);
}

void TcpConnection::enqueue_retransmit(uint32_t seq, uint8_t flags,
                                       const uint8_t* data, size_t len) {
    RetransmitEntry e;
    e.seq     = seq;
    e.flags   = flags;
    e.payload.assign(data, data + len);
    e.sent_at = Clock::now();
    e.retries = 0;
    tcb_.retransmit_queue.push_back(std::move(e));
    if (tcb_.retransmit_queue.size() == 1) {
        tcb_.rto_deadline = Clock::now() +
            std::chrono::duration_cast<Clock::duration>(
                std::chrono::duration<double>(tcb_.rto));
    }
}

void TcpConnection::update_rtt(double sample) {
    if (!tcb_.rtt_measured) {
        tcb_.srtt        = sample;
        tcb_.rttvar      = sample / 2.0;
        tcb_.rtt_measured= true;
    } else {
        tcb_.rttvar = 0.75 * tcb_.rttvar + 0.25 * std::abs(tcb_.srtt - sample);
        tcb_.srtt   = 0.875 * tcb_.srtt   + 0.125 * sample;
    }
    tcb_.rto = std::max(MIN_RTO, tcb_.srtt + 4.0 * tcb_.rttvar);
    tcb_.rto = std::min(tcb_.rto, MAX_RTO);
}

void TcpConnection::process_ack(uint32_t ack_val, uint16_t window) {
    tcb_.snd_wnd = window;
    // Remove fully-ACKed segments from retransmit queue
    while (!tcb_.retransmit_queue.empty()) {
        auto& front = tcb_.retransmit_queue.front();
        uint32_t seg_end = front.seq + static_cast<uint32_t>(front.payload.size());
        if (front.flags & FLAG_SYN) seg_end++;
        if (front.flags & FLAG_FIN) seg_end++;
        if (seq_le(seg_end, ack_val)) {
            // RTT sample
            double rtt = std::chrono::duration<double>(
                Clock::now() - front.sent_at).count();
            update_rtt(rtt);
            tcb_.retransmit_queue.pop_front();
        } else break;
    }
    tcb_.snd_una = ack_val;
    // Reset RTO deadline if still have unacked data
    if (!tcb_.retransmit_queue.empty()) {
        tcb_.rto_deadline = Clock::now() +
            std::chrono::duration_cast<Clock::duration>(
                std::chrono::duration<double>(tcb_.rto));
    }
    tcb_.cv.notify_all();
}

void TcpConnection::flush_delayed_ack() {
    if (!tcb_.delayed_ack_pending) return;
    send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
    tcb_.delayed_ack_pending = false;
    tcb_.segs_since_last_ack = 0;
}

void TcpConnection::send_pending_data() {
    while (tcb_.snd_buf.available_read() > 0 &&
           seq_lt(tcb_.snd_nxt, tcb_.snd_una + tcb_.snd_wnd)) {
        size_t window_space = (tcb_.snd_una + tcb_.snd_wnd) - tcb_.snd_nxt;
        size_t chunk = std::min({tcb_.snd_buf.available_read(),
                                 window_space,
                                 static_cast<size_t>(TCP_MSS)});
        if (chunk == 0) break;
        uint8_t buf[TCP_MSS];
        size_t n = tcb_.snd_buf.peek(0, buf, chunk);
        tcb_.snd_buf.consume(n);
        uint32_t seq = tcb_.snd_nxt;
        tcb_.snd_nxt += static_cast<uint32_t>(n);
        send_data(seq, FLAG_ACK | FLAG_PSH, buf, n);
        enqueue_retransmit(seq, FLAG_ACK | FLAG_PSH, buf, n);
    }
}

// ─── State machine ─────────────────────────────────────────────────────────
void TcpConnection::listen(uint32_t local_ip, uint16_t local_port) {
    std::lock_guard lk(mtx_);
    tcb_.local_ip   = local_ip;
    tcb_.local_port = local_port;
    transition(TcpState::Listen);
}

void TcpConnection::connect_start(uint32_t local_ip,  uint16_t local_port,
                                   uint32_t remote_ip, uint16_t remote_port) {
    std::lock_guard lk(mtx_);
    tcb_.local_ip   = local_ip;
    tcb_.local_port = local_port;
    tcb_.remote_ip  = remote_ip;
    tcb_.remote_port= remote_port;
    tcb_.iss        = random_isn();
    tcb_.snd_una    = tcb_.iss;
    tcb_.snd_nxt    = tcb_.iss + 1;
    transition(TcpState::SynSent);
    send_data(tcb_.iss, FLAG_SYN, nullptr, 0);
    enqueue_retransmit(tcb_.iss, FLAG_SYN, nullptr, 0);
}

bool TcpConnection::wait_established(int timeout_ms) {
    std::unique_lock lk(mtx_);
    return tcb_.cv.wait_for(lk, std::chrono::milliseconds(timeout_ms),
        [this]{ return tcb_.state == TcpState::Established ||
                       tcb_.state == TcpState::Closed; }) &&
           tcb_.state == TcpState::Established;
}

void TcpConnection::process_segment(const TcpSegment& seg) {
    std::lock_guard lk(mtx_);
    LOG_DEBUG("[%s:%u ← %s:%u] RX flags=0x%02x seq=%u ack=%u len=%zu",
              ip_str(tcb_.local_ip).c_str(),  tcb_.local_port,
              ip_str(tcb_.remote_ip).c_str(), tcb_.remote_port,
              seg.hdr.flags, seg.seq(), seg.ack(), seg.payload_len);
    switch (tcb_.state) {
        case TcpState::Closed:      
            if (!(seg.hdr.flags & FLAG_RST))
                send_data(0, FLAG_RST | FLAG_ACK, nullptr, 0);
            break;
        case TcpState::Listen:      proc_listen(seg);       break;
        case TcpState::SynSent:     proc_syn_sent(seg);     break;
        case TcpState::SynReceived: proc_syn_received(seg); break;
        case TcpState::Established: proc_established(seg);  break;
        case TcpState::FinWait1:    proc_fin_wait1(seg);    break;
        case TcpState::FinWait2:    proc_fin_wait2(seg);    break;
        case TcpState::CloseWait:   proc_close_wait(seg);   break;
        case TcpState::LastAck:     proc_last_ack(seg);     break;
        case TcpState::TimeWait:    proc_time_wait(seg);    break;
    }
}

void TcpConnection::proc_listen(const TcpSegment& seg) {
    if (seg.hdr.flags & FLAG_RST) return;
    if (!(seg.hdr.flags & FLAG_SYN)) {
        send_data(0, FLAG_RST, nullptr, 0);
        return;
    }
    tcb_.remote_ip   = seg.hdr.src_port; // caller sets these before dispatching
    tcb_.irs         = seg.seq();
    tcb_.rcv_nxt     = seg.seq() + 1;
    tcb_.iss         = random_isn();
    tcb_.snd_una     = tcb_.iss;
    tcb_.snd_nxt     = tcb_.iss + 1;
    tcb_.snd_wnd     = seg.window();
    transition(TcpState::SynReceived);
    send_data(tcb_.iss, FLAG_SYN | FLAG_ACK, nullptr, 0);
    enqueue_retransmit(tcb_.iss, FLAG_SYN | FLAG_ACK, nullptr, 0);
}

void TcpConnection::proc_syn_sent(const TcpSegment& seg) {
    if (seg.hdr.flags & FLAG_RST) {
        transition(TcpState::Closed);
        return;
    }
    if ((seg.hdr.flags & (FLAG_SYN | FLAG_ACK)) == (FLAG_SYN | FLAG_ACK)) {
        if (seg.ack() != tcb_.iss + 1) {
            send_data(seg.ack(), FLAG_RST, nullptr, 0);
            return;
        }
        tcb_.irs     = seg.seq();
        tcb_.rcv_nxt = seg.seq() + 1;
        process_ack(seg.ack(), seg.window());
        transition(TcpState::Established);
        send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
    } else if (seg.hdr.flags & FLAG_SYN) {
        // Simultaneous open
        tcb_.irs     = seg.seq();
        tcb_.rcv_nxt = seg.seq() + 1;
        transition(TcpState::SynReceived);
        send_data(tcb_.iss, FLAG_SYN | FLAG_ACK, nullptr, 0);
    }
}

void TcpConnection::proc_syn_received(const TcpSegment& seg) {
    if (seg.hdr.flags & FLAG_RST) {
        transition(TcpState::Listen); // was passive open
        return;
    }
    if ((seg.hdr.flags & FLAG_ACK) && seg.ack() == tcb_.snd_nxt) {
        process_ack(seg.ack(), seg.window());
        transition(TcpState::Established);
    }
}

void TcpConnection::proc_established(const TcpSegment& seg) {
    if (seg.hdr.flags & FLAG_RST) {
        transition(TcpState::Closed);
        return;
    }
    if (seg.hdr.flags & FLAG_ACK) {
        if (seq_gt(seg.ack(), tcb_.snd_una) && seq_le(seg.ack(), tcb_.snd_nxt)) {
            process_ack(seg.ack(), seg.window());
            send_pending_data();
        }
    }
    // In-order data
    if (seg.payload_len > 0) {
        if (seg.seq() == tcb_.rcv_nxt) {
            size_t written = tcb_.rcv_buf.write(seg.payload_ptr, seg.payload_len);
            tcb_.rcv_nxt += static_cast<uint32_t>(written);
            // Drain any buffered OOO segments
            bool merged = true;
            while (merged) {
                merged = false;
                for (auto it = tcb_.ooo_buf.begin(); it != tcb_.ooo_buf.end(); ++it) {
                    if (it->seq == tcb_.rcv_nxt) {
                        tcb_.rcv_buf.write(it->payload.data(), it->payload.size());
                        tcb_.rcv_nxt += static_cast<uint32_t>(it->payload.size());
                        tcb_.ooo_buf.erase(it);
                        merged = true;
                        break;
                    }
                }
            }
            tcb_.cv.notify_all();
            // Delayed ACK: send immediately if >= 2 segments, else defer 200ms
            tcb_.segs_since_last_ack++;
            if (tcb_.segs_since_last_ack >= 2) {
                flush_delayed_ack();
                send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
                tcb_.segs_since_last_ack = 0;
                tcb_.delayed_ack_pending = false;
            } else {
                tcb_.delayed_ack_pending = true;
                tcb_.delayed_ack_deadline = Clock::now() +
                    std::chrono::milliseconds(DELAYED_ACK_MS);
            }
        } else if (seq_gt(seg.seq(), tcb_.rcv_nxt)) {
            // Out of order
            if (tcb_.ooo_buf.size() < MAX_OOO_SEGS) {
                OooSegment ooo;
                ooo.seq = seg.seq();
                ooo.payload.assign(seg.payload_ptr, seg.payload_ptr + seg.payload_len);
                tcb_.ooo_buf.push_back(std::move(ooo));
            }
            // Duplicate ACK for what we expect
            send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
        }
    }
    if (seg.hdr.flags & FLAG_FIN) {
        tcb_.rcv_nxt++;
        tcb_.recv_fin = true;
        tcb_.cv.notify_all();
        send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
        transition(TcpState::CloseWait);
    }
}

void TcpConnection::proc_fin_wait1(const TcpSegment& seg) {
    if (seg.hdr.flags & FLAG_ACK) {
        if (seg.ack() == tcb_.snd_nxt) {
            process_ack(seg.ack(), seg.window());
            transition(TcpState::FinWait2);
        }
    }
    if (seg.hdr.flags & FLAG_FIN) {
        tcb_.rcv_nxt++;
        send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
        // Simultaneous close → TimeWait
        transition(TcpState::TimeWait);
        tcb_.time_wait_deadline = Clock::now() +
            std::chrono::duration_cast<Clock::duration>(
                std::chrono::duration<double>(TIME_WAIT_TIMEOUT));
    }
}

void TcpConnection::proc_fin_wait2(const TcpSegment& seg) {
    if (seg.hdr.flags & FLAG_FIN) {
        tcb_.rcv_nxt++;
        send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
        transition(TcpState::TimeWait);
        tcb_.time_wait_deadline = Clock::now() +
            std::chrono::duration_cast<Clock::duration>(
                std::chrono::duration<double>(TIME_WAIT_TIMEOUT));
    }
}

void TcpConnection::proc_close_wait(const TcpSegment& /*seg*/) {
    // Nothing to do here; app_close() drives the FIN
}

void TcpConnection::proc_last_ack(const TcpSegment& seg) {
    if ((seg.hdr.flags & FLAG_ACK) && seg.ack() == tcb_.snd_nxt) {
        transition(TcpState::Closed);
    }
}

void TcpConnection::proc_time_wait(const TcpSegment& seg) {
    if (seg.hdr.flags & FLAG_FIN) {
        send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
        tcb_.time_wait_deadline = Clock::now() +
            std::chrono::duration_cast<Clock::duration>(
                std::chrono::duration<double>(TIME_WAIT_TIMEOUT));
    }
}

// ─── Timer tick ────────────────────────────────────────────────────────────
void TcpConnection::tick() {
    std::lock_guard lk(mtx_);
    auto now = Clock::now();

    // Delayed ACK flush
    if (tcb_.delayed_ack_pending && now >= tcb_.delayed_ack_deadline) {
        send_data(tcb_.snd_nxt, FLAG_ACK, nullptr, 0);
        tcb_.delayed_ack_pending = false;
    }

    // TIME_WAIT expiry
    if (tcb_.state == TcpState::TimeWait && now >= tcb_.time_wait_deadline) {
        transition(TcpState::Closed);
        return;
    }

    // Retransmit timer
    if (!tcb_.retransmit_queue.empty() && now >= tcb_.rto_deadline) {
        auto& front = tcb_.retransmit_queue.front();
        if (front.retries >= MAX_RETRIES) {
            LOG_WARN("Max retries exceeded — resetting connection");
            transition(TcpState::Closed);
            return;
        }
        front.retries++;
        tcb_.rto = std::min(tcb_.rto * 2.0, MAX_RTO);
        LOG_INFO("Retransmit seq=%u (attempt %d, RTO=%.2fs)",
                 front.seq, front.retries, tcb_.rto);
        send_data(front.seq, front.flags,
                  front.payload.data(), front.payload.size());
        front.sent_at = now;
        tcb_.rto_deadline = now +
            std::chrono::duration_cast<Clock::duration>(
                std::chrono::duration<double>(tcb_.rto));
    }

    // CLOSE_WAIT: if app requested close, send FIN
    if (tcb_.state == TcpState::CloseWait && tcb_.close_requested) {
        tcb_.close_requested = false;
        uint32_t seq = tcb_.snd_nxt++;
        send_data(seq, FLAG_FIN | FLAG_ACK, nullptr, 0);
        enqueue_retransmit(seq, FLAG_FIN | FLAG_ACK, nullptr, 0);
        transition(TcpState::LastAck);
    }
}

// ─── Application API ───────────────────────────────────────────────────────
ssize_t TcpConnection::app_read(uint8_t* buf, size_t len) {
    std::unique_lock lk(mtx_);
    tcb_.cv.wait(lk, [this]{
        return tcb_.rcv_buf.available_read() > 0 ||
               tcb_.state == TcpState::Closed ||
               tcb_.recv_fin;
    });
    if (tcb_.rcv_buf.available_read() == 0) return 0; // EOF
    size_t n = tcb_.rcv_buf.read(buf, len);
    tcb_.rcv_wnd = static_cast<uint32_t>(tcb_.rcv_buf.available_write());
    return static_cast<ssize_t>(n);
}

ssize_t TcpConnection::app_write(const uint8_t* buf, size_t len) {
    std::unique_lock lk(mtx_);
    size_t total = 0;
    while (total < len) {
        tcb_.cv.wait(lk, [this]{
            return tcb_.snd_buf.available_write() > 0 ||
                   tcb_.state == TcpState::Closed;
        });
        if (tcb_.state == TcpState::Closed) return -1;
        size_t n = tcb_.snd_buf.write(buf + total, len - total);
        total += n;
        send_pending_data();
    }
    return static_cast<ssize_t>(total);
}

void TcpConnection::app_close() {
    std::lock_guard lk(mtx_);
    if (tcb_.state == TcpState::Established) {
        // Send FIN immediately
        uint32_t seq = tcb_.snd_nxt++;
        send_data(seq, FLAG_FIN | FLAG_ACK, nullptr, 0);
        enqueue_retransmit(seq, FLAG_FIN | FLAG_ACK, nullptr, 0);
        transition(TcpState::FinWait1);
    } else if (tcb_.state == TcpState::CloseWait) {
        tcb_.close_requested = true;
    }
}

TcpState TcpConnection::state() const {
    std::lock_guard lk(mtx_);
    return tcb_.state;
}
uint16_t TcpConnection::local_port() const {
    std::lock_guard lk(mtx_); return tcb_.local_port;
}
uint16_t TcpConnection::remote_port() const {
    std::lock_guard lk(mtx_); return tcb_.remote_port;
}
uint32_t TcpConnection::remote_ip() const {
    std::lock_guard lk(mtx_); return tcb_.remote_ip;
}
bool TcpConnection::is_dead() const {
    std::lock_guard lk(mtx_); return tcb_.state == TcpState::Closed;
}
