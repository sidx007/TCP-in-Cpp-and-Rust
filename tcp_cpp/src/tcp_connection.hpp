#pragma once
// tcp_connection.hpp — TCB (Transmission Control Block) + TCP state machine
// Part of: TCP from Scratch (C++23)
//
// Implements RFC 793 / RFC 9293 §3.10 event processing,
// and RFC 6298 retransmission timer.

#include <cstdint>
#include <deque>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <functional>
#include <vector>
#include <optional>
#include <memory>

#include "tcp_header.hpp"
#include "tcp_buffer.hpp"
#include "ip.hpp"

using Clock    = std::chrono::steady_clock;
using TimePoint= Clock::time_point;
using Duration = std::chrono::duration<double>;

// ─── TCP State Machine States ──────────────────────────────────────────────
enum class TcpState {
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
};

const char* tcp_state_name(TcpState s);

// ─── Packet-sink interface (for sending segments) ──────────────────────────
// Decouples the connection from the raw socket to ease testing.
struct PacketSink {
    virtual ~PacketSink() = default;
    virtual void send_segment(uint32_t src_ip, uint32_t dst_ip,
                              uint16_t src_port, uint16_t dst_port,
                              uint32_t seq, uint32_t ack,
                              uint8_t flags, uint16_t window,
                              const uint8_t* payload, size_t payload_len) = 0;
};

// ─── Retransmit queue entry ────────────────────────────────────────────────
struct RetransmitEntry {
    uint32_t             seq;
    uint8_t              flags;
    std::vector<uint8_t> payload;
    TimePoint            sent_at;
    int                  retries{0};
};

// ─── Out-of-order segment buffer ──────────────────────────────────────────
struct OooSegment {
    uint32_t             seq;
    std::vector<uint8_t> payload;
};

// ─── TCB — Transmission Control Block ─────────────────────────────────────
struct Tcb {
    TcpState  state{TcpState::Closed};

    // Addressing
    uint32_t  local_ip{0};
    uint16_t  local_port{0};
    uint32_t  remote_ip{0};
    uint16_t  remote_port{0};

    // Send-side variables
    uint32_t  snd_una{0};    // oldest unACKed seq
    uint32_t  snd_nxt{0};    // next seq to send
    uint32_t  snd_wnd{65535};// remote advertised window
    uint32_t  iss{0};        // initial send seq (random)

    // Receive-side variables
    uint32_t  rcv_nxt{0};    // next expected seq
    uint32_t  rcv_wnd{65535};// window we advertise
    uint32_t  irs{0};        // initial receive seq

    // Buffers
    CircularBuffer snd_buf;
    CircularBuffer rcv_buf;

    // RTT / RTO (RFC 6298)
    double    srtt{0.0};          // smoothed RTT (seconds)
    double    rttvar{0.0};        // RTT variance (seconds)
    double    rto{1.0};           // current RTO (seconds)
    bool      rtt_measured{false};
    TimePoint rto_deadline{};     // when to fire retransmit

    // Retransmit queue (segments awaiting ACK)
    std::deque<RetransmitEntry> retransmit_queue;

    // Out-of-order buffer (at most 3 segments)
    std::deque<OooSegment> ooo_buf;

    // TIME_WAIT expiry
    TimePoint time_wait_deadline{};

    // Delayed-ACK state
    TimePoint  delayed_ack_deadline{};
    bool       delayed_ack_pending{false};
    int        segs_since_last_ack{0};

    // Signalling to blocking API callers
    std::condition_variable cv;

    // Close requested by application
    bool  close_requested{false};
    bool  recv_fin{false};       // remote sent FIN
};

// ─── TcpConnection ─────────────────────────────────────────────────────────
// Owns one TCB and processes incoming segments.
// Thread-safe: all public methods lock mtx_.
class TcpConnection {
public:
    explicit TcpConnection(PacketSink* sink);

    // Passive open: set to Listen state on local addr
    void listen(uint32_t local_ip, uint16_t local_port);

    // Active open: initiate a SYN to remote
    void connect_start(uint32_t local_ip,  uint16_t local_port,
                       uint32_t remote_ip, uint16_t remote_port);

    // Block until state == Established (or error)
    bool wait_established(int timeout_ms = 5000);

    // Called by RX thread with an incoming TCP segment
    void process_segment(const TcpSegment& seg);

    // Called by timer thread every ~100 ms
    void tick();

    // Application API
    // Read up to len bytes into buf; blocks until data available or EOF
    ssize_t app_read(uint8_t* buf, size_t len);

    // Write len bytes from buf; blocks until all sent (honoring snd_wnd)
    ssize_t app_write(const uint8_t* buf, size_t len);

    // Initiate graceful close (sends FIN)
    void app_close();

    // Accessors
    TcpState   state()       const;
    uint16_t   local_port()  const;
    uint16_t   remote_port() const;
    uint32_t   remote_ip()   const;

    // True if the connection is in a terminal state (Closed) and can be removed
    bool is_dead() const;

private:
    mutable std::mutex mtx_;
    Tcb                tcb_;
    PacketSink*        sink_;

    // Internal helpers (called with mtx_ held)
    void send_ctrl(uint8_t flags, uint32_t seq, uint32_t ack, uint16_t window);
    void send_data(uint32_t seq, uint8_t flags,
                   const uint8_t* data, size_t len);
    void enqueue_retransmit(uint32_t seq, uint8_t flags,
                            const uint8_t* data, size_t len);
    void update_rtt(double sample);
    void process_ack(uint32_t ack_val, uint16_t window);
    void transition(TcpState next);
    void send_pending_data();   // pump snd_buf into wire
    void flush_delayed_ack();

    // Process states
    void proc_listen       (const TcpSegment& seg);
    void proc_syn_sent     (const TcpSegment& seg);
    void proc_syn_received (const TcpSegment& seg);
    void proc_established  (const TcpSegment& seg);
    void proc_fin_wait1    (const TcpSegment& seg);
    void proc_fin_wait2    (const TcpSegment& seg);
    void proc_close_wait   (const TcpSegment& seg);
    void proc_last_ack     (const TcpSegment& seg);
    void proc_time_wait    (const TcpSegment& seg);

    static uint32_t random_isn();
};
