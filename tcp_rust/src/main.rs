// main.rs — Echo server demo
// Part of: TCP from Scratch (Rust)
//
// Usage: sudo cargo run --bin echo_server -- [interface]
//        (default interface: eth0)
//
// Required setup:
//   iptables -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP

mod util;
mod tcp_buffer;
mod ip;
mod tcp_header;
mod raw_socket;
mod tcp_connection;
mod tcp_listener;
mod tcp_stream;
mod timer;

use std::io::{Read, Write};
use tcp_listener::TcpListener;

fn main() {
    env_logger::Builder::from_default_env()
        .filter_level(log::LevelFilter::Info)
        .init();

    let iface = std::env::args().nth(1).unwrap_or_else(|| "eth0".to_string());

    let listener = TcpListener::bind("0.0.0.0:9999", &iface)
        .expect("Failed to bind. Are you running as root?");

    println!("TCP Echo Server listening on {}:9999", iface);
    println!("Press Ctrl+C to stop.");

    loop {
        let mut stream = listener.accept();
        let peer = stream.peer_addr();
        println!("[ECHO] Connection from {}", peer);

        let mut buf = [0u8; 4096];
        loop {
            let n = match stream.read(&mut buf) {
                Ok(0)  => break,
                Ok(n)  => n,
                Err(e) => { eprintln!("[ECHO] read error: {}", e); break; }
            };
            println!("[ECHO] {} → {} bytes", peer, n);
            if let Err(e) = stream.write_all(&buf[..n]) {
                eprintln!("[ECHO] write error: {}", e); break;
            }
        }
        println!("[ECHO] {} disconnected", peer);
        stream.shutdown();
    }
}
