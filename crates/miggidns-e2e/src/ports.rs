//! Listening ports for the processes under test.
//!
//! They come from below the kernel's ephemeral range (32768 and up on
//! Linux). A port from `bind(0)` is an ephemeral one: once its process stops
//! (a restart), any outgoing connection of a test running alongside may get
//! it as its local port, and the restarted process cannot listen on it any
//! more.

use std::{
    net::{TcpListener, UdpSocket},
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

/// The range picked from, below Linux's default ephemeral range.
const RANGE: std::ops::Range<u32> = 20_000..32_000;

/// A port that is free for TCP and UDP on 127.0.0.1 right now.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Start somewhere per process, then walk: two test processes running at
    // once rarely meet, and a taken port is skipped anyway.
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos()
        ^ std::process::id().wrapping_mul(2_654_435_761);
    let _ = NEXT.compare_exchange(0, start, Ordering::Relaxed, Ordering::Relaxed);
    let span = RANGE.end - RANGE.start;
    for _ in 0..span {
        let port = (RANGE.start + NEXT.fetch_add(1, Ordering::Relaxed) % span) as u16;
        if TcpListener::bind(("127.0.0.1", port)).is_ok()
            && UdpSocket::bind(("127.0.0.1", port)).is_ok()
        {
            return port;
        }
    }
    panic!("no free port in {RANGE:?}");
}
