// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SYN cookies (RFC 4987 §3.6, Kconfig `TCP_SYNCOOKIES`).
//!
//! **Canary**: built with `CONFIG_TCP_SYNCOOKIES=n`, the listener reaps its
//! oldest half-open connection instead, and every test here fails:
//! the flood's oldest handshake no longer completes, and the third leg of a
//! handshake nobody holds draws a reset.

use super::tcp_options::{last, mss, option, seg, sent, Seg, SACK_PERM, WSCALE};
use super::tcp_rx::*;
use super::tcp_rx::begin as tcp_rx_begin;
use super::{tcp, wire};
use azos_limits::TCP_MAX_CONNS;

fn seeded_pool(buf: &mut [u8]) -> bool {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(0x5B);
    }
    true
}

/// Guard from `tcp_rx::begin`, plus the entropy source. Drop clears it: a cookie needs a secret the pool drew.
struct Run(
    #[expect(dead_code, reason = "the guard holds the fixture lock through teardown")]
    std::sync::MutexGuard<'static, ()>,
);

impl Drop for Run {
    fn drop(&mut self) {
        *super::random::SOURCE.lock().unwrap() = None;
        tcp::reset_isn_secret();
    }
}

fn begin_with(seeded: bool) -> Run {
    let g = tcp_rx_begin();
    tcp::reset_isn_secret();
    tcp::reset_cookie_budget();
    *super::random::SOURCE.lock().unwrap() = Some(if seeded { seeded_pool } else { azos_crypto::rng::fill_any });
    Run(g)
}

fn begin() -> Run {
    begin_with(true)
}

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const WIN: u16 = u16::MAX;
const TICKS_PER_S: u64 = 10_000_000;

const CAP: usize = TCP_MAX_CONNS / 2;

fn flood(port: u16, base: u16) -> Vec<(u16, u32, Seg)> {
    assert!(tcp::listen(port) >= 0);
    (0..CAP as u16)
        .map(|i| {
            wire::clear_sent();
            let isn = 0x6000_0000 + i as u32 * 0x1000;
            deliver(&seg(base + i, port, isn, 0, SYN, WIN, &mss(1460), &[]));
            (base + i, isn, last())
        })
        .collect()
}

fn syn(port: u16, peer_port: u16, isn: u32, opts: &[u8]) -> Seg {
    wire::clear_sent();
    deliver(&seg(peer_port, port, isn, 0, SYN, WIN, opts, &[]));
    let synack = last();
    assert_eq!(synack.flags & (SYN | ACK | RST), SYN | ACK, "a SYN-ACK");
    assert_eq!(count_in(tcp::TcpState::SynRcvd), CAP, "the cap still holds");
    synack
}

/// Cookie path must leave the flood intact. Without cookies the oldest is reaped.
fn flood_intact(port: u16, f: &[(u16, u32, Seg)]) {
    let before = count_in(tcp::TcpState::Established);
    for (pp, isn, sa) in f {
        deliver(&seg(*pp, port, isn.wrapping_add(1), sa.seq.wrapping_add(1), ACK, WIN, &[], &[]));
    }
    assert_eq!(count_in(tcp::TcpState::Established), before + f.len(),
        "a half-open connection of the flood was reaped");
}

#[test]
fn at_the_half_open_cap_a_syn_gets_a_cookie_and_its_third_leg_a_connection() {
    let _g = begin();
    let f = flood(7701, 41700);
    assert_eq!(count_in(tcp::TcpState::SynRcvd), CAP, "precondition: the cap is full");

    let opts = [mss(1460).to_vec(), WSCALE.to_vec(), SACK_PERM.to_vec()].concat();
    let synack = syn(7701, 42701, 0x7000_0000, &opts);
    assert_eq!(synack.opts, mss(1460).to_vec(), "without Timestamps, the MSS alone");

    deliver(&seg(42701, 7701, 0x7000_0001, synack.seq.wrapping_add(1), PSH | ACK, WIN, &[], b"hello"));
    let h = tcp::TcpHandle::accept(7701).expect("the third leg must be a connection");
    let mut buf = [0u8; 8];
    assert_eq!(h.recv(&mut buf), 5, "the third leg's data is delivered");
    assert_eq!(&buf[..5], b"hello");
    assert_eq!(h.remote_mss(), 1460, "the MSS the cookie carried");
    let n = h.negotiated();
    assert!(n.wscale.is_none() && !n.sack && !n.ts, "nothing a cookie without Timestamps can say");
    flood_intact(7701, &f);
}

/// With Timestamps the cookie keeps what the SYN offered in our TSval's low bits, echoed back.
#[test]
fn with_timestamps_a_cookie_keeps_window_scale_and_sack() {
    let _g = begin();
    let f = flood(7702, 41710);
    let mut opts = [mss(1460).to_vec(), WSCALE.to_vec(), SACK_PERM.to_vec()].concat();
    opts.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 33, 0, 0, 0, 0]);
    let synack = syn(7702, 42702, 0x7100_0000, &opts);
    assert!(option(&synack.opts, 3).is_some() && option(&synack.opts, 4).is_some(),
        "the SYN-ACK offers Window Scale and SACK back");
    let ts = option(&synack.opts, 8).expect("and Timestamps");
    let tsval = u32::from_be_bytes([ts[0], ts[1], ts[2], ts[3]]);

    let mut echo = vec![1, 1, 8, 10, 0, 0, 0, 34];
    echo.extend_from_slice(&tsval.to_be_bytes());
    deliver(&seg(42702, 7702, 0x7100_0001, synack.seq.wrapping_add(1), ACK, WIN, &echo, &[]));
    let h = tcp::TcpHandle::accept(7702).expect("the third leg must be a connection");
    let n = h.negotiated();
    assert_eq!(n.wscale.map(|w| w.0), Some(WSCALE[3]), "the peer's shift came back");
    assert!(n.sack && n.ts);
    wire::clear_sent();
    assert_eq!(h.send_data(&[9; 1460]), 1448, "a stamped connection: the MSS less 12");
    flood_intact(7702, &f);
}

#[test]
fn a_forged_cookie_is_reset_and_opens_nothing() {
    let _g = begin();
    flood(7703, 41720);
    let synack = syn(7703, 42703, 0x7200_0000, &mss(1460));
    for (s, a) in [(0x7200_0001u32, synack.seq.wrapping_add(2)), (0x7200_0002, synack.seq.wrapping_add(1))] {
        wire::clear_sent();
        deliver(&seg(42703, 7703, s, a, ACK, WIN, &[], &[]));
        assert!(sent().iter().any(|o| o.flags & RST != 0), "a forged cookie draws a reset");
        assert!(tcp::TcpHandle::accept(7703).is_none(), "and opens no connection");
    }
    deliver(&seg(42703, 7703, 0x7200_0001, synack.seq.wrapping_add(1), ACK, WIN, &[], &[]));
    assert!(tcp::TcpHandle::accept(7703).is_some());
}

/// A period is 64 s: still good at 100 s, dead at 200 s.
#[test]
fn a_cookie_expires_after_two_periods() {
    let _g = begin();
    let t0 = azos_time::now();
    flood(7704, 41730);
    let first = syn(7704, 42704, 0x7300_0000, &mss(1460));
    let second = syn(7704, 42705, 0x7400_0000, &mss(1460));

    azos_drv_irqchip::clint::set_test_time(t0 + 100 * TICKS_PER_S);
    deliver(&seg(42704, 7704, 0x7300_0001, first.seq.wrapping_add(1), ACK, WIN, &[], &[]));
    assert!(tcp::TcpHandle::accept(7704).is_some(), "100 s: still valid");

    azos_drv_irqchip::clint::set_test_time(t0 + 200 * TICKS_PER_S);
    wire::clear_sent();
    deliver(&seg(42705, 7704, 0x7400_0001, second.seq.wrapping_add(1), ACK, WIN, &[], &[]));
    assert!(tcp::TcpHandle::accept(7704).is_none(), "200 s: expired");
    assert!(sent().iter().any(|o| o.flags & RST != 0));
}

/// An unseeded draw cannot authenticate a SYN cookie.
#[test]
fn an_unseeded_listener_reaps_instead_of_minting_a_cookie() {
    let _g = begin_with(false);
    let f = flood(7710, 41800);
    let before = count_in(tcp::TcpState::Established);
    wire::clear_sent();
    deliver(&seg(42710, 7710, 0x7300_0000, 0, SYN, WIN, &mss(1460), &[]));
    let sa = last();
    assert_eq!(sa.flags & (SYN | ACK), SYN | ACK, "the reaped slot's SYN-ACK");
    for (pp, isn, sa) in &f {
        deliver(&seg(*pp, 7710, isn.wrapping_add(1), sa.seq.wrapping_add(1), ACK, WIN, &[], &[]));
    }
    assert_eq!(count_in(tcp::TcpState::Established), before + f.len() - 1,
        "the oldest half-open slot is reaped, not answered with a cookie");
}

#[test]
fn a_pool_seeded_after_init_rekeys_the_isn_and_enables_cookies() {
    let _g = begin_with(false);
    let dial = || {
        for idx in 0..TCP_MAX_CONNS { tcp::close(idx); tcp::close(idx); }
        wire::clear_sent();
        assert!(tcp::connect(PEER_IP, 7711, 47711) >= 0);
        sent().iter().find(|o| o.flags & SYN != 0).expect("a SYN").seq
    };
    let unseeded = dial();
    *super::random::SOURCE.lock().unwrap() = Some(seeded_pool);
    let late = dial();
    tcp::reset_isn_secret();
    let reference = dial();
    assert_ne!(late, unseeded, "the ISN still uses the weak key after the pool was seeded");
    assert_eq!(late, reference, "the late draw is the same key an init-time draw gives");
    let f = flood(7712, 41820);
    let synack = syn(7712, 42712, 0x7400_0000, &mss(1460));
    flood_intact(7712, &f);
    let _ = synack;
}

/// Below the half-open cap no cookie is drawn: the SYN path itself must rekey.
#[test]
fn seeded_pool_rekeys_passive_isn() {
    let _g = begin_with(false);
    let answer = || {
        for idx in 0..TCP_MAX_CONNS { tcp::close(idx); tcp::close(idx); }
        assert!(tcp::listen(7715) >= 0);
        wire::clear_sent();
        deliver(&seg(42715, 7715, 0x7600_0000, 0, SYN, WIN, &mss(1460), &[]));
        let sa = last();
        assert_eq!(sa.flags & (SYN | ACK | RST), SYN | ACK, "a SYN-ACK");
        sa.seq
    };
    let unseeded = answer();
    *super::random::SOURCE.lock().unwrap() = Some(seeded_pool);
    let late = answer();
    tcp::reset_isn_secret();
    let reference = answer();
    assert_ne!(late, unseeded, "the SYN-ACK still uses the weak key after the pool was seeded");
    assert_eq!(late, reference, "the late draw is the same key an init-time draw gives");
}

/// Each cookie is an HMAC for a packet nobody authenticated. Past the budget a SYN reaps, rather than the listener going deaf.
#[test]
fn cookie_work_is_budgeted_per_window() {
    let _g = begin();
    let budget = tcp::COOKIE_BUDGET_PER_WINDOW as u16;
    let syns = |port: u16, base: u16, n: u16| {
        for i in 0..n {
            deliver(&seg(base + i, port, 0x7500_0000 + i as u32, 0, SYN, WIN, &mss(1460), &[]));
        }
    };
    let completed = |port: u16, f: &[(u16, u32, Seg)]| {
        let before = count_in(tcp::TcpState::Established);
        for (pp, isn, sa) in f {
            deliver(&seg(*pp, port, isn.wrapping_add(1), sa.seq.wrapping_add(1), ACK, WIN, &[], &[]));
        }
        count_in(tcp::TcpState::Established) - before
    };

    let f = flood(7713, 41830);
    syns(7713, 43000, budget);
    assert_eq!(completed(7713, &f), f.len(), "SYNs within the budget are cookies and reap nothing");

    clean();
    let g = flood(7714, 41840);
    syns(7714, 44000, 2 * budget);
    assert!(completed(7714, &g) < g.len(), "SYNs past the budget did not take the reaping path");
}

/// The source asks another thread to read the table and fails if that waits.
/// **Canary** `tcp-isn-draw-under-lock-canary`.
#[test]
fn the_isn_key_is_drawn_before_connect_takes_the_table_lock() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static FREE: AtomicBool = AtomicBool::new(false);
    fn probing_source(buf: &mut [u8]) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || { let _ = tcp::conn_state(0); let _ = tx.send(()); });
        FREE.store(rx.recv_timeout(std::time::Duration::from_millis(500)).is_ok(), Ordering::SeqCst);
        seeded_pool(buf)
    }
    let _g = begin_with(false);
    *super::random::SOURCE.lock().unwrap() = Some(probing_source);
    FREE.store(false, Ordering::SeqCst);
    assert!(tcp::connect(PEER_IP, 7720, 47720) >= 0);
    assert!(FREE.load(Ordering::SeqCst), "the key was drawn with the connection table locked");
}
