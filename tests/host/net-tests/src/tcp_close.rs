// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::tcp_rx::*;
use super::{tcp, wire};

const FIN: u8 = 0x01;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;

/// The sequence number of the last segment we put on the wire.
fn last_seq() -> u32 {
    outbound().last().expect("a segment should have been sent").seq
}

/// Active close: we send the FIN, the peer acknowledges it, then sends its
/// own. FinWait1 -> FinWait2 -> TimeWait.
#[test]
fn an_active_close_walks_fin_wait_one_two_and_time_wait() {
    let _g = begin();
    let (idx, _ours, theirs) = establish(7400, 44000, 0x1100_0000);

    tcp::close(idx);
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::FinWait1,
        "close() on an established connection sends a FIN, got {}",
        st(tcp::conn_state(idx)),
    );
    let fin_seq = last_seq();

    deliver(&segment(44000, 7400, theirs, fin_seq.wrapping_add(1), ACK, 4096, &[]));
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::FinWait2,
        "an ACK of our FIN means FinWait2, got {}", st(tcp::conn_state(idx)),
    );

    wire::clear_sent();
    deliver(&segment(44000, 7400, theirs, fin_seq.wrapping_add(1), FIN | ACK, 4096, &[]));
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::TimeWait,
        "the peer's FIN completes the close, got {}", st(tcp::conn_state(idx)),
    );
    assert_eq!(
        outbound().last().unwrap().ack, theirs.wrapping_add(1),
        "the peer's FIN must be acknowledged past its own sequence number",
    );
}

/// A FIN in FinWait2 bearing a sequence outside the window must be
/// ignored. This state used to accept any sequence whatsoever, so anyone
/// who could guess the 4-tuple closed the connection on command AND left
/// `c.ack` pointing at an arbitrary place in the sequence space.
#[test]
fn a_forged_fin_cannot_close_a_connection_in_fin_wait_two() {
    let _g = begin();
    let (idx, _ours, theirs) = establish(7401, 44100, 0x2200_0000);
    tcp::close(idx);
    let fin_seq = last_seq();
    deliver(&segment(44100, 7401, theirs, fin_seq.wrapping_add(1), ACK, 4096, &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait2);

    for bad in [
        theirs.wrapping_sub(1),
        theirs.wrapping_sub(100_000),
        theirs.wrapping_add(100_000),
        theirs.wrapping_add(1 << 31),
    ] {
        deliver(&segment(44100, 7401, bad, fin_seq.wrapping_add(1), FIN | ACK, 4096, &[]));
        assert!(
            tcp::conn_state(idx) == tcp::TcpState::FinWait2,
            "a FIN at seq {bad} is outside the window from {theirs} and must not \
             close the connection; state is {}", st(tcp::conn_state(idx)),
        );
    }
    // The legitimate one still works.
    deliver(&segment(44100, 7401, theirs, fin_seq.wrapping_add(1), FIN | ACK, 4096, &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::TimeWait);
}

/// Passive close: the peer closes first, we drain, then close. Established
/// -> CloseWait -> LastAck -> Closed.
#[test]
fn a_passive_close_walks_close_wait_last_ack_and_closed() {
    let _g = begin();
    let (idx, ours, theirs) = establish(7402, 44200, 0x3300_0000);

    deliver(&segment(44200, 7402, theirs, ours, FIN | ACK, 4096, b"tail"));
    assert!(tcp::conn_state(idx) == tcp::TcpState::CloseWait);

    // The peer's last bytes must still be readable — a close is not a
    // reason to lose data already accepted.
    let mut buf = [0u8; 16];
    assert_eq!(tcp::recv(idx, &mut buf), 4);
    assert_eq!(&buf[..4], b"tail");

    wire::clear_sent();
    tcp::close(idx);
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::LastAck,
        "closing from CloseWait sends our FIN, got {}", st(tcp::conn_state(idx)),
    );
    let fin_seq = last_seq();

    deliver(&segment(44200, 7402, theirs.wrapping_add(5),
                     fin_seq.wrapping_add(1), ACK, 4096, &[]));
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::Closed,
        "the ACK of our FIN closes it, got {}", st(tcp::conn_state(idx)),
    );
}

/// In LastAck, only the acknowledgement of OUR FIN may free the slot.
///
/// Any ACK used to do it. A stale or forged acknowledgement number then
/// freed the slot while the peer still believed the connection open — and
/// the slot could be handed to a NEW peer while the old one's segments
/// were still arriving.
#[test]
fn only_the_acknowledgement_of_our_own_fin_frees_the_slot() {
    let _g = begin();
    let (idx, ours, theirs) = establish(7403, 44300, 0x4400_0000);
    deliver(&segment(44300, 7403, theirs, ours, FIN | ACK, 4096, &[]));
    wire::clear_sent();
    tcp::close(idx);
    assert!(tcp::conn_state(idx) == tcp::TcpState::LastAck);
    let fin_seq = last_seq();

    for wrong in [
        0u32,
        fin_seq,
        fin_seq.wrapping_add(2),
        fin_seq.wrapping_sub(1),
        u32::MAX,
    ] {
        deliver(&segment(44300, 7403, theirs.wrapping_add(1), wrong, ACK, 4096, &[]));
        assert!(
            tcp::conn_state(idx) == tcp::TcpState::LastAck,
            "ack {wrong} does not acknowledge our FIN at {fin_seq}; the slot must \
             stay allocated, state is {}", st(tcp::conn_state(idx)),
        );
    }
    deliver(&segment(44300, 7403, theirs.wrapping_add(1),
                     fin_seq.wrapping_add(1), ACK, 4096, &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::Closed);
}

/// Simultaneous close: the peer's FIN arrives while our own is still
/// unacknowledged, so its ACK covers what we sent before our FIN and not
/// the FIN. FinWait1 goes straight to TimeWait -- but only for a FIN inside
/// the window whose ACK is one the peer could have sent.
#[test]
fn a_simultaneous_close_reaches_time_wait_only_from_inside_the_window() {
    let _g = begin();
    let (idx, ours, theirs) = establish(7404, 44400, 0x5500_0000);
    tcp::close(idx);
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait1);

    // Out of window first: nothing may move.
    deliver(&segment(44400, 7404, theirs.wrapping_add(200_000), ours, FIN | ACK, 4096, &[]));
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::FinWait1,
        "an out-of-window FIN must not force a simultaneous close, got {}",
        st(tcp::conn_state(idx)),
    );
    // In window, acknowledging bytes we never sent.
    deliver(&segment(44400, 7404, theirs, ours.wrapping_add(100_000), FIN | ACK, 4096, &[]));
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::FinWait1,
        "a FIN with an ACK beyond SND.NXT must not force a simultaneous close, got {}",
        st(tcp::conn_state(idx)),
    );

    wire::clear_sent();
    deliver(&segment(44400, 7404, theirs, ours, FIN | ACK, 4096, &[]));
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::TimeWait,
        "a FIN in window while our own is unacknowledged is a simultaneous \
         close, got {}", st(tcp::conn_state(idx)),
    );
    assert_eq!(outbound().last().unwrap().ack, theirs.wrapping_add(1));
}

/// TimeWait ignores inbound segments; only the timer moves it on. A
/// connection that could be dragged back out of TimeWait would let the
/// 4-tuple be reused while the old peer's segments were still in flight.
#[test]
fn time_wait_ignores_segments_and_is_closed_by_the_timer() {
    let _g = begin();
    let (idx, _ours, theirs) = establish(7405, 44500, 0x6600_0000);
    tcp::close(idx);
    let fin_seq = last_seq();
    deliver(&segment(44500, 7405, theirs, fin_seq.wrapping_add(1), FIN | ACK, 4096, &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::TimeWait);

    for fl in [ACK, PSH | ACK, FIN | ACK, 0] {
        deliver(&segment(44500, 7405, theirs.wrapping_add(1),
                         fin_seq.wrapping_add(1), fl, 4096, b"nope"));
        assert!(
            tcp::conn_state(idx) == tcp::TcpState::TimeWait,
            "nothing on the wire may move a connection out of TimeWait, got {}",
            st(tcp::conn_state(idx)),
        );
    }

    azos_drv_irqchip::clint::set_test_time(10_000 + 1_000_000_000);
    tcp::tcp_tick();
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::Closed,
        "the TimeWait timer must eventually free the slot, got {}",
        st(tcp::conn_state(idx)),
    );
}
