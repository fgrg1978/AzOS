// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The console's transmit ring against a UART that is always ready, as an emulated one is.

use crate::tx_ring::{Ring, Share};

/// One interrupt's bytes, and the FIFO's depth.
const PIECE: usize = 16;

/// The device's fill: writes while there is room for a FIFO load and time.
fn fifo<F: FnMut() -> bool>(wire: &mut Vec<u8>, b: &[u8], share: &mut Share<F>) -> usize {
    let mut n = 0;
    while n < b.len().min(PIECE) && share.more() {
        wire.push(b[n]);
        n += 1;
    }
    n
}

fn text(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'!' + (i % 90) as u8).collect()
}

/// An interrupt moves one piece however ready the UART is, and the interrupts after it move the rest, in order across the ring's end
/// and with new text coming in.
/// Mutants `console-refill-unbounded`, `console-refill-restarts`.
#[test]
fn each_interrupt_moves_one_piece() {
    let (mut ring, mut wire) = (Ring::<61>::new(), Vec::new());
    let sent = text(500);
    let mut queued = 0;
    while wire.len() < sent.len() {
        queued += ring.put(&sent[queued..], false);
        let before = wire.len();
        let moved = ring.refill(PIECE, Share::new(|| true), |b, s| fifo(&mut wire, b, s));
        assert_eq!(moved, PIECE.min(sent.len() - before), "after {before} bytes");
        assert_eq!(wire.len(), before + moved);
        assert_eq!(ring.queued(), queued - wire.len());
        assert_eq!(ring.free(), 61 - ring.queued());
    }
    assert_eq!(wire, sent);
    assert_eq!(ring.high_water(), 61);
}

/// A host slow to serve each byte ends the piece early. One byte goes all the same, so the text still gets out, whole.
/// Mutants `console-refill-untimed`, `console-refill-stuck`.
#[test]
fn slow_host_ends_piece() {
    let (mut ring, mut wire) = (Ring::<64>::new(), Vec::new());
    let sent = text(40);
    assert_eq!(ring.put(&sent, false), 40);
    let mut left = 3;
    let in_time = || {
        left -= 1;
        left > 0
    };
    assert_eq!(ring.refill(PIECE, Share::new(in_time), |b, s| fifo(&mut wire, b, s)), 3);
    for turn in 4..=40 {
        assert_eq!(ring.refill(PIECE, Share::new(|| false), |b, s| fifo(&mut wire, b, s)), 1, "turn {turn}");
    }
    assert_eq!((wire, ring.queued()), (sent, 0));
}

/// A UART with no room gets nothing and the refill does not wait for it.
#[test]
fn full_uart_ends_the_refill() {
    let mut ring = Ring::<64>::new();
    ring.put(b"text", false);
    let mut asked = 0;
    assert_eq!(ring.refill(PIECE, Share::new(|| true), |_, _| { asked += 1; 0 }), 0);
    assert_eq!((asked, ring.queued()), (1, 4));
}

/// A panic takes everything that waits, what an interrupt left halfway first, with no bound.
/// Mutant `console-drain-first-run-only`.
#[test]
fn panic_takes_everything_left() {
    let (mut ring, mut wire) = (Ring::<64>::new(), Vec::new());
    let sent = text(100);
    let mut queued = ring.put(&sent, false);
    for _ in 0..2 {
        ring.refill(PIECE, Share::new(|| true), |b, s| fifo(&mut wire, b, s));
    }
    queued += ring.put(&sent[queued..], false);
    assert_eq!((queued, ring.queued()), (96, 64), "the ring is full and wraps");
    ring.drain(|b| wire.extend_from_slice(b));
    assert_eq!((&wire[..], ring.queued()), (&sent[..96], 0));
}

/// A line end is stored with its carriage return or not at all.
/// Mutant `console-line-end-split`.
#[test]
fn line_end_stays_whole() {
    let (mut ring, mut wire) = (Ring::<8>::new(), Vec::new());
    assert_eq!(ring.put(b"abcdefg\nh", true), 7, "one byte of room");
    ring.refill(1, Share::new(|| true), |b, s| fifo(&mut wire, b, s));
    assert_eq!(ring.put(b"\nh", true), 1);
    ring.drain(|b| wire.extend_from_slice(b));
    assert_eq!(wire, b"abcdefg\n\r");
}
