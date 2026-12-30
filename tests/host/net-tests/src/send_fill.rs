// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ring-3 stream filler (`ntfiles/fill.rs`): every byte a send took is counted, the last one too.

#[path = "../../../../userspace/tests/ntest/src/bin/ntfiles/fill.rs"]
mod fill;

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// Fills a stream that takes `chunk` bytes per send while it has `room`, then sends the rest from the count the fill answered,
/// as `short_send` does once the peer reads: what reaches the wire, the count, and the answer that ended the fill.
fn fill_then_finish(len: usize, room: usize, chunk: usize) -> (usize, Result<usize, ()>, Vec<u8>) {
    let src = data(len);
    let mut wire = Vec::new();
    let (sent, stop) = fill::until_full(len, |at| {
        let n = (len - at).min(chunk).min(room - wire.len().min(room));
        wire.extend_from_slice(&src[at..at + n]);
        Ok(n)
    });
    wire.extend_from_slice(&src[sent..]);
    (sent, stop, wire)
}

#[test]
fn a_send_that_takes_the_last_bytes_is_counted() {
    let (sent, stop, wire) = fill_then_finish(4096, 1 << 20, 1000);
    assert_eq!(stop, Ok(96));
    assert_eq!(sent, 4096, "the last send's bytes are counted");
    assert_eq!(wire, data(4096), "no byte goes out twice");
}

#[test]
fn a_full_window_stops_the_fill_with_what_it_took() {
    let (sent, stop, wire) = fill_then_finish(4096, 2500, 1000);
    assert_eq!((sent, stop), (2500, Ok(0)));
    assert_eq!(wire, data(4096));
}

#[test]
fn a_refusal_stops_the_fill_with_the_count_before_it() {
    let mut calls = 0;
    let (sent, stop) = fill::until_full(4096, |_| {
        calls += 1;
        if calls < 3 { Ok(1000) } else { Err(7) }
    });
    assert_eq!((sent, stop), (2000, Err(7)));
}
