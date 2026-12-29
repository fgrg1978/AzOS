// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::cell::Cell;

use super::receive::{receive_all, Arriving, ReceiveError};
use super::update::{IoErr, Source};

#[test]
fn incomplete_header_times_out() {
    let mut header = [0; 24];
    for send_prefix in [false, true] {
        let tick = Cell::new(10);
        let deadline = 13;
        let result = receive_all(
            &mut header,
            deadline,
            || tick.get(),
            |remaining| {
                assert!(tick.get() < deadline, "polled a client past its deadline");
                if send_prefix && tick.get() == 12 {
                    remaining[0] = b'R';
                    1
                } else {
                    0
                }
            },
            || tick.set(tick.get() + 1),
        );
        assert_eq!(result, Err(ReceiveError::Timeout));
        assert_eq!(tick.get(), deadline);
    }

    receive_all(
        &mut header,
        14,
        || 13,
        |remaining| {
            remaining.fill(1);
            remaining.len() as i32
        },
        || panic!("complete header needs no sleep"),
    )
    .unwrap();
    assert_eq!(header, [1; 24]);
}

/// A set is read from what is here and then from the line, each byte of that once and in order, and nothing is asked for past its
/// end. Mutant `set-arrives-out-of-order`.
#[test]
fn set_arrives_in_order() {
    let sent: Vec<u8> = (0..100).collect();
    let line = Cell::new(30);
    let mut set = Arriving::new(100, &sent[..30], |bytes: &mut [u8]| -> Result<(), ReceiveError> {
        let at = line.get();
        bytes.copy_from_slice(sent.get(at..at + bytes.len()).ok_or(ReceiveError::Disconnected)?);
        line.set(at + bytes.len());
        Ok(())
    });
    let mut buf = [0; 40];
    assert_eq!(set.len(), 100);
    for _ in 0..2 {
        assert_eq!((set.read(10, &mut buf), &buf[..20]), (Ok(20), &sent[10..30]));
    }
    assert_eq!((set.read(30, &mut buf), &buf[..]), (Ok(40), &sent[30..70]));
    for elsewhere in [30, 69, 71] {
        assert_eq!(set.read(elsewhere, &mut buf), Err(IoErr::Io), "byte {elsewhere}");
    }
    assert_eq!((set.read(70, &mut buf), &buf[..30]), (Ok(30), &sent[70..]));
    assert_eq!(set.read(100, &mut buf), Ok(0));
    assert_eq!(line.get(), 100);

    let mut cut = Arriving::new(100, &sent[..30], |_: &mut [u8]| Err(ReceiveError::Timeout));
    assert_eq!(cut.read(30, &mut buf), Err(IoErr::Io));
}
