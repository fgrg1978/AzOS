// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::cell::Cell;
use core::sync::atomic::AtomicBool;

use super::receive::{receive_header, HeaderError, RecvClaim};

#[test]
fn receiver_claim_rejects_until_drop() {
    let busy = AtomicBool::new(false);
    let claim = RecvClaim::take(&busy).unwrap();
    assert!(RecvClaim::take(&busy).is_none());
    drop(claim);
    assert!(RecvClaim::take(&busy).is_some());
}

#[test]
fn incomplete_header_times_out() {
    let mut header = [0; 24];
    for send_prefix in [false, true] {
        let tick = Cell::new(10);
        let deadline = 13;
        let result = receive_header(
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
        assert_eq!(result, Err(HeaderError::Timeout));
        assert_eq!(tick.get(), deadline);
    }

    receive_header(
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
