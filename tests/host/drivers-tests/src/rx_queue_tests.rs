// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two pushers and two readers on the console's input queue.

use crate::rx_queue::RxQueue;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

/// Every byte a pusher was told is in comes out once.
#[test]
fn rx_ends_lose_no_byte() {
    const ROUNDS: usize = 400;
    static RX: RxQueue<16> = RxQueue::new();
    let pushed = AtomicBool::new(false);
    let mut seen = [0usize; 256];
    thread::scope(|s| {
        let readers = [(); 2].map(|()| {
            s.spawn(|| {
                let mut seen = [0usize; 256];
                loop {
                    let last = pushed.load(Ordering::Acquire);
                    match RX.pop() {
                        Some(c) => seen[c as usize] += 1,
                        None if last && RX.len() == 0 => return seen,
                        None => thread::yield_now(),
                    }
                }
            })
        });
        let pushers = [0u8, 128].map(|first| {
            s.spawn(move || {
                for c in (0..ROUNDS).flat_map(|_| first..=first + 127) {
                    while !RX.push(c) {
                        thread::yield_now();
                    }
                }
            })
        });
        let pushers = pushers.map(|p| p.join().is_ok());
        pushed.store(true, Ordering::Release);
        for r in readers {
            for (all, one) in seen.iter_mut().zip(r.join().unwrap()) {
                *all += one;
            }
        }
        assert_eq!(pushers, [true; 2]);
    });
    assert_eq!(seen, [ROUNDS; 256]);
}
