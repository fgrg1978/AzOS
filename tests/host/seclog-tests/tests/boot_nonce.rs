// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_seclog::chain::{boot_anchor, boot_nonce, genesis, Sealer};
use azos_seclog::{Anchor, Backend, Reason};

mod kernel {
    use std::cell::Cell;

    thread_local! {
        static NOW: Cell<u64> = const { Cell::new(0) };
        static DRAW: Cell<[u8; 16]> = const { Cell::new([0; 16]) };
        static WIPED: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn at(ticks: u64, draw: [u8; 16]) {
        NOW.with(|n| n.set(ticks));
        DRAW.with(|d| d.set(draw));
        WIPED.with(|w| w.set(0));
    }

    pub(crate) fn wiped() -> usize {
        WIPED.with(Cell::get)
    }

    mod azos_time {
        pub(crate) fn now() -> u64 {
            super::NOW.with(std::cell::Cell::get)
        }
    }

    mod azos_crypto {
        pub(crate) mod rng {
            pub(crate) fn fill_any(b: &mut [u8]) {
                b.copy_from_slice(&super::super::DRAW.with(std::cell::Cell::get)[..b.len()]);
            }
        }
        pub(crate) mod ct {
            pub(crate) fn secure_zero(b: &mut [u8]) {
                b.fill(0);
                super::super::WIPED.with(|w| w.set(b.len()));
            }
        }
    }

    include!("../../../../kernel/src/boot/seclog/start.rs");
}

#[test]
fn kernel_publishes_sealer_nonce() {
    let draw = [0x3c; 16];
    let begin = |ticks| {
        kernel::at(ticks, draw);
        kernel::begin(Backend::Forward, 0, Reason::NoTpm, 0, [0; 32])
    };
    let (first, sealer) = begin(40_000_000);
    let published = Anchor::decode(&first.encode()).unwrap().nonce;
    assert_eq!(published, boot_nonce(&draw, 40_000_000));
    assert_eq!(sealer.nonce(), published);
    assert_eq!(sealer.head(), genesis(&[0; 32], published));
    assert_eq!(kernel::wiped(), draw.len());
    let (later, _) = begin(40_000_321);
    assert_ne!(later.nonce, published, "the clock alone moves the nonce");
    kernel::at(40_000_000, [0x3d; 16]);
    assert_ne!(kernel::begin(Backend::Forward, 0, Reason::NoTpm, 0, [0; 32]).0.nonce, published, "the draw alone moves it");
}

#[test]
fn clock_alone_changes_the_nonce() {
    let pool = [7u8; 16];
    assert_ne!(boot_nonce(&pool, 1_000), boot_nonce(&pool, 1_001));
}

#[test]
fn pool_alone_changes_the_nonce() {
    let mut other = [7u8; 16];
    other[15] ^= 1;
    assert_ne!(boot_nonce(&[7u8; 16], 5), boot_nonce(&other, 5));
}

#[test]
fn nonce_is_not_pool_draw() {
    let pool = [0x11u8; 16];
    let raw = u64::from_le_bytes([0x11; 8]);
    assert_ne!(boot_nonce(&pool, 0), raw);
}

#[test]
fn repeated_pool_boots_distinct_heads() {
    let pool = [0u8; 16];
    let first = Sealer::new(Backend::Forward, [0; 32], boot_nonce(&pool, 40_000_000));
    let second = Sealer::new(Backend::Forward, [0; 32], boot_nonce(&pool, 40_000_321));
    assert_ne!(first.head(), second.head());
    assert_eq!(first.head(), genesis(&[0; 32], first.nonce()));
}

#[test]
fn nonce_known_answer() {
    assert_eq!(boot_nonce(&[1; 16], 2), 0xa5e2_a284_7506_5ea0);
}

#[test]
fn published_anchor_follows_the_clock() {
    let pool = [0u8; 16];
    let at = |ticks| boot_anchor(Backend::Forward, 0, Reason::NoTpm, 0, [0; 32], &pool, ticks);
    let (first, second) = (at(40_000_000), at(40_000_321));
    assert_ne!(first.nonce, second.nonce);
    assert_eq!(Anchor::decode(&first.encode()).unwrap().nonce, first.nonce);
    assert_eq!(first.nonce, boot_nonce(&pool, 40_000_000));
    assert_ne!(
        Sealer::new(Backend::Forward, [0; 32], first.nonce).head(),
        Sealer::new(Backend::Forward, [0; 32], second.nonce).head()
    );
}

#[test]
fn fixed_draw_moving_clock_distinct() {
    let pool = [0u8; 16];
    let nonces: Vec<u64> = (0..64u64)
        .map(|t| {
            let a = boot_anchor(Backend::Forward, 0, Reason::NoTpm, 0, [0; 32], &pool, 40_000_000 + t * 321);
            Anchor::decode(&a.encode()).unwrap().nonce
        })
        .collect();
    let mut sorted = nonces.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), nonces.len());
}
