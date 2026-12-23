// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `clock_now` on a vDSO page of another layout major: the clock words sit at offsets this reader does not know, so the monotonic clock is the call and no other clock is invented.

use super::libsys::{clock_now_checked, layout_served, on_page, ClockError, ClockId, ClockOffsets};
use azos_abi::version::Version;
use azos_abi::vdso::VDSO_LAYOUT;
use core::cell::Cell;

const OFFSETS: ClockOffsets = ClockOffsets { real: 1_000, tai: 1_037, boot: 7, ..ClockOffsets::ZERO };

/// The result on a page with `layout_word`, and how many times the page reader, the call and the offsets were read.
fn read(id: ClockId, layout_word: u32) -> (Result<u64, ClockError>, [u32; 3]) {
    let n = [Cell::new(0u32), Cell::new(0), Cell::new(0)];
    let r = clock_now_checked(
        id,
        layout_word,
        || {
            n[0].set(n[0].get() + 1);
            42
        },
        || {
            n[1].set(n[1].get() + 1);
            99
        },
        || {
            n[2].set(n[2].get() + 1);
            OFFSETS
        },
    );
    (r, [n[0].get(), n[1].get(), n[2].get()])
}

fn major(m: u16) -> u32 {
    Version::new(m, 0).to_word()
}

/// **Canary.** A page of major 2 read as major 1 returns the page's 42 and the REAL offset; the call is 99.
#[test]
fn foreign_major_reads_by_call() {
    assert_eq!(read(ClockId::MONO, major(2)), (Ok(99), [0, 1, 0]));
    for id in [ClockId::REAL, ClockId::TAI, ClockId::BOOT] {
        assert_eq!(read(id, major(2)), (Err(ClockError::Unsupported), [0, 0, 0]), "{id:?}");
    }
    assert!(!layout_served(major(2)));
    assert!(!layout_served(major(u16::MAX)));
}

#[test]
fn zero_page_reads_by_call() {
    assert_eq!(read(ClockId::MONO, 0), (Ok(99), [0, 1, 0]));
    assert_eq!(read(ClockId::REAL, 0).0, Err(ClockError::Unsupported));
}

/// The page this reader was built for, and any newer minor of it, are read from the page.
#[test]
fn own_major_reads_the_page() {
    for word in [VDSO_LAYOUT.to_word(), Version::new(VDSO_LAYOUT.major, VDSO_LAYOUT.minor + 5).to_word()] {
        assert_eq!(read(ClockId::MONO, word), (Ok(42), [1, 0, 0]));
        assert_eq!(read(ClockId::REAL, word), (Ok(42 + 1_000), [1, 0, 1]));
        assert_eq!(read(ClockId::BOOT, word), (Ok(42 + 7), [1, 0, 1]));
    }
}

/// **Canary.** Every fixed-word reader of the page (ticks, milliseconds, frequency, hwcap) goes through `on_page`: another major gets the fallback and the page word is never read.
#[test]
fn foreign_major_takes_the_fallback() {
    let page_reads = Cell::new(0u32);
    let read = |word: u32| {
        on_page(
            word,
            || {
                page_reads.set(page_reads.get() + 1);
                0xCAFE_u64
            },
            || 0,
        )
    };
    assert_eq!(read(major(2)), 0);
    assert_eq!(read(0), 0);
    assert_eq!(page_reads.get(), 0);
    assert_eq!(read(VDSO_LAYOUT.to_word()), 0xCAFE);
    assert_eq!(page_reads.get(), 1);
}
