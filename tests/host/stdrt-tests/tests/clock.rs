// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pins `page_clock_offsets`, shared by `clock_now` (`target_os = "azos"` only) and `vdso_clock_offsets`: the magic check and the seqlock read are one function.

use azos_abi::time::{clock_now_with, ClockId, ClockOffsets, ClockRateWords, ClockWords};
use azos_stdrt::pure::{page_clock_offsets, VDSO_MAGIC};

const OFFSETS: ClockOffsets = ClockOffsets { real: 1_700_000_000_000_000_000, tai: 1_700_000_037_000_000_000, boot: 5, ..ClockOffsets::ZERO };

fn published() -> (ClockWords, ClockRateWords) {
    let (words, rate) = (ClockWords::new(), ClockRateWords::new());
    rate.update(&words, |_| OFFSETS);
    (words, rate)
}

/// **Canary:** a reader that returned `ZERO` always fails this.
#[test]
fn a_page_with_the_magic_publishes_its_offsets() {
    let (words, rate) = published();
    assert_eq!(page_clock_offsets(VDSO_MAGIC, &words, &rate), OFFSETS);
}

/// Without the magic every clock reads monotonic. **Canary:** dropping the magic check fails this (the words are non-zero).
#[test]
fn a_page_without_the_magic_reads_as_zero() {
    let (words, rate) = published();
    for bad in [0, VDSO_MAGIC ^ 1, u32::MAX] {
        assert_eq!(page_clock_offsets(bad, &words, &rate), ClockOffsets::ZERO, "magic {bad:#x}");
    }
}

#[test]
fn the_clocks_are_mono_plus_the_published_word() {
    let (words, rate) = published();
    let at = |id| clock_now_with(id, || 10, || page_clock_offsets(VDSO_MAGIC, &words, &rate)).unwrap();
    assert_eq!(at(ClockId::MONO), 10);
    assert_eq!(at(ClockId::REAL), 10 + OFFSETS.real);
    assert_eq!(at(ClockId::TAI), 10 + OFFSETS.tai);
    assert_eq!(at(ClockId::BOOT), 15);
}

/// **Canary.** The stdrt reader shares `clock_now_checked`: a page of major 2 reads `MONO` by the call and refuses the rest.
#[test]
fn foreign_major_reads_by_call() {
    use azos_abi::time::ClockError;
    use azos_abi::version::Version;
    use azos_stdrt::pure::clock_now_checked;
    let (words, rate) = published();
    let at = |id| clock_now_checked(id, Version::new(2, 0).to_word(), || 10, || 77, || page_clock_offsets(VDSO_MAGIC, &words, &rate));
    assert_eq!(at(ClockId::MONO), Ok(77));
    assert_eq!(at(ClockId::REAL), Err(ClockError::Unsupported));
}
