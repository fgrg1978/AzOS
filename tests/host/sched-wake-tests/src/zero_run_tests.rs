// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pages of an image the loader leaves to be taken at their first touch (`elf_bounds::zero_run`), for the machine types
//! of the three ISAs. Mutants `zero-run-takes-mixed-page`, `zero-run-over-neighbour`, `zero-run-of-text`.

use super::elf_bounds::{parse_header, zero_run, EM_AARCH64, EM_RISCV, EM_X86_64, PT_GNU_RELRO, PT_LOAD};
use super::elf_walk::{image, params, Ph};

const RX: u32 = 5;
const RW: u32 = 6;
const DATA: u64 = 0x30_0000;
const TEXT: Ph = (PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x100);

fn run(phs: &[Ph]) -> (usize, usize) {
    let of = |m: u16| {
        let b = image(m, 0x20_0000, phs, 0x4000);
        zero_run(&b, b.len(), parse_header(&b, m).expect("the header parses"), params(m, false))
    };
    let (rv, arm, x86) = (of(EM_RISCV), of(EM_AARCH64), of(EM_X86_64));
    assert!(rv == arm && arm == x86, "the machine changes nothing");
    rv
}

fn data(filesz: u64, memsz: u64) -> Ph {
    (PT_LOAD, RW, 0x2000, DATA, filesz, memsz)
}

/// A page with one file byte is the loader's.
#[test]
fn mixed_page_is_taken() {
    assert_eq!(run(&[TEXT, data(0x1001, 0x10_0000)]), (0x30_2000, 0x40_0000));
    assert_eq!(run(&[TEXT, data(0x1000, 0x10_0000)]), (0x30_1000, 0x40_0000));
    assert_eq!(run(&[TEXT, data(0, 0x10_0000)]), (0x30_0000, 0x40_0000));
}

#[test]
fn filled_image_has_none() {
    for d in [data(0x1000, 0x1000), data(0x1001, 0x1fff), data(1, 1)] {
        let (lo, hi) = run(&[TEXT, d]);
        assert!(lo >= hi, "{lo:#x}..{hi:#x}");
    }
}

/// Code and read-only data stay with the loader, whatever their zeroed tail.
#[test]
fn only_writable_pages_wait() {
    assert_eq!(run(&[(PT_LOAD, RX, 0x1000, 0x20_0000, 0x100, 0x8000)]), (0, 0));
    assert_eq!(run(&[TEXT, (PT_LOAD, 4, 0x2000, DATA, 0x100, 0x8000)]), (0, 0));
}

/// The page where the next segment starts holds its bytes.
#[test]
fn neighbour_page_is_taken() {
    let next = (PT_LOAD, RW, 0x3800, DATA + 0x8800, 0x100, 0x100);
    assert_eq!(run(&[TEXT, data(0x100, 0x8800), next]), (0x30_1000, 0x30_8000));
}

#[test]
fn longest_run_is_chosen() {
    let small = (PT_LOAD, RW, 0x2000, DATA, 0x100, 0x3000);
    let big = (PT_LOAD, RW, 0x3000, DATA + 0x1_0000, 0x100, 0x9000);
    assert_eq!(run(&[TEXT, small, big]), (0x31_1000, 0x31_9000));
    assert_eq!(run(&[TEXT, big, (PT_LOAD, RW, 0x2000, DATA + 0x4_0000, 0x100, 0x3000)]), (0x31_1000, 0x31_9000));
}

/// What the loader seals is there to be sealed.
#[test]
fn sealed_pages_are_taken() {
    let relro = (PT_GNU_RELRO, 4, 0x2000, DATA, 0x4000, 0x4000);
    assert_eq!(run(&[TEXT, data(0x100, 0x1_0000), relro]), (0x30_4000, 0x31_0000));
    assert_eq!(run(&[TEXT, data(0x100, 0x4000), relro]).1.saturating_sub(0x30_4000), 0);
}
