// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A system image is published whole or it leaves nothing behind.

use crate::handlers::harness::serial;
use crate::sysimage::{admit, loaded, SysImageFileRefusal};
use azos_image::elf_bounds::{EM_RISCV, PT_LOAD, PT_SYSIMAGE_RELR};

const PAGE: usize = azos_arch::PAGE_SIZE;
const BASE: usize = 0x30_0000;
/// More than the test's memory holds.
const TOO_MANY: usize = 17 * 1024;

/// What `sysimage.rs` asks the loader.
pub(crate) mod process {
    pub(crate) const EXPECTED_MACHINE: u16 = super::EM_RISCV;
    pub(crate) fn seg_limits() -> azos_image::elf_bounds::SegLimits {
        azos_image::elf_bounds::SegLimits { guard_limit: 0x1_0000, low_max: 1 << 30, page_size: super::PAGE }
    }
}

/// Every image stays where it was linked.
pub(crate) mod aslr_draw {
    #[derive(Clone, Copy)]
    pub(crate) struct Linked;
    impl Linked {
        pub(crate) fn address(self, linked: usize, _require: bool) -> Option<usize> {
            Some(linked)
        }
    }
    pub(crate) fn draw_image_place(_which: usize, _file: &azos_image::elf_bounds::SysImageFile) -> Linked {
        Linked
    }
    pub(crate) fn record_image_place(_which: usize, _drawn: Linked, _at: Option<usize>) {}
}

/// An image file of one read-only page and `text` pages of code, with no address to move.
fn file(text: usize) -> Vec<u8> {
    let len = (1 + text) * PAGE;
    let mut b = vec![0u8; PAGE + len];
    b[..6].copy_from_slice(b"\x7fELF\x02\x01");
    b[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&3u16.to_le_bytes());
    let headers = [
        (PT_LOAD, 4u32, PAGE, BASE, PAGE, PAGE),
        (PT_LOAD, 5, 2 * PAGE, BASE + PAGE, text * PAGE, text * PAGE),
        (PT_SYSIMAGE_RELR, 4, PAGE + len, BASE, 0, len + PAGE),
    ];
    for (ph, (kind, flags, offset, at, filesz, memsz)) in b[64..].chunks_exact_mut(56).zip(headers) {
        ph[..4].copy_from_slice(&kind.to_le_bytes());
        ph[4..8].copy_from_slice(&flags.to_le_bytes());
        for (word, v) in [(8, offset), (16, at), (32, filesz), (40, memsz)] {
            ph[word..word + 8].copy_from_slice(&(v as u64).to_le_bytes());
        }
    }
    b
}

/// **An image whose code gets no memory keeps none for its read-only part, and is not served.** Its place stays free for one that
/// fits, which keeps exactly its own pages.
///
/// Mutant `sysimage-parts-kept-apart`.
#[test]
fn short_image_keeps_nothing() {
    let _g = serial();
    let digest = [7; 32];
    let before = azos_mm::shim_pages_in_use();
    let oom = SysImageFileRefusal::NoMemory;
    assert!(matches!(crate::sysimage::file_buffer(TOO_MANY * PAGE), Err(e) if e == oom));
    assert_eq!((oom as u64, oom.to_string()), (7, "not enough memory to load the image".to_owned()));
    assert_eq!(admit(0, &file(TOO_MANY), &digest, Some(digest)), Err(oom));
    assert_eq!(azos_mm::shim_pages_in_use(), before, "the read-only part stayed");
    assert!(loaded().iter().all(Option::is_none), "half an image is served");
    assert_eq!(admit(0, &file(2), &digest, Some(digest)), Ok((3 * PAGE, BASE)));
    assert_eq!(azos_mm::shim_pages_in_use(), before + 3);
    assert_eq!(loaded()[0].map(|placed| placed.image.digest), Some(digest));
}
