// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `image_aux` on a program header whose `p_vaddr` sits at the top of the
//! address space.

use azos_linux_abi::image_aux;

/// One 64-bit ELF header and one `PT_LOAD` (`p_offset` 0, so the headers at
/// file offset 64 are inside it) at `p_vaddr`.
fn elf_loaded_at(p_vaddr: u64) -> Vec<u8> {
    let mut e = vec![0u8; 4096];
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 2;
    e[5] = 1;
    e[24..32].copy_from_slice(&0x10100u64.to_le_bytes());
    e[32..40].copy_from_slice(&64u64.to_le_bytes());
    e[54..56].copy_from_slice(&56u16.to_le_bytes());
    e[56..58].copy_from_slice(&1u16.to_le_bytes());
    e[64..68].copy_from_slice(&1u32.to_le_bytes());
    e[80..88].copy_from_slice(&p_vaddr.to_le_bytes());
    e[96..104].copy_from_slice(&0x800u64.to_le_bytes());
    e
}

/// **A `p_vaddr` that cannot hold the headers' offset gives no `AT_PHDR`, and
/// no panic.** The headers sit 64 bytes into the segment, so a segment
/// at `u64::MAX - 8` would put them past the top: the sum is not computed
/// unchecked (overflow checks are on in the kernel, so it would abort).
/// A segment that fits still answers its address.
///
/// **Canary.** `image-aux-unchecked-canary`: the plain add panics.
#[test]
fn at_phdr_survives_a_p_vaddr_at_the_top_of_the_address_space() {
    assert_eq!(image_aux(&elf_loaded_at(u64::MAX - 8), 4096).unwrap().phdr, 0);
    assert_eq!(image_aux(&elf_loaded_at(0x10000), 4096).unwrap().phdr, 0x10040);
}
