// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux vDSO object: the shape the kernel seals, and the auxiliary vector that names it.

use azos_linux_abi::vdso::{object_pages, LINUX_VDSO_BASE, MAX_PAGES};
use azos_linux_abi::{at, layout_initial_stack, ImageAux};

const PAGE: usize = 4096;
const RISCV: u16 = 0xf3;

/// What `userspace/services/lxvdso` links: one read-execute `PT_LOAD` at address 0 holding the headers, and a `PT_DYNAMIC`.
fn object(len: usize) -> Vec<u8> {
    let mut e = vec![0u8; len];
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 2;
    e[5] = 1;
    e[16..18].copy_from_slice(&3u16.to_le_bytes());
    e[18..20].copy_from_slice(&RISCV.to_le_bytes());
    e[32..40].copy_from_slice(&64u64.to_le_bytes());
    e[54..56].copy_from_slice(&56u16.to_le_bytes());
    e[56..58].copy_from_slice(&2u16.to_le_bytes());
    let load = 64;
    e[load..load + 4].copy_from_slice(&1u32.to_le_bytes());
    e[load + 4..load + 8].copy_from_slice(&5u32.to_le_bytes());
    e[load + 32..load + 40].copy_from_slice(&(len as u64).to_le_bytes());
    e[load + 40..load + 48].copy_from_slice(&(len as u64).to_le_bytes());
    let dynamic = 64 + 56;
    e[dynamic..dynamic + 4].copy_from_slice(&2u32.to_le_bytes());
    e[dynamic + 4..dynamic + 8].copy_from_slice(&4u32.to_le_bytes());
    e
}

fn set32(e: &mut [u8], at: usize, v: u32) {
    e[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn built_object_is_accepted() {
    assert_eq!(object_pages(&object(3584), RISCV, PAGE), Some(1));
    assert_eq!(object_pages(&object(PAGE + 1), RISCV, PAGE), Some(2));
    assert_eq!(object_pages(&object(MAX_PAGES * PAGE), RISCV, PAGE), Some(MAX_PAGES));
}

/// **A segment the C library would map writable, or an object of another ISA, is not sealed.** The kernel maps what it seals
/// read-execute in every Linux process, so a writable or foreign object must never reach that point.
///
/// **Mutation.** Dropping the `PF_R | PF_X` flag test accepts the writable and the W+X object; dropping the machine test accepts the foreign one.
#[test]
fn writable_or_foreign_is_refused() {
    let mut w = object(3584);
    set32(&mut w, 64 + 4, 7);
    assert_eq!(object_pages(&w, RISCV, PAGE), None, "R+W+X");
    set32(&mut w, 64 + 4, 6);
    assert_eq!(object_pages(&w, RISCV, PAGE), None, "R+W");
    let mut data = object(3584);
    set32(&mut data, 64 + 56 + 4, 6);
    set32(&mut data, 64 + 56, 0x6474_e551);
    assert_eq!(object_pages(&data, RISCV, PAGE), None, "a second segment that is not PT_DYNAMIC leaves PT_DYNAMIC out");
    assert_eq!(object_pages(&object(3584), RISCV ^ 1, PAGE), None, "another ISA");
}

#[test]
fn unmappable_shape_is_refused() {
    let base = object(3584);
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut e = base.clone();
    e[16] = 2;
    cases.push(("ET_EXEC", e));
    let mut e = base.clone();
    e[4] = 1;
    cases.push(("32-bit", e));
    let mut e = base.clone();
    e[64 + 16] = 1;
    cases.push(("PT_LOAD not at address 0", e));
    let mut e = base.clone();
    e[64 + 8] = 8;
    cases.push(("PT_LOAD not from offset 0", e));
    let mut e = base.clone();
    e[64 + 40..64 + 48].copy_from_slice(&(3585u64).to_le_bytes());
    cases.push(("segment past the file", e));
    let mut e = base.clone();
    set32(&mut e, 64 + 56, 1);
    cases.push(("two PT_LOAD and no PT_DYNAMIC", e));
    let mut e = base.clone();
    set32(&mut e, 64 + 56, 0);
    cases.push(("no PT_DYNAMIC", e));
    cases.push(("truncated", base[..40].to_vec()));
    cases.push(("more pages than the slot keeps", object((MAX_PAGES + 1) * PAGE)));
    for (what, img) in cases {
        assert_eq!(object_pages(&img, RISCV, PAGE), None, "{what}");
    }
    assert_eq!(object_pages(&base, RISCV, 0), None, "no page size");
}

fn auxv(sysinfo_ehdr: u64) -> std::collections::HashMap<u64, u64> {
    let (base, mut buf) = (0x7fff_0000u64, [0u8; 1024]);
    let aux = ImageAux { phdr: 0x10040, phent: 56, phnum: 4, entry: 0x10100, pagesz: 4096, sysinfo_ehdr };
    let sp = layout_initial_stack(&mut buf, base, b"p\0", 1, b"", 0, &[7; 16], &aux).unwrap();
    let word = |p: usize| u64::from_le_bytes(buf[p..p + 8].try_into().unwrap());
    let mut p = (sp - base) as usize + 8 + 16 + 8;
    let mut seen = std::collections::HashMap::new();
    while word(p) != at::NULL {
        seen.insert(word(p), word(p + 8));
        p += 16;
    }
    seen
}

/// **The vector names the vDSO when the kernel mapped one, and not otherwise.** The tag points where the kernel maps the
/// object, which the object's first bytes confirm on a page of the object's own pages.
///
/// **Mutation.** Dropping the `AT_SYSINFO_EHDR` push of `layout_initial_stack` leaves the first assertion red; pushing it
/// when the address is 0 leaves the second red.
#[test]
fn auxv_names_mapped_vdso_only() {
    let seen = auxv(LINUX_VDSO_BASE as u64);
    assert_eq!(seen[&at::SYSINFO_EHDR], LINUX_VDSO_BASE as u64);
    let obj = object(3584);
    let mapped = |va: u64| (va as usize - LINUX_VDSO_BASE < obj.len()).then(|| &obj[va as usize - LINUX_VDSO_BASE..]);
    assert_eq!(&mapped(seen[&at::SYSINFO_EHDR]).unwrap()[..4], b"\x7fELF");
    assert!(!auxv(0).contains_key(&at::SYSINFO_EHDR));
    assert_eq!(at::SYSINFO_EHDR, 33);
}

#[test]
fn object_clear_of_runtime_mmap() {
    assert_eq!(LINUX_VDSO_BASE, azos_abi::foreign::RUNTIME_LIMIT);
    assert_eq!(LINUX_VDSO_BASE % PAGE, 0);
    assert!(LINUX_VDSO_BASE > azos_abi::vdso::VDSO_USER_BASE);
}
