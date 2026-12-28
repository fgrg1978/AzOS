// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Header bounds, program-header address, and initial stack for every static
//! ELF the kernel starts, native or Linux. Pure, so a kernel with no
//! personality still links it and the host suites can check it.
//!
//! A native image is `ET_DYN` or `ET_EXEC`, and no image, native or foreign, has `PT_INTERP`.
//! `ET_DYN` carries only its machine's `R_*_RELATIVE` (RISC-V 3, AArch64
//! 1027, x86_64 8), as an `Elf64_Rela` or a `DT_RELR` entry, each on a word of a writable segment. The loader may
//! place it in either native image band ([`elf_bounds::aslr_steps_above`]) and relocates it
//! itself ([`elf_bounds::apply_relocs`]). An image that names a system image is moved in two blocks: its own, and the one
//! that goes with the system image ([`elf_bounds::Slide`]).
//! `ET_EXEC` loads where it was linked, is never relocated, and
//! cannot use a system image. Anything else is refused
//! ([`elf_bounds::check_native_layout`], [`elf_bounds::check_relocs`]).
//!
//! A foreign `ET_DYN` (a static PIE, linked from address 0) is loaded at the
//! fixed base the Linux personality names, every address of the image shifted
//! by it ([`elf_bounds::load_slide`]); the program relocates itself.
#![no_std]
#![forbid(unsafe_code)]

pub mod elf_bounds;

/// Auxiliary-vector keys placed on the initial stack.
pub mod at {
    pub const NULL: u64 = 0;
    pub const PHDR: u64 = 3;
    pub const PHENT: u64 = 4;
    pub const PHNUM: u64 = 5;
    pub const PAGESZ: u64 = 6;
    pub const BASE: u64 = 7;
    pub const FLAGS: u64 = 8;
    pub const ENTRY: u64 = 9;
    pub const UID: u64 = 11;
    pub const EUID: u64 = 12;
    pub const GID: u64 = 13;
    pub const EGID: u64 = 14;
    pub const HWCAP: u64 = 16;
    pub const CLKTCK: u64 = 17;
    pub const SECURE: u64 = 23;
    pub const RANDOM: u64 = 25;
    pub const EXECFN: u64 = 31;
    pub const SYSINFO_EHDR: u64 = 33;
}

/// Values the auxiliary vector reports for this image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageAux {
    /// User address of the program headers, or 0 if no `PT_LOAD` covers them.
    /// `AT_PHDR` is then left out, instead of naming unmapped memory.
    pub phdr: u64,
    pub phent: u64,
    pub phnum: u64,
    pub entry: u64,
    pub pagesz: u64,
    /// User address of the vDSO's ELF header (`AT_SYSINFO_EHDR`); 0 when the process has none.
    pub sysinfo_ehdr: u64,
}

/// Where `elf`'s program headers land: the address in the first `PT_LOAD`
/// whose file range holds them, or 0 if none does. Also `e_phentsize`,
/// `e_phnum`, and `e_entry`. `None` when the header is malformed.
pub fn image_aux(elf: &[u8], pagesz: u64) -> Option<ImageAux> {
    image_aux_at(elf, pagesz, 0)
}

/// [`image_aux`] for an image loaded `bias` bytes above where it is linked
/// ([`elf_bounds::load_slide`]): the program headers and the entry shift by it.
pub fn image_aux_at(elf: &[u8], pagesz: u64, bias: u64) -> Option<ImageAux> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return None;
    }
    let r16 = |at: usize| u16::from_le_bytes([elf[at], elf[at + 1]]) as u64;
    let r32 = |at: usize| u32::from_le_bytes([elf[at], elf[at + 1], elf[at + 2], elf[at + 3]]) as u64;
    let r64 = |at: usize| r32(at) | (r32(at + 4) << 32);
    let entry = r64(24).checked_add(bias)?;
    let phoff = r64(32);
    let phent = r16(54);
    let phnum = r16(56);
    if phent < 56 || phnum == 0 {
        return None;
    }
    let table_end = phoff.checked_add(phent.checked_mul(phnum)?)?;
    if table_end > elf.len() as u64 {
        return None;
    }
    let mut from_load = 0u64;
    for i in 0..phnum {
        let at = (phoff + i * phent) as usize;
        let p_type = r32(at);
        let p_offset = r64(at + 8);
        let p_vaddr = r64(at + 16);
        let p_filesz = r64(at + 32);
        const PT_LOAD: u64 = 1;
        if p_type == PT_LOAD
            && from_load == 0
            && p_offset <= phoff
            && table_end <= p_offset.saturating_add(p_filesz)
        {
            // `p_vaddr` cannot hold the header offset, so report 0, as when
            // no segment covers the headers.
            from_load = if cfg!(feature = "image-aux-unchecked-canary") {
                p_vaddr + (phoff - p_offset) + bias
            } else {
                p_vaddr.checked_add(phoff - p_offset).and_then(|v| v.checked_add(bias)).unwrap_or(0)
            };
        }
    }
    // From the covering `PT_LOAD`. A lone `PT_PHDR` would name unmapped
    // memory, and when a load does cover the headers the two addresses match.
    Some(ImageAux { phdr: from_load, phent, phnum, entry, pagesz, sysinfo_ehdr: 0 })
}

/// Space for both string vectors, their terminators, the largest auxv,
/// AT_RANDOM and the two downward 16-byte alignments.
pub fn initial_stack_size(argc: usize, envc: usize, strings: usize) -> Option<usize> {
    let count = argc.checked_add(envc)?;
    let ptrs = if cfg!(feature = "spawn-argc-unchecked-canary") {
        count.wrapping_mul(8)
    } else {
        count.checked_mul(8)?
    };
    strings.checked_add(ptrs)?.checked_add((3 + 2 * 18) * 8 + 16 + 30)
}

/// System V initial stack for a static `_start`, written into `out` at user
/// addresses `[base, base + out.len())`. The stack grows down from the top.
/// Native and Linux images share this layout.
///
/// From the top: argv strings, environment strings, 16 random bytes
/// (`AT_RANDOM`), then a 16-byte-aligned `argc`, the argv pointers, a NULL,
/// the envp pointers, a NULL, and the auxiliary vector ending in `AT_NULL`.
/// Returns the address of `argc`. `None` if it does not fit, a blob is not
/// `argc` or `envc` NUL-terminated strings, or `base` is not 16-byte aligned.
#[allow(clippy::too_many_arguments, reason = "one parameter per input of the initial stack")]
pub fn layout_initial_stack(
    out: &mut [u8],
    base: u64,
    argv: &[u8],
    argc: usize,
    env: &[u8],
    envc: usize,
    random: &[u8; 16],
    aux: &ImageAux,
) -> Option<u64> {
    base.checked_add(out.len() as u64)?;
    if base % 16 != 0 {
        return None;
    }
    let count = |blob: &[u8]| -> Option<usize> {
        if blob.is_empty() {
            return Some(0);
        }
        if *blob.last()? != 0 {
            return None;
        }
        Some(blob.iter().filter(|&&b| b == 0).count())
    };
    if count(argv)? != argc || count(env)? != envc {
        return None;
    }
    let top = out.len();
    let argv_at = top.checked_sub(argv.len().checked_add(env.len())?)?;
    let env_at = argv_at + argv.len();
    let random_at = (argv_at.checked_sub(16)?) & !15;
    // argc, argv, NULL, envp, NULL, then two words per auxv pair.
    let mut auxv: [(u64, u64); 18] = [(0, 0); 18];
    let mut na = 0usize;
    let mut push = |k: u64, v: u64| {
        auxv[na] = (k, v);
        na += 1;
    };
    if aux.sysinfo_ehdr != 0 {
        push(at::SYSINFO_EHDR, aux.sysinfo_ehdr);
    }
    if aux.phdr != 0 {
        push(at::PHDR, aux.phdr);
    }
    push(at::PHENT, aux.phent);
    push(at::PHNUM, aux.phnum);
    push(at::PAGESZ, aux.pagesz);
    push(at::BASE, 0);
    push(at::FLAGS, 0);
    push(at::ENTRY, aux.entry);
    push(at::UID, 0);
    push(at::EUID, 0);
    push(at::GID, 0);
    push(at::EGID, 0);
    push(at::HWCAP, 0);
    push(at::CLKTCK, 100);
    push(at::SECURE, 0);
    push(at::RANDOM, base + random_at as u64);
    if argc > 0 {
        push(at::EXECFN, base + argv_at as u64);
    }
    push(at::NULL, 0);
    let words = argc.checked_add(envc)?.checked_add(3 + 2 * na)?;
    let block = words.checked_mul(8)?;
    let sp_at = (random_at.checked_sub(block)?) & !15;

    out.fill(0);
    out[argv_at..argv_at + argv.len()].copy_from_slice(argv);
    out[env_at..env_at + env.len()].copy_from_slice(env);
    out[random_at..random_at + 16].copy_from_slice(random);
    let mut w = sp_at;
    let mut put = |out: &mut [u8], v: u64| {
        out[w..w + 8].copy_from_slice(&v.to_le_bytes());
        w += 8;
    };
    put(out, argc as u64);
    let mut s = argv_at;
    for _ in 0..argc {
        put(out, base + s as u64);
        s += out[s..].iter().position(|&b| b == 0)? + 1;
    }
    put(out, 0);
    let mut s = env_at;
    for _ in 0..envc {
        put(out, base + s as u64);
        s += out[s..].iter().position(|&b| b == 0)? + 1;
    }
    put(out, 0);
    for &(k, v) in &auxv[..na] {
        put(out, k);
        put(out, v);
    }
    Some(base + sp_at as u64)
}
