// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Flattened Device Tree (FDT) parser for bare-metal RISC-V.
//!
//! No alloc, no heap, no external dependencies.  Parses the DTB blob
//! that firmware (OpenSBI / U-Boot) passes in `a1` at kernel entry and
//! returns a [`DtbInfo`] with the fields the kernel needs to
//! self-configure at boot.
//!
//! All multi-byte integers in FDT are **big-endian**.

// `cfg_attr` rather than a bare `#![no_std]` because this file is pulled whole
// into `tests/host/regression-tests` with `#[path]`, to exercise the real parser
// rather than a copy. An inner attribute is only legal at a crate root, so as a
// module it warned on every host build -- and warnings in host suites were not
// gated, so it warned for as long as it has existed.
//
// The guarantee is not weakened: this crate is only ever built for
// `target_os = "none"` or `"azos"`, where the attribute applies, and there it would fail to
// compile at all if anything reached for `std`.
#![cfg_attr(any(target_os = "none", target_os = "azos"), no_std)]

// ---------------------------------------------------------------
// FDT structure-block token constants
// ---------------------------------------------------------------
const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// Size of the FDT header in bytes (Devicetree Specification v0.4 §5.2).
/// Any blob claiming a `totalsize` below this cannot even contain its own
/// header, so it is rejected outright.
const FDT_HEADER_SIZE: usize = 40;

/// Hard upper bound on the blob size we are willing to walk.
///
/// WHY THIS EXISTS — do not remove as "redundant":
/// `totalsize` is an attacker/firmware-controlled u32 read from the very
/// first bytes of the blob, and it is the *only* bound `walk()` has. With
/// it unclamped, a blob claiming `totalsize = 0xFFFF_FFFF` licenses the
/// walker to march ~4 GiB past the end of physical RAM. That happens at
/// `kernel/src/main.rs` before the trap handler is useful, and with
/// `panic = "abort"` a load access fault there is a full board reset with
/// no diagnostics.
///
/// 4 MiB is deliberately generous: real DTBs are ~10-100 KiB (QEMU virt
/// with 8 harts is under 8 KiB), and even the largest server-class device
/// trees stay well under 1 MiB. Anything above this is malformed, not big.
///
/// Consequence of tripping this bound: `dtb_parse` returns `None` and the
/// kernel falls back to its hardcoded memory map / CPU count. That is a
/// degraded boot, never a fatal one — which is exactly why the bound is
/// safe to enforce strictly.
const MAX_DTB_SIZE: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------
// Public types
// ---------------------------------------------------------------

/// Every ISA fact of [`DtbInfo`], its field and how a CPU node declares it.
macro_rules! cpu_isa_facts {
    ($m:ident) => {
        $m! {
            isa_sstc: |p, l| isa_prop_has_sstc(p, l),
            isa_zicboz: |p, l| isa_prop_has_zicboz(p, l),
            isa_zicbom: |p, l| isa_prop_has_token(p, l, b"zicbom"),
            isa_zbb: |p, l| isa_prop_has_token(p, l, b"zbb"),
            isa_zbc: |p, l| isa_prop_has_token(p, l, b"zbc"),
            isa_zknh: |p, l| isa_prop_has_token(p, l, b"zknh"),
            isa_v: |p, l| isa_prop_has_letter(p, l, b'v'),
            isa_zba: |p, l| isa_prop_has_token(p, l, b"zba"),
            isa_zbs: |p, l| isa_prop_has_token(p, l, b"zbs"),
            isa_svpbmt: |p, l| isa_prop_has_token(p, l, b"svpbmt"),
            isa_svnapot: |p, l| isa_prop_has_token(p, l, b"svnapot"),
            isa_svadu: |p, l| isa_prop_has_token(p, l, b"svadu"),
            isa_zawrs: |p, l| isa_prop_has_token(p, l, b"zawrs"),
            isa_zacas: |p, l| isa_prop_has_token(p, l, b"zacas"),
            isa_zihintpause: |p, l| isa_prop_has_token(p, l, b"zihintpause"),
            isa_zkr: |p, l| isa_prop_has_token(p, l, b"zkr"),
            isa_f: |p, l| isa_prop_has_letter(p, l, b'f'),
            isa_d: |p, l| isa_prop_has_letter(p, l, b'd'),
            isa_h: |p, l| isa_prop_has_letter(p, l, b'h'),
            isa_ssqosid: |p, l| isa_prop_has_token(p, l, b"ssqosid"),
            isa_sscofpmf: |p, l| isa_prop_has_token(p, l, b"sscofpmf"),
            isa_zicfiss: |p, l| isa_prop_has_token(p, l, b"zicfiss"),
            isa_zicfilp: |p, l| isa_prop_has_token(p, l, b"zicfilp"),
        }
    };
}

/// One bit per fact of [`cpu_isa_facts`], in its order.
fn isa_bits(prop: &[u8], list: bool) -> u32 {
    macro_rules! bits {
        ($($field:ident: |$p:ident, $l:ident| $test:expr,)*) => {{
            let (mut bits, mut n) = (0u32, 0u32);
            $(
                let ($p, $l) = (prop, list);
                if $test {
                    bits |= 1 << n;
                }
                n += 1;
            )*
            let _ = n;
            bits
        }};
    }
    cpu_isa_facts!(bits)
}

fn apply_isa(info: &mut DtbInfo, bits: u32) {
    macro_rules! apply {
        ($($field:ident: |$p:ident, $l:ident| $test:expr,)*) => {{
            let mut n = 0u32;
            $(
                info.$field = bits >> n & 1 != 0;
                n += 1;
            )*
            let _ = n;
        }};
    }
    cpu_isa_facts!(apply)
}

/// Information extracted from a parsed FDT blob.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct DtbInfo {
    /// Physical base address of main memory (from /memory reg).
    pub mem_base: usize,
    /// Size of main memory in bytes.
    pub mem_size: usize,
    /// Timer frequency in Hz (timebase-frequency).
    pub timer_freq: u64,
    /// Base address of the first UART / serial device.
    pub uart_base: usize,
    /// Base address of the PLIC: the `reg` of the first interrupt-controller
    /// node whose `compatible` names `riscv,plic0` or `sifive,plic-1.0.0`.
    /// 0 when there is none — as on `-machine virt,aia=aplic-imsic`, whose
    /// interrupt controllers are an APLIC pair and IMSIC groups (see
    /// [`Self::aplic_base`]).
    pub plic_base: usize,
    /// Number of cpu@N children under /cpus.
    pub num_cpus: usize,
    /// Compatible string from the root node (NUL-terminated, truncated).
    pub compatible: [u8; 64],
    /// `/cpus/cpu@0` declares the Sstc extension: its `riscv,isa` string has
    /// an `_sstc` segment, or its `riscv,isa-extensions` list has the entry
    /// `sstc`. Exact tokens only — `_sstcx` and `_ssstc` do not count.
    ///
    /// This says the hart implements `stimecmp`, not that the firmware let
    /// S-mode reach it (`menvcfg.STCE`); see `clint::timer_select`.
    pub isa_sstc: bool,
    /// `/cpus/cpu@0` declares the Zicboz extension (`cbo.zero`): same exact-
    /// token match as [`Self::isa_sstc`], against the `zicboz` token.
    ///
    /// This says the hart *implements* `cbo.zero`, not that it is safe to
    /// execute yet — that needs a trap-safe execution
    /// probe on top of this (`azos_arch::cache::zicboz_select`), the same
    /// two-step discipline `isa_sstc` already uses for `stimecmp`.
    pub isa_zicboz: bool,
    /// `riscv,cboz-block-size` from `/cpus/cpu@0`: the block size in bytes
    /// `cbo.zero` operates on. `0` means the property was absent or
    /// malformed (wrong cell count) — Zicboz block size is implementation-
    /// defined and must never be assumed (64 is the common case, not a
    /// guarantee); see the Linux `riscv,cboz-block-size` device-tree binding
    /// and QEMU's `hw/riscv/virt.c`, which both source it the same way.
    pub cboz_block_size: u32,
    /// `/cpus/cpu@0` declares the Zicbom extension (`cbo.clean`,
    /// `cbo.flush`): the same exact-token match as [`Self::isa_zicboz`], and
    /// likewise only the first of two steps (`azos_arch::cache::zicbom_select`
    /// probes it).
    pub isa_zicbom: bool,
    /// `riscv,cbom-block-size` from `/cpus/cpu@0`: the block size in bytes the
    /// cache-block management instructions operate on. `0`: absent or
    /// malformed, never to be guessed.
    pub cbom_block_size: u32,
    /// `/cpus/cpu@0` declares Zbb / Zbc / Zknh (exact tokens, as
    /// [`Self::isa_sstc`]) and V (a letter of the base segment of
    /// `riscv,isa`, or the entry `v` of `riscv,isa-extensions`): the inputs
    /// of the vDSO `hwcap` word.
    pub isa_zbb: bool,
    pub isa_zbc: bool,
    pub isa_zknh: bool,
    pub isa_v: bool,
    /// Zba, Zbs, Svpbmt (exact tokens) and F, D (letters, as `isa_v`):
    /// the inputs of the boot's `[ISA]` line and its baseline check
    /// (config/arch/Kconfig.isa-riscv64 RISCV64_LEVEL, RV_*).
    pub isa_zba: bool,
    pub isa_zbs: bool,
    pub isa_svpbmt: bool,
    /// Svnapot (exact token): 64 KiB NAPOT leaves (RV_SVNAPOT).
    pub isa_svnapot: bool,
    /// Svadu (exact token): the hart sets the A bit itself (RV_SVADU).
    pub isa_svadu: bool,
    /// Zawrs, Zacas (exact tokens): the spin-wait hint and the CAS of
    /// `SpinWait` (config/arch/Kconfig.isa-riscv64 RV_ZAWRS, RV_ZACAS).
    pub isa_zawrs: bool,
    pub isa_zacas: bool,
    /// Zihintpause: `SpinWait::cpu_relax`'s `pause` (RV_ZIHINTPAUSE).
    pub isa_zihintpause: bool,
    /// `/cpus/cpu@0` declares Zkr (the `seed` CSR): the `zkr` token. Says
    /// the hart implements it, not that M-mode let S-mode read it
    /// (`mseccfg.SSEED`); `azos_arch::seed::select` probes that.
    pub isa_zkr: bool,
    pub isa_f: bool,
    pub isa_d: bool,
    /// The H (hypervisor) letter of the base segment, as `isa_v`: the first
    /// of the two steps `azos_arch::ext::hv::probe` takes (config/arch/Kconfig.isa-riscv64 RV_H).
    pub isa_h: bool,
    /// Ssqosid (exact token): the `srmcfg` partition tag (RV_SSQOSID); the
    /// first of the two steps `azos_arch::ext::ssqosid::select` takes.
    pub isa_ssqosid: bool,
    /// Sscofpmf (exact token): counter overflow and its interrupt
    /// (RV_SSCOFPMF); the first of the two steps
    /// `azos_arch::pmu::sscofpmf_select` takes.
    pub isa_sscofpmf: bool,
    /// Zicfiss (shadow stack) and Zicfilp (landing pads), exact tokens
    /// (RV_ZICFISS, RV_ZICFILP): reported, not enabled.
    pub isa_zicfiss: bool,
    pub isa_zicfilp: bool,
    /// Base address of the S-domain APLIC, or 0 if
    /// none was found. `-machine virt,aia=aplic-imsic` has two
    /// `riscv,aplic` nodes: the M-domain root (has `riscv,children`,
    /// delegates to the child; firmware owns it) and the S-domain leaf
    /// (does not). This is the leaf. Telling them apart by that property
    /// needs no phandle table, which this parser does not keep.
    pub aplic_base: usize,
    /// `riscv,num-sources` from that same S-domain APLIC node.
    pub aplic_num_sources: u32,
    /// Base address of the S-level IMSIC group, or 0 if none was found.
    /// The same machine has two `riscv,imsics` nodes (M-level and
    /// S-level); this is the one whose own `interrupts-extended` names
    /// RISC-V cause 9 (Supervisor External) — the M-level one names 11.
    /// A single-node check, again with no phandle resolution.
    pub imsic_base: usize,
    /// `riscv,num-ids` from that same S-level IMSIC node.
    pub imsic_num_ids: u32,
    /// `riscv,guest-index-bits` from that node, 0 if absent (QEMU `virt`
    /// without guest interrupt files). It sets the per-hart file stride:
    /// `1 << (12 + guest_index_bits)`.
    pub imsic_guest_index_bits: u32,
}

impl DtbInfo {
    const fn zeroed() -> Self {
        Self {
            mem_base: 0,
            mem_size: 0,
            timer_freq: 0,
            uart_base: 0,
            plic_base: 0,
            num_cpus: 0,
            compatible: [0u8; 64],
            isa_sstc: false,
            isa_zicboz: false,
            cboz_block_size: 0,
            isa_zicbom: false,
            cbom_block_size: 0,
            isa_zbb: false,
            isa_zbc: false,
            isa_zknh: false,
            isa_v: false,
            isa_zba: false,
            isa_zbs: false,
            isa_zawrs: false,
            isa_zacas: false,
            isa_zihintpause: false,
            isa_zkr: false,
            isa_svpbmt: false,
            isa_svnapot: false,
            isa_svadu: false,
            isa_f: false,
            isa_d: false,
            isa_h: false,
            isa_ssqosid: false,
            isa_sscofpmf: false,
            isa_zicfiss: false,
            isa_zicfilp: false,
            aplic_base: 0,
            aplic_num_sources: 0,
            imsic_base: 0,
            imsic_num_ids: 0,
            imsic_guest_index_bits: 0,
        }
    }
}

/// Does `prop` — the bytes of an ISA property — name `token` as a whole
/// extension segment/entry?
///
/// `riscv,isa` (`isa_extensions == false`) is one string: a base such as
/// `rv64imafdc` followed by `_`-separated multi-letter extensions, so
/// `token` must be a whole segment after the first. `riscv,isa-extensions`
/// is a list of NUL-separated strings, one extension each, and `token` must
/// be a whole entry. A NUL ends a segment in both. Matching a prefix instead
/// would take `sstcx` for `sstc`, and a substring would take `ssstc`.
fn isa_prop_has_token(prop: &[u8], isa_extensions: bool, token: &[u8]) -> bool {
    let mut start = 0usize;
    let mut index = 0usize;
    for i in 0..=prop.len() {
        let at_end = i == prop.len();
        let sep = at_end || prop[i] == 0 || (!isa_extensions && prop[i] == b'_');
        if !sep {
            continue;
        }
        let segment = &prop[start..i];
        // In `riscv,isa` the first segment is the base ISA, never an extension.
        if (isa_extensions || index > 0) && segment == token {
            return true;
        }
        // A NUL ends the `riscv,isa` string: what follows is padding.
        if !at_end && prop[i] == 0 && !isa_extensions {
            return false;
        }
        start = i + 1;
        index += 1;
    }
    false
}

/// Does `prop` — the bytes of an ISA property — name the Sstc extension?
/// See [`isa_prop_has_token`] for the exact-token-match rules.
pub fn isa_prop_has_sstc(prop: &[u8], isa_extensions: bool) -> bool {
    isa_prop_has_token(prop, isa_extensions, b"sstc")
}

/// Does `prop` — the bytes of an ISA property — name the Zicboz extension?
/// See [`isa_prop_has_token`] for the exact-token-match rules.
pub fn isa_prop_has_zicboz(prop: &[u8], isa_extensions: bool) -> bool {
    isa_prop_has_token(prop, isa_extensions, b"zicboz")
}

/// Does `prop` name the single-letter extension `letter` (lower case)? In
/// `riscv,isa` single letters live in the base segment after `rv32`/`rv64`
/// (`rv64imafdcvh`: `v` yes, `h` yes); in `riscv,isa-extensions` the letter
/// is an entry of its own.
pub fn isa_prop_has_letter(prop: &[u8], isa_extensions: bool, letter: u8) -> bool {
    if isa_extensions {
        return isa_prop_has_token(prop, true, &[letter]);
    }
    let end = prop.iter().position(|&c| c == b'_' || c == 0).unwrap_or(prop.len());
    let base = &prop[..end];
    if base.len() < 4 || !(base.starts_with(b"rv32") || base.starts_with(b"rv64")) {
        return false;
    }
    base[4..].contains(&letter)
}

/// Does `prop` name the multi-letter extension `token`? Public face of
/// [`isa_prop_has_token`] for the hwcap extensions.
pub fn isa_prop_has_ext(prop: &[u8], isa_extensions: bool, token: &[u8]) -> bool {
    isa_prop_has_token(prop, isa_extensions, token)
}

/// Does a `compatible` property's byte value name `token` as one of its
/// (possibly several) NUL-separated strings? A `compatible` list is
/// exactly the same shape `isa_prop_has_token` already parses for
/// `riscv,isa-extensions` (`isa_extensions = true`: every segment is
/// eligible, not just segments after the first) — reused rather than
/// re-implemented, per this crate's own discipline of one tokenizer for
/// one shape (see `isa_prop_has_sstc`/`isa_prop_has_zicboz` above).
fn compatible_has(prop: &[u8], token: &[u8]) -> bool {
    isa_prop_has_token(prop, true, token)
}

// ---------------------------------------------------------------
// FDT header (40 bytes)
// ---------------------------------------------------------------

struct FdtHeader {
    magic: u32,
    totalsize: u32,
    off_dt_struct: u32,
    off_dt_strings: u32,
    _off_mem_rsvmap: u32,
    version: u32,
    _last_comp_version: u32,
    _boot_cpuid_phys: u32,
    size_dt_strings: u32,
    _size_dt_struct: u32,
}

// ---------------------------------------------------------------
// Safe byte-level readers (no alignment requirements)
// ---------------------------------------------------------------

/// Read a big-endian u32 from `base + offset`.
///
/// # Safety
/// `base` must point to a valid DTB blob and `offset + 4` must be
/// within `totalsize`.
#[inline]
unsafe fn read_be32(base: *const u8, offset: usize) -> u32 {
    let p = base.add(offset);
    let b = [
        core::ptr::read(p),
        core::ptr::read(p.add(1)),
        core::ptr::read(p.add(2)),
        core::ptr::read(p.add(3)),
    ];
    u32::from_be_bytes(b)
}

/// Read a big-endian u64 from `base + offset`.
#[inline]
unsafe fn read_be64(base: *const u8, offset: usize) -> u64 {
    let hi = read_be32(base, offset) as u64;
    let lo = read_be32(base, offset + 4) as u64;
    (hi << 32) | lo
}

// ---------------------------------------------------------------
// Bounded C-string helpers
//
// EVERY one of these takes an exclusive `end` offset and refuses to read
// at or past it. WHY — do not "simplify" the bound away:
// FDT strings (node names in the structure block, property names in the
// strings block) are length-prefixed by *nothing*; they are terminated by
// a NUL that a malformed or truncated blob is under no obligation to
// provide. The blob comes from firmware via the raw `a1` register, so an
// unbounded scan walks off the end of the DTB and, moments later, off the
// end of physical RAM — a load access fault before the trap handler is
// usable, i.e. an unrecoverable board reset under `panic = "abort"`.
//
// The offsets are all derived from untrusted u32 header fields, so the
// address arithmetic uses checked adds too: `overflow-checks = true` turns
// a wrapping `offset + len` into a panic, which is the same board reset by
// a different route.
// ---------------------------------------------------------------

/// Read a NUL-terminated C string starting at `base + offset`, scanning no
/// further than `end` (exclusive, relative to `base`).
///
/// Returns the byte length **excluding** the terminator, or `None` if no
/// NUL was found before `end` — i.e. the blob is truncated/malformed and
/// the caller must abandon the walk rather than guess.
#[inline]
unsafe fn strlen_bounded(base: *const u8, offset: usize, end: usize) -> Option<usize> {
    let mut len: usize = 0;
    loop {
        let at = offset.checked_add(len)?;
        if at >= end {
            // Ran to the end of the blob without a terminator.
            return None;
        }
        if core::ptr::read(base.add(at)) == 0 {
            return Some(len);
        }
        len += 1;
    }
}

/// Compare a NUL-terminated C string at `base + offset` with `needle`,
/// reading nothing at or past `end` (exclusive, relative to `base`).
/// Returns `true` if they are equal up to the NUL.
///
/// Note the `+ 1`: this reads `needle.len()` bytes *plus* the terminator,
/// so the whole `needle.len() + 1` window must be inside the blob before a
/// single byte is touched. Checking only the first byte (as the caller
/// used to) leaves a name near the end of the blob reading past it.
#[inline]
unsafe fn streq(base: *const u8, offset: usize, end: usize, needle: &[u8]) -> bool {
    match offset.checked_add(needle.len()).and_then(|v| v.checked_add(1)) {
        Some(window_end) if window_end <= end => {}
        // Not enough blob left to hold `needle` + NUL: it cannot match, and
        // reading to find out would go out of bounds.
        _ => return false,
    }
    for (i, &ch) in needle.iter().enumerate() {
        if core::ptr::read(base.add(offset + i)) != ch {
            return false;
        }
    }
    core::ptr::read(base.add(offset + needle.len())) == 0
}

/// Check whether the C string at `base + offset` starts with `prefix`,
/// reading nothing at or past `end` (exclusive, relative to `base`).
///
/// Deliberately does **not** require a NUL after the prefix — callers use
/// it for genuine prefix matches like `"memory@"` against `"memory@80000000"`.
/// Only `prefix.len()` bytes need to be in bounds.
#[inline]
unsafe fn starts_with(base: *const u8, offset: usize, end: usize, prefix: &[u8]) -> bool {
    match offset.checked_add(prefix.len()) {
        Some(window_end) if window_end <= end => {}
        _ => return false,
    }
    for (i, &ch) in prefix.iter().enumerate() {
        if core::ptr::read(base.add(offset + i)) != ch {
            return false;
        }
    }
    true
}

/// Align `v` up to a 4-byte boundary, or `None` on overflow.
///
/// The input is an untrusted `prop_len`/name length straight out of the
/// blob; `(v + 3)` on a near-`usize::MAX` value panics under
/// `overflow-checks = true`, so the add is checked and the caller aborts
/// the walk instead.
#[inline]
fn align4_checked(v: usize) -> Option<usize> {
    v.checked_add(3).map(|x| x & !3)
}

// ---------------------------------------------------------------
// Header parser
// ---------------------------------------------------------------

unsafe fn parse_header(base: *const u8) -> Option<FdtHeader> {
    let magic = read_be32(base, 0);
    if magic != FDT_MAGIC {
        return None;
    }
    Some(FdtHeader {
        magic,
        totalsize: read_be32(base, 4),
        off_dt_struct: read_be32(base, 8),
        off_dt_strings: read_be32(base, 12),
        _off_mem_rsvmap: read_be32(base, 16),
        version: read_be32(base, 20),
        _last_comp_version: read_be32(base, 24),
        _boot_cpuid_phys: read_be32(base, 28),
        size_dt_strings: read_be32(base, 32),
        _size_dt_struct: read_be32(base, 36),
    })
}

// ---------------------------------------------------------------
// Structure-block walker
// ---------------------------------------------------------------

/// Internal state kept while walking the structure block.
struct Walker {
    /// Pointer to the beginning of the DTB blob.
    base: *const u8,
    /// Offset of the structure block relative to `base`.
    struct_off: usize,
    /// Offset of the strings block relative to `base`.
    strings_off: usize,
    /// Upper bound for the strings block.
    strings_end: usize,
    /// Total size of the DTB blob (safety bound).
    totalsize: usize,
    /// Current byte offset inside the structure block (relative to
    /// `struct_off`).
    cursor: usize,
    /// Nesting depth.
    depth: usize,
    /// Result being accumulated.
    info: DtbInfo,

    // -- contextual flags while walking ---
    /// True when we are inside a /memory node at depth 1.
    in_memory: bool,
    /// True when we are inside /cpus at depth 1.
    in_cpus: bool,
    /// True when we are inside /cpus/cpu@* at depth 2.
    in_cpu_child: bool,
    /// True when that child is `cpu@0`, whose ISA properties set `isa_sstc`.
    in_cpu0: bool,
    /// [`isa_bits`] of the ISA properties of the `cpu@` node being read.
    cpu_isa: Option<u32>,
    /// What every enabled `cpu@` node so far declares.
    cpus_isa: u32,
    cpus_isa_seen: bool,
    /// True when we are inside a node whose name starts with
    /// "serial" or "uart" at any depth.
    in_uart: bool,
    /// True when we are inside an interrupt-controller node.
    in_intc: bool,

    // -- AIA (APLIC/IMSIC) per-node scratch --
    //
    // Buffered and committed at `handle_end_node`, NOT at property-read
    // time like `uart_base`/`plic_base` above: in QEMU's AIA DTB
    // (`qemu-system-riscv64 -machine virt,aia=aplic-imsic,dumpdtb=x.dtb`)
    // every `interrupt-controller@…` node's `reg` comes BEFORE its
    // `compatible`, so the kind of node is unknown when `reg` is read.
    // One scratch set suffices because APLIC/IMSIC nodes never nest (they
    // are siblings under /soc), so only one is ever "open" at a time.
    /// 0 = not yet classified, 1 = `riscv,aplic`, 2 = `riscv,imsics`.
    aia_kind: u8,
    /// This node's `reg` (address portion only, via `read_addr` — same as
    /// `uart_base`/`plic_base`).
    aia_reg: usize,
    /// `riscv,num-sources` (APLIC) or `riscv,num-ids` (IMSIC).
    aia_num_field: u32,
    /// `riscv,children` present — marks the AIA M-domain ROOT (delegates
    /// down), never the S-domain leaf this kernel wants.
    aia_has_children: bool,
    /// This IMSIC node's `interrupts-extended` contains RISC-V cause 9
    /// (Supervisor External) for at least one hart — marks the S-LEVEL
    /// group, never the M-level one.
    aia_s_ext: bool,
    /// `riscv,guest-index-bits`, 0 if the property was absent.
    aia_guest_bits: u32,
    /// This interrupt controller's `compatible` names a PLIC
    /// (`riscv,plic0` / `sifive,plic-1.0.0`). Committed to `plic_base` at
    /// `handle_end_node`, like the AIA kinds above.
    intc_is_plic: bool,

    /// #address-cells in the current context (default 2 at root).
    /// Stack is indexed by `depth`; index 0 is the implicit pre-root default.
    /// `/cpus` typically declares `#address-cells=1, #size-cells=0`, which
    /// must NOT bleed into a sibling `/memory` reg parse — hence per-scope
    /// tracking.
    address_cells: u32,
    /// #size-cells in the current context (default 1 at root).
    size_cells: u32,
    /// Saved (address_cells, size_cells) per nesting depth, restored on
    /// FDT_END_NODE. Up to 8 levels deep is plenty for any realistic FDT.
    cells_stack: [(u32, u32); 8],

    /// Depth at which the current "interesting" node was entered,
    /// so we know when we leave it.
    uart_depth: usize,
    intc_depth: usize,

    /// Raw `reg` cell(s) of every `/cpus/cpu@N` node, in document order —
    /// aarch64's MPIDR affinity bits (Aff2:Aff1:Aff0, and Aff3 when
    /// `#address-cells` is 2) or RISC-V's hart id, same property, ISA-
    /// specific meaning. Populated here (not exposed on [`DtbInfo`]) so
    /// [`dtb_cpu_regs`] can reuse this walker's exact depth/cells tracking
    /// instead of a second, easily-divergent implementation. Sized to
    /// `MAX_CPU_REG`, matching the largest `MAX_HARTS` any board in this
    /// tree configures; a node past that count is still counted toward
    /// [`DtbInfo::num_cpus`] but its `reg` is not recorded.
    cpu_reg: [u64; MAX_CPU_REG],
    /// Number of entries written into `cpu_reg` so far.
    cpu_reg_count: usize,
    /// The `cpu@N` node being read has a `status` other than `okay`/`ok`
    /// (Linux's `of_device_is_available`): it is no CPU of this boot. Acted
    /// on when the node ends, so the order of `status` and `reg` in it does
    /// not matter (the JH7110's S7 monitor core, hart 0, is `disabled`).
    cpu_disabled: bool,
    /// That node's `reg` went into `cpu_reg`.
    cpu_reg_taken: bool,

    /// [`dtb_pci_host`]'s per-node scratch and result.
    pci: PciScratch,
    pci_host: Option<PciHost>,

    /// [`dtb_pl011_irq`]'s per-node scratch and result. Compiled out on
    /// riscv64, which has no PL011 and never calls that function, so the
    /// riscv64 walker is the same code it was.
    #[cfg(not(target_arch = "riscv64"))]
    con: ConsoleScratch,
    #[cfg(not(target_arch = "riscv64"))]
    pl011: Option<Pl011Irq>,
}

/// Bound on [`Walker::cpu_reg`] — matches `kernel::MAX_HARTS` (8), the
/// largest per-hart table any board build in this tree sizes. A DTB
/// reporting more `cpu@` nodes than this still parses; the extra ones are
/// counted in [`DtbInfo::num_cpus`] but their `reg` is not recorded, the
/// same truncate-not-fail shape [`dtb_parse`]'s `compatible` copy uses.
pub const MAX_CPU_REG: usize = azos_limits::NR_CPUS;

impl Walker {
    /// The `cpu@` node ends. A task may run on any CPU that runs at all, so the
    /// ISA reported is what they all declare, and one that declares none has none.
    fn commit_cpu_isa(&mut self) {
        if self.in_cpu_child && !self.cpu_disabled {
            self.cpus_isa &= self.cpu_isa.unwrap_or(0);
            self.cpus_isa_seen = true;
        }
        self.cpu_isa = None;
    }

    /// Read the next big-endian u32 token from the structure block and
    /// advance the cursor by 4.
    ///
    /// # Caller obligation — this method performs NO bounds check
    /// The caller must already have proved, with checked arithmetic, that
    /// `struct_off + cursor + 4 <= totalsize`. `walk()` does this before
    /// reading each token and `handle_prop()` does it for the 8 bytes of
    /// property header it consumes.
    ///
    /// Both the read and the raw `+` below depend on that: an unproved
    /// call reads outside the blob, and a wrapping `struct_off + cursor`
    /// panics under `overflow-checks = true` — either way a board reset,
    /// since this runs before the trap handler is useful. If you add a new
    /// token handler, you owe it that check.
    #[inline]
    unsafe fn next_u32(&mut self) -> u32 {
        let off = self.struct_off + self.cursor;
        self.cursor += 4;
        read_be32(self.base, off)
    }

    /// Resolve a property name from the strings block.
    ///
    /// `nameoff` is an untrusted u32 from the blob, so the add is checked;
    /// `strings_end` was clamped to `totalsize` in `dtb_parse`, and `streq`
    /// re-checks the full `needle.len() + 1` window against it. The old
    /// code guarded only the *first* byte, which let a property name sitting
    /// at the tail of the strings block read past the end of the blob.
    #[inline]
    unsafe fn prop_name_eq(&self, nameoff: u32, needle: &[u8]) -> bool {
        let off = match self.strings_off.checked_add(nameoff as usize) {
            Some(v) => v,
            None => return false,
        };
        if off >= self.strings_end {
            return false;
        }
        streq(self.base, off, self.strings_end, needle)
    }

    /// Walk the entire structure block, populating `self.info`.
    ///
    /// Handlers return `false` to abort the walk when the blob turns out to
    /// be truncated or malformed. Returning a value (rather than setting a
    /// flag) means the compiler forces every call site to deal with it — a
    /// missed abort here is an out-of-bounds read, not a wrong answer.
    unsafe fn walk(&mut self) {
        loop {
            // Safety bound — the 4-byte token itself must lie entirely
            // inside the blob. Checked adds because `struct_off` and
            // `cursor` both derive from untrusted blob contents and a wrap
            // would panic (= board reset) under `overflow-checks = true`.
            let token_end = match self
                .struct_off
                .checked_add(self.cursor)
                .and_then(|v| v.checked_add(4))
            {
                Some(v) => v,
                None => break,
            };
            if token_end > self.totalsize {
                break;
            }

            let token = self.next_u32();

            let keep_walking = match token {
                FDT_BEGIN_NODE => self.handle_begin_node(),
                // Asymmetry is deliberate: handle_end_node only pops
                // bookkeeping state and reads no blob memory, so it has no
                // failure mode to report.
                FDT_END_NODE => {
                    self.handle_end_node();
                    true
                }
                FDT_PROP => self.handle_prop(),
                FDT_NOP => true, /* skip */
                FDT_END => false,
                _ => false, // malformed
            };
            if !keep_walking {
                break;
            }
        }
    }

    /// Returns `false` if the node name is unterminated inside the blob, in
    /// which case the walk must stop.
    unsafe fn handle_begin_node(&mut self) -> bool {
        let name_off = match self.struct_off.checked_add(self.cursor) {
            Some(v) => v,
            None => return false,
        };
        // walk() only proved the 4-byte *token* is inside the blob; nothing
        // says a NUL follows the name. A blob whose last token is
        // FDT_BEGIN_NODE with an unterminated name would otherwise scan RAM
        // until it happened to hit a zero byte. Bound the scan at
        // `totalsize` — node names live in the structure block, so the blob
        // bound applies here, NOT `strings_end`.
        let name_len = match strlen_bounded(self.base, name_off, self.totalsize) {
            Some(l) => l,
            None => return false, // truncated blob — abandon the walk.
        };
        // Advance past name + NUL, then align to 4.
        let step = match name_len.checked_add(1).and_then(align4_checked) {
            Some(s) => s,
            None => return false,
        };
        self.cursor = match self.cursor.checked_add(step) {
            Some(c) => c,
            None => return false,
        };
        self.depth += 1;

        // Push the parent's (address_cells, size_cells) so any override
        // in this child node can be popped on FDT_END_NODE without leaking
        // into siblings (e.g. /cpus declares 1/0, /memory must still see 2/2).
        if self.depth < self.cells_stack.len() {
            self.cells_stack[self.depth] = (self.address_cells, self.size_cells);
        }
        #[cfg(not(target_arch = "riscv64"))]
        self.con_begin();
        self.pci_begin();

        // Detect which node we entered.
        // NOTE: walk() starts at depth=0; entering the FDT_BEGIN_NODE for the
        // (anonymous) root takes depth → 1. Root's direct children are
        // therefore at depth 2 (not 1, as an earlier version assumed —
        // that mistake silently zeroed `mem_base`, `num_cpus`, `timer_freq`
        // because /memory and /cpus were never recognised).
        // All of the name comparisons below are bounded by `totalsize`: the
        // name lives in the structure block and `strlen_bounded` above has
        // already proved its NUL sits inside the blob, so a needle longer
        // than the name simply mismatches instead of reading past the end.
        let end = self.totalsize;

        if self.depth == 2 {
            // Root-level children.
            if streq(self.base, name_off, end, b"memory")
                || starts_with(self.base, name_off, end, b"memory@")
            {
                self.in_memory = true;
            } else if streq(self.base, name_off, end, b"cpus") {
                self.in_cpus = true;
            }
        }

        if self.depth == 3 && self.in_cpus {
            if starts_with(self.base, name_off, end, b"cpu@") {
                self.in_cpu_child = true;
                self.in_cpu0 = streq(self.base, name_off, end, b"cpu@0");
                self.info.num_cpus += 1;
                self.cpu_disabled = false;
                self.cpu_reg_taken = false;
            }
        }

        // UART / serial can appear at any depth.
        if !self.in_uart {
            if starts_with(self.base, name_off, end, b"serial")
                || starts_with(self.base, name_off, end, b"uart")
            {
                self.in_uart = true;
                self.uart_depth = self.depth;
            }
        }

        // Interrupt controller.
        if !self.in_intc {
            if starts_with(self.base, name_off, end, b"interrupt-controller")
                || starts_with(self.base, name_off, end, b"plic")
            {
                self.in_intc = true;
                self.intc_depth = self.depth;
                // Fresh scratch for THIS node — see the struct field docs
                // on why AIA classification is buffered and committed at
                // `handle_end_node`, not here.
                self.aia_kind = 0;
                self.aia_reg = 0;
                self.aia_num_field = 0;
                self.aia_has_children = false;
                self.aia_s_ext = false;
                self.aia_guest_bits = 0;
                self.intc_is_plic = false;
            }
        }

        true
    }

    unsafe fn handle_end_node(&mut self) {
        #[cfg(not(target_arch = "riscv64"))]
        self.con_end();
        self.pci_end();
        // Mirrors the depth correction in handle_begin_node: root children
        // live at depth 2, /cpus/cpu@N at depth 3.
        if self.depth == 2 {
            self.in_memory = false;
            self.in_cpus = false;
        }
        if self.depth == 3 {
            self.commit_cpu_isa();
            if self.in_cpu_child && self.cpu_disabled {
                // Not a CPU of this boot: out of the count and the `reg` list.
                self.info.num_cpus -= 1;
                if self.cpu_reg_taken {
                    self.cpu_reg_count -= 1;
                }
            }
            self.in_cpu_child = false;
            self.in_cpu0 = false;
        }
        if self.in_uart && self.depth == self.uart_depth {
            self.in_uart = false;
        }
        if self.in_intc && self.depth == self.intc_depth {
            // Commit this node's buffered AIA scratch now that its own
            // `compatible` (read somewhere in the middle of its property
            // list — order is not guaranteed) is known. `== 0` guards
            // (not `unconditional overwrite`) mean the FIRST matching
            // node wins if a future machine ever had more than the two
            // this task's dumped DTBs show, same "first one wins" rule
            // `uart_base`/`plic_base` already use.
            match self.aia_kind {
                1 if !self.aia_has_children && self.info.aplic_base == 0 => {
                    self.info.aplic_base = self.aia_reg;
                    self.info.aplic_num_sources = self.aia_num_field;
                }
                2 if self.aia_s_ext && self.info.imsic_base == 0 => {
                    self.info.imsic_base = self.aia_reg;
                    self.info.imsic_num_ids = self.aia_num_field;
                    self.info.imsic_guest_index_bits = self.aia_guest_bits;
                }
                _ => {}
            }
            // Same end-of-node commit for the PLIC: its `compatible` may
            // follow its `reg`. First PLIC wins.
            if self.intc_is_plic && self.info.plic_base == 0 {
                self.info.plic_base = self.aia_reg;
            }
            self.in_intc = false;
        }
        // Restore parent's (address_cells, size_cells) — critical so a
        // /cpus override of 1/0 doesn't leak into the sibling /memory parse.
        if self.depth > 0 && self.depth < self.cells_stack.len() {
            let (ac, sc) = self.cells_stack[self.depth];
            self.address_cells = ac;
            self.size_cells    = sc;
        }
        if self.depth > 0 {
            self.depth -= 1;
        }
    }

    /// Returns `false` if the property header or payload runs past the end
    /// of the blob, in which case the walk must stop.
    unsafe fn handle_prop(&mut self) -> bool {
        // walk() validated only the 4-byte FDT_PROP token. The property
        // header is two MORE big-endian u32 (len, nameoff) — 8 bytes that
        // used to be read with no bound at all, so a blob whose final token
        // was FDT_PROP read 8 bytes past the end regardless of how well the
        // header offsets checked out.
        let hdr_off = match self.struct_off.checked_add(self.cursor) {
            Some(v) => v,
            None => return false,
        };
        match hdr_off.checked_add(8) {
            Some(e) if e <= self.totalsize => {}
            _ => return false,
        }

        let prop_len = self.next_u32() as usize;
        let nameoff = self.next_u32();
        let data_off = hdr_off + 8; // == struct_off + cursor, already bounded

        // `prop_len` is an untrusted u32: bound the whole payload ONCE here
        // so every reader below (the `compatible` copy, the cells reads,
        // parse_mem_reg, read_addr) is operating inside the blob by
        // construction. Without this, `#address-cells` alone would read 4
        // bytes at an entirely unchecked `data_off`.
        let data_end = match data_off.checked_add(prop_len) {
            Some(v) => v,
            None => return false,
        };
        if data_end > self.totalsize {
            return false;
        }

        // Advance past data, aligned to 4.
        let step = match align4_checked(prop_len) {
            Some(s) => s,
            None => return false,
        };
        self.cursor = match self.cursor.checked_add(step) {
            Some(c) => c,
            None => return false,
        };

        #[cfg(not(target_arch = "riscv64"))]
        self.con_prop(nameoff, data_off, prop_len);
        self.pci_prop(nameoff, data_off, prop_len);

        // --- root compatible ---
        if self.depth == 1
            && !self.in_memory
            && !self.in_cpus
            && self.prop_name_eq(nameoff, b"compatible")
        {
            let copy_len = if prop_len < 64 { prop_len } else { 63 };
            for i in 0..copy_len {
                self.info.compatible[i] = core::ptr::read(self.base.add(data_off + i));
            }
            // Ensure NUL termination.
            self.info.compatible[copy_len] = 0;
            return true;
        }

        // --- #address-cells / #size-cells (used for reg parsing) ---
        if self.prop_name_eq(nameoff, b"#address-cells") && prop_len == 4 {
            self.address_cells = read_be32(self.base, data_off);
        }
        if self.prop_name_eq(nameoff, b"#size-cells") && prop_len == 4 {
            self.size_cells = read_be32(self.base, data_off);
        }

        // --- memory reg ---
        //
        // `depth == 2` (not just `in_memory`, which is not itself
        // depth-scoped — it only turns off again on FDT_END_NODE at depth
        // 2) restricts this to /memory's OWN `reg`, not a `reg` belonging to
        // some nested child a hostile blob placed underneath it. Without
        // this, a `/memory/evil { reg = ...; }` subnode's `reg` — read with
        // whatever `#address-cells`/`#size-cells` happen to be in scope at
        // that deeper level — would silently overwrite `mem_base`/
        // `mem_size` as if it were /memory's own property. Real DTBs never
        // nest a `reg`-bearing child under `/memory`, so this is no change
        // for a real blob.
        if self.in_memory && self.depth == 2 && self.prop_name_eq(nameoff, b"reg") {
            self.parse_mem_reg(data_off, prop_len);
            return true;
        }

        // --- timebase-frequency (in /cpus or /cpus/cpu@N) ---
        // `in_cpus` at depth 2 is /cpus itself; `in_cpu_child` at depth 3 is
        // a direct `cpu@N` child. Depth-check both for the same reason as
        // the memory `reg` above — neither flag alone proves we are still
        // at that exact level, only that we have not yet popped back out of
        // it.
        if ((self.depth == 2 && self.in_cpus) || (self.depth == 3 && self.in_cpu_child))
            && self.prop_name_eq(nameoff, b"timebase-frequency")
        {
            if prop_len == 4 {
                self.info.timer_freq = read_be32(self.base, data_off) as u64;
            } else if prop_len == 8 {
                self.info.timer_freq = read_be64(self.base, data_off);
            }
            return true;
        }

        // --- ISA extensions (Sstc, Zicboz) and block sizes of the CPUs ---
        // The node's own properties only (depth 3), not those of a child such
        // as its `interrupt-controller`.
        if self.depth == 3 && self.in_cpu_child {
            let isa = self.prop_name_eq(nameoff, b"riscv,isa");
            let list = !isa && self.prop_name_eq(nameoff, b"riscv,isa-extensions");
            if isa || list {
                // In the blob by construction: `data_end <= totalsize` above.
                let prop = core::slice::from_raw_parts(self.base.add(data_off), prop_len);
                self.cpu_isa = Some(self.cpu_isa.unwrap_or(0) | isa_bits(prop, list));
                return true;
            }
        }
        if self.depth == 3 && self.in_cpu_child && self.in_cpu0 {
            // `riscv,cboz-block-size`: one u32 cell, the block size in bytes
            // `cbo.zero` operates on (Linux device-tree binding, mirrored by
            // QEMU's `hw/riscv/virt.c` when `-cpu ...,zicboz=true`). A
            // `prop_len != 4` is a malformed property, not a value to guess
            // from — left at its zeroed default, which the runtime probe
            // (`azos_arch::cache::zicboz_select`) treats as "block size
            // unknown, fast path stays off" regardless of `isa_zicboz`.
            if self.prop_name_eq(nameoff, b"riscv,cboz-block-size") && prop_len == 4 {
                self.info.cboz_block_size = read_be32(self.base, data_off);
                return true;
            }
            // `riscv,cbom-block-size`: the same shape for Zicbom.
            if self.prop_name_eq(nameoff, b"riscv,cbom-block-size") && prop_len == 4 {
                self.info.cbom_block_size = read_be32(self.base, data_off);
                return true;
            }
        }

        // --- status of a cpu@ node: only `okay`/`ok` is a CPU (see `cpu_disabled`) ---
        if self.depth == 3 && self.in_cpu_child && self.prop_name_eq(nameoff, b"status") {
            // In the blob by construction: `data_end <= totalsize` above.
            let v = core::slice::from_raw_parts(self.base.add(data_off), prop_len);
            let v = v.split(|&b| b == 0).next().unwrap_or(&[]);
            if v != b"okay" && v != b"ok" {
                self.cpu_disabled = true;
            }
            return true;
        }

        // --- cpu reg (MPIDR affinity on aarch64, hart id on RISC-V) ---
        //
        // Assumes each `cpu@` node carries exactly one `reg` property —
        // true for every real and QEMU-generated DTB (the ARM and RISC-V
        // cpu bindings both require it) — so this stays in document order
        // with `DtbInfo::num_cpus`'s own per-node increment in
        // `handle_begin_node` without needing a separate index.
        if self.depth == 3
            && self.in_cpu_child
            && self.cpu_reg_count < self.cpu_reg.len()
            && self.prop_name_eq(nameoff, b"reg")
        {
            // Only 1 or 2 address cells are read — `.max(1)` used to coerce
            // an untrusted `#address-cells` of 0 into "1 cell" instead of
            // refusing it; every real `/cpus` node declares 1 (RISC-V hart
            // id) or 2 (aarch64 cluster'd MPIDR), so requiring exactly that
            // is no change for a real blob. The bounds check
            // (`prop_len >= cells * 4`) already made this read safe even
            // with the old coercion — no OOB here, unlike `parse_mem_reg` —
            // this is a correctness/consistency fix, not a bounds fix.
            let ac = self.address_cells;
            if matches!(ac, 1 | 2) {
                let cells = ac as usize;
                if prop_len >= cells * 4 {
                    let val = if cells >= 2 {
                        read_be64(self.base, data_off)
                    } else {
                        read_be32(self.base, data_off) as u64
                    };
                    self.cpu_reg[self.cpu_reg_count] = val;
                    self.cpu_reg_count += 1;
                    self.cpu_reg_taken = true;
                }
            }
            return true;
        }

        // --- UART reg (take only the first one found) ---
        // `depth == uart_depth`, not just `in_uart` (which stays true for
        // every descendant until we pop back out): a child node nested
        // under the UART node could otherwise overwrite `uart_base` with
        // its own unrelated `reg`. `uart_base`/`plic_base` are only ever
        // logged today (`kernel/src/main.rs` maps MMIO from its own
        // hardcoded constants, not these fields), so this is a correctness
        // fix, not a bounds one — kept consistent with the memory/timer
        // scoping above rather than left as the odd one out.
        if self.in_uart
            && self.depth == self.uart_depth
            && self.info.uart_base == 0
            && self.prop_name_eq(nameoff, b"reg")
        {
            self.info.uart_base = self.read_addr(data_off, prop_len);
            return true;
        }

        // --- Interrupt-controller reg (PLIC, APLIC, IMSIC) ---
        if self.in_intc
            && self.depth == self.intc_depth
            && self.prop_name_eq(nameoff, b"reg")
        {
            // Buffered, committed at `handle_end_node` once the node's
            // `compatible` is known — see the struct field docs. The PLIC
            // used to take the first interrupt controller's `reg` here,
            // whatever it was: on `virt,aia=aplic-imsic` that labelled the
            // APLIC as the PLIC in the `[DTB]` boot line and in `hwbus`.
            self.aia_reg = self.read_addr(data_off, prop_len);
            return true;
        }

        // --- AIA (APLIC/IMSIC) node classification + fields ---
        if self.in_intc && self.depth == self.intc_depth {
            if self.prop_name_eq(nameoff, b"compatible") {
                let prop = core::slice::from_raw_parts(self.base.add(data_off), prop_len);
                if compatible_has(prop, b"riscv,aplic") {
                    self.aia_kind = 1;
                } else if compatible_has(prop, b"riscv,imsics") {
                    self.aia_kind = 2;
                }
                self.intc_is_plic = compatible_has(prop, b"riscv,plic0")
                    || compatible_has(prop, b"sifive,plic-1.0.0");
                return true;
            }
            if self.prop_name_eq(nameoff, b"riscv,children") {
                self.aia_has_children = true;
                return true;
            }
            if (self.prop_name_eq(nameoff, b"riscv,num-sources")
                || self.prop_name_eq(nameoff, b"riscv,num-ids"))
                && prop_len == 4
            {
                self.aia_num_field = read_be32(self.base, data_off);
                return true;
            }
            if self.prop_name_eq(nameoff, b"riscv,guest-index-bits") && prop_len == 4 {
                self.aia_guest_bits = read_be32(self.base, data_off);
                return true;
            }
            if self.prop_name_eq(nameoff, b"interrupts-extended") {
                // Pairs of (phandle, cause) cells, 8 bytes each — every
                // `riscv,cpu-intc` node this crate has ever seen declares
                // `#interrupt-cells = <1>`, so each entry is exactly one
                // phandle cell + one cause cell. Cause 9 is RISC-V's
                // Supervisor External code (privileged spec) — the S-level
                // IMSIC group raises it, the M-level one raises 11. This
                // reads every pair rather than only the first: nothing
                // requires every hart's entry to name the same cause.
                let mut off = 0usize;
                while off + 8 <= prop_len {
                    let cause = read_be32(self.base, data_off + off + 4);
                    if cause == 9 {
                        self.aia_s_ext = true;
                        break;
                    }
                    off += 8;
                }
                return true;
            }
        }

        true
    }

    /// Parse a "reg" property for /memory.  Handles #address-cells = 1 or 2,
    /// #size-cells = 1 or 2 — the only two encodings the reads below
    /// actually implement.
    ///
    /// WHY the explicit `ac`/`sc` match — do not "simplify" back to the old
    /// `if ac == 2 { .. } else { .. 1 cell .. }` / `if sc == 2 { .. } else
    /// { .. 1 cell .. }` shape:
    ///
    /// `#address-cells`/`#size-cells` are untrusted u32 read straight from
    /// the blob with no range check on the value itself (see the property
    /// handler above — any u32 is accepted). The old code's `else` branches
    /// silently treated *every* value other than 2 — including 0 and
    /// anything >= 3 — as "1 cell", while `entry_bytes = (ac + sc) * 4` used
    /// the *actual* (unclamped) `ac`/`sc` to size the bounds check. For
    /// `#size-cells = 0` specifically (spec-legal — some nodes declare it —
    /// and reachable simply by placing a `#size-cells` property directly on
    /// /memory itself, or on any node still flagged `in_memory` at the time
    /// the `reg` property is seen, `in_memory` not being depth-scoped),
    /// `entry_bytes` accounted for `ac` cells only, `prop_len == ac * 4`
    /// passed the check with nothing to spare, and the code then *still*
    /// unconditionally read a 4-byte size field at `data_off + ac * 4`
    /// (`sc == 2` is false, so the `else` branch fired) — 4 bytes that were
    /// never validated to be inside `prop_len`, `data_end` or `totalsize`.
    /// Put the malformed `reg` property at (or within 4 bytes of) the end of
    /// the blob and this reads past the whole allocation: a load fault
    /// before the trap handler is useful (an unconditional board reset
    /// under `panic = "abort"`) on hardware, or on a host `Vec`-backed blob
    /// in tests, memory the allocator does not own. `entry_bytes` itself
    /// also multiplied two untrusted u32-derived values with a raw (not
    /// checked) `+`/`*`, inconsistent with every other untrusted-length
    /// computation in this file — moot now that `ac`/`sc` are bounded to
    /// {1, 2} below, `(2 + 2) * 4` cannot overflow any `usize`.
    ///
    /// Refusing anything else (leaving `mem_base`/`mem_size` at their zeroed
    /// default, exactly like a missing `/memory` node) matches every real
    /// DTB this parser has ever seen — QEMU and both supported boards always
    /// declare 1 or 2 cells for `/memory` — so this changes nothing for a
    /// blob this tree actually boots.
    unsafe fn parse_mem_reg(&mut self, data_off: usize, prop_len: usize) {
        let ac = self.address_cells;
        let sc = self.size_cells;
        if !matches!(ac, 1 | 2) || !matches!(sc, 1 | 2) {
            return;
        }
        let entry_bytes = (ac as usize + sc as usize) * 4;
        if prop_len < entry_bytes {
            return;
        }
        let base = if ac == 2 {
            read_be64(self.base, data_off) as usize
        } else {
            read_be32(self.base, data_off) as usize
        };
        let size_off = data_off + ac as usize * 4;
        let size = if sc == 2 {
            read_be64(self.base, size_off) as usize
        } else {
            read_be32(self.base, size_off) as usize
        };
        self.info.mem_base = base;
        self.info.mem_size = size;
    }

    /// Read the first address from a "reg" property, respecting
    /// #address-cells. Only `#address-cells` of 1 or 2 are read. `0` was
    /// already refused before this change (`min == 0` below); what is new
    /// is refusing >= 3, which the old `if ac >= 2 { 8 bytes } else { 4
    /// bytes }` shape silently mis-decoded as 2 cells instead — mirroring
    /// [`Self::parse_mem_reg`]'s policy. UART/PLIC nodes in every real DTB
    /// this parser sees declare 1 or 2, so this is no change in accepted
    /// behaviour for a real blob.
    unsafe fn read_addr(&self, data_off: usize, prop_len: usize) -> usize {
        let ac = self.address_cells;
        if !matches!(ac, 1 | 2) {
            return 0;
        }
        let min = ac as usize * 4;
        if prop_len < min {
            return 0;
        }
        if ac == 2 {
            read_be64(self.base, data_off) as usize
        } else {
            read_be32(self.base, data_off) as usize
        }
    }

    // -- PCI host bridge ([`dtb_pci_host`]) --
    //
    // Same buffering as the PL011 scratch below: a node's properties all
    // precede its first child, so the node is complete at its first child's
    // FDT_BEGIN_NODE or at its own FDT_END_NODE. `reg` is decoded with the
    // PARENT's cells (captured when the node opens, before the node's own
    // `#address-cells = <3>` can change `self.address_cells`); `ranges`
    // with the node's own `#address-cells`/`#size-cells` for the child side
    // and the parent's `#address-cells` for the CPU side.

    /// Called right after `depth` was incremented for a new node.
    fn pci_begin(&mut self) {
        self.pci_commit();
        self.pci = PciScratch {
            depth: self.depth,
            parent_ac: self.address_cells,
            parent_sc: self.size_cells,
            ..PciScratch::NEW
        };
    }

    /// Called at FDT_END_NODE, before `depth` is decremented.
    fn pci_end(&mut self) {
        if self.pci.depth == self.depth {
            self.pci_commit();
        }
    }

    fn pci_commit(&mut self) {
        let c = self.pci;
        self.pci = PciScratch::NEW;
        if c.depth == 0 || !c.is_ecam || self.pci_host.is_some() {
            return;
        }
        // SAFETY (both slices): `handle_prop` bounded every property payload
        // to the blob before `pci_prop` recorded its offset and length.
        let reg = unsafe { core::slice::from_raw_parts(self.base.add(c.reg_off), c.reg_len) };
        let Some((ecam_base, ecam_size)) = decode_reg_first(reg, c.parent_ac, c.parent_sc) else {
            return;
        };
        let ranges = unsafe { core::slice::from_raw_parts(self.base.add(c.ranges_off), c.ranges_len) };
        let r = decode_pci_ranges(ranges, c.own_ac, c.parent_ac, c.own_sc);
        let dma = unsafe { core::slice::from_raw_parts(self.base.add(c.dma_ranges_off), c.dma_ranges_len) };
        let dma_mask = dma_ranges_limit(dma, c.own_ac, c.parent_ac, c.own_sc);
        self.pci_host = Some(PciHost { ecam_base, ecam_size, io: r.io, mem32: r.mem32, mem64: r.mem64, dma_mask });
    }

    /// Record this property if [`dtb_pci_host`] needs it. Never consumes it.
    unsafe fn pci_prop(&mut self, nameoff: u32, data_off: usize, prop_len: usize) {
        if self.pci.depth != self.depth {
            return;
        }
        if self.prop_name_eq(nameoff, b"compatible") {
            let prop = core::slice::from_raw_parts(self.base.add(data_off), prop_len);
            self.pci.is_ecam = compatible_has(prop, b"pci-host-ecam-generic");
        } else if self.prop_name_eq(nameoff, b"reg") {
            self.pci.reg_off = data_off;
            self.pci.reg_len = prop_len;
        } else if self.prop_name_eq(nameoff, b"ranges") {
            self.pci.ranges_off = data_off;
            self.pci.ranges_len = prop_len;
        } else if self.prop_name_eq(nameoff, b"dma-ranges") {
            self.pci.dma_ranges_off = data_off;
            self.pci.dma_ranges_len = prop_len;
        } else if self.prop_name_eq(nameoff, b"#address-cells") && prop_len == 4 {
            self.pci.own_ac = read_be32(self.base, data_off);
        } else if self.prop_name_eq(nameoff, b"#size-cells") && prop_len == 4 {
            self.pci.own_sc = read_be32(self.base, data_off);
        }
    }

    // -- PL011 console interrupt ([`dtb_pl011_irq`]) --
    //
    // A node's properties all come before its first child node (FDT
    // structure block rule), so the node whose properties were being
    // buffered is complete at the next FDT_BEGIN_NODE (its first child) or
    // at its own FDT_END_NODE, whichever comes first. Both commit.

    /// Called right after `depth` was incremented for a new node.
    #[cfg(not(target_arch = "riscv64"))]
    fn con_begin(&mut self) {
        self.con_commit();
        self.con = ConsoleScratch { depth: self.depth, ..ConsoleScratch::NEW };
    }

    /// Called at FDT_END_NODE, before `depth` is decremented.
    #[cfg(not(target_arch = "riscv64"))]
    fn con_end(&mut self) {
        if self.con.depth == self.depth {
            self.con_commit();
        }
    }

    #[cfg(not(target_arch = "riscv64"))]
    fn con_commit(&mut self) {
        let c = self.con;
        self.con = ConsoleScratch::NEW;
        if c.depth == 0 || !c.is_pl011 || c.base == 0 || self.pl011.is_some() {
            return;
        }
        if let Some(irq) = decode_gic_spi(c.cells) {
            self.pl011 = Some(Pl011Irq { base: c.base, intid: irq.0, edge: irq.1 });
        }
    }

    /// Record this property if it is one [`dtb_pl011_irq`] needs. Never
    /// consumes it: the other extractors still see every property.
    #[cfg(not(target_arch = "riscv64"))]
    unsafe fn con_prop(&mut self, nameoff: u32, data_off: usize, prop_len: usize) {
        if self.con.depth != self.depth {
            return;
        }
        if self.prop_name_eq(nameoff, b"compatible") {
            let prop = core::slice::from_raw_parts(self.base.add(data_off), prop_len);
            self.con.is_pl011 = compatible_has(prop, b"arm,pl011");
        } else if self.prop_name_eq(nameoff, b"reg") {
            self.con.base = self.read_addr(data_off, prop_len);
        } else if self.prop_name_eq(nameoff, b"interrupts") {
            // Exactly one 3-cell GIC specifier. Any other length is either
            // a different interrupt parent (#interrupt-cells != 3) or more
            // than one line; neither is something to guess at.
            self.con.cells = if prop_len == 12 {
                Some([
                    read_be32(self.base, data_off),
                    read_be32(self.base, data_off + 4),
                    read_be32(self.base, data_off + 8),
                ])
            } else {
                None
            };
        }
    }
}

/// Per-node scratch for [`dtb_pl011_irq`]. `depth == 0` means "no node".
#[cfg(not(target_arch = "riscv64"))]
#[derive(Clone, Copy)]
struct ConsoleScratch {
    depth: usize,
    is_pl011: bool,
    base: usize,
    cells: Option<[u32; 3]>,
}

#[cfg(not(target_arch = "riscv64"))]
impl ConsoleScratch {
    const NEW: Self = Self { depth: 0, is_pl011: false, base: 0, cells: None };
}

/// Per-node scratch for [`dtb_pci_host`]. `depth == 0` means "no node".
#[derive(Clone, Copy)]
struct PciScratch {
    depth: usize,
    is_ecam: bool,
    /// The parent's `#address-cells`/`#size-cells`, for `reg` and the CPU
    /// side of `ranges`.
    parent_ac: u32,
    parent_sc: u32,
    /// The node's own `#address-cells`/`#size-cells` (PCI bus side).
    own_ac: u32,
    own_sc: u32,
    reg_off: usize,
    reg_len: usize,
    ranges_off: usize,
    ranges_len: usize,
    dma_ranges_off: usize,
    dma_ranges_len: usize,
}

impl PciScratch {
    const NEW: Self = Self {
        depth: 0, is_ecam: false, parent_ac: 2, parent_sc: 1, own_ac: 0, own_sc: 0,
        reg_off: 0, reg_len: 0, ranges_off: 0, ranges_len: 0, dma_ranges_off: 0, dma_ranges_len: 0,
    };
}

/// One `ranges` translation of a PCI host bridge: PCI bus addresses
/// `[bus_base, bus_base + size)` appear to the CPU at `cpu_base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciWindow {
    pub cpu_base: u64,
    pub bus_base: u64,
    pub size: u64,
    /// `p` bit (bit 30) of the entry's `phys.hi` cell.
    pub prefetchable: bool,
}

/// The windows of one `ranges` property, first entry of each space wins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciRanges {
    /// Space code `01`: I/O space.
    pub io: Option<PciWindow>,
    /// Space code `10`: 32-bit memory space.
    pub mem32: Option<PciWindow>,
    /// Space code `11`: 64-bit memory space.
    pub mem64: Option<PciWindow>,
}

/// A `pci-host-ecam-generic` host bridge as its DTB node describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciHost {
    /// ECAM window (`reg`, first entry, parent's cells).
    pub ecam_base: u64,
    pub ecam_size: u64,
    pub io: Option<PciWindow>,
    pub mem32: Option<PciWindow>,
    pub mem64: Option<PciWindow>,
    /// The highest CPU physical address (inclusive) the functions behind the
    /// bridge can DMA to, from its `dma-ranges` ([`dma_ranges_limit`]);
    /// `u64::MAX` when the node has none or it restricts nothing,
    /// [`DMA_UNREACHABLE`] when it translates or offsets the bus.
    pub dma_mask: u64,
}

/// Read `cells` (1 or 2) big-endian cells at `off` of `b` as one number.
fn cells_at(b: &[u8], off: usize, cells: u32) -> Option<u64> {
    let n = cells as usize * 4;
    let bytes = b.get(off..off.checked_add(n)?)?;
    match cells {
        1 => Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64),
        2 => Some(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => None,
    }
}

/// First `(address, size)` pair of a `reg` value, or `None` if the cell
/// counts are not 1 or 2 or the value is shorter than one pair.
pub fn decode_reg_first(reg: &[u8], ac: u32, sc: u32) -> Option<(u64, u64)> {
    if !matches!(ac, 1 | 2) || !matches!(sc, 1 | 2) {
        return None;
    }
    let base = cells_at(reg, 0, ac)?;
    let size = cells_at(reg, ac as usize * 4, sc)?;
    Some((base, size))
}

/// Decode a PCI host bridge's `ranges` (PCI bus binding, IEEE 1275):
/// each entry is `phys.hi phys.mid phys.lo` (the node's `#address-cells`,
/// which must be 3), the CPU address (`parent_ac` cells, 1 or 2) and the
/// size (`child_sc` cells, 1 or 2). `phys.hi` bits 25:24 are the space code
/// (`00` configuration, `01` I/O, `10` 32-bit memory, `11` 64-bit memory),
/// bit 30 the prefetchable flag; `phys.mid:phys.lo` is the bus address.
///
/// Configuration-space entries and a trailing partial entry are ignored;
/// cell counts outside the binding decode as no windows at all.
pub fn decode_pci_ranges(ranges: &[u8], child_ac: u32, parent_ac: u32, child_sc: u32) -> PciRanges {
    let mut out = PciRanges::default();
    if child_ac != 3 || !matches!(parent_ac, 1 | 2) || !matches!(child_sc, 1 | 2) {
        return out;
    }
    let entry = (3 + parent_ac + child_sc) as usize * 4;
    let mut off = 0usize;
    while off + entry <= ranges.len() {
        let e = &ranges[off..off + entry];
        off += entry;
        let hi = u32::from_be_bytes([e[0], e[1], e[2], e[3]]);
        let (Some(bus_base), Some(cpu_base), Some(size)) = (
            cells_at(e, 4, 2),
            cells_at(e, 12, parent_ac),
            cells_at(e, 12 + parent_ac as usize * 4, child_sc),
        ) else {
            continue;
        };
        let w = PciWindow { cpu_base, bus_base, size, prefetchable: hi & (1 << 30) != 0 };
        let slot = match (hi >> 24) & 3 {
            1 => &mut out.io,
            2 => &mut out.mem32,
            3 => &mut out.mem64,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(w);
        }
    }
    out
}

/// What [`dma_ranges_limit`] returns for a `dma-ranges` it cannot express as
/// "the device reaches everything at or below the mask": the mask under which
/// no block of any size lies. An allocation under it is refused, so the
/// device is not used rather than handed addresses it would resolve to the
/// wrong memory.
pub const DMA_UNREACHABLE: u64 = 0;

/// The highest CPU physical address (inclusive) a device behind a bus with
/// this `dma-ranges` can reach, for a bus that maps bus addresses to the same
/// CPU addresses ([`dma_ranges_window`] with no offset): the largest
/// `size - 1` of its entries. `u64::MAX` when the property restricts nothing,
/// [`DMA_UNREACHABLE`] when it translates (a PCI host bridge's inbound
/// windows are read this way: its devices are given CPU addresses).
pub fn dma_ranges_limit(ranges: &[u8], child_ac: u32, parent_ac: u32, size_cells: u32) -> u64 {
    match dma_ranges_window(ranges, child_ac, parent_ac, size_cells) {
        (limit, 0) => limit,
        _ => DMA_UNREACHABLE,
    }
}

/// What a device behind a bus with this `dma-ranges` can reach, as `(limit,
/// offset)`: `limit` the highest CPU physical address (inclusive), `offset`
/// what the bus adds to a CPU address to give the device's (bus address =
/// CPU address + offset, wrapping). Devicetree `dma-ranges`: `child-bus-address
/// parent-bus-address size` per entry, the child address in the node's own
/// `#address-cells`, the parent address in its parent's, the size in its
/// `#size-cells`; for a PCI host bridge the child address is the 3 cells of
/// PCI, whose high cell holds the space flags and is not an address.
///
/// `(u64::MAX, 0)` when the property restricts nothing: empty (the identity),
/// no complete entry, or cell counts outside the binding. A window must start
/// at CPU address 0 and every entry must move addresses by the same offset:
/// the Raspberry Pi's `<0xc0000000 0x0 0x3f000000>` (RAM seen by the
/// VideoCore bus at 0xc0000000) is `(0x3eff_ffff, 0xc000_0000)`. Anything
/// else (a window that starts above 0, so memory under it is out of reach;
/// two entries with different offsets) is `(DMA_UNREACHABLE, 0)`: the
/// refusal is explicit, not a window the domain would misapply.
pub fn dma_ranges_window(ranges: &[u8], child_ac: u32, parent_ac: u32, size_cells: u32) -> (u64, u64) {
    if !(1..=3).contains(&child_ac) || !(1..=2).contains(&parent_ac) || !(1..=2).contains(&size_cells) {
        return (u64::MAX, 0);
    }
    let entry = (child_ac + parent_ac + size_cells) as usize * 4;
    // A PCI child address is `phys.hi phys.mid phys.lo`: the address is the
    // last two cells.
    let (child_off, child_cells) = if child_ac == 3 { (4, 2) } else { (0, child_ac) };
    let mut window: Option<(u64, u64)> = None;
    for e in ranges.chunks_exact(entry) {
        let (Some(child), Some(parent), Some(size)) = (
            cells_at(e, child_off, child_cells),
            cells_at(e, child_ac as usize * 4, parent_ac),
            cells_at(e, (child_ac + parent_ac) as usize * 4, size_cells),
        ) else {
            continue;
        };
        if size == 0 {
            continue;
        }
        let offset = child.wrapping_sub(parent);
        if parent != 0 || window.is_some_and(|(_, o)| o != offset) {
            return (DMA_UNREACHABLE, 0);
        }
        let top = size - 1;
        window = Some((window.map_or(top, |(l, _)| l.max(top)), offset));
    }
    window.unwrap_or((u64::MAX, 0))
}

/// The first node whose `compatible` names `pci-host-ecam-generic` and whose
/// `reg` decodes, or `None` (invalid header, no such node). QEMU `virt`
/// carries one on both ISAs: `pci@30000000` under `/soc` on riscv64,
/// `pcie@10000000` at the root on aarch64 (whose ECAM `reg` sits above
/// 4 GiB with `highmem-ecam`).
///
/// A new function, not a [`DtbInfo`] field, for the reason [`dtb_cpu_regs`]
/// gives.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_pci_host(ptr: *const u8) -> Option<PciHost> {
    if ptr.is_null() {
        return None;
    }
    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.magic != FDT_MAGIC || hdr.version < 16 {
        return None;
    }
    let totalsize = hdr.totalsize as usize;
    if totalsize < FDT_HEADER_SIZE || totalsize > MAX_DTB_SIZE {
        return None;
    }
    let struct_off = hdr.off_dt_struct as usize;
    if struct_off >= totalsize {
        return None;
    }
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
    if strings_end > totalsize {
        return None;
    }

    let mut walker = Walker {
        base: ptr,
        struct_off,
        strings_off,
        strings_end,
        totalsize,
        cursor: 0,
        depth: 0,
        info: DtbInfo::zeroed(),
        in_memory: false,
        in_cpus: false,
        in_cpu_child: false,
        in_cpu0: false,
        cpu_isa: None,
        cpus_isa: !0,
        cpus_isa_seen: false,
        in_uart: false,
        in_intc: false,
        aia_kind: 0,
        aia_reg: 0,
        aia_num_field: 0,
        aia_has_children: false,
        aia_s_ext: false,
        aia_guest_bits: 0,
        intc_is_plic: false,
        address_cells: 2,
        size_cells: 1,
        cells_stack: [(2, 1); 8],
        uart_depth: 0,
        intc_depth: 0,
        cpu_reg: [0u64; MAX_CPU_REG],
        cpu_reg_count: 0,
        cpu_disabled: false,
        cpu_reg_taken: false,
        pci: PciScratch::NEW,
        pci_host: None,
        #[cfg(not(target_arch = "riscv64"))]
        con: ConsoleScratch::NEW,
        #[cfg(not(target_arch = "riscv64"))]
        pl011: None,
    };
    walker.walk();
    // As `dtb_pl011_irq`: a walk that stopped inside the node still commits
    // what it read in full.
    walker.pci_commit();
    walker.pci_host
}

/// A PL011's interrupt as its DTB node describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pl011Irq {
    /// The node's `reg` address (first cell group).
    pub base: usize,
    /// GIC INTID: `32 + n` for the specifier `<GIC_SPI n flags>`.
    pub intid: u32,
    /// Edge-triggered (`flags & 0xf` is 1 or 2); level otherwise (4 or 8).
    pub edge: bool,
}

/// Decode one 3-cell GICv3 interrupt specifier (`arm,gic-v3` binding:
/// `<type number flags>`) into `(INTID, edge)`. Only SPIs (type 0) are
/// accepted: a PPI (type 1) is per-PE and routed through the redistributor,
/// which is not what a console line is. SPI numbers run 0..=987 (INTIDs
/// 32..=1019); 1020..=1023 are special INTIDs. The trigger nibble must be
/// one of the four values the binding defines.
pub fn decode_gic_spi(cells: Option<[u32; 3]>) -> Option<(u32, bool)> {
    let [ty, num, flags] = cells?;
    if ty != 0 || num > 987 {
        return None;
    }
    let edge = match flags & 0xf {
        1 | 2 => true,
        4 | 8 => false,
        _ => return None,
    };
    Some((32 + num, edge))
}

/// Decode the first 3-cell GIC specifier of a PMU node's `interrupts` into
/// its INTID, when it is a PPI (type 1, number 0..=15: INTID `16 + n`). The
/// PMU's overflow interrupt is per PE; a PMU wired to SPIs (one per CPU,
/// with `interrupt-affinity`) or to another controller (a 1- or 2-cell
/// specifier) is not decoded here. `len` is the property's length in bytes.
pub fn decode_gic_ppi(len: usize, cells: [u32; 3]) -> Option<u32> {
    let [ty, num, _flags] = cells;
    if len < 12 || len % 12 != 0 || ty != 1 || num > 15 {
        return None;
    }
    Some(16 + num)
}

/// The PMU's overflow interrupt (a GIC PPI INTID) from the first enabled
/// node whose `compatible` names an Arm PMU (`arm,armv8-pmuv3`, or an
/// `arm,cortex-*-pmu` / `arm,neoverse-*-pmu` core binding), when
/// [`decode_gic_ppi`] accepts its `interrupts`; `None` otherwise (no such
/// node, an SPI-wired PMU, a non-GIC parent such as the Raspberry Pi 3's
/// local interrupt controller).
///
/// # Safety
/// Same precondition as [`dtb_parse`].
#[cfg(not(target_arch = "riscv64"))]
pub unsafe fn dtb_pmu_ppi(ptr: *const u8) -> Option<u32> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    // Per open node: names an Arm PMU, disabled, the `interrupts` property.
    let mut st = [(false, false, 0usize, 0usize); IRQ_SCAN_DEPTH];
    let mut depth = 0usize;
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                depth += 1;
                if depth >= IRQ_SCAN_DEPTH {
                    return None;
                }
                st[depth] = (false, false, 0, 0);
            }
            Some(Tok::End) => {
                if depth == 0 {
                    return None;
                }
                let (pmu, disabled, ioff, ilen) = st[depth];
                if pmu && !disabled && ilen >= 12 {
                    let cells = unsafe { [c.be32(ioff, 0), c.be32(ioff, 1), c.be32(ioff, 2)] };
                    if let Some(intid) = decode_gic_ppi(ilen, cells) {
                        return Some(intid);
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= IRQ_SCAN_DEPTH {
                    continue;
                }
                unsafe {
                    if c.name_is(name, b"compatible") {
                        st[depth].0 = is_arm_pmu(c.bytes(off, len));
                    } else if c.name_is(name, b"status") {
                        st[depth].1 = !compatible_has(c.bytes(off, len), b"okay");
                    } else if c.name_is(name, b"interrupts") {
                        st[depth].2 = off;
                        st[depth].3 = len;
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => return None,
        }
    }
}

/// Does a `compatible` list name an Arm PMU binding: `arm,armv8-pmuv3`, or
/// a vendor-`arm` core's `arm,<core>-pmu`?
pub fn is_arm_pmu(prop: &[u8]) -> bool {
    prop.split(|&b| b == 0).any(|s| {
        s == b"arm,armv8-pmuv3" || (s.starts_with(b"arm,") && s.ends_with(b"-pmu") && s.len() > 8)
    })
}

// ---------------------------------------------------------------
// Interrupt trigger types
// ---------------------------------------------------------------

/// The interrupt controller whose lines [`dtb_irq_triggers`] decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqController {
    /// The `arm,gic-v3` distributor: 3-cell specifiers `<type number flags>`;
    /// only SPIs (type 0, line = 32 + number) are recorded.
    GicV3,
    /// The `arm,gic-400` / `arm,cortex-a15-gic` distributor (GICv2): the same
    /// 3-cell specifiers as [`Self::GicV3`].
    GicV2,
    /// The S-domain `riscv,aplic` (the one without `riscv,children`):
    /// 2-cell specifiers `<source flags>`.
    AplicS,
}

/// Lines a DTB describes on one interrupt controller and their trigger, one
/// bit per line 0..1023. A line no `interrupts` property names is not
/// `described`, and its trigger is unknown ([`IrqTriggers::edge`] = `None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqTriggers {
    /// Bit set: some node's `interrupts` names this line.
    pub described: [u32; 32],
    /// Bit set: that specifier's trigger nibble is edge (1 rising, 2
    /// falling); clear: level (4 high, 8 low).
    pub edge_bits: [u32; 32],
}

impl IrqTriggers {
    /// Nothing described.
    pub const EMPTY: Self = Self { described: [0; 32], edge_bits: [0; 32] };

    /// `Some(true)` edge, `Some(false)` level, `None` for a line the DTB does
    /// not describe on this controller (or outside 0..1023).
    pub const fn edge(&self, line: u32) -> Option<bool> {
        if line >= 1024 {
            return None;
        }
        let (w, b) = ((line / 32) as usize, 1u32 << (line % 32));
        if self.described[w] & b == 0 {
            None
        } else {
            Some(self.edge_bits[w] & b != 0)
        }
    }

    /// How many lines are described, and how many of those are edge.
    pub fn counts(&self) -> (u32, u32) {
        let d = self.described.iter().map(|w| w.count_ones()).sum();
        let e = self.edge_bits.iter().map(|w| w.count_ones()).sum();
        (d, e)
    }

    fn record(&mut self, line: u32, edge: bool) {
        if line >= 1024 {
            return;
        }
        let (w, b) = ((line / 32) as usize, 1u32 << (line % 32));
        self.described[w] |= b;
        if edge {
            self.edge_bits[w] |= b;
        } else {
            self.edge_bits[w] &= !b;
        }
    }
}

/// Decode a trigger nibble: `Some(edge)` for the four values the GIC and
/// APLIC bindings define (1/2 edge, 4/8 level), `None` otherwise.
pub const fn decode_trigger_flags(flags: u32) -> Option<bool> {
    match flags & 0xf {
        1 | 2 => Some(true),
        4 | 8 => Some(false),
        _ => None,
    }
}

/// Deepest node nesting [`dtb_irq_triggers`] follows; a deeper node ends the
/// scan with what was decoded so far.
const IRQ_SCAN_DEPTH: usize = 16;

/// One structure-block token, bounds-checked against the blob.
enum Tok {
    Begin,
    End,
    /// `(name offset into the strings block, payload offset, payload length)`.
    Prop(u32, usize, usize),
    Nop,
}

/// A bounded cursor over the structure block: every read is proved inside
/// `totalsize` with checked arithmetic first (the same discipline as
/// `Walker::walk`), and anything malformed ends the scan (`None`).
struct TokCursor {
    base: *const u8,
    struct_off: usize,
    strings_off: usize,
    strings_end: usize,
    totalsize: usize,
    cursor: usize,
    /// Where the name of the node `next` opened last starts, and its length.
    name_off: usize,
    name_len: usize,
}

impl TokCursor {
    unsafe fn new(ptr: *const u8) -> Option<Self> {
        if ptr.is_null() {
            return None;
        }
        let hdr = unsafe { parse_header(ptr) }?;
        if hdr.version < 16 {
            return None;
        }
        let totalsize = hdr.totalsize as usize;
        if totalsize < FDT_HEADER_SIZE || totalsize > MAX_DTB_SIZE {
            return None;
        }
        let struct_off = hdr.off_dt_struct as usize;
        if struct_off >= totalsize {
            return None;
        }
        let strings_off = hdr.off_dt_strings as usize;
        let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
        if strings_end > totalsize {
            return None;
        }
        Some(Self { base: ptr, struct_off, strings_off, strings_end, totalsize, cursor: 0, name_off: 0, name_len: 0 })
    }

    fn rewind(&mut self) {
        self.cursor = 0;
    }

    /// The u32 at `cursor`, advancing past it; `None` if it is not inside the blob.
    unsafe fn u32_at_cursor(&mut self) -> Option<u32> {
        let off = self.struct_off.checked_add(self.cursor)?;
        if off.checked_add(4)? > self.totalsize {
            return None;
        }
        self.cursor += 4;
        Some(unsafe { read_be32(self.base, off) })
    }

    unsafe fn next(&mut self) -> Option<Tok> {
        match unsafe { self.u32_at_cursor() }? {
            FDT_BEGIN_NODE => {
                let name_off = self.struct_off.checked_add(self.cursor)?;
                let len = unsafe { strlen_bounded(self.base, name_off, self.totalsize) }?;
                let step = align4_checked(len.checked_add(1)?)?;
                self.cursor = self.cursor.checked_add(step)?;
                self.name_off = name_off;
                self.name_len = len;
                Some(Tok::Begin)
            }
            FDT_END_NODE => Some(Tok::End),
            FDT_PROP => {
                let len = unsafe { self.u32_at_cursor() }? as usize;
                let nameoff = unsafe { self.u32_at_cursor() }?;
                let data_off = self.struct_off.checked_add(self.cursor)?;
                if data_off.checked_add(len)? > self.totalsize {
                    return None;
                }
                self.cursor = self.cursor.checked_add(align4_checked(len)?)?;
                Some(Tok::Prop(nameoff, data_off, len))
            }
            FDT_NOP => Some(Tok::Nop),
            _ => None, // FDT_END or malformed
        }
    }

    /// The name of the node the last `Tok::Begin` opened (no NUL).
    unsafe fn node_name(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.base.add(self.name_off), self.name_len) }
    }

    unsafe fn name_is(&self, nameoff: u32, needle: &[u8]) -> bool {
        match self.strings_off.checked_add(nameoff as usize) {
            Some(off) if off < self.strings_end => unsafe {
                streq(self.base, off, self.strings_end, needle)
            },
            _ => false,
        }
    }

    unsafe fn be32(&self, data_off: usize, index: usize) -> u32 {
        unsafe { read_be32(self.base, data_off + 4 * index) }
    }

    unsafe fn bytes(&self, data_off: usize, len: usize) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.base.add(data_off), len) }
    }
}

/// The trigger type of every line `ctrl` receives, from the `interrupts`
/// properties of the nodes whose effective `interrupt-parent` (their own, or
/// the nearest ancestor's) is that controller. `None` for a blob this cannot
/// read or one without that controller.
///
/// Two passes over the structure block. The first finds the controller: a
/// node with `interrupt-controller` whose `compatible` names it (for
/// [`IrqController::AplicS`], the `riscv,aplic` node without
/// `riscv,children`), its `phandle` and `#interrupt-cells` (3 for the GIC, 2
/// for the APLIC; anything else is refused). The second decodes. A node's
/// properties precede its subnodes in an FDT, so a child inherits its
/// parent's final `interrupt-parent`; within one node `interrupt-parent` may
/// follow `interrupts` (QEMU's riscv64 `virt` writes it after), so each
/// node's `interrupts` is decoded at its end. `interrupts-extended` is not
/// read. A specifier with an undefined trigger nibble is skipped.
///
/// A PLIC has no trigger configuration and its binding carries none
/// (`#interrupt-cells = 1`), so there is no PLIC variant.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_irq_triggers(ptr: *const u8, ctrl: IrqController) -> Option<IrqTriggers> {
    let mut c = unsafe { TokCursor::new(ptr) }?;

    // Pass 1: the controller's phandle and #interrupt-cells.
    let (want, not_if): (&[&[u8]], &[u8]) = match ctrl {
        IrqController::GicV3 => (&[b"arm,gic-v3".as_slice()], b""),
        IrqController::GicV2 => (&[b"arm,gic-400".as_slice(), b"arm,cortex-a15-gic"], b""),
        IrqController::AplicS => (&[b"riscv,aplic".as_slice()], b"riscv,children"),
    };
    let (mut phandle, mut cells) = (0u32, 0u32);
    {
        // Per open node: (is controller, compatible matches, excluded, phandle, cells).
        let mut st = [(false, false, false, 0u32, 0u32); IRQ_SCAN_DEPTH];
        let mut depth = 0usize;
        loop {
            match unsafe { c.next() } {
                Some(Tok::Begin) => {
                    depth += 1;
                    if depth >= IRQ_SCAN_DEPTH {
                        break;
                    }
                    st[depth] = (false, false, false, 0, 0);
                }
                Some(Tok::End) => {
                    if depth == 0 {
                        break;
                    }
                    if depth < IRQ_SCAN_DEPTH {
                        let (ic, compat, excluded, ph, ce) = st[depth];
                        if ic && compat && !excluded && ph != 0 && phandle == 0 {
                            phandle = ph;
                            cells = ce;
                        }
                    }
                    depth -= 1;
                }
                Some(Tok::Prop(name, off, len)) => {
                    if depth == 0 || depth >= IRQ_SCAN_DEPTH {
                        continue;
                    }
                    let n = &mut st[depth];
                    unsafe {
                        if c.name_is(name, b"interrupt-controller") {
                            n.0 = true;
                        } else if c.name_is(name, b"compatible") {
                            n.1 = want.iter().any(|w| compatible_has(c.bytes(off, len), w));
                        } else if !not_if.is_empty() && c.name_is(name, not_if) {
                            n.2 = true;
                        } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                            n.3 = c.be32(off, 0);
                        } else if len == 4 && c.name_is(name, b"#interrupt-cells") {
                            n.4 = c.be32(off, 0);
                        }
                    }
                }
                Some(Tok::Nop) => {}
                None => break,
            }
        }
    }
    let expect_cells = match ctrl {
        IrqController::GicV3 | IrqController::GicV2 => 3,
        IrqController::AplicS => 2,
    };
    if phandle == 0 || cells != expect_cells {
        return None;
    }

    // Pass 2: decode every node whose effective interrupt-parent is it.
    c.rewind();
    let mut out = IrqTriggers::EMPTY;
    // Per open node: effective interrupt-parent, and its own `interrupts`.
    let mut parent = [0u32; IRQ_SCAN_DEPTH];
    let mut irqs = [(0usize, 0usize); IRQ_SCAN_DEPTH];
    let mut depth = 0usize;
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                depth += 1;
                if depth >= IRQ_SCAN_DEPTH {
                    break;
                }
                parent[depth] = parent[depth - 1];
                irqs[depth] = (0, 0);
            }
            Some(Tok::End) => {
                if depth == 0 {
                    break;
                }
                let (off, len) = irqs[depth];
                let stride = 4 * cells as usize;
                if len != 0 && parent[depth] == phandle && len % stride == 0 {
                    for i in 0..len / stride {
                        let cell = |k: usize| unsafe { c.be32(off, i * cells as usize + k) };
                        let decoded = match ctrl {
                            IrqController::GicV3 | IrqController::GicV2 => match (cell(0), cell(1)) {
                                (0, num) if num <= 987 => {
                                    decode_trigger_flags(cell(2)).map(|e| (32 + num, e))
                                }
                                _ => None,
                            },
                            IrqController::AplicS => {
                                decode_trigger_flags(cell(1)).map(|e| (cell(0), e))
                            }
                        };
                        if let Some((line, edge)) = decoded {
                            out.record(line, edge);
                        }
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= IRQ_SCAN_DEPTH {
                    continue;
                }
                unsafe {
                    if len == 4 && c.name_is(name, b"interrupt-parent") {
                        parent[depth] = c.be32(off, 0);
                    } else if c.name_is(name, b"interrupts") {
                        irqs[depth] = (off, len);
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => break,
        }
    }
    Some(out)
}

// ---------------------------------------------------------------
// Public API
// ---------------------------------------------------------------

/// Parse the Flattened Device Tree blob at `ptr` and return a [`DtbInfo`]
/// with the extracted hardware description.
///
/// Returns `None` if the magic number does not match or the header is
/// obviously invalid.
///
/// # Safety
/// `ptr` must point to a valid, complete FDT blob that remains readable
/// for its entire `totalsize`.  The pointer does **not** need to be
/// aligned.
///
/// **At least [`FDT_HEADER_SIZE`] bytes at `ptr` must be readable.** This
/// is the caller's guarantee and the one precondition this function cannot
/// check: `totalsize` — the bound every other read is validated against —
/// lives *inside* the header, so the header must be read before anything
/// is known about the blob's extent. Everything after that point is
/// defensive against a hostile or truncated blob; this first 40 bytes is
/// not, and cannot be.
pub unsafe fn dtb_parse(ptr: *const u8) -> Option<DtbInfo> {
    if ptr.is_null() {
        return None;
    }

    let hdr = parse_header(ptr)?;
    if hdr.magic != FDT_MAGIC {
        return None;
    }
    // Minimal sanity: version >= 16 (the oldest version we support).
    if hdr.version < 16 {
        return None;
    }

    // ---- Blob-extent validation -------------------------------------
    // Everything below is the *only* thing standing between a firmware-
    // supplied u32 and a walker that dereferences it. These are not
    // redundant with the per-read bounds inside the walker: the walker's
    // bounds are all expressed relative to `totalsize`, `strings_off` and
    // `strings_end`, so if those three are nonsense the per-read checks
    // faithfully permit nonsense.
    //
    // Concretely, the bug this closes: with off_dt_strings = 0xFFFF_F000
    // and size_dt_strings = 0x1000, `strings_end` became 0x1_0000_0000,
    // `prop_name_eq`'s "off < strings_end" guard passed, and the first
    // FDT_PROP token resolved its name ~4 GiB past the blob — outside
    // physical RAM on every target board, so a load access fault during
    // early boot with no working trap handler.

    let totalsize = hdr.totalsize as usize;
    // A blob smaller than its own header cannot be coherent.
    if totalsize < FDT_HEADER_SIZE {
        return None;
    }
    // See MAX_DTB_SIZE: clamps how far walk() may ever march.
    if totalsize > MAX_DTB_SIZE {
        return None;
    }

    // The structure block must start inside the blob; walk() bounds the
    // cursor relative to it, so an out-of-blob `struct_off` would make
    // every subsequent bound meaningless.
    let struct_off = hdr.off_dt_struct as usize;
    if struct_off >= totalsize {
        return None;
    }

    // The strings block must lie wholly inside the blob. `<=` (not `<`) is
    // correct and deliberate: a blob whose strings block runs exactly to
    // the last byte — the normal layout emitted by dtc — has
    // off_dt_strings + size_dt_strings == totalsize.
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = match strings_off.checked_add(hdr.size_dt_strings as usize) {
        Some(v) => v,
        // Two u32 cannot overflow a 64-bit usize, but this crate also
        // builds for 32-bit RISC-V targets where they trivially can — and
        // `overflow-checks = true` turns that into a panic, i.e. a board
        // reset. Check it rather than rely on the pointer width.
        None => return None,
    };
    if strings_end > totalsize {
        return None;
    }

    let mut walker = Walker {
        base: ptr,
        struct_off,
        strings_off,
        strings_end,
        totalsize,
        cursor: 0,
        depth: 0,
        info: DtbInfo::zeroed(),
        in_memory: false,
        in_cpus: false,
        in_cpu_child: false,
        in_cpu0: false,
        cpu_isa: None,
        cpus_isa: !0,
        cpus_isa_seen: false,
        in_uart: false,
        in_intc: false,
        aia_kind: 0,
        aia_reg: 0,
        aia_num_field: 0,
        aia_has_children: false,
        aia_s_ext: false,
        aia_guest_bits: 0,
        intc_is_plic: false,
        address_cells: 2,
        size_cells: 1,
        cells_stack: [(2, 1); 8],
        uart_depth: 0,
        intc_depth: 0,
        cpu_reg: [0u64; MAX_CPU_REG],
        cpu_reg_count: 0,
        cpu_disabled: false,
        cpu_reg_taken: false,
        pci: PciScratch::NEW,
        pci_host: None,
        #[cfg(not(target_arch = "riscv64"))]
        con: ConsoleScratch::NEW,
        #[cfg(not(target_arch = "riscv64"))]
        pl011: None,
    };

    walker.walk();
    // A walk that stopped inside a `cpu@` node still commits what it read.
    walker.commit_cpu_isa();
    let isa = if walker.cpus_isa_seen { walker.cpus_isa } else { 0 };
    apply_isa(&mut walker.info, isa);
    Some(walker.info)
}

/// Raw `reg` cell(s) of every `/cpus/cpu@N` node, in document order, into
/// `out` — capped at `out.len()`. Returns the total number of `cpu@` nodes
/// found (which may exceed `out.len()`, mirroring [`DtbInfo::num_cpus`]'s own
/// truncate-not-fail shape), or `None` if the blob's header is invalid.
///
/// A new function rather than a new [`DtbInfo`] field — see [`dtb_probe`]'s
/// own comment for why: the RISC-V boot path, which never calls this, gets
/// zero codegen delta, and this crate is `#[path]`-pulled whole into
/// `tests/host/regression-tests`, where a new struct field would need a matching
/// `use` at that pull site (`feedback-a-path-pulled-file-needs-a-seam-
/// entry.md`) — a new function needs none.
///
/// On aarch64, `reg` is the MPIDR affinity bits (`Aff2:Aff1:Aff0` in one
/// cell, or with `Aff3` folded in when `#address-cells` is 2) — unpack with
/// [`crate`]-external `azos_arch_aarch64::mpidr::mpidr_affinity_key`, not
/// here (this crate has no ISA dependency). On RISC-V it is the hart id
/// directly.
///
/// # Safety
/// Same precondition as [`dtb_parse`]: at least [`FDT_HEADER_SIZE`] bytes at
/// `ptr` must be readable, extending to the blob's own `totalsize` once that
/// is known.
pub unsafe fn dtb_cpu_regs(ptr: *const u8, out: &mut [u64]) -> Option<usize> {
    if ptr.is_null() {
        return None;
    }

    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.magic != FDT_MAGIC || hdr.version < 16 {
        return None;
    }

    let totalsize = hdr.totalsize as usize;
    if totalsize < FDT_HEADER_SIZE || totalsize > MAX_DTB_SIZE {
        return None;
    }

    let struct_off = hdr.off_dt_struct as usize;
    if struct_off >= totalsize {
        return None;
    }

    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = match strings_off.checked_add(hdr.size_dt_strings as usize) {
        Some(v) => v,
        None => return None,
    };
    if strings_end > totalsize {
        return None;
    }

    let mut walker = Walker {
        base: ptr,
        struct_off,
        strings_off,
        strings_end,
        totalsize,
        cursor: 0,
        depth: 0,
        info: DtbInfo::zeroed(),
        in_memory: false,
        in_cpus: false,
        in_cpu_child: false,
        in_cpu0: false,
        cpu_isa: None,
        cpus_isa: !0,
        cpus_isa_seen: false,
        in_uart: false,
        in_intc: false,
        aia_kind: 0,
        aia_reg: 0,
        aia_num_field: 0,
        aia_has_children: false,
        aia_s_ext: false,
        aia_guest_bits: 0,
        intc_is_plic: false,
        address_cells: 2,
        size_cells: 1,
        cells_stack: [(2, 1); 8],
        uart_depth: 0,
        intc_depth: 0,
        cpu_reg: [0u64; MAX_CPU_REG],
        cpu_reg_count: 0,
        cpu_disabled: false,
        cpu_reg_taken: false,
        pci: PciScratch::NEW,
        pci_host: None,
        #[cfg(not(target_arch = "riscv64"))]
        con: ConsoleScratch::NEW,
        #[cfg(not(target_arch = "riscv64"))]
        pl011: None,
    };

    walker.walk();
    let n = walker.cpu_reg_count.min(out.len());
    out[..n].copy_from_slice(&walker.cpu_reg[..n]);
    Some(walker.cpu_reg_count)
}

/// The first node whose `compatible` names `arm,pl011` and that carries a
/// `reg` and exactly one 3-cell GIC SPI specifier in `interrupts`, or `None`
/// (invalid header, no such node, or a specifier [`decode_gic_spi`]
/// refuses).
///
/// Matched by `compatible`, not by node name: QEMU `virt` names the node
/// `pl011@9000000`, which the `serial`/`uart` name match behind
/// [`DtbInfo::uart_base`] never sees. The caller is expected to compare
/// [`Pl011Irq::base`] with the UART it actually drives before wiring the
/// line.
///
/// A new function, not a [`DtbInfo`] field, for the reason [`dtb_cpu_regs`]
/// gives; not built for riscv64, which has no PL011.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
#[cfg(not(target_arch = "riscv64"))]
pub unsafe fn dtb_pl011_irq(ptr: *const u8) -> Option<Pl011Irq> {
    if ptr.is_null() {
        return None;
    }
    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.magic != FDT_MAGIC || hdr.version < 16 {
        return None;
    }
    let totalsize = hdr.totalsize as usize;
    if totalsize < FDT_HEADER_SIZE || totalsize > MAX_DTB_SIZE {
        return None;
    }
    let struct_off = hdr.off_dt_struct as usize;
    if struct_off >= totalsize {
        return None;
    }
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
    if strings_end > totalsize {
        return None;
    }

    let mut walker = Walker {
        base: ptr,
        struct_off,
        strings_off,
        strings_end,
        totalsize,
        cursor: 0,
        depth: 0,
        info: DtbInfo::zeroed(),
        in_memory: false,
        in_cpus: false,
        in_cpu_child: false,
        in_cpu0: false,
        cpu_isa: None,
        cpus_isa: !0,
        cpus_isa_seen: false,
        in_uart: false,
        in_intc: false,
        aia_kind: 0,
        aia_reg: 0,
        aia_num_field: 0,
        aia_has_children: false,
        aia_s_ext: false,
        aia_guest_bits: 0,
        intc_is_plic: false,
        address_cells: 2,
        size_cells: 1,
        cells_stack: [(2, 1); 8],
        uart_depth: 0,
        intc_depth: 0,
        cpu_reg: [0u64; MAX_CPU_REG],
        cpu_reg_count: 0,
        cpu_disabled: false,
        cpu_reg_taken: false,
        pci: PciScratch::NEW,
        pci_host: None,
        con: ConsoleScratch::NEW,
        pl011: None,
    };
    walker.walk();
    // A blob whose structure block ends without closing the node leaves
    // the last one uncommitted; `walk` stopping early is not a reason to
    // ignore what was fully read.
    walker.con_commit();
    walker.pl011
}

/// `/chosen/bootargs`, the kernel command line, copied into `out` (cut to
/// its length; the terminating NUL is not copied). Returns the number of
/// bytes copied, or `None` for an invalid header, a malformed structure
/// block, or no such property. A walk of its own, not a [`DtbInfo`] field:
/// only `kernel_main` reads it, once.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_bootargs(ptr: *const u8, out: &mut [u8]) -> Option<usize> {
    if ptr.is_null() {
        return None;
    }
    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.magic != FDT_MAGIC || hdr.version < 16 {
        return None;
    }
    let end = hdr.totalsize as usize;
    if end < FDT_HEADER_SIZE || end > MAX_DTB_SIZE {
        return None;
    }
    let mut off = hdr.off_dt_struct as usize;
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
    if off >= end || strings_end > end {
        return None;
    }
    // Depth 1 is the root node, so `/chosen` opens at depth 2.
    let (mut depth, mut in_chosen) = (0usize, false);
    loop {
        if off.checked_add(4)? > end {
            return None;
        }
        let tok = unsafe { read_be32(ptr, off) };
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let n = unsafe { strlen_bounded(ptr, off, end) }?;
                depth += 1;
                in_chosen = depth == 2 && unsafe { streq(ptr, off, end, b"chosen") };
                off = align4_checked(off + n + 1)?;
            }
            FDT_END_NODE => {
                if depth == 2 {
                    in_chosen = false;
                }
                depth = depth.checked_sub(1)?;
            }
            FDT_PROP => {
                if off.checked_add(8)? > end {
                    return None;
                }
                let len = unsafe { read_be32(ptr, off) } as usize;
                let name = strings_off.checked_add(unsafe { read_be32(ptr, off + 4) } as usize)?;
                off += 8;
                if off.checked_add(len)? > end {
                    return None;
                }
                if in_chosen && name < strings_end && unsafe { streq(ptr, name, strings_end, b"bootargs") } {
                    let mut n = len;
                    while n > 0 && unsafe { *ptr.add(off + n - 1) } == 0 {
                        n -= 1;
                    }
                    let n = n.min(out.len());
                    for (i, b) in out[..n].iter_mut().enumerate() {
                        *b = unsafe { *ptr.add(off + i) };
                    }
                    return Some(n);
                }
                off = align4_checked(off + len)?;
            }
            FDT_NOP => {}
            _ => return None,
        }
    }
}

/// The value of property `prop` of the child of the root named `node`
/// (`chosen`, `aliases`), as `(offset, length)` into the blob, the trailing
/// NULs cut. `None` for a malformed blob or no such property.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
unsafe fn root_child_prop(ptr: *const u8, node: &[u8], prop: &[u8]) -> Option<(usize, usize)> {
    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.magic != FDT_MAGIC || hdr.version < 16 {
        return None;
    }
    let end = hdr.totalsize as usize;
    if end < FDT_HEADER_SIZE || end > MAX_DTB_SIZE {
        return None;
    }
    let mut off = hdr.off_dt_struct as usize;
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
    if off >= end || strings_end > end {
        return None;
    }
    let (mut depth, mut inside) = (0usize, false);
    loop {
        if off.checked_add(4)? > end {
            return None;
        }
        let tok = unsafe { read_be32(ptr, off) };
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let n = unsafe { strlen_bounded(ptr, off, end) }?;
                depth += 1;
                inside = depth == 2 && unsafe { streq(ptr, off, end, node) };
                off = align4_checked(off + n + 1)?;
            }
            FDT_END_NODE => {
                if depth == 2 {
                    inside = false;
                }
                depth = depth.checked_sub(1)?;
            }
            FDT_PROP => {
                if off.checked_add(8)? > end {
                    return None;
                }
                let len = unsafe { read_be32(ptr, off) } as usize;
                let name = strings_off.checked_add(unsafe { read_be32(ptr, off + 4) } as usize)?;
                off += 8;
                if off.checked_add(len)? > end {
                    return None;
                }
                if inside && name < strings_end && unsafe { streq(ptr, name, strings_end, prop) } {
                    let mut n = len;
                    while n > 0 && unsafe { *ptr.add(off + n - 1) } == 0 {
                        n -= 1;
                    }
                    return Some((off, n));
                }
                off = align4_checked(off + len)?;
            }
            FDT_NOP => {}
            _ => return None,
        }
    }
}

/// The node `/chosen/stdout-path` names: the console the firmware chose.
/// Returns the node's offset in the structure block, the number
/// [`DtDevice::dt_node`] carries, so the caller finds the device among
/// [`dtb_devices`]'s.
///
/// The property is a full path (`/soc/serial@7e215040`) or the name of an
/// `/aliases` property holding one (`serial1`), either followed by `:` and
/// the line settings (`115200n8`), which are not read. `None` for a malformed
/// blob, no `stdout-path`, an alias `/aliases` does not define, or a path no
/// node of the tree has.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_stdout_node(ptr: *const u8) -> Option<u32> {
    if ptr.is_null() {
        return None;
    }
    let (off, len) = unsafe { root_child_prop(ptr, b"chosen", b"stdout-path") }?;
    // SAFETY: `root_child_prop` bounds-checked `off..off + len` against the blob.
    let value = unsafe { core::slice::from_raw_parts(ptr.add(off), len) };
    let spec = value.split(|&b| b == b':').next()?;
    let path = if spec.first() == Some(&b'/') {
        spec
    } else {
        // An alias: `/aliases` holds the path under the alias's name. The
        // name is compared NUL-terminated, so it is copied out with one.
        let mut name = [0u8; 32];
        if spec.is_empty() || spec.len() >= name.len() {
            return None;
        }
        name[..spec.len()].copy_from_slice(spec);
        let (aoff, alen) = unsafe { root_child_prop(ptr, b"aliases", &name[..spec.len()]) }?;
        // SAFETY: as above.
        unsafe { core::slice::from_raw_parts(ptr.add(aoff), alen) }
    };
    unsafe { node_at_path(ptr, path) }
}

/// Property `prop` of the node whose `FDT_BEGIN_NODE` token is at structure
/// offset `node` (a [`DtDevice::dt_node`], 0 for the root): the node's own
/// properties, not its children's, as a slice of the blob. `None` for a
/// malformed blob, an offset that is not a node, or no such property.
///
/// # Safety
/// Same precondition as [`dtb_parse`]; the slice borrows the blob for `'a`.
pub unsafe fn dtb_node_prop<'a>(ptr: *const u8, node: u32, prop: &[u8]) -> Option<&'a [u8]> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    c.cursor = node as usize;
    if !matches!(unsafe { c.next() }?, Tok::Begin) {
        return None;
    }
    loop {
        match unsafe { c.next() }? {
            Tok::Prop(name, off, len) if unsafe { c.name_is(name, prop) } => {
                // SAFETY: `next` bounds-checked `off..off + len` against the blob.
                return Some(unsafe { core::slice::from_raw_parts(ptr.add(off), len) });
            }
            Tok::Prop(..) | Tok::Nop => {}
            Tok::Begin | Tok::End => return None,
        }
    }
}

/// The first cell of property `prop` of the node at `node` ([`dtb_node_prop`]).
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_node_u32(ptr: *const u8, node: u32, prop: &[u8]) -> Option<u32> {
    let v = unsafe { dtb_node_prop(ptr, node, prop) }?;
    Some(u32::from_be_bytes(v.get(..4)?.try_into().ok()?))
}

/// Harts a [`PlicContexts`] can name.
pub const PLIC_HARTS: usize = 64;

/// RISC-V cause of the supervisor external interrupt: the S-mode line of a
/// PLIC context in `interrupts-extended`.
const CAUSE_S_EXT: u32 = 9;

/// A PLIC's sources and the supervisor context of every hart it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlicContexts {
    /// `riscv,ndev`: the highest source number; 0 when the node has none.
    pub ndev: u32,
    /// `(hart id, context)` for every `interrupts-extended` entry whose
    /// controller is a CPU's and whose cause is the S-mode external line, in
    /// context order.
    pub s: [(u32, u16); PLIC_HARTS],
    pub n: u8,
}

impl PlicContexts {
    /// The S-mode context of `hart`, `None` when the PLIC serves it none (the
    /// JH7110's S7 monitor core, a hart past the controller).
    pub fn of(&self, hart: u32) -> Option<u16> {
        self.s[..self.n as usize].iter().find(|&&(h, _)| h == hart).map(|&(_, c)| c)
    }
}

/// The first PLIC's (`riscv,plic0`, `sifive,plic-1.0.0`) context map, from
/// its `interrupts-extended`: entry `i` is context `i`, and an entry naming a
/// CPU's interrupt controller (the `interrupt-controller` child of a
/// `/cpus/cpu@N` node, by `phandle`) with cause 9 is that hart's S-mode
/// context. Each entry is two cells: the CPU controllers' `#interrupt-cells`
/// is 1. `None` for a malformed blob or no PLIC.
///
/// Two passes: the CPUs' controller phandles, then the PLIC node, whose
/// properties are read at its end (their order is the writer's).
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_plic_contexts(ptr: *const u8) -> Option<PlicContexts> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let mut intc: [(u32, u32); PLIC_HARTS] = [(0, 0); PLIC_HARTS];
    let mut n_intc = 0usize;
    let (mut depth, mut cpus_depth, mut cpu_depth) = (0usize, 0usize, 0usize);
    let (mut hart, mut phandle, mut is_intc) = (None::<u32>, None::<u32>, false);
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                depth += 1;
                let name = unsafe { c.node_name() };
                if depth == 2 && name == b"cpus" {
                    cpus_depth = depth;
                } else if cpus_depth != 0 && depth == cpus_depth + 1 && name.starts_with(b"cpu@") {
                    cpu_depth = depth;
                    hart = None;
                } else if cpu_depth != 0 && depth == cpu_depth + 1 {
                    phandle = None;
                    is_intc = false;
                }
            }
            Some(Tok::Prop(name, off, len)) => {
                if cpu_depth != 0 && depth == cpu_depth && unsafe { c.name_is(name, b"reg") } && len >= 4 {
                    hart = Some(unsafe { c.be32(off, len / 4 - 1) });
                } else if cpu_depth != 0 && depth == cpu_depth + 1 {
                    if unsafe { c.name_is(name, b"phandle") } && len == 4 {
                        phandle = Some(unsafe { c.be32(off, 0) });
                    } else if unsafe { c.name_is(name, b"interrupt-controller") } {
                        is_intc = true;
                    }
                }
            }
            Some(Tok::End) => {
                if cpu_depth != 0 && depth == cpu_depth + 1 {
                    if let (true, Some(p), Some(h)) = (is_intc, phandle, hart) {
                        if n_intc < intc.len() {
                            intc[n_intc] = (p, h);
                            n_intc += 1;
                        }
                    }
                } else if depth == cpu_depth {
                    cpu_depth = 0;
                } else if depth == cpus_depth {
                    cpus_depth = 0;
                }
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    break;
                }
            }
            Some(Tok::Nop) => {}
            None => return None,
        }
    }
    c.rewind();
    let mut depth = 0usize;
    let mut stack: [(bool, u32, usize, usize); 16] = [(false, 0, 0, 0); 16];
    loop {
        match unsafe { c.next() }? {
            Tok::Begin => {
                depth += 1;
                if let Some(e) = stack.get_mut(depth) {
                    *e = (false, 0, 0, 0);
                }
            }
            Tok::Prop(name, off, len) => {
                let Some(e) = stack.get_mut(depth) else { continue };
                if unsafe { c.name_is(name, b"compatible") } {
                    let v = unsafe { c.bytes(off, len) };
                    e.0 = compatible_has(v, b"riscv,plic0") || compatible_has(v, b"sifive,plic-1.0.0");
                } else if unsafe { c.name_is(name, b"riscv,ndev") } && len >= 4 {
                    e.1 = unsafe { c.be32(off, 0) };
                } else if unsafe { c.name_is(name, b"interrupts-extended") } {
                    (e.2, e.3) = (off, len);
                }
            }
            Tok::End => {
                if let Some(&(true, ndev, off, len)) = stack.get(depth) {
                    let mut out = PlicContexts { ndev, s: [(0, 0); PLIC_HARTS], n: 0 };
                    for i in 0..(len / 8).min(u16::MAX as usize) {
                        let (p, cause) = unsafe { (c.be32(off, 2 * i), c.be32(off, 2 * i + 1)) };
                        let Some(&(_, h)) = intc[..n_intc].iter().find(|&&(q, _)| q == p) else { continue };
                        if cause == CAUSE_S_EXT && (out.n as usize) < PLIC_HARTS {
                            out.s[out.n as usize] = (h, i as u16);
                            out.n += 1;
                        }
                    }
                    return Some(out);
                }
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return None;
                }
            }
            Tok::Nop => {}
        }
    }
}

/// The structure-block offset of the node at `path` (`/a/b@1`), `None` when
/// the tree has none.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
unsafe fn node_at_path(ptr: *const u8, path: &[u8]) -> Option<u32> {
    let hdr = unsafe { parse_header(ptr) }?;
    let end = hdr.totalsize as usize;
    if end < FDT_HEADER_SIZE || end > MAX_DTB_SIZE {
        return None;
    }
    let base = hdr.off_dt_struct as usize;
    let mut off = base;
    let want: &[u8] = path.strip_prefix(b"/")?;
    // `matched` is how many leading components of `want` the open nodes
    // name: a node at depth d + 1 (the root is depth 1) is a match when the
    // d - 1 nodes above it were, and its name is the next component.
    let (mut depth, mut matched, mut rest) = (0usize, 0usize, want);
    let mut stack: [&[u8]; 16] = [&[]; 16];
    loop {
        if off.checked_add(4)? > end {
            return None;
        }
        let tok = unsafe { read_be32(ptr, off) };
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let n = unsafe { strlen_bounded(ptr, off, end) }?;
                // SAFETY: `off..off + n` was bounds-checked against the blob.
                let name = unsafe { core::slice::from_raw_parts(ptr.add(off), n) };
                let at = (off - 4 - base) as u32;
                depth += 1;
                if depth == 1 {
                    // The root: the path `/` itself.
                    if want.is_empty() {
                        return Some(at);
                    }
                } else if matched == depth - 2 && depth - 2 < stack.len() {
                    let (head, tail) = match rest.iter().position(|&b| b == b'/') {
                        Some(i) => (&rest[..i], &rest[i + 1..]),
                        None => (rest, &[][..]),
                    };
                    if name == head {
                        stack[matched] = rest;
                        matched += 1;
                        rest = tail;
                        if rest.is_empty() {
                            return Some(at);
                        }
                    }
                }
                off = align4_checked(off + n + 1)?;
            }
            FDT_END_NODE => {
                if depth >= 2 && matched == depth - 1 {
                    matched -= 1;
                    rest = stack[matched];
                }
                depth = depth.checked_sub(1)?;
            }
            FDT_PROP => {
                if off.checked_add(8)? > end {
                    return None;
                }
                let len = unsafe { read_be32(ptr, off) } as usize;
                off = align4_checked(off.checked_add(8)?.checked_add(len)?)?;
            }
            FDT_NOP => {}
            _ => return None,
        }
    }
}

/// One CPU a spin table starts (`enable-method = "spin-table"`): its `reg`
/// (the MPIDR affinity on aarch64, as [`dtb_cpu_regs`] reads it) and its
/// `cpu-release-addr`, the physical word the firmware's holding loop polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SpinCpu {
    pub reg: u64,
    pub release_addr: u64,
}

/// Every `/cpus/cpu@N` node whose `enable-method` is `"spin-table"` and that
/// has a `cpu-release-addr`, in document order, into `out` (capped at its
/// length). Returns how many there were, `None` for a malformed blob. A CPU
/// with another enable method (`psci`) or none is not listed: PSCI starts it,
/// or nothing does.
///
/// `cpu-release-addr` is a 64-bit value in two cells whatever the parent's
/// `#address-cells` (Linux `Documentation/arch/arm64/booting.rst`); `reg` is
/// read with `/cpus`' `#address-cells`.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_spin_table(ptr: *const u8, out: &mut [SpinCpu]) -> Option<usize> {
    if ptr.is_null() {
        return None;
    }
    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.magic != FDT_MAGIC || hdr.version < 16 {
        return None;
    }
    let end = hdr.totalsize as usize;
    if end < FDT_HEADER_SIZE || end > MAX_DTB_SIZE {
        return None;
    }
    let mut off = hdr.off_dt_struct as usize;
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
    if off >= end || strings_end > end {
        return None;
    }
    let cell = |at: usize| -> u64 { unsafe { read_be32(ptr, at) as u64 } };
    let (mut depth, mut in_cpus, mut in_cpu, mut cpus_ac) = (0usize, false, false, 1usize);
    let (mut reg, mut spin, mut release) = (None, false, None);
    let mut found = 0usize;
    loop {
        if off.checked_add(4)? > end {
            return None;
        }
        let tok = unsafe { read_be32(ptr, off) };
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let n = unsafe { strlen_bounded(ptr, off, end) }?;
                // SAFETY: bounds-checked above.
                let name = unsafe { core::slice::from_raw_parts(ptr.add(off), n) };
                depth += 1;
                if depth == 2 {
                    in_cpus = name == b"cpus";
                } else if depth == 3 && in_cpus {
                    in_cpu = name == b"cpu" || name.starts_with(b"cpu@");
                    (reg, spin, release) = (None, false, None);
                }
                off = align4_checked(off + n + 1)?;
            }
            FDT_END_NODE => {
                if depth == 3 && in_cpu {
                    if let (Some(r), true, Some(a)) = (reg, spin, release) {
                        if let Some(slot) = out.get_mut(found) {
                            *slot = SpinCpu { reg: r, release_addr: a };
                        }
                        found += 1;
                    }
                    in_cpu = false;
                }
                if depth == 2 {
                    in_cpus = false;
                }
                depth = depth.checked_sub(1)?;
            }
            FDT_PROP => {
                if off.checked_add(8)? > end {
                    return None;
                }
                let len = unsafe { read_be32(ptr, off) } as usize;
                let name = strings_off.checked_add(unsafe { read_be32(ptr, off + 4) } as usize)?;
                off += 8;
                if off.checked_add(len)? > end || name >= strings_end {
                    return None;
                }
                let is = |p: &[u8]| unsafe { streq(ptr, name, strings_end, p) };
                if depth == 2 && in_cpus && is(b"#address-cells") && len == 4 {
                    cpus_ac = cell(off) as usize;
                } else if depth == 3 && in_cpu {
                    if is(b"reg") && (cpus_ac == 1 || cpus_ac == 2) && len >= 4 * cpus_ac {
                        reg = Some(if cpus_ac == 2 { cell(off) << 32 | cell(off + 4) } else { cell(off) });
                    } else if is(b"enable-method") {
                        // SAFETY: bounds-checked above.
                        let v = unsafe { core::slice::from_raw_parts(ptr.add(off), len) };
                        spin = v.split(|&b| b == 0).next() == Some(&b"spin-table"[..]);
                    } else if is(b"cpu-release-addr") && len == 8 {
                        release = Some(cell(off) << 32 | cell(off + 4));
                    }
                }
                off = align4_checked(off + len)?;
            }
            FDT_NOP => {}
            FDT_END => return Some(found),
            _ => return None,
        }
    }
}

/// Read just the FDT header's `magic` and `totalsize`, with none of
/// [`dtb_parse`]'s structure-block walk.
///
/// For a boot path that wants to prove "x0 is a real FDT" as its own
/// checkpoint, independent of whether the full walk below it later
/// succeeds — aarch64's Image-format boot passes the DTB address in x0
/// only when QEMU/U-Boot recognise the kernel as an Image, unlike a bare
/// ELF `-kernel` load (x0 == 0 there); this is the direct way to assert
/// that handoff happened, without conflating it with `dtb_parse`'s
/// (unrelated) memory/CPU/ISA extraction succeeding or not.
///
/// Added as a new function rather than a new [`DtbInfo`] field so the
/// RISC-V boot path — which never calls this — has zero code-generation
/// delta from its addition (see this crate's `riscv64-unknown-elf-objdump`
/// discipline in the workspace's `tools/gate/ci_check.sh` header comments).
///
/// Returns `None` if `ptr` is null or the magic does not match; the same
/// one precondition [`dtb_parse`] documents applies here (`ptr` must have
/// at least [`FDT_HEADER_SIZE`] readable bytes).
///
/// # Safety
/// Same as [`dtb_parse`]: `ptr` must point to at least `FDT_HEADER_SIZE`
/// readable bytes.
pub unsafe fn dtb_probe(ptr: *const u8) -> Option<(u32, u32)> {
    if ptr.is_null() {
        return None;
    }
    let hdr = unsafe { parse_header(ptr) }?;
    Some((hdr.magic, hdr.totalsize))
}

/// Return the compatible string from a [`DtbInfo`] as a byte slice
/// (up to the first NUL or end of buffer).
pub fn dtb_compatible_str(info: &DtbInfo) -> &[u8] {
    let mut len = 0usize;
    while len < info.compatible.len() && info.compatible[len] != 0 {
        len += 1;
    }
    &info.compatible[..len]
}

// ---------------------------------------------------------------
// simple-framebuffer (the framebuffer a boot loader left configured)
// ---------------------------------------------------------------

/// A `simple-framebuffer` node as the device tree describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimpleFb {
    /// `reg`: physical base and size in bytes.
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    /// Bytes per row.
    pub stride: u32,
    /// The `format` string ("a8r8g8b8", "r5g6b5", ...), NUL-padded.
    pub format: [u8; 16],
}

/// The first enabled node whose `compatible` names `simple-framebuffer` and
/// that carries `reg`, `width`, `height`, `stride` and `format`, or `None`
/// (invalid header, malformed blob, no such node). A `reg` is read with the
/// parent's `#address-cells`/`#size-cells` (default 2/1, the Linux default
/// for a node that does not set them).
///
/// A walk of its own, not a [`DtbInfo`] field, for the reason
/// [`dtb_bootargs`] gives: only the framebuffer's boot step reads it, once.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_simple_framebuffer(ptr: *const u8) -> Option<SimpleFb> {
    if ptr.is_null() {
        return None;
    }
    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.magic != FDT_MAGIC || hdr.version < 16 {
        return None;
    }
    let end = hdr.totalsize as usize;
    if end < FDT_HEADER_SIZE || end > MAX_DTB_SIZE {
        return None;
    }
    let mut off = hdr.off_dt_struct as usize;
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
    if off >= end || strings_end > end {
        return None;
    }

    const DEPTH: usize = 16;
    // (address cells, size cells) a node's children are read with.
    let mut cells = [(2u32, 1u32); DEPTH];
    let mut depth = 0usize;
    // The node being read: compatible matched, and what it carries.
    let mut is_fb = false;
    let mut enabled = true;
    let mut reg: Option<(u64, u64)> = None;
    let (mut width, mut height, mut stride) = (None, None, None);
    let mut format = [0u8; 16];
    let mut has_format = false;
    loop {
        if off.checked_add(4)? > end {
            return None;
        }
        let tok = unsafe { read_be32(ptr, off) };
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let n = unsafe { strlen_bounded(ptr, off, end) }?;
                depth += 1;
                if depth < DEPTH {
                    cells[depth] = (2, 1);
                }
                is_fb = false;
                enabled = true;
                reg = None;
                (width, height, stride) = (None, None, None);
                has_format = false;
                off = align4_checked(off + n + 1)?;
            }
            FDT_END_NODE => {
                if is_fb && enabled {
                    if let (Some((base, size)), Some(width), Some(height), Some(stride), true) =
                        (reg, width, height, stride, has_format)
                    {
                        return Some(SimpleFb { base, size, width, height, stride, format });
                    }
                }
                is_fb = false;
                depth = depth.checked_sub(1)?;
            }
            FDT_PROP => {
                if off.checked_add(8)? > end {
                    return None;
                }
                let len = unsafe { read_be32(ptr, off) } as usize;
                let name = strings_off.checked_add(unsafe { read_be32(ptr, off + 4) } as usize)?;
                off += 8;
                if off.checked_add(len)? > end {
                    return None;
                }
                if name < strings_end && depth > 0 && depth < DEPTH {
                    // SAFETY: `off..off + len` was bounds-checked against the blob.
                    let val = unsafe { core::slice::from_raw_parts(ptr.add(off), len) };
                    let is = |n: &[u8]| unsafe { streq(ptr, name, strings_end, n) };
                    let u32_val = || if len == 4 { Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]])) } else { None };
                    if is(b"#address-cells") {
                        cells[depth].0 = u32_val().unwrap_or(2);
                    } else if is(b"#size-cells") {
                        cells[depth].1 = u32_val().unwrap_or(1);
                    } else if is(b"compatible") {
                        is_fb = compatible_has(val, b"simple-framebuffer");
                    } else if is(b"status") {
                        enabled = val.starts_with(b"okay\0") || val.starts_with(b"ok\0");
                    } else if is(b"width") {
                        width = u32_val();
                    } else if is(b"height") {
                        height = u32_val();
                    } else if is(b"stride") {
                        stride = u32_val();
                    } else if is(b"format") {
                        let n = len.min(format.len() - 1);
                        format = [0u8; 16];
                        format[..n].copy_from_slice(&val[..n]);
                        has_format = true;
                    } else if is(b"reg") {
                        let (ac, sc) = cells[depth - 1];
                        reg = match (cells_at(val, 0, ac), cells_at(val, ac as usize * 4, sc)) {
                            (Some(b), Some(z)) if (1..=2).contains(&ac) && (1..=2).contains(&sc) => Some((b, z)),
                            _ => None,
                        };
                    }
                }
                off = align4_checked(off + len)?;
            }
            FDT_NOP => {}
            FDT_END => return None,
            _ => return None,
        }
    }
}

// ---------------------------------------------------------------
// Device nodes (the hardware bus)
// ---------------------------------------------------------------

/// One enabled node that carries a `compatible` and a `reg`, as the hardware
/// bus sees it. The slices borrow the blob.
#[derive(Clone, Copy, Debug)]
pub struct DtDevice<'a> {
    /// The node name with its unit address (`uart@10000000`).
    pub name: &'a [u8],
    /// `compatible` as the tree stores it: NUL-separated strings, most
    /// specific first.
    pub compatible: &'a [u8],
    /// The first `reg` entry, read with the parent's `#address-cells` and
    /// `#size-cells`.
    pub base: u64,
    pub size: u64,
    /// The second `reg` entry, translated like the first: `(base, size)`,
    /// `None` when the node has one entry or the second does not translate.
    /// The ARM GIC (v2) puts its CPU interface here, the distributor first.
    pub reg2: Option<(u64, u64)>,
    /// The first interrupt of the node: a 3-cell GIC specifier (`<type number
    /// flags>`, SPI/PPI numbering applied) or a 1-cell one (PLIC, APLIC
    /// source); 0 when the node has none or its `interrupts` has another
    /// shape.
    pub irq: u32,
    /// Depth of the node (the root is 1, a child of `/` is 2).
    pub depth: usize,
    /// The highest CPU physical address (inclusive) the node's DMA can reach,
    /// from the `dma-ranges` of its ancestors (a node's own `dma-ranges`
    /// describes its children, not itself; [`dma_ranges_limit`]);
    /// `u64::MAX` when none of them restricts it, [`DMA_UNREACHABLE`] when
    /// they translate in a way [`dma_ranges_window`] refuses, or two of them
    /// move the bus by different offsets.
    pub dma_mask: u64,
    /// What the bus adds to a CPU physical address to give the device's DMA
    /// address ([`dma_ranges_window`]): 0 on an identity bus, 0xc000_0000
    /// under a Raspberry Pi's `/soc`. The platform DMA domain applies it.
    pub dma_offset: u64,
    /// The node, or an ancestor, carries the `dma-coherent` property: the
    /// firmware declares its DMA cache-coherent with the CPU. `false` is
    /// "nothing declared", not "declared non-coherent".
    pub dma_coherent: bool,
    /// The node itself carries `dma-coherent` (not only an ancestor).
    pub dma_coherent_own: bool,
    /// The node, or an ancestor, carries `dma-noncoherent`: the firmware
    /// declares its DMA non-coherent, which says it does DMA.
    pub dma_noncoherent: bool,
    /// The node, or an ancestor, names an IOMMU for its DMA: it has `iommus`,
    /// or (a PCI host bridge) `iommu-map`.
    pub has_iommu: bool,
    /// `device_type` is `pci` or `pciex`: a host bridge whose functions do the
    /// DMA the bridge's `iommu-map` covers.
    pub pci_host: bool,
    /// The node's offset in the structure block (its `FDT_BEGIN_NODE` token):
    /// the number `azos_soc::NodeId` carries, so a driver finds the node's
    /// phandle properties (clocks, resets, supplies) from its `Device`.
    pub dt_node: u32,
}

/// Call `f` for every device node of the tree, in document order, and return
/// how many there were; `None` for an invalid header or a malformed blob (the
/// nodes read before the damage were still reported).
///
/// A device node is one with a `compatible`, a `reg` the parent's cells can
/// read, and a `status` that is absent or `okay` on the node and on every
/// ancestor. A node without a `reg` has no hardware window to enumerate
/// (clocks, CPU interrupt controllers) and is skipped, as is every node past
/// a depth of 16. A node is reported when its end is read, so a node's
/// children come before it.
///
/// `base` is a CPU physical address: the `reg` is translated through the
/// `ranges` of every ancestor below the root (an empty `ranges` is the
/// identity). A node whose window no entry of an ancestor's `ranges` covers,
/// or under an ancestor with no `ranges` at all (a bus whose children are not
/// memory-mapped: an I2C slave's address, say), has no CPU address and is
/// skipped.
///
/// A walk of its own, not a [`DtbInfo`] field, for the reason [`dtb_bootargs`]
/// gives: only the bus's boot step reads it, once.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_devices(ptr: *const u8, f: &mut dyn FnMut(&DtDevice<'_>)) -> Option<usize> {
    if ptr.is_null() {
        return None;
    }
    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.magic != FDT_MAGIC || hdr.version < 16 {
        return None;
    }
    let end = hdr.totalsize as usize;
    if end < FDT_HEADER_SIZE || end > MAX_DTB_SIZE {
        return None;
    }
    let mut off = hdr.off_dt_struct as usize;
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
    if off >= end || strings_end > end {
        return None;
    }

    const DEPTH: usize = 16;
    #[derive(Clone, Copy)]
    struct Node<'a> {
        name: &'a [u8],
        compatible: Option<&'a [u8]>,
        reg: Option<(u64, u64)>,
        /// The second `reg` entry (`DtDevice::reg2`).
        reg2: Option<(u64, u64)>,
        irq: u32,
        enabled: bool,
        /// `(#address-cells, #size-cells)` this node's children are read with.
        cells: (u32, u32),
        /// The node's `ranges`: how its children's addresses map to its
        /// own parent's (empty: identity). `None`: the property is absent.
        ranges: Option<&'a [u8]>,
        /// The node's `dma-ranges`, read with the same cells as `ranges`.
        /// `None` (absent) and empty both mean "no limit".
        dma_ranges: Option<&'a [u8]>,
        /// The node has the `dma-coherent` property.
        dma_coherent: bool,
        /// The node has the `dma-noncoherent` property.
        dma_noncoherent: bool,
        /// The node has `iommus` or `iommu-map`.
        has_iommu: bool,
        /// `device_type = "pci"` (or `"pciex"`): its children's addresses
        /// are PCI addresses, matched by space ([`ranges_to_cpu`]).
        pci_bus: bool,
        /// Offset of the node's `FDT_BEGIN_NODE` in the structure block.
        at: u32,
    }
    let blank = Node {
        name: &[], compatible: None, reg: None, reg2: None, irq: 0, enabled: true, cells: (2, 1), ranges: None,
        dma_ranges: None, dma_coherent: false, dma_noncoherent: false, has_iommu: false, pci_bus: false, at: 0,
    };
    /// An address of `cells` cells at `off` of `v`: a 3-cell one is its
    /// first cell (the PCI `phys.hi`, or a flags cell) and a 64-bit address;
    /// a 1- or 2-cell one is the address alone.
    fn addr_at(v: &[u8], off: usize, cells: u32) -> Option<(Option<u32>, u64)> {
        if cells == 3 {
            let hi = cells_at(v, off, 1)? as u32;
            Some((Some(hi), cells_at(v, off + 4, 2)?))
        } else {
            Some((None, cells_at(v, off, cells)?))
        }
    }
    /// Translate the bus-local window `addr..addr + size` of a node whose
    /// ancestors are `path[1..]` (`path[1]` the root, the last the node's
    /// parent) into the CPU's address space, through the `ranges` of every
    /// ancestor below the root. `None` when an ancestor has no `ranges` or
    /// none of its entries covers the whole window.
    ///
    /// A bus with 3 address cells is crossed the way Linux crosses it
    /// (`drivers/of/address.c`): below a `device_type = "pci"` node an
    /// entry is taken only for the same space (memory or I/O, `phys.hi`
    /// bits 25:24, prefetch and 64-bit aside), below any other 3-cell bus
    /// only for the same first cell (the RP1's: `<1 0 0>`, "BAR 1"). That is
    /// how the Raspberry Pi 5's RP1 peripherals, a bus behind a PCIe
    /// function behind the PCIe bridge, reach a CPU address. The address
    /// it gives holds while the function's BAR sits at the PCI address the
    /// tree states.
    fn ranges_to_cpu(path: &[Node<'_>], mut addr: u64, size: u64) -> Option<u64> {
        // The first cell of `addr` while it is an address of a 3-cell bus.
        let mut hi: Option<u32> = None;
        // Parent first, up to the child of the root (the root's children
        // are already in the CPU's space).
        for k in (2..path.len()).rev() {
            let (ca, sc) = path[k].cells;
            let pa = path[k - 1].cells.0;
            let ranges = path[k].ranges?;
            if ranges.is_empty() {
                continue;
            }
            if !(1..=3).contains(&ca) || !(1..=3).contains(&pa) || !(1..=2).contains(&sc) || (ca == 3) != hi.is_some() {
                return None;
            }
            // PCI space code: 0 configuration, 1 I/O, 2 and 3 memory.
            let space = |h: u32| match (h >> 24) & 0x3 { 0 => 0, 1 => 1, _ => 2 };
            let entry = (ca + pa + sc) as usize * 4;
            let mut hit = None;
            for e in ranges.chunks_exact(entry) {
                let (child_hi, child) = addr_at(e, 0, ca)?;
                let (parent_hi, parent) = addr_at(e, ca as usize * 4, pa)?;
                let len = cells_at(e, (ca + pa) as usize * 4, sc)?;
                let same_space = match (hi, child_hi) {
                    (Some(a), Some(b)) if path[k].pci_bus => space(a) == space(b),
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                let covered = addr
                    .checked_sub(child)
                    .filter(|off| off.checked_add(size).is_some_and(|end| end <= len));
                if let (true, Some(off)) = (same_space, covered) {
                    hit = parent.checked_add(off).map(|a| (parent_hi, a));
                    break;
                }
            }
            (hi, addr) = hit?;
        }
        // The CPU's space has no first cell.
        hi.is_none().then_some(addr)
    }

    let mut stack = [blank; DEPTH];
    let mut depth = 0usize;
    let mut count = 0usize;
    loop {
        if off.checked_add(4)? > end {
            return None;
        }
        let tok = unsafe { read_be32(ptr, off) };
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let n = unsafe { strlen_bounded(ptr, off, end) }?;
                depth += 1;
                if depth < DEPTH {
                    // SAFETY: `off..off + n` was bounds-checked against the blob.
                    let name = unsafe { core::slice::from_raw_parts(ptr.add(off), n) };
                    let at = (off - 4 - hdr.off_dt_struct as usize) as u32;
                    stack[depth] = Node { name, at, ..blank };
                }
                off = align4_checked(off + n + 1)?;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return None;
                }
                if depth < DEPTH {
                    let n = stack[depth];
                    let enabled = stack[1..=depth].iter().all(|a| a.enabled);
                    if let (Some(compatible), Some((base, size)), true) = (n.compatible, n.reg, enabled) {
                        // A node's `dma-ranges` describes its CHILDREN's
                        // DMA, so only the ancestors' count, not the node's
                        // own; the tightest limit wins, and the one ancestor
                        // that moves the bus gives the offset (two that move it
                        // differently are not composed: unreachable).
                        let (mut dma_mask, mut dma_offset) = (u64::MAX, 0u64);
                        for k in 1..depth {
                            let (ca, sc) = stack[k].cells;
                            let Some(r) = stack[k].dma_ranges else { continue };
                            let (limit, offset) = dma_ranges_window(r, ca, stack[k - 1].cells.0, sc);
                            if offset != 0 && dma_offset != 0 && offset != dma_offset {
                                dma_mask = DMA_UNREACHABLE;
                            }
                            if offset != 0 {
                                dma_offset = offset;
                            }
                            dma_mask = dma_mask.min(limit);
                        }
                        // `dma-coherent` is inherited: a bus node that has it
                        // speaks for every device behind it.
                        let dma_coherent = stack[1..=depth].iter().any(|a| a.dma_coherent);
                        let dma_noncoherent = stack[1..=depth].iter().any(|a| a.dma_noncoherent);
                        // `iommus` of a bus node (a GENI wrapper's) names the IOMMU for the engines behind it.
                        let has_iommu = stack[1..=depth].iter().any(|a| a.has_iommu);
                        f(&DtDevice { name: n.name, compatible, base, size, reg2: n.reg2, irq: n.irq, depth, dma_mask, dma_offset, dma_coherent, dma_coherent_own: n.dma_coherent, dma_noncoherent, has_iommu, pci_host: n.pci_bus, dt_node: n.at });
                        count += 1;
                    }
                }
                depth -= 1;
            }
            FDT_PROP => {
                if off.checked_add(8)? > end {
                    return None;
                }
                let len = unsafe { read_be32(ptr, off) } as usize;
                let name = strings_off.checked_add(unsafe { read_be32(ptr, off + 4) } as usize)?;
                off += 8;
                if off.checked_add(len)? > end {
                    return None;
                }
                if name < strings_end && depth > 0 && depth < DEPTH {
                    // SAFETY: `off..off + len` was bounds-checked against the blob.
                    let val: &[u8] = unsafe { core::slice::from_raw_parts(ptr.add(off), len) };
                    let is = |n: &[u8]| unsafe { streq(ptr, name, strings_end, n) };
                    let u32_val = || if len == 4 { Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]])) } else { None };
                    if is(b"#address-cells") {
                        stack[depth].cells.0 = u32_val().unwrap_or(2);
                    } else if is(b"#size-cells") {
                        stack[depth].cells.1 = u32_val().unwrap_or(1);
                    } else if is(b"compatible") {
                        stack[depth].compatible = Some(val);
                    } else if is(b"status") {
                        stack[depth].enabled = val.starts_with(b"okay\0") || val.starts_with(b"ok\0");
                    } else if is(b"reg") {
                        // The root has no parent: its own `reg` (none in
                        // practice) is read with the defaults.
                        let (ac, sc) = if depth >= 2 { stack[depth - 1].cells } else { (2, 1) };
                        stack[depth].reg = match (cells_at(val, 0, ac), cells_at(val, ac as usize * 4, sc)) {
                            (Some(b), Some(z)) if (1..=2).contains(&ac) && (1..=2).contains(&sc) => {
                                ranges_to_cpu(&stack[..depth], b, z).map(|b| (b, z))
                            }
                            _ => None,
                        };
                        // The entry after the first, when the property has one.
                        let second = (ac + sc) as usize * 4;
                        stack[depth].reg2 = match (cells_at(val, second, ac), cells_at(val, second + ac as usize * 4, sc)) {
                            (Some(b), Some(z)) if (1..=2).contains(&ac) && (1..=2).contains(&sc) => {
                                ranges_to_cpu(&stack[..depth], b, z).map(|b| (b, z))
                            }
                            _ => None,
                        };
                    } else if is(b"ranges") {
                        stack[depth].ranges = Some(val);
                    } else if is(b"dma-ranges") {
                        stack[depth].dma_ranges = Some(val);
                    } else if is(b"dma-coherent") {
                        stack[depth].dma_coherent = true;
                    } else if is(b"dma-noncoherent") {
                        stack[depth].dma_noncoherent = true;
                    } else if is(b"iommus") || is(b"iommu-map") {
                        stack[depth].has_iommu = true;
                    } else if is(b"device_type") {
                        stack[depth].pci_bus = val.starts_with(b"pci\0") || val.starts_with(b"pciex\0");
                    } else if is(b"interrupts") {
                        let w = |i: usize| val.get(i * 4..i * 4 + 4)
                            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                        stack[depth].irq = match len {
                            l if l >= 12 && l % 12 == 0 => match (w(0), w(1)) {
                                // GIC: SPI (0) numbers from 32, PPI (1) from 16.
                                (Some(0), Some(n)) => n.saturating_add(32),
                                (Some(1), Some(n)) => n.saturating_add(16),
                                _ => 0,
                            },
                            l if l >= 4 && l % 4 == 0 => w(0).unwrap_or(0),
                            _ => 0,
                        };
                    }
                }
                off = align4_checked(off + len)?;
            }
            FDT_NOP => {}
            FDT_END => return if depth == 0 { Some(count) } else { None },
            _ => return None,
        }
    }
}

/// Nodes whose `reg` lies in RAM by design: carve-outs of `/memory`, not
/// device windows.
const RAM_BACKED: [&[u8]; 4] =
    [b"shared-dma-pool", b"restricted-dma-pool", b"simple-framebuffer", b"ramoops"];

/// The device windows that overlap `[lo, hi)`, written to `out`: every
/// device node's `reg` (both entries) and the PCI host's ECAM and `ranges`
/// windows. Returns how many there were, which may exceed `out.len()` (the
/// rest were not stored); `None` for a blob [`dtb_devices`] refuses. Nodes
/// that describe RAM ([`RAM_BACKED`]) are not windows.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_mem_windows(ptr: *const u8, lo: u64, hi: u64, out: &mut [(u64, u64)]) -> Option<usize> {
    let mut n = 0usize;
    let mut note = |base: u64, size: u64| {
        if size != 0 && base < hi && base.saturating_add(size) > lo {
            if let Some(slot) = out.get_mut(n) {
                *slot = (base, size);
            }
            n += 1;
        }
    };
    // SAFETY: the caller's precondition.
    let walked = unsafe {
        dtb_devices(ptr, &mut |d| {
            if d.compatible.split(|&b| b == 0).any(|c| RAM_BACKED.contains(&c)) {
                return;
            }
            note(d.base, d.size);
            if let Some((b, s)) = d.reg2 {
                note(b, s);
            }
        })
    };
    // SAFETY: as above.
    if let Some(h) = unsafe { dtb_pci_host(ptr) } {
        note(h.ecam_base, h.ecam_size);
        for w in [h.io, h.mem32, h.mem64].into_iter().flatten() {
            note(w.cpu_base, w.size);
        }
    }
    walked.map(|_| n)
}

// ---------------------------------------------------------------
// SPI slaves (nodes the device list cannot report)
// ---------------------------------------------------------------

/// A device on a SPI chip select, as the tree describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtSpiSlave {
    /// The chip select: the first cell of the node's `reg`.
    pub cs: u32,
    /// `spi-max-frequency` in Hz; 0 when the node has none.
    pub max_hz: u32,
}

/// The first enabled node whose `compatible` lists `compatible`, read as a
/// device on a SPI chip select: `reg` is the chip select (the parent's
/// `#address-cells` wide, at most one cell here), `spi-max-frequency` the
/// bus clock the part allows. `None` when no node matches, a match has no
/// readable `reg`, a node or an ancestor is not `okay`, or the blob is
/// malformed.
///
/// A walk of its own because [`dtb_devices`] cannot report these nodes: a
/// SPI slave's `reg` is a chip select, not a memory window, so its parent has
/// no `ranges` and the device list skips it by design. Which controller (the
/// bus number) the node sits under is the SPI driver's numbering, not the
/// tree's, and is left to the caller.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_spi_slave(ptr: *const u8, compatible: &[u8]) -> Option<DtSpiSlave> {
    if ptr.is_null() {
        return None;
    }
    let hdr = unsafe { parse_header(ptr) }?;
    if hdr.version < 16 {
        return None;
    }
    let end = hdr.totalsize as usize;
    if end < FDT_HEADER_SIZE || end > MAX_DTB_SIZE {
        return None;
    }
    let mut off = hdr.off_dt_struct as usize;
    let strings_off = hdr.off_dt_strings as usize;
    let strings_end = strings_off.checked_add(hdr.size_dt_strings as usize)?;
    if off >= end || strings_end > end {
        return None;
    }

    const DEPTH: usize = 16;
    #[derive(Clone, Copy)]
    struct Node {
        matches: bool,
        cs: Option<u32>,
        hz: u32,
        enabled: bool,
        /// `#address-cells` this node's children are read with.
        addr_cells: u32,
    }
    let blank = Node { matches: false, cs: None, hz: 0, enabled: true, addr_cells: 2 };
    let mut stack = [blank; DEPTH];
    let mut depth = 0usize;
    loop {
        if off.checked_add(4)? > end {
            return None;
        }
        let tok = unsafe { read_be32(ptr, off) };
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let n = unsafe { strlen_bounded(ptr, off, end) }?;
                depth += 1;
                if depth < DEPTH {
                    stack[depth] = blank;
                }
                off = align4_checked(off + n + 1)?;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return None;
                }
                if depth < DEPTH {
                    let n = stack[depth];
                    if let (true, Some(cs), true) = (n.matches, n.cs, stack[1..=depth].iter().all(|a| a.enabled)) {
                        return Some(DtSpiSlave { cs, max_hz: n.hz });
                    }
                }
                depth -= 1;
            }
            FDT_PROP => {
                if off.checked_add(8)? > end {
                    return None;
                }
                let len = unsafe { read_be32(ptr, off) } as usize;
                let name = strings_off.checked_add(unsafe { read_be32(ptr, off + 4) } as usize)?;
                off += 8;
                if off.checked_add(len)? > end {
                    return None;
                }
                if name < strings_end && depth > 0 && depth < DEPTH {
                    // SAFETY: `off..off + len` was bounds-checked against the blob.
                    let val: &[u8] = unsafe { core::slice::from_raw_parts(ptr.add(off), len) };
                    let is = |n: &[u8]| unsafe { streq(ptr, name, strings_end, n) };
                    if is(b"#address-cells") && len == 4 {
                        stack[depth].addr_cells = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    } else if is(b"compatible") {
                        stack[depth].matches = compatible_has(val, compatible);
                    } else if is(b"status") {
                        stack[depth].enabled = val.starts_with(b"okay\0") || val.starts_with(b"ok\0");
                    } else if is(b"reg") {
                        // The chip select is the low cell of the first address.
                        let ac = if depth >= 2 { stack[depth - 1].addr_cells } else { 2 };
                        stack[depth].cs = cells_at(val, 0, ac).and_then(|v| u32::try_from(v).ok());
                    } else if is(b"spi-max-frequency") && len == 4 {
                        stack[depth].hz = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    }
                }
                off = align4_checked(off + len)?;
            }
            FDT_NOP => {}
            FDT_END => return None,
            _ => return None,
        }
    }
}

// ---------------------------------------------------------------
// Energy model tables: operating-points-v2, idle-states
// ---------------------------------------------------------------

/// CPUs [`dtb_energy`] records, in document order (the same bound as
/// [`MAX_CPU_REG`]).
pub const DT_ENERGY_CPUS: usize = MAX_CPU_REG;
/// OPP tables it records.
pub const DT_ENERGY_TABLES: usize = 4;
/// OPPs per table it records.
pub const DT_ENERGY_OPPS: usize = 16;
/// Idle-state nodes it records.
pub const DT_ENERGY_IDLE: usize = 8;
/// `cpu-idle-states` entries per CPU it records.
pub const DT_ENERGY_CPU_IDLE: usize = 4;
/// Bytes of an `idle-state-name` it keeps.
pub const DT_ENERGY_NAME: usize = 16;

/// One enabled `device_type = "cpu"` node, as far as the energy model cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtCpuEnergy {
    /// Its `reg`: the hart id on riscv64, the MPIDR affinity on aarch64 (one
    /// or two cells). The kernel turns it into the logical CPU the energy
    /// model's masks name: a node's place in the document is not its logical
    /// number (the boot CPU is logical 0).
    pub reg: u64,
    /// Phandle its `operating-points-v2` names, 0 if it has none.
    pub opp_table: u32,
    /// `capacity-dmips-mhz`, 0 if absent.
    pub capacity_dmips_mhz: u32,
    /// Phandles of its `cpu-idle-states`, shallowest first.
    pub idle_states: [u32; DT_ENERGY_CPU_IDLE],
    /// Entries used in `idle_states`.
    pub n_idle: u8,
}

/// One OPP node of an `operating-points-v2` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtOpp {
    /// `opp-hz` (its first value), Hz.
    pub hz: u64,
    /// `opp-microwatt`, summed over its cells (one per supply); 0 if absent.
    pub microwatt: u64,
    /// `opp-microvolt`, first supply: the target voltage, microvolts; 0 if
    /// absent or malformed (not one cell, nor three or more). The lower
    /// bound cell is not kept: an OPP is run at its target.
    pub uv: u32,
    /// The first supply's upper bound, the ceiling this OPP may be run under;
    /// equal to `uv` for a one-cell property.
    pub uv_max: u32,
}

impl DtOpp {
    /// All zero.
    pub const EMPTY: Self = Self { hz: 0, microwatt: 0, uv: 0, uv_max: 0 };
}

/// One node whose `compatible` names `operating-points-v2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtOppTable {
    /// Its phandle.
    pub phandle: u32,
    /// `opp-shared`: every CPU naming the table shares its clock.
    pub shared: bool,
    /// Its OPP children not marked `status = "disabled"`, document order.
    pub opps: [DtOpp; DT_ENERGY_OPPS],
    /// Entries used in `opps`.
    pub n_opps: u8,
    /// More OPPs than [`DT_ENERGY_OPPS`] were present.
    pub truncated: bool,
}

/// One node whose `compatible` names `arm,idle-state` or `riscv,idle-state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtIdleState {
    /// Its phandle.
    pub phandle: u32,
    /// `idle-state-name`, truncated; empty if absent.
    pub name: [u8; DT_ENERGY_NAME],
    /// Bytes used in `name`.
    pub name_len: u8,
    /// `entry-latency-us`.
    pub entry_latency_us: u32,
    /// `exit-latency-us`.
    pub exit_latency_us: u32,
    /// `min-residency-us`.
    pub min_residency_us: u32,
    /// `arm,psci-suspend-param` / `riscv,sbi-suspend-param`: the PSCI
    /// `power_state` / the SBI HSM `suspend_type` that enters the state. Both
    /// bindings make it mandatory, so `None` (absent, or not one cell) is a
    /// state the firmware cannot be asked to enter.
    pub suspend_param: Option<u32>,
    /// `local-timer-stop`: the CPU's local timer stops in this state, so a
    /// wake-up armed on it is lost.
    pub local_timer_stop: bool,
}

/// Everything [`dtb_energy`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtEnergy {
    /// CPU nodes, document order.
    pub cpus: [DtCpuEnergy; DT_ENERGY_CPUS],
    /// Entries used in `cpus`.
    pub n_cpus: u8,
    /// OPP tables, document order.
    pub tables: [DtOppTable; DT_ENERGY_TABLES],
    /// Entries used in `tables`.
    pub n_tables: u8,
    /// Idle-state nodes, document order.
    pub idle: [DtIdleState; DT_ENERGY_IDLE],
    /// Entries used in `idle`.
    pub n_idle: u8,
    /// Some CPU, table or idle state did not fit and was dropped.
    pub truncated: bool,
}

impl DtEnergy {
    const EMPTY_CPU: DtCpuEnergy =
        DtCpuEnergy { reg: 0, opp_table: 0, capacity_dmips_mhz: 0, idle_states: [0; DT_ENERGY_CPU_IDLE], n_idle: 0 };
    const EMPTY_TABLE: DtOppTable = DtOppTable {
        phandle: 0,
        shared: false,
        opps: [DtOpp::EMPTY; DT_ENERGY_OPPS],
        n_opps: 0,
        truncated: false,
    };
    const EMPTY_IDLE: DtIdleState = DtIdleState {
        phandle: 0,
        name: [0; DT_ENERGY_NAME],
        name_len: 0,
        entry_latency_us: 0,
        exit_latency_us: 0,
        min_residency_us: 0,
        suspend_param: None,
        local_timer_stop: false,
    };
    /// Nothing read.
    pub const EMPTY: Self = Self {
        cpus: [Self::EMPTY_CPU; DT_ENERGY_CPUS],
        n_cpus: 0,
        tables: [Self::EMPTY_TABLE; DT_ENERGY_TABLES],
        n_tables: 0,
        idle: [Self::EMPTY_IDLE; DT_ENERGY_IDLE],
        n_idle: 0,
        truncated: false,
    };

    /// The CPUs read.
    pub fn cpus(&self) -> &[DtCpuEnergy] {
        &self.cpus[..self.n_cpus as usize]
    }
    /// The tables read.
    pub fn tables(&self) -> &[DtOppTable] {
        &self.tables[..self.n_tables as usize]
    }
    /// The idle states read.
    pub fn idle_states(&self) -> &[DtIdleState] {
        &self.idle[..self.n_idle as usize]
    }
}

/// Deepest node nesting [`dtb_energy`] follows; a deeper node ends the scan
/// with what was read so far.
const ENERGY_SCAN_DEPTH: usize = 16;

/// What one open node has said so far. An FDT puts every property of a node
/// before its first subnode, so a node's kind is settled by the time a child
/// opens (which is how an OPP is told apart: a child of a table).
#[derive(Clone, Copy)]
struct EnergyNode {
    is_cpu: bool,
    is_table: bool,
    is_idle: bool,
    is_opp: bool,
    disabled: bool,
    shared: bool,
    phandle: u32,
    reg: u64,
    opp_table: u32,
    cap: u32,
    idle: [u32; DT_ENERGY_CPU_IDLE],
    n_idle: u8,
    hz: u64,
    uw: u64,
    uv: [u32; 3],
    entry: u32,
    exit: u32,
    resid: u32,
    suspend: Option<u32>,
    timer_stop: bool,
    name: [u8; DT_ENERGY_NAME],
    name_len: u8,
}

impl EnergyNode {
    const EMPTY: Self = Self {
        is_cpu: false,
        is_table: false,
        is_idle: false,
        is_opp: false,
        disabled: false,
        shared: false,
        phandle: 0,
        reg: 0,
        opp_table: 0,
        cap: 0,
        idle: [0; DT_ENERGY_CPU_IDLE],
        n_idle: 0,
        hz: 0,
        uw: 0,
        uv: [0; 3],
        entry: 0,
        exit: 0,
        resid: 0,
        suspend: None,
        timer_stop: false,
        name: [0; DT_ENERGY_NAME],
        name_len: 0,
    };
}

/// Read the tables an energy model is built from: every enabled CPU node's
/// `reg`, `operating-points-v2`, `capacity-dmips-mhz` and `cpu-idle-states`; every
/// `operating-points-v2` table (its `phandle`, `opp-shared`, and per enabled
/// OPP child `opp-hz`, `opp-microwatt` and `opp-microvolt`); every `arm,idle-state` /
/// `riscv,idle-state` node (`phandle`, `idle-state-name`,
/// `entry-latency-us`, `exit-latency-us`, `min-residency-us`,
/// `arm,psci-suspend-param` / `riscv,sbi-suspend-param`, `local-timer-stop`).
/// Phandles are left unresolved; `azos_energy::dt` resolves them.
///
/// Nodes are recognised by their properties (`device_type = "cpu"`,
/// `compatible`), not their names, through the same bounded [`TokCursor`]
/// [`dtb_irq_triggers`] uses. Not read: `opp-supported-hw` filtering,
/// `dynamic-power-coefficient` (no power is derived from it), the supplies
/// after the first of an `opp-microvolt`, `domain-idle-states`. `None` only for a blob this cannot read; a DTB
/// with none of these nodes gives an empty [`DtEnergy`].
///
/// Not called by any default build: only the kernel's `energy` feature
/// reaches it, so the default image's code is unchanged by its existence.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_energy(ptr: *const u8) -> Option<DtEnergy> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let mut out = DtEnergy::EMPTY;
    let mut st = [EnergyNode::EMPTY; ENERGY_SCAN_DEPTH];
    // OPPs read for the table node at `pending_depth`, committed at its end.
    let mut pending = DtEnergy::EMPTY_TABLE;
    let mut pending_depth = usize::MAX;
    let mut depth = 0usize;
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                depth += 1;
                if depth >= ENERGY_SCAN_DEPTH {
                    break;
                }
                st[depth] = EnergyNode::EMPTY;
                st[depth].is_opp = st[depth - 1].is_table;
            }
            Some(Tok::End) => {
                if depth == 0 {
                    break;
                }
                let n = st[depth];
                if n.is_opp && !n.disabled {
                    if pending_depth != depth - 1 {
                        pending = DtEnergy::EMPTY_TABLE;
                        pending_depth = depth - 1;
                    }
                    if (pending.n_opps as usize) < DT_ENERGY_OPPS {
                        pending.opps[pending.n_opps as usize] = DtOpp { hz: n.hz, microwatt: n.uw, uv: n.uv[0], uv_max: n.uv[2] };
                        pending.n_opps += 1;
                    } else {
                        pending.truncated = true;
                    }
                } else if n.is_table {
                    let mut t = if pending_depth == depth { pending } else { DtEnergy::EMPTY_TABLE };
                    t.phandle = n.phandle;
                    t.shared = n.shared;
                    if (out.n_tables as usize) < DT_ENERGY_TABLES {
                        out.tables[out.n_tables as usize] = t;
                        out.n_tables += 1;
                    } else {
                        out.truncated = true;
                    }
                    pending_depth = usize::MAX;
                } else if n.is_cpu && !n.disabled {
                    // A disabled CPU (the JH7110's S7 monitor core) is no CPU
                    // of this boot, as `dtb_cpu_regs` drops it too.
                    if (out.n_cpus as usize) < DT_ENERGY_CPUS {
                        out.cpus[out.n_cpus as usize] = DtCpuEnergy {
                            reg: n.reg,
                            opp_table: n.opp_table,
                            capacity_dmips_mhz: n.cap,
                            idle_states: n.idle,
                            n_idle: n.n_idle,
                        };
                        out.n_cpus += 1;
                    } else {
                        out.truncated = true;
                    }
                } else if n.is_idle {
                    if (out.n_idle as usize) < DT_ENERGY_IDLE {
                        out.idle[out.n_idle as usize] = DtIdleState {
                            phandle: n.phandle,
                            name: n.name,
                            name_len: n.name_len,
                            entry_latency_us: n.entry,
                            exit_latency_us: n.exit,
                            min_residency_us: n.resid,
                            suspend_param: n.suspend,
                            local_timer_stop: n.timer_stop,
                        };
                        out.n_idle += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= ENERGY_SCAN_DEPTH {
                    continue;
                }
                let n = &mut st[depth];
                unsafe {
                    if c.name_is(name, b"device_type") {
                        n.is_cpu = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"cpu"[..]);
                    } else if c.name_is(name, b"compatible") {
                        let v = c.bytes(off, len);
                        n.is_table = compatible_has(v, b"operating-points-v2");
                        n.is_idle = compatible_has(v, b"arm,idle-state") || compatible_has(v, b"riscv,idle-state");
                    } else if c.name_is(name, b"status") {
                        n.disabled = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"disabled"[..]);
                    } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                        n.phandle = c.be32(off, 0);
                    } else if c.name_is(name, b"reg") && (len == 4 || len == 8) {
                        n.reg = if len == 8 {
                            ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                        } else {
                            c.be32(off, 0) as u64
                        };
                    } else if c.name_is(name, b"opp-shared") {
                        n.shared = true;
                    } else if len == 4 && c.name_is(name, b"operating-points-v2") {
                        n.opp_table = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"capacity-dmips-mhz") {
                        n.cap = c.be32(off, 0);
                    } else if c.name_is(name, b"cpu-idle-states") {
                        let k = (len / 4).min(DT_ENERGY_CPU_IDLE);
                        for i in 0..k {
                            n.idle[i] = c.be32(off, i);
                        }
                        n.n_idle = k as u8;
                    } else if c.name_is(name, b"opp-hz") {
                        n.hz = if len >= 8 {
                            ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                        } else if len >= 4 {
                            c.be32(off, 0) as u64
                        } else {
                            0
                        };
                    } else if c.name_is(name, b"opp-microwatt") {
                        let mut s = 0u64;
                        for i in 0..len / 4 {
                            s = s.saturating_add(c.be32(off, i) as u64);
                        }
                        n.uw = s;
                    } else if c.name_is(name, b"opp-microvolt") {
                        // `<target>` or `<target min max>` per supply; the
                        // first supply is the one read.
                        n.uv = match len / 4 {
                            1 => [c.be32(off, 0); 3],
                            0 | 2 => [0; 3],
                            _ => [c.be32(off, 0), c.be32(off, 1), c.be32(off, 2)],
                        };
                    } else if len == 4 && c.name_is(name, b"entry-latency-us") {
                        n.entry = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"exit-latency-us") {
                        n.exit = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"min-residency-us") {
                        n.resid = c.be32(off, 0);
                    } else if len == 4
                        && (c.name_is(name, b"arm,psci-suspend-param") || c.name_is(name, b"riscv,sbi-suspend-param"))
                    {
                        n.suspend = Some(c.be32(off, 0));
                    } else if c.name_is(name, b"local-timer-stop") {
                        n.timer_stop = true;
                    } else if c.name_is(name, b"idle-state-name") {
                        let v = c.bytes(off, len);
                        let s = v.split(|&b| b == 0).next().unwrap_or(&[]);
                        let k = s.len().min(DT_ENERGY_NAME);
                        n.name[..k].copy_from_slice(&s[..k]);
                        n.name_len = k as u8;
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => break,
        }
    }
    Some(out)
}

// ---------------------------------------------------------------
// Thermal zones: /thermal-zones (the thermal framework)
// ---------------------------------------------------------------

/// Zones [`dtb_thermal`] records (the SpacemiT K1 tree has five: soc, package,
/// gpu and one per cluster). `azos_energy::thermal::MAX_ZONES` is held equal to
/// it by a const assertion there.
pub const DT_THERMAL_ZONES: usize = 8;
/// Trips per zone it records.
pub const DT_THERMAL_TRIPS: usize = 6;
/// Cooling maps per zone it records.
pub const DT_THERMAL_MAPS: usize = 6;
/// Cooling devices per map it records.
pub const DT_THERMAL_COOLERS: usize = 2;
/// Bytes of a zone name it keeps.
pub const DT_THERMAL_NAME: usize = 16;
/// `type = "passive"`.
pub const DT_TRIP_PASSIVE: u8 = 0;
/// `type = "active"`.
pub const DT_TRIP_ACTIVE: u8 = 1;
/// `type = "hot"`.
pub const DT_TRIP_HOT: u8 = 2;
/// `type = "critical"`.
pub const DT_TRIP_CRITICAL: u8 = 3;
/// A `type` this reader does not know.
pub const DT_TRIP_UNKNOWN: u8 = u8::MAX;
/// `THERMAL_NO_LIMIT` in a `cooling-device` cell: no bound.
pub const DT_THERMAL_NO_LIMIT: u32 = u32::MAX;
/// `compatible = "pwm-fan"` nodes [`dtb_thermal`] records.
pub const DT_FANS: usize = 4;
/// Entries of a fan's `cooling-levels` it keeps.
pub const DT_FAN_LEVELS: usize = 8;

/// One `compatible = "pwm-fan"` node: a fan on a PWM channel, a cooling device
/// a zone's `cooling-maps` may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtFan {
    /// Its phandle (what a `cooling-device` entry names).
    pub phandle: u32,
    /// `pwms`: the PWM controller's phandle, 0 if absent.
    pub pwm: u32,
    /// The channel `pwms` names, decoded by the controller's `#pwm-cells`
    /// (one cell: the period alone, channel 0).
    pub pwm_channel: u32,
    /// The period `pwms` names, ns (0 when the specifier has none).
    pub period_ns: u32,
    /// The first `reg` address of the PWM controller, 0 when it is not in
    /// the tree: what the kernel matches against the controller it drives.
    pub pwm_base: u64,
    /// The switched supply's GPIO line: `fan-supply` names a
    /// `regulator-fixed` whose `gpio` is on a controller of the tree.
    pub supply_gpio: Option<DtGpioLine>,
    /// The tachometer's line, when the fan's interrupt parent is a GPIO
    /// controller of the tree (the specifier's first cell is the pin).
    pub tach_gpio: Option<DtGpioLine>,
    /// `cooling-levels`, each clamped to 255 (the binding's scale).
    pub levels: [u8; DT_FAN_LEVELS],
    /// Entries used in `levels`.
    pub n_levels: u8,
    /// `pulses-per-revolution`, 0 if absent.
    pub ppr: u32,
    /// The node has `interrupts` or `interrupts-extended`: the tachometer's
    /// line.
    pub tach: bool,
    /// `fan-supply`: the switched supply's phandle, 0 if none.
    pub supply: u32,
    /// More `cooling-levels` than fit.
    pub truncated: bool,
}

/// A line of a GPIO controller of the tree, as a specifier names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtGpioLine {
    /// The first `reg` address of the controller.
    pub ctrl_base: u64,
    /// The specifier's cells (the controller's `#gpio-cells`, or the
    /// interrupt specifier's), at most three.
    pub cells: [u32; 3],
    /// Cells used.
    pub n_cells: u8,
    /// The line is on when driven high (a `regulator-fixed`'s
    /// `enable-active-high`; the binding's default is active low).
    pub active_high: bool,
}

impl DtGpioLine {
    /// The specifier's cells.
    pub fn cells(&self) -> &[u32] {
        &self.cells[..self.n_cells as usize]
    }
}

/// Controllers and regulators [`dtb_thermal`] keeps to resolve its fans.
const DT_FAN_PROVIDERS: usize = 8;

/// A node a fan's properties may name: a PWM or GPIO controller, or a
/// `regulator-fixed`.
#[derive(Clone, Copy)]
struct Provider {
    phandle: u32,
    base: u64,
    /// `#pwm-cells`, 0 if none.
    pwm_cells: u32,
    gpio_controller: bool,
    regulator: bool,
    /// A regulator's `gpio`/`gpios`: the controller's phandle and the cells.
    gpio: [u32; 4],
    gpio_len: u8,
    active_high: bool,
}

impl Provider {
    const EMPTY: Self = Self {
        phandle: 0,
        base: 0,
        pwm_cells: 0,
        gpio_controller: false,
        regulator: false,
        gpio: [0; 4],
        gpio_len: 0,
        active_high: false,
    };
}

/// A fan's raw specifiers, decoded once the providers are known.
#[derive(Clone, Copy)]
struct FanRaw {
    pwms: [u32; 4],
    pwms_len: u8,
    irq_parent: u32,
    irq: [u32; 3],
    irq_len: u8,
}

impl FanRaw {
    const EMPTY: Self = Self { pwms: [0; 4], pwms_len: 0, irq_parent: 0, irq: [0; 3], irq_len: 0 };
}

/// Decode a fan's `pwms` and lines against the providers read.
fn resolve_fan(f: &mut DtFan, raw: &FanRaw, providers: &[Provider]) {
    let by = |ph: u32| providers.iter().find(|p| ph != 0 && p.phandle == ph);
    let cells = &raw.pwms[1..raw.pwms_len.max(1) as usize];
    let ctrl = by(f.pwm).filter(|p| p.pwm_cells != 0);
    let (channel, period) = match (ctrl.map(|p| p.pwm_cells), cells) {
        (Some(1), [period, ..]) => (0, *period),
        (_, [ch, period, ..]) => (*ch, *period),
        (_, [ch]) => (*ch, 0),
        _ => (0, 0),
    };
    f.pwm_channel = channel;
    f.period_ns = period;
    f.pwm_base = ctrl.map_or(0, |p| p.base);
    f.supply_gpio = by(f.supply).filter(|r| r.regulator && r.gpio_len >= 2).and_then(|r| {
        let c = by(r.gpio[0]).filter(|c| c.gpio_controller)?;
        let n = (r.gpio_len - 1).min(3);
        let mut cells = [0; 3];
        cells[..n as usize].copy_from_slice(&r.gpio[1..1 + n as usize]);
        Some(DtGpioLine { ctrl_base: c.base, cells, n_cells: n, active_high: r.active_high })
    });
    f.tach_gpio = by(raw.irq_parent).filter(|c| c.gpio_controller && f.tach && raw.irq_len != 0).map(|c| {
        DtGpioLine { ctrl_base: c.base, cells: raw.irq, n_cells: raw.irq_len, active_high: true }
    });
}

impl DtFan {
    /// The duty table read.
    pub fn levels(&self) -> &[u8] {
        &self.levels[..self.n_levels as usize]
    }
}

/// One node of a zone's `trips`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtTrip {
    /// Its phandle (what a cooling map's `trip` names).
    pub phandle: u32,
    /// `temperature`, milli-degrees Celsius.
    pub temp_mdeg: i32,
    /// `hysteresis`, milli-degrees.
    pub hyst_mdeg: u32,
    /// `type`, one of the `DT_TRIP_*`.
    pub kind: u8,
}

/// One `cooling-device` entry: `<&cpu min max>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtCooler {
    /// Phandle of the cooled node (a CPU node).
    pub phandle: u32,
    /// Lowest cooling state, or [`DT_THERMAL_NO_LIMIT`].
    pub min: u32,
    /// Highest cooling state, or [`DT_THERMAL_NO_LIMIT`].
    pub max: u32,
}

/// One node of a zone's `cooling-maps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtMap {
    /// Phandle of the trip it applies to.
    pub trip: u32,
    /// Its `cooling-device` entries (three cells each, `#cooling-cells = <2>`).
    pub coolers: [DtCooler; DT_THERMAL_COOLERS],
    /// Entries used in `coolers`.
    pub n_coolers: u8,
}

/// One child of `/thermal-zones`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtZone {
    /// The node name, truncated.
    pub name: [u8; DT_THERMAL_NAME],
    /// Bytes used in `name`.
    pub name_len: u8,
    /// `polling-delay-passive`, ms.
    pub poll_passive_ms: u32,
    /// `polling-delay`, ms.
    pub poll_ms: u32,
    /// Phandle of the first `thermal-sensors` entry, 0 if none.
    pub sensor: u32,
    /// The sensor specifier cell after it (which channel of the sensor), 0 if none.
    pub sensor_cell: u32,
    /// Trips, document order.
    pub trips: [DtTrip; DT_THERMAL_TRIPS],
    /// Entries used in `trips`.
    pub n_trips: u8,
    /// Cooling maps, document order.
    pub maps: [DtMap; DT_THERMAL_MAPS],
    /// Entries used in `maps`.
    pub n_maps: u8,
    /// A trip or a map did not fit and was dropped.
    pub truncated: bool,
}

/// Everything [`dtb_thermal`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtThermal {
    /// Zones not marked `status = "disabled"`, document order.
    pub zones: [DtZone; DT_THERMAL_ZONES],
    /// Entries used in `zones`.
    pub n_zones: u8,
    /// Phandle of every `device_type = "cpu"` node, document order (0 for a
    /// CPU without one). The index is the node's place, not the logical CPU
    /// the energy model's masks name: `azos_thermal::dt::cpus_by_logical`
    /// reorders it by `cpu_regs` before the zones are built.
    pub cpus: [u32; MAX_CPU_REG],
    /// The `reg` of each node in `cpus` (hart id, MPIDR).
    pub cpu_regs: [u64; MAX_CPU_REG],
    /// Entries used in `cpus`.
    pub n_cpus: u8,
    /// `pwm-fan` nodes not marked disabled, document order.
    pub fans: [DtFan; DT_FANS],
    /// Entries used in `fans`.
    pub n_fans: u8,
    /// A zone, a CPU or a fan did not fit and was dropped.
    pub truncated: bool,
}

impl DtThermal {
    const EMPTY_TRIP: DtTrip = DtTrip { phandle: 0, temp_mdeg: 0, hyst_mdeg: 0, kind: DT_TRIP_UNKNOWN };
    const EMPTY_MAP: DtMap = DtMap {
        trip: 0,
        coolers: [DtCooler { phandle: 0, min: 0, max: 0 }; DT_THERMAL_COOLERS],
        n_coolers: 0,
    };
    const EMPTY_ZONE: DtZone = DtZone {
        name: [0; DT_THERMAL_NAME],
        name_len: 0,
        poll_passive_ms: 0,
        poll_ms: 0,
        sensor: 0,
        sensor_cell: 0,
        trips: [Self::EMPTY_TRIP; DT_THERMAL_TRIPS],
        n_trips: 0,
        maps: [Self::EMPTY_MAP; DT_THERMAL_MAPS],
        n_maps: 0,
        truncated: false,
    };
    const EMPTY_FAN: DtFan = DtFan {
        phandle: 0,
        pwm: 0,
        pwm_channel: 0,
        period_ns: 0,
        pwm_base: 0,
        supply_gpio: None,
        tach_gpio: None,
        levels: [0; DT_FAN_LEVELS],
        n_levels: 0,
        ppr: 0,
        tach: false,
        supply: 0,
        truncated: false,
    };
    /// Nothing read.
    pub const EMPTY: Self = Self {
        zones: [Self::EMPTY_ZONE; DT_THERMAL_ZONES],
        n_zones: 0,
        cpus: [0; MAX_CPU_REG],
        cpu_regs: [0; MAX_CPU_REG],
        n_cpus: 0,
        fans: [Self::EMPTY_FAN; DT_FANS],
        n_fans: 0,
        truncated: false,
    };

    /// The fans read.
    pub fn fans(&self) -> &[DtFan] {
        &self.fans[..self.n_fans as usize]
    }

    /// The zones read.
    pub fn zones(&self) -> &[DtZone] {
        &self.zones[..self.n_zones as usize]
    }
    /// The CPU phandles read.
    pub fn cpus(&self) -> &[u32] {
        &self.cpus[..self.n_cpus as usize]
    }
}

impl DtZone {
    /// The zone's node name.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
    /// The trips read.
    pub fn trips(&self) -> &[DtTrip] {
        &self.trips[..self.n_trips as usize]
    }
    /// The maps read.
    pub fn maps(&self) -> &[DtMap] {
        &self.maps[..self.n_maps as usize]
    }
}

impl DtMap {
    /// The coolers read.
    pub fn coolers(&self) -> &[DtCooler] {
        &self.coolers[..self.n_coolers as usize]
    }
}

/// What a node of the `thermal-zones` subtree is, told from its parent and
/// its name (the binding gives these nodes no `compatible`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ThermalKind {
    Other,
    Zones,
    Zone,
    Trips,
    Trip,
    Maps,
    Map,
}

#[derive(Clone, Copy)]
struct ThermalNode {
    kind: ThermalKind,
    is_cpu: bool,
    is_fan: bool,
    fan: DtFan,
    fan_raw: FanRaw,
    prov: Provider,
    regulator: bool,
    /// `#address-cells`: how its children's `reg` starts (2 when absent).
    addr_cells: u8,
    disabled: bool,
    phandle: u32,
    reg: u64,
    name: [u8; DT_THERMAL_NAME],
    name_len: u8,
    zone: DtZone,
    trip: DtTrip,
    map: DtMap,
}

impl ThermalNode {
    const EMPTY: Self = Self {
        kind: ThermalKind::Other,
        is_cpu: false,
        is_fan: false,
        fan: DtThermal::EMPTY_FAN,
        fan_raw: FanRaw::EMPTY,
        prov: Provider::EMPTY,
        regulator: false,
        addr_cells: 2,
        disabled: false,
        phandle: 0,
        reg: 0,
        name: [0; DT_THERMAL_NAME],
        name_len: 0,
        zone: DtThermal::EMPTY_ZONE,
        trip: DtThermal::EMPTY_TRIP,
        map: DtThermal::EMPTY_MAP,
    };
}

/// Read the `thermal-zones` binding: per child of the `thermal-zones` node,
/// `polling-delay-passive`, `polling-delay`, the first `thermal-sensors`
/// entry, every node of its `trips` (`temperature`, `hysteresis`, `type`,
/// `phandle`) and of its `cooling-maps` (`trip`, `cooling-device`); plus the
/// phandle and `reg` of every CPU node, in document order, so a cooling device
/// can be resolved to the logical CPU the energy model's performance domains
/// use (`azos_thermal::dt::cpus_by_logical`); and every `pwm-fan` node
/// (`pwms`, `cooling-levels`, `pulses-per-revolution`, whether it has an
/// interrupt for its tachometer, `fan-supply`), a cooling device a map may
/// name like a CPU.
/// Phandles are left unresolved; `azos_thermal::dt` resolves them.
///
/// The binding gives these nodes no `compatible`, so they are recognised by
/// position: the node named `thermal-zones`, its children, their `trips` and
/// `cooling-maps` children and the nodes under those.
///
/// Not read: `thermal-sensors` past the first entry, `contribution`,
/// `coefficients`, `sustainable-power` (the power allocator is not a governor
/// here) and `cooling-device` entries past the second of a map. `None` only
/// for a blob this cannot read; a DTB with no `thermal-zones` gives an empty
/// [`DtThermal`].
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_thermal(ptr: *const u8) -> Option<DtThermal> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let mut out = DtThermal::EMPTY;
    let mut st = [ThermalNode::EMPTY; ENERGY_SCAN_DEPTH];
    let mut depth = 0usize;
    let mut providers = [Provider::EMPTY; DT_FAN_PROVIDERS];
    let mut n_providers = 0usize;
    let mut raws = [FanRaw::EMPTY; DT_FANS];
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                depth += 1;
                if depth >= ENERGY_SCAN_DEPTH {
                    break;
                }
                let name = unsafe { c.node_name() };
                let mut n = ThermalNode::EMPTY;
                n.kind = match st[depth - 1].kind {
                    ThermalKind::Zones => ThermalKind::Zone,
                    ThermalKind::Zone if name == b"trips" => ThermalKind::Trips,
                    ThermalKind::Zone if name == b"cooling-maps" => ThermalKind::Maps,
                    ThermalKind::Trips => ThermalKind::Trip,
                    ThermalKind::Maps => ThermalKind::Map,
                    ThermalKind::Other if name == b"thermal-zones" => ThermalKind::Zones,
                    _ => ThermalKind::Other,
                };
                let k = name.len().min(DT_THERMAL_NAME);
                n.name[..k].copy_from_slice(&name[..k]);
                n.name_len = k as u8;
                st[depth] = n;
            }
            Some(Tok::End) => {
                if depth == 0 {
                    break;
                }
                let n = st[depth];
                match n.kind {
                    // The zone is two levels up: zone > trips|cooling-maps > node.
                    ThermalKind::Trip | ThermalKind::Map if depth >= 2 => {
                        let z = &mut st[depth - 2].zone;
                        if n.kind == ThermalKind::Trip {
                            if (z.n_trips as usize) < DT_THERMAL_TRIPS {
                                let mut t = n.trip;
                                t.phandle = n.phandle;
                                z.trips[z.n_trips as usize] = t;
                                z.n_trips += 1;
                            } else {
                                z.truncated = true;
                            }
                        } else if (z.n_maps as usize) < DT_THERMAL_MAPS {
                            z.maps[z.n_maps as usize] = n.map;
                            z.n_maps += 1;
                        } else {
                            z.truncated = true;
                        }
                    }
                    ThermalKind::Zone if !n.disabled => {
                        if (out.n_zones as usize) < DT_THERMAL_ZONES {
                            let mut z = n.zone;
                            z.name = n.name;
                            z.name_len = n.name_len;
                            out.zones[out.n_zones as usize] = z;
                            out.n_zones += 1;
                        } else {
                            out.truncated = true;
                        }
                    }
                    _ => {}
                }
                let mut p = n.prov;
                p.regulator = n.regulator;
                if n.phandle != 0 && (p.pwm_cells != 0 || p.gpio_controller || p.regulator) {
                    if n_providers < DT_FAN_PROVIDERS {
                        p.phandle = n.phandle;
                        providers[n_providers] = p;
                        n_providers += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                if n.is_fan && !n.disabled {
                    if (out.n_fans as usize) < DT_FANS {
                        let mut f = n.fan;
                        f.phandle = n.phandle;
                        raws[out.n_fans as usize] = n.fan_raw;
                        out.fans[out.n_fans as usize] = f;
                        out.n_fans += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                if n.is_cpu {
                    if (out.n_cpus as usize) < MAX_CPU_REG {
                        out.cpus[out.n_cpus as usize] = n.phandle;
                        out.cpu_regs[out.n_cpus as usize] = n.reg;
                        out.n_cpus += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= ENERGY_SCAN_DEPTH {
                    continue;
                }
                let parent_cells = st[depth - 1].addr_cells;
                let n = &mut st[depth];
                unsafe {
                    if c.name_is(name, b"device_type") {
                        n.is_cpu = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"cpu"[..]);
                    } else if c.name_is(name, b"compatible") {
                        let mut list = c.bytes(off, len).split(|&b| b == 0);
                        n.is_fan = list.clone().any(|s| s == b"pwm-fan");
                        n.regulator = list.any(|s| s == b"regulator-fixed");
                    } else if len >= 4 && len % 4 == 0 && c.name_is(name, b"pwms") {
                        let k = (len / 4).min(4);
                        for i in 0..k {
                            n.fan_raw.pwms[i] = c.be32(off, i);
                        }
                        n.fan_raw.pwms_len = k as u8;
                        n.fan.pwm = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"#pwm-cells") {
                        n.prov.pwm_cells = c.be32(off, 0);
                    } else if c.name_is(name, b"gpio-controller") {
                        n.prov.gpio_controller = true;
                    } else if c.name_is(name, b"enable-active-high") {
                        n.prov.active_high = true;
                    } else if len >= 8 && len % 4 == 0 && (c.name_is(name, b"gpio") || c.name_is(name, b"gpios")) {
                        let k = (len / 4).min(4);
                        for i in 0..k {
                            n.prov.gpio[i] = c.be32(off, i);
                        }
                        n.prov.gpio_len = k as u8;
                    } else if len == 4 && c.name_is(name, b"interrupt-parent") {
                        n.fan_raw.irq_parent = c.be32(off, 0);
                    } else if len % 4 == 0 && c.name_is(name, b"cooling-levels") {
                        let k = (len / 4).min(DT_FAN_LEVELS);
                        for i in 0..k {
                            n.fan.levels[i] = c.be32(off, i).min(255) as u8;
                        }
                        n.fan.n_levels = k as u8;
                        n.fan.truncated = len / 4 > DT_FAN_LEVELS;
                    } else if len == 4 && c.name_is(name, b"pulses-per-revolution") {
                        n.fan.ppr = c.be32(off, 0);
                    } else if len >= 4 && len % 4 == 0 && c.name_is(name, b"interrupts") {
                        n.fan.tach = true;
                        let k = (len / 4).min(3);
                        for i in 0..k {
                            n.fan_raw.irq[i] = c.be32(off, i);
                        }
                        n.fan_raw.irq_len = k as u8;
                    } else if len >= 8 && len % 4 == 0 && c.name_is(name, b"interrupts-extended") {
                        n.fan.tach = true;
                        n.fan_raw.irq_parent = c.be32(off, 0);
                        let k = (len / 4 - 1).min(3);
                        for i in 0..k {
                            n.fan_raw.irq[i] = c.be32(off, 1 + i);
                        }
                        n.fan_raw.irq_len = k as u8;
                    } else if len == 4 && c.name_is(name, b"fan-supply") {
                        n.fan.supply = c.be32(off, 0);
                    } else if c.name_is(name, b"status") {
                        n.disabled = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"disabled"[..]);
                    } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                        n.phandle = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"#address-cells") {
                        n.addr_cells = c.be32(off, 0).min(2) as u8;
                    } else if c.name_is(name, b"reg") && len >= 4 {
                        // The first address, by the parent's `#address-cells`:
                        // what a fan's provider is matched by.
                        n.prov.base = if parent_cells == 2 && len >= 8 {
                            ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                        } else {
                            c.be32(off, 0) as u64
                        };
                        // Kept for every node, read only for a CPU's: `reg` may
                        // come before `device_type` (the JH7110's CPU nodes).
                        if len == 4 || len == 8 {
                            n.reg = if len == 8 {
                                ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                            } else {
                                c.be32(off, 0) as u64
                            };
                        }
                    } else if len == 4 && c.name_is(name, b"polling-delay-passive") {
                        n.zone.poll_passive_ms = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"polling-delay") {
                        n.zone.poll_ms = c.be32(off, 0);
                    } else if len >= 4 && c.name_is(name, b"thermal-sensors") {
                        n.zone.sensor = c.be32(off, 0);
                        n.zone.sensor_cell = if len >= 8 { c.be32(off, 1) } else { 0 };
                    } else if len == 4 && c.name_is(name, b"temperature") {
                        n.trip.temp_mdeg = c.be32(off, 0) as i32;
                    } else if len == 4 && c.name_is(name, b"hysteresis") {
                        n.trip.hyst_mdeg = c.be32(off, 0);
                    } else if c.name_is(name, b"type") {
                        n.trip.kind = match c.bytes(off, len).split(|&b| b == 0).next() {
                            Some(b"passive") => DT_TRIP_PASSIVE,
                            Some(b"active") => DT_TRIP_ACTIVE,
                            Some(b"hot") => DT_TRIP_HOT,
                            Some(b"critical") => DT_TRIP_CRITICAL,
                            _ => DT_TRIP_UNKNOWN,
                        };
                    } else if len == 4 && c.name_is(name, b"trip") {
                        n.map.trip = c.be32(off, 0);
                    } else if len >= 12 && len % 12 == 0 && c.name_is(name, b"cooling-device") {
                        let k = (len / 12).min(DT_THERMAL_COOLERS);
                        for i in 0..k {
                            n.map.coolers[i] = DtCooler {
                                phandle: c.be32(off, 3 * i),
                                min: c.be32(off, 3 * i + 1),
                                max: c.be32(off, 3 * i + 2),
                            };
                        }
                        n.map.n_coolers = k as u8;
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => break,
        }
    }
    for (f, raw) in out.fans[..out.n_fans as usize].iter_mut().zip(&raws) {
        resolve_fan(f, raw, &providers[..n_providers]);
    }
    Some(out)
}

// ---------------------------------------------------------------
// CPU topology: /cpus/cpu-map and capacity-dmips-mhz
// ---------------------------------------------------------------

/// CPU nodes [`dtb_cpu_topology`] records, in document order (the same bound
/// as [`MAX_CPU_REG`]).
pub const DT_TOPO_CPUS: usize = MAX_CPU_REG;
/// A level the `cpu-map` does not name.
pub const DT_TOPO_NONE: u32 = u32::MAX;

/// One `device_type = "cpu"` node and where `/cpus/cpu-map` puts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtCpuTopo {
    /// Its `reg`: the hart id on riscv64, the MPIDR affinity on aarch64.
    pub reg: u64,
    /// `capacity-dmips-mhz`, 0 if absent.
    pub capacity_dmips_mhz: u32,
    /// Ordinal of its `socketN` node among all of them, [`DT_TOPO_NONE`] when
    /// the map has no socket level.
    pub socket: u32,
    /// Ordinal of the innermost `clusterN` node holding it, or
    /// [`DT_TOPO_NONE`]. (The binding nests clusters; the innermost is the one
    /// whose cores share what a cluster shares.)
    pub cluster: u32,
    /// Ordinal of its `coreN` node. Hardware threads (`threadN` children of
    /// one core) have the same one. [`DT_TOPO_NONE`] when the CPU is not in
    /// the map.
    pub core: u32,
}

/// Everything [`dtb_cpu_topology`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtTopology {
    /// CPU nodes, document order.
    pub cpus: [DtCpuTopo; DT_TOPO_CPUS],
    /// Entries used in `cpus`.
    pub n_cpus: usize,
    /// The DTB has a `/cpus/cpu-map`.
    pub has_cpu_map: bool,
    /// More CPU nodes, or `cpu-map` leaves, than fit were present.
    pub truncated: bool,
}

impl DtTopology {
    const EMPTY_CPU: DtCpuTopo =
        DtCpuTopo { reg: 0, capacity_dmips_mhz: 0, socket: DT_TOPO_NONE, cluster: DT_TOPO_NONE, core: DT_TOPO_NONE };

    /// Nothing read.
    pub const EMPTY: Self =
        Self { cpus: [Self::EMPTY_CPU; DT_TOPO_CPUS], n_cpus: 0, has_cpu_map: false, truncated: false };

    /// The CPUs read.
    pub fn cpus(&self) -> &[DtCpuTopo] {
        &self.cpus[..self.n_cpus]
    }
}

/// Deepest nesting [`dtb_cpu_topology`] follows.
const TOPO_SCAN_DEPTH: usize = 16;

/// What a node of the scan is, by name: `cpus`, `cpu-map` under it, and the
/// four kinds of node under `cpu-map`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TopoKind {
    Other,
    Cpus,
    Map,
    Socket,
    Cluster,
    Core,
    Thread,
}

#[derive(Clone, Copy)]
struct TopoNode {
    kind: TopoKind,
    is_cpu: bool,
    phandle: u32,
    reg: u64,
    cap: u32,
    socket: u32,
    cluster: u32,
    core: u32,
}

impl TopoNode {
    const EMPTY: Self = Self {
        kind: TopoKind::Other,
        is_cpu: false,
        phandle: 0,
        reg: 0,
        cap: 0,
        socket: DT_TOPO_NONE,
        cluster: DT_TOPO_NONE,
        core: DT_TOPO_NONE,
    };
}

/// Read where `/cpus/cpu-map` puts each CPU, and each CPU's
/// `capacity-dmips-mhz`.
///
/// The map is a tree of `socketN` / `clusterN` / `coreN` / `threadN` nodes
/// (the same for riscv64 and arm); a leaf names its CPU with `cpu = <phandle>`.
/// Each socket, cluster and core node gets the next ordinal in document order,
/// so two CPUs share a level exactly when their ordinals at it are equal.
/// A leaf directly in a cluster (the binding does not allow it) is a core of
/// its own. A DTB with no map gives every CPU all [`DT_TOPO_NONE`]. CPU nodes
/// are recognised by `device_type`, the map by node names (it has no
/// `compatible`), through the same bounded [`TokCursor`] [`dtb_energy`] uses.
/// Phandles are resolved here: a CPU without a `phandle`, or one no leaf names,
/// is not in the map.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_cpu_topology(ptr: *const u8) -> Option<DtTopology> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let mut out = DtTopology::EMPTY;
    // Leaves of the map: (phandle, socket, cluster, core).
    let mut leaves = [(0u32, DT_TOPO_NONE, DT_TOPO_NONE, DT_TOPO_NONE); DT_TOPO_CPUS];
    let mut n_leaves = 0usize;
    // Each CPU node's `phandle`, index = its place in `out.cpus`.
    let mut cpu_phandle = [0u32; DT_TOPO_CPUS];
    let (mut n_socket, mut n_cluster, mut n_core) = (0u32, 0u32, 0u32);
    let mut st = [TopoNode::EMPTY; TOPO_SCAN_DEPTH];
    let mut depth = 0usize;
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                if depth + 1 >= TOPO_SCAN_DEPTH {
                    break;
                }
                let parent = st[depth];
                depth += 1;
                let name = unsafe { c.node_name() };
                let mut n = TopoNode::EMPTY;
                n.kind = if depth == 2 && name == b"cpus" {
                    TopoKind::Cpus
                } else if parent.kind == TopoKind::Cpus && name == b"cpu-map" {
                    out.has_cpu_map = true;
                    TopoKind::Map
                } else if matches!(
                    parent.kind,
                    TopoKind::Map | TopoKind::Socket | TopoKind::Cluster | TopoKind::Core
                ) {
                    if name.starts_with(b"socket") {
                        TopoKind::Socket
                    } else if name.starts_with(b"cluster") {
                        TopoKind::Cluster
                    } else if name.starts_with(b"core") {
                        TopoKind::Core
                    } else if name.starts_with(b"thread") {
                        TopoKind::Thread
                    } else {
                        TopoKind::Other
                    }
                } else {
                    TopoKind::Other
                };
                // A node of the map carries its parent's levels, and its own.
                (n.socket, n.cluster, n.core) = (parent.socket, parent.cluster, parent.core);
                match n.kind {
                    TopoKind::Socket => {
                        n.socket = n_socket;
                        n_socket += 1;
                    }
                    TopoKind::Cluster => {
                        n.cluster = n_cluster;
                        n_cluster += 1;
                    }
                    TopoKind::Core => {
                        n.core = n_core;
                        n_core += 1;
                    }
                    _ => {}
                }
                st[depth] = n;
            }
            Some(Tok::End) => {
                if depth == 0 {
                    break;
                }
                let n = st[depth];
                if n.is_cpu {
                    if out.n_cpus < DT_TOPO_CPUS {
                        out.cpus[out.n_cpus] = DtCpuTopo {
                            reg: n.reg,
                            capacity_dmips_mhz: n.cap,
                            socket: DT_TOPO_NONE,
                            cluster: DT_TOPO_NONE,
                            core: DT_TOPO_NONE,
                        };
                        // Kept beside the CPU until the whole map is known.
                        cpu_phandle[out.n_cpus] = n.phandle;
                        out.n_cpus += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= TOPO_SCAN_DEPTH {
                    continue;
                }
                let n = &mut st[depth];
                unsafe {
                    if c.name_is(name, b"device_type") {
                        n.is_cpu = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"cpu"[..]);
                    } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                        n.phandle = c.be32(off, 0);
                    } else if c.name_is(name, b"reg") && (len == 4 || len == 8) {
                        n.reg = if len == 8 {
                            ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                        } else {
                            c.be32(off, 0) as u64
                        };
                    } else if len == 4 && c.name_is(name, b"capacity-dmips-mhz") {
                        n.cap = c.be32(off, 0);
                    } else if len == 4
                        && c.name_is(name, b"cpu")
                        && matches!(n.kind, TopoKind::Cluster | TopoKind::Core | TopoKind::Thread)
                    {
                        if n.core == DT_TOPO_NONE {
                            n.core = n_core;
                            n_core += 1;
                        }
                        if n_leaves < DT_TOPO_CPUS {
                            leaves[n_leaves] = (c.be32(off, 0), n.socket, n.cluster, n.core);
                            n_leaves += 1;
                        } else {
                            out.truncated = true;
                        }
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => break,
        }
    }
    for i in 0..out.n_cpus {
        let ph = cpu_phandle[i];
        if ph == 0 {
            continue;
        }
        if let Some(&(_, socket, cluster, core)) = leaves[..n_leaves].iter().find(|l| l.0 == ph) {
            out.cpus[i].socket = socket;
            out.cpus[i].cluster = cluster;
            out.cpus[i].core = core;
        }
    }
    Some(out)
}


// ---------------------------------------------------------------
// DMA masters outside any IOMMU
// ---------------------------------------------------------------

/// Kinds of bus master the tree can name. A PCI host bridge stands for the
/// functions behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaMaster {
    VirtioMmio,
    PciHost,
    Ethernet,
    Usb,
    Sd,
    Sata,
    DmaEngine,
}

pub const DMA_MASTER_KINDS: usize = 7;

impl DmaMaster {
    pub const ALL: [DmaMaster; DMA_MASTER_KINDS] = [
        DmaMaster::VirtioMmio,
        DmaMaster::PciHost,
        DmaMaster::Ethernet,
        DmaMaster::Usb,
        DmaMaster::Sd,
        DmaMaster::Sata,
        DmaMaster::DmaEngine,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            DmaMaster::VirtioMmio => "virtio-mmio",
            DmaMaster::PciHost => "pci-host",
            DmaMaster::Ethernet => "ethernet",
            DmaMaster::Usb => "usb",
            DmaMaster::Sd => "sd",
            DmaMaster::Sata => "sata",
            DmaMaster::DmaEngine => "dma-engine",
        }
    }
}

/// `compatible` strings of controllers that master memory, by kind. A trailing
/// `*` matches any continuation. The list is the controllers a board this kernel
/// runs on is known to carry; a master it does not name is a hole this walk
/// cannot see.
const DMA_MASTERS: &[(DmaMaster, &[&str])] = &[
    (DmaMaster::VirtioMmio, &["virtio,mmio"]),
    (
        DmaMaster::Ethernet,
        &["brcm,bcm2711-genet-v5", "brcm,genet-v5", "cdns,macb", "cdns,gem", "cdns,zynqmp-gem", "snps,dwmac*", "st,stm32-dwmac", "fsl,imx*-fec", "xlnx,axi-ethernet*"],
    ),
    (
        DmaMaster::Usb,
        &["generic-ohci", "generic-ehci", "generic-xhci", "xhci-platform", "snps,dwc3", "snps,dwc2", "brcm,bcm2835-usb", "brcm,xhci-brcm-v2", "renesas,*xhci*", "fsl,imx*-usb"],
    ),
    (
        DmaMaster::Sd,
        &["arasan,sdhci*", "brcm,bcm2835-sdhci", "brcm,bcm2835-mmc", "brcm,bcm2711-emmc2", "snps,dw-mshc*", "fsl,imx*-usdhc", "sdhci*", "generic-sdhci"],
    ),
    (DmaMaster::Sata, &["generic-ahci", "snps,dwc-ahci", "snps,spear-ahci", "ahci-*"]),
    (DmaMaster::DmaEngine, &["arm,pl330", "arm,pl080", "brcm,bcm2835-dma", "ti,edma3*", "snps,dma-spear1340", "xlnx,zynqmp-dma*"]),
];

fn compat_matches(pattern: &str, s: &[u8]) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => s.starts_with(prefix.as_bytes()),
        None => s == pattern.as_bytes(),
    }
}

/// The kind of master a node is, from its `compatible` (NUL-separated strings)
/// and whether it is a PCI host bridge; `None` for a node that is none of the
/// listed.
pub fn dma_master_class(compatible: &[u8], pci_host: bool) -> Option<DmaMaster> {
    if pci_host {
        return Some(DmaMaster::PciHost);
    }
    for s in compatible.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        for (kind, patterns) in DMA_MASTERS {
            if patterns.iter().any(|p| compat_matches(p, s)) {
                return Some(*kind);
            }
        }
    }
    None
}

/// Masters the tree lists that name no IOMMU, by kind ([`DmaMaster::ALL`]'s
/// order).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmaHole {
    pub counts: [u16; DMA_MASTER_KINDS],
}

impl DmaHole {
    pub fn total(&self) -> u32 {
        self.counts.iter().map(|&c| c as u32).sum()
    }
}

/// Walk the device nodes and count the DMA masters without `iommus` /
/// `iommu-map`. `None` for a blob [`dtb_devices`] refuses.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_dma_hole(ptr: *const u8) -> Option<DmaHole> {
    let mut hole = DmaHole::default();
    unsafe {
        dtb_devices(ptr, &mut |d| {
            if d.has_iommu {
                return;
            }
            if let Some(kind) = dma_master_class(d.compatible, d.pci_host) {
                let i = DmaMaster::ALL.iter().position(|&k| k == kind).unwrap_or(0);
                hole.counts[i] = hole.counts[i].saturating_add(1);
            }
        })?;
    }
    Some(hole)
}
