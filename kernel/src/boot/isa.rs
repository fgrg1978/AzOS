// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[ISA]` line. Byte-wise UART, no lock and no atomic: aarch64 calls it
//! before the first lock, where an LSE op on an Armv8.0 core would fault.

use azos_arch_api::isa::{self, Ext};
pub(crate) use azos_decision::Guard;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

/// Unlocked UART. A lock here can fault before the first lock exists.
pub(crate) struct Raw;

impl Write for Raw {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            azos_console::uart::putc(b);
        }
        Ok(())
    }
}

/// Print the refusal and power off, so the message is the run's last line.
pub(crate) fn refuse(f: impl FnOnce(&mut Raw) -> core::fmt::Result) -> ! {
    let _ = f(&mut Raw);
    let _ = Raw.write_str("\n");
    azos_arch_api::Boot::shutdown(&azos_arch::ARCH)
}

/// Print `msg` and power off.
pub(crate) fn refuse_text(msg: &str) -> ! {
    refuse(|w| w.write_str(msg))
}

/// Never returns. Brings the UART up: on aarch64 this runs before `uart::init`.
pub(crate) fn refuse_level(level: &str, missing: &str) -> ! {
    azos_console::uart::init();
    refuse(|w| isa::write_level_refusal(w, level, missing))
}

/// Print the line and refuse when a `require`d extension is missing.
pub(crate) fn report(level: &str, exts: &[Ext]) {
    let _ = isa::write_report(&mut Raw, level, exts);
    let _ = Raw.write_str("\n");
    if let Some(e) = isa::first_missing(exts) {
        refuse(|w| isa::write_refusal(w, e));
    }
    warn_user_access_fallbacks(exts);
    report_patch();
}

/// `(extension, its record)`. RISC-V has none: `sstatus.SUM` is always on.
const USER_ACCESS_GUARDS: [(&str, Guard); 3] = [("smep", Guard::Smep), ("smap", Guard::Smap), ("pan", Guard::Pan)];

/// Bits for `probe` guards this CPU lacks. One store: no read-modify-write this early.
static FALLBACK: AtomicU64 = AtomicU64::new(0);

/// A missing `probe` guard means kernel access to user memory is not blocked in hardware.
fn warn_user_access_fallbacks(exts: &[Ext]) {
    let mut absent = 0u64;
    for e in exts {
        let Some(&(_, guard)) = USER_ACCESS_GUARDS.iter().find(|(n, _)| *n == e.name) else { continue };
        if e.state() == isa::ExtState::Absent {
            absent |= 1 << guard as u32;
            let _ = write!(
                Raw,
                "[SEC] warning: {} not present on this CPU ({}=probe): kernel accesses to user memory are not blocked by hardware; {}=require refuses such a CPU\n",
                e.name, e.symbol, e.symbol
            );
        }
    }
    FALLBACK.store(absent, Ordering::Release);
}

pub(crate) const ISA_RISCV64: u64 = 0;
pub(crate) const ISA_AARCH64: u64 = 1;
pub(crate) const ISA_X86_64: u64 = 2;
pub(crate) const ISA_CODE: u64 = match <azos_arch::ArchImpl as azos_arch::ArchPlatform>::ELF_MACHINE {
    azos_recovery::coredump::EM_RISCV => ISA_RISCV64,
    azos_recovery::coredump::EM_AARCH64 => ISA_AARCH64,
    azos_recovery::coredump::EM_X86_64 => ISA_X86_64,
    _ => panic!("the hardening-fallback record names the ISA by code: add one for this ISA"),
};

/// Record each fallback once the decision sink exists. The `[ISA]` line runs first.
pub(crate) fn record_hardening(guard: Guard, why: u64, active: bool) {
    let verdict = if active { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse };
    azos_decision::record_fallback(guard, verdict, [ISA_CODE, why, 0]);
}

pub(crate) fn record_fallbacks() {
    let absent = FALLBACK.load(Ordering::Acquire);
    for &(_, guard) in &USER_ACCESS_GUARDS {
        if absent & (1 << guard as u32) != 0 {
            record_hardening(guard, 0, false);
        }
    }
}

// Empty `"ax"` input so the pool is executable. Kept out of `.text.*` so `*(.text .text.*)` does not swallow it.
core::arch::global_asm!(".pushsection .patch_pool_anchor,\"ax\",%progbits", ".popsection");

extern "C" {
    static __azos_image_id: [u8; 32];
    static _text_start: u8;
    static _text_end: u8;
    static __patch_pool_start: u8;
    static __patch_pool_end: u8;
    static __azos_patch_start: u8;
    static __azos_patch_end: u8;
}

/// Kernel text `[start, end)`.
pub(crate) fn text_range() -> (usize, usize) {
    (&raw const _text_start as usize, &raw const _text_end as usize)
}

pub(crate) fn image_id() -> [u8; 32] {
    // SAFETY: the linker symbol names the 32 read-only bytes reserved for the post-link image ID.
    unsafe { __azos_image_id }
}

pub(crate) fn text_hash() -> [u8; 32] {
    let (s, e) = text_range();
    // SAFETY: the kernel's own text, mapped and readable.
    azos_crypto::sha256::sha256(unsafe { core::slice::from_raw_parts(s as *const u8, e - s) })
}

/// Live-update patch pool `[start, end)`, from the linker symbols.
pub(crate) fn patch_pool() -> (usize, usize) {
    (&raw const __patch_pool_start as usize, &raw const __patch_pool_end as usize)
}

/// Addresses of function entries the compiler left a patch slot at.
pub(crate) fn patch_sites() -> &'static [u64] {
    let (s, e) = (&raw const __azos_patch_start as usize, &raw const __azos_patch_end as usize);
    // SAFETY: the linker script aligns the section to 8 and fills it with whole 8-byte entries; read-only for the kernel's life.
    unsafe { core::slice::from_raw_parts(s as *const u64, (e - s) / azos_arch_api::isa::PATCH_SITE_BYTES) }
}

/// Build id, little-endian words. Zero until [`report`], and with `LIVEPATCH` off.
static BUILD_ID: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// SHA-256 of the linked text. Hashed in `report`, before any boot rewrite, so it matches the ELF.
/// `None` with `LIVEPATCH` off.
pub(crate) fn build_id() -> Option<[u8; 32]> {
    let mut id = [0u8; 32];
    for (i, w) in BUILD_ID.iter().enumerate() {
        id[i * 8..i * 8 + 8].copy_from_slice(&w.load(Ordering::Acquire).to_le_bytes());
    }
    id.iter().any(|&b| b != 0).then_some(id)
}

/// Hash the text. The line prints 16 bytes; a topology row pins 8 to 32.
fn compute_build_id() {
    if !azos_limits::LIVEPATCH {
        return;
    }
    let id = text_hash();
    for (i, w) in BUILD_ID.iter().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&id[i * 8..i * 8 + 8]);
        w.store(u64::from_le_bytes(b), Ordering::Release);
    }
    let _ = Raw.write_str("[PATCH] build=");
    for b in &id[..16] {
        let _ = write!(Raw, "{:02x}", b);
    }
    let _ = Raw.write_str("\n");
}

/// Pool and site sizes come from the linker, so a script that dropped the section shows up here.
fn report_patch() {
    let (ps, pe) = patch_pool();
    let _ = isa::write_patch_line(
        &mut Raw,
        pe - ps,
        patch_sites().len() * isa::PATCH_SITE_BYTES,
        azos_limits::LIVEPATCH_ENTRY_NOPS,
    );
    let _ = Raw.write_str("\n");
    compute_build_id();
}
