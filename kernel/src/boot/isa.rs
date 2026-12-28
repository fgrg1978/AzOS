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
    warn_lacking(exts);
    say_not_used();
    report_patch();
}

/// What a CPU may offer and this kernel never turns on: named at every boot, so a present extension on the `[ISA]` line is not read as a
/// protection held. `(its [`isa::PROTECTIONS`] row, if the kernel uses that row for nothing, what the line says)`: a CPU without such a row
/// loses nothing, so it is not named as lacking.
const NOT_USED: &[(Option<&str>, &str)] = crate::entry::this::UNUSED_PROTECTIONS;

/// How many of [`NOT_USED`] this boot named.
static TOLD_UNUSED: AtomicU64 = AtomicU64::new(0);

/// Runtime canary `canary=unused-protection-untold`: the boot names none.
fn say_not_used() {
    if canary!("unused-protection-untold") {
        return;
    }
    for (told, (_, what)) in NOT_USED.iter().enumerate() {
        if write!(Raw, "[SECURITY] NOT USED by the kernel: {}\n", what).is_ok() {
            TOLD_UNUSED.store(told as u64 + 1, Ordering::Release);
        }
    }
}

/// Runtime canary `canary=unused-protection-lacking`: a protection the kernel never turns on is named as lacking.
fn never_on() -> u64 {
    if canary!("unused-protection-lacking") {
        return 0;
    }
    isa::protection_bits(NOT_USED.iter().filter_map(|(row, _)| *row))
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

/// [`isa::lacking`] of the boot CPU, for the record.
static LACKING: AtomicU64 = AtomicU64::new(0);

/// Above the General level each protection the CPU lacks is named. The user-memory guards have the line above at every level, and an open core defect the ISA's own.
fn warn_lacking(exts: &[Ext]) {
    if super::security::LEVEL == 0 {
        return;
    }
    let lacking = isa::lacking(exts) & !never_on();
    LACKING.store(lacking, Ordering::Release);
    for (i, name) in isa::PROTECTIONS.iter().enumerate() {
        if lacking >> i & 1 != 0 && !USER_ACCESS_GUARDS.iter().any(|(n, _)| n == name) {
            let _ = write!(Raw, "[SECURITY] CPU LACKS {}: the boot goes on without it (its Kconfig choice `require` refuses such a CPU)\n", name);
        }
    }
}

/// One record a boot above the General level: the protections the boot CPU lacks and the core defects it stays open to, as two masks.
/// Runtime canary `canary=cpu-gap-record-skip`: no record.
fn record_lacking() {
    use azos_arch::ArchEntry as _;
    if super::security::LEVEL == 0 || canary!("cpu-gap-record-skip") {
        return;
    }
    let (lacking, open) = (LACKING.load(Ordering::Acquire), crate::ARCH_ENTRY.open_defects().0);
    if lacking | open != 0 {
        azos_records::kwarn!("[SECURITY] CPU gaps recorded: {} protection(s) lacking ({:#x}), {} core defect(s) open ({:#x})",
                             lacking.count_ones(), lacking, open.count_ones(), open);
        azos_decision::record_fallback(Guard::CpuGaps, azos_decision::Verdict::Refuse, [ISA_CODE, lacking, open]);
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn security_unused_protection_never_lacking() {
        let unused = isa::protection_bits(NOT_USED.iter().filter_map(|(row, _)| *row));
        if LACKING.load(Ordering::Acquire) & unused != 0 {
            return Err("a protection the kernel never turns on is named as lacking");
        }
        Ok(())
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn security_unused_protections_are_told() {
        if TOLD_UNUSED.load(Ordering::Acquire) != NOT_USED.len() as u64 {
            return Err("the boot did not name every protection the kernel never turns on");
        }
        Ok(())
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn security_cpu_gaps_recorded_once() {
        use azos_arch::ArchEntry as _;
        if !azos_decision::ON {
            return Ok(());
        }
        let want = (LACKING.load(Ordering::Acquire), crate::ARCH_ENTRY.open_defects().0);
        let mut records = (1..=azos_decision::total()).filter_map(azos_decision::get)
            .filter(|r| r.rule == azos_decision::Rule::HardeningFallback as u8 && r.subject == Guard::CpuGaps as u32)
            .map(|r| (r.n[1], r.n[2]));
        match (records.next(), records.next()) {
            (None, _) if super::security::LEVEL == 0 || want == (0, 0) => Ok(()),
            (Some(first), None) if super::security::LEVEL != 0 && first == want => Ok(()),
            _ => Err("the boot did not leave one record of what this CPU lacks"),
        }
    }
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
    record_lacking();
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
