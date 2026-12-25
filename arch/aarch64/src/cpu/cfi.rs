// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signed returns (FEAT_PAuth, `A64_PAUTH`) and BTI landing pads (`A64_BTI`).
//!
//! `paciasp`, `autiasp`, and `bti` are HINT no-ops until `SCTLR_EL1.EnIA`.
//! Every CPU shares one `APIAKey_EL1`. Signed frames sit on the task stack
//! and have to survive migration. While `EnIA` is set, key A is EL0's too,
//! so without `A64_PAUTH_PROC_KEYS` ring 3 can `pacia` under the kernel key.
//!
//! The key is 128 bits from `RNDRRS` when `A64_RNG` allows, mixed with the
//! counter, the CPU ids, and a stack address. With no FEAT_RNG the counter
//! is the only entropy this early. It is new each boot, and guessable from
//! the boot time. Seeds arrive after the first signed frame, and a live
//! frame pins the key. [`_azos_cfi_enable`] flips `EnIA` with nothing signed
//! on the stack. Doing that inside a Rust function would `autiasp` an
//! address that function never signed. PAuth has to match on every PE. A
//! saved return is signed. Strip it with `xpaclri`.
//!
//! # Per-process keys (`A64_PAUTH_PROC_KEYS`)
//!
//! Each process holds `APIA`, `APIB`, `APDA`, `APDB`, and `APGA`
//! (`UserKeys`), drawn from the kernel DRBG at image load.
//!
//! `spawn` and `exec` draw a fresh set. A `fork` child and a thread copy
//! their creator's, because the child returns through frames the parent
//! signed. EL1 keeps the kernel key in `APIAKey_EL1`. `trap_entry.S` writes
//! `AZOS_PAC_KERNEL_KEY` on entry from EL0, before the first `paciasp`, and
//! the process key just before `eret`. `eret` is a context sync: no `isb`
//! on the way out, one on the way in. The other four keys are written once
//! per switch-in ([`load_user_keys`]), and `eret` carries them. `EnIB`,
//! `EnDA`, and `EnDB` follow `EnIA`. `pacga` has no enable.
//!
//! No FEAT_RNG and an unseeded pool: [`derive_user_keys`] mixes the boot
//! key, the counter, and the slot. Distinct per process, and derived from
//! the kernel key.
//!
//! # BTI (`A64_BTI_ENFORCE`)
//!
//! The pads are already in the code. Enforcement is the `GP` bit on the
//! kernel text leaves (`vmm::guard_range`, after the W^X pass; the mmu
//! `attr_bits` sets it for user text alone). Every CPU that sees the leaf checks.
//! `SCTLR_EL1.BT1` ([`azos_bti_enable`], from boot.S next to
//! `_azos_cfi_enable`) is a separate switch. It stops `paciasp` from being
//! a valid target of a `br` through any register but x16/x17, which is how
//! the compiler emits an indirect tail call under `bti`. Linux sets `BT1`
//! with kernel BTI too. Assembly carries its own pads
//! (`tools/lint/bti_pads_lint.py`). `context_switch` resumes through
//! `ret x9`. BTI does not check that `ret`, because the resume point is the
//! instruction after a `bl`.
//!
//! Ring 3's text is guarded per image, by its `PT_GNU_PROPERTY`
//! (`elf_bounds::landing_pads`, `Mmu::guards_user_text`), with
//! `SCTLR_EL1.BT0`. The vDSO's code page is not: it holds only `svc; ret`
//! pairs, each entered at its start or left by its `ret`.
//!
//! # GCS (FEAT_GCS, Armv9.4; `A64_GCS`, probed only)
//!
//! Hardware return stack, same idea as the x86 CET shadow stack. With
//! `GCSCR_EL1.PCRSEL` set, `bl` pushes the return at `GCSPR_EL1` and `ret`
//! pops it, raising a GCS exception on a mismatch. Mainline Linux runs this
//! for EL0 only. There is no kernel GCS to copy.
//!
//! Still off. `GCSPR_EL1` has to point at GCS pages. A GCS page is a stage-1
//! indirect permission, a `PIR_EL1` nibble of 0x9 (Linux sysreg.h `PIE_GCS`). The
//! direct AP/XN bits have no GCS encoding. `PCRSEL` with no GCS page faults
//! the first `bl`. Kernel mappings can use S1PIE (`A64_S1PIE`, `mmu::pie`):
//! each produced index keeps its direct meaning, index 4 is the kernel GCS
//! page (`vmm::map_gcs`), and `TCR2_EL1` is one value that also carries
//! `ptwin`'s POE, on every CPU path. The hypervisor stub and the split
//! monitor stay out until they save or allow `TCR2_EL1`. A GCS needs
//! `A64_S1PIE` and a CPU where `mmu::pie::on` is true. Until then the EL2
//! trampoline holds `HCRX_EL2.GCSEn` at 0 (`mmu/boot.rs`), so a `GCSCR_EL1`
//! left set by reset does nothing.
//!
//! Unmatched transfers, and what a kernel GCS would need from each:
//!
//! | path | under a kernel GCS |
//! |---|---|
//! | the GCS pages | Before `PCRSEL` is ever set: kernel GCS leaves (`vmm::map_gcs`, index 4) outside the linear map, and each frame's linear alias unmapped or read-only. `vmm::map_gcs` leaves the alias read-write, so a plain store still lands. |
//! | secondary or resumed CPU, before `aarch64_secondary_stage1` | Still on direct permissions. A GCS leaf (AP=00, UXN clear) reads as kernel RW and EL0 execute-only. Flip `PCRSEL` only after that call, and run no EL0 before it. |
//! | `context_switch` `ret x9` | Save `GCSPR_EL1` in `TaskContext` before the `context_saving` release. Load the incoming pointer after. `x9 = CTX_PC = CTX_RA` is what that task's own `bl context_switch` pushed, so the `ret` checks the saved PC. |
//! | new task's first switch (`lifecycle.rs`, `pc = ra = entry`) | Seed its GCS with `entry` (`GCSSTR` with `GCSCR_EL1.STREn`, or the linear alias before the page is mapped as GCS). |
//! | `aarch64_ipc_resume_stub`, `ipc_ktest_resume_tramp` | `IPC_FASTPATH_RESUME`: `ipc_fast_start_at` rewrites `CTX_PC` and abandons the frames it blocked in. The same rewrite empties the task GCS and pushes the stub, or `ret x9` meets the abandoned `bl context_switch`. |
//! | trap entry, `trap_return`, `_svc_native_return` `eret` | An exception and an `eret` neither push nor pop. The handlers' `bl`/`ret` still pair. The IRQ stack shares the task GCS, so size it for task depth plus nesting. |
//! | expected-fault fixup (`trap::fault::expected`) | `eret` to a label in the faulting function. No frame unwound. |
//! | `azos_cpu_save_run` / `azos_cpu_resume_restore` (`resume.rs`) | `GCSPR_EL1` lives in the `SaveArea`. Resume enables `GCSCR_EL1` and restores the pointer before its `ret`. |
//! | `_azos_cfi_enable` and its GCS twin | `PCRSEL` cannot flip inside a function that later `ret`s on an empty GCS. Inline it in boot.S before `bl kernel_main` / `secondary_main` (they never return), or on each CPU's first `context_switch(NULL, ..)`. |
//! | boot.S `br x9` (twice), `_azos_drop_to_el1` `bl` then `eret` | GCS is still off on those paths. |
//! | lx-emul `switch` (`crates/drivers/lx/emul/src/switch/aarch64.rs`) | `ret` lands on another stack. One GCS per lx stack, switched with `GCSSS1` / `GCSSS2`. |
//! | EL2 (hypervisor stub, monitor) | `GCSEn` stays 0 for guests. A guest GCS needs `GCSCR_EL1` / `GCSPR_EL1` in the world switch and `VTCR_EL2.GCSH`. |
//!
//! Encodings: `GCSCR_EL1` is S3_0_C2_C5_0 (PCRSEL 0, RVCHKEN 5, EXLOCKEN 6,
//! PUSHMEn 8, STREn 9), `GCSPR_EL1` S3_0_C2_C5_1, `GCSCRE0_EL1` S3_0_C2_C5_2,
//! `GCSPR_EL0` S3_3_C2_C5_1. `ID_AA64PFR1_EL1.GCS` is 47:44, `HCRX_EL2.GCSEn`
//! is 22. `HFGRTR`/`HFGWTR_EL2` nGCS_EL1 is 53 and nGCS_EL0 is 52.
//! `HFGITR_EL2` nGCSEPP 59, nGCSSTR_EL1 58, nGCSPUSHM_EL1 57.
//! `VTCR_EL2.GCSH` is 40, `TCR2_EL1.PIE` is 1.
//! `GCSPUSHM`/`GCSPOPM`/`GCSSS1`/`GCSSS2` are `sys`/`sysl` `#3, c7, c7, #0..3`.
//! `GCSSTR x1, [x0]` is 0xd91f0c01. `GCSB DSYNC` is `hint #19`. Exception
//! class 0x2D, ISS2.GCS bit 8, `PIR_EL1` nibble 0x9. Still open: `HCRX_EL2.GCSEn`
//! of 0 may disable GCS at EL1 and EL0, or it may only trap the registers.
//!
//! BTI and GCS do not imply each other. `ret x9` skips the BTI check and
//! takes the GCS check. A `br` does the opposite.

use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::sync::atomic::AtomicBool;

use azos_arch_api::splitmix64;

use crate::sysregs::SCTLR_EL1_ENIA;

/// Kernel key `[lo, hi]`. The boot CPU publishes it for every secondary.
/// `trap_entry.S` reads `AZOS_PAC_KERNEL_KEY` by name on every entry from EL0.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[no_mangle]
pub static AZOS_PAC_KERNEL_KEY: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// Nonzero once this boot signs: FEAT_PAuth is present and `EnIA` is on.
/// `trap_entry.S` skips the EL0 key swap while this is 0. The key registers
/// are UNDEFINED without the extension.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[no_mangle]
pub static AZOS_PAC_ON: AtomicU64 = AtomicU64::new(0);
/// Per-hart `APIA` `[lo, hi]` for the process this hart will enter EL0 as
/// (index `TPIDR_EL1`, 16 bytes). [`load_user_keys`] writes it on switch-in.
/// `trap_entry.S` reads it before `eret`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[no_mangle]
pub static AZOS_PAC_USER_APIA: [[AtomicU64; 2]; azos_arch_api::tlb_gen::HARTS] =
    [const { [AtomicU64::new(0), AtomicU64::new(0)] }; azos_arch_api::tlb_gen::HARTS];
/// The boot CPU has a key and has set `EnIA`. Every other CPU follows.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static KEY_READY: AtomicBool = AtomicBool::new(false);

/// `ID_AA64ISAR0_EL1.RNDR` [63:60] means FEAT_RNG.
pub const fn isar0_has_rng(isar0: u64) -> bool {
    (isar0 >> 60) & 0xf >= 1
}

/// Mix the raw sources in a chain, so each one moves both words and the
/// two words come out different.
pub const fn derive_key(rng: [u64; 2], counter: u64, ids: u64, addr: u64) -> (u64, u64) {
    let s = splitmix64(addr);
    let s = splitmix64(s ^ ids);
    let s = splitmix64(s ^ counter);
    let s = splitmix64(s ^ rng[0]);
    let t = splitmix64(s ^ rng[1]);
    (splitmix64(t ^ 0x5851_F42D_4C95_7F2D), splitmix64(t.rotate_left(32) ^ 0xA5A5_A5A5_A5A5_A5A5))
}

/// `EnIA` is set in this `SCTLR_EL1` value.
pub const fn signing_on(sctlr: u64) -> bool {
    sctlr & SCTLR_EL1_ENIA != 0
}

/// Enables for the other three keys: `EnIB` bit 30, `EnDA` bit 27, `EnDB`
/// bit 13. `EnIA` is bit 31 (`SCTLR_EL1_ENIA`).
pub const SCTLR_ENIB: u64 = 1 << 30;
pub const SCTLR_ENDA: u64 = 1 << 27;
pub const SCTLR_ENDB: u64 = 1 << 13;

/// Bits `_azos_cfi_enable` ors in. `EnIA` alone, or all four when processes
/// have their own keys (`proc_keys`). An enabled key that is not private is
/// another shared key.
pub const fn enable_mask(proc_keys: bool) -> u64 {
    if proc_keys {
        SCTLR_EL1_ENIA | SCTLR_ENIB | SCTLR_ENDA | SCTLR_ENDB
    } else {
        SCTLR_EL1_ENIA
    }
}

/// `APIA`, `APIB`, `APDA`, `APDB`, `APGA`, each `[lo, hi]`, in `KEY_*` order.
pub const KEY_WORDS: usize = 10;
/// Bytes of randomness one [`UserKeys`] is drawn from.
pub const KEY_BYTES: usize = KEY_WORDS * 8;
/// Index of the `APIA` `[lo, hi]` pair in a [`UserKeys`].
pub const KEY_IA: usize = 0;
/// Index of the `APIB` pair.
pub const KEY_IB: usize = 2;
/// Index of the `APDA` pair.
pub const KEY_DA: usize = 4;
/// Index of the `APDB` pair.
pub const KEY_DB: usize = 6;
/// Index of the `APGA` pair.
pub const KEY_GA: usize = 8;

/// A process's five pointer-authentication keys.
pub type UserKeys = [u64; KEY_WORDS];

/// Pack little-endian words into a [`UserKeys`].
pub fn keys_from_bytes(b: &[u8; KEY_BYTES]) -> UserKeys {
    let mut k = [0u64; KEY_WORDS];
    for (w, c) in k.iter_mut().zip(b.chunks_exact(8)) {
        let mut x = [0u8; 8];
        x.copy_from_slice(c);
        *w = u64::from_le_bytes(x);
    }
    k
}

/// Keys while the DRBG is still unseeded. Each word is another SplitMix64
/// step of the boot key, the counter, and the table slot. The slot and the
/// counter move every word, so processes differ, and guessing the result
/// takes the kernel key. The mix is still derived from that key. The pool
/// draw is the real source.
pub const fn derive_user_keys(boot: (u64, u64), counter: u64, slot: u64) -> UserKeys {
    let mut s = splitmix64(boot.0 ^ slot.rotate_left(48));
    s = splitmix64(s ^ boot.1);
    s = splitmix64(s ^ counter);
    let mut k = [0u64; KEY_WORDS];
    let mut i = 0;
    while i < KEY_WORDS {
        s = splitmix64(s ^ (i as u64 + 1));
        k[i] = s;
        i += 1;
    }
    k
}

/// Fit to install: `APIA` differs from the kernel key, and no key is all
/// zeroes. An undrawn slot reads as zero.
pub fn keys_usable(k: &UserKeys, kernel: (u64, u64)) -> bool {
    (k[KEY_IA], k[KEY_IA + 1]) != kernel && k.chunks_exact(2).all(|p| p[0] | p[1] != 0)
}

/// Keys for a new image. Uses `random` when the pool returned bytes,
/// otherwise [`derive_user_keys`]. A set that fails [`keys_usable`] (about
/// one chance in 2^64 per word from the pool, or a bug in the mix) is mixed
/// again until it passes. Never the kernel key.
pub fn fresh_user_keys(random: Option<&[u8; KEY_BYTES]>, boot: (u64, u64), counter: u64, slot: u64) -> UserKeys {
    #[cfg(feature = "a64-pac-key-reuse-canary")]
    let (random, counter, slot) = {
        let _ = (random, counter, slot);
        (None::<&[u8; KEY_BYTES]>, 0, 0)
    };
    let mut k = match random {
        Some(b) => keys_from_bytes(b),
        None => derive_user_keys(boot, counter, slot),
    };
    let mut round = 0u64;
    while !keys_usable(&k, boot) {
        round += 1;
        k = derive_user_keys(boot, counter ^ round.rotate_left(32), slot ^ k[0]);
    }
    k
}

/// Every process's keys, by task slot. Atomics, so the table can be a plain
/// `static`. A slot is written only while no hart runs that task: at
/// creation, or during its own `exec` on the hart that reads it. The same
/// `Release` that makes the task runnable publishes the words.
pub struct KeyTable<const N: usize> {
    set: [AtomicU64; N],
    words: [[AtomicU64; KEY_WORDS]; N],
}

impl<const N: usize> KeyTable<N> {
    /// No slot has keys yet.
    pub const fn new() -> Self {
        Self {
            set: [const { AtomicU64::new(0) }; N],
            words: [const { [const { AtomicU64::new(0) }; KEY_WORDS] }; N],
        }
    }

    /// Store `k` in `slot` (`spawn` or `exec` of a new image).
    /// `false` when `slot` is out of range.
    pub fn draw(&self, slot: usize, k: &UserKeys) -> bool {
        if slot >= N {
            return false;
        }
        for (w, v) in self.words[slot].iter().zip(k) {
            w.store(*v, Ordering::Relaxed);
        }
        self.set[slot].store(1, Ordering::Release);
        true
    }

    /// `dst` takes `src`'s keys. A `fork` child or a thread returns through
    /// frames the creator signed, so it needs that set. No keys on `src`
    /// clears `dst`. `false` if either slot is out of range.
    pub fn inherit(&self, dst: usize, src: usize) -> bool {
        if dst >= N || src >= N {
            return false;
        }
        match self.get(src) {
            Some(k) => self.draw(dst, &k),
            None => {
                self.clear(dst);
                true
            }
        }
    }

    /// Drop `slot`'s keys. A reused slot must not hand the previous task's
    /// keys to the next one.
    pub fn clear(&self, slot: usize) {
        if slot < N {
            self.set[slot].store(0, Ordering::Relaxed);
            for w in &self.words[slot] {
                w.store(0, Ordering::Relaxed);
            }
        }
    }

    /// Keys in `slot`, or `None` when it has none. Kernel tasks have none.
    pub fn get(&self, slot: usize) -> Option<UserKeys> {
        if slot >= N || self.set[slot].load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut k = [0u64; KEY_WORDS];
        for (v, w) in k.iter_mut().zip(&self.words[slot]) {
            *v = w.load(Ordering::Relaxed);
        }
        Some(k)
    }
}

/// `APIAKeyLo_EL1` and `APIAKeyHi_EL1` by encoding. The Armv8.3 names may
/// not assemble at the base architecture level.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn write_key(lo: u64, hi: u64) {
    // SAFETY: only reached after the ID registers said FEAT_PAuth is
    // implemented, so the registers exist; writing a key changes no code that
    // is running with `EnIA` clear.
    unsafe {
        core::arch::asm!(
            "msr S3_0_C2_C1_0, {lo}",
            "msr S3_0_C2_C1_1, {hi}",
            "isb",
            lo = in(reg) lo, hi = in(reg) hi,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Generic counter, after an `isb` so the read is ordered. One key source.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn counter() -> u64 {
    let v: u64;
    // SAFETY: a read of the generic counter, readable at EL1.
    unsafe { core::arch::asm!("isb", "mrs {0}, CNTVCT_EL0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn cpu_ids() -> u64 {
    let (midr, mpidr): (u64, u64);
    // SAFETY: two ID register reads.
    unsafe {
        core::arch::asm!("mrs {0}, MIDR_EL1", "mrs {1}, MPIDR_EL1",
            out(reg) midr, out(reg) mpidr, options(nomem, nostack, preserves_flags));
    }
    midr.rotate_left(17) ^ mpidr
}

/// One `RNDRRS` word, or 0 if Z stayed set for `RETRIES` reads.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn rndrrs() -> u64 {
    for _ in 0..azos_arch_api::entropy::RETRIES {
        let (v, ok): (u64, u64);
        // SAFETY: only called after the ID register said FEAT_RNG. NZCV is
        // written (no `preserves_flags`); not `pure`, so every read is new.
        unsafe {
            core::arch::asm!("mrs {v}, S3_3_C2_C4_1", "cset {ok}, ne",
                v = out(reg) v, ok = out(reg) ok, options(nostack, nomem));
        }
        if ok != 0 {
            return v;
        }
    }
    0
}

/// Per CPU, from boot.S, before [`_azos_cfi_enable`]. The boot CPU creates
/// the key. Every CPU loads it. Returns the `SCTLR_EL1` bits to set
/// ([`enable_mask`]), or 0 to sign nothing. `primary` is 1 on the boot CPU.
///
/// Returns 0 when `A64_PAUTH` is off, when the CPU has no PAuth (a `require`
/// is refused later, in the `[ISA]` report), or on a secondary whose boot
/// CPU left signing off. `EnIA` is still clear, so the `paciasp` / `autiasp`
/// around this call are no-ops.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[no_mangle]
pub extern "C" fn azos_cfi_prepare(primary: u64) -> u64 {
    if !azos_arch_api::isa::aarch64::PAUTH.allowed() || !super::features::detect().pauth {
        return 0;
    }
    if primary != 0 {
        let rng = if azos_arch_api::isa::aarch64::RNG.gate(isar0_has_rng(super::features::read_id_regs().isar0)) {
            [rndrrs(), rndrrs()]
        } else {
            [0, 0]
        };
        let probe = 0u8;
        let (lo, hi) = derive_key(rng, counter(), cpu_ids(), &probe as *const u8 as u64);
        AZOS_PAC_KERNEL_KEY[0].store(lo, Ordering::Relaxed);
        AZOS_PAC_KERNEL_KEY[1].store(hi, Ordering::Relaxed);
        KEY_READY.store(true, Ordering::Release);
    } else if !KEY_READY.load(Ordering::Acquire) {
        return 0;
    }
    write_key(AZOS_PAC_KERNEL_KEY[0].load(Ordering::Relaxed), AZOS_PAC_KERNEL_KEY[1].load(Ordering::Relaxed));
    // Before any ring-3 entry exists. From here, `trap_entry.S` swaps keys
    // at the EL0 boundary.
    AZOS_PAC_ON.store(1, Ordering::Release);
    enable_mask(azos_limits::A64_PAUTH_PROC_KEYS)
}

/// `SCTLR_EL1.BT1` is set, so `paciasp` is not a `br` target at EL1.
/// BTI enforcement is the `GP` bit on the leaves.
pub const fn pac_bt_strict(sctlr: u64) -> bool {
    sctlr & crate::sysregs::SCTLR_EL1_BT1 != 0
}

/// Per CPU, from boot.S, where the CPU has FEAT_BTI and `A64_BTI` allows it: `SCTLR_EL1.BT0` for the guarded text of ring 3,
/// `BT1` for the kernel's when `A64_BTI_ENFORCE` asks. See [`pac_bt_strict`].
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[no_mangle]
pub extern "C" fn azos_bti_enable() {
    use crate::sysregs::{read_sctlr_el1, write_sctlr_el1, SCTLR_EL1_BT0, SCTLR_EL1_BT1};
    if azos_arch_api::isa::aarch64::BTI.gate(super::features::detect().bti) {
        write_sctlr_el1(read_sctlr_el1() | SCTLR_EL1_BT0 | if azos_limits::A64_BTI_ENFORCE { SCTLR_EL1_BT1 } else { 0 });
        // SAFETY: a context-synchronization event for the SCTLR write.
        unsafe { core::arch::asm!("isb", options(nomem, nostack, preserves_flags)) };
    }
}

/// `BT1` on this CPU. Enforcement is still the leaf `GP` bit.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn pac_bt_strict_this_cpu() -> bool {
    pac_bt_strict(crate::sysregs::read_sctlr_el1())
}

/// Kernel key `(lo, hi)`. A process key must not match it.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn kernel_key() -> (u64, u64) {
    (AZOS_PAC_KERNEL_KEY[0].load(Ordering::Relaxed), AZOS_PAC_KERNEL_KEY[1].load(Ordering::Relaxed))
}

/// The EL0 key swap is live: this CPU signs, and `A64_PAUTH_PROC_KEYS` is on.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn proc_keys_active() -> bool {
    azos_limits::A64_PAUTH_PROC_KEYS && AZOS_PAC_ON.load(Ordering::Acquire) != 0
}

/// Stage `k` for this hart's next return to EL0. `APIA` goes to this hart's
/// [`AZOS_PAC_USER_APIA`] slot; `trap_entry.S` writes it on the way out.
/// `APIB`, `APDA`, `APDB`, and `APGA` go to the registers now. The kernel
/// signs with `APIA` only, so those four are safe to write at EL1. Skip the
/// `isb`: the `eret` into EL0 is the context sync. Call with interrupts
/// masked, on the hart that will return, and only when [`proc_keys_active`].
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn load_user_keys(k: &UserKeys) {
    let hart: usize;
    // SAFETY: a read of this hart's id register, as `current_cpu_id()` does.
    unsafe { core::arch::asm!("mrs {0}, TPIDR_EL1", out(reg) hart, options(nomem, nostack, preserves_flags)) };
    if hart < AZOS_PAC_USER_APIA.len() {
        AZOS_PAC_USER_APIA[hart][0].store(k[KEY_IA], Ordering::Relaxed);
        AZOS_PAC_USER_APIA[hart][1].store(k[KEY_IA + 1], Ordering::Relaxed);
    }
    // SAFETY: only reached when `AZOS_PAC_ON` says the CPU has FEAT_PAuth, so
    // the registers exist; nothing in EL1 signs with these four keys.
    unsafe {
        core::arch::asm!(
            "msr S3_0_C2_C1_2, {ib0}", // APIBKeyLo_EL1
            "msr S3_0_C2_C1_3, {ib1}", // APIBKeyHi_EL1
            "msr S3_0_C2_C2_0, {da0}", // APDAKeyLo_EL1
            "msr S3_0_C2_C2_1, {da1}", // APDAKeyHi_EL1
            "msr S3_0_C2_C2_2, {db0}", // APDBKeyLo_EL1
            "msr S3_0_C2_C2_3, {db1}", // APDBKeyHi_EL1
            "msr S3_0_C2_C3_0, {ga0}", // APGAKeyLo_EL1
            "msr S3_0_C2_C3_1, {ga1}", // APGAKeyHi_EL1
            ib0 = in(reg) k[KEY_IB], ib1 = in(reg) k[KEY_IB + 1],
            da0 = in(reg) k[KEY_DA], da1 = in(reg) k[KEY_DA + 1],
            db0 = in(reg) k[KEY_DB], db1 = in(reg) k[KEY_DB + 1],
            ga0 = in(reg) k[KEY_GA], ga1 = in(reg) k[KEY_GA + 1],
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Nothing signs outside bare-metal aarch64.
#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
pub extern "C" fn azos_cfi_prepare(_primary: u64) -> u64 {
    0
}

/// This CPU has `EnIA` set.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn signing_enabled() -> bool {
    signing_on(crate::sysregs::read_sctlr_el1())
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
core::arch::global_asm!(r#"
.section .text.azos_boot, "ax"
.globl _azos_cfi_enable
_azos_cfi_enable:
    hint    #38                      // bti jc: CFI landing pad
    // x0 = the enable bits `azos_cfi_prepare` returned (boot.S passes it
    // through): EnIA (bit 31), and with A64_PAUTH_PROC_KEYS EnIB (30), EnDA
    // (27), EnDB (13). Key A signs for EL1 and EL0; the others only EL0 uses.
    mrs     x9, SCTLR_EL1
    orr     x9, x9, x0
    msr     SCTLR_EL1, x9
    isb
    ret
"#);
