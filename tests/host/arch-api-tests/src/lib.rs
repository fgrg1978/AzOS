// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for `azos_arch_api` — the cross-ISA trait
//! surface every per-ISA impl crate satisfies.
//!
//! The traits themselves are abstract — the value-adds we can pin
//! from the host are:
//!
//! - `PagePerms` named constants represent the layouts the kernel
//!   actually requests, so changing one would silently break MMU
//!   programming on every ISA.
//! - `arch_name(ArchId)` is the string the kernel prints in its logs
//!   and the OTA manifest — a typo here breaks operational tools.
//! - `ArchId::Stub` exists specifically for host tests of code
//!   that depends on the trait shape; we exercise it here so the
//!   variant doesn't get accidentally removed.
//! - A `Stub` impl that satisfies all five traits proves the trait
//!   surface is dyn-compatible and self-consistent (no
//!   unintentionally-required `Self: Sized` or duplicated methods).
//!
//! `aarch64_mmu` below pulls in the REAL VMSAv8-64 encoding module,
//! `arch/aarch64/src/mmu/mod.rs` — it is pure arithmetic (no asm, no
//! `#[cfg(target_arch = ...)]` gate), so unlike `api_impl.rs` it is safe
//! to link on the host and exercises the actual bit-level encoding the
//! aarch64 port builds page tables with, not a copy that can drift.
//!
//! `aarch64_fp` below pulls in `arch/aarch64/src/fp.rs` the same
//! way, for its scalar `dot_f32`. Nothing here may execute an EL1-only
//! register read: EL0 on macOS does not emulate ID-register reads the way
//! Linux does (a probe reading `ID_AA64PFR0_EL1` via `mrs` from this host
//! process takes SIGILL, checked), so such a call would crash the
//! test binary, not fail an assertion.
#[expect(dead_code, reason = "the host tests use the encoding subset of the real MMU module")]
#[path = "../../../../arch/aarch64/src/mmu/mod.rs"]
mod aarch64_mmu;

// Phase 4 PREP (SMP building blocks) — three more arch-aarch64 files pulled
// the same way `aarch64_mmu` is above: none of the three has any
// `use crate::...` cross-reference (checked — each is self-contained), so
// pulling them standalone under these renamed modules is safe the same way
// `aarch64_mmu` already is. What's new here is that ALL THREE also contain
// `#[cfg(target_arch = "aarch64")]`-gated `core::arch::asm!` bodies (MMIO
// reads, `hvc`/`smc`, `mrs`/`msr` on EL1-only system registers) alongside
// the pure decode/encode functions the tests below actually exercise —
// and this crate's own `.cargo/config.toml` pins `aarch64-apple-darwin` as
// its build target, so on an Apple Silicon dev machine `target_arch =
// "aarch64"` is TRUE and those gated bodies DO get compiled here (LLVM
// assembles them fine — they're valid AArch64 encodings regardless of
// OS). That's fine to COMPILE; it would not be fine to CALL, since EL1
// sysreg reads are illegal instructions at EL0 under macOS (see
// `arch-aarch64::cpu::features`'s header comment for this project's own prior
// case of exactly that crash). Every test below calls ONLY the pure,
// `target_arch`-ungated functions (`typer_affinity_key`, `sgi1r_encode`,
// `mpidr_affinity_key`, `decode_cpu_on`, ...) and never `read_mpidr`,
// `find_redistributor`, `send_sgi`, `cpu_on`, or anything else that
// touches real hardware.
#[expect(dead_code, reason = "the host tests use CPU decoders without accessing privileged registers")]
#[path = "../../../../arch/aarch64/src/cpu/mod.rs"]
mod aarch64_cpu;

// `cpu.rs` reads the generic timer through `crate::sysregs`: the real file is
// pulled (its asm bodies compile here; nothing below calls one) and aliased
// to where `cpu.rs` looks for it.
#[expect(dead_code, reason = "the CPU fixture compiles the original sysreg interface without executing it")]
#[path = "../../../../arch/aarch64/src/sysregs.rs"]
mod aarch64_sysregs;
use crate::aarch64_sysregs as sysregs;
// `now_ticks` in `cpu.rs` forwards here; nothing below calls it.
mod timer {
    pub fn now_ticks() -> u64 {
        0
    }
}

#[expect(dead_code, reason = "the host tests exercise GIC encodings without issuing interrupts")]
#[path = "../../../../arch/aarch64/src/irq/gic.rs"]
mod aarch64_gic;

// `gic.rs` hands over to `gicv2.rs` (`super::gicv2`), which reads `super::gic`
// and `crate::cpu`: the same pulled-sibling arrangement as `its.rs` below.
#[expect(dead_code, reason = "the GIC fixture retains the v2 backend without touching the controller")]
#[path = "../../../../arch/aarch64/src/irq/gicv2.rs"]
mod aarch64_gicv2;
use crate::aarch64_gicv2 as gicv2;
// The BCM2836 pair (a Raspberry Pi 2/3), the third backend `gic.rs` hands to.
#[cfg_attr(not(test), expect(dead_code, reason = "only the test build exercises the Pi controller model"))]
#[path = "../../../../arch/aarch64/src/irq/bcm2836.rs"]
mod aarch64_bcm2836;
use crate::aarch64_bcm2836 as bcm2836;
use crate::aarch64_cpu as cpu;

// `its.rs` below is a REAL cross-reference (`use super::gic;`), unlike
// `aarch64_cpu`/`aarch64_gic`/`aarch64_firmware`/`aarch64_fp` above,
// which the comment on this file's first `#[path]` pull confirms are
// each self-contained. Aliasing `crate::gic` to the `aarch64_gic` pull
// above (rather than editing `its.rs`'s import to something
// test-crate-specific) is what lets the exact same file compile in both
// places — in the real crate `gic` is the sibling of `its` under `irq`, and
// `its.rs` names it `super::gic`; the crate root recreates that parent here.
use crate::aarch64_gic as gic;
// Same reason, second edge: `its.rs::kva_to_pa` reads
// `crate::mmu::KERNEL_VA_OFFSET` (the kernel runs in the TTBR1 upper half).
use crate::aarch64_mmu as mmu;

#[expect(dead_code, reason = "the host tests exercise ITS command encodings without touching the controller")]
#[path = "../../../../arch/aarch64/src/irq/its.rs"]
mod aarch64_its;

#[expect(dead_code, reason = "the host tests exercise firmware decoding without invoking firmware")]
#[path = "../../../../arch/aarch64/src/firmware.rs"]
mod aarch64_firmware;

#[expect(dead_code, reason = "the host tests exercise scalar FP helpers without touching EL1 state")]
#[path = "../../../../arch/aarch64/src/fp.rs"]
mod aarch64_fp;

#[cfg(test)]
use aarch64_fp as fp;
#[cfg(test)]
#[expect(dead_code, reason = "the module is the real source file; the tests drive part of it")]
#[path = "../../../../arch/aarch64/src/fork_regs.rs"]
mod aarch64_fork_regs;

#[test]
fn aarch64_spawn_registers() {
    let sp = 0x3f_ffff_f000;
    let startup = sp + 0x10;
    let slot = sp + 0x80;
    for seed in [slot | 1, slot, 0] {
        let mut frame = aarch64_fork_regs::ForkRegs::default();
        frame.gpr[2] = u64::MAX;
        frame.set_spawn_regs(sp, startup, seed);
        assert_eq!(frame.sp_el0, sp);
        assert_eq!(frame.gpr[1], startup);
        assert_eq!(frame.gpr[2], seed);
    }
}

// Deep idle (PSCI CPU_SUSPEND): the parameter decode and the depth ladder.
#[cfg(test)]
mod idle_deep;
// CPU power: the arch seam of a stopped CPU (`cpu_power.rs`).
#[cfg(test)]
mod cpu_power;

// `Mmu::block_change_needs_bbm` on aarch64: FEAT_BBM probe and the
// weakest-CPU survey (`cpu/features.rs`), the break-before-make park word.
#[cfg(test)]
mod bbm;

// The performance-counter seam's pure half (`pmu.rs`): probe decode, plans,
// register images, counter math.
#[cfg(test)]
mod pmu;

// Ring-3 port I/O: a thread's open ports and their keys (`ioport.rs`).
#[cfg(test)]
mod intr_remap;
#[cfg(test)]
mod memory_source;
#[cfg(test)]
mod ioport;
#[cfg(test)]
mod qos;

// The user FP state machine every ISA shares (`azos_arch_api::lazy_fp`).
#[cfg(test)]
mod lazy_fp;

// System suspend on aarch64 (PSCI SYSTEM_SUSPEND): when the kernel may call it.
#[cfg(test)]
mod suspend;

#[test]
fn native_spawn_seed_registers() {
    fn check(arch: &impl azos_arch_api::ArchPlatform<ForkRegs = [u64; 32]>) {
        let sp = 0x7f00;
        let startup = 0x7f40;
        for seed_word in [0x7ff1, 0x7ff0, 0] {
            let mut regs = [u64::MAX; 32];
            arch.fork_regs_spawn_start(&mut regs, sp, startup, seed_word);
            assert_eq!((regs[2], regs[11], regs[12]), (sp, startup, seed_word));
        }
    }

    check(&mm_test_arch::ARCH);
    check(&syscall_test_arch::ARCH);
}

#[cfg(test)]
mod aging;

#[cfg(test)]
mod tests {
    use azos_arch_api::{
        arch_name, ArchId, Boot, Cpu, HartStartError, InterruptState,
        Interrupts, MemType, Mmu, MmuError, PagePerms, Vector,
    };

    // ── PagePerms named constants ──────────────────────────────

    #[test]
    fn page_perms_kernel_rw_is_no_exec_no_user() {
        let p = PagePerms::KERNEL_RW;
        assert!(p.read);
        assert!(p.write);
        assert!(!p.exec, "KERNEL_RW must not be executable (W^X)");
        assert!(!p.user, "KERNEL_RW must not be userspace-accessible");
        assert_eq!(p.mem, MemType::WB, "KERNEL_RW is normal cacheable memory");
    }

    #[test]
    fn page_perms_kernel_rx_is_no_write() {
        let p = PagePerms::KERNEL_RX;
        assert!(p.read);
        assert!(!p.write, "KERNEL_RX must not be writable (W^X)");
        assert!(p.exec);
        assert!(!p.user);
        assert_eq!(p.mem, MemType::WB);
    }

    #[test]
    fn page_perms_user_rw_is_no_exec_with_user() {
        let p = PagePerms::USER_RW;
        assert!(p.read);
        assert!(p.write);
        assert!(!p.exec, "USER_RW must not be executable (W^X)");
        assert!(p.user, "USER_RW must allow userspace access");
        assert_eq!(p.mem, MemType::WB);
    }

    #[test]
    fn page_perms_user_rx_is_no_write_with_user() {
        let p = PagePerms::USER_RX;
        assert!(p.read);
        assert!(!p.write, "USER_RX must not be writable (W^X)");
        assert!(p.exec);
        assert!(p.user);
        assert_eq!(p.mem, MemType::WB);
    }

    /// A user driver's device window must encode as DEVICE memory on
    /// aarch64, through the real VMSAv8 encoder — the bug was a cacheable
    /// `USER_RW` handed to a device window, which that encoder turns into
    /// MAIR Normal write-back.
    #[test]
    fn user_mmio_windows_encode_as_device_memory() {
        for (p, w) in [(PagePerms::USER_MMIO_RW, true), (PagePerms::USER_MMIO_RO, false)] {
            assert!(p.user && p.read && !p.exec);
            assert_eq!(p.write, w);
            assert_eq!(p.mem, MemType::Device, "a user MMIO window must be uncached");
            let word = crate::mmu::make_leaf(0x0900_0000, p, 0).expect("encodable");
            let back = crate::mmu::perms_of(word);
            assert_eq!(back.mem, MemType::Device, "aarch64 leaf for a user MMIO window is Normal memory");
            assert!(back.user && !back.exec);
        }
        // The pre-fix permission, through the same encoder, IS cacheable —
        // the test would have caught it.
        let old = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
        assert_eq!(crate::mmu::perms_of(crate::mmu::make_leaf(0x0900_0000, old, 0).unwrap()).mem, MemType::WB);
    }

    #[test]
    fn page_perms_mmio_is_uncached() {
        let p = PagePerms::MMIO;
        assert!(p.read);
        assert!(p.write);
        assert!(!p.exec, "MMIO must not be executable");
        assert!(!p.user, "MMIO must be kernel-only");
        assert_eq!(p.mem, MemType::Device, "MMIO must be uncached (device memory)");
    }

    #[test]
    fn page_perms_kernel_ro_is_no_write_no_exec() {
        let p = PagePerms::KERNEL_RO;
        assert!(p.read);
        assert!(!p.write);
        assert!(!p.exec);
        assert!(!p.user);
        assert!(p.accessed, "KERNEL_RO presets Accessed (software-managed A/D)");
        assert!(!p.dirty, "a read-only page is never dirty");
    }

    #[test]
    fn page_perms_kernel_rwx_is_the_coarse_identity_map_permission() {
        let p = PagePerms::KERNEL_RWX;
        assert!(p.read && p.write && p.exec);
        assert!(!p.user);
        assert!(p.accessed && p.dirty);
    }

    #[test]
    fn page_perms_user_ro_is_no_write_no_exec_with_user() {
        let p = PagePerms::USER_RO;
        assert!(p.read);
        assert!(!p.write);
        assert!(!p.exec);
        assert!(p.user);
    }

    /// `accessed`/`dirty` on `KERNEL_RW` are a per-mapping REQUEST (both
    /// ISAs support software-managed A/D), not free-standing hardware
    /// facts — see the `Mmu` trait doc. Pinned here because the base
    /// `USER_*` constants deliberately leave them `false` (real call
    /// sites request A/D explicitly via struct-update syntax), so a
    /// reader comparing the two should not conclude the field is unused.
    #[test]
    fn page_perms_kernel_rw_presets_accessed_and_dirty() {
        let p = PagePerms::KERNEL_RW;
        assert!(p.accessed && p.dirty);
    }

    #[test]
    fn page_perms_user_rw_leaves_accessed_dirty_for_the_caller() {
        let p = PagePerms::USER_RW;
        assert!(!p.accessed && !p.dirty);
        // The struct-update idiom every user-leaf call site uses.
        let with_ad = PagePerms { accessed: true, dirty: true, ..p };
        assert!(with_ad.accessed && with_ad.dirty);
        assert_eq!(with_ad.read, p.read);
        assert_eq!(with_ad.write, p.write);
    }

    #[test]
    fn page_perms_constants_are_distinct() {
        // Quickly catch a copy-paste accident: a constant ending
        // up structurally identical to another.
        let all = [
            PagePerms::KERNEL_RW,
            PagePerms::KERNEL_RX,
            PagePerms::KERNEL_RO,
            PagePerms::KERNEL_RWX,
            PagePerms::USER_RW,
            PagePerms::USER_RX,
            PagePerms::USER_RO,
            PagePerms::MMIO,
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j],
                    "PagePerms constants {} and {} are equal", i, j);
            }
        }
    }

    // ── ArchId + arch_name ─────────────────────────────────────

    #[test]
    fn arch_name_matches_uname_style_strings() {
        // These strings show up in OTA manifests and logs.
        // Changing them is operational-tool-breaking.
        assert_eq!(arch_name(ArchId::Riscv64), "riscv64");
        assert_eq!(arch_name(ArchId::Aarch64), "aarch64");
        assert_eq!(arch_name(ArchId::X86_64),  "x86_64");
        assert_eq!(arch_name(ArchId::Stub),    "stub");
    }

    #[test]
    fn arch_id_variants_are_distinct() {
        // PartialEq derive means we can compare; this proves the
        // enum hasn't degenerated to a single variant.
        let all = [
            ArchId::Riscv64, ArchId::Aarch64, ArchId::X86_64, ArchId::Stub,
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
    }

    // ── Error enums round-trip via derive ──────────────────────

    #[test]
    fn mmu_error_variants_distinct() {
        assert_ne!(MmuError::NotAligned, MmuError::UnrepresentablePerms);
        assert_ne!(MmuError::NotAligned, MmuError::BadPhys);
        assert_ne!(MmuError::UnrepresentablePerms, MmuError::BadPhys);
    }

    #[test]
    fn hart_start_error_other_inner_round_trip() {
        let e = HartStartError::Other(-7);
        assert_eq!(e, HartStartError::Other(-7));
        assert_ne!(e, HartStartError::Other(-8));
        assert_ne!(e, HartStartError::AlreadyOn);
    }

    // ── InterruptState transparency ────────────────────────────

    #[test]
    fn interrupt_state_is_a_thin_u64_wrapper() {
        // The doc says callers treat it as opaque; we pin that
        // it's a single u64 newtype so per-ISA impls don't grow
        // it into something heavier.
        let s = InterruptState(0xDEAD_BEEF);
        assert_eq!(s.0, 0xDEAD_BEEF);
        assert_eq!(core::mem::size_of::<InterruptState>(), 8);
    }

    // ── Stub impl: trait shape is satisfiable ──────────────────

    /// Stub satisfying all five traits.  If any of them grew a
    /// method we forgot to add here, this test would fail to compile
    /// — which is the point.
    pub(crate) struct Stub;

    /// The stub's per-CPU base register.
    static PERCPU_BASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    /// The per-CPU base round-trips through the trait (a `&dyn Cpu`, as the
    /// kernel would hold it): what `set_percpu_base` writes is what
    /// `percpu_base` reads. Canary: make the stub's setter a no-op.
    #[test]
    fn percpu_base_round_trips_through_the_trait() {
        let c: &dyn Cpu = &Stub;
        c.set_percpu_base(5);
        assert_eq!(c.percpu_base(), 5);
        c.set_percpu_base(0);
        assert_eq!(c.percpu_base(), 0);
    }

    impl Cpu for Stub {
        fn hart_id(&self) -> usize { 0 }
        fn wait_for_interrupt(&self) {}
        // The stub's deeper states "sleep" one microsecond more per depth
        // step, so a test can tell the depth reached the implementation.
        fn cpu_idle(&self, depth: u8) -> u64 { 1 + depth as u64 }
        fn halt(&self) -> ! { loop {} }
        fn clock_calibrated(&self) -> bool { true }
        fn timer_freq(&self) -> u64 { azos_limits::TIMER_FREQ as u64 }
        // Monotonic by construction: each read is one higher than the last.
        // A stub returning a constant would let a "time moves forward" test
        // pass against an implementation that never reads the counter.
        fn now_ticks(&self) -> u64 {
            use core::sync::atomic::{AtomicU64, Ordering};
            static T: AtomicU64 = AtomicU64::new(0);
            T.fetch_add(1, Ordering::Relaxed)
        }
        fn percpu_base(&self) -> usize {
            PERCPU_BASE.load(core::sync::atomic::Ordering::Relaxed)
        }
        fn set_percpu_base(&self, base: usize) {
            PERCPU_BASE.store(base, core::sync::atomic::Ordering::Relaxed)
        }
    }

    /// The stub's simulated interrupt-enable bit.
    ///
    /// It used to be absent: `disable_all` returned `InterruptState(0)` and
    /// `restore` did nothing, so the round-trip test below could only assert
    /// that the calls compiled. Modelling one bit costs nothing and lets the
    /// same tests assert the CONTRACT — that the token carries the previous
    /// state and that restoring puts back exactly that.
    static STUB_IRQ_ON: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(true);

    impl Interrupts for Stub {
        fn disable_all(&self) -> InterruptState {
            use core::sync::atomic::Ordering;
            InterruptState(STUB_IRQ_ON.swap(false, Ordering::Relaxed) as u64)
        }
        fn restore(&self, prev: InterruptState) {
            use core::sync::atomic::Ordering;
            STUB_IRQ_ON.store(prev.0 != 0, Ordering::Relaxed);
        }
        fn enable_all(&self) {
            use core::sync::atomic::Ordering;
            STUB_IRQ_ON.store(true, Ordering::Relaxed);
        }
        fn interrupts_enabled(&self) -> bool {
            use core::sync::atomic::Ordering;
            STUB_IRQ_ON.load(Ordering::Relaxed)
        }
        fn set_timer_deadline(&self, _deadline_ticks: u64) {}
        fn send_ipi(&self, _target_hart: usize) {}
    }

    /// Stub PTE-word layout, entirely made up (bit 0 = valid, bit 1 = leaf,
    /// bit 2 = COW, bit 3 = DEMAND, [15:12] = perms nibble, [63:16] = PPN).
    /// Real per-ISA layouts live in `arch-riscv64`/`arch-aarch64`; this
    /// only has to be internally consistent so the trait shape compiles
    /// and round-trips.
    impl Mmu for Stub {
        const PAGE_SIZE: usize = 4096;

        fn levels(&self) -> usize { 3 }
        fn entries_per_table(&self) -> usize { 512 }
        fn block_change_needs_bbm(&self) -> bool { false }
        fn asid_bits_readable(&self) -> bool { true }
        fn table_word(&self, pa: usize) -> *const core::sync::atomic::AtomicU64 {
            pa as *const core::sync::atomic::AtomicU64
        }

        fn vpn(&self, va: usize, level: usize) -> usize {
            (va >> (12 + 9 * level)) & 0x1FF
        }

        fn pte_empty(&self) -> u64 { 0 }
        fn pte_is_valid(&self, word: u64) -> bool { word & 1 != 0 }
        fn pte_is_table(&self, word: u64, _level: usize) -> bool {
            word & 1 != 0 && word & 0b10 == 0
        }
        fn pte_is_leaf(&self, word: u64, _level: usize) -> bool {
            word & 1 != 0 && word & 0b10 != 0
        }
        fn pte_phys(&self, word: u64) -> usize {
            ((word >> 16) << 12) as usize
        }
        fn pte_make_table(&self, pa: usize) -> u64 {
            ((pa as u64) << 4) | 1
        }
        fn pte_make_leaf(&self, phys: usize, perms: PagePerms, _level: usize) -> Result<u64, MmuError> {
            if phys % Self::PAGE_SIZE != 0 { return Err(MmuError::NotAligned); }
            Ok(((phys as u64) << 4) | stub_perm_bits(perms) | 0b11)
        }
        fn pte_perms(&self, word: u64) -> PagePerms {
            stub_perms_from_bits(word)
        }
        fn pte_is_cow(&self, word: u64) -> bool { word & 0b100 != 0 }
        fn pte_share_cow(&self, word: u64) -> u64 {
            (word & !(1u64 << 13 /* write bit, see stub_perm_bits */)) | 0b100
        }
        fn pte_break_cow(&self, word: u64) -> u64 {
            (word & !0b100) | (1u64 << 13) | (1u64 << 15)
        }
        fn switch_pt(&self, _root_phys: usize, _asid: u16) {}
        fn switch_kernel_pt(&self, _root_phys: usize) {}
        fn flush_tlb_all(&self) {}
        fn flush_tlb_page(&self, _va: usize) { AGING_FLUSHES.with(|c| c.set(c.get() + 1)); }
        fn tlb_shootdown(&self, _root_phys: usize, _va: usize, _len: usize) -> usize { 0 }
        fn root_holders(&self, _root_phys: usize) -> azos_arch_api::CpuMask { azos_arch_api::CpuMask::EMPTY }

        // The aging seam (`azos_arch_api::aging`): the stub's A bit is bit 4,
        // D is bit 5 and "member of a contiguous run" bit 6, all free in its
        // made-up layout. Per test thread, so a row that turns the model on
        // does not leak into another running beside it.
        fn pte_accessed_bit(&self) -> u64 { AGING_BIT.with(|c| c.get()) }
        fn contig_run_pages(&self) -> usize { AGING_RUN.with(|c| c.get()) }
        fn pte_is_contig(&self, word: u64) -> bool { word & STUB_CONTIG != 0 }

        // The dirty seam: D (`STUB_D`) is the state, a word with `STUB_UNTRACKED` carries none.
        fn dirty_in_hardware(&self) -> bool { DIRTY_ON.with(|c| c.get()) }
        fn dirty_by_fault(&self) -> bool { DIRTY_FAULT.with(|c| c.get()) }
        fn pte_hw_dirty(&self, word: u64) -> Option<bool> {
            (word & STUB_UNTRACKED == 0).then_some(word & STUB_D != 0)
        }
        fn pte_clear_dirty(&self, word: u64) -> u64 { word & !STUB_D }
        fn pte_set_dirty(&self, word: u64) -> u64 { word | STUB_D }
    }

    /// The stub's A bit when a row asks for one (`AGING_BIT`), D, and the run mark.
    pub(crate) const STUB_A: u64 = 1 << 4;
    pub(crate) const STUB_D: u64 = 1 << 5;
    pub(crate) const STUB_CONTIG: u64 = 1 << 6;
    pub(crate) const STUB_UNTRACKED: u64 = 1 << 7;

    thread_local! {
        /// What `pte_accessed_bit` answers: 0 (no model) until a row sets it.
        pub(crate) static AGING_BIT: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
        /// What `contig_run_pages` answers.
        pub(crate) static AGING_RUN: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
        /// What `dirty_in_hardware` answers.
        pub(crate) static DIRTY_ON: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
        /// What `dirty_by_fault` answers.
        pub(crate) static DIRTY_FAULT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
        /// `flush_tlb_page` calls.
        pub(crate) static AGING_FLUSHES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }


    /// Perm nibble: bit12=read bit13=write bit14=exec bit15=user.
    /// `accessed`/`dirty`/`mem` are not modeled — the stub only has to
    /// prove the trait shape compiles and the bits it does model round-trip.
    fn stub_perm_bits(perms: PagePerms) -> u64 {
        (perms.read as u64) << 12
            | (perms.write as u64) << 13
            | (perms.exec as u64) << 14
            | (perms.user as u64) << 15
    }
    fn stub_perms_from_bits(word: u64) -> PagePerms {
        PagePerms {
            read:  word & (1 << 12) != 0,
            write: word & (1 << 13) != 0,
            exec:  word & (1 << 14) != 0,
            user:  word & (1 << 15) != 0,
            mem: MemType::WB,
            accessed: false,
            dirty: false,
            guarded: false,
        }
    }

    impl Boot for Stub {
        fn shutdown(&self) -> ! { loop {} }
        fn reboot(&self) -> ! { loop {} }
        fn hart_start(&self, _hart_id: usize, _start_pc: usize, _opaque: usize)
            -> Result<(), HartStartError>
        {
            Ok(())
        }
    }

    impl Vector for Stub {
        fn dot_f32(&self, a: &[f32], b: &[f32]) -> f32 {
            a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
        }
    }

    /// `now_ticks` must be MONOTONIC, and the trait must be usable through a
    /// `dyn Cpu` — which is how the kernel will reach it once the 129
    /// `clint::get_time()` call sites migrate.
    ///
    /// **What this does and does not prove.** It pins the contract and the
    /// object-safety, against the stub. It cannot prove `rdtime` or
    /// `CNTVCT_EL0` were read: the real implementations are ISA instructions
    /// that no host test can execute. Those are covered by the aarch64 smoke
    /// booting on both CPU models in the gate, and by the RISC-V kernel using
    /// the same instruction it always has.
    ///
    /// **Canary.** Make the stub return a constant: `strictly increases` fails
    /// on the second reading. A stub returning a constant is the exact shape
    /// that would let an implementation which never reads the counter pass.
    #[test]
    fn now_ticks_is_monotonic_through_a_trait_object() {
        let s = Stub;
        let dynamic: &dyn Cpu = &s;
        let a = dynamic.now_ticks();
        let b = dynamic.now_ticks();
        let c = dynamic.now_ticks();
        assert!(b > a, "now_ticks must not go backwards or stand still: {a} then {b}");
        assert!(c > b, "strictly increases across three readings: {b} then {c}");
    }

    /// `cpu_idle` returns microseconds: the depth reaches the implementation
    /// through a `&dyn Cpu` and what it reports comes back unchanged.
    #[test]
    fn cpu_idle_passes_the_depth_and_reports_the_sleep() {
        let c: &dyn Cpu = &Stub;
        assert_eq!(c.cpu_idle(0), 1);
        assert_eq!(c.cpu_idle(3), 4);
    }

    /// The conversion every ISA reports its sleep through.
    #[test]
    fn ticks_to_us_converts_at_the_clock_rate() {
        use azos_arch_api::ticks_to_us;
        // 10 MHz: 10 ticks per us.
        assert_eq!(ticks_to_us(10_000_000, 10_000_000), 1_000_000);
        assert_eq!(ticks_to_us(25, 10_000_000), 2);
        // 19.2 MHz (a typical CNTFRQ): 19_200 ticks are one ms.
        assert_eq!(ticks_to_us(19_200, 19_200_000), 1_000);
        // A day at 1 GHz does not wrap the 64-bit product.
        assert_eq!(ticks_to_us(86_400 * 1_000_000_000, 1_000_000_000), 86_400 * 1_000_000);
        // No known rate: no claim, not a division fault.
        assert_eq!(ticks_to_us(1_000, 0), 0);
        // Saturates instead of wrapping at the far end.
        assert_eq!(ticks_to_us(u64::MAX, 1), u64::MAX);
    }

    #[test]
    fn stub_cpu_hart_id() {
        let s = Stub;
        assert_eq!(s.hart_id(), 0);
        s.wait_for_interrupt(); // no-op; just confirm it's callable
    }

    #[test]
    fn stub_interrupts_disable_restore_round_trip() {
        let s = Stub;
        s.enable_all();
        assert!(s.interrupts_enabled(), "enable_all must leave them on");

        let prev = s.disable_all();
        assert!(!s.interrupts_enabled(), "disable_all must leave them off");

        s.restore(prev);
        assert!(s.interrupts_enabled(), "restore must put back what was there");
    }

    /// **Nesting is the shape every caller uses**, so the contract has to
    /// survive it: an inner `disable_all`/`restore` pair inside an outer one
    /// must leave interrupts OFF, not on. A `restore` that unconditionally
    /// enabled would pass the round-trip test above and open a window here.
    #[test]
    fn a_nested_disable_restore_does_not_re_enable_early() {
        let s = Stub;
        s.enable_all();

        let outer = s.disable_all();
        let inner = s.disable_all();
        s.restore(inner);
        assert!(
            !s.interrupts_enabled(),
            "the inner restore must honour the outer critical section",
        );
        s.restore(outer);
        assert!(s.interrupts_enabled(), "the outer restore reopens them");
    }

    /// The token describes the state BEFORE the disable, so it cannot answer
    /// "are they on now" — that is what `interrupts_enabled` is for. Pinned
    /// because the two are easy to conflate and because the aarch64 impl
    /// reads them with OPPOSITE polarity: `DAIF.I` SET means masked, while
    /// RISC-V's `SSTATUS_SIE` set means enabled.
    #[test]
    fn the_saved_token_is_not_the_live_state() {
        let s = Stub;
        s.enable_all();
        let prev = s.disable_all();
        assert_ne!(
            prev.0 != 0,
            s.interrupts_enabled(),
            "the token says 'was on', the live query says 'now off'",
        );
        s.restore(prev);
    }

    #[test]
    fn stub_mmu_make_leaf_rejects_unaligned() {
        let s = Stub;
        let err = s.pte_make_leaf(0x1001, PagePerms::KERNEL_RW, 0).unwrap_err();
        assert_eq!(err, MmuError::NotAligned);
    }

    #[test]
    fn stub_mmu_make_leaf_round_trips_perms() {
        let s = Stub;
        let word = s.pte_make_leaf(0x2000, PagePerms::USER_RW, 0).unwrap();
        assert!(s.pte_is_valid(word));
        assert!(s.pte_is_leaf(word, 0));
        assert_eq!(s.pte_phys(word), 0x2000);
        let perms = s.pte_perms(word);
        assert!(perms.read && perms.write && !perms.exec && perms.user);
    }

    /// Canary for [`Mmu::pte_share_cow`] / [`Mmu::pte_break_cow`]: share
    /// clears WRITE and sets the COW marker; break does the reverse and
    /// leaves the physical address untouched. Mutate either body to a
    /// no-op and this fails.
    #[test]
    fn stub_mmu_cow_share_then_break_round_trips() {
        let s = Stub;
        let leaf = s.pte_make_leaf(0x3000, PagePerms::USER_RW, 0).unwrap();
        assert!(!s.pte_is_cow(leaf));

        let shared = s.pte_share_cow(leaf);
        assert!(s.pte_is_cow(shared), "share must set the COW marker");
        assert!(!s.pte_perms(shared).write, "share must clear WRITE");
        assert_eq!(s.pte_phys(shared), 0x3000, "share must not move the frame");

        let broken = s.pte_break_cow(shared);
        assert!(!s.pte_is_cow(broken), "break must clear the COW marker");
        assert!(s.pte_perms(broken).write, "break must restore WRITE");
    }

    #[test]
    fn stub_vector_dot_f32_matches_scalar_oracle() {
        let s = Stub;
        let a = [1.0f32, 2.0, 3.0, 4.0];
        let b = [4.0f32, 3.0, 2.0, 1.0];
        // 1·4 + 2·3 + 3·2 + 4·1 = 20
        assert_eq!(s.dot_f32(&a, &b), 20.0);
    }

    // ── Trait object dispatch ──────────────────────────────────
    //
    // Pin which traits are dyn-compatible. Cpu/Interrupts/Boot/
    // Vector ARE; Mmu is NOT because of its associated
    // `const PAGE_SIZE: usize` — associated consts make a trait
    // not dyn-compatible (Rust limitation).  Documented as task
    // #218: callers must use generics `<M: Mmu>` for the Mmu
    // surface, not `&dyn Mmu`.

    #[test]
    fn non_mmu_traits_are_dyn_compatible() {
        let s = Stub;
        let _cpu:        &dyn Cpu        = &s;
        let _interrupts: &dyn Interrupts = &s;
        let _boot:       &dyn Boot       = &s;
        let _vector:     &dyn Vector     = &s;
        // `let _mmu: &dyn Mmu = &s;` — intentionally NOT compiled.
        // See task #218; Mmu has an associated const, so dyn-dispatch
        // is forbidden by the language. Use `fn foo<M: Mmu>(m: &M)`
        // at call sites instead.
    }
}

/// Host tests for the real VMSAv8-64 encoding in `crate::aarch64_mmu`
/// (pulled from `arch/aarch64/src/mmu/mod.rs` — see the module doc at
/// the top of this file). These exercise the actual bit patterns the
/// aarch64 port writes into a page table: the level-dependent table/leaf
/// distinction, the AP/PXN/UXN permission encoding, and the software
/// COW/DEMAND markers.
#[cfg(test)]
mod aarch64_encoding_tests {
    use crate::aarch64_mmu as m;
    use azos_arch_api::{MemType, PagePerms};

    /// The Access Flag the aging seam clears is descriptor bit 10, and a leaf
    /// the encoder builds carries it; `TCR_EL1.HA` is bit 39 and enabling it
    /// moves no other bit (HD, bit 40, stays off: no leaf carries DBM).
    #[test]
    fn access_flag_and_tcr_ha_sit_where_the_architecture_puts_them() {
        assert_eq!(m::AF, 1 << 10);
        let w = m::make_leaf(0x8000_0000, PagePerms::USER_RW, 0).unwrap();
        assert_ne!(w & m::AF, 0, "a fresh leaf is born accessed");
        assert!(m::perms_of(w).accessed);
        assert_eq!(w & (1 << 51), 0, "no DBM on a leaf");
        assert_eq!(m::TCR_HA, 1 << 39);
        let tcr = 0x1234_5678_9ABC_DEF0u64 & !m::TCR_HA;
        assert!(!m::tcr_ha(tcr));
        let on = m::tcr_with_ha(tcr);
        assert!(m::tcr_ha(on));
        assert_eq!(on & !m::TCR_HA, tcr, "every other bit as it was");
        assert_eq!(on & (1 << 40), tcr & (1 << 40), "HD untouched");
    }


    const PA: usize = 0x4020_3000;

    // ── Memory attributes: the leaf's index must select the right MAIR byte ──

    /// The attribute byte `MAIR_EL1` holds at the index a leaf carries.
    fn mair_byte_selected_by(word: u64) -> u64 {
        let idx = (word >> 2) & 0b111; // AttrIndx, bits [4:2]
        (m::MAIR_VALUE >> (8 * idx)) & 0xFF
    }

    /// **A cacheable leaf must select Normal Write-Back memory, and an
    /// uncached one Device-nGnRE — read through `MAIR_VALUE` at the leaf's
    /// own index, which is how the hardware reads it.**
    ///
    /// Regression guard: `mmu/mod.rs` had its two indices swapped relative to
    /// the `MAIR_EL1` value `mmu/setup.rs` programs, so every RAM leaf would
    /// have been Device memory (uncached, and alignment-faulting) and every
    /// MMIO leaf cacheable Normal memory (writes merged and reordered). It
    /// was fixed in the same wave — and then **reintroducing the swap passed
    /// all 41 tests in this crate**, because nothing tied the index to the
    /// byte. The round-trip tests below are symmetric: they encode and decode
    /// with the same constants, so they agree with themselves whichever way
    /// round the constants are. This one asserts the ARCHITECTURAL meaning.
    ///
    /// **Canary.** Replace `ATTRIDX_NORMAL`'s derivation in `mmu/mod.rs` with the
    /// old literal `0 << ATTRIDX_SHIFT` (and `ATTRIDX_DEVICE` with `1 <<`):
    /// both assertions fail.
    #[test]
    fn a_leaf_selects_the_mair_attribute_its_cacheability_asks_for() {
        for (name, perms) in [
            ("KERNEL_RW", PagePerms::KERNEL_RW),
            ("KERNEL_RX", PagePerms::KERNEL_RX),
            ("USER_RW", PagePerms::USER_RW),
            ("USER_RX", PagePerms::USER_RX),
        ] {
            let w = m::make_leaf(PA, perms, 0).expect("representable");
            assert_eq!(mair_byte_selected_by(w), 0xFF,
                "{name} is cacheable RAM and must select Normal WB (0xFF)");
        }
        let mmio = m::make_leaf(PA, PagePerms::MMIO, 0).expect("representable");
        assert_eq!(mair_byte_selected_by(mmio), 0x04,
            "MMIO must select Device-nGnRE (0x04), never cacheable memory");
    }

    /// WC and NC select Normal Non-cacheable (0x44) under their own MAIR
    /// indices, and every memory type decodes back to itself. Canary:
    /// point `ATTRIDX_NORMAL_WC` at `MAIR_IDX_NORMAL` and the WC byte is
    /// 0xFF (cacheable).
    #[test]
    fn write_combining_and_non_cacheable_leaves_select_normal_nc() {
        for (mem, byte) in [(MemType::WB, 0xFF), (MemType::WC, 0x44),
                            (MemType::NC, 0x44), (MemType::Device, 0x04)] {
            let w = m::make_leaf(PA, PagePerms { mem, ..PagePerms::KERNEL_RW }, 0).expect("representable");
            assert_eq!(mair_byte_selected_by(w), byte, "{mem:?}");
            assert_eq!(m::perms_of(w).mem, mem, "{mem:?} must decode to itself");
        }
    }

    // ── Table vs. leaf, per level ───────────────────────────────────────

    /// A table descriptor (bit[1]=1) is a TABLE at L1/L2 (trait level 1,
    /// 2) and a PAGE (leaf) at L3 (trait level 0) — the exact asymmetry
    /// that makes a level-blind `is_leaf` dishonest on this ISA.
    ///
    /// **Canary.** Delete the `level == 0` branch in `is_leaf` (always
    /// treat bit[1]=1 as non-leaf, RISC-V-style): `bit11_set_is_a_leaf_at_l3`
    /// fails.
    #[test]
    fn bit11_is_a_table_at_l1_l2_and_a_leaf_at_l3() {
        let table_word = m::make_table(PA);
        // At L2 (trait level 1) and L1 (trait level 2): a table pointer.
        assert!(m::is_table(table_word, 1));
        assert!(m::is_table(table_word, 2));
        assert!(!m::is_leaf(table_word, 1));
        assert!(!m::is_leaf(table_word, 2));

        let page_word = m::make_leaf(PA, PagePerms::KERNEL_RW, 0).expect("aligned");
        // At L3 (trait level 0): the SAME low bits mean a leaf, not a table.
        assert!(m::is_leaf(page_word, 0));
        assert!(!m::is_table(page_word, 0));
    }

    /// A block descriptor (bit[1]=0, the RISC-V-style "megapage"/"gigapage"
    /// case) is a leaf at L1/L2 and would be reserved/invalid at L3 — this
    /// crate never builds an L3 block, but `is_leaf`/`is_table` must still
    /// agree that bit[1]=0 at a non-leaf level is a leaf, not a table.
    ///
    /// **Canary.** Swap `word & TYPE_TABLE_OR_PAGE == 0` for `!= 0` in the
    /// `level > 0` arm of `is_leaf`: this fails.
    #[test]
    fn a_block_descriptor_is_a_leaf_at_l1_and_l2() {
        // level=1 (L2 block, i.e. a "megapage"-equivalent 2 MiB mapping).
        let block = m::make_leaf(PA & !(0x1F_FFFF), PagePerms::KERNEL_RW, 1).expect("aligned");
        assert!(m::is_leaf(block, 1));
        assert!(!m::is_table(block, 1));
    }

    /// `is_valid` is level-independent: an all-zero word (unmapped) is
    /// invalid regardless of what level it is read at, and a freshly built
    /// table/leaf is valid regardless of level.
    #[test]
    fn empty_is_invalid_everywhere() {
        let e = m::empty();
        assert!(!m::is_valid(e));
        for level in 0..3 {
            assert!(!m::is_table(e, level));
            assert!(!m::is_leaf(e, level));
        }
    }

    // ── Physical address round trip ─────────────────────────────────────

    #[test]
    fn phys_addr_round_trips_through_table_and_leaf() {
        assert_eq!(m::phys_addr(m::make_table(PA)), PA);
        let leaf = m::make_leaf(PA, PagePerms::KERNEL_RW, 0).unwrap();
        assert_eq!(m::phys_addr(leaf), PA);
    }

    #[test]
    fn make_leaf_rejects_an_unaligned_physical_address() {
        let err = m::make_leaf(PA + 1, PagePerms::KERNEL_RW, 0).unwrap_err();
        assert_eq!(err, azos_arch_api::MmuError::NotAligned);
    }

    // ── PagePerms → AP/UXN/PXN → PagePerms round trip ───────────────────

    /// Every named `PagePerms` constant this tree actually uses for a
    /// fresh leaf must survive an encode/decode round trip on read/write/
    /// exec/user — the fields that map onto AP\[2:1\] and PXN/UXN.
    ///
    /// **Canary.** Flip the `AP_EL0`/`AP_RO` assignment in `attr_bits`
    /// (e.g. swap which bit gates read-only vs. user-reach): this fails
    /// for at least one constant, because `USER_RO`/`KERNEL_RW` stop
    /// being distinguishable from their neighbors.
    #[test]
    fn page_perms_round_trip_through_ap_and_xn_bits() {
        for (name, perms) in [
            ("KERNEL_RW", PagePerms::KERNEL_RW),
            ("KERNEL_RX", PagePerms::KERNEL_RX),
            ("KERNEL_RO", PagePerms::KERNEL_RO),
            ("USER_RW",   PagePerms::USER_RW),
            ("USER_RX",   PagePerms::USER_RX),
            ("USER_RO",   PagePerms::USER_RO),
        ] {
            let word = m::make_leaf(PA, perms, 0).expect(name);
            let back = m::perms_of(word);
            assert_eq!(back.read,  perms.read,  "{name}: read");
            assert_eq!(back.write, perms.write, "{name}: write");
            assert_eq!(back.exec,  perms.exec,  "{name}: exec");
            assert_eq!(back.user,  perms.user,  "{name}: user");
        }
    }

    /// AF is set unconditionally (this crate's documented convention —
    /// see `attr_bits`'s doc), so `accessed` decodes `true` even for a
    /// `PagePerms` value that left it `false`.
    #[test]
    fn accessed_is_always_set_on_a_fresh_leaf() {
        let perms = PagePerms { accessed: false, ..PagePerms::USER_RW };
        let word = m::make_leaf(PA, perms, 0).unwrap();
        assert!(m::perms_of(word).accessed, "AF is unconditional on this ISA");
    }

    /// `dirty` has no VMSAv8 hardware meaning here (no DBM wired up) — it
    /// is mm's own software bit, and must round-trip faithfully rather
    /// than being silently dropped or forced.
    ///
    /// **Canary.** Remove the `SW_DIRTY` read/write from `attr_bits`/
    /// `perms_from_attr_bits`: the `true` case fails (comes back `false`).
    #[test]
    fn dirty_round_trips_as_a_software_bit() {
        let clean = m::make_leaf(PA, PagePerms { dirty: false, ..PagePerms::USER_RW }, 0).unwrap();
        let dirty = m::make_leaf(PA, PagePerms { dirty: true,  ..PagePerms::USER_RW }, 0).unwrap();
        assert!(!m::perms_of(clean).dirty);
        assert!(m::perms_of(dirty).dirty);
    }

    // ── W^X-relevant combinations ────────────────────────────────────────

    /// `KERNEL_RX`/`USER_RX` must decode `write == false` — the read side
    /// of W^X: an executable leaf this ISA builds is never also writable.
    #[test]
    fn executable_leaves_are_never_writable() {
        for perms in [PagePerms::KERNEL_RX, PagePerms::USER_RX] {
            let word = m::make_leaf(PA, perms, 0).unwrap();
            let back = m::perms_of(word);
            assert!(back.exec, "expected executable");
            assert!(!back.write, "W^X: an executable leaf must not be writable");
        }
    }

    /// `KERNEL_RW`/`USER_RW` must decode `exec == false` — the write side
    /// of the same rule, checked from the PXN bit rather than assumed.
    ///
    /// **Canary.** Drop the `if !perms.exec { attrs |= PXN; ... }` guard
    /// in `attr_bits` (always leave PXN clear): this fails, because a
    /// freshly built `KERNEL_RW`/`USER_RW` leaf would decode as executable.
    #[test]
    fn writable_leaves_are_never_executable() {
        for perms in [PagePerms::KERNEL_RW, PagePerms::USER_RW] {
            let word = m::make_leaf(PA, perms, 0).unwrap();
            let back = m::perms_of(word);
            assert!(back.write, "expected writable");
            assert!(!back.exec, "W^X: a writable leaf must not be executable");
        }
    }

    /// Every kernel (non-user) leaf carries UXN, executable or not. This
    /// test used to assert the OPPOSITE ("UXN is redundant, EL0 has no
    /// AP-granted access") — false on VMSAv8-64: AP = 00 with UXN = 0 is the
    /// EL0 execute-only encoding, so kernel text without UXN is executable
    /// from EL0. A kernel non-exec leaf also
    /// keeps PXN.
    ///
    /// **Canary.** Drop the `if !perms.user { attrs |= UXN; }` in
    /// `attr_bits`: both assertions on UXN fail.
    #[test]
    fn kernel_leaves_always_get_uxn() {
        let rw = m::make_leaf(PA, PagePerms::KERNEL_RW, 0).unwrap();
        assert_eq!(rw & (1 << 53), 1 << 53, "PXN must be set on a kernel data leaf");
        assert_eq!(rw & (1 << 54), 1 << 54, "UXN must be set on a kernel data leaf");
        let rx = m::make_leaf(PA, PagePerms::KERNEL_RX, 0).unwrap();
        assert_eq!(rx & (1 << 54), 1 << 54, "UXN must be set on kernel TEXT: EL0 must never execute it");
        assert_eq!(rx & (1 << 53), 0, "kernel text stays executable at EL1 (no PXN)");
        assert!(m::perms_of(rx).exec, "decode still reports the kernel text as executable");
    }

    /// A user non-exec leaf gets BOTH PXN and UXN: EL1 must not execute a
    /// user data page it might be asked to read, and EL0 must not execute
    /// it either.
    #[test]
    fn user_non_exec_gets_both_pxn_and_uxn() {
        let word = m::make_leaf(PA, PagePerms::USER_RW, 0).unwrap();
        assert_eq!(word & (1 << 53), 1 << 53, "PXN must be set");
        assert_eq!(word & (1 << 54), 1 << 54, "UXN must be set");
    }

    // ── COW / DEMAND software markers ───────────────────────────────────

    /// `share_cow` clears the write permission and sets the COW marker
    /// without moving the frame; `break_cow` reverses exactly that and
    /// marks the page dirty (it was just copied into).
    ///
    /// **Canary.** Make `break_cow` a no-op: `pte_perms(broken).write`
    /// stays `false` and this fails.
    #[test]
    fn cow_share_then_break_round_trips() {
        let leaf = m::make_leaf(PA, PagePerms::USER_RW, 0).unwrap();
        assert!(!m::is_cow(leaf));

        let shared = m::share_cow(leaf);
        assert!(m::is_cow(shared));
        assert!(!m::perms_of(shared).write, "share must clear WRITE");
        assert_eq!(m::phys_addr(shared), PA, "share must not move the frame");

        let broken = m::break_cow(shared);
        assert!(!m::is_cow(broken));
        assert!(m::perms_of(broken).write, "break must restore WRITE");
        assert!(m::perms_of(broken).dirty, "break must mark the page dirty");
    }
}

/// Host tests for aarch64's `Vector::dot_f32` (`crate::aarch64_fp`, pulled
/// from `arch/aarch64/src/fp.rs`): the kernel is soft-float, so it
/// is the scalar loop, and these pin what it computes.
#[cfg(test)]
mod aarch64_fp_tests {
    use crate::aarch64_fp as v;

    #[test]
    fn dot_is_the_left_to_right_sum() {
        let a = [1.0f32, 2.0, 3.0, 4.0, 5.0];
        let b = [5.0f32, 4.0, 3.0, 2.0, 1.0];
        assert_eq!(v::dot_f32_scalar(&a, &b), 35.0);
    }

    #[test]
    fn unequal_lengths_truncate_to_the_shorter() {
        assert_eq!(v::dot_f32_scalar(&[1.0, 2.0, 3.0], &[1.0, 1.0]), 3.0);
    }

    #[test]
    fn empty_slices_give_zero() {
        let empty: [f32; 0] = [];
        assert_eq!(v::dot_f32_scalar(&empty, &empty), 0.0);
    }
}

/// Host tests for `cpu::affinity_key`/`mpidr_affinity_key` — pure MPIDR
/// affinity-byte packing (`arch/aarch64/src/cpu/mod.rs`, pulled above
/// as `aarch64_cpu`). Never calls `read_mpidr` (real `MPIDR_EL1` read —
/// see this file's header comment on why that would crash here).
#[cfg(test)]
mod aarch64_cpu_tests {
    /// The core's own errata and no other's, up to the last affected revision, and what the build changes in the answer.
    ///
    /// Mutation: drop the revision test, and a Pi 5 (Cortex-A76 r4p1) is told it needs repeated TLBIs.
    #[test]
    fn errata_follow_the_midr() {
        use crate::aarch64_cpu::{errata, Midr};
        let core = |implementer, part_num, variant, revision| Midr { raw: 0, implementer, variant, architecture: 0xf, part_num, revision };
        let arm = Midr::IMPL_ARM;
        let build = errata::Build { compiled_around_835769: false, guests: false };
        let ids = |m, revidr, b| errata::of(m, revidr, b).map(|(id, _)| id).collect::<Vec<_>>();
        let a53 = |r| core(arm, Midr::PART_CORTEX_A53, 0, r);
        assert_eq!(ids(a53(4), 0, build), [843419, 835769, 855873], "Raspberry Pi 3");
        assert_eq!(ids(a53(4), 1 << 8, build), [835769, 855873], "REVIDR says it is fixed");
        assert_eq!(ids(a53(2), 1 << 8, build), [843419, 835769, 855873, 824069, 826319, 827319], "the bit means nothing before r0p4");
        assert_eq!(ids(a53(5), 0, build), [855873]);
        let a76 = |v, r| core(arm, Midr::PART_CORTEX_A76, v, r);
        assert!(ids(a76(4, 1), 0, build).is_empty(), "Raspberry Pi 5");
        assert_eq!(ids(a76(3, 0), 0, build), [1286807]);
        assert!(ids(a76(3, 1), 0, build).is_empty());
        assert!(ids(core(Midr::IMPL_QUALCOMM, Midr::PART_CORTEX_A53, 0, 4), 0, build).is_empty(), "another maker's part number");
        let guests = errata::Build { guests: true, ..build };
        let a72 = core(arm, Midr::PART_CORTEX_A72, 0, 3);
        assert!(ids(a72, 0, build).is_empty());
        let fixed = |b| errata::of(a53(4), 0, b).any(|(id, h)| id == 835769 && h.open().is_none());
        assert!(!fixed(build) && fixed(errata::Build { compiled_around_835769: true, ..build }));
        let mask = |m| errata::open_mask(m, 0, build);
        assert_eq!(mask(a76(4, 1)), 0);
        assert!(mask(a53(4)) != 0 && mask(a53(4)) & mask(a76(3, 0)) == 0 && mask(a53(2)) & mask(a53(4)) == mask(a53(4)), "one bit per row");
        assert_eq!(ids(a72, 0, guests), [1319367]);
    }

    use crate::aarch64_cpu::{affinity_key, mpidr_affinity_key, Mpidr};

    /// Four DISTINCT nonzero bytes, one per field — a copy-paste shift
    /// error (e.g. Aff1 and Aff2 swapped) cannot pass by coincidence the
    /// way it could with a repeated or zero byte.
    #[test]
    fn affinity_key_packs_each_field_into_its_own_byte() {
        assert_eq!(affinity_key(0x05, 0x01, 0x02, 0x03), 0x0302_0105);
    }

    /// **Canary target.** Real `MPIDR_EL1` always has bit 31 (RES1) set,
    /// often bit 30 (U) or 24 (MT) too — none of those are part of any
    /// Aff field, and they sit BETWEEN Aff2 (`[23:16]`) and Aff3
    /// (`[39:32]`). A wrong slice (e.g. `(raw >> 24) & 0xFF`, which is a
    /// natural-looking but wrong guess at Aff3's position) would read MT
    /// plus half of Aff3's neighbours instead. This test sets bit 31 to
    /// catch exactly that class of mistake.
    #[test]
    fn mpidr_affinity_key_reads_aff3_from_bit32_not_bit24() {
        let raw: u64 = (1u64 << 31) | (0x03u64 << 32) | (0x02 << 16) | (0x01 << 8) | 0x05;
        assert_eq!(mpidr_affinity_key(raw), 0x0302_0105);
    }

    /// MT (bit 24) and U (bit 30) are real MPIDR bits that sit inside the
    /// Aff2..Aff3 gap; setting both must not perturb the decoded key.
    #[test]
    fn mpidr_affinity_key_ignores_mt_and_u_bits() {
        let raw: u64 =
            (1u64 << 31) | (1 << 30) | (1 << 24) | (0x03u64 << 32) | (0x02 << 16) | (0x01 << 8) | 0x05;
        assert_eq!(mpidr_affinity_key(raw), 0x0302_0105);
    }

    /// `Mpidr::affinity_key` (the decoded-struct method) must agree with
    /// the free function it delegates to — both packers are exercised by
    /// different call sites in production code, so this pins that they
    /// can never silently drift apart.
    #[test]
    fn mpidr_struct_affinity_key_matches_the_free_function() {
        let m = Mpidr {
            raw: 0,
            aff0: 0x05,
            aff1: 0x01,
            aff2: 0x02,
            aff3: 0x03,
            multi_thread: false,
            uniprocessor: false,
        };
        assert_eq!(m.affinity_key(), affinity_key(0x05, 0x01, 0x02, 0x03));
    }
}

/// Host tests for the pure parts of `gic.rs` (pulled above as
/// `aarch64_gic`): `GICR_TYPER` decode and `ICC_SGI1R_EL1` encode. Never
/// calls `find_redistributor`/`send_sgi`/any `mmio_*` helper — those touch
/// real MMIO and would fault immediately on this host.
#[cfg(test)]
mod aarch64_gic_tests {
    use crate::aarch64_gic::{
        rdist_walk, sgi1r_encode, typer_affinity_key, typer_frame_stride, typer_is_last, GICR_STRIDE,
    };

    const LAST: u64 = 1 << 4;
    const VLPIS: u64 = 1 << 1;

    /// Frames by address. A read of any other address is the abort a real boot would take.
    fn walk(regions: &[(usize, usize)], stride: usize, frames: &[(usize, u64)], key: u32) -> Option<usize> {
        rdist_walk(regions.iter().copied(), stride, key, |a| {
            frames.iter().find(|f| f.0 == a).unwrap_or_else(|| panic!("read outside every frame: {a:#x}")).1
        })
    }

    /// Canary: `Last` ends the walk and the CPUs of the second region have no redistributor.
    #[test]
    fn walk_crosses_regions_and_sizes() {
        let regions = [(0x10_0000, 0x20_0000), (0x80_0000, 0x20_0000)];
        let frames = [
            (0x10_0000, 1 << 32 | VLPIS), (0x10_0000 + 2 * GICR_STRIDE, 7 << 32 | LAST),
            (0x80_0000, 1 << 40), (0x80_0000 + GICR_STRIDE, 1 << 40 | 1 << 32 | LAST),
        ];
        for (key, at) in [(1, 0x10_0000), (7, 0x10_0000 + 2 * GICR_STRIDE), (0x100, 0x80_0000), (0x101, 0x80_0000 + GICR_STRIDE)] {
            assert_eq!(walk(&regions, 0, &frames, key), Some(at), "{key:#x}");
        }
        assert_eq!(walk(&regions, 0, &frames, 0x202), None);
        let padded = [(0x10_0000, 0), (0x10_0000 + 0x8_0000, 1 << 32 | LAST)];
        assert_eq!(walk(&regions[..1], 0x8_0000, &padded, 1), Some(0x18_0000), "the tree's own stride");
    }

    /// Canary: walk without the length and the frame past the region is read.
    #[test]
    fn region_ends_at_its_length() {
        let frames = [(0x10_0000, 0), (0x10_0000 + GICR_STRIDE, 1 << 32)];
        assert_eq!(walk(&[(0x10_0000, 2 * GICR_STRIDE)], 0, &frames, 9), None);
        assert_eq!(walk(&[(0x10_0000, 2 * GICR_STRIDE - 1)], 0, &frames[..1], 9), None, "half a frame is none");
    }

    #[test]
    fn boot_maps_the_selected_windows() {
        use crate::aarch64_gic as gic;
        assert!(!gic::v3_selected());
        gic::select_v3((0x2f00_0000, 0x1_0000), &[(0x2f10_0000, 0x4_0000), (0x40_0000_0000, 1 << 40)], 0, &[]);
        assert_eq!((gic::gicd_base(), gic::gicr_base(), gic::its_window(0)), (0x2f00_0000, 0x2f10_0000, None));
        let w = gic::v3_windows();
        assert_eq!((w[0], w[1]), ((0x2f00_0000, 0x1_0000), (0x2f10_0000, 0x4_0000)));
        assert_eq!(w[2], (0x40_0000_0000, 2 * GICR_STRIDE * gic::GICR_WALK_MAX_FRAMES), "no more than NR_CPUS can need");
        assert!(w[3..].iter().all(|x| x.1 == 0));
        let its: Vec<_> = (0..gic::MAX_ITS).map(|i| (0x50_0000_0000 + i * 0x10_0000, 0x2_0000)).collect();
        gic::select_v3((0x2f00_0000, 0x1_0000), &[(0x2f10_0000, 0x4_0000)], 0, &its);
        assert!((0..gic::MAX_ITS).all(|i| gic::its_window(i) == Some(its[i])) && gic::its_window(gic::MAX_ITS).is_none());
        assert!(its.iter().all(|w| gic::v3_windows().contains(w)), "every ITS is mapped");
        gic::select_virt();
        assert_eq!((gic::its_window(0), gic::its_window(1)), (Some((0x0808_0000, 0x2_0000)), None), "the old ITSes are gone");
        assert_eq!(gic::v3_windows()[2].1, 0, "the old regions are gone");
    }

    /// GICR_TYPER's affinity nibble positions are Aff0=[39:32], Aff1=[47:40],
    /// Aff2=[55:48], Aff3=[63:56] — a DIFFERENT layout than MPIDR's own
    /// (Aff1/Aff2 swapped relative to MPIDR, and everything shifted up by
    /// 32). `typer_affinity_key` must still land on the SAME canonical
    /// `Aff3<<24|Aff2<<16|Aff1<<8|Aff0` shape `mpidr_affinity_key` uses, so
    /// the two can be compared with `==` — this is the property the
    /// redistributor walk depends on.
    #[test]
    fn typer_affinity_key_matches_the_mpidr_affinity_key_shape() {
        let typer: u64 = (0x03u64 << 56) | (0x02u64 << 48) | (0x01u64 << 40) | (0x05u64 << 32);
        assert_eq!(typer_affinity_key(typer), 0x0302_0105);
        // Cross-check against the OTHER pulled module's packer directly —
        // proves the two independently-written functions agree, not just
        // that each matches a hand-computed literal.
        assert_eq!(
            typer_affinity_key(typer),
            crate::aarch64_cpu::affinity_key(0x05, 0x01, 0x02, 0x03)
        );
    }

    #[test]
    fn typer_affinity_key_ignores_the_non_affinity_low_bits() {
        // PLPIS/VLPIS/Dirty/DirectLPI/Last/DPGS (bits 0..5) and
        // Processor_Number (bits 8..23) must not leak into the key.
        let noise: u64 = 0x00FF_FFFF;
        let typer = noise | (0x03u64 << 56) | (0x02u64 << 48) | (0x01u64 << 40) | (0x05u64 << 32);
        assert_eq!(typer_affinity_key(typer), 0x0302_0105);
    }

    #[test]
    fn typer_is_last_reads_bit4_only() {
        assert!(typer_is_last(1 << 4));
        assert!(!typer_is_last(0));
        assert!(!typer_is_last(!(1u64 << 4)), "every OTHER bit set, bit 4 clear, must read false");
    }

    #[test]
    fn typer_frame_stride_doubles_on_vlpis() {
        assert_eq!(typer_frame_stride(0), GICR_STRIDE);
        assert_eq!(typer_frame_stride(1 << 1), GICR_STRIDE * 2);
    }

    /// **Canary target: the `RS` field.** Aff0 = 0x15 (21, >= 16) forces
    /// `RS = 1` and a `TargetList` bit at position `0x15 & 0xF = 5` — NOT
    /// bit 21 (doesn't exist in a 16-bit field) and NOT bit 0. Dropping
    /// the `RS` term from `sgi1r_encode` would still pass every OTHER
    /// assertion here (they don't depend on RS) but this one would still
    /// read `RS=0`, exposing the exact omission `Mpidr::sgi_to_self_aff0`
    /// has and this function exists to fix for Aff0 >= 16.
    #[test]
    fn sgi1r_encode_places_every_field_and_carries_rs_for_aff0_above_15() {
        let target: u32 = 0x15 | (0x01 << 8) | (0x02 << 16) | (0x03 << 24);
        let v = sgi1r_encode(target, 7);
        assert_eq!(v & 0xFFFF, 1 << 5, "TargetList must be Aff0's LOW nibble");
        assert_eq!((v >> 16) & 0xFF, 0x01, "Aff1 at [23:16]");
        assert_eq!((v >> 24) & 0xF, 7, "INTID at [27:24]");
        assert_eq!((v >> 32) & 0xFF, 0x02, "Aff2 at [39:32]");
        assert_eq!((v >> 40) & 1, 0, "IRM must be 0 (targeted, not all-but-self)");
        assert_eq!((v >> 44) & 0xF, 1, "RS at [47:44] must be Aff0's HIGH nibble (0x15>>4=1)");
        assert_eq!((v >> 48) & 0xFF, 0x03, "Aff3 at [55:48]");
    }

    #[test]
    fn sgi1r_encode_intid_is_masked_to_four_bits() {
        let target: u32 = 0x00; // Aff0=0, TargetList bit 0
        let v = sgi1r_encode(target, 0xFF);
        assert_eq!((v >> 24) & 0xF, 0xF, "INTID must be masked, never overflow into RS");
        assert_eq!((v >> 44) & 0xF, 0, "masking INTID must not touch RS");
    }

    /// For Aff0 < 16 (every real call site in this tree today — QEMU
    /// virt's `-smp 2..4`), the general encoder must agree byte-for-byte
    /// with the existing self-targeted one it's meant to supersede for
    /// non-self targets.
    #[test]
    fn sgi1r_encode_matches_sgi_to_self_aff0_when_aff0_is_below_16() {
        let m = crate::aarch64_cpu::Mpidr {
            raw: 0,
            aff0: 0x01,
            aff1: 0x00,
            aff2: 0x00,
            aff3: 0x00,
            multi_thread: false,
            uniprocessor: false,
        };
        let via_self = m.sgi_to_self_aff0(0);
        let via_general = sgi1r_encode(m.affinity_key(), 0);
        assert_eq!(via_self, via_general);
    }
}

/// Host tests for `psci::decode_cpu_on` (pulled above as `aarch64_firmware`).
/// Never calls `cpu_on`/`cpu_on_checked`/`psci_call` — those execute
/// `hvc`/`smc`, undefined instructions at EL0 under macOS.
#[cfg(test)]
mod aarch64_psci_tests {
    use crate::aarch64_firmware::{decode_cpu_on, CpuOnOutcome};

    #[test]
    fn decode_cpu_on_maps_ok_and_the_standard_errors() {
        assert_eq!(decode_cpu_on(0), CpuOnOutcome::Success);
        assert_eq!(decode_cpu_on(-1), CpuOnOutcome::NotSupported);
        assert_eq!(decode_cpu_on(-2), CpuOnOutcome::InvalidParams);
        assert_eq!(decode_cpu_on(-3), CpuOnOutcome::Denied);
        assert_eq!(decode_cpu_on(-4), CpuOnOutcome::AlreadyOn);
        assert_eq!(decode_cpu_on(-5), CpuOnOutcome::OnPending);
        assert_eq!(decode_cpu_on(-6), CpuOnOutcome::InternalFailure);
        assert_eq!(decode_cpu_on(-7), CpuOnOutcome::NotPresent);
        assert_eq!(decode_cpu_on(-8), CpuOnOutcome::Disabled);
        assert_eq!(decode_cpu_on(-9), CpuOnOutcome::InvalidAddress);
    }

    /// **Canary target: the truncation.** Firmware that writes only W0 and
    /// leaves X0's upper 32 bits zero (instead of sign-extending, as the
    /// calling convention requires but not every implementation honours)
    /// must decode IDENTICALLY to firmware that sign-extended properly.
    /// Dropping the `as i32` truncation (comparing `raw_x0` against the
    /// `PSCI_*` `i32` constants directly, which doesn't even compile, or
    /// widening the constants to `i64` instead) breaks the zero-extended
    /// case specifically.
    #[test]
    fn decode_cpu_on_truncates_a_zero_extended_negative_return_the_same_as_sign_extended() {
        let sign_extended: i64 = -4;
        let zero_extended: i64 = 0x0000_0000_FFFF_FFFCu64 as i64;
        assert_eq!(decode_cpu_on(sign_extended), CpuOnOutcome::AlreadyOn);
        assert_eq!(decode_cpu_on(zero_extended), CpuOnOutcome::AlreadyOn);
        assert_eq!(decode_cpu_on(sign_extended), decode_cpu_on(zero_extended));
    }

    #[test]
    fn decode_cpu_on_unknown_code_round_trips_its_value() {
        assert_eq!(decode_cpu_on(-99), CpuOnOutcome::Unknown(-99));
        assert_eq!(decode_cpu_on(42), CpuOnOutcome::Unknown(42));
    }

    #[test]
    fn cpu_on_outcome_variants_are_distinct() {
        let all = [
            CpuOnOutcome::Success,
            CpuOnOutcome::AlreadyOn,
            CpuOnOutcome::OnPending,
            CpuOnOutcome::InvalidParams,
            CpuOnOutcome::InvalidAddress,
            CpuOnOutcome::Denied,
            CpuOnOutcome::InternalFailure,
            CpuOnOutcome::NotSupported,
            CpuOnOutcome::Disabled,
            CpuOnOutcome::NotPresent,
            CpuOnOutcome::Unknown(0),
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
    }
}

/// Host tests for `psci::select_conduit_from_fdt` — the second, independent
/// FDT walker a DTB audit spot-checked (bounds-checked
/// arithmetic, a depth cap, a size cap) but did not audit. Safe to call
/// directly on the host, unlike `cpu_on`/`psci_call`/`system_off`: it
/// executes no `hvc`/`smc`/`mrs` — only `[u8]::get`, arithmetic, and (on a
/// match) `set_conduit`'s plain atomic store — so nothing here can SIGILL
/// under macOS EL0 the way the sibling module's header comment warns about.
///
/// Every test builds its own minimal, spec-shaped FDT byte-for-byte (no
/// borrowed golden blob) so the exact adversarial knob each test turns is
/// visible in the test itself.
#[cfg(test)]
mod aarch64_psci_fdt_tests {
    use crate::aarch64_firmware::{conduit, select_conduit_from_fdt, set_conduit, Conduit};

    /// `CONDUIT` is one process-wide atomic; `cargo test` runs tests on
    /// multiple threads by default and every test here reads or writes it.
    /// Serialized the same way `tests/host/mm-tests` serializes its PMM
    /// singleton.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    const FDT_MAGIC: u32 = 0xd00d_feed;
    const FDT_BEGIN_NODE: u32 = 1;
    const FDT_END_NODE: u32 = 2;
    const FDT_PROP: u32 = 3;
    const FDT_END: u32 = 9;
    const HEADER_LEN: u32 = 40;

    /// Minimal FDT builder. Produces a spec-shaped blob (header + struct
    /// block + strings block) so tests exercise the exact layout
    /// `select_conduit_from_fdt` expects, rather than a hand-typed byte
    /// dump nobody could audit by eye.
    /// A blob in `u32` storage: the parser wants a 4-byte-aligned pointer and
    /// a `Vec<u8>` does not promise one.
    struct Blob(Vec<u32>, usize);

    impl core::ops::Deref for Blob {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            // SAFETY: `self.1` bytes lie inside the `u32` words.
            unsafe { core::slice::from_raw_parts(self.0.as_ptr().cast::<u8>(), self.1) }
        }
    }

    impl core::ops::DerefMut for Blob {
        fn deref_mut(&mut self) -> &mut [u8] {
            // SAFETY: as `deref`.
            unsafe { core::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast::<u8>(), self.1) }
        }
    }

    impl From<Vec<u8>> for Blob {
        fn from(bytes: Vec<u8>) -> Self {
            let words = bytes.chunks(4).map(|c| u32::from_ne_bytes([c[0], c.get(1).copied().unwrap_or(0), c.get(2).copied().unwrap_or(0), c.get(3).copied().unwrap_or(0)])).collect();
            Blob(words, bytes.len())
        }
    }

    struct Fdt {
        struct_block: Vec<u8>,
        strings: Vec<u8>,
        open_nodes: u32,
    }

    impl Fdt {
        fn new() -> Self {
            Fdt { struct_block: Vec::new(), strings: Vec::new(), open_nodes: 0 }
        }

        fn push_padded_name(buf: &mut Vec<u8>, name: &[u8]) {
            buf.extend_from_slice(name);
            buf.push(0);
            while buf.len() % 4 != 0 { buf.push(0); }
        }

        fn begin_node(&mut self, name: &[u8]) -> &mut Self {
            self.struct_block.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            Self::push_padded_name(&mut self.struct_block, name);
            self.open_nodes += 1;
            self
        }

        fn end_node(&mut self) -> &mut Self {
            self.struct_block.extend_from_slice(&FDT_END_NODE.to_be_bytes());
            // `wrapping_sub`, not `-=`: the unmatched-`END_NODE` test below
            // deliberately calls this with `open_nodes == 0` to build a
            // malformed fixture, and that bookkeeping is not what's under
            // test — the parser's own underflow guard is. A plain `-=`
            // would panic in the TEST HARNESS itself (this crate's dev/test
            // profile checks overflow too) before the fixture ever reaches
            // `select_conduit_from_fdt`.
            self.open_nodes = self.open_nodes.wrapping_sub(1);
            self
        }

        /// A property whose NAME lives at the natural next offset in the
        /// strings table. Returns that offset, in case a test wants it.
        fn prop(&mut self, name: &[u8], value: &[u8]) -> u32 {
            let nameoff = self.strings.len() as u32;
            self.strings.extend_from_slice(name);
            self.strings.push(0);
            self.prop_raw(nameoff, value);
            nameoff
        }

        /// A property with a HAND-PICKED `nameoff`, bypassing the strings
        /// table entirely — the adversarial knob the canary test below
        /// turns.
        fn prop_raw(&mut self, nameoff: u32, value: &[u8]) {
            self.struct_block.extend_from_slice(&FDT_PROP.to_be_bytes());
            self.struct_block.extend_from_slice(&(value.len() as u32).to_be_bytes());
            self.struct_block.extend_from_slice(&nameoff.to_be_bytes());
            self.struct_block.extend_from_slice(value);
            while self.struct_block.len() % 4 != 0 { self.struct_block.push(0); }
        }

        /// Assemble the full blob. `size_dt_strings_override` /
        /// `size_dt_struct_override`, when `Some`, replace the header's
        /// true block lengths — how the strings/struct-bound tests below
        /// declare a block SHORTER than what actually follows it.
        /// `trailer` is appended after the (real, full-length) strings
        /// block, standing in for whatever bytes a real DTB might place
        /// there next (more struct-block padding, another header field's
        /// target, ...) — content a correctly-bounded parser must never
        /// read as part of either block.
        fn finish(
            self,
            size_dt_strings_override: Option<u32>,
            size_dt_struct_override: Option<u32>,
            trailer: &[u8],
        ) -> Blob {
            let off_dt_struct = HEADER_LEN;
            let true_size_dt_struct = self.struct_block.len() as u32;
            let off_dt_strings = off_dt_struct + true_size_dt_struct;
            let size_dt_strings = size_dt_strings_override.unwrap_or(self.strings.len() as u32);
            let size_dt_struct = size_dt_struct_override.unwrap_or(true_size_dt_struct);

            let mut blob = Vec::new();
            blob.extend_from_slice(&FDT_MAGIC.to_be_bytes());
            blob.extend_from_slice(&0u32.to_be_bytes()); // totalsize, patched below
            blob.extend_from_slice(&off_dt_struct.to_be_bytes());
            blob.extend_from_slice(&off_dt_strings.to_be_bytes());
            blob.extend_from_slice(&0u32.to_be_bytes()); // off_mem_rsvmap, unused by this parser
            blob.extend_from_slice(&17u32.to_be_bytes()); // version, unused
            blob.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version, unused
            blob.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys, unused
            blob.extend_from_slice(&size_dt_strings.to_be_bytes());
            blob.extend_from_slice(&size_dt_struct.to_be_bytes());
            assert_eq!(blob.len(), HEADER_LEN as usize, "header layout drifted");

            blob.extend_from_slice(&self.struct_block);
            blob.extend_from_slice(&self.strings);
            blob.extend_from_slice(trailer);

            let total = blob.len() as u32;
            blob[4..8].copy_from_slice(&total.to_be_bytes());
            blob.into()
        }

        /// A complete, well-formed `root -> psci@0 { method = <value> }`
        /// blob, declared sizes matching what was actually built (the
        /// baseline every canary test below diverges from by exactly one
        /// knob).
        fn well_formed_psci(method: &[u8]) -> Blob {
            let mut f = Fdt::new();
            f.begin_node(b"");
            f.begin_node(b"psci@0");
            f.prop(b"method", method);
            f.end_node();
            f.end_node();
            f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
            assert_eq!(f.open_nodes, 0);
            f.finish(None, None, &[])
        }
    }

    /// Baseline: a legitimate `method = "hvc"` under `/psci@0` is found and
    /// applied. Establishes that the builder above (and the parser) agree
    /// on the wire format before any test bends it.
    #[test]
    fn detects_hvc_under_a_well_formed_psci_node() {
        let _g = serial();
        set_conduit(Conduit::Smc); // start from the opposite value
        let blob = Fdt::well_formed_psci(b"hvc\0");
        assert_eq!(blob.as_ptr() as usize % 4, 0, "test blob must be 4-byte aligned");
        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(ok, "a well-formed /psci@0 {{ method = \"hvc\" }} must be found");
        assert_eq!(conduit(), Conduit::Hvc);
    }

    /// A well-formed tree with no `/psci` node (a Raspberry Pi 3: spin table,
    /// no EL3 monitor) selects no conduit, so no `smc`/`hvc` is ever issued;
    /// a `/psci` node with a method it does not know still falls back.
    /// Canary: treat the tree's end as "nothing found" (`false`) and the boot
    /// picks SMC from the entry EL, and the first PSCI call hangs at EL3.
    #[test]
    fn a_tree_without_psci_selects_no_conduit() {
        let _g = serial();
        set_conduit(Conduit::Hvc);
        let mut f = Fdt::new();
        f.begin_node(b"");
        f.begin_node(b"cpus");
        f.prop(b"enable-method", b"brcm,bcm2836-smp\0");
        f.end_node();
        f.end_node();
        f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
        let blob = f.finish(None, None, &[]);
        assert!(unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) });
        assert_eq!(conduit(), Conduit::None);
        set_conduit(Conduit::Smc);
        let blob = Fdt::well_formed_psci(b"psci-jtag-fake\0");
        assert!(!unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) });
        assert_eq!(conduit(), Conduit::Smc, "unchanged: the entry-EL fallback decides");
    }

    #[test]
    fn detects_smc_under_a_well_formed_psci_node() {
        let _g = serial();
        set_conduit(Conduit::Hvc); // start from the opposite value
        let blob = Fdt::well_formed_psci(b"smc\0");
        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(ok, "a well-formed /psci@0 {{ method = \"smc\" }} must be found");
        assert_eq!(conduit(), Conduit::Smc);
    }

    /// **The audit's fix, as a canary.** A `method` property whose `nameoff`
    /// points exactly ONE byte past the strings table this FDT actually
    /// declares (`size_dt_strings: Some(0)`, an honestly-empty strings
    /// table) — with the literal bytes `"method\0"` sitting right there in
    /// the blob anyway, as `trailer`, because that's what a real DTB's next
    /// section might look like. A parser that trusts `off_dt_strings..` all
    /// the way to `totalsize` (the pre-fix behaviour) finds that trailer,
    /// decides this property IS named "method", and applies whatever
    /// `prop_raw`'s value said — a false positive. A parser bounded to the
    /// header's own `size_dt_strings` must instead fail closed.
    #[test]
    fn refuses_a_method_name_that_lives_outside_the_declared_strings_block() {
        let _g = serial();
        set_conduit(Conduit::Hvc);
        let mut f = Fdt::new();
        f.begin_node(b"");
        f.begin_node(b"psci@0");
        // nameoff == 0, but the declared strings table is zero bytes long —
        // so this offset resolves OUTSIDE it, into `trailer` below, in any
        // parser that does not enforce `size_dt_strings`.
        f.prop_raw(0, b"smc\0");
        f.end_node();
        f.end_node();
        f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
        let blob = f.finish(Some(0), None, b"method\0");

        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(
            !ok,
            "a nameoff outside the declared strings block must not resolve to \"method\" \
             just because bytes spelling it happen to sit further along the blob",
        );
        assert_eq!(
            conduit(), Conduit::Hvc,
            "a refused parse must not have called set_conduit at all",
        );
    }

    /// The struct-block counterpart of the test above: `size_dt_struct`
    /// declared shorter than the struct content actually written, with a
    /// legitimate `psci@0 { method = "smc" }` node sitting just past the
    /// declared end. A parser that only checks reads against `totalsize`
    /// would still walk into it; one bounded to `size_dt_struct` must stop
    /// at the declared edge and never see it.
    #[test]
    fn refuses_a_psci_node_that_lives_outside_the_declared_struct_block() {
        let _g = serial();
        set_conduit(Conduit::Hvc);
        let mut f = Fdt::new();
        f.begin_node(b""); // root only — this is the part "inside bounds"
        let truncated_at = f.struct_block.len() as u32;
        // Everything below is REAL, well-formed FDT content — it would be
        // found by an unbounded walk — but it is declared to live past
        // `size_dt_struct`.
        f.begin_node(b"psci@0");
        f.prop(b"method", b"smc\0");
        f.end_node();
        f.end_node(); // close root
        f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
        let blob = f.finish(None, Some(truncated_at), &[]);

        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(!ok, "a psci node past the declared size_dt_struct must not be found");
        assert_eq!(conduit(), Conduit::Hvc);
    }

    /// Bad magic must refuse without touching `CONDUIT` at all — not even
    /// a partial parse.
    #[test]
    fn a_bad_magic_is_refused_without_side_effects() {
        let _g = serial();
        set_conduit(Conduit::Smc);
        let mut blob = Fdt::well_formed_psci(b"hvc\0");
        blob[0] = 0; // corrupt the magic
        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(!ok);
        assert_eq!(conduit(), Conduit::Smc, "conduit must be untouched by a rejected blob");
    }

    /// `fdt_ptr == 0` and a misaligned pointer are both refused before any
    /// memory is read — no `Fdt` builder involved, since neither of these
    /// inputs is a blob at all.
    #[test]
    fn a_null_or_misaligned_pointer_is_refused() {
        let _g = serial();
        assert!(!unsafe { select_conduit_from_fdt(0) });
        let blob = Fdt::well_formed_psci(b"hvc\0");
        let misaligned = blob.as_ptr() as u64 | 1;
        assert!(!unsafe { select_conduit_from_fdt(misaligned) });
    }

    /// **Depth cap, exercised for real.** 30 nested `BEGIN_NODE`s — past
    /// `MAX_DEPTH` (24) — with the deepest named `psci@0` and holding a
    /// `method` property. A walker without the cap either indexes
    /// `psci_depth` out of bounds (a panic on the real kernel: no unwinding,
    /// `panic = "abort"`) or, if it tracked depth in something unbounded,
    /// still finds and applies the buried property. This one must return
    /// `false`, not panic and not apply anything.
    #[test]
    fn a_node_nested_past_the_depth_cap_is_refused_not_panicked_on() {
        let _g = serial();
        set_conduit(Conduit::Hvc);
        let mut f = Fdt::new();
        for i in 0..30 {
            let name: &[u8] = if i == 29 { b"psci@0" } else { b"wrapper" };
            f.begin_node(name);
        }
        f.prop(b"method", b"smc\0");
        for _ in 0..30 { f.end_node(); }
        f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
        let blob = f.finish(None, None, &[]);

        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(!ok, "30 levels of nesting exceeds MAX_DEPTH (24) and must be refused");
        assert_eq!(conduit(), Conduit::Hvc);
    }

    /// An `END_NODE` with no matching `BEGIN_NODE` (`depth` would underflow)
    /// must refuse, not panic — `find_method`'s `depth.checked_sub(1)?` is
    /// exactly this guard.
    #[test]
    fn an_unmatched_end_node_is_refused_not_panicked_on() {
        let _g = serial();
        set_conduit(Conduit::Hvc);
        let mut f = Fdt::new();
        f.end_node(); // no matching begin_node — open_nodes underflows to
                       // u32::MAX in the builder too, which is fine: this
                       // test never calls a method that reads `open_nodes`
                       // again before `finish` overwrites the struct block
                       // wholesale below.
        f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
        let blob = f.finish(None, None, &[]);

        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(!ok, "an END_NODE with no matching BEGIN_NODE must be refused");
        assert_eq!(conduit(), Conduit::Hvc);
    }

    /// A property `len` that claims more bytes than the blob has left must
    /// refuse, not read past the end. Built by hand rather than through
    /// `prop()`, which always writes a consistent `len`.
    #[test]
    fn a_property_length_running_past_the_end_is_refused_not_read() {
        let _g = serial();
        set_conduit(Conduit::Hvc);
        let mut f = Fdt::new();
        f.begin_node(b"");
        f.begin_node(b"psci@0");
        let nameoff = f.strings.len() as u32;
        f.strings.extend_from_slice(b"method\0");
        // FDT_PROP, len = 0xFFFF_FFF0 (absurd), nameoff, then NO value
        // bytes at all — the declared length runs far past the blob.
        f.struct_block.extend_from_slice(&FDT_PROP.to_be_bytes());
        f.struct_block.extend_from_slice(&0xFFFF_FFF0u32.to_be_bytes());
        f.struct_block.extend_from_slice(&nameoff.to_be_bytes());
        f.end_node();
        f.end_node();
        f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
        let blob = f.finish(None, None, &[]);

        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(!ok, "a property length past the end of the blob must be refused");
        assert_eq!(conduit(), Conduit::Hvc);
    }

    /// A `method` value naming a conduit this parser doesn't recognise must
    /// refuse (fall through to the entry-EL heuristic) rather than guess.
    #[test]
    fn an_unrecognised_method_value_is_refused() {
        let _g = serial();
        set_conduit(Conduit::Hvc);
        let blob = Fdt::well_formed_psci(b"psci-jtag-fake\0");
        let ok = unsafe { select_conduit_from_fdt(blob.as_ptr() as u64) };
        assert!(!ok);
        assert_eq!(conduit(), Conduit::Hvc);
    }
}

/// The two pure encoders behind `gic::route_spi` (the PL011
/// console SPI). Never calls `route_spi` itself — it touches real MMIO.
#[cfg(test)]
mod aarch64_gic_spi_route_tests {
    use crate::aarch64_gic::{icfgr_with_trigger, irouter_for_mpidr};

    /// MPIDR carries MT (bit 24), U (bit 30) and RES1 (bit 31) next to the
    /// affinity fields; none of them may reach GICD_IROUTER, where bit 31 is
    /// Interrupt_Routing_Mode ("any PE") and would silently undo "this PE".
    #[test]
    fn irouter_keeps_affinity_and_drops_mt_u_res1() {
        // QEMU virt, -smp N: MPIDR_EL1 of cpu0 reads 0x8000_0000 (RES1 only).
        assert_eq!(irouter_for_mpidr(0x8000_0000), 0);
        let mpidr = (0x7u64 << 32) | (1 << 31) | (1 << 30) | (1 << 24) | 0x03_02_01;
        assert_eq!(irouter_for_mpidr(mpidr), (0x7u64 << 32) | 0x03_02_01);
    }

    /// INTID 33 is field 1 of GICD_ICFGR2 (bits [3:2]); edge is bit 3.
    #[test]
    fn icfgr_rewrites_only_this_intids_trigger_bit() {
        assert_eq!(icfgr_with_trigger(0, 33, true), 1 << 3);
        assert_eq!(icfgr_with_trigger(0xFFFF_FFFF, 33, false), !(1u32 << 3));
        // INTID 47 is the last field of the same register.
        assert_eq!(icfgr_with_trigger(0, 47, true), 1 << 31);
        assert_eq!(icfgr_with_trigger(0x5555_5555, 32, true), 0x5555_5557);
    }
}

/// Which INTIDs ring 3 may bind, and the ownership bitmap
/// `handle_irq` reads. Pure: `user_spi_mark` never touches the GIC.
#[cfg(test)]
mod aarch64_gic_user_spi_tests {
    use crate::aarch64_gic::{
        user_spi_bindable, user_spi_in_range, user_spi_mark, user_spi_owned, user_spi_unmark,
    };

    #[test]
    fn only_spis_are_bindable() {
        assert!(!user_spi_in_range(0), "SGI 0 is the kernel's IPI");
        assert!(!user_spi_in_range(30), "PPI 30 is the EL1 physical timer");
        assert!(!user_spi_in_range(27), "PPI 27 is the kernel's tick: the EL1 virtual timer");
        assert_eq!(crate::aarch64_gic::PPI_VIRT_TIMER, 27, "the kernel's tick line");
        assert_eq!(crate::aarch64_gic::PPI_EL1_PHYS_TIMER, 30);
        use crate::aarch64_gic::{set_virt_timer_ppi, virt_timer_ppi};
        assert_eq!(virt_timer_ppi(), 27, "until the firmware says");
        assert!(!set_virt_timer_ppi(15) && !set_virt_timer_ppi(32) && virt_timer_ppi() == 27);
        assert!(set_virt_timer_ppi(22) && virt_timer_ppi() == 22);
        assert!(set_virt_timer_ppi(27));
        assert!(!user_spi_in_range(crate::aarch64_gic::PPI_VIRT_TIMER));
        assert!(!user_spi_in_range(31));
        assert!(user_spi_in_range(32));
        assert!(user_spi_in_range(1019));
        assert!(!user_spi_in_range(1020), "1020..1023 are special INTIDs");
        assert!(!user_spi_in_range(8192), "an LPI has no distributor enable");
        assert!(!user_spi_mark(30));
        assert!(!user_spi_owned(30));
    }

    /// A marked line reads back owned; its neighbours in the same word and
    /// the same bit of the next word do not. Canary: `intid % 32` → `intid
    /// / 32` in `spi_set` fails the neighbour asserts.
    #[test]
    fn marking_owns_exactly_that_line() {
        assert!(user_spi_bindable(34));
        assert!(!user_spi_owned(34));
        assert!(user_spi_mark(34));
        assert!(user_spi_owned(34));
        assert!(!user_spi_owned(33));
        assert!(!user_spi_owned(35));
        assert!(!user_spi_owned(66));
    }

    /// Item 4: the release clears exactly that line's ownership
    /// and nothing else, and releasing a line nobody owns is refused.
    /// Canary: `fetch_and(!bit)` → `fetch_and(bit)` in `spi_clear` clears the
    /// neighbour 37 too.
    #[test]
    fn unmarking_forgets_exactly_that_line() {
        assert!(user_spi_mark(36));
        assert!(user_spi_mark(37));
        assert!(user_spi_unmark(36));
        assert!(!user_spi_owned(36));
        assert!(user_spi_owned(37), "the neighbour lost its ownership");
        assert!(!user_spi_unmark(36), "a line nobody owns was released");
        assert!(user_spi_bindable(36), "a released line can be bound again");
    }
}

/// Item 3: the device tree's SPI trigger, as `Gic::route_user`
/// reads it. Pure bitmaps.
#[cfg(test)]
mod aarch64_gic_dtb_trigger_tests {
    use crate::aarch64_gic::{dtb_trigger, note_dtb_trigger};

    /// Canary: `spi_set(&DTB_EDGE, ..)` for a level note too — INTID 34
    /// reads edge.
    #[test]
    fn spi_triggers_read_back_and_non_spis_are_ignored() {
        note_dtb_trigger(34, false);
        note_dtb_trigger(48, true);
        assert_eq!(dtb_trigger(34), Some(false));
        assert_eq!(dtb_trigger(48), Some(true));
        assert_eq!(dtb_trigger(35), None);
        note_dtb_trigger(30, true);
        assert_eq!(dtb_trigger(30), None, "a PPI was recorded");
        note_dtb_trigger(1020, true);
        assert_eq!(dtb_trigger(1020), None, "a special INTID was recorded");
    }
}

/// The masked-window tracer's bookkeeping (`azos_arch_api::lat`,
/// feature `lat-trace`). Its state is one global table, so every test here
/// holds `LAT_LOCK` and starts from `reset()`.
#[cfg(test)]
mod lat_tests {
    use azos_arch_api::lat::{self, Kind, SiteRecord};
    use std::sync::Mutex;

    static LAT_LOCK: Mutex<()> = Mutex::new(());

    fn fresh() -> std::sync::MutexGuard<'static, ()> {
        let g = LAT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lat::reset();
        for h in 0..lat::HARTS {
            for k in [Kind::Irq, Kind::Preempt] {
                lat::close(k, h, 0, 0); // leave no window open
            }
        }
        lat::reset();
        g
    }

    /// Canary: `close` taking `max` from the first window only (`if
    /// t.windows == 0`) keeps 100 instead of 300.
    #[test]
    fn longest_window_and_its_sites_are_kept() {
        let _g = fresh();
        lat::open(Kind::Irq, 1, 1_000, 11);
        lat::close(Kind::Irq, 1, 1_100, 12);
        lat::open(Kind::Irq, 1, 2_000, 21);
        lat::close(Kind::Irq, 1, 2_300, 22);
        lat::open(Kind::Irq, 1, 3_000, 31);
        lat::close(Kind::Irq, 1, 3_050, 32);
        let s = lat::summary(Kind::Irq, 1);
        assert_eq!((s.max, s.max_start, s.max_end, s.windows, s.unpaired), (300, 21, 22, 3, 0));
        // The other track and the other harts saw nothing.
        assert_eq!(lat::summary(Kind::Preempt, 1).windows, 0);
        assert_eq!(lat::summary(Kind::Irq, 0).windows, 0);
    }

    /// A window whose end was never seen is discarded, not extended: the
    /// second `open` restarts the clock. Canary: dropping the restart (keep
    /// `t0` when already open) reports 150 here.
    #[test]
    fn a_missed_close_is_counted_and_never_lengthens_a_window() {
        let _g = fresh();
        lat::open(Kind::Preempt, 2, 0, 1);
        lat::open(Kind::Preempt, 2, 100, 2);
        lat::close(Kind::Preempt, 2, 150, 3);
        let s = lat::summary(Kind::Preempt, 2);
        assert_eq!((s.max, s.max_start, s.unpaired, s.windows), (50, 2, 1, 1));
        // A close with no window open is a no-op.
        lat::close(Kind::Preempt, 2, 10_000, 4);
        assert_eq!(lat::summary(Kind::Preempt, 2).max, 50);
        assert!(!lat::is_open(Kind::Preempt, 2));
    }

    #[test]
    fn top_sites_merge_harts_and_sort_longest_first() {
        let _g = fresh();
        // site 7 on two harts (40 and 90), site 8 once (60), site 9 twice (10, 5).
        for (h, t0, len, site) in [(0, 0, 40, 7), (3, 0, 90, 7), (0, 500, 60, 8),
                                   (1, 0, 10, 9), (1, 100, 5, 9)] {
            lat::open(Kind::Irq, h, t0, site);
            lat::close(Kind::Irq, h, t0 + len, site + 100);
        }
        let mut out = [SiteRecord::default(); 4];
        let n = lat::top_sites(Kind::Irq, &mut out);
        assert_eq!(n, 3);
        assert_eq!((out[0].site, out[0].max, out[0].count, out[0].end), (7, 90, 2, 107));
        assert_eq!((out[1].site, out[1].max, out[1].count), (8, 60, 1));
        assert_eq!((out[2].site, out[2].max, out[2].count), (9, 10, 2));
        // A short output keeps the longest ones.
        let mut two = [SiteRecord::default(); 2];
        assert_eq!(lat::top_sites(Kind::Irq, &mut two), 2);
        assert_eq!((two[0].site, two[1].site), (7, 8));
    }

    #[test]
    fn a_full_site_table_is_counted_and_out_of_range_harts_ignored() {
        let _g = fresh();
        for i in 0..(lat::SITES + 3) {
            lat::open(Kind::Irq, 4, 0, 1_000 + i);
            lat::close(Kind::Irq, 4, 1, 0);
        }
        let s = lat::summary(Kind::Irq, 4);
        assert_eq!((s.windows, s.sites_full), ((lat::SITES + 3) as u64, 3));
        // A full table still takes a LONGER window from a new site: it evicts
        // the shortest entry. Canary: no eviction leaves site 9_999 out.
        lat::open(Kind::Irq, 4, 0, 9_999);
        lat::close(Kind::Irq, 4, 50, 0);
        let mut top = [SiteRecord::default(); 1];
        assert_eq!(lat::top_sites(Kind::Irq, &mut top), 1);
        assert_eq!((top[0].site, top[0].max), (9_999, 50));
        lat::open(Kind::Irq, lat::HARTS, 0, 1);
        lat::close(Kind::Irq, lat::HARTS, 5, 1);
        assert_eq!(lat::summary(Kind::Irq, lat::HARTS), lat::Summary::default());
        lat::reset();
        assert_eq!(lat::summary(Kind::Irq, 4), lat::Summary::default());
        let mut out = [SiteRecord::default(); 2];
        assert_eq!(lat::top_sites(Kind::Irq, &mut out), 0);
    }
}

/// config/arch/Kconfig.isa's hardware-support model (`azos_arch_api::isa`): the
/// three-way choice, its resolution against the probe, and the boot line.
#[cfg(test)]
mod isa_tests {
    use azos_arch_api::isa::{first_missing, lacking, protection_bits, write_refusal, write_report, Ext, ExtPolicy, ExtState, PROTECTIONS};

    /// The rows the kernel never turns on, as the bits a boot takes out of what it names as lacking. A name that is no row adds nothing.
    ///
    /// **Mutation.** Start the fold at the first row's bit: `smep` is in, red.
    #[test]
    fn unused_protections_take_only_their_own_bits() {
        assert_eq!(protection_bits(["zicfiss", "zicfilp"]), 1 << 10 | 1 << 11);
        assert_eq!(protection_bits(["shadow stack in ring 0", "sse4.2"]), 0);
        let none: [&str; 0] = [];
        assert_eq!(protection_bits(none), 0);
        let e = |name| Ext { name, symbol: "S", policy: ExtPolicy::Probe, present: false };
        let exts = [e("zicfiss"), e("zicfilp"), e("smep")];
        assert_eq!(lacking(&exts) & !protection_bits(["zicfiss", "zicfilp"]), 1, "a CPU without Zicfiss and Zicfilp loses only smep");
    }

    /// What goes in the security log: a protection the build wants and the CPU lacks, at its own bit. `n`, `require` and a row that protects nothing are not in it.
    ///
    /// **Mutation.** Take every absent row whatever its policy: `bti` at `n` is in, red.
    #[test]
    fn lacking_protections_take_their_bits() {
        let e = |name, policy, present| Ext { name, symbol: "S", policy, present };
        let exts = [e("umip", ExtPolicy::Probe, false), e("sse4.2", ExtPolicy::Probe, false), e("bti", ExtPolicy::Never, false),
                    e("smap", ExtPolicy::Probe, true), e("pan", ExtPolicy::Require, false), e("cet-shstk", ExtPolicy::Probe, false)];
        assert_eq!(lacking(&exts), 1 << 3 | 1 << 5);
        assert_eq!(PROTECTIONS, ["smep", "smap", "pan", "umip", "cet-ibt", "cet-shstk", "e0pd", "pauth", "bti", "mte", "zicfiss", "zicfilp"],
                   "the bits are in the log of machines already installed");
    }

    #[test]
    fn the_choice_members_map_to_one_policy() {
        assert_eq!(ExtPolicy::from_kconfig(true, false), ExtPolicy::Never);
        assert_eq!(ExtPolicy::from_kconfig(false, true), ExtPolicy::Require);
        // A choice hidden on another ISA writes neither member: probe.
        assert_eq!(ExtPolicy::from_kconfig(false, false), ExtPolicy::Probe);
    }

    /// `n` keeps a path off even when the CPU has the extension; probe
    /// follows the CPU; require is the only one that can be MISSING.
    #[test]
    fn each_policy_resolves_against_the_probe() {
        use ExtPolicy::*;
        assert!(!Never.gate(true) && Probe.gate(true) && !Probe.gate(false) && Require.gate(true));
        let cases = [(Never, true, ExtState::Off, "n"), (Never, false, ExtState::Off, "n"),
                     (Probe, true, ExtState::Present, "probed-present"),
                     (Probe, false, ExtState::Absent, "probed-absent"),
                     (Require, true, ExtState::Required, "required"),
                     (Require, false, ExtState::Missing, "MISSING")];
        for (p, present, state, label) in cases {
            assert_eq!(p.resolve(present), state, "{p:?}/{present}");
            assert_eq!(state.label(), label);
            assert_eq!(state.in_use(), matches!(state, ExtState::Present | ExtState::Required));
        }
    }

    struct S(std::string::String);
    impl core::fmt::Write for S {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            self.0.push_str(s);
            Ok(())
        }
    }

    #[test]
    fn the_boot_line_and_the_refusal_name_each_extension() {
        let e = |name, symbol, policy, present| Ext { name, symbol, policy, present };
        let exts = [e("zicboz", "RV_ZICBOZ", ExtPolicy::Never, true),
                    e("sstc", "RV_SSTC", ExtPolicy::Probe, false),
                    e("zbb", "RV_ZBB", ExtPolicy::Require, false)];
        let mut s = S(String::new());
        write_report(&mut s, "rv64imac", &exts).unwrap();
        assert_eq!(s.0, "[ISA] baseline=rv64imac zicboz=n sstc=probed-absent zbb=MISSING");
        let m = first_missing(&exts).expect("zbb is required and absent");
        assert_eq!(m.name, "zbb");
        let mut s = S(String::new());
        write_refusal(&mut s, m).unwrap();
        assert!(s.0.starts_with("[ISA] FATAL: zbb is `require` (Kconfig RV_ZBB_REQUIRE)"), "{}", s.0);
        assert!(first_missing(&exts[..2]).is_none());
    }
}

/// N12b (Kconfig `TLB_SPACE_MASK`): the per-address-space hart mask in
/// `azos_arch_api::tlb_gen` and the shootdown target set built from it.
#[cfg(test)]
mod entropy_tests {
    //! `azos_arch_api::entropy`: the word loop every ISA's CPU seed source
    //! runs (`ArchPlatform::cpu_seed`) and the riscv64 Zkr status decode.
    //! A scripted source stands in for the instruction.
    use azos_arch_api::entropy::{fill, rv_seed_decode, Draw};

    /// Replay `script`, then repeat `tail` forever; count the draws.
    fn source(script: Vec<Draw>, tail: Draw) -> (impl FnMut() -> Draw, std::rc::Rc<std::cell::Cell<usize>>) {
        let n = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let c = n.clone();
        let mut it = script.into_iter();
        (move || { c.set(c.get() + 1); it.next().unwrap_or(tail) }, n)
    }

    #[test]
    fn a_healthy_source_fills_every_byte_in_order() {
        let mut k = 0u64;
        let draw = || { k += 1; Draw::Bytes { word: 0x0101_0101_0101_0101 * k, len: 8 } };
        let mut out = [0u8; 48];
        assert_eq!(fill(&mut out, 10, draw, || {}), 48);
        for (i, b) in out.iter().enumerate() {
            assert_eq!(*b as usize, i / 8 + 1, "byte {i}");
        }
    }

    /// A length that is not a multiple of the word: the last word is cut.
    #[test]
    fn a_short_tail_takes_only_what_fits() {
        let mut out = [0u8; 5];
        let draw = || Draw::Bytes { word: 0x0807_0605_0403_0201, len: 8 };
        assert_eq!(fill(&mut out, 0, draw, || {}), 5);
        assert_eq!(out, [1, 2, 3, 4, 5]);
    }

    /// Retries are per word and bounded: two failures then data is fine at
    /// `retries = 2`; a source that never delivers costs exactly
    /// `retries + 1` draws and fills nothing — no hang, no garbage.
    #[test]
    fn retries_are_bounded_per_word() {
        let (draw, n) = source(vec![Draw::Retry, Draw::Retry,
                                    Draw::Bytes { word: 0xAA, len: 1 }], Draw::Retry);
        let mut relaxed = 0;
        let mut out = [0u8; 1];
        assert_eq!(fill(&mut out, 2, draw, || relaxed += 1), 1);
        assert_eq!((out[0], n.get(), relaxed), (0xAA, 3, 2));

        let (draw, n) = source(vec![], Draw::Retry);
        let mut out = [0x55u8; 16];
        assert_eq!(fill(&mut out, 7, draw, || {}), 0);
        assert_eq!(n.get(), 8, "retries + 1 attempts");
        assert_eq!(out, [0x55u8; 16], "nothing written for a dead word");
    }

    /// A source that stops part way reports the prefix it filled.
    #[test]
    fn a_source_that_dies_reports_the_prefix() {
        let (draw, n) = source(vec![Draw::Bytes { word: u64::MAX, len: 8 }, Draw::Dead], Draw::Retry);
        let mut out = [0u8; 48];
        assert_eq!(fill(&mut out, 1000, draw, || {}), 8);
        assert_eq!(n.get(), 2, "DEAD stops at once, no retries");
        assert!(out[..8].iter().all(|&b| b == 0xFF) && out[8..].iter().all(|&b| b == 0));
    }

    /// `len: 0` is a source bug: counted as a retry, never an infinite loop.
    #[test]
    fn a_zero_length_word_is_a_retry() {
        let (draw, n) = source(vec![], Draw::Bytes { word: 1, len: 0 });
        let mut out = [0u8; 4];
        assert_eq!(fill(&mut out, 3, draw, || {}), 0);
        assert_eq!(n.get(), 4);
    }

    /// Zkr OPST (bits 31:30): only ES16 (0b10) carries data, and only bits
    /// 15:0 of it; BIST (00) and WAIT (01) retry; DEAD (11) stops. The
    /// reserved bits 29:16 and anything above bit 31 are not entropy.
    #[test]
    fn the_zkr_status_decode() {
        assert_eq!(rv_seed_decode(0x8000_BEEF), Draw::Bytes { word: 0xBEEF, len: 2 });
        assert_eq!(rv_seed_decode(0xBFFF_1234 | (0xFFFF_FFFF << 32)), Draw::Bytes { word: 0x1234, len: 2 });
        assert_eq!(rv_seed_decode(0x0000_FFFF), Draw::Retry, "BIST");
        assert_eq!(rv_seed_decode(0x4000_FFFF), Draw::Retry, "WAIT");
        assert_eq!(rv_seed_decode(0xC000_0000), Draw::Dead, "DEAD");
        // Through the loop: 48 bytes is 24 ES16 reads, WAITs in between.
        let mut k = 0u64;
        let draw = || { k += 1; rv_seed_decode(if k % 2 == 1 { 0x4000_0000 } else { 0x8000_0000 | k }) };
        let mut out = [0u8; 48];
        assert_eq!(fill(&mut out, 1, draw, || {}), 48);
        assert_eq!(&out[..4], &[2, 0, 4, 0]);
    }

    /// The credit rates: RDSEED and RNDRRS 1:1,
    /// Zkr ES16 at the spec's 2:1 conditioning ratio, RDRAND 0. Canary: give
    /// RDRAND full credit and this fails.
    #[test]
    fn each_cpu_source_is_credited_at_its_own_rate() {
        use azos_arch_api::entropy::{CpuSeed, Source, DRAW_PER_CREDIT};
        assert_eq!(Source::RdSeed.credit(96), 96);
        assert_eq!(Source::Rndrrs.credit(96), 96);
        assert_eq!(Source::ZkrSeed.credit(96), 48);
        assert_eq!(Source::ZkrSeed.credit(3), 1, "rounded down");
        assert_eq!(Source::RdRand.credit(96), 0, "RDRAND is DRBG output: never credited");
        assert_eq!(Source::None.credit(96), 0);
        assert_eq!(CpuSeed { bytes: 40, source: Source::ZkrSeed }.credit(), 20);
        assert_eq!(CpuSeed::NONE.credit(), 0);
        // The lowest credited rate is what the kernel's draw is sized by.
        for s in [Source::RdSeed, Source::Rndrrs, Source::ZkrSeed] {
            assert!(s.credit(DRAW_PER_CREDIT) >= 1, "{} needs a larger draw", s.name());
        }
    }

    /// The boot's CPU step against the real pool (`kernel/src/boot/entropy.rs`
    /// mixes `seed[..bytes]` with `CpuSeed::credit`): a full draw of
    /// `SEED_BYTES * DRAW_PER_CREDIT` from RDSEED, RNDRRS or Zkr seeds an
    /// empty pool on its own; the same draw from RDRAND leaves it unseeded,
    /// and so does half a Zkr draw (24 credited bytes of 48).
    #[test]
    fn only_a_credited_cpu_source_seeds_the_pool() {
        use azos_arch_api::entropy::{CpuSeed, Source, DRAW_PER_CREDIT};
        use azos_crypto::entropy::{Pool, SEED_BYTES};
        let draw = [0x5Au8; SEED_BYTES * DRAW_PER_CREDIT];
        let seeds = |source: Source, bytes: usize| {
            let got = CpuSeed { bytes, source };
            let mut p = Pool::new();
            p.mix(&draw[..got.bytes], got.credit());
            p.seeded()
        };
        assert!(seeds(Source::RdSeed, draw.len()));
        assert!(seeds(Source::Rndrrs, draw.len()));
        assert!(seeds(Source::ZkrSeed, draw.len()));
        assert!(!seeds(Source::RdRand, draw.len()), "RDRAND alone must not seed the pool");
        assert!(!seeds(Source::ZkrSeed, SEED_BYTES), "48 ES16 bytes are 24 credited, short of a seed");
        assert!(seeds(Source::RdSeed, SEED_BYTES), "48 RDSEED bytes are a seed");
    }
}

#[test]
fn splitmix64_matches_the_reference_stream() {
    // The reference generator seeded with 0: each output is the step of the state advanced by the golden gamma.
    assert_eq!(azos_arch_api::splitmix64(0), 0xE220_A839_7B1D_CDAF);
    assert_eq!(azos_arch_api::splitmix64(0x9E37_79B9_7F4A_7C15), 0x6E78_9E6A_A1B9_65F4);
}

#[cfg(test)]
mod tlb_space_mask_tests {
    use azos_arch_api::tlb_gen::{space_targets, SpaceTable, STALE};
    use azos_percpu::CpuSet;

    fn mask(bits: u64) -> CpuSet<1> {
        CpuSet::from_words([bits])
    }

    /// The record of who ran a space is read after the caller's PTE store, or
    /// a hart can run the space and leave unseen between the two (store-load
    /// reorders on riscv64 and x86_64). A missing fence does not show in a
    /// run; the source is what this checks, and the rv64 image's fence count
    /// differs without it.
    #[test]
    fn the_space_record_is_read_after_the_pte_store() {
        const SRC: &str = include_str!("../../../../arch/api/src/tlb_gen.rs");
        let from = &SRC[SRC.find("pub fn mark_space_stale(").expect("the function")..];
        let body: String = from[..from.find("\n}\n").expect("the function's end")]
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let fence = body.find("fence(Ordering::SeqCst)").expect("a fence in the code of the function");
        let lookup = body.find("SPACES.lookup_in(tg,").expect("the lookup, against the generation read before it");
        assert!(fence < lookup, "the fence comes first");
    }

    /// One ASID per address space: the record a
    /// re-tag adopts. Canary: drop the `asid` store in `assign` and the
    /// first three asserts fail.
    #[test]
    fn the_record_gives_every_thread_of_a_space_one_asid() {
        let t: SpaceTable<16, 1> = SpaceTable::new();
        assert_eq!(t.asid_of(0x8_0123), 0, "no record before the first assign");
        assert!(t.assign(0x8_0123, 5));
        // Two threads of the space looking it up meet on one ASID.
        assert_eq!(t.asid_of(0x8_0123), 5);
        assert_eq!(t.asid_of(0x8_0123), 5);
        // A hart recording the space (the mask) shares the record's slot.
        assert!(t.note(0x8_0123, 2, 8));
        assert_eq!(t.asid_of(0x8_0123), 5);
        assert_eq!(t.lookup(0x8_0123, 8), Some(mask(0b100)));
        // A reused root frame is a new space: its ASID replaces the old.
        assert!(t.assign(0x8_0123, 9));
        assert_eq!(t.asid_of(0x8_0123), 9);
        assert_eq!(t.asid_of(0x8_0456), 0);
        assert_eq!(t.asid_of(0), 0, "key 0 is never recorded");
        assert!(!t.assign(0, 3));
    }

    #[test]
    fn a_rollover_reset_empties_the_record() {
        let t: SpaceTable<16, 1> = SpaceTable::new();
        assert!(t.assign(0x42, 7));
        t.reset(3);
        assert_eq!(t.asid_of(0x42), 0, "a new generation re-tags every space");
        assert!(t.assign(0x42, 1));
        assert_eq!(t.asid_of(0x42), 1);
    }

    #[test]
    fn assign_probes_the_whole_table_and_fails_only_when_full() {
        let t: SpaceTable<4, 1> = SpaceTable::new();
        // Keys that all hash near each other still fit every slot: `assign`
        // is not bounded by the mask's probe limit.
        for k in 1..=4usize {
            assert!(t.assign(k, k as u16), "key {k}");
        }
        for k in 1..=4usize {
            assert_eq!(t.asid_of(k), k as u16);
        }
        assert!(!t.assign(99, 1), "a fifth space cannot fit four slots");
        assert_eq!(t.asid_of(99), 0);
    }

    #[test]
    fn note_sets_and_lookup_reads_the_harts_that_ran() {
        let t: SpaceTable<16, 1> = SpaceTable::new();
        assert_eq!(t.lookup(0x8_0123, 8), Some(mask(0)), "a space nobody ran has no harts");
        assert!(t.note(0x8_0123, 1, 8));
        assert!(t.note(0x8_0123, 3, 8));
        assert!(t.note(0x8_0123, 3, 8));
        assert!(t.note(0x8_0456, 2, 8));
        assert_eq!(t.lookup(0x8_0123, 8), Some(mask(0b1010)));
        assert_eq!(t.lookup(0x8_0456, 8), Some(mask(0b0100)));
        assert_eq!(t.lookup(0x8_0789, 8), Some(mask(0)));
    }

    /// The fact `azos_sched::asid::prepare_switch`'s memo restates (
    /// TLBC): once a hart is recorded for a space, it stays recorded until
    /// the generation's reset, whatever else the table does: other spaces'
    /// notes, an overflow, a reused root frame's new ASID, lookups. Canary:
    /// clear `ran[i]` in `assign` (or make `note` overwrite instead of OR)
    /// and the asserts below fail.
    #[test]
    fn a_recorded_hart_stays_recorded_until_the_reset() {
        let t: SpaceTable<4, 1> = SpaceTable::new();
        assert!(t.note(0x8_0123, 3, 4));
        for k in 1..=3usize {
            assert!(t.note(k, 0, 4));
        }
        assert!(!t.note(99, 1, 4), "the table is full: an overflow");
        assert!(t.assign(0x8_0123, 9), "a reused frame takes a new ASID");
        assert!(t.note(0x8_0123, 1, 4));
        assert_eq!(t.lookup(0x8_0123, 4), Some(mask(0b1010)), "hart 3 is still recorded");
        t.reset(2);
        assert_eq!(t.lookup(0x8_0123, 4), Some(mask(0)), "only the reset forgets it");
    }

    /// `note_ran` answers whether the table holds the record: the switch
    /// memo is written only on `true`. With the mask on, the
    /// `tlb-space-mask-drop` canary records nothing and must answer false.
    #[test]
    fn note_ran_answers_whether_the_hart_is_recorded() {
        use azos_arch_api::tlb_gen::{note_ran, CANARY_SPACE_MASK_DROP, HARTS, SPACES, SPACE_MASK, SPACE_PROBE};
        use core::sync::atomic::Ordering;
        assert!(SPACES.note(0x42, HARTS - 1, 1));
        assert!(!SPACES.note(0x42, HARTS, 1));
        assert_eq!(SPACES.lookup(0x42, 1), None);
        SPACES.reset(1);
        let h = (HARTS - 1).min(1);
        assert!(note_ran(0, h), "key 0 keeps no record and needs none");
        assert!(note_ran(0x7_7701, h));
        if !SPACE_MASK {
            eprintln!("SKIP note_ran_answers_whether_the_hart_is_recorded (mask half): the space mask is off in this build");
            return;
        }
        assert_eq!(SPACES.lookup(0x7_7701, SPACE_PROBE).map(|m| m.test(h)), Some(true));
        CANARY_SPACE_MASK_DROP.store(true, Ordering::Relaxed);
        let dropped = note_ran(0x7_7702, h);
        CANARY_SPACE_MASK_DROP.store(false, Ordering::Relaxed);
        assert!(!dropped, "a dropped note must not be memoised");
    }

    #[test]
    fn reset_clears_every_hart_and_records_the_generation() {
        let t: SpaceTable<16, 1> = SpaceTable::new();
        t.note(0x42, 5, 8);
        t.reset(7);
        assert_eq!(t.generation(), 7);
        assert_eq!(t.lookup(0x42, 8), Some(mask(0)));
        t.note(0x42, 0, 8);
        assert_eq!(t.lookup(0x42, 8), Some(mask(1)));
    }

    /// Hart 2 ran the space on generation 1 and switched away with its entries. A shootdown that reads the generation at step `from` of
    /// the rollover's reset and the record at step `to` must mark it, wherever the two fall: the hart may switch back in, still on
    /// generation 1, and keep its TLB.
    fn marked_across_a_reset(from: usize, to: usize) -> bool {
        const H: usize = 2;
        const KEY: usize = 0x42;
        let t: SpaceTable<4, 1> = SpaceTable::new();
        // First, so that it has the slot its hash names: a lookup then finds the key while its harts are already gone.
        assert!(t.note(KEY, H, 4));
        for k in 1..=2 {
            assert!(t.note(k, 0, 4));
        }
        let (mut seen, mut marked) = (None, None);
        t.reset_with(2, |step| {
            if step == from {
                seen = Some(t.generation());
            }
            if step == to {
                let g = seen.expect("the generation is read first");
                marked = Some(space_targets(t.lookup_in(g, KEY, 4), |_| 1, g, 4, 0).test(H));
            }
        });
        marked.expect("the reset has that many steps")
    }

    /// Canaries `tlb-reset-open-canary` (a lookup during the clearing), `tlb-reset-unseen-canary` (one after it, by a shootdown that began
    /// before). Mutations: raise `overflow` alone, or lower a flag before the generation is stored.
    #[test]
    fn rollover_hides_no_hart() {
        let mut steps = 0;
        SpaceTable::<4, 1>::new().reset_with(2, |_| steps += 1);
        assert_eq!(steps, 2 * 4 + 4, "each store a shootdown can see apart");
        for from in 0..steps {
            for to in from..steps {
                assert!(marked_across_a_reset(from, to), "generation read at step {from}, record at step {to} of {steps}");
            }
        }
    }

    /// Hart 1 enters a space for the first time, leaves for the kernel root and comes back, while hart 0 stores a PTE and shoots down.
    /// `schedule` has a bit per step, set where the shooter runs. True when hart 1 is left with no `sfence.vma` after the store: its walker
    /// may then use the old PTE.
    fn walks_the_old_pte(schedule: u32, ordered: bool) -> bool {
        const H: usize = 1;
        const KEY: usize = 0x42;
        const G: u32 = 1;
        let t: SpaceTable<4, 1> = SpaceTable::new();
        let (mut published, mut hart_gen) = (0, G);
        let (mut stored, mut old_pte) = (false, true);
        let (mut ran, mut marks, mut flush) = (None, false, false);
        let (mut shooter, mut hart) = (0, 0);
        for step in 0..SHOOTER + HART {
            if schedule >> step & 1 == 1 {
                match shooter {
                    0 => stored = true,
                    1 => ran = t.lookup_in(G, KEY, 4),
                    2 => marks = space_targets(ran, |_| hart_gen, G, 2, 0).test(H),
                    3 => if marks { hart_gen = STALE },
                    _ => if published == KEY { old_pte = false },
                }
                shooter += 1;
            } else {
                match hart {
                    0 => assert!(t.note(KEY, H, 4)),
                    1 | 5 => published = KEY,
                    2 | 6 => flush = std::mem::replace(&mut hart_gen, G) != G,
                    3 => if (flush || ordered) && stored { old_pte = false },
                    4 => published = 0,
                    _ => if flush && stored { old_pte = false },
                }
                hart += 1;
            }
        }
        old_pte
    }

    const SHOOTER: u32 = 5;
    const HART: u32 = 8;

    /// The fence of a hart's first entry to a space is what closes every interleaving. Mutants `first-entry-unordered` (the switch) and
    /// `rv-root-walks-unordered` (the ISA half).
    #[test]
    fn first_entry_orders_its_walks() {
        let schedules = || (0u32..1 << (SHOOTER + HART)).filter(|s| s.count_ones() == SHOOTER);
        assert!(schedules().any(|s| walks_the_old_pte(s, false)), "the model does not see the hole");

        const ASID: &str = include_str!("../../../../crates/core/sched/src/asid.rs");
        const RISCV: &str = include_str!("../../../../arch/riscv/src/platform_impl.rs");
        let slow = &ASID[ASID.find("unsafe fn prepare_switch_slow(").expect("the first entry's path")..];
        let at = |s: &str| slow.find(s).unwrap_or_else(|| panic!("`{s}` left prepare_switch_slow"));
        let keeps = at("if prev == g {");
        let orders = slow[keeps..].split("} else {").next().unwrap().contains("ARCH.order_root_walks_local(word);")
            && at("ARCH.publish_user_root(word);") < keeps;
        let isa = &RISCV[RISCV.find("fn order_root_walks_local(").expect("riscv64 orders its walks")..];
        let fences = isa[..isa.find("\n    }").unwrap()].contains("sfence_vma_asid(self.user_root_asid(word) as usize)");
        for s in schedules() {
            assert!(!walks_the_old_pte(s, orders && fences), "schedule {s:#b}: the hart walks a PTE its shooter replaced");
        }
    }

    /// An interrupt between a read of `sstatus` and a write of the whole word changes another field (`FS` here): the write takes it
    /// back. The mask writes `SIE` alone, and no safe riscv64 function writes `satp`, `stvec` or the whole `sstatus` from outside the
    /// arch crate. Mutants `rv-sie-rmw` and `rv-satp-public`.
    #[test]
    fn the_mask_writes_sie_alone_and_roots_stay_in_the_arch_crate() {
        const SIE: u64 = 1 << 1;
        const FS: u64 = 3 << 13;
        let interrupted = |rmw: bool| {
            let mut csr = SIE | FS;
            let read = csr;
            csr &= !FS;
            if rmw { csr = read & !SIE } else { csr &= !SIE }
            csr
        };
        assert_eq!(interrupted(true) & FS, FS, "the model does not see the lost field");

        const CPU: &str = include_str!("../../../../arch/riscv/src/cpu/mod.rs");
        let body = |sig: &str| {
            let at = CPU.find(sig).unwrap_or_else(|| panic!("`{sig}` left cpu/mod.rs"));
            &CPU[at..at + CPU[at..].find("\n}\n").expect("its end")]
        };
        let masks_alone = body("pub fn sie_off(").contains("csrrci {}, sstatus, {}")
            && body("pub fn sie_restore(").contains("csrsi sstatus, {}")
            && !CPU.contains("csrw sstatus");
        assert_eq!(interrupted(!masks_alone) & FS, 0, "a mask wrote back the FS an interrupt cleared");
        for w in ["pub fn write_satp(", "pub fn leave_satp(", "pub fn write_stvec(", "pub fn write_sstatus("] {
            assert!(!CPU.contains(w), "`{w}` is reachable from outside the arch crate");
        }
        assert!(!body("pub fn install_boot_trap_vector(").contains("val: usize"), "the vector is the kernel's, not the caller's");
        const A64: &str = include_str!("../../../../arch/aarch64/src/sysregs.rs");
        const X86: &str = include_str!("../../../../arch/x86_64/src/mmu.rs");
        for (src, w) in [(A64, "pub fn write_ttbr0_el1("), (A64, "pub fn write_ttbr1_el1("), (X86, "pub fn write_cr3(")] {
            assert!(!src.contains(w), "`{w}` is reachable from outside the arch crate");
        }
    }

    #[test]
    fn a_full_probe_window_overflows_and_a_miss_becomes_unknown() {
        let t: SpaceTable<4, 1> = SpaceTable::new();
        for k in 1..=4usize {
            assert!(t.note(k, 0, 4));
        }
        assert!(!t.note(99, 1, 4), "a fifth key cannot fit four slots");
        assert_eq!(t.lookup(99, 4), None, "an overflowed miss must mean every hart");
        assert_eq!(t.lookup(2, 4), Some(mask(1)), "a recorded key still answers exactly");
        t.reset(2);
        assert_eq!(t.lookup(99, 4), Some(mask(0)), "the reset clears the overflow");
    }

    #[test]
    fn shootdown_targets_only_the_harts_that_ran_in_this_generation() {
        // Harts 0..4, all on generation 9; the space ran on 1 and 3; 0 shoots.
        let g = |_h: usize| 9;
        assert_eq!(space_targets(Some(mask(0b1010)), g, 9, 4, 0), mask(0b1010));
        // The shooter is left out even when it ran the space...
        assert_eq!(space_targets(Some(mask(0b1011)), g, 9, 4, 0), mask(0b1010));
        // ...unless it asks to be included (x86_64).
        assert_eq!(space_targets(Some(mask(0b1011)), g, 9, 4, usize::MAX), mask(0b1011));
        // Nobody ran it: nobody is marked.
        assert_eq!(space_targets(Some(mask(0)), g, 9, 4, 0), mask(0));
        // Harts past the bound are never named.
        assert_eq!(space_targets(Some(mask(0b1_0000)), g, 9, 4, 0), mask(0));
    }

    #[test]
    fn a_hart_of_another_generation_is_marked_whatever_the_table_says() {
        // Hart 2 is still on generation 8 (it may hold this space's entries
        // from before the reset); hart 3 is already STALE.
        let gens = [9u32, 9, 8, STALE];
        assert_eq!(space_targets(Some(mask(0b0010)), |h| gens[h], 9, 4, 0), mask(0b1110));
    }

    #[test]
    fn an_unknown_space_marks_every_hart_but_the_shooter() {
        assert_eq!(space_targets(None, |_| 9, 9, 4, 2), mask(0b1011));
    }

    #[test]
    fn wide_record_survives_until_rollover() {
        let t = SpaceTable::<16, 3>::new();
        let ids = [0, 63, 64, 127, 128, 191];
        for h in ids {
            assert!(t.note(0x42, h, 8));
        }
        let ran = t.lookup(0x42, 8).unwrap();
        assert_eq!(ran.words(), &[0x8000_0000_0000_0001; 3]);
        assert_eq!(ran.iter().collect::<Vec<_>>(), ids);
        assert!(t.assign(0x42, 3));
        assert_eq!(t.lookup(0x42, 8), Some(ran));
        t.reset(2);
        assert_eq!(t.lookup(0x42, 8), Some(CpuSet::EMPTY));
    }

    #[test]
    fn unrepresentable_hart_invalidates_record() {
        let t = SpaceTable::<16, 3>::new();
        assert!(t.note(0x42, 64, 8));
        assert!(!t.note(0x42, 192, 8));
        assert_eq!(t.lookup(0x42, 8), None, "even a recorded key is unknown");
        assert_eq!(t.lookup(0x43, 8), None);
        assert!(t.note(0x43, 128, 8));
        assert_eq!(t.lookup(0x43, 8), None);
        t.reset(2);
        assert_eq!(t.lookup(0x42, 8), Some(CpuSet::EMPTY));
    }

    #[test]
    fn wide_targets_respect_detected_bound() {
        let ran = CpuSet::<3>::from_words([1 << 63, 1, (1 << 63) | 1]);
        let gens = |h| if h == 127 { STALE } else { 9 };
        let targets = space_targets(Some(ran), gens, 9, 129, 63);
        assert_eq!(targets.iter().collect::<Vec<_>>(), [64, 127, 128]);
        let all = space_targets(Some(ran), |_| 9, 9, 192, usize::MAX);
        assert_eq!(all, ran);
        let unknown = space_targets::<3, { usize::MAX }>(None, |_| 9, 9, 129, 64);
        assert_eq!(unknown.weight(), 128);
        assert!(unknown.test(128) && !unknown.test(64) && !unknown.test(129));
    }

    /// N12d (aarch64 `TLBI ASIDE1IS`): a broadcast scoped to the record's
    /// ASID only when no PE may hold the space under another ASID. Canary:
    /// accept any generation in `harts_scopable` and the second and third
    /// asserts fail.
    #[test]
    fn a_broadcast_is_scoped_only_when_every_hart_is_of_the_records_generation() {
        use azos_arch_api::tlb_gen::{harts_scopable, UNTRACKED};
        // Every PE of the record's generation, or never entered.
        let gens = [9u32, STALE, 9, STALE];
        assert!(harts_scopable(|h| gens[h], 9, 4));
        // One PE still on an older generation: it may hold an older ASID.
        let gens = [9u32, 8, 9, 9];
        assert!(!harts_scopable(|h| gens[h], 9, 4));
        // One PE running a root installed outside the scheme (exec).
        let gens = [9u32, 9, UNTRACKED, 9];
        assert!(!harts_scopable(|h| gens[h], 9, 4));
        // PEs past the bound are not looked at.
        assert!(harts_scopable(|h| gens[h], 9, 2));
        // No record generation: never scoped.
        assert!(!harts_scopable(|_| STALE, STALE, 4));
    }

    /// N12e: exec's install leaves the hart tracked.
    /// The install marks it outside the scheme (aarch64 `UNTRACKED`,
    /// riscv64/x86_64 `STALE`); `enter_installed` then records the space's
    /// generation, so a scoped broadcast counts on the hart again, and asks
    /// for an all-context flush only when the hart was not clean for it.
    /// Canary: make `enter_installed` return `false` without entering (the
    /// pre-10-10 exec): the second assert fails, and so would the third.
    #[test]
    fn exec_leaves_the_hart_tracked_in_the_spaces_generation() {
        use azos_arch_api::tlb_gen::{
            enter_installed, harts_scopable, mark_stale, mark_untracked, HARTS, HART_TLB_GEN,
            UNTRACKED,
        };
        use core::sync::atomic::Ordering;
        if !azos_arch_api::tlb_gen::SPACE_RECORD {
            eprintln!("SKIP exec_leaves_the_hart_tracked_in_the_spaces_generation: TLB_RETAIN=n, nothing is tracked");
            return;
        }
        let h = HARTS - 1;
        let g = 0x5eed_u32;
        let gen_of = |x: usize| if x == h { HART_TLB_GEN[h].load(Ordering::Acquire) } else { g };
        mark_untracked(h); // aarch64's install
        assert!(!harts_scopable(gen_of, g, HARTS));
        assert!(enter_installed(h, g), "a hart outside the scheme flushes every context");
        assert!(harts_scopable(gen_of, g, HARTS), "exec left the hart untracked");
        mark_stale(h); // riscv64 / x86_64's install
        assert!(enter_installed(h, g));
        assert_eq!(HART_TLB_GEN[h].load(Ordering::Acquire), g);
        // Already clean for the generation: no second flush.
        assert!(!enter_installed(h, g));
        // Never a reserved value.
        assert!(!enter_installed(h, UNTRACKED));
        assert!(!enter_installed(h, STALE));
        assert_eq!(HART_TLB_GEN[h].load(Ordering::Acquire), g);
        mark_stale(h); // leave the static as boot does
    }

    /// N12d (x86_64 INVPCID): the shooter names the space's PCID only when
    /// its own TLB is of the record's generation and the lookup was not
    /// torn by a rollover. Canary: drop the `mine != g_before` test and the
    /// third assert fails.
    #[test]
    fn the_shooter_names_the_pcid_only_in_the_records_generation() {
        use azos_arch_api::tlb_gen::{self_scope, UNTRACKED};
        assert_eq!(self_scope(7, 9, 9, 9), 7);
        assert_eq!(self_scope(0, 9, 9, 9), 0);
        assert_eq!(self_scope(7, 9, 9, 8), 0);
        assert_eq!(self_scope(7, 9, 10, 9), 0);
        assert_eq!(self_scope(7, 9, 9, STALE), 0);
        assert_eq!(self_scope(7, 9, 9, UNTRACKED), 0);
    }
}

/// The live-update build hooks (crates/core/trace/Kconfig.trace): the `[PATCH]`
/// boot line, and the linker scripts it reads its symbols from.
#[cfg(test)]
mod livepatch_tests {
    use azos_arch_api::isa::{write_patch_line, PATCH_SITE_BYTES};

    fn line(pool: usize, sites: usize, nops: usize) -> String {
        let mut s = String::new();
        write_patch_line(&mut s, pool, sites, nops).unwrap();
        s
    }

    #[test]
    fn patch_line_reads_the_linker_sizes() {
        assert_eq!(line(64 * 1024, 5 * PATCH_SITE_BYTES, 2), "[PATCH] pool=64 sites=5 entry_nops=2");
        assert_eq!(line(0, 0, 0), "[PATCH] pool=0 sites=0 entry_nops=0");
    }

    /// Every linker script (derived: arch/*/boot/linker*.ld) carries the pool, the site table and their symbols
    /// (tools/lint/check_livepatch_layout.py scripts). A script that loses one is
    /// a kernel whose `[PATCH]` line reads zero while the Kconfig says 64.
    #[test]
    fn every_linker_script_carries_the_pool_and_the_site_table() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");
        let out = std::process::Command::new("python3")
            .arg(format!("{root}/tools/lint/check_livepatch_layout.py"))
            .arg("scripts")
            .output()
            .expect("python3");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
}

/// Host tests for the pure parts of `bcm2836.rs` (pulled above as
/// `aarch64_bcm2836`): the INTID vocabulary the GIC callers keep, and the
/// pending-word walk Linux's `irq-bcm2835.c` does.
#[cfg(test)]
mod aarch64_bcm2836_tests {
    use crate::aarch64_bcm2836::*;

    /// The timers and the PMU keep the PPI numbers of their GIC bindings, so
    /// `PPI_VIRT_TIMER` (27) is the virtual timer on a Pi too. Canary: swap
    /// two local sources and the tick arrives on the wrong INTID.
    #[test]
    fn local_sources_keep_the_gic_ppi_numbers() {
        assert_eq!(local_intid(3), Some(crate::aarch64_gic::PPI_VIRT_TIMER));
        assert_eq!(local_intid(1), Some(crate::aarch64_gic::PPI_EL1_PHYS_TIMER));
        assert_eq!((local_intid(0), local_intid(2), local_intid(9)), (Some(29), Some(26), Some(23)));
        for m in 4..=8 {
            assert_eq!(local_intid(m), None, "mailboxes are SGIs, 8 is the cascade");
        }
        for t in 0..4 {
            assert_eq!(timer_bit(local_intid(t).unwrap()), Some(t), "the control bit of each timer");
        }
    }

    /// `<bank n>` of the armctrl binding to INTID and back. The mini UART's
    /// `<1 29>` (GPU line 29, the AUX block) is INTID 93; bank 0 has eight.
    #[test]
    fn armctrl_lines_are_the_spis_past_32() {
        assert_eq!(armctrl_intid(1, 29), Some(93));
        assert_eq!(armctrl_intid(2, 25), Some(121), "the PL011");
        assert_eq!(armctrl_intid(0, 8), None);
        assert_eq!(armctrl_intid(3, 0), None);
        for (b, n) in [(0, 0), (0, 7), (1, 0), (1, 31), (2, 0), (2, 31)] {
            let i = armctrl_intid(b, n).unwrap();
            assert_eq!(armctrl_line(i), Some((b as usize, n)));
        }
        assert_eq!(armctrl_line(31), None);
        assert_eq!(armctrl_line(INTID_LIMIT), None);
    }

    /// The walk over the pending words: an ARM-block line first, then a GPU
    /// line the basic word repeats (a shortcut, which names the line without
    /// the bank's own word), then bank 1, then bank 2. Canary: read the bank
    /// words before the shortcuts and GPU 57 (bank 2's 25, the PL011's
    /// shortcut bit 19) is lost when bank 2's word is the only other one.
    #[test]
    fn the_pending_walk_is_linuxs() {
        assert_eq!(next_armctrl_line(0, 0, 0), None);
        assert_eq!(next_armctrl_line(1 << 3, 0, 0), Some(3), "an ARM-block line");
        assert_eq!(next_armctrl_line(1 << 10, 0, 0), Some(32 + 7), "shortcut 0: GPU 7");
        assert_eq!(next_armctrl_line(1 << 19, 0, 0), Some(64 + 25), "shortcut 9: GPU 57, the PL011");
        assert_eq!(next_armctrl_line(1 << 8, 1 << 29, 0), Some(32 + 29), "bank 1: the AUX block");
        assert_eq!(next_armctrl_line(1 << 9, 0, 1 << 30), Some(64 + 30));
        // Bank bits with an empty bank word: nothing to take.
        assert_eq!(next_armctrl_line(1 << 8, 0, 0), None);
        // Bits outside the valid mask are ignored.
        assert_eq!(next_armctrl_line(1 << 31, 0, 0), None);
    }

    /// An IPI before the tick, the tick before a peripheral; an empty mailbox
    /// word with its source bit set takes nothing from the mailbox.
    #[test]
    fn a_cores_source_word_decodes_in_priority_order() {
        assert_eq!(decode_source(1 << 4 | 1 << 3 | 1 << 8, 1 << 2), Source::Sgi(2));
        assert_eq!(decode_source(1 << 3 | 1 << 8, 0), Source::Local(27));
        assert_eq!(decode_source(1 << 4 | 1 << 8, 0), Source::Cascade);
        assert_eq!(decode_source(1 << 9, 0), Source::Local(23));
        assert_eq!(decode_source(0, 0), Source::None);
        assert_eq!(decode_source(1 << 4, 1 << 20), Source::None, "mailbox bits past 15 are no SGI");
    }

    #[test]
    fn selecting_the_pair_publishes_its_two_windows() {
        select(0x4000_0000, 0x100, 0x3f00_b200, 0x200);
        assert!(active());
        assert_eq!(windows(), [(0x4000_0000, 0x100), (0x3f00_b200, 0x200)]);
    }
}

/// Host tests for the pure parts of `gicv2.rs` (pulled above as
/// `aarch64_gicv2`): the `GICD_SGIR`/`GICC_IAR`/`GICC_EOIR` encodings, the
/// `GICD_PIDR2` revision, and the CPU-interface table. Never calls a function
/// that reads a register.
#[cfg(test)]
mod aarch64_gicv2_tests {
    use crate::aarch64_gicv2::{
        eoir_encode, if_entry, if_entry_key, if_entry_mask, iar_intid, iar_source,
        interface_mask, itargetsr_offset, own_interface_mask, pidr2_arch_rev,
        register_interface, select, sgir_encode, windows, active, GICD_PIDR2, MAX_INTERFACES,
    };

    /// `GICD_SGIR`: the target list at `[23:16]`, the INTID at `[3:0]`, filter
    /// and `NSATT` clear. An INTID past 15 does not leak into the next field.
    ///
    /// Canary: shift the mask by 24 (the GICv3 `ICC_SGI1R` INTID position)
    /// and the first assert fails.
    #[test]
    fn sgir_places_the_target_list_and_the_intid() {
        assert_eq!(sgir_encode(0b0000_0010, 0), 0x0002_0000);
        assert_eq!(sgir_encode(0x80, 15), 0x0080_000F);
        assert_eq!(sgir_encode(0x01, 0x1F), 0x0001_000F, "INTID is four bits");
        assert_eq!(sgir_encode(0xFF, 3) & 0xFFFF, 3, "filter and NSATT stay clear");
    }

    /// An SGI's `GICC_IAR` carries the sending CPU at `[12:10]`; the INTID is
    /// `[9:0]`. The EOI of an SGI returns the sender, any other INTID goes
    /// back as itself; the spurious 1023 keeps its value.
    ///
    /// Canary: `iar_intid` masking with 0xFFF (no source strip) makes SGI 0
    /// from CPU 2 read as INTID 0x800 and the first assert fail.
    #[test]
    fn the_iar_splits_into_intid_and_sender_and_the_eoir_puts_them_back() {
        let iar = 0x800 | 5; // SGI 5 from CPU 2
        assert_eq!(iar_intid(iar), 5);
        assert_eq!(iar_source(iar), 2);
        assert_eq!(eoir_encode(5, 2), iar, "the end carries what the acknowledge gave");
        assert_eq!(eoir_encode(27, 3), 27, "a PPI has no sender");
        assert_eq!(eoir_encode(48, 7), 48, "an SPI has no sender");
        assert_eq!(iar_intid(1023), 1023);
        assert_eq!(iar_source(7 << 10), 7);
        assert_eq!(eoir_encode(0, 9), 1 << 10, "a sender is three bits");
    }

    #[test]
    fn the_architecture_revision_is_pidr2_bits_7_to_4() {
        assert_eq!(pidr2_arch_rev(0x2B), 2, "QEMU's GICv2 and the GIC-400");
        assert_eq!(pidr2_arch_rev(0x3B), 3, "a GICv3");
        assert_eq!(pidr2_arch_rev(0xFFFF_FF2F), 2, "other bits do not count");
    }

    /// The controller the tree names against the distributor's revision. A GICv4 is driven as a GICv3; a GICv1, or any
    /// other number, by neither driver.
    ///
    /// **Mutation.** Let a v2 name take any revision (`2 => true`): the v3 distributor under a GICv2 name passes, red.
    #[test]
    fn the_named_gic_must_be_the_distributors() {
        use crate::aarch64_gicv2::{revision_fits, GICD_PIDR2_V3};
        assert!(revision_fits(2, pidr2_arch_rev(0x2B)), "the GIC-400 of the Raspberry Pi 5, QEMU's GICv2");
        assert!(revision_fits(3, 3) && revision_fits(3, 4));
        for (named, rev) in [(2, 3), (2, 4), (3, 2), (2, 1), (3, 1), (2, 0), (3, 0), (4, 4), (0, 2)] {
            assert!(!revision_fits(named, rev), "GICv{named} named, revision {rev}");
        }
        assert_eq!(GICD_PIDR2_V3, 0xFFE8);
    }

    /// The ID register is read at boot from the distributor window, which is
    /// 0x1000 bytes on a GIC-400 and on QEMU `virt`. The GICv3 offset 0xFFE8
    /// lies past it and would fault.
    ///
    /// Canary: set `GICD_PIDR2` back to 0xFFE8 and both asserts fail.
    #[test]
    fn the_id_register_lies_inside_the_distributor_window() {
        assert_eq!(GICD_PIDR2, 0xFE8);
        assert!(GICD_PIDR2 + 4 <= 0x1000, "a GICv2 GICD window is 4 KiB");
        assert_eq!(GICD_PIDR2 % 4, 0, "a word register");
    }

    /// `GICD_ITARGETSR` is a byte per INTID from 0x800. The banked bytes of
    /// INTIDs 0..3 all read the caller's own interface; the mask is the first
    /// nonzero one.
    #[test]
    fn itargetsr_is_one_byte_per_intid_and_the_banked_word_gives_the_own_mask() {
        assert_eq!(itargetsr_offset(0), 0x800);
        assert_eq!(itargetsr_offset(48), 0x830);
        assert_eq!(own_interface_mask(0x0404_0404), 0x04);
        assert_eq!(own_interface_mask(0x0000_0200), 0x02);
        assert_eq!(own_interface_mask(0), 0);
    }

    #[test]
    fn a_table_word_keeps_the_key_and_the_mask_apart() {
        let e = if_entry(0x0302_0105, 0x80);
        assert_eq!(if_entry_key(e), Some(0x0302_0105));
        assert_eq!(if_entry_mask(e), 0x80);
        assert_eq!(if_entry_key(0), None, "free slot");
        assert_eq!(if_entry_key(if_entry(0, 1)), Some(0), "affinity 0.0.0.0 is a CPU, not a free slot");
    }

    /// The interface table: a CPU keeps its slot when it registers twice,
    /// lookups find the mask by affinity, an unregistered CPU has none, and
    /// the ninth CPU is refused. One test owns the whole table (the statics
    /// are shared by every test of this crate).
    ///
    /// Canary: drop the `slot_of` check from `register_interface` and the
    /// double registration takes two slots (the ninth key is then accepted).
    #[test]
    fn the_interface_table_maps_an_affinity_to_its_mask() {
        assert_eq!(interface_mask(0), None, "nothing registered yet");
        for cpu in 0..MAX_INTERFACES as u32 {
            assert!(register_interface(cpu, 1 << cpu), "cpu {cpu}");
            assert!(register_interface(cpu, 1 << cpu), "cpu {cpu} twice keeps its slot");
        }
        for cpu in 0..MAX_INTERFACES as u32 {
            assert_eq!(interface_mask(cpu), Some(1 << cpu));
        }
        assert_eq!(interface_mask(0x0100), None, "a CPU that never registered");
        assert!(!register_interface(0x0100, 0x01), "all eight interfaces are taken");
    }

    #[test]
    fn selecting_a_gicv2_publishes_its_two_windows() {
        select(0x10_7fff_9000, 0x1000, 0x10_7fff_a000, 0x2000);
        assert!(active());
        assert_eq!(windows(), [(0x10_7fff_9000, 0x1000), (0x10_7fff_a000, 0x2000)]);
    }
}

/// Kconfig `RISCV64_LEVEL`: a hart that lacks one token of the level is refused by that name.
/// Canary: a token dropped from `Level::tokens`.
#[cfg(test)]
mod riscv_levels {
    use azos_arch_api::isa::riscv64::Level;

    #[test]
    fn a_profile_names_the_extension_a_hart_lacks() {
        // `riscv,isa` tokens of an RVA23S64 hart that the levels ask for.
        let rva23 = ["f", "d", "v", "zba", "zbb", "zbs", "zihintpause", "zicbom", "zicboz", "zfhmin", "svpbmt", "zawrs", "zicond", "zcb",
                     "zfa", "svnapot", "sstc", "sscofpmf"];
        for missing in rva23 {
            let has = |t: &str| t != missing && rva23.contains(&t);
            assert_eq!(Level::Rva23S64.lacks(has), Some(missing));
        }
        let all = |t: &str| rva23.contains(&t);
        let levels = [Level::Rv64Imac, Level::Rv64Gc, Level::Rv64Gcv, Level::Rva22S64, Level::Rva23S64];
        assert!(levels.iter().all(|l| l.lacks(all).is_none()));
        // The options of RVA22 are not asked for, and each level holds the one below it.
        assert_eq!(Level::Rva22S64.lacks(|t| t != "v" && t != "sstc" && all(t)), None);
        assert!(Level::Rva22S64.tokens().iter().all(|t| Level::Rva23S64.tokens().contains(t)));
        assert_eq!(Level::Rv64Imac.lacks(|_| false), None);
        assert_eq!(Level::Rv64Gcv.lacks(|t| t != "v"), Some("v"));
    }
}

/// `azos_arch_api::vuln`: a core no table covers is as open as a vulnerable one wherever the choice is `require`.
#[cfg(test)]
mod vuln {
    use azos_arch_api::isa::ExtPolicy;
    use azos_arch_api::vuln::{refusal, Verdict};

    const ALL: [(Verdict<&str>, &str, bool); 5] = [
        (Verdict::Off, "off", false), (Verdict::NotAffected("in order"), "not-affected", false), (Verdict::Mitigated("fenced"), "fenced", false),
        (Verdict::Vulnerable("no fix"), "vulnerable", true), (Verdict::Unknown("no table"), "unknown", true),
    ];

    /// Mutation: leave `Unknown` out of `open`, and a `require` boots on a core nobody knows.
    #[test]
    fn unknown_core_is_refused() {
        for (v, label, open) in ALL {
            assert_eq!((v.label(), v.open().is_some()), (label, open));
            for policy in [ExtPolicy::Never, ExtPolicy::Probe, ExtPolicy::Require] {
                let got = refusal([("a", "A", ExtPolicy::Require, Verdict::Mitigated("x")), ("b", "B", policy, v)]);
                assert_eq!(got.map(|r| r.symbol), (open && policy == ExtPolicy::Require).then_some("B"), "{label} {policy:?}");
            }
        }
    }
    /// Mutation: refuse on any difference, and a machine of two core types loses half its CPUs; pass them all, and a `require` holds
    /// for the boot CPU alone.
    #[test]
    fn worst_cpu_decides() {
        use azos_arch_api::vuln::{joins, open_mask, Joins, BEYOND_PLAN};
        let rows = |a, b| open_mask([("a", a), ("b", b)]);
        let (closed, open, unknown) = (Verdict::Mitigated("x"), Verdict::Vulnerable("no fix"), Verdict::Unknown("no table"));
        assert_eq!((rows(closed, closed), rows(open, closed), rows(closed, unknown)), (0, 1, 2));
        for (mine, required, boot, want) in [
            (0, false, 0, Joins::Same), (1, false, 1, Joins::Same), (0, false, 1, Joins::Same), (1, false, 0, Joins::Exposed), (3, false, 1, Joins::Exposed),
            (BEYOND_PLAN, false, 0, Joins::Exposed), (1, true, 1, Joins::Refused), (1, true, 0, Joins::Refused),
        ] {
            assert_eq!(joins(mine, required, boot), want, "{mine:#x} {required} {boot:#x}");
        }
    }
}

#[cfg(test)]
mod mte_controls {
    use crate::aarch64_mmu as m;

    const PFR1_MTE2: u64 = 2 << 8;
    const PFR1_MTE2_SYNC_ONLY: u64 = PFR1_MTE2 | 0xF << 40;

    #[test]
    fn no_tag_checks_cannot_follow() {
        assert!(m::mte::missing(m::mte::TCR_TCMA1, 1 << 8), "FEAT_MTE only has the instructions");
        assert!(!m::mte::missing(m::mte::TCR_TCMA1, PFR1_MTE2));
        assert!(!m::mte::missing(0, 0), "the boot CPU did not turn tags on");
    }

    #[test]
    fn sync_only_cpu_stays_sync() {
        assert_eq!(m::mte::tcf(PFR1_MTE2_SYNC_ONLY), 0b01);
    }

    #[test]
    fn the_tagged_attribute_replaces_normal() {
        let v = m::mte::mair_value(PFR1_MTE2, true);
        let b = (v >> (8 * m::MAIR_IDX_NORMAL)) & 0xFF;
        assert!(b == 0xFF || b == m::mte::MAIR_ATTR_NORMAL_TAGGED, "Normal WB, or its Tagged form when the image asks for tags");
        assert_eq!(m::mte::mair_value(0, true), m::MAIR_VALUE, "a CPU without tag checks keeps Normal");
        assert_eq!(m::mte::mair_value(PFR1_MTE2, false), m::MAIR_VALUE, "A64_MTE n keeps Normal");
    }
}
