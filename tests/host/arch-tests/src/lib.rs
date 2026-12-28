// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for the pure parts of `arch/riscv` (and
//! of the aarch64 and x86_64 paging code, further down).
//!
//! **WHY.** 1375 lines with no test of any kind, and it is where a bug
//! lived: `sie.SSIE` was never enabled on secondary harts, so the
//! wake doorbell had never once worked on a hart other than 0 since it
//! was added. Nothing caught it for months because nothing looks at this crate.
//!
//! Most of it is inline assembly and cannot run on the host. What can is the
//! arithmetic — Sv39 address decomposition and PMP region encoding — and that
//! is the half whose mistakes are **silent**: a wrong VPN field maps a
//! different page, a wrong PMP encoding leaves memory unprotected while every
//! test still passes.

#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

#[expect(dead_code, reason = "the tests exercise Sv39 encodings without installing page tables")]
#[path = "../../../../arch/riscv/src/mmu.rs"]
mod mmu;

#[expect(dead_code, reason = "the tests exercise PMP encodings without programming regions")]
#[path = "../../../../arch/riscv/src/ext/pmp.rs"]
mod pmp;

#[expect(dead_code, reason = "the tests read the decode and the area size, not the allocation alignment")]
#[path = "../../../../arch/riscv/src/fp/vinsn.rs"]
mod vinsn;

/// A page nobody may touch, or only write, is not a leaf: the hart would walk it as a page table, or fault on the reserved word.
#[test]
fn leaf_needs_read_or_execute() {
    use mmu::{is_leaf_shape, Pte, PteFlags};
    let (r, w, x) = (PteFlags::READ, PteFlags::WRITE, PteFlags::EXEC);
    for ok in [r, r | w, r | x, r | w | x, x] {
        assert!(is_leaf_shape(ok | PteFlags::USER) && Pte::new(0x8000_0000, ok | PteFlags::VALID).is_leaf(), "{ok:?}");
    }
    for bad in [PteFlags::empty(), w, w | x] {
        assert!(!is_leaf_shape(bad | PteFlags::USER | PteFlags::ACCESSED), "{bad:?}");
    }
    assert!(!Pte::new(0x8000_0000, PteFlags::VALID | PteFlags::USER).is_leaf(), "this is what a page with no permission would be");
}

#[cfg(test)]
mod rv;
#[cfg(test)]
mod satp_mode;
#[cfg(test)]
mod vinsn_decode;
#[cfg(test)]
use rv::trap as rv_trap;

#[test]
fn riscv_spawn_registers() {
    use azos_arch_api::SyscallFrame;

    let sp = 0x3f_ffff_f000;
    let startup = sp + 0x40;
    let slot = sp + 0xf0;
    for seed in [slot | 1, slot, 0] {
        let mut frame = rv_trap::TrapFrame {
            regs: [u64::MAX; 32],
            sepc: 0,
            sstatus: 0,
            scause: 0,
            stval: 0,
        };
        rv_trap::set_spawn_regs(&mut frame.regs, sp, startup, seed);
        assert_eq!(frame.regs[2], sp);
        assert_eq!(frame.syscall_arg(1), startup);
        assert_eq!(frame.syscall_arg(2), seed);
    }
}

#[cfg(test)]
mod rv_frame {
    use super::rv_trap::{TrapFrame, INTERRUPT_BIT};
    use azos_arch_api::{FaultKind, Frame, TrapClass};

    fn frame(scause: usize, sstatus: u64) -> TrapFrame {
        TrapFrame { regs: [0; 32], sepc: 0, sstatus, scause: scause as u64, stval: 0 }
    }

    #[test]
    fn the_cause_picks_the_class() {
        for (cause, class) in [
            (8, TrapClass::Syscall),
            (9, TrapClass::Syscall),
            (12, TrapClass::PageFault),
            (13, TrapClass::PageFault),
            (15, TrapClass::PageFault),
            (INTERRUPT_BIT | 5, TrapClass::Interrupt),
            (3, TrapClass::OtherException),
            (2, TrapClass::OtherException),
        ] {
            assert_eq!(frame(cause, 0).class(), class, "scause {cause:#x}");
        }
    }

    #[test]
    fn sstatus_spp_names_trap_privilege() {
        assert!(frame(8, 0).came_from_user());
        assert!(!frame(8, 1 << 8).came_from_user());
    }

    #[test]
    fn store_faults_write_fetch_fetches() {
        for cause in [12usize, 13, 15] {
            let f = frame(cause, 0);
            assert_eq!((f.fault_is_write(), f.fault_is_fetch()), (cause == 15, cause == 12), "scause {cause}");
        }
    }

    /// Cause 19 alone is the hardware's; the privilege it came from decides who pays.
    #[test]
    fn cause_19_is_hardware() {
        use azos_arch_api::ras::{Action, BadAddr};
        for cause in 0..32usize {
            assert_eq!(frame(cause, 0).hw_error().is_some(), cause == 19, "scause {cause}");
        }
        assert_eq!(frame(19, 0).hw_error().map(|e| (e.action(), e.addr)), Some((Action::EndTask, BadAddr::Unknown)));
        assert_eq!(frame(19, 1 << 8).hw_error().map(|e| e.action()), Some(Action::Halt));
        let mut s_mode = frame(19, 1 << 8);
        s_mode.stval = 0x9000;
        assert_eq!(s_mode.hw_error().map(|e| e.addr), Some(BadAddr::Kernel(0x9000)));
    }

    #[test]
    fn user_fault_note_has_cause() {
        for (cause, note) in [
            (0, FaultKind::Alignment), (4, FaultKind::Alignment), (6, FaultKind::Alignment),
            (1, FaultKind::Access), (5, FaultKind::Access), (7, FaultKind::Access),
            (3, FaultKind::Debug),
            (2, FaultKind::Instruction), (10, FaultKind::Instruction),
        ] {
            assert_eq!(frame(cause, 0).user_kill_status(), Some(note), "scause {cause}");
        }
    }

    /// Privileged spec 20241101: cause 18 is a software check (`stval` 2 landing pad, 3
    /// shadow stack), cause 19 a hardware error. Canary `rv-cause-ill-default`.
    #[test]
    fn software_check_and_hardware_error_have_their_own_kinds() {
        for (cause, stval, note) in [
            (18, 2, FaultKind::LandingPad),
            (18, 3, FaultKind::ShadowStack),
            (18, 0, FaultKind::Instruction),
            (18, 7, FaultKind::Instruction),
            (19, 0, FaultKind::HardwareError),
            (19, 0xdead, FaultKind::HardwareError),
        ] {
            let f = TrapFrame { stval, ..frame(cause, 0) };
            assert_eq!(f.user_kill_status(), Some(note), "scause {cause} stval {stval:#x}");
        }
    }
}

// x86_64 paging and shootdown.
mod x86_paging;

// aarch64 per-process PAC keys (`cpu/cfi.rs`): the pure half (key derivation,
// the key table, the SCTLR enable bits) is included flat under the names the
// file expects (`crate::sysregs`), as tests/host/cfi-tests does; the rows are
// in `pac_keys.rs`.
#[cfg(test)]
#[expect(dead_code, reason = "the host fixture compiles the production register interface")]
#[path = "../../../../arch/aarch64/src/sysregs.rs"]
mod sysregs;
#[cfg(test)]
#[expect(dead_code, reason = "the host fixture exercises CFI policy without touching privileged registers")]
#[path = "../../../../arch/aarch64/src/cpu/cfi.rs"]
mod a64_cfi;
#[cfg(test)]
mod pac_keys;
#[cfg(test)]
mod a64_poe;
#[cfg(test)]
mod a64_pie;
#[cfg(test)]
mod mmio_release;
#[cfg(test)]
mod mmio_width;
#[cfg(test)]
mod clock_scale;
// aarch64 I-13: the syndrome the trap entry hands to the control-tick
// rollback (`sysregs::el1_alignment_fault`).
#[cfg(test)]
mod esr_align;
// aarch64: EL0 abort and SError triage (`sysregs::el0_abort`, `serror_verdict`) and the kind a task ends with (`trap.rs`).
#[cfg(test)]
#[path = "../../../../arch/aarch64/src/trap.rs"]
mod a64_trap;
#[cfg(test)]
mod esr_el0;

#[cfg(test)]
#[path = "../../../../arch/aarch64/src/ext/boot_checks.rs"]
mod a64_boot_checks;

// The overflow-stack table every possible CPU must hold (`kstack_slots.rs`).
#[cfg(test)]
#[path = "../../../../arch/api/src/kstack_slots.rs"]
mod kstack_slots;

// Deep idle (SBI HSM hart_suspend): the parameter decode and the depth ladder.
#[cfg(test)]
mod idle_deep;

// System suspend on riscv64 (SBI SUSP) and x86_64 (ACPI S3 refused without AML).
#[cfg(test)]
mod suspend;
// CPU power: saved context, resume entry, offline ladder (`cpu_power.rs`).
#[cfg(test)]
mod cpu_power;

// The contiguous-run encoders (arm64 contiguous hint, RISC-V Svnapot).
#[cfg(test)]
mod pgsz;

// Which PLIC context is each CPU's supervisor one: the interrupt path's one
// load, and the only place the VisionFive 2's layout (an S7 monitor core with
// no S-mode context ahead of the U74s) is exercised before a board runs.
#[cfg_attr(not(test), expect(dead_code, reason = "only the test build exercises the PLIC context map"))]
#[path = "../../../../arch/riscv/src/irq/plic_map.rs"]
mod plic_map;

#[cfg(test)]
mod plic_map_tests {
    use super::plic_map::{ContextMap, NO_CONTEXT, UNRESOLVED};

    #[test]
    fn without_a_map_every_hart_takes_the_qemu_virt_context() {
        let m: ContextMap<8, 4> = ContextMap::new();
        for cpu in 0..4u32 {
            assert_eq!(m.cached(cpu), UNRESOLVED);
            assert_eq!(m.resolve(cpu, Some(cpu as usize)), Some(2 * cpu as usize + 1));
            assert_eq!(m.cached(cpu), 2 * cpu + 2, "cpu {cpu}: the context plus one is cached");
        }
    }

    #[test]
    fn the_vf2_map_gives_the_u74_harts_even_contexts() {
        let m: ContextMap<8, 4> = ContextMap::new();
        m.configure(&[(1, 2), (2, 4), (3, 6), (4, 8)]);
        // Logical CPUs 0..3 run on harts 1..4; hart 0 (the S7) is no CPU.
        for cpu in 0..4u32 {
            assert_eq!(m.resolve(cpu, Some(cpu as usize + 1)), Some(2 * (cpu as usize + 1)), "cpu {cpu}");
        }
        assert_eq!(m.resolve(0, Some(0)), None, "the S7 has no S-mode context");
        assert_eq!(m.cached(0), NO_CONTEXT);
    }

    #[test]
    fn an_unknown_hart_is_not_cached_and_configure_forgets_the_cache() {
        let m: ContextMap<8, 2> = ContextMap::new();
        assert_eq!(m.resolve(0, None), None);
        assert_eq!(m.cached(0), UNRESOLVED, "no hart id yet: asked again later");
        assert_eq!(m.resolve(0, Some(3)), Some(7));
        m.configure(&[(3, 1)]);
        assert_eq!(m.cached(0), UNRESOLVED);
        assert_eq!(m.resolve(0, Some(3)), Some(1));
        assert_eq!(m.cached(5), NO_CONTEXT, "a CPU past the cache has none");
    }

    #[test]
    fn a_hart_id_past_16_bits_keeps_its_context() {
        let m: ContextMap<4, 1> = ContextMap::new();
        m.configure(&[(0x1_0003, 9), (3, 5)]);
        assert_eq!(m.resolve(0, Some(0x1_0003)), Some(9));
        assert_eq!(m.resolve(0, Some(3)), Some(5));
    }
}

// Shootdown: which harts a revoke must interrupt. A wrong mask is
// silent in the direction that matters — a hart left out keeps a stale
// translation and nothing faults — so the selection rule is pinned here.
#[expect(dead_code, reason = "the host tests exercise shootdown selection without issuing fences")]
#[path = "../../../../arch/riscv/src/tlb.rs"]
mod tlb;

#[expect(dead_code, reason = "the host has no interrupt file: the tests use the mailbox and the identity rule")]
#[path = "../../../../arch/riscv/src/ext/ipi.rs"]
mod ipi;

#[cfg(test)]
mod ipi_mailbox {
    use super::ipi::{identity, take_wake, Remote, Request};
    use azos_percpu::{AtomicCpuSet, CpuSet};

    type Wide = CpuSet<3, 192>;

    fn set(ids: &[usize]) -> Wide {
        let mut m = Wide::EMPTY;
        for &c in ids {
            m.set(c);
        }
        m
    }

    /// Each target reads what was posted and is owed until it has done it; a CPU the request does not name does nothing.
    #[test]
    fn fence_done_before_answer() {
        let (pending, req) = (AtomicCpuSet::<3, 192>::new(), Request::new());
        for r in [
            Remote::Space { root: 0x8123_4000, va: 0x7000, len: usize::MAX, asid: 0xffff },
            Remote::Space { root: 0x8123_4000, va: 0, len: 0x3000, asid: 0 },
            Remote::KernelPage(usize::MAX & !0xfff),
            Remote::Fetch,
        ] {
            req.post(&pending, &set(&[1, 130]), r);
            assert!(!req.serve(&pending, 64, |_| panic!("not named")));
            for cpu in [130, 1] {
                assert!(req.serve(&pending, cpu, |got| {
                    assert_eq!(got, r);
                    assert!(pending.test(cpu), "answered before the fence");
                }));
                assert!(!pending.test(cpu));
                assert!(!req.serve(&pending, cpu, |_| panic!("answered once")));
            }
            assert!(pending.is_empty());
        }
    }

    /// The identity alone is no wake: a device that reaches the file raises it with nothing in the mailbox.
    #[test]
    fn empty_mailbox_wakes_nobody() {
        let wake = AtomicCpuSet::<3, 192>::new();
        assert!(!take_wake(&wake, 5));
        wake.set(5);
        assert!(!take_wake(&wake, 6));
        assert!(take_wake(&wake, 5));
        assert!(!take_wake(&wake, 5), "one wake, once");
    }

    /// QEMU virt: 96 sources, 255 identities: 97 is the IPI's. Files the sources fill have none to give.
    #[test]
    fn identity_follows_the_sources() {
        assert_eq!([identity(97, 256), identity(255, 256), identity(256, 256)], [97, 255, 0]);
    }
}

/// The shootdown's scan bound: one past the highest hart ever noted, never
/// lowered, blind to ids it cannot index. Canary: `--features
/// tlb-bound-canary` (the armed scan covers nobody) fails the mask assertion;
/// the bound itself, which the IPIs read, stays whole.
#[cfg(test)]
mod tlb_bound {
    use super::tlb::{canary_scan_nobody, hart_bound, note_hart_online, remote_mask, scan_bound, TLB_MAX_HARTS};
    use azos_percpu::CpuMask;

    #[test]
    fn the_bound_covers_every_noted_hart_and_the_mask_needs_it() {
        // The highest hart the table has, whatever its length (Kconfig `NR_CPUS`).
        let top = TLB_MAX_HARTS - 1;
        assert!(note_hart_online(top));
        assert!(hart_bound() > top, "hart {top} noted, bound {}", hart_bound());
        assert!(note_hart_online(0));
        assert!(hart_bound() > top, "a lower id lowered the bound to {}", hart_bound());
        assert!(!note_hart_online(TLB_MAX_HARTS), "a hart outside the table must be refused");
        assert!(hart_bound() <= TLB_MAX_HARTS, "an out-of-range id raised the bound past the table");
        // The top hart running root R is found under the bound, and missed
        // under a bound that leaves it out -- the failure the bound must never
        // cause. Nobody is excluded as self (`usize::MAX`).
        let root = 0x8123_4000usize;
        let published = |h: usize| if h == top { (8usize << 60) | (root >> 12) } else { 0 };
        canary_scan_nobody(true);
        let (armed, bound) = (scan_bound(), hart_bound());
        canary_scan_nobody(false);
        assert!(bound > top, "the armed canary lowered the bound the IPIs read to {bound}");
        assert_eq!(scan_bound(), bound, "a disarmed scan covers the bound");
        let found: CpuMask = remote_mask(published, armed, usize::MAX, root);
        assert_eq!(found.iter().collect::<Vec<_>>(), [top]);
        let cut: CpuMask = remote_mask(published, top, usize::MAX, root);
        assert!(cut.is_empty());
    }
}

#[cfg(test)]
mod tlb_mask {
    use super::tlb::{publish, remote_mask, AZOS_HART_SATP, TLB_MAX_HARTS};
    use core::sync::atomic::Ordering;

    const MODE_SV39: usize = 8 << 60;
    fn satp(root: usize, asid: usize) -> usize { MODE_SV39 | (asid << 44) | (root >> 12) }

    /// The table is `TLB_MAX_HARTS` (Kconfig `NR_CPUS`) long, whatever the
    /// build says (64 on a QEMU image, 4 on a small board, 1 on a micro one).
    /// A scenario names harts by id and an id the table does not have is a
    /// hart that does not exist: the hart is absent from the table (published
    /// value 0) and from the expected mask, never an index past the end.
    fn table(spec: &[usize]) -> impl Fn(usize) -> usize + '_ {
        move |h| if h < TLB_MAX_HARTS { spec.get(h).copied().unwrap_or(0) } else { panic!("hart {h} read past the table") }
    }
    /// The low harts of a scan, as bits, so a scenario reads as a binary literal.
    fn bits(m: azos_percpu::CpuMask) -> usize {
        m.iter().fold(0, |a, h| a | 1 << h)
    }
    /// The bits of `mask` that name a hart the table has.
    fn real(mask: usize) -> usize {
        if TLB_MAX_HARTS == usize::BITS as usize { mask } else { mask & ((1usize << TLB_MAX_HARTS) - 1) }
    }
    /// Serialises the tests that write the process-global `AZOS_HART_SATP`.
    static SATP_TABLE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn only_harts_running_the_root_are_selected_and_never_self() {
        let root = 0x8123_4000;
        let other = 0x8765_4000;
        let pubd = [satp(root, 0), satp(other, 0), satp(root, 0), 0, satp(root, 0)];
        // From hart 0: harts 2 and 4 hold it; hart 0 is self, hart 1 runs another root.
        assert_eq!(bits(remote_mask(table(&pubd), 8, 0, root)), real(0b1_0100));
        // From hart 1 (not running it): harts 0, 2 and 4.
        assert_eq!(bits(remote_mask(table(&pubd), 8, 1, root)), real(0b1_0101));
    }

    /// ASID-scoped shootdown (Kconfig `TLB_ASID_SCOPED`): only a hart whose
    /// live ASID is the space's recorded one gets the scoped form; a hart
    /// still on an older generation's ASID (running across a rollover) gets
    /// the all-ASID form. Canary: put every on-root hart in `scoped` and the
    /// mixed-generation assert fails.
    #[test]
    fn a_hart_on_an_older_asid_gets_the_all_asid_form() {
        use super::tlb::scoped_split;
        let root = 0x8123_4000;
        // Hart 1 and 3 run the space under its ASID 5; hart 2 still runs it
        // under 9 (the previous generation); hart 4 runs another space.
        let pubd = [satp(root, 5), satp(root, 5), satp(root, 9), satp(root, 5), satp(0x8765_4000, 5)];
        let split = |asid| {
            let (scoped, full) = scoped_split(table(&pubd), 8, 0, root, asid);
            (bits(scoped), bits(full))
        };
        assert_eq!(split(5), (real(0b1010), real(0b0100)));
        // No record (0): everything all-ASID, same harts.
        assert_eq!(split(0), (0, real(0b1110)));
        // A record no hart runs under: all-ASID.
        assert_eq!(split(7), (0, real(0b1110)));
    }

    /// A refused remote fence is retried once as the broad form and a second
    /// refusal is surfaced, never dropped. Canary: make `settle_remote_fence`
    /// answer `Ok(())` for any `first` and the refused-twice assert fails.
    #[test]
    fn a_refused_remote_fence_is_retried_then_surfaced() {
        use super::tlb::settle_remote_fence;
        let mut ran = false;
        assert_eq!(settle_remote_fence(0, || { ran = true; -1 }), Ok(()));
        assert!(!ran, "no retry after success");
        assert_eq!(settle_remote_fence(-3, || 0), Ok(()));
        assert_eq!(settle_remote_fence(-3, || -2), Err(-2));
    }

    #[test]
    fn a_single_hart_address_space_needs_no_ipi() {
        // Today's shape: the caller runs the address space, nobody else does.
        let root = 0x8020_0000;
        let pubd = [satp(root, 0), satp(0x8030_0000, 0)];
        assert_eq!(bits(remote_mask(table(&pubd), 8, 0, root)), 0);
    }

    #[test]
    fn mode_and_asid_bits_do_not_hide_a_hart() {
        let root = 0x9000_0000;
        let pubd = [0, satp(root, 7), satp(root, 0xffff)];
        assert_eq!(bits(remote_mask(table(&pubd), 8, 0, root)), real(0b110));
    }

    #[test]
    fn unpublished_slots_and_a_zero_root_select_nothing() {
        assert_eq!(bits(remote_mask(table(&[]), 8, 0, 0x8000_0000)), 0);
        // Root 0 must never match the zero ("never published") slots.
        assert_eq!(bits(remote_mask(table(&[]), 8, 3, 0)), 0);
    }

    #[test]
    fn hart_count_is_clamped_to_the_table() {
        // The table is `TLB_MAX_HARTS` (Kconfig `NR_CPUS`) long; a hart count
        // past it must stop at its end, never index past it.
        let root = 0x8123_4000;
        let pubd = [satp(root, 0); TLB_MAX_HARTS];
        let m: azos_percpu::CpuMask = remote_mask(|h| pubd[h], TLB_MAX_HARTS + 8, 0, root);
        assert_eq!(m.weight(), TLB_MAX_HARTS - 1);
        assert!(!m.test(0), "self is never selected");
    }

    /// The page-table free check (`holders`) is the shootdown's selection
    /// with nobody excluded: the hart that asks is the one most likely to
    /// still be on the table (an exit that frees before it leaves), so it
    /// must count. Canary: pass the caller's own id as `self_hart` in
    /// `holders` and the first assertion fails.
    #[test]
    fn a_free_counts_the_hart_that_asks() {
        use super::tlb::{holders, note_hart_online};
        let _table = SATP_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        let root = 0x8abc_d000;
        // The last hart of the table, whatever its length.
        let last = TLB_MAX_HARTS - 1;
        assert!(note_hart_online(last));
        publish(last, satp(root, 3));
        assert!(holders(root).test(last), "a hart publishing the root is a holder");
        publish(last, satp(0x8abc_e000, 0));
        assert!(!holders(root).test(last), "a hart that moved off it is not");
        publish(last, 0);
        // The same rule through the pure selection: excluding nobody includes
        // the would-be self.
        let pubd = [satp(root, 0)];
        assert_eq!(bits(remote_mask(table(&pubd), 8, usize::MAX, root)), 1);
        assert_eq!(bits(remote_mask(table(&pubd), 8, 0, root)), 0);
    }

    #[test]
    fn publish_stores_the_value_and_ignores_out_of_range_harts() {
        let _table = SATP_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        let last = TLB_MAX_HARTS - 1;
        publish(last, 0x1234);
        assert_eq!(AZOS_HART_SATP[last].load(Ordering::SeqCst), 0x1234);
        publish(TLB_MAX_HARTS, 0x5678); // must not panic or write anywhere
        publish(last, 0);
    }
}

// The aarch64 side's ID-register decoding, for the same reason: it is pure
// arithmetic whose mistakes are silent. A field shift off by four reads a
// NEIGHBOURING feature's bits and reports that one instead — a kernel that
// believes it has MTE when the CPU said BTI is a kernel that has disabled its
// own memory tagging and does not know. The `#[cfg(target_arch)]` guards inside
// keep the register reads out of a host build; `detect()` answers `NONE` here,
// which is itself asserted.
#[expect(dead_code, reason = "the host tests exercise feature decoding without probing system registers")]
#[path = "../../../../arch/aarch64/src/cpu/features.rs"]
mod aarch64_features;

// The root each PE publishes for the page-table free check: the mask over
// the published words.
#[expect(dead_code, reason = "the host tests exercise flush selection without issuing TLBI")]
#[path = "../../../../arch/aarch64/src/tlb.rs"]
mod aarch64_tlb;

// The PMUv3 counters' probe verdict and off-target state (the register images
// and the decode are in arch-api: tests/host/arch-api-tests).
// The cross-ISA helpers it re-exports are the kernel's (`azos_arch::pmu`), not
// this crate's.
#[expect(dead_code, unused_imports, reason = "the host fixture uses PMU decoders without configuring hardware counters")]
#[path = "../../../../arch/aarch64/src/pmu.rs"]
mod aarch64_pmu;

// The WFET deadline and the probe's verdict (FEAT_WFxT).
#[cfg_attr(not(test), expect(dead_code, reason = "only the test build exercises the WFET helpers"))]
#[path = "../../../../arch/aarch64/src/ext/wfxt.rs"]
mod aarch64_wfxt;

// The TLB shootdown's range decomposition (FEAT_TLBIRANGE): the steps must
// cover the run exactly, the operand fields must sit in their own bits.
// Canary: `--features a64-tlbi-canary` makes NUM one too large.
#[cfg_attr(not(test), expect(dead_code, reason = "only the test build exercises the TLBI range helpers"))]
#[path = "../../../../arch/aarch64/src/ext/tlbi_range.rs"]
mod aarch64_tlbi_range;

// The aarch64 switch context's callee-saved words: eleven integers, no FP.
// Canary: `--features switch-fp-words-canary`.
#[cfg_attr(
    all(not(test), feature = "switch-fp-words-canary"),
    expect(dead_code, reason = "the canary defers the switch frame size check to the test")
)]
#[path = "../../../../arch/aarch64/src/ext/callee_saved.rs"]
mod aarch64_callee_saved;

#[cfg(test)]
mod switch_ctx {
    use super::aarch64_callee_saved::{CalleeSaved, CALLEE_SAVED_BYTES};

    #[test]
    fn the_switch_context_keeps_no_fp_words() {
        assert_eq!(core::mem::size_of::<CalleeSaved>(), CALLEE_SAVED_BYTES);
        assert_eq!(core::mem::align_of::<CalleeSaved>(), 8);
    }
}

// The x86_64 CPUID decoding, for the same reason: a bit index off by one
// reports the neighbouring extension, and a vector extension read without
// its XCR0 state is one the OS can never enable. `read_cpuid()` answers all
// zeros off bare metal, which is itself asserted. Canary: `--features
// x86-cpuid-canary`.
// The speculation-mitigation decision (`ext/mitigations.rs`) reads
// `cpu/features.rs`'s vendor/family/model, and `cpu` names `trap`'s
// descriptors, all by `crate::` path: the three x86_64 trees are included at
// this root under the crate's own module names (the CPU-model matrix of the
// q35 gate rows is asserted in `ext::mitigations`).
#[expect(dead_code, reason = "the host fixture exercises CPU policy without entering privileged code")]
#[path = "../../../../arch/x86_64/src/cpu/mod.rs"]
mod cpu;
#[cfg(test)]
mod msr_list;
#[expect(dead_code, reason = "the CPU fixture keeps its trap dependencies without installing handlers")]
#[path = "../../../../arch/x86_64/src/trap/mod.rs"]
mod trap;
/// The x86_64 singleton type, which `trap::iomap` implements `IoPorts` for
/// (`arch/x86_64/src/api_impl.rs` is not included here).
struct X86_64;
#[expect(dead_code, reason = "the host fixture exercises extension selection without enabling CPU features")]
#[path = "../../../../arch/x86_64/src/ext/mod.rs"]
mod ext;

// riscv64 H extension primitives (hypervisor plan step H1): G-stage tables,
// CSR lists, frame layout, exit decode.
mod hv_rv;
// aarch64 EL2 (hypervisor step H1): stage-2 encoders, vGIC list registers, vtimer, HVC dispatch.
mod hv_arm;
// x86_64 deep idle: the mwait ladder per CPU model, its gates and the model's idle list.
#[cfg(test)]
mod idle_x86;
// x86_64 PC power probe: whether the CPU may be asked for a level request (HWP, CPPC)
// and RAPL's energy counter (no #GP fixup exists).
#[cfg(test)]
mod pstate_x86;

// INVLPGB operand/plan/selection and the Svinval encodings (the pure parts of
// the x86_64 and riscv64 shootdown paths).
mod tlb_hw;

// The x86_64 IPI shootdown against a lock waiter with interrupts masked: the
// lock's wait loop answers it (`SpinWait::wait_service`).
mod shootdown_wait;

mod tlb_wide;

// VMSAv8-64 PTE attribute encode/decode is the aarch64-side twin
// of `mmu` above — pure bit arithmetic, no `cfg(target_arch)` gate anywhere
// in the file, and exactly the kind of mistake that is silent: the ret2usr
// fix landed here (`attr_bits` now sets PXN unconditionally whenever
// `perms.user`) needed a matching fix to `perms_from_attr_bits`'s decode
// side (UXN, not PXN, now carries "software asked for exec" once `user` is
// true) — getting THAT wrong would silently strip `exec` off every user
// page on a COW/permission-widening round trip, passing every existing
// check because nothing else in the tree decodes a PTE and compares it
// against the `PagePerms` that built it. See `mod aarch64_mmu` below.
#[expect(dead_code, reason = "the tests exercise descriptor encoding without installing page tables")]
#[path = "../../../../arch/aarch64/src/mmu/mod.rs"]
mod aarch64_mmu;

/// The monitor's check of a kernel-half word (pure, shared by source).
#[cfg(test)]
#[expect(dead_code, reason = "the host tests exercise descriptor classification without running the monitor")]
#[path = "../../../../crates/core/hyp-mon/src/arch/ptcheck.rs"]
mod monitor_ptcheck;

/// The words the aarch64 code builds are the words the monitor accepts into the
/// kernel half's tables (VIRT_SPLIT): a leaf the page-table code can produce has
/// AF and no DBM, so the walker never needs a stage-2 write to a read-only
/// table, and only a writable-and-executable kernel leaf is refused, and a member of a contiguous run (the kernel half has none).
#[cfg(test)]
mod aarch64_monitor_words {
    use super::aarch64_mmu::{break_cow, make_contig_leaf, make_leaf, share_cow, CONT_PAGES, CONT_SIZE, LEVELS, PAGE_SIZE};
    use azos_arch_api::{MemType, PagePerms};

    use super::monitor_ptcheck as ptcheck;

    fn all_perms() -> Vec<PagePerms> {
        let mut v = Vec::new();
        for bits in 0..64u32 {
            for mem in [MemType::WB, MemType::WC, MemType::NC, MemType::Device] {
                let (write, exec, user) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
                v.push(PagePerms { read: true, write, exec, user, mem, accessed: bits & 8 != 0, dirty: bits & 16 != 0, guarded: bits & 32 != 0 });
            }
        }
        v
    }

    /// What the monitor says of `word` written at `level`.
    fn verdict(word: u64, level: usize) -> Option<&'static str> {
        let w = ptcheck::classify(word, level, PAGE_SIZE.trailing_zeros()).expect("a built leaf is well formed");
        ptcheck::word_error(w, word)
    }

    #[test]
    fn every_leaf_the_page_table_code_builds_is_accepted_but_a_writable_executable_kernel_one() {
        for level in 0..LEVELS {
            let pa = 1usize << 33;
            for p in all_perms() {
                let word = make_leaf(pa, p, level).unwrap();
                let wx_kernel = p.write && p.exec && !p.user;
                assert_eq!(verdict(word, level), wx_kernel.then_some("leaf writable and executable"), "{p:?} at level {level}");
                if p.write && !p.user {
                    // The software-dirty write a fork's break takes keeps AF.
                    assert_eq!(verdict(break_cow(share_cow(word)), level).is_none(), !wx_kernel);
                }
            }
        }
    }

    #[test]
    fn a_contiguous_run_member_is_refused() {
        let p = PagePerms { read: true, write: true, exec: false, user: false, mem: MemType::WB, accessed: true, dirty: false, guarded: false };
        if CONT_PAGES > 1 {
            for k in 0..CONT_PAGES {
                assert_eq!(verdict(make_contig_leaf(CONT_SIZE * 4, k, p).unwrap(), 0), Some("leaf with the contiguous hint"));
            }
        }
    }
}

/// The bootstrap identity map on a board whose RAM is not QEMU `virt`'s: the
/// Device gigabyte follows the DRAM base, and the DRAM window's tail past the
/// end of RAM (a Raspberry Pi 3's peripherals) is what turns Device.
#[cfg(test)]
mod aarch64_boot_window {
    use super::aarch64_mmu::{
        boot_device_block, boot_device_window, boot_alias_extension_tables, boot_window_holes, BootBlock, Granule, GRANULE_16K, GRANULE_16K_WIDE, GRANULE_4K,
        GRANULE_4K_WIDE, GRANULE_64K,
    };

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    /// Canary: with the old fixed choice (`0`, whatever the RAM base) a Pi's
    /// device gigabyte is its own RAM gigabyte.
    #[test]
    fn the_device_gigabyte_is_never_the_ram_one() {
        assert_eq!(boot_device_window(GIB), 0, "QEMU virt: RAM at 1 GiB, devices below it");
        assert_eq!(boot_device_window(2 * GIB), 0);
        assert_eq!(boot_device_window(0), GIB, "Raspberry Pi 3: RAM at 0, its local intc at 1 GiB");
        for base in [0, GIB, 2 * GIB, 8 * GIB] {
            let dev = boot_device_window(base);
            assert!(dev + GIB <= base || dev >= base + GIB, "base {base:#x}: device window {dev:#x} overlaps RAM");
        }
    }

    /// `(first, count)` of the blocks that are not RAM, checked to be one run.
    fn holes(g: Granule, base: u64, ram: &[(u64, u64)]) -> (usize, usize) {
        let v: Vec<_> = boot_window_holes(g, base, |s, e| ram.iter().any(|r| r.0 < e && s < r.1)).collect();
        assert!(v.windows(2).all(|w| w[1].0 == w[0].0 + 1), "{v:?}");
        (v.first().map_or(0, |h| h.0), v.len())
    }

    #[test]
    fn the_tail_past_ram_is_whole_blocks_above_the_end() {
        // QEMU raspi3b: /memory = 0..0x3C00_0000, 2 MiB blocks at 4 KiB.
        assert_eq!(holes(GRANULE_4K, 0, &[(0, 0x3C00_0000)]), (480, 32));
        // QEMU virt, 128 MiB at 1 GiB: block indices are within the gigabyte's L2.
        assert_eq!(holes(GRANULE_4K, GIB, &[(GIB, GIB + 128 * MIB)]), (64, 448));
        // A block that holds the end of RAM stays RAM.
        assert_eq!(holes(GRANULE_4K, 0, &[(0, 0x3C00_0001)]), (481, 31));
        // RAM fills the window: nothing.
        assert_eq!(holes(GRANULE_4K, 0, &[(0, GIB)]).1, 0);
        // Never the first block (the image's, under the level-3 table).
        assert_eq!(holes(GRANULE_4K, 0, &[(0, 4096)]), (1, 511));
        // 16 KiB: 32 MiB blocks, in root slot 0 with the device gigabyte.
        assert_eq!(holes(GRANULE_16K, 0, &[(0, 0x3C00_0000)]), (30, 2));
        // 64 KiB: a 512 MiB block holds the end of RAM, nothing is left over.
        assert_eq!(holes(GRANULE_64K, 0, &[(0, 0x3C00_0000)]).1, 0);
    }

    #[test]
    fn hole_between_banks_leaves_window() {
        // Raspberry Pi 5: 4 MiB between the banks, at the top of the first gigabyte.
        assert_eq!(holes(GRANULE_4K, 0, &[(0, 0x3FC0_0000), (GIB, 8 * GIB)]), (510, 2));
        // RAM on both sides of it.
        assert_eq!(holes(GRANULE_4K, 0, &[(0, 256 * MIB), (512 * MIB, GIB)]), (128, 128));
        let at: Vec<_> = boot_window_holes(GRANULE_4K, GIB, |s, _| s != GIB + 4 * MIB).collect();
        assert_eq!(at, [(2, GIB + 4 * MIB)], "index and address name the same block");
    }

    /// A Raspberry Pi 5's debug PL011 (`uart10`, the CPU's 0x10_7d00_1000 per
    /// the BCM2712 tree's `soc` ranges) is in neither of the bootstrap map's
    /// gigabytes: it takes a block of its own. Canary: a function that
    /// answers `Covered` for it leaves the console unmapped (no first byte).
    #[test]
    fn a_console_far_above_ram_gets_its_own_block() {
        const PI5_UART10: u64 = 0x10_7d00_1000;
        // 4 KiB: root slot 65 (1 GiB each) is free, a 2 MiB block in a table.
        assert_eq!(boot_device_block(GRANULE_4K, 0, PI5_UART10),
            BootBlock::Own { root: 65, index: 488, block: 0x10_7d00_0000 });
        // 16 KiB: root slot 1 (64..128 GiB) has no block form, so a table too.
        assert_eq!(boot_device_block(GRANULE_16K, 0, PI5_UART10),
            BootBlock::Own { root: 1, index: 62, block: 0x10_7c00_0000 });
        // 64 KiB: root slot 0 spans 4 TiB, the DRAM window's own table holds it.
        assert_eq!(boot_device_block(GRANULE_64K, 0, PI5_UART10),
            BootBlock::Shared { index: 131, block: 0x10_6000_0000 });
    }

    #[test]
    fn a_device_the_two_gigabytes_hold_needs_nothing() {
        // QEMU virt: the PL011 at 0x0900_0000 is in the device gigabyte at 0.
        assert_eq!(boot_device_block(GRANULE_4K, GIB, 0x0900_0000), BootBlock::Covered);
        // Raspberry Pi 3: the mini UART at 0x3f21_5040 is in the DRAM window's
        // tail, the local controller at 1 GiB in the device gigabyte.
        assert_eq!(boot_device_block(GRANULE_4K, 0, 0x3f21_5040), BootBlock::Covered);
        assert_eq!(boot_device_block(GRANULE_4K, 0, 0x4000_0000), BootBlock::Covered);
        // Past the 39-bit input range no identity map reaches.
        assert_eq!(boot_device_block(GRANULE_4K, 0, 1 << 39), BootBlock::OutOfRange);
        assert_eq!(boot_device_block(GRANULE_16K, 0, 1 << 39), BootBlock::OutOfRange);
        assert!(matches!(boot_device_block(GRANULE_64K, 0, 1 << 39), BootBlock::Shared { .. }));
    }

    /// The input range picks the levels and the split of an address over them (Arm ARM D8.2: 9, 11 and 13 bits a level).
    #[test]
    fn wide_range_adds_a_level() {
        for (g, levels, root, tsz) in [
            (GRANULE_4K, 3, 512, 25), (GRANULE_16K, 3, 8, 25), (GRANULE_64K, 3, 64, 16),
            (GRANULE_4K_WIDE, 4, 512, 16), (GRANULE_16K_WIDE, 3, 2048, 17),
        ] {
            assert_eq!((g.levels(), g.root_entries(), g.tsz()), (levels, root, tsz), "{g:?}");
            let top = (1usize << g.va_bits) - g.page_size();
            assert_eq!(g.vpn(top, levels - 1), root - 1, "{g:?}: the last page is under the last root entry");
            assert_eq!(g.vpn(top | g.kernel_va_offset() as usize, levels - 1), root - 1, "{g:?}: and so is its upper alias");
            assert_eq!(g.kernel_va_offset(), (!0u64) << g.va_bits, "{g:?}");
        }
        // RAM and the image window of a four-level build lie under two root entries.
        let g = GRANULE_4K_WIDE;
        assert_eq!((g.vpn(0x4008_0000, 3), g.vpn(1 << 47, 3)), (0, 256));
        assert_eq!((Granule::for_page_shift(12, false), Granule::for_page_shift(12, true)), (GRANULE_4K, g));
        assert_eq!(Granule::for_page_shift(16, true), Granule::for_page_shift(16, false));
    }

    /// The boot tables are three levels in every build. Mutation: take the whole input range for their reach, and RAM past
    /// 512 GiB overwrites the entries of the first gigabytes.
    // covers: CONFIG_A64_VA_39 test
    // covers: CONFIG_A64_VA_48 test
    #[test]
    fn boot_tables_stop_three_levels() {
        const TIB: u64 = 1 << 40;
        assert_eq!([GRANULE_4K, GRANULE_4K_WIDE, GRANULE_16K, GRANULE_16K_WIDE, GRANULE_64K].map(|g| g.boot_reach().trailing_zeros()),
            [39, 39, 39, 47, 48]);
        assert_eq!(boot_alias_extension_tables(GRANULE_4K_WIDE, GIB, GIB, 4 * TIB), 510, "root entries 2 to 511 of the third level");
        assert_eq!(boot_alias_extension_tables(GRANULE_4K_WIDE, GIB, GIB, 9 * GIB), boot_alias_extension_tables(GRANULE_4K, GIB, GIB, 9 * GIB));
        assert_eq!(boot_device_block(GRANULE_4K_WIDE, 0, TIB), BootBlock::OutOfRange);
        assert!(matches!(boot_device_block(GRANULE_16K_WIDE, 0, TIB), BootBlock::Own { .. }));
    }
}

#[cfg(test)]
mod sv39 {
    use super::mmu::*;

    /// Sv39 splits a 39-bit VA into three 9-bit page-table indices and a
    /// 12-bit offset. The test address gives each field a **distinct** value,
    /// so a copy-paste shift error cannot pass by coincidence — which is
    /// exactly what a test using 0 or an all-ones address would allow.
    #[test]
    fn vpn_fields_are_the_bits_the_spec_names() {
        //   VPN[2]=0x123 (bits 38:30), VPN[1]=0x0AB (29:21),
        //   VPN[0]=0x1C4 (20:12), offset=0xDEF (11:0)
        let va = (0x123usize << 30) | (0x0AB << 21) | (0x1C4 << 12) | 0xDEF;
        assert_eq!(vpn2(va), 0x123, "VPN[2] is bits 38:30");
        assert_eq!(vpn1(va), 0x0AB, "VPN[1] is bits 29:21");
        assert_eq!(vpn0(va), 0x1C4, "VPN[0] is bits 20:12");
    }

    /// Each field is 9 bits and must not bleed into its neighbours. Bits above
    /// 38 belong to the sign extension, not to VPN[2]: an unmasked shift would
    /// return them and index past a 512-entry table.
    #[test]
    fn vpn_fields_mask_to_nine_bits() {
        let all = usize::MAX;
        assert_eq!(vpn2(all), 0x1FF);
        assert_eq!(vpn1(all), 0x1FF);
        assert_eq!(vpn0(all), 0x1FF);
        assert!(vpn2(all) < PT_ENTRIES, "VPN[2] must index a 512-entry table");
    }

    /// `satp` for Sv39: MODE=8 in bits [63:60], ASID in [59:44], PPN in
    /// [43:0]. Wrong placement does not fail loudly — the MMU either stays off
    /// (MODE=0) or walks from the wrong root, and both look like "the kernel
    /// hangs early".
    #[test]
    fn satp_places_mode_asid_and_ppn_where_the_spec_says() {
        let root = 0x8020_1000usize;      // page-aligned physical root
        let satp = make_satp(root, 0xBEEF);
        assert_eq!(satp >> 60, 8, "MODE must be 8 (Sv39)");
        assert_eq!((satp >> 44) & 0xFFFF, 0xBEEF, "ASID is bits 59:44");
        assert_eq!(satp & 0xFFF_FFFF_FFFF, root >> 12, "PPN is the root >> 12");
        // ASID 0 is the common case and must not disturb the other fields.
        let s0 = make_satp(root, 0);
        assert_eq!(s0 >> 60, 8);
        assert_eq!((s0 >> 44) & 0xFFFF, 0);
    }

    /// Page rounding, including the two cases that are always wrong when this
    /// is written from memory: an already-aligned address must not be pushed
    /// to the next page, and 0 must stay 0.
    #[test]
    fn page_rounding_is_idempotent_on_aligned_addresses() {
        assert_eq!(page_align_up(0), 0);
        assert_eq!(page_align_up(0x1000), 0x1000, "aligned must not advance");
        assert_eq!(page_align_up(0x1001), 0x2000);
        assert_eq!(page_align_up(0xFFF), 0x1000);
        assert_eq!(page_align_down(0x1FFF), 0x1000);
        assert_eq!(page_align_down(0x1000), 0x1000);
        assert!(is_page_aligned(0x2000));
        assert!(!is_page_aligned(0x2001));
    }
}

/// Svpbmt: the PBMT field is outside the PPN, and is emitted only after the
/// boot selected the extension.
#[cfg(test)]
mod svpbmt {
    use super::mmu::*;

    /// Svpbmt state is one process-wide atomic: one test body, in order.
    #[test]
    fn pbmt_is_inert_until_selected_and_never_leaks_into_the_address() {
        assert!(!svpbmt_on());
        assert_eq!(pbmt_bits(true, false), 0, "off: plain PTE");
        assert_eq!(pbmt_bits(false, true), 0, "off: plain PTE");
        assert!(!svpbmt_select(true, false), "the DT lacks it");
        assert!(!svpbmt_select(false, true), "Kconfig says never");
        assert_eq!(pbmt_bits(true, false), 0);
        assert!(svpbmt_select(true, true));
        assert_eq!(pbmt_bits(true, false), 1 << 61, "NC = 01");
        assert_eq!(pbmt_bits(false, true), 1 << 62, "IO = 10");
        assert_eq!(pbmt_bits(false, false), 0, "WB = the PMA's type");
        // The field sits above the PPN: the address survives it.
        let f = PteFlags::VALID | PteFlags::READ | PteFlags::WRITE | PteFlags::PBMT_NC;
        let p = Pte::new(0x8765_4000, f);
        assert_eq!(p.phys_addr(), 0x8765_4000);
        assert!(p.flags().contains(PteFlags::PBMT_NC) && !p.flags().contains(PteFlags::PBMT_IO));
        // A COW share-style rebuild keeps the type.
        let q = Pte::new(p.phys_addr(), p.flags() - PteFlags::WRITE);
        assert!(q.flags().contains(PteFlags::PBMT_NC));
        svpbmt_select(false, false);
    }
}

/// Svadu (Kconfig `RV_SVADU`): the A bit page aging clears is PTE bit 6, and
/// the switch is on only when the policy and the device tree both say so.
#[cfg(test)]
mod svadu {
    use super::mmu::*;

    /// One process-wide atomic: one test body, in order.
    #[test]
    fn hardware_a_is_off_until_selected_and_a_is_bit_6() {
        assert_eq!(PteFlags::ACCESSED.bits(), 1 << 6);
        assert!(!svadu_on());
        let never = || -> isize { panic!("the firmware was asked with nothing to ask") };
        const OK: isize = 0;
        const NOT_SUPPORTED: isize = -2;
        const DENIED: isize = -4;
        // The four cases of the `svade` binding.
        assert!(!svadu_select(true, false, false, never), "neither: software serves both");
        assert!(!svadu_select(true, false, true, never), "svade alone");
        assert!(svadu_select(true, true, false, never), "svadu alone is on from reset");
        assert!(svadu_on());
        assert!(svadu_hart_init(never), "each hart has it from reset");
        assert!(!svadu_select(false, true, true, never), "Kconfig says never");
        for refused in [NOT_SUPPORTED, DENIED] {
            assert!(!svadu_select(true, true, true, || refused), "both, and the firmware refuses");
            assert!(!svadu_on());
            assert!(svadu_hart_init(never), "no later hart turns it on alone");
        }
        assert!(svadu_select(true, true, true, || OK));
        let mut asked = 0;
        assert!(svadu_hart_init(|| { asked += 1; OK }));
        assert_eq!(asked, 1, "the setting is per hart: a secondary asks for its own");
        assert!(svadu_on());
        assert!(!svadu_hart_init(|| DENIED));
        assert!(!svadu_on(), "one hart without it moves every hart to software");
        svadu_select(false, false, false, never);
    }
}

// x86_64 sources that name kernel-only modules compile only for `target_os = "none"`.
#[cfg(test)]
mod x86_host_gate;

#[cfg(test)]
mod gic_lpi;

// The per-ISA partition and time-protection paths (`arch/*/src/ext/qos.rs`).
#[cfg(test)]
mod qos_tests;

#[cfg(test)]
#[path = "../../../../arch/riscv/src/ext/commit.rs"]
mod commit;

#[cfg(test)]
mod commit_tests {
    use super::commit::word;

    /// The two bits the boot refuses a hart on: what it selected and this hart does not run.
    #[test]
    fn hart_without_extension_loses_bit() {
        let boot = word(&[(true, || true), (false, || panic!("not selected, not probed")), (true, || true)]);
        assert_eq!(boot, 0b101);
        let hart = word(&[(true, || true), (false, || panic!("not selected, not probed")), (true, || false)]);
        assert_eq!(boot & !hart, 0b100, "the third extension is missing here");
    }
}

// Ssqosid (Kconfig `RV_SSQOSID`): the real `srmcfg` module, pulled in by path
// (its asm is riscv64-only and compiles out here).
#[expect(dead_code, reason = "the host tests exercise QoS encoding without writing CSRs")]
#[path = "../../../../arch/riscv/src/ext/ssqosid.rs"]
mod ssqosid;

/// Ssqosid: the field widths come from a write-ones read-back, the word is
/// RCID = MCID = partition, a partition that does not fit RCID is refused
/// (never masked), and nothing runs under `n` or without the device tree's
/// token.
#[cfg(test)]
mod ssqosid_tests {
    use super::ssqosid::*;
    use std::cell::Cell;

    #[test]
    fn the_csr_and_the_field_widths() {
        assert_eq!(SRMCFG, 0x181);
        // Full 12-bit fields: the QEMU-style answer.
        assert_eq!(widths_from_readback(0x0FFF_0FFF), (0xFFF, 0xFFF));
        // A narrower RCID (6 bits) and MCID (4 bits).
        assert_eq!(widths_from_readback(0x000F_003F), (0x3F, 0xF));
        // Nothing sticks: only RCID/MCID 0 exist.
        assert_eq!(widths_from_readback(0), (0, 0));
        // Bits outside the fields (15:12, 31:28) are not widths.
        assert_eq!(widths_from_readback(0xF000_F000), (0, 0));
        // A field that is not one run from bit 0 is not trusted.
        assert_eq!(widths_from_readback(0x0005_0005), (0, 0));
    }

    #[test]
    fn the_word_is_rcid_and_mcid_both_the_partition() {
        assert_eq!(word(0, 0xFFF, 0xFFF), Some(0));
        assert_eq!(word(7, 0xFFF, 0xFFF), Some(0x0007_0007));
        assert_eq!(word(0xFFF, 0xFFF, 0xFFF), Some(0x0FFF_0FFF));
        // Above RCID: refused, not masked to partition 0x001 (0x1001 & 0xFFF).
        assert_eq!(word(0x1001, 0xFFF, 0xFFF), None);
        assert_eq!(word(65535, 0xFFF, 0xFFF), None);
        assert_eq!(word(8, 7, 7), None, "one past the narrower RCID");
        // Fits RCID, not MCID: isolation kept, monitoring under MCID 0.
        assert_eq!(word(9, 0xF, 3), Some(9));
        assert_eq!(word(3, 0xF, 3), Some(0x0003_0003));
    }

    /// One process-wide pair of atomics: one test body, in order.
    #[test]
    fn selection_probes_only_when_policy_and_device_tree_allow() {
        let ran = Cell::new(0);
        let probe = |v: Option<usize>| { ran.set(ran.get() + 1); v };
        // n, or no `ssqosid` in cpu@0: the CSR is never touched.
        assert!(!select(false, true, || probe(Some(0x0FFF_0FFF))));
        assert!(!select(true, false, || probe(Some(0x0FFF_0FFF))));
        assert_eq!(ran.get(), 0, "no probe run");
        assert!(!available() && max_partition() == 0);
        assert!(!set_tag(0) && !set_tag(1), "not in use: nothing to write");
        // The access traps: absent.
        assert!(!select(true, true, || probe(None)));
        assert_eq!(ran.get(), 1);
        assert!(!available());
        // It answers: in use, up to the implemented RCID.
        assert!(select(true, true, || probe(Some(0x000F_003F))));
        assert!(available());
        assert_eq!(max_partition(), 0x3F);
        assert!(set_tag(0x3F), "fits");
        assert!(!set_tag(0x40), "one past RCID: refused");
        // A hart that stuck nothing is not partitionable.
        assert!(!select(true, true, || probe(Some(0))));
        assert!(!available());
        // Back to off for any later test in the process.
        select(false, false, || None);
    }
}

#[cfg(test)]
mod pmp_encoding {
    use super::pmp::*;

    /// TOR entries encode the **exclusive upper bound**, shifted right by 2
    /// because `pmpaddr` addresses 4-byte units. Forgetting the shift makes
    /// every region four times too large — which protects nothing and fails
    /// nowhere.
    #[test]
    fn tor_encodes_the_exclusive_end_over_four() {
        let r = PmpRegion { name: "t", base: 0x8000_0000, size: 0x1000,
                            perm: PmpPerm::RW, mode: PmpMode::Tor, locked: false };
        assert_eq!(r.tor_addr(), (0x8000_0000usize + 0x1000) >> 2);
    }

    /// NAPOT packs the size into the trailing ones of the address:
    /// `(base >> 2) | (size/8 - 1)`. The classic error is `size/4` or
    /// `size/8` without the `-1`, either of which encodes the wrong power of
    /// two — silently, and in the direction of a larger region.
    #[test]
    fn napot_packs_the_size_into_trailing_ones() {
        for shift in 3..20u32 {                 // 8 B .. 512 KiB
            let size = 1usize << shift;
            let base = 0x8000_0000usize;        // aligned to anything in range
            let r = PmpRegion { name: "n", base, size,
                                perm: PmpPerm::RW, mode: PmpMode::Napot, locked: false };
            let a = r.napot_addr();
            assert_eq!(a, (base >> 2) | ((size / 8) - 1), "size {size}");
            // The encoded region must be exactly `size` bytes: the number of
            // trailing ones determines it, so count them and check.
            let ones = (!a).trailing_zeros();
            assert_eq!(1usize << (ones + 3), size,
                       "NAPOT for {size} decodes to a different size");
        }
    }

    /// The regions are TOR, and **TOR takes its lower bound from the previous
    /// entry's `pmpaddr`**. A gap between one region's end and the next one's
    /// base is therefore not an unmapped hole — it is silently absorbed into
    /// the next region, with the next region's permissions. This is the
    /// property that makes the table correct, and nothing else checks it.
    #[test]
    fn tor_regions_are_contiguous_with_no_gaps() {
        let rs = pmp_regions(0x8000_0000, 0x8020_0000, 0x8040_0000, 0x0020_0000);
        let mut overlaps = Vec::new();
        for w in rs.windows(2) {
            let end = w[0].base + w[0].size;
            if w[1].base < end {
                overlaps.push((w[0].name, w[1].name, end - w[1].base));
                continue;
            }
            assert_eq!(w[1].base, end,
                       "gap between {:?} and {:?}: {:#x}..{:#x}",
                       w[0].name, w[1].name, end, w[1].base);
        }
        // The MMIO entry deliberately restarts at a lower base; every other boundary joins exactly.
        assert_eq!(overlaps, [("ML task heap", "MMIO (deny X)", 0x8060_0000)], "the one deliberate overlap");
    }

    /// Every region must be non-empty. A zero-size TOR entry encodes an upper
    /// bound equal to the previous one, which the hardware reads as a region
    /// covering nothing — so the range it was meant to protect falls through
    /// to the next entry.
    #[test]
    fn no_region_is_empty() {
        let rs = pmp_regions(0x8000_0000, 0x8020_0000, 0x8040_0000, 0x0020_0000);
        for r in rs.iter() {
            assert!(r.size > 0, "region {:?} has zero size", r.name);
        }
    }
}

// aarch64: the CNTKCTL_EL1 each PE runs with (`sysregs::init_el0_state`),
// whatever its UNKNOWN reset value held.
#[cfg(test)]
mod a64_el0_state_tests {
    use super::sysregs::*;

    /// **Canary.** The old read-OR-write (`v | EL0VCTEN`): the dirty reset
    /// value keeps EL0's timer access and the test goes red.
    #[test]
    fn el0_reads_the_virtual_counter_and_nothing_else_of_the_timer() {
        let el0 = CNTKCTL_EL0PCTEN | CNTKCTL_EL0VCTEN | CNTKCTL_EL0VTEN | CNTKCTL_EL0PTEN;
        for reset in [0, el0, u64::MAX, CNTKCTL_EL0VTEN | CNTKCTL_EL0PTEN] {
            assert_eq!(cntkctl_el0_access(reset) & el0, CNTKCTL_EL0VCTEN, "reset {reset:#x}");
        }
        // The event stream (bits 7:2: EVNTEN, EVNTDIR, EVNTI) is the
        // kernel's and is left as it is.
        assert_eq!(cntkctl_el0_access(0xfc) & 0xfc, 0xfc);
        assert_eq!(cntkctl_el0_access(0) & 0xfc, 0);
    }

    /// el0-state-audit: the SCTLR_EL1 word both entry paths write. Of what
    /// EL0 may reach, only WFI/WFE without a trap; SCXTNUM_EL0 trapped; the
    /// Armv8.0 RES1 bits set; MMU, caches, alignment checks and big-endian
    /// off; SPAN cleared only where PAN is in use.
    /// **Canary.** The old trampoline word (0x30C5_0838, TSCXT clear) goes red.
    #[test]
    fn the_boot_sctlr_word_gives_el0_nothing_it_could_keep() {
        let w = SCTLR_EL1_BOOT;
        assert_eq!(w & SCTLR_EL1_EL0, SCTLR_EL1_NTWI | SCTLR_EL1_NTWE | SCTLR_EL1_TSCXT | SCTLR_EL1_SPAN, "{w:#x}");
        for res1 in [11, 20, 22, 23, 28, 29] {
            assert_ne!(w & 1 << res1, 0, "RES1 bit {res1} clear in {w:#x}");
        }
        // M, A, C, I, WXN, E0E, EE.
        for off in [0, 1, 2, 12, 19, 24, 25] {
            assert_eq!(w & 1 << off, 0, "bit {off} set in {w:#x}");
        }
        // SA, SA0: the stack-alignment checks.
        assert_eq!(w & 0b11000, 0b11000);
        assert_eq!(sctlr_el1_boot(false), w);
        assert_eq!(sctlr_el1_boot(true), w & !SCTLR_EL1_SPAN);
        assert_eq!(w >> 32, 0, "boot.S builds it from two halves");
    }

    /// el0-state-audit: MDSCR_EL1 closes the debug channel to EL0 and enables
    /// no debug event; AMUSERENR_EL0 is written only where ID_AA64PFR0_EL1
    /// reports the AMU (bits 47:44).
    #[test]
    fn mdscr_closes_the_debug_channel_and_the_amu_probe_reads_its_field() {
        assert_eq!(MDSCR_EL1_BOOT, 1 << 12);
        assert_eq!(MDSCR_EL1_BOOT & (MDSCR_EL1_SS | MDSCR_EL1_KDE | MDSCR_EL1_MDE), 0);
        assert!(!amu_present(0));
        assert!(amu_present(1 << 44), "AMUv1");
        assert!(amu_present(2 << 44), "AMUv1p1");
        assert!(!amu_present(0xF << 40 | 0xF << 48), "the neighbouring fields");
    }
}

// riscv64 `senvcfg` (Kconfig `RV_SENVCFG`): the real module, pulled in by path
// (its asm is riscv64-only and compiles out here).
#[expect(dead_code, reason = "the host tests exercise register masks without writing CSRs")]
#[path = "../../../../arch/riscv/src/ext/senvcfg.rs"]
mod senvcfg;

/// el0-state-audit: U-mode gets no cache-block instruction, no pointer
/// masking and no FIOM; the probe runs only when the policy allows it, and a
/// trapped probe leaves the CSR untouched on every hart.
#[cfg(test)]
mod senvcfg_tests {
    use super::senvcfg::*;
    use std::cell::Cell;

    #[test]
    fn the_csr_and_the_word() {
        assert_eq!(SENVCFG, 0x10A);
        assert_eq!(USER_ENV, 0);
        assert_eq!((CBZE, CBCFE, CBIE_FLUSH, FIOM), (1 << 7, 1 << 6, 1 << 4, 1));
    }

    /// One process-wide flag: one test body, in order.
    #[test]
    fn selection_probes_only_when_the_policy_allows() {
        let ran = Cell::new(0);
        let probe = |v: bool| { ran.set(ran.get() + 1); v };
        assert!(!select(false, || probe(true)));
        assert_eq!(ran.get(), 0, "n: no probe run");
        assert!(!available() && read().is_none());
        assert!(!select(true, || probe(false)));
        assert_eq!(ran.get(), 1);
        assert!(!available(), "the read trapped: absent");
        assert!(select(true, || probe(true)));
        assert!(available());
        select(false, || false);
    }
}

// x86_64: which FS base a context switch writes, and which values a task may
// be given (`wrmsr` of a non-canonical one is a #GP in the kernel): `cpu`'s
// pure functions, included above.


/// el0-state-audit: IA32_TSC_AUX holds the logical CPU's number.
#[cfg(test)]
mod x86_64_tsc_aux_tests {
    use super::cpu::{tsc_aux_value, IA32_TSC_AUX};

    #[test]
    fn tsc_aux_is_the_cpu_number() {
        assert_eq!(IA32_TSC_AUX, 0xC000_0103);
        for cpu in [0, 1, 7, azos_limits::NR_CPUS - 1] {
            assert_eq!(tsc_aux_value(cpu), cpu as u64);
        }
    }
}

#[cfg(test)]
mod x86_64_tls_tests {
    use super::cpu::{fs_base_to_load, is_user_tls_base};

    /// Only a zero base is known to be in the MSR still: ring 3 can zero a
    /// non-zero one with a selector load (tls-hygiene).
    /// **Canary.** The old rule (`None` when `prev == next`): the equal
    /// non-zero case goes red. Always `Some`: the zero case goes red.
    #[test]
    fn a_switch_skips_the_fs_base_write_only_between_zero_bases() {
        assert_eq!(fs_base_to_load(0, 0), None);
        // Two tasks with the same base (two copies of one static image): the
        // first may have zeroed it with `mov %fs, sel`, so it is written.
        assert_eq!(fs_base_to_load(0x7000_1000, 0x7000_1000), Some(0x7000_1000));
        assert_eq!(fs_base_to_load(0, 0x7000_1000), Some(0x7000_1000));
        // Back to a task without a thread pointer: the base is cleared, not
        // left at the previous task's.
        assert_eq!(fs_base_to_load(0x7000_1000, 0), Some(0));
        assert_eq!(fs_base_to_load(0x7000_1000, 0x7000_2000), Some(0x7000_2000));
    }

    /// **Canary.** Accept `1 << 47`: the kernel-half case goes red.
    #[test]
    fn a_thread_pointer_is_a_user_half_address() {
        assert!(is_user_tls_base(0));
        assert!(is_user_tls_base((1 << 47) - 1));
        assert!(!is_user_tls_base(1 << 47));
        assert!(!is_user_tls_base(0xFFFF_8000_0000_0000));
        assert!(!is_user_tls_base(u64::MAX));
    }
}

#[cfg(test)]
#[path = "../../../../arch/riscv/src/cpu/errata.rs"]
mod rv_errata;

/// Mutation: ask for the vendor alone, and every later T-Head core loses its vector unit; drop the table, and a C910 runs vectors.
#[cfg(test)]
#[test]
fn ghostwrite_keeps_vectors_off() {
    use rv_errata::{ghostwrite, vector_allowed, CoreId};
    let id = |vendor, arch, imp| Some(CoreId { vendor, arch, imp });
    assert!(!vector_allowed(id(0x5b7, 0, 0)) && ghostwrite(id(0x5b7, 0, 0)).open().is_none(), "C9xx: closed, by a vector unit that is off");
    for other in [id(0x5b7, 0x8000_0000_0000_0001, 0), id(0x5b7, 0, 1), id(0x489, 0, 0), id(0, 0, 0)] {
        assert!(vector_allowed(other), "{other:?}");
    }
    assert!(!vector_allowed(None) && ghostwrite(None).open().is_some(), "a core without a name is not a safe one");
}
