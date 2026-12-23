// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A tag past the hardware width is refused. The controller writes the plan's sequence.

use std::cell::RefCell;

use azos_arch_api::qos::{Plan, Regs};

// `rv_qos` reads the tag width from its sibling `super::ssqosid`.
use crate::ssqosid;

struct Model {
    writes: RefCell<Vec<(usize, u64)>>,
    read: Box<dyn Fn(usize, usize) -> u64>,
    reads: RefCell<usize>,
}

impl Model {
    fn new(read: impl Fn(usize, usize) -> u64 + 'static) -> Self {
        Self { writes: RefCell::new(Vec::new()), read: Box::new(read), reads: RefCell::new(0) }
    }
}

impl Regs for Model {
    fn read32(&self, off: usize) -> u32 {
        self.read64(off) as u32
    }
    fn write32(&self, off: usize, v: u32) {
        self.writes.borrow_mut().push((off, v as u64));
    }
    fn read64(&self, off: usize) -> u64 {
        let n = *self.reads.borrow();
        *self.reads.borrow_mut() += 1;
        (self.read)(off, n)
    }
    fn write64(&self, off: usize, v: u64) {
        self.writes.borrow_mut().push((off, v));
    }
}

mod x86 {
    use super::*;
    use crate::ext::qos::*;

    fn leaves() -> RdtLeaves {
        RdtLeaves {
            l7_ebx: 1 << 15,
            l10_ebx: 1 << 1 | 1 << 3,
            l10_1_eax: 10,
            l10_1_edx: 15,
            l10_3_eax: 89,
            l10_3_ecx: 1 << 2,
            l10_3_edx: 7,
        }
    }

    #[test]
    fn rdt_decode_reads_cpuid_leaves() {
        assert_eq!(decode(&leaves()), Rdt { cbm_len: 11, cos_max: 15, mba_max_delay: 90, mba_cos_max: 7 });
        assert_eq!(decode(&RdtLeaves { l7_ebx: 0, ..leaves() }), Rdt::NONE, "no PQE");
        assert_eq!(decode(&RdtLeaves { l10_ebx: 1 << 3, ..leaves() }), Rdt::NONE, "no L3 CAT");
        let nonlinear = decode(&RdtLeaves { l10_3_ecx: 0, ..leaves() });
        assert_eq!((nonlinear.mba_max_delay, nonlinear.cbm_len), (0, 11));
        assert_eq!(pqr_word(5), 5 << 32);
        assert_eq!((MSR_IA32_PQR_ASSOC, MSR_IA32_L3_QOS_MASK_0, MSR_IA32_MBA_THRTL_0), (0xC8F, 0xC90, 0xD50));
        assert_eq!((MSR_IA32_PRED_CMD, MSR_IA32_FLUSH_CMD), (0x49, 0x10B));
    }

    #[test]
    fn mba_delay_rounds_to_step() {
        assert_eq!(mba_delay(55, 90), Some(50));
        assert_eq!(mba_delay(60, 90), Some(40));
        assert_eq!(mba_delay(5, 90), Some(90), "never past the highest delay");
        assert_eq!(mba_delay(0, 90), None);
        assert_eq!(mba_delay(100, 90), None);
        assert_eq!(mba_delay(50, 0), None);
    }

    #[test]
    fn flush_caps_follow_cpuid_bits() {
        use azos_arch_api::qos::mech::{BRANCH, L1D};
        assert_eq!(flush_caps(1 << 26, 0, true, true), BRANCH, "Intel SPEC_CTRL");
        assert_eq!(flush_caps(0, 1 << 12, true, true), BRANCH, "AMD IBPB");
        assert_eq!(flush_caps(1 << 28, 0, true, true), L1D);
        assert_eq!(flush_caps(1 << 26 | 1 << 28, 0, false, true), L1D, "X86_IBPB n");
        assert_eq!(flush_caps(1 << 26 | 1 << 28, 0, true, false), BRANCH, "X86_L1D_FLUSH n");
        assert_eq!(flush_caps(0, 0, true, true), 0);
    }

    #[test]
    fn ibpb_then_return_stack_fill() {
        use crate::cpu::features::{CpuIdent, Vendor};
        use crate::ext::mitigations::Probe;
        use azos_arch_api::qos::mech::{BRANCH, L1D};
        const FILL: u32 = u32::MAX;
        let ops = |run: u8, p: Probe| {
            let log = RefCell::new(Vec::new());
            flush_ops(run, p.ibpb_leaves_returns(), |m, _| log.borrow_mut().push(m), || log.borrow_mut().push(FILL));
            log.into_inner()
        };
        let cpu = |vendor, family, model| Probe { ident: CpuIdent { vendor, family, model, stepping: 0 }, ..Probe::default() };
        let zen2 = cpu(Vendor::Amd, 0x17, 0x31);
        assert_eq!(flush_caps(0, 1 << 12, true, true), BRANCH, "Zen 2 enumerates IBPB");
        assert_eq!(ops(BRANCH, zen2), [MSR_IA32_PRED_CMD, FILL]);
        assert_eq!(ops(BRANCH, Probe { ibpb_ret: true, ..zen2 }), [MSR_IA32_PRED_CMD]);
        assert_eq!(ops(BRANCH, cpu(Vendor::Intel, 6, 0x5E)), [MSR_IA32_PRED_CMD]);
        assert_eq!(ops(BRANCH | L1D, zen2), [MSR_IA32_PRED_CMD, FILL, MSR_IA32_FLUSH_CMD]);
        assert_eq!(ops(L1D, zen2), [MSR_IA32_FLUSH_CMD], "no IBPB, nothing to refill");
        assert!(ops(0, zen2).is_empty());
    }

    #[test]
    fn flush_docs_cover_both_queries() {
        let source = include_str!("../../../../arch/x86_64/src/ext/qos.rs");
        assert!(source.contains("Pass `true` for both flags to report hardware support"));
        assert!(source.contains("`X86_IBPB` and `X86_L1D_FLUSH` allowances to select the enabled mechanisms"));
    }

    #[test]
    fn rdt_docs_allow_boot_detection() {
        let source = include_str!("../../../../arch/x86_64/src/ext/qos.rs");
        let config = include_str!("../../../../config/arch/Kconfig.isa-x86_64");
        assert!(source.contains("Pass `None` when `X86_RDT` disables use of the detected capabilities"));
        assert!(config.contains("n: read CPUID at boot but leave RDT unused"));
    }

    #[test]
    fn rdt_masks_follow_the_plan() {
        let p = Plan::new();
        let mut w = Vec::new();
        plan_writes(&p, 11, 15, (90, 7), |m, v| w.push((m, v)));
        assert!(w.is_empty(), "an empty plan leaves the reset masks");
        p.publish([2, 5]);
        plan_writes(&p, 11, 15, (90, 7), |m, v| w.push((m, v)));
        assert_eq!(w, [(0xC90, 0b111), (0xC92, 0b111_000), (0xC95, 0b111_1100_0000)]);
        w.clear();
        plan_writes(&p, 11, 3, (90, 7), |m, v| w.push((m, v)));
        assert_eq!(w, [(0xC90, 0b111), (0xC92, 0b111_000)], "CLOS 5 has no MSR on a CPU with 3: no write");
    }

    #[test]
    fn rdt_tag_refuses_past_max() {
        select(Some(decode(&RdtLeaves { l10_1_edx: 3, ..leaves() })), 0);
        assert_eq!(controller().tag_max, 3);
        assert!(set_tag(0, 3));
        assert!(!set_tag(0, 4), "CLOS 4 does not exist: a wrmsr would fault");
        select(None, 0);
        assert!(!set_tag(0, 1), "X86_RDT n tags nothing");
        assert_eq!(controller(), azos_arch_api::qos::Controller::NONE);
    }
}

#[expect(dead_code, reason = "the host tests exercise MPAM policy without programming hardware")]
#[path = "../../../../arch/aarch64/src/ext/qos.rs"]
mod a64_qos;

mod a64 {
    use super::*;
    use super::a64_qos::*;

    const QOS_SOURCE: &str = include_str!("../../../../arch/aarch64/src/ext/qos.rs");

    #[test]
    fn qos_docs_name_disable_settings() {
        for (setting, function) in [
            ("`CONFIG_A64_MPAM_NEVER`", "pub fn dt_spec("),
            ("`CONFIG_A64_SPECRES_NEVER`", "pub fn select("),
        ] {
            let (before_function, _) = QOS_SOURCE.split_once(function).unwrap();
            let (_, docs) = before_function.rsplit_once("\n\n").unwrap();
            assert!(
                docs.contains(setting),
                "AArch64 QoS Rustdoc for {function} must name {setting}"
            );
        }
    }

    #[test]
    fn specres_docs_report_rctx_execution() {
        let (before_flush, _) = QOS_SOURCE.split_once("pub fn flush(").unwrap();
        let (_, docs) = before_flush.rsplit_once("\n\n").unwrap();
        assert!(docs.contains("`BRANCH` means the RCTX sequence ran through its barriers"));
        assert!(docs.contains("Predictor state can remain"));
        assert!(!docs.contains("Drop predictions"));
    }

    #[test]
    fn mpam_id_fields() {
        assert!(mpam_present(1 << 40, 0) && mpam_present(0, 1 << 16), "v1.x, and v0.1 in MPAM_frac");
        assert!(!mpam_present(0xF << 36, 0xF << 12));
        assert_eq!((specres(1 << 40), specres(2 << 40), specres(0)), (1, 2, 0));
        assert_eq!(partid_max(0x00FF_0000_0000_003F), 0x3F);
        assert_eq!(tag_word(5), 0x0005_0005);
        assert_eq!(rctx_operand(0), 1 << 16 | 1 << 26, "every ASID, EL0, non-secure");
        assert_eq!(rctx_operand(1), 1 << 16 | 1 << 24 | 1 << 26);
    }

    #[test]
    fn msc_program_selects_then_writes() {
        let m = msc_decode(1 << 25 | 1 << 26 | 31, 40, 1 << 11);
        assert_eq!(m, Msc { partid_max: 31, cpbm_wd: 40, mbw_max: true });
        assert_eq!(msc_decode(31, 40, 0).cpbm_wd, 0, "no HAS_CPOR_PART");
        let r = Model::new(|_, _| 0);
        msc_configure(&r, m, 2, 0xFFFF_0000_00FF, 50);
        assert_eq!(*r.writes.borrow(), [(0x100, 2), (0x1000, 0xFF), (0x1004, 0xFF), (0x208, 0x8000)], "bits 40-47 are RES0");
        assert_eq!(cpbm_end(m), 0x1008);
        let r = Model::new(|_, _| 0);
        msc_configure(&r, m, 0, 1, 50);
        assert_eq!(*r.writes.borrow(), [(0x100, 0), (0x1000, 1), (0x1004, 0)], "the default partition is not capped");
    }

    /// `select` writes the module's statics; the tests that call it take turns.
    static SELECT: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn mpam_trapped_probe_is_absent() {
        let _g = SELECT.lock().unwrap_or_else(|e| e.into_inner());
        let mut ran = false;
        select(false, true, || { ran = true; Some(0x3F) }, true, 1, 0, || false);
        assert!(!ran, "A64_MPAM n touches nothing");
        select(true, true, || None, true, 1, 0, || false);
        assert_eq!(max_partition(), 0, "a trapped probe is no MPAM");
        select(true, true, || Some(0x3F), false, 2, 0, || false);
        assert_eq!(max_partition(), 0x3F);
        assert_eq!(caps(), 0, "A64_SPECRES n");
        assert_eq!(controller().alloc_max, 0, "no MSC: a tag with nothing behind it");
        assert!(set_tag(0x3F) && !set_tag(0x40));
        select(false, false, || None, true, 1, 0, || false);
        assert_eq!(caps(), azos_arch_api::qos::mech::BRANCH);
    }

    #[test]
    fn mechanism_follows_csv2_then_specres() {
        assert_eq!([0, 1, 2, 3, 0xF].map(|v| csv2(v << 56 | 0xF << 52 | 0xF << 60)), [0, 1, 2, 3, 0xF]);
        for (csv2, scxt, specres, want) in [
            (2, true, true, Branch::Context),
            (3, true, false, Branch::Context),
            (2, false, true, Branch::Rctx),
            (1, true, true, Branch::Rctx),
            (1, true, false, Branch::None),
            (0, false, false, Branch::None),
        ] {
            assert_eq!(branch(csv2, scxt, specres), want, "csv2 {csv2} scxt {scxt} specres {specres}");
        }
        assert_eq!((Branch::None.label(), Branch::Context.label(), Branch::Rctx.label()), ("none", "scxtnum", "rctx"));
        assert_eq!((context_word(0), context_word(7), context_word(u32::MAX)), (1 << 32, 7, u32::MAX as u64));
    }

    #[test]
    fn scxt_probe_needs_csv2_2() {
        let _g = SELECT.lock().unwrap_or_else(|e| e.into_inner());
        let mut asked = 0;
        assert_eq!(select(false, false, || None, true, 1, 1, || { asked += 1; true }), Branch::Rctx);
        assert_eq!(asked, 0, "CSV2 1 has no SCXTNUM_EL0 to touch");
        assert_eq!(select(false, false, || None, false, 0, 2, || { asked += 1; false }), Branch::None, "a trapped probe");
        assert_eq!(select(false, false, || None, false, 0, 2, || { asked += 1; true }), Branch::Context);
        assert_eq!(asked, 2);
    }

    #[test]
    fn barrier_writes_domain_context() {
        use azos_arch_api::qos::mech::BRANCH;
        let _g = SELECT.lock().unwrap_or_else(|e| e.into_inner());
        select(false, false, || None, true, 1, 2, || true);
        SCXT_WRITTEN.store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(flush_into(0, 9), 0);
        assert_eq!(SCXT_WRITTEN.load(std::sync::atomic::Ordering::Relaxed), 0, "no barrier asked, no write");
        assert_eq!(flush_into(BRANCH, 9), BRANCH);
        assert_eq!(SCXT_WRITTEN.load(std::sync::atomic::Ordering::Relaxed), 9);
        assert_eq!(flush_into(BRANCH, 0), BRANCH);
        assert_eq!(SCXT_WRITTEN.load(std::sync::atomic::Ordering::Relaxed), 1 << 32, "a task with no Domain");
        assert_eq!(flush(BRANCH), BRANCH, "time protection keeps the RCTX flush");
        select(false, false, || None, true, 1, 2, || false);
        SCXT_WRITTEN.store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(flush_into(BRANCH, 9), BRANCH, "RCTX where the context number is unusable");
        assert_eq!(SCXT_WRITTEN.load(std::sync::atomic::Ordering::Relaxed), 0);
        select(false, false, || None, false, 0, 1, || true);
        assert_eq!(flush_into(BRANCH, 9), 0, "neither: the record says Deny");
    }

    /// With EnSCXT clear, EL1's `SCXTNUM_EL0` reads as 0 or traps to EL2. RES0 below CSV2 2, so it is gated on the field.
    #[test]
    fn el2_drop_grants_scxtnum() {
        let src = include_str!("../../../../arch/aarch64/src/mmu/boot.rs");
        let drop = &src[src.find("_azos_drop_to_el1:").unwrap()..];
        let drop = &drop[..drop.find("msr     HCR_EL2, x10").expect("the HCR_EL2 write")];
        let lines: Vec<&str> = drop.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")).collect();
        let at = |s: &str| lines.iter().position(|l| *l == s).unwrap_or_else(|| panic!("no `{s}`"));
        let read = at("mrs     x11, ID_AA64PFR0_EL1");
        let field = at("ubfx    x11, x11, #56, #4");
        let gate = at("cmp     x11, #2");
        let skip = at("b.lo    1f");
        let set = at("orr     x10, x10, #(1 << 53)");
        assert!(read < field && field < gate && gate < skip && skip < set && set + 1 == at("1:"));
        // Check the final HCR value too: a MOVK for ATA replaced bits 63:48, clearing EnSCXT.
        assert_eq!(&lines[set + 2..], &[".if {mte}", "orr     x10, x10, #(1 << 56)", ".endif"]);
    }
}

#[expect(dead_code, reason = "the host tests exercise CBQRI policy without programming hardware")]
#[path = "../../../../arch/riscv/src/ext/qos.rs"]
mod rv_qos;

mod rv {
    use super::*;
    use super::rv_qos::*;

    #[test]
    fn cbqri_alloc_word_layout() {
        assert_eq!(alloc_word(OP_CONFIG_LIMIT, AT_CODE, 0xABC), 1 | 1 << 5 | 0xABC << 8);
        assert_eq!(ncblks(0x0010_0010), 0x1000);
        assert_eq!((CC_CAPABILITIES, CC_ALLOC_CTL, CC_BLOCK_MASK), (0, 0x18, 0x20));
    }

    #[test]
    fn cbqri_window_holds_all_masks() {
        assert_eq!((window_end(1), window_end(64), window_end(65), window_end(96)), (0x28, 0x28, 0x30, 0x30));
        assert_eq!(window_end(u16::MAX), 0x20 + 8 * 1024);
        let mut win = [0u64; 6];
        let read = |win: &[u64; 6], size| rv_qos::dt_read(win.as_ptr() as usize, size, Some(4));
        win[0] = 96 << 8;
        assert_eq!((read(&win, 0x30), read(&win, 0x2F), read(&win, 0x10)), (Some((96, 3)), None, None));
        win[0] = 0;
        assert_eq!(read(&win, 0x30), None, "no blocks");
    }

    #[test]
    fn cbqri_failed_request_refuses() {
        let done = |status: u64| move |_: usize, n: usize| if n % 2 == 0 { 1 << 39 } else { status << 32 };
        let r = Model::new(done(1));
        assert!(configure(&r, 96, 3, 0xF0));
        assert_eq!(*r.writes.borrow(), [
            (0x20, 0xF0), (0x28, 0), (0x18, 1 | 3 << 8),
            (0x20, 0xF0), (0x28, 0), (0x18, 1 | 1 << 5 | 3 << 8),
        ]);
        assert!(!configure(&Model::new(done(2)), 16, 3, 0xF0), "a data request that failed");
        let code_refused = |_: usize, n: usize| match n { 0 => 1 << 39, 1 => 1 << 32, _ => 2 << 32 };
        assert!(configure(&Model::new(code_refused), 16, 3, 0xF0), "no code/data split is not an error");
        assert_eq!(caps(), 0, "RISC-V architects no flush");
    }
}
