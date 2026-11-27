// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One counter model for every ISA. A count belongs to the CPU that reads it. 0 means there is no counter. Cycles stop in `wfi`/`hlt` and are not time.
//! The sampling counter is its own counter, so arming it does not move a `wcet` or lockdep figure.

use core::fmt;


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    None,
    /// `rdtsc` at the TSC rate, not the core clock. Never an instruction count.
    Timebase,
    /// riscv64 Zicntr `cycle`/`instret`.
    Isa,
    Pmu,
}

impl Source {
    pub const fn name(self) -> &'static str {
        match self {
            Source::None => "none",
            Source::Timebase => "tsc",
            Source::Isa => "isa",
            Source::Pmu => "pmu",
        }
    }
}

/// Constant after boot. User-access flags are set per CPU, the same on every CPU.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PmuCaps {
    pub cycles: Source,
    pub instructions: Source,
    /// 64 when there is no counter.
    pub cycle_bits: u8,
    pub instr_bits: u8,
    pub events: u8,
    pub event_bits: u8,
    /// Ring 3 may read it (Kconfig `PMU_USER`). The vDSO hwcap bit follows it.
    pub user_cycles: bool,
    pub user_instructions: bool,
    /// Bits. 0: [`Pmu::sample_arm`] refuses.
    pub sample_bits: u8,
}

impl PmuCaps {
    pub const NONE: PmuCaps = PmuCaps {
        cycles: Source::None,
        instructions: Source::None,
        cycle_bits: 64,
        instr_bits: 64,
        events: 0,
        event_bits: 64,
        user_cycles: false,
        user_instructions: false,
        sample_bits: 0,
    };

    /// Core cycles. Not the TSC, and not nothing.
    pub const fn core_cycles(&self) -> bool {
        matches!(self.cycles, Source::Isa | Source::Pmu)
    }
}

impl fmt::Display for PmuCaps {
    fn fmt(&self, w: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(w, "cycles={}", self.cycles.name())?;
        if self.cycles != Source::None {
            write!(w, "/{}", self.cycle_bits)?;
        }
        write!(w, " instret={}", self.instructions.name())?;
        if self.instructions != Source::None {
            write!(w, "/{}", self.instr_bits)?;
        }
        write!(w, " events={}", self.events)?;
        if self.events != 0 {
            write!(w, "/{}", self.event_bits)?;
        }
        write!(w, " user=")?;
        match (self.user_cycles, self.user_instructions) {
            (true, true) => write!(w, "cycles,instret")?,
            (true, false) => write!(w, "cycles")?,
            (false, true) => write!(w, "instret")?,
            (false, false) => write!(w, "none")?,
        }
        match self.sample_bits {
            0 => write!(w, " sample=none"),
            b => write!(w, " sample={}", b),
        }
    }
}

pub trait Pmu: Send + Sync {
    fn caps(&self) -> PmuCaps;

    fn cycles(&self) -> u64;

    fn instructions(&self) -> u64;

    /// `None` when there is no programmable counter. `sel`: x86 low word of `IA32_PERFEVTSEL` / AMD `PerfEvtSel` (event \[7:0\], umask \[15:8\], AMD event \[35:32\]); aarch64 the event number; riscv64 type \[19:16\], code \[15:0\].
    /// A different event reprograms and restarts from 0. Not atomic: preemption off, one owner.
    fn event(&self, sel: u64) -> Option<u64>;

    /// False, and nothing armed, when `sample_bits` is 0, the interrupt is unwired, or `period` does not fit. Interrupts off. A second arm reloads.
    fn sample_arm(&self, period: u64) -> bool;

    /// Acknowledges either way. `Some(period)` reloads. `None` stops the counter and its interrupt.
    fn sample_ack(&self, rearm: Option<u64>) -> bool;
}

pub const fn mask(bits: u8) -> u64 {
    if bits >= 64 { !0 } else { (1u64 << bits) - 1 }
}

/// Across a wrap. A counter wider than the masked read needs this. A 64-bit one is `wrapping_sub`.
pub const fn delta(bits: u8, start: u64, end: u64) -> u64 {
    end.wrapping_sub(start) & mask(bits)
}

/// False when it stays put or jumps by more than half its range.
pub const fn advanced(bits: u8, start: u64, end: u64) -> bool {
    let d = delta(bits, start, end);
    d != 0 && d <= mask(bits) / 2
}

/// Never 0. `elapsed_us == 0` or `cycles == 0` is 1, so a conversion never divides by 0.
pub const fn rate_per_us(cycles: u64, elapsed_us: u64) -> u64 {
    if elapsed_us == 0 {
        return 1;
    }
    let r = cycles / elapsed_us;
    if r == 0 { 1 } else { r }
}

/// The top bit is the "not yet wrapped" mark, so `period` stays below half the range (at most `2^31 - 1` on a 32-bit counter).
pub const fn sample_period_fits(bits: u8, period: u64) -> bool {
    bits >= 2 && period != 0 && period <= mask(bits) / 2
}

/// `2^bits - period`.
pub const fn sample_init(bits: u8, period: u64) -> u64 {
    mask(bits).wrapping_sub(period).wrapping_add(1) & mask(bits)
}

/// The load sets the top bit. It is clear once the counter has wrapped. AMD before PerfMonV2 has no overflow status register.
pub const fn sample_overflowed(bits: u8, value: u64) -> bool {
    bits == 0 || (value >> (bits - 1)) & 1 == 0
}

pub const X86_MSR_PMC0: u32 = 0xC1;
pub const X86_MSR_PERFEVTSEL0: u32 = 0x186;
/// `IA32_FIXED_CTR0` (INST_RETIRED.ANY); fixed counter `n` is `+ n`.
pub const X86_MSR_FIXED_CTR0: u32 = 0x309;
/// `IA32_FIXED_CTR_CTRL`: four bits per fixed counter.
pub const X86_MSR_FIXED_CTR_CTRL: u32 = 0x38D;
/// `IA32_PERF_GLOBAL_CTRL`: PMC enables in \[n:0\], fixed enables in \[34:32\].
pub const X86_MSR_PERF_GLOBAL_CTRL: u32 = 0x38F;
/// AMD `PerfCntrGlobalCtl` (PerfMonV2).
pub const AMD_MSR_PERF_GLOBAL_CTL: u32 = 0xC000_0301;
/// AMD core counters without PerfCtrExtCore: `PerfEvtSel0`.
pub const AMD_MSR_LEGACY_EVTSEL0: u32 = 0xC001_0000;
/// AMD core counters without PerfCtrExtCore: `PerfCtr0`.
pub const AMD_MSR_LEGACY_CTR0: u32 = 0xC001_0004;
/// AMD `PerfEvtSel0` with PerfCtrExtCore. Counter `n` is `+ 2n`. Its `PerfCtr` is the next MSR (`0xC0010201`).
pub const AMD_MSR_EXT_EVTSEL0: u32 = 0xC001_0200;

/// `rdpmc` index flag: a fixed-function counter (Intel).
pub const X86_RDPMC_FIXED: u32 = 1 << 30;

pub const INTEL_EV_BR_MISS: u64 = 0x00C5;
pub const AMD_EV_BR_MISS: u64 = 0xC3;
/// AMD event select: CpuClkUnhalted (cycles not in halt).
pub const AMD_EV_CYCLES: u64 = 0x76;
pub const AMD_EV_INSTR: u64 = 0xC0;

/// UnHalted Core Cycles (0x3C, umask 0). The sampling counter's event.
pub const INTEL_EV_CYCLES: u64 = 0x003C;

/// Ring 3, ring 0, APIC LVT PMI on overflow, enable.
pub const X86_EVTSEL_USR: u64 = 1 << 16;
pub const X86_EVTSEL_OS: u64 = 1 << 17;
pub const X86_EVTSEL_INT: u64 = 1 << 20;
pub const X86_EVTSEL_EN: u64 = 1 << 22;

/// `IA32_PERF_GLOBAL_STATUS` (version 2+): the overflow bits, PMC n in bit n.
pub const X86_MSR_PERF_GLOBAL_STATUS: u32 = 0x38E;
/// `IA32_PERF_GLOBAL_OVF_CTRL` (version 2+): write 1 to clear a status bit.
pub const X86_MSR_PERF_GLOBAL_OVF_CTRL: u32 = 0x390;
/// AMD `PerfCntrGlobalStatusClr` (PerfMonV2): write 1 to clear an overflow bit.
pub const AMD_MSR_PERF_GLOBAL_STATUS_CLR: u32 = 0xC000_0302;

/// USR, OS and EN set. Control bits already in `sel` are cleared.
pub const fn x86_evtsel(sel: u64) -> u64 {
    // sel: event [7:0], unit mask [15:8], AMD event high bits [35:32].
    let image = sel & (0xFFFF | (0xF << 32));
    image | X86_EVTSEL_USR | X86_EVTSEL_OS | X86_EVTSEL_EN
}

/// [`x86_evtsel`] with `INT`, so overflow raises the LAPIC PMI.
pub const fn x86_sample_evtsel(sel: u64) -> u64 {
    x86_evtsel(sel) | X86_EVTSEL_INT
}

/// Legacy `IA32_PMCn` (no `FW_WRITE`) sign-extends the low 32 bits. Periods up to `2^31` survive it.
pub const fn x86_legacy_write(bits: u8, v: u64) -> u64 {
    (v as u32 as i32 as i64 as u64) & mask(bits)
}

/// Bit n of `fixed` is counter n, both rings. Other fields stay as in `cur`.
pub const fn x86_fixed_ctrl(cur: u64, fixed: u8) -> u64 {
    let mut v = cur;
    let mut n = 0;
    while n < 3 {
        if fixed & (1 << n) != 0 {
            // bit 0 OS, bit 1 USR; AnyThread (2) and PMI (3) stay clear.
            v = (v & !(0xF << (4 * n))) | (0b11 << (4 * n));
        }
        n += 1;
    }
    v
}

/// Fixed counters in `fixed`, then programmable counters in `pmc`.
pub const fn x86_global_ctrl(cur: u64, fixed: u8, pmc: u8) -> u64 {
    cur | ((fixed as u64 & 0x7) << 32) | pmc as u64
}

/// CPUID leaf 0xA: EAX\[7:0\] version (0: none), \[15:8\] gp count, \[23:16\] width. EDX\[4:0\] fixed counters (0 below version 2; 0 is INST_RETIRED.ANY, 1 CPU_CLK_UNHALTED.THREAD, 2 CPU_CLK_UNHALTED.REF_TSC), \[12:5\] width.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IntelPmu {
    pub version: u8,
    pub gp: u8,
    pub gp_bits: u8,
    pub fixed: u8,
    pub fixed_bits: u8,
}

/// `ebx` and `ecx` only mark events and bitmaps this kernel does not need.
pub const fn intel_decode(eax: u32, edx: u32) -> IntelPmu {
    let version = (eax & 0xFF) as u8;
    IntelPmu {
        version,
        gp: ((eax >> 8) & 0xFF) as u8,
        gp_bits: ((eax >> 16) & 0xFF) as u8,
        // Fixed counters exist from version 2.
        fixed: if version >= 2 { (edx & 0x1F) as u8 } else { 0 },
        fixed_bits: if version >= 2 { ((edx >> 5) & 0xFF) as u8 } else { 0 },
    }
}


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AmdPmu {
    /// `rdpmc` indices `0..counters`. 0: none.
    pub counters: u8,
    pub evtsel0: u32,
    pub ctr0: u32,
    /// 2 with PerfCtrExtCore (`evtsel, ctr` pairs), 1 for the legacy four.
    pub stride: u32,
    /// PerfMonV2: `PerfCntrGlobalCtl` gates the counters.
    pub global_ctl: bool,
}

impl AmdPmu {
    pub const NONE: AmdPmu = AmdPmu { counters: 0, evtsel0: 0, ctr0: 0, stride: 1, global_ctl: false };
}

/// Base family \[11:8\], plus extended family \[27:20\] when the base is 0xF.
pub const fn x86_family(eax: u32) -> u32 {
    let base = (eax >> 8) & 0xF;
    if base == 0xF { base + ((eax >> 20) & 0xFF) } else { base }
}

/// Bulldozer, 0x15. This family or later without the bit has no core counters the kernel may name.
pub const AMD_FAMILY_EXT_CORE: u32 = 0x15;

/// `ext_core` is `0x80000001` ECX\[23\]. `v2_*` is `0x80000022` (0 if absent). `hypervisor` is `CPUID.1` ECX\[31\]. Legacy four counters only on bare metal and a family before [`AMD_FAMILY_EXT_CORE`]. QEMU TCG `-cpu EPYC,-hypervisor` (family 0x17, no ExtCore) has none, and its `rdpmc` is #UD.
pub const fn amd_decode(ext_core: bool, v2_eax: u32, v2_ebx: u32, hypervisor: bool, family: u32) -> AmdPmu {
    if ext_core {
        let v2 = v2_eax & 1 != 0;
        let n = if v2 { (v2_ebx & 0xF) as u8 } else { 6 };
        AmdPmu {
            counters: if n == 0 { 6 } else { n },
            evtsel0: AMD_MSR_EXT_EVTSEL0,
            ctr0: AMD_MSR_EXT_EVTSEL0 + 1,
            stride: 2,
            global_ctl: v2,
        }
    } else if !hypervisor && family < AMD_FAMILY_EXT_CORE {
        AmdPmu { counters: 4, evtsel0: AMD_MSR_LEGACY_EVTSEL0, ctr0: AMD_MSR_LEGACY_CTR0, stride: 1, global_ctl: false }
    } else {
        AmdPmu::NONE
    }
}

impl AmdPmu {
    pub const fn evtsel(&self, n: u8) -> u32 {
        self.evtsel0 + self.stride * n as u32
    }

    pub const fn ctr(&self, n: u8) -> u32 {
        self.ctr0 + self.stride * n as u32
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct X86Plan {
    /// `None`: the TSC stands in.
    pub cycle_idx: Option<u32>,
    pub instr_idx: Option<u32>,
    pub event_idx: Option<u32>,
    /// Intel PMC1, AMD 3.
    pub sample_idx: Option<u32>,
    pub cycle_bits: u8,
    pub instr_bits: u8,
    pub event_bits: u8,
    pub sample_bits: u8,
    /// `IA32_FIXED_CTR_CTRL` mask.
    pub fixed_mask: u8,
    pub pmc_mask: u8,
    /// AMD registers. Intel is `None`.
    pub amd: Option<AmdPmu>,
    /// Intel's MSR layout, as opposed to AMD's. Ring 3 reads fixed counters when `fixed_mask` is not 0.
    pub intel: bool,
    /// Intel version 2+ `IA32_PERF_GLOBAL_CTRL`, or AMD PerfMonV2 `PerfCntrGlobalCtl`.
    pub global: bool,
}

impl X86Plan {
    pub const NONE: X86Plan = X86Plan {
        cycle_idx: None,
        instr_idx: None,
        event_idx: None,
        sample_idx: None,
        cycle_bits: 64,
        instr_bits: 64,
        event_bits: 64,
        sample_bits: 0,
        fixed_mask: 0,
        pmc_mask: 0,
        amd: None,
        intel: false,
        global: false,
    };
}

/// Version 2+: fixed 0 instructions, fixed 1 cycles. PMC0 is [`Pmu::event`], PMC1 samples.
pub const fn x86_plan_intel(p: IntelPmu) -> X86Plan {
    let mut plan = X86Plan::NONE;
    if p.version >= 2 && p.fixed >= 1 {
        plan.instr_idx = Some(X86_RDPMC_FIXED);
        plan.instr_bits = p.fixed_bits;
        plan.fixed_mask |= 1;
    }
    if p.version >= 2 && p.fixed >= 2 {
        plan.cycle_idx = Some(X86_RDPMC_FIXED | 1);
        plan.cycle_bits = p.fixed_bits;
        plan.fixed_mask |= 2;
    }
    if p.version >= 1 && p.gp >= 1 {
        plan.event_idx = Some(0);
        plan.event_bits = p.gp_bits;
        plan.pmc_mask = 1;
    }
    if p.version >= 1 && p.gp >= 2 {
        plan.sample_idx = Some(1);
        plan.sample_bits = p.gp_bits;
        plan.pmc_mask |= 2;
    }
    plan.intel = true;
    plan.global = p.version >= 2;
    plan
}

/// Counter 0 cycles (0x76), 1 instructions (0xC0), 2 [`Pmu::event`], 3 samples. 48 bits.
pub const fn x86_plan_amd(a: AmdPmu) -> X86Plan {
    let mut plan = X86Plan::NONE;
    if a.counters >= 2 {
        plan.cycle_idx = Some(0);
        plan.instr_idx = Some(1);
        plan.cycle_bits = 48;
        plan.instr_bits = 48;
        plan.pmc_mask = 0b11;
    }
    if a.counters >= 3 {
        plan.event_idx = Some(2);
        plan.event_bits = 48;
        plan.pmc_mask = 0b111;
    }
    if a.counters >= 4 {
        plan.sample_idx = Some(3);
        plan.sample_bits = 48;
        plan.pmc_mask |= 0b1000;
    }
    plan.amd = Some(a);
    plan.global = a.global_ctl;
    plan
}


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum X86Vendor {
    Intel,
    /// AMD and Hygon (Zen derivative): the same core counters.
    Amd,
    Other,
}

pub const fn x86_vendor(ebx: u32, ecx: u32, edx: u32) -> X86Vendor {
    match (ebx, edx, ecx) {
        // "GenuineIntel"
        (0x756E_6547, 0x4965_6E69, 0x6C65_746E) => X86Vendor::Intel,
        // "AuthenticAMD"
        (0x6874_7541, 0x6974_6E65, 0x444D_4163) => X86Vendor::Amd,
        // "HygonGenuine"
        (0x6F67_7948, 0x6E65_476E, 0x656E_6975) => X86Vendor::Amd,
        _ => X86Vendor::Other,
    }
}

/// No MSR is named before this says the counters exist.
pub fn x86_plan(cpuid: impl Fn(u32, u32) -> (u32, u32, u32, u32)) -> X86Plan {
    let (max, ebx, ecx, edx) = cpuid(0, 0);
    let leaf1 = if max >= 1 { cpuid(1, 0) } else { (0, 0, 0, 0) };
    let hypervisor = leaf1.2 >> 31 & 1 != 0;
    match x86_vendor(ebx, ecx, edx) {
        X86Vendor::Intel if max >= 0xA => {
            let (eax, _, _, edx) = cpuid(0xA, 0);
            x86_plan_intel(intel_decode(eax, edx))
        }
        X86Vendor::Amd => {
            let ext_max = cpuid(0x8000_0000, 0).0;
            let ext_core = ext_max >= 0x8000_0001 && cpuid(0x8000_0001, 0).2 >> 23 & 1 != 0;
            let (v2_eax, v2_ebx, _, _) = if ext_max >= 0x8000_0022 { cpuid(0x8000_0022, 0) } else { (0, 0, 0, 0) };
            x86_plan_amd(amd_decode(ext_core, v2_eax, v2_ebx, hypervisor, x86_family(leaf1.0)))
        }
        _ => X86Plan::NONE,
    }
}

/// Intel fixed n (`X86_RDPMC_FIXED | n`) is `IA32_FIXED_CTR0 + n`. PMC n is `IA32_PMC0 + n`. AMD n is its `PerfCtr`. `rdpmc` is #UD on QEMU TCG, which ignores the MSR writes and reads them as 0, so it runs only on a counter that moved.
pub const fn x86_counter_msr(index: u32, amd: Option<AmdPmu>) -> u32 {
    match amd {
        Some(a) => a.ctr(index as u8),
        None if index & X86_RDPMC_FIXED != 0 => X86_MSR_FIXED_CTR0 + (index & !X86_RDPMC_FIXED),
        None => X86_MSR_PMC0 + index,
    }
}

/// `CR4.PCE`: `rdpmc` from ring 3.
pub const X86_CR4_PCE: u64 = 1 << 8;

/// SBI Performance Monitoring Unit extension id ("PMU").
pub const SBI_EXT_PMU: usize = 0x0050_4D55;

pub const SBI_PMU_NUM_COUNTERS: usize = 0;
pub const SBI_PMU_COUNTER_GET_INFO: usize = 1;
pub const SBI_PMU_COUNTER_CONFIG_MATCHING: usize = 2;
pub const SBI_PMU_COUNTER_START: usize = 3;
pub const SBI_PMU_COUNTER_STOP: usize = 4;

/// `counter_config_matching` flags: clear the counter and start it.
pub const SBI_PMU_CFG_CLEAR_AND_START: usize = (1 << 1) | (1 << 2);

/// SBI hardware general event `code` as an event index (type 0).
pub const fn sbi_hw_event(code: u16) -> u64 {
    code as u64
}

pub const SBI_HW_CPU_CYCLES: u64 = sbi_hw_event(1);
pub const SBI_HW_BRANCH_MISSES: u64 = sbi_hw_event(6);
pub const SBI_HW_CACHE_MISSES: u64 = sbi_hw_event(4);

/// Clear, and do not count in M-mode. Not started: the start loads [`sample_init`].
pub const SBI_PMU_CFG_SAMPLE: usize = (1 << 1) | (1 << 7);
pub const SBI_PMU_START_SET_INIT_VALUE: usize = 1 << 0;
/// `counter_stop` flag: release the counter (its event is forgotten).
pub const SBI_PMU_STOP_RESET: usize = 1 << 0;
/// `sie.LCOFIE` / `sip.LCOFIP` (Sscofpmf). `scause` interrupt code 13.
pub const RV_SIE_LCOFIE: usize = 1 << 13;


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RvCounter {
    /// CSR number (`hpmcounter3` is 0xC03).
    pub csr: u16,
    pub bits: u8,
}

/// `xlen` = 64. Bit 63 set is a firmware counter. Else CSR \[11:0\] and width-1 \[17:12\]. `None` outside `hpmcounter3..=31`.
pub const fn rv_counter_info(value: u64, xlen: u8) -> Option<RvCounter> {
    if (value >> (xlen as u32 - 1)) & 1 != 0 {
        return None;
    }
    let csr = (value & 0xFFF) as u16;
    if csr < 0xC03 || csr > 0xC1F {
        return None;
    }
    Some(RvCounter { csr, bits: (((value >> 12) & 0x3F) + 1) as u8 })
}

/// The programmable hardware counters among the `num` logical SBI counters: bit n of the mask is logical counter n, and the first of them is returned described.
/// Logical indices are the firmware's, so every one is asked and [`rv_counter_info`] decides: cycle, time, instret and firmware counters are left out.
/// `None` when there is none.
pub fn rv_hw_counters(num: usize, mut info: impl FnMut(usize) -> u64) -> Option<(usize, RvCounter)> {
    let mut mask = 0usize;
    let mut first = None;
    let mut idx = 0;
    while idx < num && idx < usize::BITS as usize {
        if let Some(c) = rv_counter_info(info(idx), 64) {
            mask |= 1 << idx;
            first.get_or_insert(c);
        }
        idx += 1;
    }
    first.map(|c| (mask, c))
}

/// `scounteren` for ring 3: TM (the clock) always; CY and IR only as asked.
pub const fn rv_scounteren(user_cycles: bool, user_instructions: bool) -> usize {
    const CY: usize = 1 << 0;
    const TM: usize = 1 << 1;
    const IR: usize = 1 << 2;
    TM | if user_cycles { CY } else { 0 } | if user_instructions { IR } else { 0 }
}

pub const A64_PMCR_E: u64 = 1 << 0;
/// `PMCR_EL0.D`: the cycle counter counts every 64th cycle.
pub const A64_PMCR_D: u64 = 1 << 3;
/// `PMCR_EL0.LP`: event counters overflow at 64 bits (PMUv3p5).
pub const A64_PMCR_LP: u64 = 1 << 7;
pub const A64_PMCNTEN_C: u64 = 1 << 31;
pub const A64_EV_INST_RETIRED: u64 = 0x08;
/// Architected event: cycle (the sampling counter's event).
pub const A64_EV_CPU_CYCLES: u64 = 0x11;
pub const A64_EV_BR_MIS_PRED: u64 = 0x10;
pub const A64_EV_L1D_CACHE_REFILL: u64 = 0x03;
/// CR and ER. EN is never set: it would let EL0 write PMCR_EL0, PMCNTENSET/CLR_EL0, PMOVSCLR_EL0, PMSELR_EL0, PMXEVTYPER_EL0, PMEVTYPERn_EL0 and PMCCFILTR_EL0.
pub const A64_PMUSERENR_CR: u64 = 1 << 2;
pub const A64_PMUSERENR_ER: u64 = 1 << 3;

/// `PMCR_EL0.N`: the number of event counters.
pub const fn a64_pmcr_n(pmcr: u64) -> u8 {
    ((pmcr >> 11) & 0x1F) as u8
}

/// Counters on, cycle counter undivided. `pmuver >= 6` makes event counters 64 bits. Other bits stay as read.
pub const fn a64_pmcr(pmcr: u64, pmuver: u8) -> u64 {
    let v = (pmcr | A64_PMCR_E) & !A64_PMCR_D;
    if pmuver >= 6 { v | A64_PMCR_LP } else { v }
}

/// 64 with `LP`, else 32.
pub const fn a64_event_bits(pmuver: u8) -> u8 {
    if pmuver >= 6 { 64 } else { 32 }
}

/// The read bits asked for, never EN. The user instruction count is event counter 0. ER also lets ring 3 read counter 1.
pub const fn a64_pmuserenr(user_cycles: bool, user_instructions: bool) -> u64 {
    (if user_cycles { A64_PMUSERENR_CR } else { 0 }) | if user_instructions { A64_PMUSERENR_ER } else { 0 }
}

pub const fn a64_cnten(n: u8) -> u64 {
    A64_PMCNTEN_C | if n >= 1 { 1 } else { 0 } | if n >= 2 { 2 } else { 0 }
}

/// The last of `PMCR_EL0.N`, when counters 0 and 1 leave one over.
pub const fn a64_sample_counter(n: u8) -> Option<u8> {
    if n >= 3 { Some(n - 1) } else { None }
}
