// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! LAPIC, IOAPIC and MSI register words, and the clock conversions.
// 8259 vectors 32..47 stay off the exception range, so a spurious IRQ 7/15 is not an exception. System vectors start at `0xE0`.

use azos_arch_api::{RemapFormat, RemapMsg};

pub const PIC_VECTOR_BASE: u8 = 0x20;
pub const SYSTEM_VECTOR_FLOOR: u8 = 0xE0;
/// A vector, not NMI.
pub const PMI_VECTOR: u8 = 0xEE;
pub const TIMER_VECTOR: u8 = 0xEF;
/// A machine-check bank corrected an error.
pub const CMCI_VECTOR: u8 = 0xFA;
pub const CALL_VECTOR: u8 = 0xFB;
pub const TLB_VECTOR: u8 = 0xFC;
pub const RESCHED_VECTOR: u8 = 0xFD;
pub const ERROR_VECTOR: u8 = 0xFE;
/// Low nibble all ones for P6 and Pentium parts. Never acknowledged with an EOI.
pub const SPURIOUS_VECTOR: u8 = 0xFF;

/// `None` if it would reach the system block.
pub const fn gsi_vector(base: u8, gsi: u32) -> Option<u8> {
    let v = base as u32 + gsi;
    if v >= SYSTEM_VECTOR_FLOOR as u32 { None } else { Some(v as u8) }
}


pub const fn vector_gsi(base: u8, vector: u8) -> Option<u32> {
    if vector < base || vector >= SYSTEM_VECTOR_FLOOR {
        None
    } else {
        Some((vector - base) as u32)
    }
}

/// The `n` bits of a run starting at bit `at`; 0 when it does not fit in a word.
pub const fn run_mask(at: u32, n: u32) -> u64 {
    if n == 0 || n > 64 || at + n > 64 {
        0
    } else if n == 64 {
        u64::MAX
    } else {
        ((1u64 << n) - 1) << at
    }
}

/// The lowest bit where `n` consecutive bits of `freed` are set: a run of returned vectors that a block of `n` can take whole.
pub const fn take_run(freed: u64, n: u32) -> Option<u32> {
    let mut at = 0;
    while at + n <= 64 {
        let mask = run_mask(at, n);
        if mask != 0 && freed & mask == mask {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// The returned vectors of `freed` a block may take: each bit `settled` holds for. A call of the last handler of any other is still inside.
pub fn settled_bits(freed: u64, settled: impl Fn(u32) -> bool) -> u64 {
    (0..64).filter(|&b| freed & (1 << b) != 0 && settled(b)).fold(0, |bits, b| bits | 1 << b)
}

/// `(first, count)`. Down to none when the IOAPIC lines leave less room.
pub const fn msi_block(base: u8, gsi_limit: u32, max: u8) -> (u8, u8) {
    let first = base as u32 + gsi_limit;
    if first >= SYSTEM_VECTOR_FLOOR as u32 {
        return (SYSTEM_VECTOR_FLOOR, 0);
    }
    let room = SYSTEM_VECTOR_FLOOR as u32 - first;
    (first as u8, if room < max as u32 { room as u8 } else { max })
}


pub const LAPIC_ID: u32 = 0x020;
pub const LAPIC_VERSION: u32 = 0x030;
pub const LAPIC_TPR: u32 = 0x080;
pub const LAPIC_EOI: u32 = 0x0B0;
pub const LAPIC_SVR: u32 = 0x0F0;
pub const LAPIC_ESR: u32 = 0x280;
/// Exists when IA32_MCG_CAP says the banks can interrupt.
pub const LAPIC_LVT_CMCI: u32 = 0x2F0;
pub const LAPIC_ICR_LOW: u32 = 0x300;
pub const LAPIC_ICR_HIGH: u32 = 0x310;
pub const LAPIC_LVT_TIMER: u32 = 0x320;
pub const LAPIC_LVT_PERF: u32 = 0x340;
pub const LAPIC_LVT_LINT0: u32 = 0x350;
pub const LAPIC_LVT_LINT1: u32 = 0x360;
pub const LAPIC_LVT_ERROR: u32 = 0x370;
pub const LAPIC_TIMER_INIT: u32 = 0x380;
pub const LAPIC_TIMER_CURRENT: u32 = 0x390;
pub const LAPIC_TIMER_DIVIDE: u32 = 0x3E0;

/// The x2APIC MSR of an xAPIC register offset (SDM Vol. 3 Table 11-6).
pub const fn x2apic_msr(reg: u32) -> u32 {
    0x800 + (reg >> 4)
}

/// IA32_APIC_BASE (MSR 0x1B): global enable, x2APIC enable, the base.
pub const APIC_BASE_MSR: u32 = 0x1B;
pub const APIC_BASE_BSP: u64 = 1 << 8;
pub const APIC_BASE_EXTD: u64 = 1 << 10;
pub const APIC_BASE_EN: u64 = 1 << 11;
pub const APIC_BASE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// SVR: APIC software enable plus the spurious vector.
pub const fn svr(spurious_vector: u8) -> u32 {
    (1 << 8) | spurious_vector as u32
}

pub const LVT_MASKED: u32 = 1 << 16;
pub const LVT_DM_NMI: u32 = 0b100 << 8;
/// NMI must be edge.
pub const LVT_LEVEL: u32 = 1 << 15;
pub const LVT_ACTIVE_LOW: u32 = 1 << 13;

/// LVT timer mode (bits 17-18).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimerMode {
    OneShot,
    Periodic,
    TscDeadline,
}

pub const fn lvt_timer(vector: u8, mode: TimerMode, masked: bool) -> u32 {
    let m = match mode {
        TimerMode::OneShot => 0,
        TimerMode::Periodic => 1 << 17,
        TimerMode::TscDeadline => 2 << 17,
    };
    vector as u32 | m | if masked { LVT_MASKED } else { 0 }
}

/// Intel sets the mask bit on delivery, so the handler writes the unmasked word back.
pub const fn lvt_perf(vector: u8, masked: bool) -> u32 {
    vector as u32 | if masked { LVT_MASKED } else { 0 }
}

/// Bits 0,1,3 (SDM Figure 11-10). `None` unless `divide` is 1..=128 and a power of two.
pub const fn tdcr(divide: u32) -> Option<u32> {
    Some(match divide {
        1 => 0b1011,
        2 => 0b0000,
        4 => 0b0001,
        8 => 0b0010,
        16 => 0b0011,
        32 => 0b1000,
        64 => 0b1001,
        128 => 0b1010,
        _ => return None,
    })
}


/// Delivery modes (bits 8-10).
pub const ICR_DM_FIXED: u32 = 0b000 << 8;
pub const ICR_DM_NMI: u32 = 0b100 << 8;
pub const ICR_DM_INIT: u32 = 0b101 << 8;
pub const ICR_DM_STARTUP: u32 = 0b110 << 8;
/// xAPIC only: delivery status (send pending).
pub const ICR_DELIVERY_PENDING: u32 = 1 << 12;
/// Level assert (bit 14); INIT must be sent asserted.
pub const ICR_ASSERT: u32 = 1 << 14;
/// Level-triggered (bit 15): the INIT de-assert IPI only.
pub const ICR_LEVEL: u32 = 1 << 15;
/// Destination shorthand "all excluding self" (bits 18-19 = 11).
pub const ICR_ALL_BUT_SELF: u32 = 0b11 << 18;

pub const fn icr_fixed(vector: u8) -> u32 {
    ICR_DM_FIXED | ICR_ASSERT | vector as u32
}

pub const fn icr_init() -> u32 {
    ICR_DM_INIT | ICR_ASSERT | ICR_LEVEL
}

/// Needed by pre-Pentium 4 CPUs. Harmless after.
pub const fn icr_init_deassert() -> u32 {
    ICR_DM_INIT | ICR_LEVEL
}

/// Real mode at `page << 12` (CS = page << 8, IP 0). `None` unless `page_pa` is a page below 1 MiB.
pub const fn icr_sipi(page_pa: u64) -> Option<u32> {
    if page_pa & 0xFFF != 0 || page_pa >= 0x10_0000 {
        return None;
    }
    Some(ICR_DM_STARTUP | ICR_ASSERT | (page_pa >> 12) as u32)
}

/// The 64-bit x2APIC ICR (MSR 0x830): destination APIC ID in bits 32-63.
pub const fn icr_x2apic(dest: u32, low: u32) -> u64 {
    ((dest as u64) << 32) | low as u64
}

/// 8-bit physical destination in bits 24-31. `None` above 255 (x2APIC only).
pub const fn icr_xapic_high(dest: u32) -> Option<u32> {
    if dest > 0xFF {
        return None;
    }
    Some(dest << 24)
}


/// IOAPIC indirect registers: IOREGSEL at +0, IOWIN at +0x10.
pub const IOAPIC_REGSEL: usize = 0x00;
pub const IOAPIC_WIN: usize = 0x10;
pub const IOAPIC_REG_ID: u32 = 0x00;
pub const IOAPIC_REG_VER: u32 = 0x01;
pub const fn ioapic_rte_reg(pin: u32) -> u32 {
    0x10 + 2 * pin
}

/// Pins on an IOAPIC from its version register (max redirection entry + 1).
pub const fn ioapic_pins(ver: u32) -> u32 {
    ((ver >> 16) & 0xFF) + 1
}

pub const RTE_MASKED: u64 = 1 << 16;
pub const RTE_LEVEL: u64 = 1 << 15;
pub const RTE_ACTIVE_LOW: u64 = 1 << 13;

/// Compatibility format. `None` above 255: the field is an 8-bit APIC ID; [`rte_remapped`] names an IRTE instead.
pub const fn rte(vector: u8, dest_apic: u32, level: bool, active_low: bool, masked: bool) -> Option<u64> {
    if dest_apic > 0xFF {
        return None;
    }
    let mut w = vector as u64;
    if level {
        w |= RTE_LEVEL;
    }
    if active_low {
        w |= RTE_ACTIVE_LOW;
    }
    if masked {
        w |= RTE_MASKED;
    }
    Some(w | ((dest_apic as u64) << 56))
}

pub const RTE_REMAP_INDEX15: u64 = 1 << 11;
pub const RTE_REMAP_FORMAT: u64 = 1 << 48;

/// Remappable format (VT-d, I/OxAPIC programming): format bit 48, `Interrupt_Index[14:0]` in 63:49, `[15]` in bit 11, bits 10:8 zero.
/// Delivery mode, destination and the delivered vector come from the IRTE; `vector` is the RTE field, which a level EOI matches.
pub const fn rte_remapped(index: u16, vector: u8, level: bool, active_low: bool, masked: bool) -> u64 {
    let mut w = RTE_REMAP_FORMAT | vector as u64 | ((index as u64 & 0x7FFF) << 49);
    if index & 0x8000 != 0 {
        w |= RTE_REMAP_INDEX15;
    }
    if level {
        w |= RTE_LEVEL;
    }
    if active_low {
        w |= RTE_ACTIVE_LOW;
    }
    if masked {
        w |= RTE_MASKED;
    }
    w
}

/// EOI register of an IOAPIC at version [`IOAPIC_EOI_VERSION`] or later: write the pin, the RTE vector of a remapped line.
pub const IOAPIC_EOI: usize = 0x40;
pub const IOAPIC_EOI_VERSION: u32 = 0x20;

/// `ver` is the version register.
pub const fn ioapic_has_eoi(ver: u32) -> bool {
    ver & 0xFF >= IOAPIC_EOI_VERSION
}

/// What an RTE keeps when its pin is routed another way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub level: bool,
    pub active_low: bool,
    pub masked: bool,
}

impl Trigger {
    /// Of an RTE's low word.
    pub const fn of(low: u32) -> Self {
        let low = low as u64;
        Trigger { level: low & RTE_LEVEL != 0, active_low: low & RTE_ACTIVE_LOW != 0, masked: low & RTE_MASKED != 0 }
    }
}

/// The RTE of `pin` through table entry `e`. In the index format the RTE vector is the pin, so the LAPIC's broadcast EOI no longer
/// matches and a level pin needs the EOI register. In the vector format the unit takes the destination from the entry.
pub fn rte_of_entry(e: &RemapMsg, pin: u8, t: Trigger, eoi_reg: bool) -> Option<u64> {
    match e.format {
        RemapFormat::Index => (!t.level || eoi_reg).then(|| rte_remapped(e.index, pin, t.level, t.active_low, t.masked)),
        RemapFormat::Vector => rte(u8::try_from(e.data).ok()?, 0, t.level, t.active_low, t.masked),
    }
}

/// A live compatibility RTE (vector set) that was routed, as opposed to masked and empty.
pub const fn rte_routed(low: u32) -> bool {
    low & 0xFF != 0
}

/// An RTE's low word masked or open. The bit is the same in both formats: under remapping the table entry has none, and stays as it is.
pub const fn rte_masked(low: u32, masked: bool) -> u32 {
    if masked { low | RTE_MASKED as u32 } else { low & !(RTE_MASKED as u32) }
}

/// APIC id of a compatibility RTE's high word.
pub const fn rte_dest(high: u32) -> u32 {
    high >> 24
}


/// LAPIC window, destination in bits 12-19. `None` above 255.
pub const fn msi_address(dest_apic: u32) -> Option<u64> {
    if dest_apic > 0xFF {
        return None;
    }
    Some(0xFEE0_0000 | ((dest_apic as u64) << 12))
}

pub const fn msi_data(vector: u8) -> u32 {
    vector as u32
}


/// Port 0xCF8: enable, bus, device (5 bits), function (3 bits), dword `offset & 0xFC`.
pub const fn pci_port_address(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    0x8000_0000 | ((bus as u32) << 16) | (((device & 0x1F) as u32) << 11)
        | (((function & 0x07) as u32) << 8) | (offset & 0xFC) as u32
}


/// The kernel's while the machine has 8259s: both controllers, and the registers that say which of their lines are level triggered
/// (ELCR), which would lose or repeat an interrupt of any device.
pub const PIC_PORTS: [(u16, u16); 3] = [(0x20, 0x21), (0xA0, 0xA1), (0x4D0, 0x4D1)];

/// Both 8259s to `base..base+16`, cascade on IRQ 2, 8086 mode. OCW1 masking is the caller's.
pub const fn pic_remap(base: u8) -> [(u16, u8); 8] {
    [
        (0x20, 0x11), (0xA0, 0x11),
        (0x21, base), (0xA1, base + 8),
        (0x21, 0x04), (0xA1, 0x02),
        (0x21, 0x01), (0xA1, 0x01),
    ]
}


pub use azos_arch_api::clock_scale::Scale;

/// Kconfig `X86_INVARIANT_TSC` against CPUID.80000007H:EDX[8].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClockPlan {
    /// Invariant: leaf 15H or the hypervisor leaf is as good as a measurement.
    Stated,
    /// `n` or no invariance: measure (HPET, PIT). Leaf 16H only when both fail.
    Measured,
    /// `require` and not invariant: the boot refuses, and the clock is still measured so the line prints.
    Refused,
}

impl ClockPlan {
    pub const fn label(self) -> &'static str {
        match self {
            ClockPlan::Stated => "invariant TSC",
            ClockPlan::Measured => "TSC rate measured, not stated",
            ClockPlan::Refused => "TSC not invariant, REFUSED",
        }
    }
}

/// `allowed` is not `n`. `required` and a TSC that is not invariant is [`ClockPlan::Refused`].
pub const fn clock_plan(allowed: bool, required: bool, invariant: bool) -> ClockPlan {
    if required && !invariant {
        ClockPlan::Refused
    } else if allowed && invariant {
        ClockPlan::Stated
    } else {
        ClockPlan::Measured
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Clocksource {
    Tsc = 0,
    /// HPET main counter (MMIO).
    Hpet = 1,
    /// ACPI PM timer (port I/O).
    PmTimer = 2,
}

impl Clocksource {
    pub const fn name(self) -> &'static str {
        match self {
            Clocksource::Tsc => "TSC",
            Clocksource::Hpet => "HPET",
            Clocksource::PmTimer => "ACPI PM timer",
        }
    }
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Clocksource::Hpet,
            2 => Clocksource::PmTimer,
            _ => Clocksource::Tsc,
        }
    }
}

/// `X86_TSC_CLOCK_ALWAYS` forces it. Otherwise only [`ClockPlan::Stated`], or no reference to take its place.
pub const fn tsc_is_clock(always: bool, plan: ClockPlan, have_reference: bool) -> bool {
    always || !have_reference || matches!(plan, ClockPlan::Stated)
}

pub const fn count_ns(delta: u64, hz: u64) -> u64 {
    if hz == 0 {
        return 0;
    }
    let ns = delta as u128 * 1_000_000_000 / hz as u128;
    if ns > u64::MAX as u128 { u64::MAX } else { ns as u64 }
}

/// Half the period, in nanoseconds: the longest gap with no doubt about a wrap.
pub const fn wrap_span_ns(mask: u64, hz: u64) -> u64 {
    count_ns(mask / 2, hz)
}

/// `None` when `raw` is behind `last`: another CPU published a later read, so `last` is the answer. Exact if some CPU reads at least once per half period.
pub const fn extend(last: u64, raw: u64, mask: u64) -> Option<u64> {
    let d = raw.wrapping_sub(last) & mask;
    if d > mask / 2 { None } else { Some(last.wrapping_add(d)) }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Watch {
    Agree,
    /// Empty, or longer than the reference measures without a wrap. The next interval starts here.
    Rebase,
    /// Parts per million fast (positive) or slow.
    Skewed(i64),
}

/// Agree when they differ by less than `ppm` of the longer plus `window_ns` (the reference reads around the TSC read). `span_ns` is [`wrap_span_ns`].
pub const fn watch(tsc_ns: u64, ref_ns: u64, window_ns: u64, span_ns: u64, ppm: u64) -> Watch {
    let longer = if tsc_ns > ref_ns { tsc_ns } else { ref_ns };
    if ref_ns == 0 || longer > span_ns {
        return Watch::Rebase;
    }
    let bound = (longer as u128 * ppm as u128 / 1_000_000) as u64 + window_ns;
    if tsc_ns.abs_diff(ref_ns) < bound {
        return Watch::Agree;
    }
    let p = (tsc_ns as i128 - ref_ns as i128) * 1_000_000 / ref_ns as i128;
    Watch::Skewed(if p > i64::MAX as i128 { i64::MAX } else if p < i64::MIN as i128 { i64::MIN } else { p as i64 })
}

/// CPUID leaf 0x15: EAX denominator, EBX numerator, ECX crystal Hz. `None` if any is 0.
pub const fn tsc_hz_from_leaf15(eax: u32, ebx: u32, ecx: u32) -> Option<u64> {
    if eax == 0 || ebx == 0 || ecx == 0 {
        return None;
    }
    Some(ecx as u64 * ebx as u64 / eax as u64)
}

/// CPUID leaf 0x16 EAX, MHz. Nominal, so only a fallback.
pub const fn tsc_hz_from_leaf16(eax: u32) -> Option<u64> {
    let mhz = eax & 0xFFFF;
    if mhz == 0 { None } else { Some(mhz as u64 * 1_000_000) }
}

/// Leaf 0x40000010 EAX, TSC kHz (VMware, KVM `vmware-cpuid-freq`).
pub const fn tsc_hz_from_hv_leaf(eax: u32) -> Option<u64> {
    if eax == 0 { None } else { Some(eax as u64 * 1_000) }
}

/// The 8254 PIT input clock.
pub const PIT_HZ: u64 = 1_193_182;

/// `None` for 0 or past the 16-bit counter (54 ms).
pub const fn pit_count_for_ms(ms: u32) -> Option<u16> {
    let c = PIT_HZ * ms as u64 / 1000;
    if c == 0 || c > 0xFFFF { None } else { Some(c as u16) }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ApicWhy {
    Preferred,
    Required,
    /// An APIC ID above 254 is out of an xAPIC's reach, even if the DMAR opts out.
    IdsNeedIt,
    NotPresent,
    PolicyNever,
    /// DMAR X2APIC_OPT_OUT (no interrupt remapping) and every APIC ID fits.
    FirmwareOptOut,
}

impl ApicWhy {
    pub const fn label(self) -> &'static str {
        match self {
            ApicWhy::Preferred => "the CPU has it",
            ApicWhy::Required => "X86_X2APIC=require",
            ApicWhy::IdsNeedIt => "an APIC ID above 254 needs it",
            ApicWhy::NotPresent => "the CPU has no x2APIC",
            ApicWhy::PolicyNever => "X86_X2APIC=n",
            ApicWhy::FirmwareOptOut => "the DMAR asks for xAPIC (X2APIC_OPT_OUT)",
        }
    }
}

/// `never` or no CPU support: xAPIC. `require`, or an ID above 254: x2APIC. Else the DMAR opt-out wins. `max_apic_id` is the largest the MADT lists.
pub const fn apic_mode(never: bool, require: bool, cpu_x2apic: bool, dmar_opt_out: bool, max_apic_id: u32)
    -> (bool, ApicWhy)
{
    if never {
        return (false, ApicWhy::PolicyNever);
    }
    if !cpu_x2apic {
        return (false, ApicWhy::NotPresent);
    }
    if require {
        return (true, ApicWhy::Required);
    }
    if max_apic_id > 254 {
        return (true, ApicWhy::IdsNeedIt);
    }
    if dmar_opt_out {
        return (false, ApicWhy::FirmwareOptOut);
    }
    (true, ApicWhy::Preferred)
}

/// The ACPI PM timer's rate (ACPI 6.x §4.8.3.3): 3.579545 MHz.
pub const PMTMR_HZ: u64 = 3_579_545;

/// The PM timer counter's valid bits: 32 with the FADT's TMR_VAL_EXT, else 24.
pub const fn pmtmr_mask(wide: bool) -> u32 {
    if wide { 0xFFFF_FFFF } else { 0x00FF_FFFF }
}

/// Ticks between two reads of the counter, across at most one wrap.
pub const fn pmtmr_elapsed(c0: u32, c1: u32, wide: bool) -> u32 {
    c1.wrapping_sub(c0) & pmtmr_mask(wide)
}

/// `None` for 0 or a window that could hide a full wrap of the 24-bit counter (half of 4.69 s).
pub const fn pmtmr_ticks_for_ms(ms: u32) -> Option<u32> {
    let c = PMTMR_HZ * ms as u64 / 1000;
    if c == 0 || c > (pmtmr_mask(false) / 2) as u64 { None } else { Some(c as u32) }
}

pub const fn rate_from_window(delta: u64, ref_ticks: u64, ref_hz: u64) -> Option<u64> {
    if ref_ticks == 0 {
        return None;
    }
    let r = delta as u128 * ref_hz as u128 / ref_ticks as u128;
    if r == 0 || r > u64::MAX as u128 { None } else { Some(r as u64) }
}

/// Period in femtoseconds (GCAP_ID top half). The spec bounds it at 100 ns (0x05F5E100 fs).
pub const fn hpet_hz(period_fs: u32) -> Option<u64> {
    if period_fs == 0 || period_fs > 0x05F5_E100 {
        return None;
    }
    Some(1_000_000_000_000_000 / period_fs as u64)
}
