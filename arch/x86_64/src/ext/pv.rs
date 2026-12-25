// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a hypervisor tells its guest about time: KVM's `pvclock` page and Hyper-V's reference TSC page. Both state the scale of
//! the TSC the guest reads, and write it again when the guest moves to another machine. No program maps either: the kernel takes
//! the rate and publishes its own scale (Kconfig `X86_PV_CLOCK`).
//! And which virtual CPUs its host has taken off a processor: KVM flushes such a CPU's TLB as it puts it back, so a shootdown need
//! not wait for it (Kconfig `X86_PV_TLB_FLUSH`).

use core::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, Ordering};

/// CPUID.0x4000_0001:EAX of KVM: the clock is at the new MSR; its stable bit means something.
const KVM_CLOCKSOURCE2: u32 = 1 << 3;
const KVM_CLOCK_STABLE: u32 = 1 << 24;
pub const MSR_KVM_SYSTEM_TIME: u32 = 0x4b56_4d01;
/// The same leaf: the host keeps a `kvm_steal_time` record per CPU, and flushes on entry a CPU marked there.
const KVM_STEAL_TIME: u32 = 1 << 5;
const KVM_TLB_FLUSH: u32 = 1 << 9;
/// The same leaf, EDX: every virtual CPU has a processor of its own, so none is ever off it.
const KVM_REALTIME: u32 = 1 << 0;
pub const MSR_KVM_STEAL_TIME: u32 = 0x4b56_4d03;
/// CPUID.0x4000_0003:EAX of Hyper-V: the partition may use the reference TSC page.
const HV_REFERENCE_TSC: u32 = 1 << 9;
pub const MSR_HV_REFERENCE_TSC: u32 = 0x4000_0021;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hypervisor {
    /// Its leaves start here: 0x4000_0000, or higher where KVM also shows Hyper-V's.
    Kvm(u32),
    HyperV,
}

/// Bases a hypervisor's leaves may start at (Linux `hypervisor_cpuid_base`).
const BASES: core::ops::Range<u32> = 0x4000_0000..0x4001_0000;
const BASE_STEP: usize = 0x100;

/// `cpuid(leaf)` as EAX, EBX, ECX, EDX. Only for a CPU that says it is a guest (CPUID.1:ECX\[31\]). KVM first: it also answers for
/// Hyper-V when the host asks it to, and its own clock is the better known.
pub fn hypervisor(cpuid: impl Fn(u32) -> (u32, u32, u32, u32)) -> Option<Hypervisor> {
    let is = |leaf: u32, name: &[u8; 12]| {
        let (_, b, c, d) = cpuid(leaf);
        [b, c, d].iter().flat_map(|w| w.to_le_bytes()).eq(name.iter().copied())
    };
    if let Some(at) = BASES.step_by(BASE_STEP).find(|&leaf| is(leaf, b"KVMKVMKVM\0\0\0")) {
        return Some(Hypervisor::Kvm(at));
    }
    is(BASES.start, b"Microsoft Hv").then_some(Hypervisor::HyperV)
}

/// The clock page `h` offers, by the features it reports.
pub fn offers_clock(h: Hypervisor, cpuid: impl Fn(u32) -> (u32, u32, u32, u32)) -> bool {
    match h {
        Hypervisor::Kvm(at) => cpuid(at + 1).0 & (KVM_CLOCKSOURCE2 | KVM_CLOCK_STABLE) == KVM_CLOCKSOURCE2 | KVM_CLOCK_STABLE,
        Hypervisor::HyperV => cpuid(BASES.start + 3).0 & HV_REFERENCE_TSC != 0,
    }
}

/// Does the host flush a CPU that is off its processor when it is told to?
pub fn offers_tlb_flush(h: Hypervisor, cpuid: impl Fn(u32) -> (u32, u32, u32, u32)) -> bool {
    let Hypervisor::Kvm(at) = h else { return false };
    let (features, _, _, hints) = cpuid(at + 1);
    features & (KVM_STEAL_TIME | KVM_TLB_FLUSH) == KVM_STEAL_TIME | KVM_TLB_FLUSH && hints & KVM_REALTIME == 0
}

/// `kvm_steal_time`: what the host says of one virtual CPU.
#[repr(C, align(64))]
pub struct Steal {
    /// The time it was ready and had no processor, a version and flags: not read.
    _time: [AtomicU64; 2],
    /// The host's byte.
    pub preempted: AtomicU8,
    _pad: [u8; 47],
}
const _: () = assert!(core::mem::size_of::<Steal>() == 64 && core::mem::offset_of!(Steal, preempted) == 16);

/// The host sets the first as it takes the CPU off, and takes the byte whole before the CPU runs again.
pub const PREEMPTED: u8 = 1 << 0;
pub const FLUSH_TLB: u8 = 1 << 1;

impl Steal {
    pub const fn new() -> Self {
        Self { _time: [const { AtomicU64::new(0) }; 2], preempted: AtomicU8::new(0), _pad: [0; 47] }
    }

    /// Leave a flush of the whole TLB to the host. `false`: the CPU runs, or came back meanwhile, and has to be asked.
    ///
    /// Canary `pv-tlb-skip-without-flag-canary`: the CPU is passed over and nobody flushes it.
    pub fn flush_on_entry(&self) -> bool {
        let seen = self.preempted.load(Ordering::Acquire);
        if seen & PREEMPTED == 0 {
            return false;
        }
        cfg!(feature = "pv-tlb-skip-without-flag-canary")
            || self.preempted.compare_exchange(seen, seen | FLUSH_TLB, Ordering::AcqRel, Ordering::Relaxed).is_ok()
    }
}

impl Default for Steal {
    fn default() -> Self {
        Self::new()
    }
}

/// `pvclock_vcpu_time_info`, by 32-bit word: version, -, tsc (2), system time (2), multiplier, then shift, flags and padding.
const KVM_WORDS: usize = 8;
/// The host vouches that the scale is the same on every vCPU.
const KVM_FLAG_STABLE: u32 = 1 << 8;
/// `ms_hyperv_tsc_page`: sequence, -, scale (2), offset (2).
const HV_WORDS: usize = 6;

/// How many times a page may change under the reader before it gives up for this time.
const TRIES: usize = 1000;

/// The rate of the TSC in Hz, as the page says now. `None`: nothing written, no scale to trust, or a page that will not hold still.
///
/// Canary `pvclock-unstable-trusted-canary`: a KVM scale its host does not vouch for is taken.
pub fn rate(h: Hypervisor, page: &[AtomicU32]) -> Option<u64> {
    match h {
        Hypervisor::Kvm(_) => {
            let w: [u32; KVM_WORDS] = stable(page, |version| version & 1 == 0)?;
            let trusted = w[7] & KVM_FLAG_STABLE != 0 || cfg!(feature = "pvclock-unstable-trusted-canary");
            if trusted { kvm_rate(w[6], w[7] as u8 as i8) } else { None }
        }
        Hypervisor::HyperV => {
            let w: [u32; HV_WORDS] = stable(page, |_| true)?;
            hv_rate(u64::from(w[3]) << 32 | u64::from(w[2]))
        }
    }
}

/// The first `N` words of `page` from one write of it. Its first word counts the writes: 0 for none, or for a page not to be used.
fn stable<const N: usize>(page: &[AtomicU32], whole: impl Fn(u32) -> bool) -> Option<[u32; N]> {
    for _ in 0..TRIES {
        let before = page[0].load(Ordering::Acquire);
        if before == 0 {
            return None;
        }
        let words = core::array::from_fn(|i| page[i].load(Ordering::Relaxed));
        fence(Ordering::Acquire);
        if whole(before) && page[0].load(Ordering::Relaxed) == before {
            return Some(words);
        }
        core::hint::spin_loop();
    }
    None
}

/// Rounded to the nearest; `None` when it is no rate a TSC has.
fn rounded(num: u128, den: u128) -> Option<u64> {
    let hz = (num + den / 2).checked_div(den)?;
    u64::try_from(hz).ok().filter(|hz| (1_000_000..=100_000_000_000).contains(hz))
}

/// `ns = (tsc << shift) * mul >> 32`, with a negative shift to the right.
fn kvm_rate(mul: u32, shift: i8) -> Option<u64> {
    const NS: u128 = 1_000_000_000;
    let by = u32::from(shift.unsigned_abs());
    if by > 31 {
        return None;
    }
    if shift < 0 { rounded(NS << 32 << by, u128::from(mul)) } else { rounded(NS << 32, u128::from(mul) << by) }
}

/// `100 ns units = tsc * scale >> 64`.
fn hv_rate(scale: u64) -> Option<u64> {
    rounded(10_000_000u128 << 64, u128::from(scale))
}

/// Is `new` another rate, not the same one rounded otherwise? One part per million.
pub const fn moved(old: u64, new: u64) -> bool {
    old.abs_diff(new) > old / 1_000_000
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use hw::*;

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn flushed_on_entry(_cpu: usize) -> bool {
    false
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod hw {
    use core::sync::atomic::AtomicBool;

    use super::*;
    use crate::cpu::wrmsr;
    use crate::firmware::platform::cpuid;

    fn leaf(l: u32) -> (u32, u32, u32, u32) {
        cpuid(l, 0)
    }

    pub fn this_hypervisor() -> Option<Hypervisor> {
        if cpuid(1, 0).2 & (1 << 31) == 0 {
            return None;
        }
        hypervisor(leaf)
    }

    /// The hypervisor writes it from outside the kernel's address space.
    #[repr(C, align(4096))]
    struct Page([AtomicU32; 1024]);
    static PAGE: Page = Page([const { AtomicU32::new(0) }; 1024]);

    /// Boot CPU, once: give the page to the hypervisor. The rate it then states, or `None` and the page stays unused.
    pub fn start_clock() -> Option<(Hypervisor, u64)> {
        let h = this_hypervisor().filter(|&h| offers_clock(h, leaf))?;
        let pa = crate::mmu::image_phys(&raw const PAGE as u64);
        match h {
            Hypervisor::Kvm(_) => wrmsr(MSR_KVM_SYSTEM_TIME, pa | 1),
            Hypervisor::HyperV => wrmsr(MSR_HV_REFERENCE_TSC, pa | 1),
        }
        Some((h, clock_rate(h)?))
    }

    static STEAL: [Steal; azos_limits::NR_CPUS] = [const { Steal::new() }; azos_limits::NR_CPUS];
    static FLUSH_ON_ENTRY: AtomicBool = AtomicBool::new(false);

    /// Each CPU, before it takes shootdowns: give the host this CPU's record. Whether it flushes on entry.
    pub fn start_steal(cpu: usize) -> bool {
        if !this_hypervisor().is_some_and(|h| offers_tlb_flush(h, leaf)) {
            return false;
        }
        let pa = crate::mmu::image_phys(&raw const STEAL[cpu] as u64);
        wrmsr(MSR_KVM_STEAL_TIME, pa | 1);
        FLUSH_ON_ENTRY.store(true, Ordering::Relaxed);
        true
    }

    /// Will the host flush `cpu` before it runs again?
    #[inline]
    pub fn flushed_on_entry(cpu: usize) -> bool {
        FLUSH_ON_ENTRY.load(Ordering::Relaxed) && STEAL[cpu].flush_on_entry()
    }

    pub fn clock_rate(h: Hypervisor) -> Option<u64> {
        rate(h, &PAGE.0)
    }
}
