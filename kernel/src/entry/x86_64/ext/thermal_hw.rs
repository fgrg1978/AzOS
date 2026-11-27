// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Clock and thermal hardware: CPUID, MSRs, and the legacy PCI port pair.
//! AMD SMN is config offsets 0x60/0x64 behind 0xCF8/0xCFC. The index write and the data read share one lock, or another hart splits the pair.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use azos_arch::cpu::pstate;
use azos_arch::irq::{apic, encode};
use azos_thermal::x86 as pc;

#[cfg(feature = "thermal")]
pub(crate) use sensor::{probe, sensor};

/// What the probe reads, and the sensor it builds.
#[cfg(feature = "thermal")]
mod sensor {
    use azos_arch::cpu::features::{decode_ident, read_cpuid, Vendor as ArchVendor};
    use azos_arch::firmware::platform::cpuid;
    #[cfg(feature = "pci")]
    use azos_thermal::x86_sensor::{SMN_DATA, SMN_INDEX};
    use azos_thermal::x86_sensor::{self, brand_from_leaves, Kind, MsrBus, Refused, RootComplex, Vendor, X86Cpu, X86Sensor};


    pub(crate) struct Msr;

    impl MsrBus for Msr {
        fn rdmsr(&mut self, msr: u32) -> u64 {
            azos_arch::cpu::rdmsr(msr)
        }
    }

    /// The root complex at `00:00.0`, over the legacy port pair.
    pub(crate) struct Root;

    #[cfg(feature = "pci")]
    impl RootComplex for Root {
        fn vendor_id(&self) -> u16 {
            crate::boot_hooks::pci_port_read32(0, 0, 0, 0) as u16
        }
        fn smn_read(&mut self, addr: u32) -> u32 {
            // The port-pair lock covers both this SMN pair and every other config access, so neither pair is split.
            crate::boot_hooks::pci_port_indirect_read32(0, 0, 0, SMN_INDEX, SMN_DATA, addr)
        }
    }

    /// No `pci`: no root complex, so an AMD part is refused with `NoRoot`.
    #[cfg(not(feature = "pci"))]
    impl RootComplex for Root {
        fn vendor_id(&self) -> u16 {
            u16::MAX
        }
        fn smn_read(&mut self, _addr: u32) -> u32 {
            u32::MAX
        }
    }

    /// CPUID.0x80000002..4. Zeros when the CPU has none.
    fn brand() -> [u8; 48] {
        if cpuid(0x8000_0000, 0).0 < 0x8000_0004 {
            return [0; 48];
        }
        let leaf = |l| {
            let (a, b, c, d) = cpuid(l, 0);
            [a, b, c, d]
        };
        brand_from_leaves([leaf(0x8000_0002), leaf(0x8000_0003), leaf(0x8000_0004)])
    }


    fn this_cpu() -> X86Cpu {
        let leaves = read_cpuid();
        let id = decode_ident(&leaves);
        let max = cpuid(0, 0).0;
        let vendor = match id.vendor {
            ArchVendor::Intel => Vendor::Intel,
            ArchVendor::Amd => Vendor::Amd,
            ArchVendor::Hygon => Vendor::Hygon,
            ArchVendor::Unknown => Vendor::Other,
        };
        let l6_eax = if max >= 6 { cpuid(6, 0).0 } else { 0 };
        X86Cpu::from_cpuid(vendor, id.family, id.model, leaves.l1_ecx, max, l6_eax, brand())
    }

    /// CPUID first, so an MSR the CPU lacks is never read.
    pub(crate) fn probe() -> Result<Kind, Refused> {
        x86_sensor::probe(&this_cpu(), &mut Msr, &Root)
    }


    pub(crate) fn sensor(kind: Kind) -> X86Sensor<Msr, Root> {
        X86Sensor::new(kind, Msr, Root)
    }
}

/// CPUID's decision, and never under a hypervisor.
pub(crate) fn pstate_hw() -> pc::Hw {
    let caps = pstate::detect();
    pc::Hw {
        perf: match caps.perf {
            pstate::Perf::None => pc::Perf::None,
            pstate::Perf::Hwp => pc::Perf::Hwp,
            pstate::Perf::Cppc => pc::Perf::Cppc,
        },
        meter: match caps.meter {
            pstate::Meter::None => pc::Meter::None,
            pstate::Meter::Intel => pc::Meter::Intel,
            pstate::Meter::Amd => pc::Meter::Amd,
        },
    }
}

/// Another CPU's MSR goes through `encode::CALL_VECTOR`. Only `is_remote_msr` registers. A late handler cannot run a request that was withdrawn.
pub(crate) struct KernelPlatform;

impl pc::Platform for KernelPlatform {
    fn this_cpu(&self) -> usize {
        azos_sched::smp::current_cpu_id()
    }

    fn cpu_online(&self, cpu: usize) -> bool {
        azos_percpu::cpu_online(cpu)
    }

    fn rdmsr(&mut self, cpu: usize, msr: u32) -> Option<u64> {
        if cpu == self.this_cpu() {
            return Some(azos_arch::cpu::rdmsr(msr));
        }
        remote(cpu, false, msr, 0)
    }

    fn wrmsr(&mut self, cpu: usize, msr: u32, v: u64) -> bool {
        if cpu == self.this_cpu() {
            azos_arch::cpu::wrmsr(msr, v);
            return true;
        }
        remote(cpu, true, msr, v).is_some()
    }
}

/// A target that does not answer (interrupts masked, or stopping) fails the access.
const CALL_TIMEOUT_US: u64 = 250;

/// Free, posted and not yet taken, being run, done.
const FREE: u32 = 0;
const POSTED: u32 = 1;
const RUNNING: u32 = 2;
const DONE: u32 = 3;

/// Phase in the low byte, target CPU above it. One word, so a withdraw and a new post cannot make this CPU run another CPU's access.
const fn word(phase: u32, cpu: usize) -> u32 {
    phase | (cpu as u32) << 8
}
const fn phase(w: u32) -> u32 {
    w & 0xff
}
const _: () = assert!(azos_sched::MAX_CPUS <= 1 << 24, "the target CPU must fit above the phase byte");

struct Call {
    /// Phase and target, packed by [`word`].
    state: AtomicU32,
    write: AtomicBool,
    msr: AtomicU32,
    value: AtomicU64,
    result: AtomicU64,
}

static CALL: Call = Call {
    state: AtomicU32::new(FREE),
    write: AtomicBool::new(false),
    msr: AtomicU32::new(0),
    value: AtomicU64::new(0),
    result: AtomicU64::new(0),
};

/// A write answers 1.
fn remote(cpu: usize, write: bool, msr: u32, value: u64) -> Option<u64> {
    if !pc::is_remote_msr(msr) || !azos_percpu::cpu_online(cpu) {
        return None;
    }
    // One sender: the thermal tick, which holds the board's `STATE` lock.
    debug_assert_eq!(CALL.state.load(Ordering::Relaxed), FREE, "one access in flight");
    CALL.write.store(write, Ordering::Relaxed);
    CALL.msr.store(msr, Ordering::Relaxed);
    CALL.value.store(value, Ordering::Relaxed);
    CALL.state.store(word(POSTED, cpu), Ordering::Release);
    if !apic::send_ipi(cpu, encode::CALL_VECTOR) {
        CALL.state.store(FREE, Ordering::Release);
        return None;
    }
    let end = azos_time::now()
        .saturating_add(CALL_TIMEOUT_US * azos_time::TIMER_FREQ / 1_000_000);
    loop {
        match phase(CALL.state.load(Ordering::Acquire)) {
            DONE => {
                let r = CALL.result.load(Ordering::Relaxed);
                CALL.state.store(FREE, Ordering::Release);
                return Some(r);
            }
            // Withdraw a request nobody took. One already running is waited for.
            POSTED if azos_time::now() >= end => {
                if CALL.state.compare_exchange(word(POSTED, cpu), FREE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    return None;
                }
            }
            _ => core::hint::spin_loop(),
        }
    }
}

/// Interrupt context. Take the access posted for this CPU, if there is one.
pub(crate) fn call_ipi() {
    let me = azos_sched::smp::current_cpu_id();
    if CALL.state.compare_exchange(word(POSTED, me), word(RUNNING, me), Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    let msr = CALL.msr.load(Ordering::Relaxed);
    let result = if !pc::is_remote_msr(msr) {
        0
    } else if CALL.write.load(Ordering::Relaxed) {
        azos_arch::cpu::wrmsr(msr, CALL.value.load(Ordering::Relaxed));
        1
    } else {
        azos_arch::cpu::rdmsr(msr)
    };
    CALL.result.store(result, Ordering::Relaxed);
    CALL.state.store(word(DONE, me), Ordering::Release);
}
