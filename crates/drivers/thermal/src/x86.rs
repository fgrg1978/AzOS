// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64 OPP actuator and RAPL package-energy meter.
//!
//! Temperature is [`crate::x86_sensor`]. This half is the `A` of
//! [`crate::sensor::Joined`]. Which interface the CPU has comes from
//! `azos_arch::cpu::pstate::probe` (CPUID, vendor, model, and never a
//! hypervisor). The kernel passes a [`Platform`]: a local `rdmsr`, or a
//! function-call IPI onto another CPU. Host tests run the same arithmetic
//! on a fake CPU.
//!
//! Each logical CPU gets its own min and max performance level (Intel
//! `IA32_HWP_REQUEST`, AMD `MSR_AMD_CPPC_REQ`). A performance core and an
//! efficiency core do not share a scale, so the level comes from that CPU's
//! own capabilities register. HWP is turned on through `IA32_PM_ENABLE`,
//! which sticks until reset, or CPPC is enabled, before that read. The
//! manuals require the enable first. A capabilities word of zero means
//! firmware kept control, and that CPU is refused.
//!
//! Frequency maps linearly from the domain's slowest and fastest OPP onto
//! `[lowest, highest]`, rounded up, so the level is never under the OPP the
//! deadline floor was expressed as. The fastest OPP opens the whole range
//! and sets the desired level to 0, which lets the hardware choose. That is
//! the state from before anything here ran, and it is what [`boot_khz`]
//! restores. Any other OPP pins min and max to the same level. The write is
//! read back. A CPU that did not keep it (package control, a locked
//! register) is refused. Energy-performance preference and the activity
//! window stay as firmware set them.
//!
//! `azos_energy::thermal::Thermal::limit` has already applied the heat cap
//! and the real-time and safety floors, so [`OppActuator::set_opp`] only
//! ever sees an OPP at or above the floor, inside `[lowest, highest]`.
//! [`Perf::None`] refuses every request ([`ActuateError::Unsupported`]) and
//! the runtime raises the degrade level.
//!
//! [`X86Pstate::energy`] reads the package energy counter, a 32-bit count of
//! `1 / 2^ESU` joules (`ESU` in bits 12:8 of the power-unit MSR), and folds
//! wraps into a microjoule total. The thermal task samples it once a tick.
//! The total and the mean power of the last interval show up under
//! `thermal/` in the introspection tree.

use azos_energy::model::{EnergyModel, Opp, MAX_DOMAINS, MAX_MODEL_CPUS};
use azos_energy::opp::{ActuateError, OppActuator};

/// Intel RAPL power unit. The energy scale sits in bits 12:8.
pub const MSR_RAPL_POWER_UNIT: u32 = 0x606;
/// Intel package energy, a 32-bit count in units of that scale.
pub const MSR_PKG_ENERGY_STATUS: u32 = 0x611;
/// `IA32_PM_ENABLE`. Bit 0 turns HWP on, and the bit sticks until reset.
pub const IA32_PM_ENABLE: u32 = 0x770;
/// Intel HWP capabilities. [`PerfRange::from_hwp`] has the field layout.
pub const IA32_HWP_CAPABILITIES: u32 = 0x771;
/// Intel HWP request: minimum, maximum, desired level, preference, activity window.
pub const IA32_HWP_REQUEST: u32 = 0x774;
/// AMD RAPL power unit. Same energy-scale field as the Intel register.
pub const MSR_AMD_RAPL_POWER_UNIT: u32 = 0xC001_0299;
/// AMD package energy, a 32-bit count like the Intel one.
pub const MSR_AMD_PKG_ENERGY_STATUS: u32 = 0xC001_029B;
/// AMD CPPC capabilities. [`PerfRange::from_cppc`] has the field layout.
pub const MSR_AMD_CPPC_CAP1: u32 = 0xC001_02B0;
/// AMD CPPC enable. Bit 0 is the OS's to set. HWP's enable, once written, sticks until reset.
pub const MSR_AMD_CPPC_ENABLE: u32 = 0xC001_02B1;
/// AMD CPPC request: maximum, minimum, desired level, preference.
pub const MSR_AMD_CPPC_REQ: u32 = 0xC001_02B3;

/// MSRs a function-call IPI may touch on another CPU.
///
/// Only the actuator's registers. The IPI handler runs in interrupt context
/// on a CPU that did not ask for the access. The meter's registers are
/// package-wide and are read on the CPU that runs the tick.
pub const fn is_remote_msr(msr: u32) -> bool {
    matches!(
        msr,
        IA32_PM_ENABLE | IA32_HWP_CAPABILITIES | IA32_HWP_REQUEST | MSR_AMD_CPPC_CAP1 | MSR_AMD_CPPC_ENABLE | MSR_AMD_CPPC_REQ
    )
}

/// Which level interface the probe found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Perf {
    /// Nothing to program. Every request is `Unsupported`, as with [`azos_energy::opp::NoActuator`].
    None,
    /// Intel HWP.
    Hwp,
    /// AMD CPPC.
    Cppc,
}

/// Which package energy counter the probe found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meter {
    /// No counter the thermal task can sample.
    None,
    /// Intel RAPL.
    Intel,
    /// AMD RAPL.
    Amd,
}

/// Probe result, in this module's names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hw {
    /// How a level is requested, if it can be.
    pub perf: Perf,
    /// How package energy is counted, if it is.
    pub meter: Meter,
}

/// How the kernel lets the board reach a CPU. `cpu` is a logical CPU number from the energy model's masks.
pub trait Platform {
    /// Logical CPU the caller is running on.
    fn this_cpu(&self) -> usize;
    /// Whether `cpu` is up. An offline CPU cannot take a request.
    fn cpu_online(&self, cpu: usize) -> bool;
    /// `rdmsr` on `cpu`. `None` if it did not answer in time.
    ///
    /// Another CPU is only asked for an MSR [`is_remote_msr`] allows.
    fn rdmsr(&mut self, cpu: usize, msr: u32) -> Option<u64>;
    /// `wrmsr` on `cpu`. False if the write did not land.
    fn wrmsr(&mut self, cpu: usize, msr: u32, v: u64) -> bool;
}

/// One CPU's performance levels. Unitless. HWP and CPPC are both 8-bit, and each part has its own scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerfRange {
    /// Slowest level the part will run.
    pub lowest: u8,
    /// Fastest level, the top of its turbo.
    pub highest: u8,
}

impl PerfRange {
    /// Decode `IA32_HWP_CAPABILITIES`: highest 7:0, guaranteed 15:8, most efficient 23:16, lowest 31:24.
    ///
    /// Zero, or a lowest above the highest, means HWP was not handed to the OS.
    pub const fn from_hwp(caps: u64) -> Option<Self> {
        Self::checked((caps >> 24) as u8, caps as u8)
    }

    /// Decode `MSR_AMD_CPPC_CAP1`: highest 31:24, nominal 23:16, lowest non-linear 15:8, lowest 7:0.
    pub const fn from_cppc(cap1: u64) -> Option<Self> {
        Self::checked(cap1 as u8, (cap1 >> 24) as u8)
    }

    const fn checked(lowest: u8, highest: u8) -> Option<Self> {
        if lowest == 0 || highest == 0 || lowest > highest { None } else { Some(Self { lowest, highest }) }
    }

    /// Level for `khz` when the domain's `slow..=fast` kHz is laid on `[lowest, highest]`.
    ///
    /// Linear, rounded up, then clamped, so the request never sits under the OPP. A domain with one OPP (`fast <= slow`) is `highest`.
    pub const fn level_for(&self, khz: u32, slow: u32, fast: u32) -> u8 {
        if fast <= slow || khz >= fast {
            return self.highest;
        }
        if khz <= slow {
            return self.lowest;
        }
        let span = (self.highest - self.lowest) as u64;
        let num = (khz - slow) as u64 * span;
        let den = (fast - slow) as u64;
        self.lowest + ((num + den - 1) / den) as u8
    }
}

/// `IA32_HWP_REQUEST` with minimum and maximum set and the desired level left at zero, so the hardware chooses between them.
///
/// Energy-performance preference and the activity window stay as `cur` has
/// them. Package control (bit 42) is cleared. With it set the CPU follows
/// the package register and ignores this one.
pub const fn hwp_request(cur: u64, min: u8, max: u8) -> u64 {
    const KEEP: u64 = !(0x00FF_FFFF | 1 << 42);
    cur & KEEP | min as u64 | (max as u64) << 8
}

/// `MSR_AMD_CPPC_REQ` with the same split: maximum 7:0, minimum 15:8, desired 23:16 left at zero, preference 31:24 kept.
pub const fn cppc_request(cur: u64, min: u8, max: u8) -> u64 {
    const KEEP: u64 = !0x00FF_FFFF;
    cur & KEEP | max as u64 | (min as u64) << 8
}

/// Low 16 bits of a request, where min and max live on both HWP and CPPC
/// (the two pack them in opposite order). The read-back compares only this.
const fn request_window(v: u64) -> u16 {
    v as u16
}

/// Turn on level control for `cpu` and read its capabilities.
///
/// HWP's enable sticks until reset. CPPC's enable is the OS's to set.
/// `Refused` if the enable does not stay on, or the register is not a
/// capability. A CPU that did not answer is `Fault`, and may answer on a
/// later tick. The scheduler reads core capacity from `highest` of the same range.
pub fn read_range<P: Platform>(p: &mut P, cpu: usize, perf: Perf) -> Result<PerfRange, ActuateError> {
    let (enable, caps, from): (u32, u32, fn(u64) -> Option<PerfRange>) = match perf {
        Perf::Hwp => (IA32_PM_ENABLE, IA32_HWP_CAPABILITIES, PerfRange::from_hwp),
        Perf::Cppc => (MSR_AMD_CPPC_ENABLE, MSR_AMD_CPPC_CAP1, PerfRange::from_cppc),
        Perf::None => return Err(ActuateError::Unsupported),
    };
    let on = p.rdmsr(cpu, enable).ok_or(ActuateError::Fault(NO_ANSWER))?;
    if on & 1 == 0 {
        if !p.wrmsr(cpu, enable, on | 1) {
            return Err(ActuateError::Fault(NO_ANSWER));
        }
        if p.rdmsr(cpu, enable).ok_or(ActuateError::Fault(NO_ANSWER))? & 1 == 0 {
            return Err(ActuateError::Refused);
        }
    }
    let word = p.rdmsr(cpu, caps).ok_or(ActuateError::Fault(NO_ANSWER))?;
    from(word).ok_or(ActuateError::Refused)
}

/// OPP a domain is on before this framework has programmed it.
///
/// Firmware leaves the whole range open. HWP and CPPC both reset to the
/// hardware choosing between lowest and highest, which is the domain's
/// fastest OPP, and the point a lifted cap returns to. Neither request
/// register can be read to check that before the enable bit is set
/// (`IA32_HWP_REQUEST` raises #GP until `IA32_PM_ENABLE`), so the fastest
/// OPP is an assumption. A CPU with no level interface has no clock this
/// framework can name.
pub fn boot_khz(hw: Hw, model: &EnergyModel, domain: usize) -> Option<u32> {
    if hw.perf == Perf::None {
        return None;
    }
    model.domains().get(domain).and_then(|d| d.opps().last()).map(|o| o.freq_khz)
}

/// Package energy counter, tracked across its 32-bit wrap.
#[derive(Clone, Copy, Debug)]
pub struct Rapl {
    esu: u8,
    last: u32,
    /// Counts added up since the first sample, in the counter's own units.
    counts: u64,
}

/// One sample of the package counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Energy {
    /// Energy since the first sample, microjoules.
    pub total_uj: u64,
    /// Mean power over the last interval, milliwatts. Zero on the first sample, which has no interval yet.
    pub power_mw: u32,
}

impl Rapl {
    /// Counter whose energy unit is bits 12:8 of `unit` (`1 / 2^ESU` joules) and whose first reading is `first`.
    ///
    /// `None` for an `ESU` of 0. No part ships that, so a zero there means the register was not a power unit.
    pub const fn new(unit: u64, first: u32) -> Option<Self> {
        let esu = ((unit >> 8) & 0x1F) as u8;
        if esu == 0 { None } else { Some(Self { esu, last: first, counts: 0 }) }
    }

    /// Fold in `raw`, taken `dt_ms` after the previous sample.
    ///
    /// One wrap per interval is the assumption. At the power a package draws, the counter takes hours to wrap.
    pub fn sample(&mut self, raw: u32, dt_ms: u64) -> Energy {
        let d = raw.wrapping_sub(self.last);
        self.last = raw;
        self.counts += d as u64;
        let to_uj = |c: u64| ((c as u128 * 1_000_000) >> self.esu) as u64;
        let power_mw = if dt_ms == 0 { 0 } else { (to_uj(d as u64) / dt_ms).min(u32::MAX as u64) as u32 };
        Energy { total_uj: to_uj(self.counts), power_mw }
    }
}

/// `ETIMEDOUT`. The CPU did not answer the register access.
const NO_ANSWER: i32 = -110;

/// What is known so far about one CPU's level request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CpuPerf {
    /// Not looked at yet.
    Unprobed,
    /// Enabled, with this range.
    Ready(PerfRange),
    /// Firmware kept control, or the register refused. Not asked again.
    Unusable,
}

/// Actuator and meter state the kernel keeps across ticks. A tick pairs it with a [`Platform`] in an [`Actuator`].
pub struct X86Pstate {
    hw: Hw,
    dom_cpus: [u64; MAX_DOMAINS],
    /// Slowest and fastest OPP of each domain, kHz.
    dom_khz: [(u32, u32); MAX_DOMAINS],
    cpu: [CpuPerf; MAX_MODEL_CPUS],
    rapl: Option<Rapl>,
    /// The meter has been looked for. A miss is not retried.
    rapl_tried: bool,
    last_sample_ms: Option<u64>,
    energy: Energy,
    /// Level requests a CPU kept.
    pub applied: u32,
    /// Level requests a CPU refused or could not take.
    pub refused: u32,
}

impl X86Pstate {
    /// State for `model`'s domains. Per-CPU ranges are filled in on the first request that needs them.
    pub fn new(hw: Hw, model: &EnergyModel) -> Self {
        let mut dom_cpus = [0; MAX_DOMAINS];
        let mut dom_khz = [(0, 0); MAX_DOMAINS];
        for (i, d) in model.domains().iter().enumerate().take(MAX_DOMAINS) {
            dom_cpus[i] = d.cpus;
            let o = d.opps();
            dom_khz[i] = (o.first().map_or(0, |o| o.freq_khz), o.last().map_or(0, |o| o.freq_khz));
        }
        Self {
            hw,
            dom_cpus,
            dom_khz,
            cpu: [CpuPerf::Unprobed; MAX_MODEL_CPUS],
            rapl: None,
            rapl_tried: false,
            last_sample_ms: None,
            energy: Energy::default(),
            applied: 0,
            refused: 0,
        }
    }

    /// Probe result this state was built from.
    pub fn hw(&self) -> Hw {
        self.hw
    }

    /// Actuator for one tick, using `platform` to reach the CPUs.
    pub fn actuator<P: Platform>(&mut self, platform: P) -> Actuator<'_, P> {
        Actuator { state: self, platform }
    }

    /// Last sample [`Self::energy`] stored.
    pub fn last_energy(&self) -> Energy {
        self.energy
    }

    /// Range of `cpu`, once level control is on and the capabilities read as a real range.
    pub fn range(&self, cpu: usize) -> Option<PerfRange> {
        match self.cpu.get(cpu) {
            Some(CpuPerf::Ready(r)) => Some(*r),
            _ => None,
        }
    }

    /// Sample the package counter at `now_ms`.
    ///
    /// The first call reads the unit and the first count. A part with no
    /// counter, or whose registers do not read, is not looked at again.
    pub fn energy<P: Platform>(&mut self, p: &mut P, now_ms: u64) -> Option<Energy> {
        let (unit_msr, status_msr) = match self.hw.meter {
            Meter::None => return None,
            Meter::Intel => (MSR_RAPL_POWER_UNIT, MSR_PKG_ENERGY_STATUS),
            Meter::Amd => (MSR_AMD_RAPL_POWER_UNIT, MSR_AMD_PKG_ENERGY_STATUS),
        };
        let cpu = p.this_cpu();
        if self.rapl.is_none() {
            if self.rapl_tried {
                return None;
            }
            self.rapl_tried = true;
            let unit = p.rdmsr(cpu, unit_msr)?;
            let first = p.rdmsr(cpu, status_msr)? as u32;
            self.rapl = Rapl::new(unit, first);
            self.last_sample_ms = Some(now_ms);
            return self.rapl.map(|_| self.energy);
        }
        let raw = p.rdmsr(cpu, status_msr)? as u32;
        let dt = now_ms.saturating_sub(self.last_sample_ms.unwrap_or(now_ms));
        self.last_sample_ms = Some(now_ms);
        self.energy = self.rapl.as_mut()?.sample(raw, dt);
        Some(self.energy)
    }

    /// Range of `cpu`, from the cache. `Unusable` is not probed again.
    fn bring_up<P: Platform>(&mut self, p: &mut P, cpu: usize) -> Result<PerfRange, ActuateError> {
        match self.cpu.get(cpu) {
            Some(CpuPerf::Ready(r)) => return Ok(*r),
            Some(CpuPerf::Unusable) | None => return Err(ActuateError::Unsupported),
            Some(CpuPerf::Unprobed) => {}
        }
        match read_range(p, cpu, self.hw.perf) {
            Ok(r) => {
                self.cpu[cpu] = CpuPerf::Ready(r);
                Ok(r)
            }
            Err(ActuateError::Refused) => {
                self.cpu[cpu] = CpuPerf::Unusable;
                Err(ActuateError::Refused)
            }
            Err(e) => Err(e),
        }
    }

    /// Write `[min, max]` and refuse the CPU if the low 16 bits did not stick.
    fn request<P: Platform>(&mut self, p: &mut P, cpu: usize, min: u8, max: u8) -> Result<(), ActuateError> {
        let (msr, build): (u32, fn(u64, u8, u8) -> u64) = match self.hw.perf {
            Perf::Hwp => (IA32_HWP_REQUEST, hwp_request),
            Perf::Cppc => (MSR_AMD_CPPC_REQ, cppc_request),
            Perf::None => return Err(ActuateError::Unsupported),
        };
        let cur = p.rdmsr(cpu, msr).ok_or(ActuateError::Fault(NO_ANSWER))?;
        let want = build(cur, min, max);
        if !p.wrmsr(cpu, msr, want) {
            return Err(ActuateError::Fault(NO_ANSWER));
        }
        let kept = p.rdmsr(cpu, msr).ok_or(ActuateError::Fault(NO_ANSWER))?;
        if request_window(kept) != request_window(want) {
            return Err(ActuateError::Refused);
        }
        Ok(())
    }
}

/// One tick's actuator: the kept state plus the kernel's access to the CPUs. This is the `A` of [`crate::sensor::Joined`].
pub struct Actuator<'a, P> {
    state: &'a mut X86Pstate,
    platform: P,
}

impl<P: Platform> OppActuator for Actuator<'_, P> {
    fn set_opp(&mut self, domain: usize, opp: &Opp) -> Result<(), ActuateError> {
        let st = &mut *self.state;
        if st.hw.perf == Perf::None || domain >= MAX_DOMAINS || st.dom_cpus[domain] == 0 {
            return Err(ActuateError::Unsupported);
        }
        let (slow, fast) = st.dom_khz[domain];
        let release = opp.freq_khz >= fast;
        let mut first_err = None;
        let mut done = 0u32;
        for cpu in 0..MAX_MODEL_CPUS {
            if st.dom_cpus[domain] & 1u64 << cpu == 0 || !self.platform.cpu_online(cpu) {
                continue;
            }
            let step = st.bring_up(&mut self.platform, cpu).and_then(|r| {
                let (min, max) = if release {
                    (r.lowest, r.highest)
                } else {
                    let l = r.level_for(opp.freq_khz, slow, fast);
                    (l, l)
                };
                st.request(&mut self.platform, cpu, min, max)
            });
            match step {
                Ok(()) => {
                    done += 1;
                    st.applied += 1;
                }
                Err(e) => {
                    st.refused += 1;
                    first_err.get_or_insert(e);
                }
            }
        }
        // Every online CPU in the domain has to take the request. A partial
        // move is a failure, and the runtime raises the level. The next
        // request starts from each CPU's read-back.
        match (first_err, done) {
            (None, 0) => Err(ActuateError::Refused),
            (None, _) => Ok(()),
            (Some(e), _) => Err(e),
        }
    }
}
