// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64 package temperature as a [`SensorBank`].
//!
//! Intel reads the digital thermal sensor MSRs (`coretemp`). AMD Zen reads
//! `THM_TCON_CUR_TMP` over SMN and subtracts the part's Tctl offset. There
//! is one sensor, index 0, the package. Intel uses
//! `IA32_PACKAGE_THERM_STATUS` when the part has package thermal status,
//! otherwise `IA32_THERM_STATUS` of the CPU running the read. The thermal
//! task is pinned, so that is always the same core.
//!
//! An `rdmsr` of an MSR the CPU does not have raises `#GP`, and the kernel
//! has no exception fix-up for it. [`probe`] decides from CPUID that the
//! register exists before anything is read. A hypervisor
//! (`CPUID.1:ECX[31]`) is refused. A virtual CPU reports whatever its host
//! chose, and QEMU TCG has no `coretemp`, no `MSR_TEMPERATURE_TARGET` and
//! no SMU. Intel needs `CPUID.6:EAX[0]` (digital thermal sensor) and a model
//! with `MSR_TEMPERATURE_TARGET` (Nehalem onwards). The first Atoms are
//! left out. The register is not architectural there. AMD and Hygon need a
//! Zen family (17h, 18h, 19h, 1Ah) and a root complex at `00:00.0` that
//! answers with the vendor's own PCI id, behind the SMN index/data pair
//! ([`SMN_INDEX`] / [`SMN_DATA`]).
//!
//! [`Refused`] is the string the kernel prints. With no sensor the framework
//! stays idle (invariant I4). The actuator is the other half of
//! [`crate::sensor::Joined`]. [`crate::x86`] drives HWP or CPPC where the OS
//! may, and refuses where it may not, so heat raises the degrade level and
//! a critical trip requests shutdown instead of capping a clock that will
//! not move.
//!
//! The SMN window is an index register and a data register in the root
//! complex's config space, reached through the legacy 0xCF8/0xCFC port
//! pair. That port pair is itself an address and a data register. Two harts
//! that interleave on either pair touch the wrong register. This sensor
//! never touches the pairs. [`RootComplex::smn_read`] is one call, and the
//! board holds the lock of every config-port user across the index write
//! and the data read.
//!
//! Trip points come from the zones the board declares ([`crate::dt::build`]
//! over a `DtThermal`). The sensor index is 0. An x86_64 machine has no
//! device tree, and the signed topology declares no thermal zones, so the
//! package zone is [`package_zone`]: passive (cap every performance domain
//! that has two OPPs, one step per read), hot, and critical, at
//! `THERMAL_X86_PASSIVE_C`, `THERMAL_X86_HOT_C` and
//! `THERMAL_X86_CRITICAL_C`. There is no ACPI `_TZ`. Cooling maps name
//! domains through the energy model's CPU numbers, with synthetic CPU
//! phandles, because the machine has no CPU nodes.
//!
//! The AMD decode follows Linux `k10temp` / `amd_nb`: `CUR_TEMP` in bits
//! 31:21, in steps of 0.125 C, and -49 C when `CUR_TEMP_RANGE_SEL` (bit 19)
//! is set. The SMN address is 0x59800. The index/data pair is 0x60 / 0x64.
//! The vendored tree has no `drivers/hwmon/k10temp.c` to check this
//! against. `k10temp` may also treat `CUR_TEMP_TJ_SEL` (bits 17:16) equal
//! to 0b11 as that same range select. No Zen part has run this path.

use azos_dtb::{
    DtCooler, DtThermal, DT_THERMAL_MAPS, DT_THERMAL_NAME, DT_THERMAL_NO_LIMIT, DT_TRIP_CRITICAL, DT_TRIP_HOT,
    DT_TRIP_PASSIVE, MAX_CPU_REG,
};
use azos_energy::model::{EnergyModel, MAX_MODEL_CPUS};

use crate::sensor::{SensorBank, SensorError};

/// `IA32_THERM_STATUS`. Bit 31 means the reading is valid. Bits 22:16 are degrees below TjMax.
const MSR_THERM_STATUS: u32 = 0x19c;
/// `MSR_TEMPERATURE_TARGET`. Bits 23:16 are TjMax, degrees Celsius.
const MSR_TEMPERATURE_TARGET: u32 = 0x1a2;
/// `IA32_PACKAGE_THERM_STATUS`, the package-level twin of `IA32_THERM_STATUS`.
const MSR_PACKAGE_THERM_STATUS: u32 = 0x1b1;
/// Valid bit, shared by both status MSRs.
const STATUS_VALID: u64 = 1 << 31;
/// TjMax used when `MSR_TEMPERATURE_TARGET` reads zero. Same fallback Linux uses.
const DEFAULT_TJMAX_MDEG: i32 = 100_000;
/// Lowest TjMax, degrees Celsius, still treated as a real target. Below this, or above [`TJMAX_MAX_C`], the register is not a TjMax and the sensor is refused.
const TJMAX_MIN_C: u32 = 60;
const TJMAX_MAX_C: u32 = 130;

/// `CPUID.6:EAX[0]`, digital thermal sensor present.
const L6_DTS: u32 = 1 << 0;
/// `CPUID.6:EAX[6]`, package thermal status present.
const L6_PTS: u32 = 1 << 6;

/// SMN index register in config space of the root complex (`00:00.0`). [`RootComplex`] performs the access.
pub const SMN_INDEX: u8 = 0x60;
/// SMN data register, paired with [`SMN_INDEX`]. The two are one transaction.
pub const SMN_DATA: u8 = 0x64;
/// `THM_TCON_CUR_TMP` in the SMN space: the current Tctl.
const SMN_THM_TCON_CUR_TMP: u32 = 0x0005_9800;
/// `CUR_TEMP` starts at bit 21 (bits 31:21), in steps of 0.125 C.
const CUR_TEMP_SHIFT: u32 = 21;
/// `CUR_TEMP_RANGE_SEL`. When set, the reading is relative to -49 C.
const CUR_TEMP_RANGE_SEL: u32 = 1 << 19;
const RANGE_SEL_MDEG: i32 = 49_000;
/// PCI vendor id of an AMD root complex.
const PCI_VENDOR_AMD: u16 = 0x1022;
/// PCI vendor id of a Hygon root complex.
const PCI_VENDOR_HYGON: u16 = 0x1d94;

/// CPUID.0 vendor, which picks the sensor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    /// `GenuineIntel`.
    Intel,
    /// `AuthenticAMD`.
    Amd,
    /// `HygonGenuine`.
    Hygon,
    /// Some other vendor string. No sensor here knows it.
    Other,
}

/// What [`probe`] needs from the CPU. The kernel fills it from CPUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86Cpu {
    /// CPUID.0 vendor string.
    pub vendor: Vendor,
    /// Display family (base plus extended).
    pub family: u16,
    /// Display model (base plus extended model).
    pub model: u16,
    /// CPUID.1:ECX[31]. A hypervisor is running this CPU.
    pub hypervisor: bool,
    /// Highest basic CPUID leaf (CPUID.0:EAX).
    pub max_basic_leaf: u32,
    /// CPUID.6:EAX. Zero when the CPU has no leaf 6.
    pub l6_eax: u32,
    /// Brand string from CPUID.0x80000002..4, NUL padded. Zeros when the leaves are absent.
    pub brand: [u8; 48],
}

impl X86Cpu {
    /// Build the probe's view from the words the kernel already read.
    ///
    /// Bit 31 of `l1_ecx` is the hypervisor bit. Pass zero for `l6_eax` when
    /// the CPU has no leaf 6. A max basic leaf below 6 forces it to zero
    /// here as well, so a stale leaf 6 word cannot sneak through.
    pub const fn from_cpuid(
        vendor: Vendor,
        family: u16,
        model: u16,
        l1_ecx: u32,
        max_basic_leaf: u32,
        l6_eax: u32,
        brand: [u8; 48],
    ) -> Self {
        Self {
            vendor,
            family,
            model,
            hypervisor: l1_ecx & (1 << 31) != 0,
            max_basic_leaf,
            l6_eax: if max_basic_leaf >= 6 { l6_eax } else { 0 },
            brand,
        }
    }
}

/// Brand string from CPUID.0x80000002..4. Each leaf is `eax, ebx, ecx, edx`, little endian, NUL padded the way the CPU returns it.
pub fn brand_from_leaves(leaves: [[u32; 4]; 3]) -> [u8; 48] {
    let mut out = [0u8; 48];
    for (i, leaf) in leaves.iter().enumerate() {
        for (j, w) in leaf.iter().enumerate() {
            out[i * 16 + j * 4..][..4].copy_from_slice(&w.to_le_bytes());
        }
    }
    out
}

/// Phandle the package zone gives its sensor. [`crate::runtime::single_sensor`] maps any non-zero phandle with cell 0 to sensor 0.
const PACKAGE_SENSOR: u32 = 1;
/// Hysteresis of every package trip, milli-degrees.
const PACKAGE_HYST_MDEG: u32 = 3_000;
/// Phandle of the passive trip. Hot and critical follow it.
const TRIP_PHANDLE: u32 = 2;
/// Phandle of CPU 0. The machine has no CPU nodes, so the cooling maps invent one per logical CPU and the domain comes from the model's mask.
const CPU_PHANDLE: u32 = 0x100;

/// The one zone of an x86_64 machine: the package, polled every `poll_ms`.
///
/// Passive at `passive_c` caps every domain of `model` that has two OPPs,
/// one step per read. Hot at `hot_c` is degrade level 2. Critical at
/// `critical_c` is level 3 and the orderly shutdown. Temperatures are
/// degrees Celsius. `None` when the three trips are not in ascending order,
/// or `poll_ms` is zero.
pub fn package_zone(model: &EnergyModel, passive_c: u32, hot_c: u32, critical_c: u32, poll_ms: u32) -> Option<DtThermal> {
    if passive_c >= hot_c || hot_c >= critical_c || poll_ms == 0 {
        return None;
    }
    let mut dt = DtThermal::EMPTY;
    let n_cpus = MAX_MODEL_CPUS.min(MAX_CPU_REG);
    for (cpu, p) in dt.cpus[..n_cpus].iter_mut().enumerate() {
        *p = CPU_PHANDLE + cpu as u32;
    }
    dt.n_cpus = n_cpus as u8;
    let z = &mut dt.zones[0];
    let name = b"package";
    debug_assert!(name.len() <= DT_THERMAL_NAME);
    z.name[..name.len()].copy_from_slice(name);
    z.name_len = name.len() as u8;
    z.poll_ms = poll_ms;
    z.poll_passive_ms = poll_ms;
    z.sensor = PACKAGE_SENSOR;
    for (i, (kind, c)) in [(DT_TRIP_PASSIVE, passive_c), (DT_TRIP_HOT, hot_c), (DT_TRIP_CRITICAL, critical_c)].into_iter().enumerate() {
        z.trips[i].phandle = TRIP_PHANDLE + i as u32;
        z.trips[i].temp_mdeg = i32::try_from(c).ok()?.checked_mul(1000)?;
        z.trips[i].hyst_mdeg = PACKAGE_HYST_MDEG;
        z.trips[i].kind = kind;
    }
    z.n_trips = 3;
    // One OPP has nothing to cap, so that domain gets no cooling map.
    let mut n_maps = 0;
    for d in model.domains().iter().filter(|d| d.opps().len() >= 2) {
        let cpu = d.cpus.trailing_zeros() as usize;
        if cpu >= n_cpus || n_maps >= DT_THERMAL_MAPS {
            continue;
        }
        let m = &mut z.maps[n_maps];
        m.trip = TRIP_PHANDLE;
        m.coolers[0] = DtCooler { phandle: CPU_PHANDLE + cpu as u32, min: DT_THERMAL_NO_LIMIT, max: DT_THERMAL_NO_LIMIT };
        m.n_coolers = 1;
        n_maps += 1;
    }
    z.n_maps = n_maps as u8;
    dt.n_zones = 1;
    Some(dt)
}

/// Why [`probe`] found no sensor the kernel can read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A hypervisor is running this CPU.
    Hypervisor,
    /// Not Intel, AMD or Hygon.
    Vendor,
    /// Intel reports no digital thermal sensor, or has no leaf 6.
    NoDts,
    /// Intel model without `MSR_TEMPERATURE_TARGET`, or a TjMax no part has.
    Model,
    /// Not a Zen family. Older AMD parts keep the temperature in a northbridge PCI function, which is not read here.
    Family,
    /// The device at 00:00.0 is not this vendor's root complex.
    NoRoot,
}

impl Refused {
    /// Text the kernel prints on the boot line.
    pub const fn name(self) -> &'static str {
        match self {
            Refused::Hypervisor => "running under a hypervisor",
            Refused::Vendor => "unknown CPU vendor",
            Refused::NoDts => "no digital thermal sensor",
            Refused::Model => "no usable MSR_TEMPERATURE_TARGET",
            Refused::Family => "not a Zen family",
            Refused::NoRoot => "no AMD root complex at 00:00.0",
        }
    }
}

/// Sensor [`probe`] settled on, plus the constants later reads need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Intel `coretemp`.
    Intel {
        /// `IA32_PACKAGE_THERM_STATUS` exists, so read the package rather than one core.
        package: bool,
        /// TjMax, milli-degrees Celsius.
        tjmax_mdeg: i32,
    },
    /// AMD or Hygon Zen, through SMN.
    Smn {
        /// How far Tctl sits above the die, milli-degrees. Zero on parts that report them equal.
        tctl_offset_mdeg: i32,
    },
}

/// Root complex at PCI `00:00.0`. The vendor id says whose it is. The SMN window sits behind it.
pub trait RootComplex {
    /// PCI vendor id of `00:00.0`. `0xffff` when the device is absent, or this build has no config-space access.
    fn vendor_id(&self) -> u16;
    /// SMN register at `addr`: write [`SMN_INDEX`], then read [`SMN_DATA`],
    /// with no other hart's config access and no other SMN user in between.
    ///
    /// All ones when there is nothing behind the pair.
    fn smn_read(&mut self, addr: u32) -> u32;
}

/// `rdmsr` for an MSR [`probe`] has already established this CPU has.
pub trait MsrBus {
    /// Read MSR `msr` on the CPU executing the call.
    fn rdmsr(&mut self, msr: u32) -> u64;
}

/// Intel parts whose TjMax comes from `MSR_TEMPERATURE_TARGET`: family above 6, and family 6 from Nehalem (0x1a) on.
///
/// Bonnell and Saltwell (0x1c, 0x26, 0x27, 0x35, 0x36) are out. The MSR is not architectural there, and Linux uses a model table instead.
const fn intel_has_temperature_target(family: u16, model: u16) -> bool {
    if family > 6 {
        return true;
    }
    family == 6 && model >= 0x1a && !matches!(model, 0x1c | 0x26 | 0x27 | 0x35 | 0x36)
}

/// How far Tctl sits above the die, milli-degrees.
///
/// Family 17h parts whose control temperature is offset (the first Ryzens
/// and Threadrippers) are matched by brand-string prefix, the same prefixes
/// Linux `k10temp` uses. Every other part reports Tctl equal to the die.
pub fn tctl_offset_mdeg(family: u16, brand: &[u8]) -> i32 {
    const TABLE: [(&[u8], i32); 6] = [
        (b"AMD Ryzen 5 1600X", 20_000),
        (b"AMD Ryzen 7 1700X", 20_000),
        (b"AMD Ryzen 7 1800X", 20_000),
        (b"AMD Ryzen 7 2700X", 10_000),
        (b"AMD Ryzen Threadripper 19", 27_000),
        (b"AMD Ryzen Threadripper 29", 27_000),
    ];
    if family != 0x17 {
        return 0;
    }
    let start = brand.iter().position(|&b| b != b' ' && b != 0).unwrap_or(brand.len());
    let brand = &brand[start..];
    TABLE.iter().find(|(id, _)| brand.starts_with(id)).map_or(0, |&(_, off)| off)
}

/// Which sensor this machine has, from CPUID and the one register or device that confirms it.
///
/// The only MSR read is `MSR_TEMPERATURE_TARGET`, and only after the model
/// check says the CPU has it. Anything else would be a `#GP` the kernel
/// cannot fix up.
pub fn probe<M: MsrBus, R: RootComplex>(cpu: &X86Cpu, msr: &mut M, root: &R) -> Result<Kind, Refused> {
    if cpu.hypervisor {
        return Err(Refused::Hypervisor);
    }
    match cpu.vendor {
        Vendor::Intel => {
            if cpu.max_basic_leaf < 6 || cpu.l6_eax & L6_DTS == 0 {
                return Err(Refused::NoDts);
            }
            if !intel_has_temperature_target(cpu.family, cpu.model) {
                return Err(Refused::Model);
            }
            let tjmax_c = ((msr.rdmsr(MSR_TEMPERATURE_TARGET) >> 16) & 0xff) as u32;
            let tjmax_mdeg = match tjmax_c {
                0 => DEFAULT_TJMAX_MDEG,
                TJMAX_MIN_C..=TJMAX_MAX_C => tjmax_c as i32 * 1000,
                _ => return Err(Refused::Model),
            };
            Ok(Kind::Intel { package: cpu.l6_eax & L6_PTS != 0, tjmax_mdeg })
        }
        Vendor::Amd | Vendor::Hygon => {
            if !matches!(cpu.family, 0x17..=0x1a) {
                return Err(Refused::Family);
            }
            let want = if cpu.vendor == Vendor::Amd { PCI_VENDOR_AMD } else { PCI_VENDOR_HYGON };
            if root.vendor_id() != want {
                return Err(Refused::NoRoot);
            }
            Ok(Kind::Smn { tctl_offset_mdeg: tctl_offset_mdeg(cpu.family, &cpu.brand) })
        }
        Vendor::Other => Err(Refused::Vendor),
    }
}

/// Milli-degrees from an Intel status MSR. `None` when the valid bit is clear.
const fn intel_mdeg(status: u64, tjmax_mdeg: i32) -> Option<i32> {
    if status & STATUS_VALID == 0 {
        return None;
    }
    let below = ((status >> 16) & 0x7f) as i32;
    Some(tjmax_mdeg - below * 1000)
}

/// Die temperature, milli-degrees, from `THM_TCON_CUR_TMP`.
///
/// `None` for all-ones (nothing behind the SMN pair) or zero (no conversion yet).
const fn amd_mdeg(reg: u32, tctl_offset_mdeg: i32) -> Option<i32> {
    if reg == 0 || reg == u32::MAX {
        return None;
    }
    let mut tctl = (reg >> CUR_TEMP_SHIFT) as i32 * 125;
    if reg & CUR_TEMP_RANGE_SEL != 0 {
        tctl -= RANGE_SEL_MDEG;
    }
    Some(tctl - tctl_offset_mdeg)
}

/// Package temperature sensor of an x86_64 machine.
pub struct X86Sensor<M, R> {
    kind: Kind,
    msr: M,
    root: R,
}

impl<M: MsrBus, R: RootComplex> X86Sensor<M, R> {
    /// Sensor of the kind [`probe`] returned, over the board's MSR and root-complex access.
    pub const fn new(kind: Kind, msr: M, root: R) -> Self {
        Self { kind, msr, root }
    }
}

impl<M: MsrBus, R: RootComplex> SensorBank for X86Sensor<M, R> {
    /// Sensor 0, the package, milli-degrees Celsius.
    ///
    /// [`SensorError::Invalid`] when Intel's valid bit is clear, or the AMD register is zero or all ones.
    fn read_mdeg(&mut self, sensor: u8) -> Result<i32, SensorError> {
        if sensor != 0 {
            return Err(SensorError::Absent);
        }
        match self.kind {
            Kind::Intel { package, tjmax_mdeg } => {
                let status = self.msr.rdmsr(if package { MSR_PACKAGE_THERM_STATUS } else { MSR_THERM_STATUS });
                intel_mdeg(status, tjmax_mdeg).ok_or(SensorError::Invalid)
            }
            Kind::Smn { tctl_offset_mdeg } => {
                let reg = self.root.smn_read(SMN_THM_TCON_CUR_TMP);
                amd_mdeg(reg, tctl_offset_mdeg).ok_or(SensorError::Invalid)
            }
        }
    }
}
