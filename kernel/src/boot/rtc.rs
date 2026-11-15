// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real-time clock at boot (Kconfig `DRV_RTC`): the kernel's one use of the
//! drivers in `azos_rtc`.
//!
//! The drivers are pure: they speak a chip's registers to a window, the ports
//! or a bus they are handed. This file is what only the kernel can do: find
//! the chip, map its window, hold the one device behind a lock, seed the wall
//! clock from it, and host the `Clock` interface's two RTC ops
//! ([`azos_syscall::clock::RtcHost`]).
//!
//! # Where the chip is
//!
//! * riscv64, aarch64: the first hardware-bus device compatible with
//!   `google,goldfish-rtc` (QEMU riscv64) or `arm,pl031` (QEMU aarch64). The
//!   bus only records where it is: the window is **not bound** to a driver,
//!   so it stays mappable by a task that holds its capability (the alarm and
//!   interrupt registers are not ours; this file reads the time and loads it,
//!   nothing else).
//! * x86_64: the CMOS clock on ports 0x70/0x71, unless the FADT says the
//!   machine has none (IAPC_BOOT_ARCH bit 5). Its century register is the one
//!   the FADT's CENTURY names, none when it names none. A machine without the
//!   chip whose firmware does not say so leaves the ports floating, and the
//!   driver says "no device" on its first read.
//! * boards (Kconfig `DRV_RTC_PCF8563`): a PCF8563 on I2C bus
//!   `RTC_PCF8563_I2C_BUS`, looked for by [`install_i2c`] once the I2C
//!   controllers are up.
//!
//! # In ring 3
//!
//! With Kconfig `DRV_RTC_PLACEMENT = ring3` (`rtc-ring3`) none of the above is
//! the kernel's: the chip is `RTCDRV.ELF`'s, and [`ring3`] is this file's
//! other half, the same `RtcHost` over a call to its endpoint, with the same
//! seeding and the same write-ahead record of a set.
//!
//! # Seeding
//!
//! [`install`] reads the chip once. A time that fails the chip's own integrity
//! check (a dead battery, a stopped oscillator) or is before Kconfig
//! `RTC_FLOOR_YEAR` (a battery reset to 2000, a chip nobody ever set) is
//! reported and **not used**: the wall clock stays unset until a reference
//! sets it, and the reference's step writes the chip back. Any other time
//! becomes the wall clock (`azos_syscall::clock::seed_wall`, a recorded step),
//! before the network is up, so the records of the boot carry a date.
//!
//! # Setting
//!
//! A set is an effect of kind `KIND_CLOCK`: with the write-ahead gate
//! (Kconfig `EFFECT_WRITE_AHEAD`) its record is committed before the chip is
//! written. The subject is [`SUBJECT_RTC`]; the SoC frameworks' subjects are
//! `provider << 8 | op` with a small provider index, so provider 0xff is never
//! theirs. `a0` is the clock (`ClockId::REAL`) and `a1` the seconds, saturated
//! to 32 bits like every effect's value.

use azos_rtc::civil::DateTime;
#[cfg(not(feature = "rtc-ring3"))]
use azos_rtc::civil::year_start;
#[cfg(not(feature = "rtc-ring3"))]
use azos_rtc::{Error, Rtc};
#[cfg(all(not(target_arch = "x86_64"), not(feature = "rtc-ring3")))]
use azos_drvkit::Window;
#[cfg(not(feature = "rtc-ring3"))]
use azos_sync::SpinLock;
use azos_syscall::clock::RtcFault;
#[cfg(not(feature = "rtc-ring3"))]
use azos_syscall::clock::RtcHost;

#[cfg(not(feature = "rtc-ring3"))]
use crate::kprintln;

#[cfg(feature = "rtc-ring3")]
mod ring3;
#[cfg(feature = "rtc-ring3")]
pub(crate) use ring3::{install, start};

/// The gate's subject for the RTC (see the module doc).
#[cfg(feature = "effect-gate")]
pub(crate) const SUBJECT_RTC: u16 = 0xff00;

// ── The kernel's side of the drivers: the windows, the ports, the bus ────────

// arch-only: port I/O exists only on x86_64.
/// The PC's I/O ports.
#[cfg(all(target_arch = "x86_64", not(feature = "rtc-ring3")))]
struct PcPorts;

// arch-only: port I/O exists only on x86_64.
#[cfg(all(target_arch = "x86_64", not(feature = "rtc-ring3")))]
impl azos_drvkit::PortIo for PcPorts {
    fn inb(&self, port: u16) -> u8 {
        azos_arch::cpu::inb(port)
    }
    fn outb(&self, port: u16, v: u8) {
        azos_arch::cpu::outb(port, v)
    }
}

/// The PCF8563 over the kernel's I2C master.
#[cfg(all(feature = "rtc-pcf8563", not(feature = "rtc-ring3")))]
type KernelI2c = azos_devif::i2c::I2cDirect<azos_drv_bus::i2c_port::I2cPort>;

// ── The one chip ─────────────────────────────────────────────────────────────

#[cfg(not(feature = "rtc-ring3"))]
enum Chip {
    #[cfg(not(target_arch = "x86_64"))]
    Goldfish(azos_rtc::goldfish::Goldfish<Window>),
    #[cfg(not(target_arch = "x86_64"))]
    Pl031(azos_rtc::pl031::Pl031<Window>),
    #[cfg(target_arch = "x86_64")]
    Cmos(azos_rtc::mc146818::Mc146818<PcPorts>),
    #[cfg(feature = "rtc-pcf8563")]
    Pcf8563(azos_rtc::pcf8563::Pcf8563<KernelI2c>),
}

#[cfg(not(feature = "rtc-ring3"))]
impl Chip {
    fn rtc(&mut self) -> &mut dyn Rtc {
        match self {
            #[cfg(not(target_arch = "x86_64"))]
            Chip::Goldfish(c) => c,
            #[cfg(not(target_arch = "x86_64"))]
            Chip::Pl031(c) => c,
            #[cfg(target_arch = "x86_64")]
            Chip::Cmos(c) => c,
            #[cfg(feature = "rtc-pcf8563")]
            Chip::Pcf8563(c) => c,
        }
    }
}

#[cfg(not(feature = "rtc-ring3"))]
fn fault(e: Error) -> RtcFault {
    match e {
        Error::Lost => RtcFault::Lost,
        Error::Range => RtcFault::Range,
        Error::Bus | Error::NoDevice => RtcFault::Bus,
    }
}

/// The board's RTC. Interrupts off while it is held: the chip is reached from
/// the boot, from the discipline's write-back (a task) and from the `Clock`
/// op, and a CMOS read or an I2C transfer must not be interleaved with another.
#[cfg(not(feature = "rtc-ring3"))]
struct Host(SpinLock<Option<Chip>>);

#[cfg(not(feature = "rtc-ring3"))]
static HOST: Host = Host(SpinLock::new(None));

#[cfg(not(feature = "rtc-ring3"))]
impl RtcHost for Host {
    fn read(&self) -> Result<u64, RtcFault> {
        match self.0.lock_irqsave().as_mut() {
            Some(chip) => chip.rtc().read().map_err(fault),
            None => Err(RtcFault::Bus),
        }
    }

    fn set(&self, unix_secs: u64, tid: u32) -> Result<(), RtcFault> {
        gated_set(unix_secs, tid, || match self.0.lock_irqsave().as_mut() {
            Some(chip) => chip.rtc().set(unix_secs).map_err(fault),
            None => Err(RtcFault::Bus),
        })
    }
}

/// A set of the chip as an effect of kind `KIND_CLOCK`: `write` runs after the
/// effect's record is committed (with Kconfig `EFFECT_WRITE_AHEAD`), and not at
/// all when the gate refuses it. The same record whichever placement holds
/// the chip.
#[inline]
fn gated_set(unix_secs: u64, tid: u32, write: impl FnOnce() -> Result<(), RtcFault>) -> Result<(), RtcFault> {
    #[cfg(feature = "effect-gate")]
    {
        use azos_actuation::effect_gate::{self as gate, Class, Effect, Timing, KIND_CLOCK};
        let e = Effect {
            kind: KIND_CLOCK,
            class: Class::Reversible,
            subject: SUBJECT_RTC,
            tid,
            a0: azos_abi::time::ClockId::REAL.raw(),
            a1: unix_secs.min(u32::MAX as u64) as u32,
        };
        gate::issue(&e, &Timing::NONE, || {
            let r = write();
            let ok = r.is_ok();
            (r, ok)
        })
        .map_err(|_| RtcFault::Refused)?
    }
    #[cfg(not(feature = "effect-gate"))]
    {
        let _ = (unix_secs, tid);
        write()
    }
}

// ── Finding it ───────────────────────────────────────────────────────────────

/// The first hardware-bus device `selector` names, and its window mapped for
/// the kernel (identity: VA = PA).
#[cfg(all(not(target_arch = "x86_64"), not(feature = "rtc-ring3")))]
fn probe_mmio(selector: &str) -> Option<Window> {
    use azos_drv_bus::hwbus::{self, Handle};
    let h = hwbus::resolve(selector)?;
    let (base, size) = hwbus::with(|b| b.get(Handle(h)).map(|s| (s.dev.base, s.dev.size)))?;
    if size == 0 || !crate::boot::map_mmio_region(base as usize, size as usize) {
        return None;
    }
    // SAFETY: the `size` bytes at `base` were just mapped; every register the
    // drivers name is inside the 4 KiB window and 4-aligned.
    Some(unsafe { Window::new(base as usize) })
}

/// The chip this machine has, if any, and how it was found.
#[cfg(not(feature = "rtc-ring3"))]
fn probe() -> Option<(Chip, &'static str)> {
    #[cfg(not(target_arch = "x86_64"))]
    {
        if let Some(w) = probe_mmio("dt:google,goldfish-rtc") {
            let c = azos_rtc::goldfish::Goldfish::new(w);
            return Some((Chip::Goldfish(c), "dt:google,goldfish-rtc"));
        }
        if let Some(w) = probe_mmio("dt:arm,pl031") {
            return match azos_rtc::pl031::Pl031::probe(w) {
                Ok(c) => Some((Chip::Pl031(c), "dt:arm,pl031")),
                Err(_) => {
                    azos_drv_sys::kwarn!("[RTC] the arm,pl031 window answers as no PL031: RTC not used");
                    None
                }
            };
        }
        None
    }
    #[cfg(target_arch = "x86_64")]
    {
        // The FADT says whether there is a chip and where its century is.
        // Without a FADT (no ACPI) the ports are tried: a machine without a
        // CMOS clock leaves them floating, and the driver tells that bus from
        // a chip on its first read (status D reads 0xff where no chip does).
        let fadt = azos_arch::firmware::platform::platform().acpi.fadt;
        if fadt.is_some_and(|f| f.no_cmos_rtc()) {
            kprintln!("[RTC] the FADT says there is no CMOS RTC (IAPC_BOOT_ARCH bit 5)");
            return None;
        }
        // The pair is the kernel's (the index port's bit 7 also masks the
        // NMI): no ring-3 grant may open it.
        azos_arch::ioport::reserve(azos_rtc::mc146818::PORT_INDEX, azos_rtc::mc146818::PORT_DATA);
        let c = azos_rtc::mc146818::Mc146818::new(
            PcPorts,
            fadt.and_then(|f| f.century_register()),
            azos_limits::RTC_UIP_POLLS as u32,
        );
        Some((Chip::Cmos(c), "ports 0x70/0x71"))
    }
}

// ── Bringing it up ───────────────────────────────────────────────────────────

/// `YYYY-MM-DDTHH:MM:SSZ` for the boot line.
struct Utc(u64);

impl core::fmt::Display for Utc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match DateTime::from_epoch(self.0) {
            Some(t) => write!(f, "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", t.year, t.month, t.day, t.hour, t.min, t.sec),
            None => write!(f, "@{}", self.0),
        }
    }
}

/// Install `chip`, read it, and seed the wall clock from it. One boot line.
#[cfg(not(feature = "rtc-ring3"))]
fn bring_up(chip: Chip, via: &str) {
    *HOST.0.lock_irqsave() = Some(chip);
    azos_syscall::clock::install_rtc(&HOST);
    let name = HOST.0.lock_irqsave().as_mut().map_or("?", |c| c.rtc().name());
    let floor = year_start(azos_limits::RTC_FLOOR_YEAR as u16);
    match HOST.read() {
        Ok(t) if t >= floor => {
            if azos_syscall::clock::seed_wall(t) {
                kprintln!("[RTC] {} ({}): {}, the wall clock starts there", name, via, Utc(t));
            } else {
                kprintln!("[RTC] {} ({}): {}, the wall clock was already set", name, via, Utc(t));
            }
        }
        Ok(t) => azos_drv_sys::kwarn!(
            "[RTC] {} ({}): {} is before {} (RTC_FLOOR_YEAR): not used, the wall clock stays unset",
            name, via, Utc(t), azos_limits::RTC_FLOOR_YEAR),
        Err(e) => azos_drv_sys::kwarn!(
            "[RTC] {} ({}): no time ({:?}): the wall clock stays unset", name, via, e),
    }
}

/// Find the board's memory-mapped or port-mapped RTC, seed the wall clock from
/// it, and host the `Clock` interface's RTC ops. After the hardware bus
/// enumerated the machine and the boot's device windows can be mapped, before
/// the network (a reference that steps the clock writes the chip back).
#[cfg(not(feature = "rtc-ring3"))]
pub(crate) fn install() {
    match probe() {
        Some((chip, via)) => bring_up(chip, via),
        // A board with the PCF8563 looks again in `install_i2c`.
        None if cfg!(feature = "rtc-pcf8563") => {}
        None => kprintln!("[RTC] none: the wall clock starts unset"),
    }
}

/// The PCF8563 on `RTC_PCF8563_I2C_BUS`, for a board without a memory-mapped
/// RTC. After the I2C controllers are initialised (`install_board_hw`). A
/// board that already has an RTC keeps it.
#[cfg(all(feature = "rtc-pcf8563", not(feature = "rtc-ring3")))]
pub(crate) fn install_i2c() {
    if HOST.0.lock_irqsave().is_some() {
        return;
    }
    let bus = azos_limits::RTC_PCF8563_I2C_BUS as u8;
    if !azos_drv_bus::i2c::i2c_detect(bus, azos_rtc::pcf8563::ADDR) {
        kprintln!("[RTC] nothing answers i2c.{}.{:#x}: the wall clock starts unset", bus, azos_rtc::pcf8563::ADDR);
        return;
    }
    let chip = Chip::Pcf8563(azos_rtc::pcf8563::Pcf8563::new(azos_devif::i2c::I2cDirect(azos_drv_bus::i2c_port::I2cPort::new(bus, azos_rtc::pcf8563::ADDR))));
    bring_up(chip, "i2c");
}
