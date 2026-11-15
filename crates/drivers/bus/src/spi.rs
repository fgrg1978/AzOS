// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// SPI master: the `Spi` interface (`SpiPort`, below) over the board's
/// controllers.
///
/// - Kconfig `SPI_PL022` / `SPI_DESIGNWARE`: the PL022 (`spi_pl022.rs`, the
///   VisionFive 2's) and the DesignWare APB SSI (`spi_dw.rs`, the Raspberry
///   Pi 5 RP1's) the hardware bus binds from the device tree, numbered in
///   bind order (`board`). Both unverified on silicon.
/// - A VisionFive 2, SpacemiT K1 or Raspberry Pi 5 build without them: no
///   controller, every call fails (`none`). The K1's own SPI (`spacemit,k1-spi`) has no
///   driver: no reference for its registers is in the tree.
/// - Everywhere else: an in-memory simulation with two devices (`sim`).
pub const SPI_MAX_DEVICES: usize = 8;

/// What the data calls (`spi_transfer`, `spi_write`, `spi_read`) return when a
/// transfer in flight owns the bus: not a fault, the caller may retry.
pub const SPI_BUSY: i32 = -2;

/// What the data calls return when the caller waited for a bus another
/// transfer owned and its bound passed (Kconfig `SPI_BUS_WAIT`): the caller
/// may retry, the transfer was not started.
pub const SPI_WAIT_TIMEOUT: i32 = -3;

/// The `wait_us` of a caller that takes the build's own bound
/// (`SPI_BUS_WAIT_US`, `spi_ctl::Policy::wait_bound_us`).
pub const SPI_WAIT_BUILD: u32 = u32::MAX;

/// Whether a refused clock request (`set_speed`) is final: a rate below the
/// floor is not retried at the port's default clock, which the part may not
/// take. Any other refusal keeps the clock the port has.
pub fn clock_refusal_is_final(code: u32) -> bool {
    code == azos_devif::outcome::BAD_ARGUMENT && !cfg!(feature = "spi-floor-fallback-canary")
}

/// Why `spi_apply` did not program a setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The rate is below the Kconfig `SPI_MIN_SCLK_HZ` floor.
    Floor,
    /// A transfer in flight owns the bus.
    Busy,
    /// A transfer in flight owned the bus past the caller's wait bound.
    Timeout,
    /// The controller cannot (or no controller).
    Other,
}

#[derive(Clone, Copy)]
pub struct SpiDevice {
    pub bus:  u8,
    pub cs:   u8,
    pub regs: [u8; 256],
}

impl SpiDevice {
    pub const fn new() -> Self {
        SpiDevice { bus: 0, cs: 0, regs: [0u8; 256] }
    }
}

// ── QEMU: in-memory simulation ────────────────────────────────────────────────

#[cfg(not(any(feature = "starfive", feature = "spacemit", feature = "rpi5", feature = "spi-pl022", feature = "spi-dw")))]
mod sim {
    use super::*;
    use azos_sync::SpinLock;

    /// The simulated controller's clock ceiling, Hz: below the interface's
    /// [`azos_devif::spi::SPEED_MAX_HZ`], as a real controller's is (it divides
    /// its peripheral clock).
    pub const SIM_SPEED_CEILING_HZ: u32 = 25_000_000;

    /// A transfer reaches the devices this module serves.
    pub const SPI_CONTROLLER_DRIVEN: bool = true;

    /// What the controller was last programmed with: the bus is shared, so
    /// the last chip select to configure it decides how the next transfer
    /// clocks.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Programmed {
        pub bus:  u8,
        pub cs:   u8,
        pub mode: u8,
        pub hz:   u32,
        pub held: bool,
    }

    struct SpiState {
        devices:    [SpiDevice; SPI_MAX_DEVICES],
        count:      usize,
        init:       bool,
        programmed: Option<Programmed>,
    }

    impl SpiState {
        const fn new() -> Self {
            SpiState { devices: [SpiDevice::new(); SPI_MAX_DEVICES], count: 0, init: false, programmed: None }
        }

        fn find(&self, bus: u8, cs: u8) -> Option<usize> {
            for i in 0..self.count {
                if self.devices[i].bus == bus && self.devices[i].cs == cs {
                    return Some(i);
                }
            }
            None
        }
    }

    static SPI: SpinLock<SpiState> = SpinLock::new(SpiState::new());

    pub fn spi_init() {
        let mut state = SPI.lock();
        if state.init { return; }

        // Simulated SPI flash (W25Q32) at bus=0 cs=0
        // JEDEC ID: 0xEF (Winbond), 0x40 (SPI flash), 0x16 (32Mbit)
        if state.count < SPI_MAX_DEVICES {
            let i = state.count;
            state.devices[i].bus  = 0;
            state.devices[i].cs   = 0;
            state.devices[i].regs[0] = 0xEF; // Manufacturer ID
            state.devices[i].regs[1] = 0x40; // Memory type
            state.devices[i].regs[2] = 0x16; // Capacity (32Mbit)
            state.devices[i].regs[3] = 0xFF; // Status register default
            state.count += 1;
        }

        // Simulated SPI LIDAR placeholder at bus=0 cs=1
        if state.count < SPI_MAX_DEVICES {
            let i = state.count;
            state.devices[i].bus  = 0;
            state.devices[i].cs   = 1;
            state.devices[i].regs[0] = 0xA0; // LIDAR device ID
            state.devices[i].regs[1] = 0x01; // firmware version
            state.count += 1;
        }

        state.init = true;
        azos_drv_sys::kprintln!("[SPI] Initialized (simulated, {} devices)", state.count);
    }

    /// Full-duplex SPI transfer: write `tx` and simultaneously read into `rx`.
    ///
    /// Simulation: writes tx bytes to device register file starting at offset 0,
    /// then copies from register file into rx.
    pub fn spi_transfer(bus: u8, cs: u8, tx: &[u8], rx: &mut [u8], _wait_us: u32) -> i32 {
        let mut state = SPI.lock();
        match state.find(bus, cs) {
            Some(i) => {
                // Write tx bytes into device registers
                for (j, &b) in tx.iter().enumerate() {
                    if j < 256 { state.devices[i].regs[j] = b; }
                }
                // Read device registers into rx
                for (j, b) in rx.iter_mut().enumerate() {
                    *b = state.devices[i].regs[j & 0xFF];
                }
                0
            }
            None => -1,
        }
    }

    /// Write-only SPI transaction.
    pub fn spi_write(bus: u8, cs: u8, data: &[u8], _wait_us: u32) -> i32 {
        let mut state = SPI.lock();
        match state.find(bus, cs) {
            Some(i) => {
                for (j, &b) in data.iter().enumerate() {
                    if j < 256 { state.devices[i].regs[j] = b; }
                }
                0
            }
            None => -1,
        }
    }

    /// Read from a device register via SPI.
    ///
    /// Sends register address, then reads `buf.len()` bytes starting from that register.
    pub fn spi_read(bus: u8, cs: u8, reg: u8, buf: &mut [u8], _wait_us: u32) -> i32 {
        let state = SPI.lock();
        match state.find(bus, cs) {
            Some(i) => {
                for (j, b) in buf.iter_mut().enumerate() {
                    *b = state.devices[i].regs[(reg as usize + j) & 0xFF];
                }
                buf.len() as i32
            }
            None => -1,
        }
    }

    /// Detect whether a device is present at bus/cs.
    pub fn spi_detect(bus: u8, cs: u8) -> bool {
        SPI.lock().find(bus, cs).is_some()
    }

    /// The simulation frames any length.
    pub fn spi_frame_max(_bus: u8, _cs: u8) -> Option<usize> {
        None
    }

    /// Program the controller for the port's mode, clock and chip-select
    /// hold. The simulation has no wire to retime: it remembers the setup (what
    /// `spi_info` and `spi_programmed` report) and refuses a clock above
    /// [`SIM_SPEED_CEILING_HZ`], leaving the setup it had.
    pub fn spi_apply(bus: u8, cs: u8, mode: u8, hz: u32, held: bool, _wait_us: u32) -> Result<(), Refusal> {
        if hz > SIM_SPEED_CEILING_HZ {
            return Err(Refusal::Other);
        }
        SPI.lock().programmed = Some(Programmed { bus, cs, mode, hz, held });
        Ok(())
    }

    /// The setup the controller holds now; `None` before anything was
    /// programmed.
    pub fn spi_programmed() -> Option<Programmed> {
        SPI.lock().programmed
    }

    pub fn spi_info() {
        let state = SPI.lock();
        azos_drv_sys::kconsoleln!("[SPI] {} device(s) registered (simulated)", state.count);
        for i in 0..state.count {
            let d = &state.devices[i];
            let jedec = (d.regs[0] as u32) << 16
                      | (d.regs[1] as u32) << 8
                      | d.regs[2] as u32;
            azos_drv_sys::kconsoleln!("[SPI]   bus={} cs={} JEDEC={:#08x}", d.bus, d.cs, jedec);
        }
        if let Some(p) = state.programmed {
            azos_drv_sys::kconsoleln!(
                "[SPI]   programmed for bus={} cs={}: mode {} {} Hz{}",
                p.bus, p.cs, p.mode, p.hz, if p.held { " (cs held)" } else { "" });
        }
    }
}

#[cfg(not(any(feature = "starfive", feature = "spacemit", feature = "rpi5", feature = "spi-pl022", feature = "spi-dw")))]
pub use sim::*;

// ── No controller: a board build without its master's driver ────────────────
//
// Every entry point answers failure, the way an I2C bus the tree has no node
// for does (`i2c.rs`): the `Spi` interface reports `NO_RESOURCE`/`FAULT` and
// the chips behind it are not started.

#[cfg(all(any(feature = "starfive", feature = "spacemit", feature = "rpi5"), not(any(feature = "spi-pl022", feature = "spi-dw"))))]
mod none {
    /// No controller is driven: every call fails.
    pub const SPI_CONTROLLER_DRIVEN: bool = false;

    pub fn spi_transfer(_bus: u8, _cs: u8, _tx: &[u8], _rx: &mut [u8], _wait_us: u32) -> i32 { -1 }

    pub fn spi_write(_bus: u8, _cs: u8, _data: &[u8], _wait_us: u32) -> i32 { -1 }

    pub fn spi_read(_bus: u8, _cs: u8, _reg: u8, _buf: &mut [u8], _wait_us: u32) -> i32 { -1 }

    pub fn spi_detect(_bus: u8, _cs: u8) -> bool { false }

    pub fn spi_apply(_bus: u8, _cs: u8, _mode: u8, _hz: u32, _held: bool, _wait_us: u32) -> Result<(), super::Refusal> {
        Err(super::Refusal::Other)
    }

    pub fn spi_frame_max(_bus: u8, _cs: u8) -> Option<usize> { Some(0) }
}

#[cfg(all(any(feature = "starfive", feature = "spacemit", feature = "rpi5"), not(any(feature = "spi-pl022", feature = "spi-dw"))))]
pub use none::*;

// ── The controllers the hardware bus binds (PL022, DesignWare SSI) ──────────
//
// `kernel/src/boot/hwbus.rs` maps a node's window, reads its clock and chip
// selects from the tree and attaches it: the first is bus 0. Each bus is its
// controller behind the rules of `spi_ctl::Bus` (one held chip select owns the
// bus; a native chip select frames one FIFO). With Kconfig `SPI_CLOCK_FLOOR` a
// transfer is a session of steps, each under the controller's spinlock for at
// most `SPI_MAX_HOLD_US` (the lock is free between steps), and a setup below
// `SPI_MIN_SCLK_HZ` is refused; without it a transfer is one hold of the lock,
// as long as the wire time `spi_ctl::wire_budget_us` bounds. With Kconfig
// `SPI_BUS_WAIT` a caller that finds a bus owned waits for it, bounded, the
// owner running at the waiter's priority (`spi_ctl::owned`).

#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
mod board {
    use super::{Refusal, SPI_BUSY, SPI_WAIT_TIMEOUT};
    use crate::spi_ctl::{gate_for, owned, transfer_stepped, Bus, BusOwner, Policy, SpiError, Stepper};
    use azos_drvkit::Window;
    use azos_sync::pi_owner::{OwnError, PiOwner};
    use azos_sync::SpinLock;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// A transfer reaches the devices on the attached buses.
    pub const SPI_CONTROLLER_DRIVEN: bool = true;
    /// Controllers one image drives.
    pub const SPI_BUS_COUNT: usize = 4;

    const POLICY: Policy = Policy::CONFIGURED;
    const _: () = assert!(
        POLICY.floor_hz == 0
            || (POLICY.floor_hz >= azos_devif::spi::SPEED_MIN_HZ && POLICY.floor_hz <= azos_devif::spi::SPEED_DEFAULT_HZ),
        "SPI_MIN_SCLK_HZ must lie between the interface's slowest clock and the default clock"
    );

    azos_common::ro_hook! {
        /// The kernel's "this context may sleep" (registered at boot). Unset:
        /// no caller may, and a bus another transfer owns answers BUSY.
        static CAN_SLEEP: fn() -> bool;
    }

    /// Register the test for a context that may sleep.
    pub fn set_can_sleep_hook(f: fn() -> bool) {
        CAN_SLEEP.set(f);
    }

    /// A bus's ownership, which a caller that finds it owned waits on.
    static OWNERS: [PiOwner; SPI_BUS_COUNT] = [const { PiOwner::new() }; SPI_BUS_COUNT];

    /// `OWNERS[.0]` as [`BusOwner`], with the kernel's clock and its test for a context that may sleep.
    struct Gate(usize);

    static GATES: [Gate; SPI_BUS_COUNT] = [Gate(0), Gate(1), Gate(2), Gate(3)];
    const _: () = assert!(SPI_BUS_COUNT == 4, "GATES lists one gate per bus");

    fn now_ns() -> u64 {
        (azos_time::now() as u128 * 1_000_000_000 / azos_time::freq().max(1) as u128) as u64
    }

    impl BusOwner for Gate {
        fn own(&self, bound_us: u64) -> Result<(), SpiError> {
            let may_sleep = matches!(CAN_SLEEP.get(), Some(f) if f());
            OWNERS[self.0].own(bound_us.saturating_mul(1_000), may_sleep, &now_ns).map_err(|e| match e {
                OwnError::Busy => SpiError::Busy,
                OwnError::TimedOut => SpiError::WaitTimeout,
            })
        }
        fn disown(&self) {
            OWNERS[self.0].disown();
        }
    }

    /// The gate of `bus` when the build waits for a bus.
    fn gate(bus: u8) -> Option<&'static dyn BusOwner> {
        GATES.get(bus as usize).and_then(|g| gate_for(&POLICY, g))
    }

    /// Wait for the wire with the controller's lock released: sleep when the
    /// wait is at least a hold long and the context may, else poll.
    fn pause(wait_us: u64) {
        if wait_us >= POLICY.hold_us
            && azos_sync::wait_seam::block_until(azos_time::deadline_after_ns(wait_us * 1_000))
        {
            return;
        }
        core::hint::spin_loop();
    }

    /// The kernel's timebase, for the bounded waits.
    #[derive(Clone, Copy)]
    pub struct KTicks;

    impl azos_drvkit::Ticks for KTicks {
        #[inline]
        fn now(&self) -> u64 {
            azos_drv_sys::timebase::now()
        }
        #[inline]
        fn freq_hz(&self) -> u64 {
            azos_drv_sys::timebase::freq()
        }
    }

    enum Ctl {
        #[cfg(feature = "spi-pl022")]
        Pl022(Bus<crate::spi_pl022::Pl022<Window, KTicks>>),
        #[cfg(feature = "spi-dw")]
        Dw(Bus<crate::spi_dw::DwSsi<Window, KTicks>>),
    }

    macro_rules! with_bus {
        ($c:expr, $b:ident => $e:expr) => {
            match $c {
                #[cfg(feature = "spi-pl022")]
                Ctl::Pl022($b) => $e,
                #[cfg(feature = "spi-dw")]
                Ctl::Dw($b) => $e,
            }
        };
    }

    static BUSES: [SpinLock<Option<Ctl>>; SPI_BUS_COUNT] = [const { SpinLock::new(None) }; SPI_BUS_COUNT];
    static BASES: [AtomicUsize; SPI_BUS_COUNT] = [const { AtomicUsize::new(0) }; SPI_BUS_COUNT];

    /// Why a controller did not become a bus.
    #[derive(Clone, Copy, Debug)]
    pub enum AttachError {
        /// Every bus is taken, or `base` already is one.
        Taken,
        #[cfg(feature = "spi-pl022")]
        Pl022(crate::spi_pl022::ProbeError),
        #[cfg(feature = "spi-dw")]
        Dw(crate::spi_dw::ProbeError),
    }

    /// Claim the next bus number for `base`; the controller goes in by `put`.
    fn attach(base: usize, put: impl FnOnce(Window) -> Result<Ctl, AttachError>) -> Result<u8, AttachError> {
        if base == 0 || BASES.iter().any(|b| b.load(Ordering::Acquire) == base) {
            return Err(AttachError::Taken);
        }
        let bus = BASES
            .iter()
            .position(|b| b.compare_exchange(0, base, Ordering::AcqRel, Ordering::Relaxed).is_ok())
            .ok_or(AttachError::Taken)?;
        // SAFETY: `base` is the register window the hardware bus mapped for
        // the bound node (the caller's contract), and both drivers access only
        // offsets inside the block's register map, 32 bits wide and aligned.
        let w = unsafe { Window::new(base) };
        match put(w) {
            Ok(c) => {
                *BUSES[bus].lock() = Some(c);
                Ok(bus as u8)
            }
            Err(e) => {
                BASES[bus].store(0, Ordering::Release);
                Err(e)
            }
        }
    }

    /// The PL022 at `base` (mapped) becomes the next bus.
    #[cfg(feature = "spi-pl022")]
    pub fn spi_attach_pl022(base: usize, cfg: &crate::spi_pl022::Config) -> Result<u8, AttachError> {
        attach(base, |w| {
            crate::spi_pl022::Pl022::probe(w, KTicks, cfg)
                .map(|c| Ctl::Pl022(Bus::with_policy(c, POLICY)))
                .map_err(AttachError::Pl022)
        })
    }

    /// The DesignWare SSI at `base` (mapped) becomes the next bus; what its
    /// probe found.
    #[cfg(feature = "spi-dw")]
    pub fn spi_attach_dw(base: usize, cfg: &crate::spi_dw::Config) -> Result<(u8, crate::spi_dw::Found), AttachError> {
        let mut found = None;
        let bus = attach(base, |w| {
            let c = crate::spi_dw::DwSsi::probe(w, KTicks, cfg).map_err(AttachError::Dw)?;
            found = Some(c.found());
            Ok(Ctl::Dw(Bus::with_policy(c, POLICY)))
        })?;
        found.map(|f| (bus, f)).ok_or(AttachError::Taken)
    }

    /// How many buses are attached (buses `0..n` exist).
    pub fn spi_buses_attached() -> usize {
        BASES.iter().filter(|b| b.load(Ordering::Acquire) != 0).count()
    }

    fn on<R>(bus: u8, f: impl FnOnce(&mut Ctl) -> R) -> Option<R> {
        BUSES.get(bus as usize)?.lock().as_mut().map(f)
    }

    fn code(r: Option<Result<(), SpiError>>) -> i32 {
        match r {
            Some(Ok(())) => 0,
            Some(Err(SpiError::Busy)) => SPI_BUSY,
            Some(Err(SpiError::WaitTimeout)) => SPI_WAIT_TIMEOUT,
            _ => -1,
        }
    }

    /// Full duplex on `cs`: `tx` out, `rx` (as long) in, one chip-select
    /// assertion.
    ///
    /// A bus another transfer owns answers BUSY, or (Kconfig `SPI_BUS_WAIT`)
    /// is waited for at most `wait_us` (the build's bound when longer):
    /// `SPI_WAIT_TIMEOUT` past it.
    pub fn spi_transfer(bus: u8, cs: u8, tx: &[u8], rx: &mut [u8], wait_us: u32) -> i32 {
        if POLICY.hold_us == 0 {
            return code(on(bus, |c| with_bus!(c, b => b.transfer(cs, tx, rx))));
        }
        let mut at_bus = |f: &mut dyn FnMut(&mut dyn Stepper)| {
            let _ = on(bus, |c| with_bus!(c, b => f(b)));
        };
        let r = owned(gate(bus), POLICY.wait_bound_us(u64::from(wait_us)), || {
            transfer_stepped(&mut at_bus, &mut pause, cs, tx, rx)
        });
        code(Some(r))
    }

    /// `data` out, what comes in dropped.
    pub fn spi_write(bus: u8, cs: u8, data: &[u8], wait_us: u32) -> i32 {
        let mut sink = [0u8; azos_devif::spi::MAX_BYTES];
        match sink.get_mut(..data.len()) {
            Some(rx) => spi_transfer(bus, cs, data, rx, wait_us),
            None => -1,
        }
    }

    /// `reg`, then `buf.len()` bytes clocked in after it; the count read.
    pub fn spi_read(bus: u8, cs: u8, reg: u8, buf: &mut [u8], wait_us: u32) -> i32 {
        const N: usize = azos_devif::spi::MAX_BYTES + 1;
        let n = buf.len() + 1;
        if n > N {
            return -1;
        }
        let (mut tx, mut rx) = ([0u8; N], [0u8; N]);
        tx[0] = reg;
        let r = spi_transfer(bus, cs, &tx[..n], &mut rx[..n], wait_us);
        if r != 0 {
            return r;
        }
        buf.copy_from_slice(&rx[1..n]);
        buf.len() as i32
    }

    /// Whether `bus` is attached and has chip select `cs`. A SPI device
    /// cannot be detected from the master: the chip's driver checks its own
    /// identity.
    pub fn spi_detect(bus: u8, cs: u8) -> bool {
        on(bus, |c| with_bus!(c, b => crate::spi_ctl::Master::lines(&b.m).get(cs).is_some())).unwrap_or(false)
    }

    /// The most bytes one transfer on `cs` frames: one FIFO on a native
    /// chip select, `None` (no bound) on a GPIO one or a chip select that does
    /// not exist.
    pub fn spi_frame_max(bus: u8, cs: u8) -> Option<usize> {
        on(bus, |c| {
            with_bus!(c, b => match crate::spi_ctl::Master::lines(&b.m).get(cs) {
                Some(crate::spi_ctl::Cs::Native(_)) => Some(crate::spi_ctl::Master::native_frame(&b.m)),
                _ => None,
            })
        })
        .flatten()
    }

    /// Program `cs`'s mode, clock and hold.
    ///
    /// Waits for a bus another transfer owns as `spi_transfer` does.
    pub fn spi_apply(bus: u8, cs: u8, mode: u8, hz: u32, held: bool, wait_us: u32) -> Result<(), Refusal> {
        let r = owned(gate(bus), POLICY.wait_bound_us(u64::from(wait_us)), || {
            on(bus, |c| with_bus!(c, b => b.apply(cs, mode, hz, held))).unwrap_or(Err(SpiError::NoChipSelect))
        });
        match r {
            Ok(()) => Ok(()),
            Err(SpiError::BelowFloor) => Err(Refusal::Floor),
            Err(SpiError::Busy) => Err(Refusal::Busy),
            Err(SpiError::WaitTimeout) => Err(Refusal::Timeout),
            Err(_) => Err(Refusal::Other),
        }
    }

    pub fn spi_info() {
        for bus in 0..SPI_BUS_COUNT as u8 {
            let _ = on(bus, |c| {
                let (kind, clk) = match c {
                    #[cfg(feature = "spi-pl022")]
                    Ctl::Pl022(b) => ("PL022", b.m.clk_hz()),
                    #[cfg(feature = "spi-dw")]
                    Ctl::Dw(b) => ("DesignWare SSI", b.m.clk_hz()),
                };
                let (prog, held) = with_bus!(c, b => (b.programmed(), b.held()));
                azos_drv_sys::kconsoleln!("[SPI] bus {}: {} @ {:#x}, input clock {} Hz", bus, kind,
                    BASES[bus as usize].load(Ordering::Acquire), clk);
                if let Some((cs, s)) = prog {
                    azos_drv_sys::kconsoleln!("[SPI]   cs {}: mode {} {} Hz{}", cs, s.mode, s.hz,
                        if held == Some(cs) { " (held)" } else { "" });
                }
            });
        }
    }
}

#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
pub use board::*;

// ── The `Spi` interface (azos_devif::spi) ─────────────────────────────────────
//
// One value per chip select. The host (kernel or ring 3) checks the op class
// the capability carries (`WRITE` for every op that clocks bytes, `EXEC` to
// configure) before it calls in, and
// resolves the badge with `SpiPort::from_badge`; this layer checks what the
// device and the controller can do. The functions above are the only way to
// the wire.

use azos_devif::spi::{self, MAX_BYTES, MODES, SPEED_MAX_HZ, SPEED_MIN_HZ};
use azos_devif::{outcome, Out};
use azos_devif::i2c::Bytes;

/// What a chip select was last set up with.
#[derive(Clone, Copy)]
struct Setup {
    used: bool,
    bus:  u8,
    cs:   u8,
    mode: u8,
    hz:   u32,
    held: bool,
}

impl Setup {
    const fn empty() -> Self {
        Setup { used: false, bus: 0, cs: 0, mode: 0, hz: spi::SPEED_DEFAULT_HZ, held: false }
    }
}

static SETUPS: azos_sync::SpinLock<[Setup; SPI_MAX_DEVICES]> =
    azos_sync::SpinLock::new([Setup::empty(); SPI_MAX_DEVICES]);

/// The `Spi` interface over one chip select of one bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpiPort {
    pub bus: u8,
    pub cs:  u8,
    /// The longest this port waits for a bus another transfer owns,
    /// microseconds; the build's bound (`SPI_BUS_WAIT_US`) when that is
    /// shorter, 0 never waits.
    pub wait_us: u32,
}

impl SpiPort {
    pub const fn new(bus: u8, cs: u8) -> Self {
        SpiPort { bus, cs, wait_us: SPI_WAIT_BUILD }
    }

    /// This port waiting at most `us` microseconds for a busy bus.
    pub const fn waiting(self, us: u32) -> Self {
        SpiPort { wait_us: us, ..self }
    }

    /// The port an endpoint badge names (`bus << 8 | cs`).
    pub const fn from_badge(badge: u32) -> Self {
        let (bus, cs) = spi::unbadge(badge);
        SpiPort::new(bus, cs)
    }

    /// `NO_RESOURCE` unless a device answers the chip select.
    fn present(&self) -> Result<(), u32> {
        if spi_detect(self.bus, self.cs) { Ok(()) } else { Err(outcome::NO_RESOURCE) }
    }

    /// This chip select's setup: what it was last given, or the defaults.
    fn setup_in(&self, table: &[Setup; SPI_MAX_DEVICES]) -> Setup {
        table
            .iter()
            .find(|s| s.used && s.bus == self.bus && s.cs == self.cs)
            .copied()
            .unwrap_or(Setup { used: true, bus: self.bus, cs: self.cs, ..Setup::empty() })
    }

    /// Where this chip select's setup lives in `table`: its entry, else a free
    /// one; `None` when the table is full.
    fn slot_in(&self, table: &[Setup; SPI_MAX_DEVICES]) -> Option<usize> {
        table
            .iter()
            .position(|s| s.used && s.bus == self.bus && s.cs == self.cs)
            .or_else(|| table.iter().position(|s| !s.used))
    }

    /// Run one bus operation for this chip select: its setup (mode, clock,
    /// hold) is programmed first. The controller keeps a setup per chip
    /// select, so no table lock is held while the operation runs: another
    /// chip select cannot retime this one's transfer, and the bus is not held
    /// off other tasks for the table's sake. `BUSY` while a transfer in
    /// flight owns the bus and this port does not wait for it, `TIMEOUT` when
    /// it waited and its bound passed; `FAULT` when the controller refuses a
    /// setup it accepted before.
    fn on_bus<T>(&self, op: impl FnOnce() -> Result<T, u32>) -> Result<T, u32> {
        self.present()?;
        let s = self.setup_in(&SETUPS.lock());
        match spi_apply(self.bus, self.cs, s.mode, s.hz, s.held, self.wait_us) {
            Ok(()) => {}
            Err(Refusal::Busy) => return Err(outcome::BUSY),
            Err(Refusal::Timeout) => return Err(outcome::TIMEOUT),
            Err(_) => return Err(outcome::FAULT),
        }
        op()
    }

    /// Change this port's setup with `edit` and program the controller with
    /// the result; the setup is kept only when the controller took it, and a
    /// refused one leaves nothing behind. A rate below the floor is
    /// `BAD_ARGUMENT`, a bus owned by a transfer `BUSY`.
    fn reconfigure(&self, edit: impl FnOnce(&mut Setup)) -> Out<()> {
        if let Err(c) = self.present() {
            return Out::err(c);
        }
        let next = {
            let table = SETUPS.lock();
            if self.slot_in(&table).is_none() {
                return Out::err(outcome::BUSY);
            }
            let mut next = self.setup_in(&table);
            edit(&mut next);
            next
        };
        // The table lock is not held here: the call may wait for the bus.
        match spi_apply(self.bus, self.cs, next.mode, next.hz, next.held, self.wait_us) {
            Ok(()) => {}
            Err(Refusal::Floor) => return Out::err(outcome::BAD_ARGUMENT),
            Err(Refusal::Busy) => return Out::err(outcome::BUSY),
            Err(Refusal::Timeout) => return Out::err(outcome::TIMEOUT),
            Err(Refusal::Other) => return Out::err(outcome::UNSUPPORTED),
        }
        let mut table = SETUPS.lock();
        match self.slot_in(&table) {
            Some(at) => table[at] = next,
            None => return Out::err(outcome::BUSY),
        }
        Out::ok(())
    }
}

/// The interface's code for a data call that failed.
pub fn failed(n: i32) -> u32 {
    match n {
        SPI_BUSY => outcome::BUSY,
        SPI_WAIT_TIMEOUT if !cfg!(feature = "spi-wait-error-canary") => outcome::TIMEOUT,
        SPI_WAIT_TIMEOUT => outcome::BUSY,
        _ => outcome::FAULT,
    }
}

/// Up to [`MAX_BYTES`] bytes of a request, or the refusal.
fn request_bytes(data: &Bytes, buf: &mut [u8; MAX_BYTES]) -> Result<usize, u32> {
    let n = data.n as usize;
    if n == 0 || n > MAX_BYTES {
        return Err(outcome::BAD_ARGUMENT);
    }
    data.copy_to(buf);
    Ok(n)
}

impl azos_devif::Spi for SpiPort {
    fn transfer(&mut self, data: Bytes) -> Out<Bytes> {
        let mut tx = [0u8; MAX_BYTES];
        let n = match request_bytes(&data, &mut tx) {
            Ok(n) => n,
            Err(c) => return Out::err(c),
        };
        let r = self.on_bus(|| {
            let mut rx = [0u8; MAX_BYTES];
            match spi_transfer(self.bus, self.cs, &tx[..n], &mut rx[..n], self.wait_us) {
                0 => Ok(Bytes::from_slice(&rx[..n])),
                e => Err(failed(e)),
            }
        });
        match r {
            Ok(b) => Out::ok(b),
            Err(c) => Out::err(c),
        }
    }

    fn write(&mut self, data: Bytes) -> Out<()> {
        let mut tx = [0u8; MAX_BYTES];
        let n = match request_bytes(&data, &mut tx) {
            Ok(n) => n,
            Err(c) => return Out::err(c),
        };
        let r = self.on_bus(|| match spi_write(self.bus, self.cs, &tx[..n], self.wait_us) {
            0 => Ok(()),
            e => Err(failed(e)),
        });
        match r {
            Ok(()) => Out::ok(()),
            Err(c) => Out::err(c),
        }
    }

    fn read(&mut self, reg: u32, len: u32) -> Out<Bytes> {
        let len = len as usize;
        if reg > 0xFF || len == 0 || len > MAX_BYTES {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let r = self.on_bus(|| {
            let mut buf = [0u8; MAX_BYTES];
            let n = spi_read(self.bus, self.cs, reg as u8, &mut buf[..len], self.wait_us);
            if n < 0 {
                return Err(failed(n));
            }
            Ok(Bytes::from_slice(&buf[..(n as usize).min(len)]))
        });
        match r {
            Ok(b) => Out::ok(b),
            Err(c) => Out::err(c),
        }
    }

    fn set_mode(&mut self, mode: u32) -> Out<()> {
        if mode >= MODES {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        self.reconfigure(|s| s.mode = mode as u8)
    }

    fn set_speed(&mut self, hz: u32) -> Out<()> {
        if !(SPEED_MIN_HZ..=SPEED_MAX_HZ).contains(&hz) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        self.reconfigure(|s| s.hz = hz)
    }

    fn hold_cs(&mut self, hold: bool) -> Out<()> {
        self.reconfigure(|s| s.held = hold)
    }
}
