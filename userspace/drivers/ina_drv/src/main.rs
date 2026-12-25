// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 INA219 host, built when `DRV_INA219_PLACEMENT` is `ring3` (the default).
//! Each sample integrates over vDSO time since the previous one, not a nominal 1/`INA219_POLL_HZ`. Charge over a pause is the first sample after it (a sample covers the time since the previous published one).
//! The main thread accepts calls (`SYS_IPC_ACCEPT` waits only for a call), so a read waits for the answer. Endpoints are stamped with the task the program started as. A thread it creates samples. Chip state is one lock, held across a few register-form I2C calls.
//! Idle timeout is set by the power service (0 = never, the default). Then the chip goes to power-down (MODE bits [2:0] of the configuration register) and sampling stops. The next read writes the configuration again and takes a fresh sample before the reply.
//! `DevicePower` is served on `endpoint.pm-monitor-ina` (`READ`) by the same thread; a call reaches only the interface of the endpoint it came through. An op is answered only when the badge carries its class (`runtime::classes_of`). A call with none is refused. With no row, the monitor never autosuspends.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

#[cfg(all(feature = "az", feature = "linked"))]
compile_error!("ina_drv: `az` hosts INA219.AZ in place of the linked chip: build it with --no-default-features");


// Chip logic is `crates/drivers/ina219`, the same source the in-kernel host compiles: linked in, or (feature `az`) signed INA219.AZ loaded here.
use azos_devif::powermon::{PowerMon, PowerMonIdl, PowerStats};
use azos_devif::{outcome, IdlError, Out, Sample};
#[cfg(not(feature = "az"))]
use azos_ina219::{board, Bus, Calibration, Ina219 as Chip, Monitor, SOURCE_MARKER};
#[cfg(feature = "az")]
#[path = "../../../../crates/drivers/ina219/src/board.rs"]
mod board;
#[cfg(feature = "az")]
mod az;
#[cfg(feature = "az")]
use az::Chip;
#[cfg(feature = "az")]
use azos_drvkit::I2cDev as Bus;
use board::INA219_POLL_HZ;
use azos_libsys as sys;
use sys::dev::{Bytes, Ep, I2cCall, I2cClient, MsgDesc};

// Call order while the chip has a power state is `request.rs` (`tests/host/power-tests` pulls it in by path).
mod request;
use request::{serve_use, Endpoints, Iface, Unit};

type Pm = sys::dev::power::runtime::RuntimePm;

const SAMPLE_PERIOD_US: u64 = 1_000_000 / INA219_POLL_HZ as u64;
/// Longest park with nothing timed: a suspended monitor with no lease. Bounds how long a resume on the endpoint waits.
const IDLE_PARK_MS: u32 = 1_000;
/// Wait before accepting again after the endpoint answered nothing (a row that grants none): the loop costs one wake-up a period, not a spin.
const ACCEPT_RETRY_MS: u64 = 1_000;

/// Configuration register, and power-down: `CONFIG_DEFAULT` (0x399F, `crates/drivers/ina219/src/chip.rs`) with MODE bits [2:0] at 000. The chip crate keeps its register map private.
const REG_CONFIG: u8 = 0x00;
const CONFIG_POWER_DOWN: [u8; 2] = 0x3998u16.to_be_bytes();

/// Monotonic microseconds (vDSO), or `None` when the kernel publishes no clock (the page reads 0).
fn clock_us() -> Option<u64> {
    match sys::vdso_now_ns() {
        0 => None,
        ns => Some(ns / 1000),
    }
}

/// vDSO time right after the first register read of [`sample`] that succeeded (the bus voltage), so the record's age is never smaller than any field's.
struct CapBus {
    bus: I2cClient<Ep>,
    first_read_ns: u64,
}

impl CapBus {
    /// The device's row in the signed topology.
    fn row(&mut self) -> Option<sys::dev::i2c::Row> {
        sys::dev::value(self.bus.row()).ok()
    }
}

impl Bus for CapBus {
    fn write(&mut self, data: &[u8]) -> bool {
        sys::dev::succeeded(self.bus.write(Bytes::from_slice(data)))
    }
    fn read(&mut self, reg: u8, buf: &mut [u8]) -> bool {
        let got = match sys::dev::value(self.bus.read(reg as u32, buf.len() as u32)) {
            Ok(b) => b.copy_to(buf),
            Err(_) => 0,
        };
        let ok = got == buf.len();
        if ok && self.first_read_ns == 0 {
            self.first_read_ns = sys::vdso_now_ns();
        }
        ok
    }
}

struct State {
    chip: Chip,
    bus: CapBus,
    /// Acquisition stamp of the sample `chip` currently serves.
    acq_ns: u64,
    pm: Pm,
    /// With no clock, samples are timed by the loop itself.
    clocked: bool,
    t_us: u64,
    next_us: u64,
}

struct PowerOf<'a> {
    chip: &'a mut Chip,
    bus: &'a mut CapBus,
}

impl sys::dev::power::runtime::PmDevice for PowerOf<'_> {
    fn suspend(&mut self) -> bool {
        self.bus.write(&[REG_CONFIG, CONFIG_POWER_DOWN[0], CONFIG_POWER_DOWN[1]])
    }
    fn resume(&mut self) -> bool {
        self.chip.init(self.bus)
    }
}

impl State {
    /// The PM clock: the vDSO's, or the loop's own count of periods when the kernel publishes none.
    fn now_ns(&self) -> u64 {
        match sys::vdso_now_ns() {
            0 => self.t_us.saturating_mul(1000),
            ns => ns,
        }
    }

    /// The chip is running again. Sample now, so the next answer is not from before the pause, and restart the cadence.
    fn woke(&mut self) {
        if let Some(t) = clock_us() {
            self.t_us = t;
        }
        poll_stamped(&mut self.chip, &mut self.bus, self.t_us, &mut self.acq_ns);
        self.next_us = self.t_us + SAMPLE_PERIOD_US;
    }

    fn step(&mut self) {
        let now = self.now_ns();
        let mut dev = PowerOf { chip: &mut self.chip, bus: &mut self.bus };
        self.pm.tick(&mut dev, now);
        if self.pm.is_suspended() {
            return;
        }
        if self.clocked {
            self.t_us = clock_us().unwrap_or(self.t_us);
            if self.t_us >= self.next_us {
                sample(&mut self.chip, &mut self.bus, self.t_us, &mut self.acq_ns);
                self.next_us += SAMPLE_PERIOD_US;
                if self.next_us <= self.t_us {
                    self.next_us = self.t_us + SAMPLE_PERIOD_US;
                }
            }
        }
    }

    /// How long the loop may park: to the next sample, or the next PM event if that is sooner.
    fn park_ms(&self) -> u32 {
        let sample_ms = if self.pm.is_suspended() {
            IDLE_PARK_MS as u64
        } else if self.clocked {
            self.next_us.saturating_sub(self.t_us).div_ceil(1000)
        } else {
            SAMPLE_PERIOD_US / 1000
        };
        let pm_ms = match self.pm.next_deadline_ns() {
            Some(d) => d.saturating_sub(self.now_ns()).div_ceil(1_000_000),
            None => u64::MAX,
        };
        sample_ms.min(pm_ms).clamp(1, IDLE_PARK_MS as u64) as u32
    }
}

static SHARED: sys::Lock<Option<State>> = sys::Lock::new(None);

/// Run `f` on the shared state. Spins (yielding) while the other thread has it: its critical sections are a few register-form I2C calls long.
fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let r = SHARED.lock().as_mut().map(f);
    r.expect("ina_drv: state used before it was set up")
}

impl Unit for State {
    fn begin(&mut self) -> Option<bool> {
        let was = self.pm.is_suspended();
        let now = self.now_ns();
        let mut dev = PowerOf { chip: &mut self.chip, bus: &mut self.bus };
        self.pm.on_use(&mut dev, now).ok().map(|()| was)
    }
    fn woke(&mut self) {
        State::woke(self)
    }
    fn done(&mut self) {
        let now = self.now_ns();
        self.pm.idle(now);
    }
}

/// Each call is a use of the monitor, answered from its state after it (`request::serve_use`). A chip that cannot be resumed is a `FAULT`, with no data.
struct Served;

impl PowerMon for Served {
    fn read(&mut self) -> Out<Sample> {
        with(|st| serve_use(st, |st| served_read(st)))
            .unwrap_or(Out::err(outcome::FAULT))
    }

    fn stats(&mut self) -> Out<PowerStats> {
        with(|st| serve_use(st, |st| served_stats(st)))
            .unwrap_or(Out::err(outcome::FAULT))
    }
}

static SAMPLER_STACK: sys::Claim<sys::thread::Stack<8192>> = sys::Claim::new(sys::thread::Stack::new());

/// Serve each interface on its own endpoint, and nothing on the other's. A call that resumes the chip takes a fresh sample before the answer.
fn serve(eps: Endpoints) -> ! {
    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg(&mut req) else {
            // No endpoint granted (a topology without the row), or a spurious wake.
            sys::sleep(ACCEPT_RETRY_MS);
            continue;
        };
        let mut rep = MsgDesc {
            version: sys::ipc_msg_abi::MSG_VERSION,
            n_words: 1,
            words: [IdlError::BadInterface.status(), 0, 0, 0, 0, 0, 0, 0],
            ..MsgDesc::default()
        };
        match eps.iface(req.endpoint) {
            Some(Iface::PowerMon) => {
                let _ = PowerMonIdl::dispatch(&mut Served, &req, &mut rep);
            }
            Some(Iface::DevicePower) => serve_power(&req, &mut rep),
            None => {}
        }
        let _ = sys::ipc::reply_msg(call, &mut rep);
    }
}

fn serve_power(req: &MsgDesc, rep: &mut MsgDesc) {
    with(|st| {
        let was = st.pm.is_suspended();
        let now = st.now_ns();
        let mut dev = PowerOf { chip: &mut st.chip, bus: &mut st.bus };
        let mut srv = sys::dev::power::runtime::PmServer {
            pm: &mut st.pm,
            dev: &mut dev,
            now_ns: now,
            classes: sys::dev::power::runtime::classes_of(req),
        };
        let _ = sys::dev::power::DevicePowerIdl::dispatch(&mut srv, req, rep);
        if was && !st.pm.is_suspended() {
            st.woke();
        }
    });
}

/// Sample the chip, and suspend it when idle.
extern "C" fn sampler_thread(_: u64, _: u64, _: u64) -> ! {
    loop {
        // Clocked: sample when the time has come, however the park ended. A loop that fell behind resynchronises instead of bursting.
        let park_ms = with(|st| {
            st.step();
            st.park_ms()
        });
        park(park_ms);
        // No clock: a park that ran to its end is one period.
        with(|st| {
            if !st.clocked && !st.pm.is_suspended() {
                st.t_us += SAMPLE_PERIOD_US;
                sample(&mut st.chip, &mut st.bus, st.t_us, &mut st.acq_ns);
            }
        });
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // The one I2C device the program's row grants, wherever the board has it.
    let Ok(i2c) = sys::caps::lookup_endpoint(b"i2c", sys::CapPerms::RW, sys::CapPerms::NONE) else {
        sys::println(b"[inadrv] FAILED: no i2c device granted");
        sys::exit(1);
    };
    let mut bus = CapBus { bus: I2cClient::new(Ep(i2c.leak().raw())), first_read_ns: 0 };
    let mut acq_ns: u64 = 0;
    // Configured before serving, so the first read already has a configured chip. A chip that does not answer leaves the driver serving "no data", retried every sample period.
    let Some(mut chip) = new_chip(&mut bus) else {
        sys::println(b"[inadrv] no [sensor.NAME] row for the granted device, or no INA219 calibration for its shunt: not started");
        sys::exit(0);
    };
    if !chip.is_initialized() {
        sys::println(b"[inadrv] INA219 did not accept its configuration, retrying");
    }
    let clocked = clock_us().is_some();
    let t_us = clock_us().unwrap_or(0);
    poll_stamped(&mut chip, &mut bus, t_us, &mut acq_ns);
    sys::println(b"[inadrv] serving the PowerMon interface on endpoint.powermon");
    // The chip-logic source this host runs (`tools/lint/chip_source_check.py`).
    #[cfg(not(feature = "az"))]
    {
        sys::print(b"[inadrv] ");
        sys::println(&SOURCE_MARKER);
    }

    let quota = sys::dev::power::runtime::Quota::new(azos_limits::DEVICE_WAKELOCKS as u32, azos_limits::DEVICE_WAKELOCK_TTL_MAX_MS as u32);
    let state = State {
        chip,
        bus,
        acq_ns,
        pm: Pm::new(quota, 0),
        clocked,
        t_us,
        next_us: t_us + SAMPLE_PERIOD_US,
    };
    {
        let mut shared = SHARED.lock();
        let st = shared.insert(state);
        st.pm = Pm::new(quota, st.now_ns()).named("ina");
    }
    if SAMPLER_STACK.take().is_none_or(|s| sys::thread::create(sampler_thread, s, 0).is_err()) {
        sys::println(b"[inadrv] FAILED: no thread to sample on");
        sys::exit(1);
    }
    serve(Endpoints {
        powermon: sys::served_endpoint(b"powermon").unwrap_or(0),
        power: sys::served_endpoint(b"pm-monitor-ina").unwrap_or(0),
    })
}

/// Park the sampling loop for `ms`. Gate canary `serve-spin-canary` (never in a real build): yield until the time has come, while the main thread still serves every call. Only ring3_drv_smoke's idle entry bound can see it. There is no accept that does not block, so the spin is in this loop.
fn park(ms: u32) {
    if cfg!(feature = "serve-spin-canary") {
        if let Some(t0) = clock_us() {
            while clock_us().is_some_and(|t| t < t0 + ms as u64 * 1000) {
                sys::yield_now();
            }
            return;
        }
    }
    sys::sleep(ms as u64);
}

/// One sample at `t_us`, configuring a chip that has not accepted its configuration yet. A sample that landed moves `acq_ns` to its first register read. One that did not leaves the previous stamp.
fn sample(chip: &mut Chip, bus: &mut CapBus, t_us: u64, acq_ns: &mut u64) {
    if !chip.is_initialized() {
        chip.init(bus);
    }
    poll_stamped(chip, bus, t_us, acq_ns);
}

/// `chip.poll`, moving `acq_ns` to the new sample's first register read when a sample landed.
fn poll_stamped(chip: &mut Chip, bus: &mut CapBus, t_us: u64, acq_ns: &mut u64) {
    let before = chip.sample_count();
    bus.first_read_ns = 0;
    chip.poll(bus, t_us);
    if chip.sample_count() != before {
        *acq_ns = bus.first_read_ns;
    }
}

/// The chip, configured once for the shunt its row names: the linked-in logic. `None` without a usable row.
#[cfg(not(feature = "az"))]
fn new_chip(bus: &mut CapBus) -> Option<Chip> {
    let mut chip = Chip::new(Calibration::of_row(&bus.row()?)?);
    chip.init(bus);
    Some(chip)
}

/// The chip, configured once: INA219.AZ loaded and entered; it reads the row through the kit. A module the kernel or admission refuses ends the driver. The supervisor decides.
#[cfg(feature = "az")]
fn new_chip(bus: &mut CapBus) -> Option<Chip> {
    bus.row()?;
    match Chip::load(bus) {
        Ok(c) => {
            sys::println(b"[inadrv] INA219.AZ loaded: chip logic from the signed module");
            Some(c)
        }
        Err(_) => {
            sys::println(b"[inadrv] FAILED: INA219.AZ refused");
            sys::exit(3);
        }
    }
}

#[cfg(not(feature = "az"))]
fn served_read(st: &State) -> Out<Sample> {
    Monitor { chip: &st.chip, acq_ns: st.acq_ns }.read()
}
#[cfg(not(feature = "az"))]
fn served_stats(st: &State) -> Out<PowerStats> {
    Monitor { chip: &st.chip, acq_ns: st.acq_ns }.stats()
}
#[cfg(feature = "az")]
fn served_read(st: &State) -> Out<Sample> {
    st.chip.read(st.acq_ns)
}
#[cfg(feature = "az")]
fn served_stats(st: &State) -> Out<PowerStats> {
    st.chip.power_stats()
}

/// A static the program's own threads take turns on, by its own rule.
#[cfg(feature = "az")]
struct Static<T>(core::cell::UnsafeCell<T>);
// SAFETY: every user says which one thread touches it.
#[cfg(feature = "az")]
unsafe impl<T: Send> Sync for Static<T> {}
#[cfg(feature = "az")]
impl<T> Static<T> {
    const fn new(v: T) -> Self {
        Static(core::cell::UnsafeCell::new(v))
    }
    fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(2);
}
