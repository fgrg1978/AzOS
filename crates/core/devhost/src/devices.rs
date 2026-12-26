// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Gpio`, `I2c`, `Pwm`, `Spi`, `Can`, `Uart` and `Adc` interfaces the
//! kernel hosts. A badge names one resource. `Adc` is `crate::adc_host`.
//!
//! An op checks class (containment refuses `WRITE`), that the badge is a real
//! resource, and that an acting op is not a motor pin or channel (`Motor`
//! runs the e-stop latch and the envelope). One on an output the topology marks
//! as an actuator goes through [`crate::output_gate`]. No capability-table lock:
//! it disables preemption and would nest the driver's.
//!
//! Queues are region rings. The kernel keeps the packed reference and
//! re-resolves it every step, so a freed, resized or copy-on-write-broken
//! region ends the attachment. Indices are masked. `dev-pump` moves the data
//! with no lock held while an adapter works.
//!
//! `uart.1` is the bridge; later slots are hot-plugged one at a time. A
//! line's lock sleeps, so the table lock is never held across it: publish
//! only if `gen` is unchanged. The kernel's attachment answers `REFUSED` to
//! a task's detach. `attach` and `start_batch` are message-form (`takes_caps`).

use azos_abi::cap::{CapHandle, CapPerms};
use azos_devif::can::Frame;
use azos_devif::i2c::{self, Bytes};
use azos_devif::uart::{self, Chunk, ChunkSink, ChunkSource, RxQueue, TxQueue};
use azos_devif::{outcome, Cap, Out};
use azos_drv_bus::uart_bridge::{BridgePort, BRIDGE_PORT};
use azos_devif::GpioIdl;
#[cfg(feature = "board-io")]
use azos_devif::PwmIdl;
use azos_drv_gpio::chips::{Fault, GpioChip, Lease};
use azos_drv_gpio::gpio::GpioDir;
use azos_rings::region::{RingCap, RingStep, SpscSlots};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[cfg(not(feature = "use-robot"))]
use crate::no_robot::robot as azos_robot;
use crate::caller::Caller;
use crate::output_gate::{self, Level};

/// A motor's PWM channel: a duty here sits below `gate_speed`. A grant of
/// `pwm.0` under `cap-refusal-canary` stays off the wheel because of this.
#[cfg(feature = "board-io")]
pub(crate) fn pwm_channel_is_motor_bound(ch: u32) -> bool {
    azos_robot::motor::pwm_channel_motor_id(ch).is_some()
}

/// Does a control-register write named for `ch` reach a motor-bound channel?
/// On `PWM_DOMAIN_VF2_DRIVER` one `PWMCFG` covers every channel, so a free
/// channel's write still retimes the wheels. Duty is not asked. The domain
/// is a parameter so a host test can state both shapes.
#[cfg(feature = "board-io")]
#[inline(never)]
pub(crate) fn pwm_control_reaches_a_motor(
    domain: azos_drv_actuator::pwm_domain::PwmDomain,
    ch: u32,
) -> bool {
    let reach = azos_drv_actuator::pwm_domain::pwm_control_reach(domain, ch);
    (0..domain.channels).any(|c| reach & (1u32 << c) != 0 && pwm_channel_is_motor_bound(c))
}

/// A motor H-bridge direction pin: a write brakes, reverses or floats a wheel
/// with the envelope and the e-stop latch both out of the path.
pub(crate) fn gpio_pin_is_motor_bound(pin: u32) -> bool {
    azos_robot::motor::gpio_pin_motor_id(pin).is_some()
}

/// A line the safety core reads (`estop_gpio_pin`, the stop pin read now, or `gpio-keys`). Driving it,
/// or making it an output, makes the switch read what the holder drives.
pub(crate) fn gpio_pin_is_safety_line(pin: u32) -> bool {
    pin == azos_config::CFG_ESTOP_GPIO_PIN.load(core::sync::atomic::Ordering::Acquire)
        || azos_drv_gpio::gpio::gpio_edge_pin() == Some(pin)
        || azos_drv_gpio::gpio::gpio_key(pin).is_some()
}

/// The pin a `gpio` badge names, or the `n` neighbouring ones from it, held for the op (unbind waits for it).
pub(crate) struct GpioPin {
    chip: Lease<'static, dyn GpioChip>,
    ctrl: u8,
    pin: u32,
    n: u32,
}

/// Why an acting op on a pin is refused before the controller is touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    /// A direction pin of a motor's H-bridge: the motor interface is the
    /// gated path to it.
    Motor,
    /// A line the safety core reads: no op may drive it or turn it.
    Safety,
    /// A pin a kernel service claimed (`azos_drv_gpio::claim`: a fan's supply
    /// switch or tachometer, the pump or shutter line of a payload): its
    /// board object is the one that acts on it, through the effect gate, the
    /// e-stop latch and the stop's hold.
    Claimed,
}

impl GpioPin {
    /// `NO_RESOURCE` if the controller is not registered, `BAD_ARGUMENT` for a bad badge or a pin past the last.
    pub(crate) fn of(badge: u32) -> Result<GpioPin, u32> {
        let (ctrl, pin, n) = azos_devif::gpio::lines(badge).ok_or(outcome::BAD_ARGUMENT)?;
        let chip = controller(ctrl).ok_or(outcome::NO_RESOURCE)?;
        if pin + n > chip.pins() {
            return Err(outcome::BAD_ARGUMENT);
        }
        Ok(GpioPin { chip, ctrl, pin, n })
    }

    /// Who keeps an acting op from the pin, or from any of its lines. A safety-line refusal records `tid`'s op `op`.
    pub(crate) fn held(&self, tid: u32, op: u32) -> Option<Held> {
        if self.ctrl != 0 {
            return None;
        }
        (self.pin..self.pin + self.n).find_map(|pin| self.line_held(pin, tid, op))
    }

    fn line_held(&self, pin: u32, tid: u32, op: u32) -> Option<Held> {
        if gpio_pin_is_motor_bound(pin) {
            return Some(Held::Motor);
        }
        if !cfg!(feature = "fan-claim-canary") && azos_drv_gpio::claim::claimed(pin) {
            return Some(Held::Claimed);
        }
        if !cfg!(feature = "gpio-safety-guard-canary") && gpio_pin_is_safety_line(pin) {
            azos_decision::record_keyed(
                azos_decision::Rule::SafetyLine,
                azos_decision::Verdict::Refuse,
                tid,
                crate::denial::durable_bucket(tid),
                [self.ctrl as u64, pin as u64, op as u64],
            );
            return Some(Held::Safety);
        }
        None
    }

    pub(crate) fn read(&self) -> Result<u32, Fault> {
        if self.n == 1 { self.chip.read(self.pin) } else { self.chip.read_lines(self.pin, self.n) }
    }

    /// Is `level` one bit for each line?
    fn fits(&self, level: u32) -> bool {
        self.n == u32::BITS || level >> self.n == 0
    }

    pub(crate) fn write(&self, level: u32) -> Result<(), Fault> {
        if self.n == 1 { self.chip.write(self.pin, level & 1) } else { self.chip.write_lines(self.pin, self.n, level) }
    }
}

#[cfg(not(feature = "gpio-unbound-falls-to-board-canary"))]
fn controller(ctrl: u8) -> Option<Lease<'static, dyn GpioChip>> {
    azos_drv_gpio::chips::chip(ctrl as u32)
}

/// Canary: a controller that is not registered is answered by the board's,
/// so an unbound expander's capability drives the board's pin of its number.
#[cfg(feature = "gpio-unbound-falls-to-board-canary")]
fn controller(ctrl: u8) -> Option<Lease<'static, dyn GpioChip>> {
    azos_drv_gpio::chips::chip(ctrl as u32).or_else(|| azos_drv_gpio::chips::chip(0))
}

/// An io_ring pass serves this pin only if the controller never sleeps. A bad badge is refused without a driver op.
pub(crate) fn gpio_ring_served(badge: u32) -> bool {
    GpioPin::of(badge).map_or(true, |p| !p.chip.may_sleep())
}

/// An io_ring `I2c` pass only when `i2c::transfer_may_sleep` is false.
pub(crate) fn i2c_ring_served(_badge: u32) -> bool {
    !azos_drv_bus::i2c::transfer_may_sleep()
}

/// An io_ring `Pwm` pass only when `pwm::write_may_sleep` is false.
pub(crate) fn pwm_ring_served(_badge: u32) -> bool {
    !pwm_write_may_sleep()
}

#[cfg(feature = "board-io")]
fn pwm_write_may_sleep() -> bool {
    azos_drv_actuator::pwm::write_may_sleep()
}

#[cfg(not(feature = "board-io"))]
fn pwm_write_may_sleep() -> bool {
    false
}

/// The `Gpio` interface for one caller: the pin the badge names.
pub struct GpioServer(pub Caller);

impl GpioServer {
    /// The pin for acting op `op`: the right to write, and nobody holding it. `marked`: see [`output_gate::writer`].
    fn driven(&self, op: u16, marked: bool) -> Result<GpioPin, Out<()>> {
        output_gate::writer::<()>(&self.0, marked)?;
        let p = GpioPin::of(self.0.badge).map_err(Out::err)?;
        if p.held(self.0.tid, op.into()).is_some() {
            return Err(Out::err(outcome::REFUSED));
        }
        Ok(p)
    }
}

fn served(r: Result<(), Fault>) -> Out<()> {
    match r {
        Ok(()) => Out::ok(()),
        Err(Fault) => Out::err(outcome::FAULT),
    }
}

impl azos_devif::Gpio for GpioServer {
    fn read(&self) -> Out<u32> {
        if let Err(o) = self.0.gate::<u32>(CapPerms::READ) {
            return o;
        }
        match GpioPin::of(self.0.badge) {
            Ok(p) => p.read().map_or(Out::err(outcome::FAULT), Out::ok),
            Err(code) => Out::err(code),
        }
    }

    fn write(&mut self, level: u32) -> Out<()> {
        let ask = output_gate::pins(self.0.badge, |line| if level >> line & 1 != 0 { Level::HIGH } else { Level::LOW });
        match self.driven(GpioIdl::OP_WRITE, ask.is_some()) {
            // Refused, not masked: a level 2 is not a 0.
            Ok(p) if !p.fits(level) => Out::err(outcome::BAD_ARGUMENT),
            Ok(p) => output_gate::issue(&self.0, azos_devif::key::GPIO, GpioIdl::OP_WRITE, ask, || served(p.write(level))),
            Err(o) => o,
        }
    }

    fn set_dir(&mut self, dir: u32) -> Out<()> {
        // A line that is let go, or driven at whatever level it last held, may do anything.
        let ask = output_gate::pins(self.0.badge, |_| Level::UNKNOWN);
        let p = match self.driven(GpioIdl::OP_SET_DIR, ask.is_some()) {
            Ok(p) => p,
            Err(o) => return o,
        };
        let dir = match dir {
            azos_devif::gpio::DIR_INPUT => GpioDir::Input,
            azos_devif::gpio::DIR_OUTPUT => GpioDir::Output,
            _ => return Out::err(outcome::BAD_ARGUMENT),
        };
        output_gate::issue(&self.0, azos_devif::key::GPIO, GpioIdl::OP_SET_DIR, ask, || {
            served((p.pin..p.pin + p.n).try_for_each(|pin| p.chip.set_dir(pin, dir)))
        })
    }
}

/// The `I2c` interface served for one caller.
pub struct I2cServer(pub Caller);

impl I2cServer {
    fn marked(&self) -> bool {
        crate::bus_actuator::marked(azos_devif::key::I2C, self.0.badge)
    }

    /// Op `op_nr`, which reads and puts `sent` on the wire first. On a part whose one register is its output, that byte
    /// is a move; an access that sends nothing is judged as one. It renews no output of a periodic row: a driver that
    /// only polls has stopped driving.
    fn ask_and_read<T: Default>(&self, op_nr: u16, sent: &[u8], op: impl FnOnce() -> Out<T>) -> Out<T> {
        let ask = output_gate::sent_to(&self.0, azos_devif::key::I2C, sent);
        if ask.is_some() {
            if let Err(o) = output_gate::writer(&self.0, true) {
                return o;
            }
        }
        output_gate::issue(&self.0, azos_devif::key::I2C, op_nr, ask, op)
    }
}

impl azos_devif::I2c for I2cServer {
    fn read(&mut self, reg: u32, len: u32) -> Out<Bytes> {
        if let Err(o) = self.0.gate::<Bytes>(CapPerms::READ) {
            return o;
        }
        let len = len as usize;
        if reg > 0xFF || len == 0 || len > i2c::MAX_BYTES {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let (bus, addr) = i2c::unbadge(self.0.badge);
        self.ask_and_read(azos_devif::I2cIdl::OP_READ, &[reg as u8], || {
            let mut buf = [0u8; i2c::MAX_BYTES];
            let n = azos_drv_bus::i2c::i2c_read(bus, addr, reg as u8, &mut buf[..len]);
            if n < 0 {
                return Out::err(outcome::FAULT);
            }
            Out::ok(Bytes::from_slice(&buf[..(n as usize).min(len)]))
        })
    }

    fn write(&mut self, data: Bytes) -> Out<()> {
        let marked = self.marked();
        if let Err(o) = output_gate::writer(&self.0, marked) {
            return o;
        }
        let n = data.n as usize;
        if n == 0 || n > i2c::MAX_BYTES {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let (bus, addr) = i2c::unbadge(self.0.badge);
        let mut buf = [0u8; i2c::MAX_BYTES];
        data.copy_to(&mut buf);
        output_gate::bus(&self.0, azos_devif::key::I2C, azos_devif::I2cIdl::OP_WRITE, marked, &buf[..n], || {
            if azos_drv_bus::i2c::i2c_write(bus, addr, &buf[..n]) == 0 {
                Out::ok(())
            } else {
                Out::err(outcome::FAULT)
            }
        })
    }

    fn detect(&mut self) -> Out<u32> {
        if let Err(o) = self.0.gate::<u32>(CapPerms::READ) {
            return o;
        }
        let (bus, addr) = i2c::unbadge(self.0.badge);
        // The probe sends no byte, so it is nobody's stop.
        self.ask_and_read(azos_devif::I2cIdl::OP_DETECT, &[], || Out::ok(u32::from(azos_drv_bus::i2c::i2c_detect(bus, addr))))
    }

    fn transfer(&mut self, send: u32, len: u32, buf: Cap<i2c::TransferBuf>) -> Out<u32> {
        let marked = send != 0 && self.marked();
        for (bytes, class) in [(send, CapPerms::WRITE), (len, CapPerms::READ)] {
            if bytes != 0 {
                let right = if class == CapPerms::WRITE { output_gate::writer::<u32>(&self.0, marked) } else { self.0.gate(class) };
                if let Err(o) = right {
                    return o;
                }
            }
        }
        let (send, len) = (send as usize, len as usize);
        let most = i2c::TRANSFER_MAX.min(azos_limits::I2C_TRANSFER_BYTES as usize);
        if (send == 0 && len == 0) || send > most || len > most - send {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let Some(mut bytes) = crate::block_host::bounce(send + len) else { return Out::err(outcome::BUSY) };
        let (out, back) = bytes.split_at_mut(send);
        let need = send.max(len);
        // A buffer too short for the answer is refused before the device is touched.
        let ready = if send == 0 { self.0.with_buffer(buf.raw(), need, need, |_| ()) } else { self.0.copy_from_buffer(buf.raw(), need, 0, out) };
        if let Err(code) = ready {
            return Out::err(code);
        }
        let (bus, addr) = i2c::unbadge(self.0.badge);
        // On the copy: the caller can change its buffer meanwhile.
        let done = output_gate::bus(&self.0, azos_devif::key::I2C, azos_devif::I2cIdl::OP_TRANSFER, marked, out, || {
            azos_drv_bus::i2c::i2c_transfer(bus, addr, out, back)
        });
        if done.is_ok() && len != 0 {
            if let Err(code) = self.0.copy_to_buffer(buf.raw(), need, back) {
                return Out::err(code);
            }
        }
        done
    }

    fn row(&mut self) -> Out<i2c::Row> {
        if let Err(o) = self.0.gate::<i2c::Row>(CapPerms::READ) {
            return o;
        }
        let (bus, addr) = i2c::unbadge(self.0.badge);
        match i2c_row(bus, addr) {
            Some(row) => Out::ok(row),
            None => Out::err(outcome::NO_RESOURCE),
        }
    }
}

/// The `[sensor.NAME]` row of the device at `addr` on `bus`, as its driver reads it in either ring.
pub fn i2c_row(bus: u8, addr: u8) -> Option<i2c::Row> {
    let row = azos_topology::get()?.sensor_on_i2c(bus, addr)?;
    let (shunt_uohm, max_current_ma) = row.shunt.map_or((0, 0), |s| (s.uohm, s.max_current_ma));
    Some(i2c::Row { chip: row.chip.i2c_number(), shunt_uohm, max_current_ma })
}

/// Which channels a PWM op writes. Only the op knows.
#[cfg(feature = "board-io")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// The shared control register: enable, disable and period reach every channel.
    Control,
    /// Writes this channel's own compare register: duty only.
    DutyOnly,
}

/// Does a write reaching the channels of `reach` (one bit each) touch one a
/// kernel service claimed (a fan's, `azos_drv_actuator::pwm_claim`)?
#[cfg(feature = "board-io")]
fn pwm_reach_is_claimed(reach: u32) -> bool {
    !cfg!(feature = "fan-claim-canary")
        && reach & azos_drv_actuator::pwm_claim::claimed_mask() != 0
}

/// The `Pwm` interface served for one caller.
pub struct PwmServer(pub Caller);

#[cfg(feature = "board-io")]
impl PwmServer {
    /// `level(ch)` is what the op `op_nr` drives channel `ch` of its reach to.
    /// `fits` is range independent of channel state (a percentage past 100).
    /// Period vs duty is the driver's `OUT_OF_RANGE`: `BAD_ARGUMENT`, not a clamp.
    fn run(&self, op_nr: u16, reach: Reach, level: impl Fn(u32) -> Level, fits: impl FnOnce(u32) -> bool, op: impl FnOnce(u32) -> i32) -> Out<()> {
        let domain = azos_drv_actuator::pwm_domain::PWM_DOMAIN;
        let ch = self.0.badge;
        let reached = match reach {
            Reach::Control => azos_drv_actuator::pwm_domain::pwm_control_reach(domain, ch),
            Reach::DutyOnly => 1u32.checked_shl(ch).unwrap_or(0),
        };
        let ask = output_gate::channels(reached, &level);
        if let Err(o) = output_gate::writer(&self.0, ask.is_some()) {
            return o;
        }
        if ch >= domain.channels || !fits(ch) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        // Control ops are refused by REACH, duty by the named channel: a duty
        // write reaches only what it names, a control write reaches every
        // channel of a shared-control part.
        let blocked = match reach {
            Reach::Control => pwm_control_reaches_a_motor(domain, ch),
            Reach::DutyOnly => pwm_channel_is_motor_bound(ch),
        } || pwm_reach_is_claimed(reached);
        if blocked {
            return Out::err(outcome::REFUSED);
        }
        let at_rest = || output_gate::channels(reached, &level).is_none_or(output_gate::Ask::is_stop);
        output_gate::issue_checked(&self.0, azos_devif::key::PWM, op_nr, ask, || Self::write(ch, op), at_rest)
    }

    fn write(ch: u32, op: impl FnOnce(u32) -> i32) -> Out<()> {
        // The buzzer's channel has one holder at a time (the kernel host or
        // the ring-3 one); a write from the other is refused, not queued.
        let rc = if ch == azos_drv_actuator::buzzer_channel::CHANNEL {
            match azos_drv_actuator::buzzer_channel::ring3_channel_write(|| op(ch)) {
                Some(rc) => rc,
                None => return Out::err(outcome::REFUSED),
            }
        } else {
            op(ch)
        };
        match rc {
            0 => Out::ok(()),
            azos_drv_actuator::pwm_range::OUT_OF_RANGE => Out::err(outcome::BAD_ARGUMENT),
            azos_drv_actuator::pwm_range::MOVED => Out::err(outcome::BUSY),
            _ => Out::err(outcome::FAULT),
        }
    }
}

/// `duty_ns` as channel `ch` would run it now. `None`: the duty it has. Unknown where the part keeps no period.
#[cfg(feature = "board-io")]
fn pwm_level(ch: u32, duty_ns: Option<u32>) -> Level {
    if duty_ns == Some(0) {
        return Level::LOW;
    }
    azos_drv_actuator::pwm::pwm_get(ch).map_or(Level::UNKNOWN, |now| Level(duty_ns.unwrap_or(now.duty_ns), now.period_ns))
}

#[cfg(feature = "board-io")]
impl azos_devif::Pwm for PwmServer {
    fn enable(&mut self) -> Out<()> {
        // Only a channel that stands at an end is judged by it, and the driver looks again in the step that turns it on.
        let judged = core::cell::Cell::new(Level::UNKNOWN);
        let level = |ch| {
            let now = pwm_level(ch, None).at_an_end();
            if ch == self.0.badge {
                judged.set(now);
            }
            now
        };
        let out = self.run(PwmIdl::OP_ENABLE, Reach::Control, level, |_| true, |ch| match judged.get() {
            Level::UNKNOWN => azos_drv_actuator::pwm::pwm_enable(ch),
            Level(duty, period) => azos_drv_actuator::pwm::pwm_enable_at(ch, duty, period),
        });
        if out.code != outcome::BUSY {
            return out;
        }
        // A duty or a period came in between: whatever it is, the channel is turned on as a full move.
        self.run(PwmIdl::OP_ENABLE, Reach::Control, |_| Level::UNKNOWN, |_| true, azos_drv_actuator::pwm::pwm_enable)
    }
    fn disable(&mut self) -> Out<()> {
        self.run(PwmIdl::OP_DISABLE, Reach::Control, |_| Level::LOW, |_| true, azos_drv_actuator::pwm::pwm_disable)
    }
    fn set_period(&mut self, ns: u32) -> Out<()> {
        // Another thread may set a duty between the look and the write: any period is a full move.
        self.run(PwmIdl::OP_SET_PERIOD, Reach::Control, |_| Level::UNKNOWN, |_| true, |ch| azos_drv_actuator::pwm::pwm_set_period(ch, ns))
    }
    fn set_duty(&mut self, ns: u32) -> Out<()> {
        self.run(PwmIdl::OP_SET_DUTY, Reach::DutyOnly, |ch| pwm_level(ch, Some(ns)), |_| true, |ch| azos_drv_actuator::pwm::pwm_set_duty(ch, ns))
    }
    fn set_duty_pct(&mut self, pct: u32) -> Out<()> {
        self.run(PwmIdl::OP_SET_DUTY_PCT, Reach::DutyOnly, |_| Level(pct, 100), |_| pct <= 100, |ch| azos_drv_actuator::pwm::pwm_set_duty_pct(ch, pct))
    }
}

/// No PWM driver on this build: after the gate every op is `NOT_READY`.
#[cfg(not(feature = "board-io"))]
impl PwmServer {
    fn absent(&self) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::WRITE) {
            return o;
        }
        Out::err(outcome::NOT_READY)
    }
}

#[cfg(not(feature = "board-io"))]
impl azos_devif::Pwm for PwmServer {
    fn enable(&mut self) -> Out<()> {
        self.absent()
    }
    fn disable(&mut self) -> Out<()> {
        self.absent()
    }
    fn set_period(&mut self, _ns: u32) -> Out<()> {
        self.absent()
    }
    fn set_duty(&mut self, _ns: u32) -> Out<()> {
        self.absent()
    }
    fn set_duty_pct(&mut self, _pct: u32) -> Out<()> {
        self.absent()
    }
}

/// The `Spi` interface for one caller (`bus << 8 | cs`). Wire bytes need
/// `WRITE` (a read's first byte is a command); configuration needs `EXEC`.
pub struct SpiServer(pub Caller);

impl SpiServer {
    fn port(&self) -> azos_drv_bus::spi::SpiPort {
        azos_drv_bus::spi::SpiPort::from_badge(self.0.badge)
    }

    /// Op `op_nr`, which puts `sent` on the wire. Only a write's own bytes can be a stop.
    fn send<T: Default>(&self, op_nr: u16, sent: Bytes, op: impl FnOnce(azos_drv_bus::spi::SpiPort) -> Out<T>) -> Out<T> {
        let marked = crate::bus_actuator::marked(azos_devif::key::SPI, self.0.badge);
        if let Err(o) = output_gate::writer(&self.0, marked) {
            return o;
        }
        let mut buf = [0u8; i2c::MAX_BYTES];
        let n = if marked { sent.copy_to(&mut buf) } else { 0 };
        output_gate::bus(&self.0, azos_devif::key::SPI, op_nr, marked, &buf[..n], || op(self.port()))
    }
}

impl azos_devif::Spi for SpiServer {
    fn transfer(&mut self, data: Bytes) -> Out<Bytes> {
        self.send(azos_devif::SpiIdl::OP_TRANSFER, data, |mut port| port.transfer(data))
    }

    fn write(&mut self, data: Bytes) -> Out<()> {
        self.send(azos_devif::SpiIdl::OP_WRITE, data, |mut port| port.write(data))
    }

    fn read(&mut self, reg: u32, len: u32) -> Out<Bytes> {
        self.send(azos_devif::SpiIdl::OP_READ, Bytes::default(), |mut port| port.read(reg, len))
    }

    fn set_mode(&mut self, mode: u32) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        self.port().set_mode(mode)
    }

    fn set_speed(&mut self, hz: u32) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        self.port().set_speed(hz)
    }

    fn hold_cs(&mut self, hold: bool) -> Out<()> {
        self.send(azos_devif::SpiIdl::OP_HOLD_CS, Bytes::default(), |mut port| port.hold_cs(hold))
    }
}

/// The `Can` interface for one caller. Badge 0 is the board; any other is
/// `NO_RESOURCE`. `WRITE` transmits (containment refuses it); `EXEC` retunes.
pub struct CanServer(pub Caller);

impl CanServer {
    fn port(&self) -> Result<azos_drv_bus::can::CanPort, u32> {
        if self.0.badge == 0 {
            Ok(azos_drv_bus::can::CanPort)
        } else {
            Err(outcome::NO_RESOURCE)
        }
    }
}

impl azos_devif::Can for CanServer {
    fn send(&mut self, frame: Frame) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::WRITE) {
            return o;
        }
        match self.port() {
            Ok(mut p) => p.send(frame),
            Err(c) => Out::err(c),
        }
    }

    fn recv(&mut self) -> Out<Frame> {
        if let Err(o) = self.0.gate::<Frame>(CapPerms::READ) {
            return o;
        }
        match self.port() {
            Ok(mut p) => p.recv(),
            Err(c) => Out::err(c),
        }
    }

    fn add_filter(&mut self, id: u32, mask: u32) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        match self.port() {
            Ok(mut p) => p.add_filter(id, mask),
            Err(c) => Out::err(c),
        }
    }

    fn clear_filters(&mut self) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        match self.port() {
            Ok(mut p) => p.clear_filters(),
            Err(c) => Out::err(c),
        }
    }

    fn set_bitrate(&mut self, bps: u32) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        match self.port() {
            Ok(mut p) => p.set_bitrate(bps),
            Err(c) => Out::err(c),
        }
    }

    fn state(&self) -> Out<u32> {
        if let Err(o) = self.0.gate::<u32>(CapPerms::READ) {
            return o;
        }
        match self.port() {
            Ok(p) => p.state(),
            Err(c) => Out::err(c),
        }
    }

    fn recover(&mut self) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        match self.port() {
            Ok(mut p) => p.recover(),
            Err(c) => Out::err(c),
        }
    }
}

/// Why a handle a client hands the kernel as a ring is not one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegionRefusal {
    /// Not a region the caller holds, or it is gone (recorded).
    NotARegion,
    /// The capability lacks the right asked for (recorded under the region's kind).
    Denied,
    /// Swappable: the kernel addresses the pages, which can be out (`Rule::SwappableRing`).
    Swappable,
}

pub(crate) use crate::caller::ring_addressable;

/// The region `handle` names in `tid`'s table, and its size, when it carries `need`. Packed reference only.
pub fn ring_region(tid: u32, handle: CapHandle, need: CapPerms, site: azos_decision::numbers::RingSite) -> Result<(u32, usize), RegionRefusal> {
    let (ty, rights, region) = crate::caller::held(tid, handle).ok_or(RegionRefusal::NotARegion)?;
    if ty != azos_abi::cap::ty::SHM {
        return Err(RegionRefusal::NotARegion);
    }
    if !rights.contains(need) {
        crate::denial::note(tid, ty, azos_caps::cap::CapError::MissingPerms);
        return Err(RegionRefusal::Denied);
    }
    let desc = azos_ipc::memobj::memobj_describe_ref(region).map_err(|_| RegionRefusal::NotARegion)?;
    if !ring_addressable(tid, region, desc.page_count, site) {
        return Err(RegionRefusal::Swappable);
    }
    Ok((region, desc.page_count * azos_arch::PAGE_SIZE))
}

/// The kernel's end of one queue: packed region and the slot count it implies. No address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct QueueEnd {
    pub(crate) region: u32,
    pub(crate) slots: RingCap,
}

impl QueueEnd {
    /// The end `raw` names (`W`-word slots). `WRITE` fills, `READ` drains.
    /// `BAD_ARGUMENT`, `DENIED`, or `UNSUPPORTED` when it is not one piece.
    pub(crate) fn resolve<const W: usize>(who: &Caller, raw: azos_abi::cap::HandleWord, need: CapPerms) -> Result<QueueEnd, u32> {
        let handle = crate::caller::opened(who.tid, raw).ok_or(outcome::BAD_ARGUMENT)?;
        let (region, bytes) = ring_region(who.tid, handle, need, azos_decision::numbers::RingSite::DeviceOrSound).map_err(|e| match e {
            RegionRefusal::NotARegion => outcome::BAD_ARGUMENT,
            RegionRefusal::Denied => outcome::DENIED,
            RegionRefusal::Swappable => outcome::UNSUPPORTED,
        })?;
        let Some(slots) = RingCap::largest(bytes, W * 8) else {
            return Err(outcome::BAD_ARGUMENT);
        };
        let end = QueueEnd { region, slots };
        match azos_ipc::memobj::memobj_with_span_ref(region, end.ring_bytes::<W>(), |_| ()) {
            Ok(Some(())) => Ok(end),
            Ok(None) => Err(outcome::UNSUPPORTED),
            Err(_) => Err(outcome::BAD_ARGUMENT),
        }
    }

    fn ring_bytes<const W: usize>(&self) -> usize {
        SpscSlots::<W>::bytes(self.slots.get())
    }

    /// Run `step` on the ring. `None` when the region is gone or is not one piece.
    fn on_ring<const W: usize, R>(&self, step: impl FnOnce(SpscSlots<'_, W>) -> R) -> Option<R> {
        let r = azos_ipc::memobj::memobj_with_span_ref(self.region, self.ring_bytes::<W>(), |map| {
            SpscSlots::with_cap(map, self.slots).map(step)
        });
        r.ok().flatten().flatten()
    }

    /// Append `item`: `Ok(false)` when full (the item is lost), `Err` when the region is gone.
    pub(crate) fn push<const W: usize>(&self, item: &[u64; W]) -> Result<bool, ()> {
        let step = self.on_ring::<W, _>(|ring| {
            match ring.try_push(item) {
                RingStep::Done => (true, None),
                RingStep::DoneWake { addr } => (true, Some(addr - ring.base())),
                RingStep::Blocked => (false, None),
            }
        });
        match step {
            Some((pushed, wake)) => {
                if let Some(off) = wake {
                    // The reader announced it may be asleep: wake it after the
                    // region table is released.
                    azos_ipc::port::notify_wake_kernel(self.region, off as u32, 1);
                }
                Ok(pushed)
            }
            None => Err(()),
        }
    }

    /// Take the oldest item: `Ok(None)` when the ring is empty.
    pub(crate) fn pop<const W: usize>(&self) -> Result<Option<[u64; W]>, ()> {
        let step = self.on_ring::<W, _>(|ring| {
            let mut out = [0u64; W];
            match ring.try_pop(&mut out) {
                RingStep::Done => (Some(out), None),
                RingStep::DoneWake { addr } => (Some(out), Some(addr - ring.base())),
                RingStep::Blocked => (None, None),
            }
        });
        match step {
            Some((item, wake)) => {
                if let Some(off) = wake {
                    azos_ipc::port::notify_wake_kernel(self.region, off as u32, 1);
                }
                Ok(item)
            }
            None => Err(()),
        }
    }
}

const CHUNK_WORDS: usize = uart::CHUNK_BYTES / 8;

pub(crate) fn words_of<const N: usize>(bytes: &[u8]) -> [u64; N] {
    core::array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8])))
}

fn bytes_of<const N: usize, const B: usize>(words: &[u64; N]) -> [u8; B] {
    let mut b = [0u8; B];
    for (i, w) in words.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    b
}

/// One end of an attachment: a ring the client made, or a client of the
/// kernel's own.
#[derive(Clone, Copy)]
enum Dest {
    Ring(QueueEnd),
    Client(&'static dyn PortClient),
}

struct ChunkRx {
    dest: Dest,
    gone: bool,
}

impl ChunkSink for ChunkRx {
    fn push(&mut self, chunk: &Chunk) -> bool {
        let end = match self.dest {
            Dest::Ring(end) => end,
            Dest::Client(c) => return c.rx(chunk),
        };
        match end.push::<CHUNK_WORDS>(&words_of(&chunk.encode())) {
            Ok(fit) => fit,
            Err(()) => {
                self.gone = true;
                false
            }
        }
    }
}

/// The transmit end. A slot the client wrote wrong is consumed and skipped,
/// not clamped; the skips are bounded so one pass can end.
struct ChunkTx {
    dest: Dest,
    gone: bool,
}

impl ChunkSource for ChunkTx {
    fn pop(&mut self) -> Option<Chunk> {
        let end = match self.dest {
            Dest::Ring(end) => end,
            Dest::Client(c) => return c.tx(),
        };
        for _ in 0..PUMP_SKIPS {
            match end.pop::<CHUNK_WORDS>() {
                Ok(Some(w)) => {
                    if let Some(c) = Chunk::decode(&bytes_of::<CHUNK_WORDS, { uart::CHUNK_BYTES }>(&w)) {
                        return Some(c);
                    }
                }
                Ok(None) => return None,
                Err(()) => {
                    self.gone = true;
                    return None;
                }
            }
        }
        None
    }
}

/// Wrong slots one pass skips before it gives the line back.
const PUMP_SKIPS: usize = 8;

/// A serial line found at run time, offered as a `Uart` port. Methods take
/// `&self`: its lock sleeps, so the table never calls it under the spin lock.
pub trait SerialLine: Send + Sync {
    fn configure(&self, baud: u32, data_bits: u32, parity: u32, stop_bits: u32) -> Out<()>;
    /// Attach the queues a ring-3 client made. `BUSY` if anyone holds the line.
    fn attach(&self, rx: Cap<RxQueue>, tx: Cap<TxQueue>) -> Out<()>;
    /// Attach a client of the kernel's (no queues): the same, for [`PortClient`].
    fn attach_kernel(&self) -> Out<()>;
    fn detach(&self) -> Out<()>;
    fn status(&self) -> Out<uart::Status>;
    /// One pass, both ways. Must not wait on the device or a lock held across
    /// a wait; a line busy with its own bring-up moves nothing.
    fn pump(&self, rx: &mut dyn ChunkSink, tx: &mut dyn ChunkSource) -> usize;
}

/// A kernel client with no queues (the USB serial console). The pump calls it
/// in task context, with no lock of the table held.
pub trait PortClient: Send + Sync {
    /// A chunk the line received; `false` when it was lost.
    fn rx(&self, chunk: &Chunk) -> bool;
    /// The next chunk for the line, if there is one.
    fn tx(&self) -> Option<Chunk>;
    /// Chunks lost on the way to the line since attach, for [`azos_devif::Uart::status`].
    fn lost(&self) -> u32;
}

/// What drives a port: the board adapter (a bare one answers `NO_RESOURCE`),
/// or a plugged [`SerialLine`].
#[derive(Clone)]
enum Line {
    Fixed(BridgePort),
    Plugged(&'static dyn SerialLine),
}

impl Line {
    fn pump(&mut self, rx: &mut ChunkRx, tx: &mut ChunkTx) -> usize {
        match self {
            Line::Fixed(p) => p.pump(rx, tx),
            Line::Plugged(l) => l.pump(rx, tx),
        }
    }
}

impl azos_devif::Uart for Line {
    fn configure(&mut self, baud: u32, data_bits: u32, parity: u32, stop_bits: u32) -> Out<()> {
        match self {
            Line::Fixed(p) => azos_devif::Uart::configure(p, baud, data_bits, parity, stop_bits),
            Line::Plugged(l) => l.configure(baud, data_bits, parity, stop_bits),
        }
    }

    fn attach(&mut self, rx: Cap<RxQueue>, tx: Cap<TxQueue>) -> Out<()> {
        match self {
            Line::Fixed(p) => azos_devif::Uart::attach(p, rx, tx),
            Line::Plugged(l) => l.attach(rx, tx),
        }
    }

    fn detach(&mut self) -> Out<()> {
        match self {
            Line::Fixed(p) => azos_devif::Uart::detach(p),
            Line::Plugged(l) => l.detach(),
        }
    }

    fn status(&self) -> Out<uart::Status> {
        match self {
            Line::Fixed(p) => azos_devif::Uart::status(p),
            Line::Plugged(l) => l.status(),
        }
    }
}

/// One port of the table and the ends attached to it.
struct UartHost {
    line: Line,
    ends: Option<(Dest, Dest)>,
    /// The task that attached them ([`KERNEL_OWNER`] for the kernel).
    owner: u32,
    /// Bumped on attach, end, plug and unplug. A pump pass copies `line` with no
    /// lock held and publishes only if this is still the number it started from.
    gen: u32,
}

/// [`UartHost::owner`] of an attachment the kernel made itself. Not a task id.
const KERNEL_OWNER: u32 = u32::MAX;

/// First hot-plug port (the bridge is the one before it) and how many: the
/// USB class driver serves one serial function at a time.
pub const LINE_PORT_BASE: u32 = BRIDGE_PORT + 1;
pub const LINE_PORTS: usize = 1;

/// Bridge plus the plug slots.
const PORT_SLOTS: usize = 1 + LINE_PORTS;

/// The table slot of port `port`, if the table has it. Slot 0 is the bridge.
const fn slot_of(port: u32) -> Option<usize> {
    if port == BRIDGE_PORT {
        Some(0)
    } else if port >= LINE_PORT_BASE && ((port - LINE_PORT_BASE) as usize) < LINE_PORTS {
        Some(1 + (port - LINE_PORT_BASE) as usize)
    } else {
        None
    }
}

const fn slot_port(slot: usize) -> u32 {
    if slot == 0 { BRIDGE_PORT } else { LINE_PORT_BASE + (slot - 1) as u32 }
}

const fn port_table() -> [UartHost; PORT_SLOTS] {
    let mut t = [const { UartHost { line: Line::Fixed(BridgePort::new(0)), ends: None, owner: 0, gen: 0 } }; PORT_SLOTS];
    let mut i = 0;
    while i < PORT_SLOTS {
        t[i].line = Line::Fixed(BridgePort::new(slot_port(i)));
        i += 1;
    }
    t
}

/// The `Uart` ports: the bridge, then the hot-plugged lines. One static; the ports keep their rings.
static PORTS: SpinLock<[UartHost; PORT_SLOTS]> = SpinLock::new(port_table());

/// Offer a line the kernel found as a `Uart` port. The port number, or `None`
/// when every plug slot is taken.
pub fn plug_line(line: &'static dyn SerialLine) -> Option<u32> {
    let mut t = PORTS.lock();
    let i = (1..PORT_SLOTS).find(|&i| matches!(t[i].line, Line::Fixed(_)))?;
    t[i] = UartHost { line: Line::Plugged(line), ends: None, owner: 0, gen: t[i].gen.wrapping_add(1) };
    Some(slot_port(i))
}

/// Withdraw the line at `port`: the attachment drops with it and a pass in
/// flight publishes nothing. The line is not told; it is the one that found out.
pub fn unplug_line(port: u32) {
    let Some(i) = slot_of(port).filter(|&i| i != 0) else { return };
    let mut t = PORTS.lock();
    t[i] = UartHost { line: Line::Fixed(BridgePort::new(port)), ends: None, owner: 0, gen: t[i].gen.wrapping_add(1) };
}

/// The pump task's TID, `0` until it has started to run.
static PUMP_TID: AtomicU32 = AtomicU32::new(0);

/// The pump task's creation is claimed (by the first attach that found none).
static PUMP_SPAWNED: AtomicBool = AtomicBool::new(false);

/// Ensure the pump exists and sees a new attachment. `false`: creation failed
/// and the caller undoes it. A creation in flight needs no wake.
pub(crate) fn kick_pump() -> bool {
    let tid = PUMP_TID.load(Ordering::Acquire);
    if tid != 0 {
        azos_sched::wq_wake_by_tid(tid);
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
        return true;
    }
    if PUMP_SPAWNED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return true;
    }
    match azos_sched::try_task_create_affinity("dev-pump", pump_task, 0, azos_sched::DEFAULT_PRIORITY, -1) {
        Some(idx) => {
            if let Some(tid) = azos_sched::tid_for_idx(idx) {
                PUMP_TID.store(tid, Ordering::Release);
            }
            true
        }
        None => {
            PUMP_SPAWNED.store(false, Ordering::Release);
            false
        }
    }
}

/// Wake the pump from any context, without creating it. `false` when none exists yet.
pub fn wake_pump() -> bool {
    let tid = PUMP_TID.load(Ordering::Acquire);
    if tid == 0 {
        return false;
    }
    azos_sched::wq_wake_by_tid(tid);
    azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    true
}

/// Host tests: forget the pump task so the next attach creates one (it never runs here).
#[cfg(test)]
pub(crate) fn forget_pump_task() {
    PUMP_TID.store(0, Ordering::Release);
    PUMP_SPAWNED.store(false, Ordering::Release);
}

/// One [`pump`] pass, then sleep until the next is due, or park when nothing is attached.
fn pump_task(_: usize) {
    use azos_time::{now, TIMER_FREQ};
    PUMP_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    let poll_ns = azos_limits::DEVIF_PUMP_POLL_US as u64 * 1_000;
    loop {
        let now_ns = azos_abi::time::ticks_to_ns(now(), TIMER_FREQ);
        match pump(now_ns, poll_ns) {
            Some(due_ns) => {
                let wait = azos_abi::time::ns_to_ticks_ceil(due_ns.saturating_sub(now_ns), TIMER_FREQ);
                azos_sched::task_block(azos_sched::WaitReason::Timer(now() + wait.max(1)));
            }
            None => azos_sched::wq_block_current(),
        }
    }
}

/// A task exited: end what it attached, or a holder of the region could transmit with no endpoint.
pub fn release_all(tid: u32) {
    #[cfg(feature = "virtio-snd")]
    crate::sound_host::release_all(tid);
    for i in 0..PORT_SLOTS {
        let line = {
            let mut t = PORTS.lock();
            if t[i].ends.is_some() && t[i].owner == tid { end_ends(&mut t[i]) } else { Ended::Nothing }
        };
        line.finish();
    }
    #[cfg(feature = "board-io")]
    crate::adc_host::release_all(tid);
    #[cfg(feature = "camera")]
    crate::frame_host::release_all(tid);
}

/// What ending an attachment left to do once the table's lock is released.
enum Ended {
    /// The adapter was told (the table's own); this is its answer.
    Told(Out<()>),
    /// A plugged line holds the attachment: tell it, outside the lock.
    Call(&'static dyn SerialLine),
    /// There was no attachment.
    Nothing,
}

impl Ended {
    fn finish(self) -> Out<()> {
        match self {
            Ended::Told(o) => o,
            Ended::Call(l) => l.detach(),
            Ended::Nothing => Out::ok(()),
        }
    }
}

/// End the attachment (lock held): forget the ends and bump `gen`, so a pass in flight puts nothing back.
fn end_ends(h: &mut UartHost) -> Ended {
    let had = h.ends.take().is_some();
    if had {
        h.gen = h.gen.wrapping_add(1);
    }
    match &mut h.line {
        Line::Fixed(p) => Ended::Told(azos_devif::Uart::detach(p)),
        Line::Plugged(l) if had => Ended::Call(*l),
        Line::Plugged(_) => Ended::Nothing,
    }
}

fn end_attachment(i: usize) {
    let ended = end_ends(&mut PORTS.lock()[i]);
    let _ = ended.finish();
}

/// One pass at `now_ns`: move bytes, take due ADC samples and look at a display a server holds. `poll_ns` is how
/// soon to look again with no interrupt; `None` when nothing is attached.
/// No lock while an adapter works (the bridge busy-waits, a line and the
/// converter sleep). Publish only if `gen` is unchanged; a dead queue ends it.
pub fn pump(now_ns: u64, poll_ns: u64) -> Option<u64> {
    let mut next: Option<u64> = None;
    let mut soonest = |t: u64| next = Some(next.map_or(t, |n| n.min(t)));
    for i in 0..PORT_SLOTS {
        let taken = {
            let t = PORTS.lock();
            t[i].ends.map(|(rx, tx)| (t[i].line.clone(), rx, tx, t[i].gen))
        };
        let Some((mut line, rx, tx, gen)) = taken else { continue };
        let mut sink = ChunkRx { dest: rx, gone: false };
        let mut source = ChunkTx { dest: tx, gone: false };
        line.pump(&mut sink, &mut source);
        let (attached, ended) = {
            let mut t = PORTS.lock();
            let host = &mut t[i];
            let mut ended = Ended::Nothing;
            if host.gen == gen {
                host.line = line;
                if sink.gone || source.gone {
                    ended = end_ends(host);
                }
            }
            (host.ends.is_some(), ended)
        };
        let _ = ended.finish();
        if attached {
            soonest(now_ns.saturating_add(poll_ns));
        }
    }
    #[cfg(feature = "board-io")]
    if let Some(t) = crate::adc_host::pump(now_ns, poll_ns) {
        soonest(t);
    }
    #[cfg(feature = "virtio-snd")]
    if let Some(t) = crate::sound_host::pump(now_ns, poll_ns) {
        soonest(t);
    }
    if let Some(t) = crate::display::pump(now_ns) {
        soonest(t);
    }
    next
}

/// The `Uart` interface for one caller. `uart.1` is the bridge, `uart.2` a
/// plug; any other badge is `NO_RESOURCE`. `WRITE` attaches; `EXEC` configures.
pub struct UartServer(pub Caller);

impl UartServer {
    /// The port's adapter, copied so the op runs with no lock held. Outside the
    /// table, a fresh adapter with nothing behind it answers `NO_RESOURCE`.
    fn line(&self) -> Line {
        match slot_of(self.0.badge) {
            Some(i) => PORTS.lock()[i].line.clone(),
            None => Line::Fixed(BridgePort::new(self.0.badge)),
        }
    }
}

/// Attach `ends` to slot `i` as `owner` on a copy; publish only if `gen` is
/// unchanged. A copy that lost to unplug-and-replug is detached.
fn attach_slot(i: usize, ends: (Dest, Dest), owner: u32, on_line: impl FnOnce(&mut Line) -> Out<()>) -> Out<()> {
    let (mut line, gen) = {
        let t = PORTS.lock();
        if t[i].ends.is_some() {
            return Out::err(outcome::BUSY);
        }
        (t[i].line.clone(), t[i].gen)
    };
    let r = on_line(&mut line);
    if r.code != outcome::OK {
        return r;
    }
    let stale = {
        let mut t = PORTS.lock();
        let host = &mut t[i];
        if host.gen != gen {
            // The line said yes and the slot moved. An unplug forgot the
            // attach with itself; an unplug and a replug of the same line
            // still holds it, and leaving it held makes every later attach
            // `BUSY`. A slot that already records an attachment keeps it.
            let again = match (&line, &host.line) {
                (Line::Plugged(a), Line::Plugged(b)) if host.ends.is_none() => core::ptr::addr_eq(*a, *b),
                _ => false,
            };
            let code = if host.ends.is_some() { outcome::BUSY } else { outcome::NO_RESOURCE };
            Some((again, code))
        } else {
            host.line = line.clone();
            host.ends = Some(ends);
            host.owner = owner;
            host.gen = gen.wrapping_add(1);
            None
        }
    };
    if let Some((again, code)) = stale {
        if again {
            // Outside the lock: a plugged line takes a sleeping lock of its own.
            let _ = azos_devif::Uart::detach(&mut line);
        }
        return Out::err(code);
    }
    if !kick_pump() {
        // No task to move the data: the attachment would never run.
        end_attachment(i);
        return Out::err(outcome::NO_RESOURCE);
    }
    r
}

/// Attach a kernel client to plugged `port` (the USB console). `BUSY` if held,
/// `NO_RESOURCE` if nothing is plugged. The pump polls; `rx` and `tx` run there.
pub fn attach_client(port: u32, client: &'static dyn PortClient) -> Out<()> {
    let Some(i) = slot_of(port) else { return Out::err(outcome::NO_RESOURCE) };
    attach_slot(i, (Dest::Client(client), Dest::Client(client)), KERNEL_OWNER, |line| match line {
        Line::Plugged(l) => l.attach_kernel(),
        Line::Fixed(_) => Out::err(outcome::NO_RESOURCE),
    })
}

impl azos_devif::Uart for UartServer {
    fn configure(&mut self, baud: u32, data_bits: u32, parity: u32, stop_bits: u32) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::EXEC) {
            return o;
        }
        azos_devif::Uart::configure(&mut self.line(), baud, data_bits, parity, stop_bits)
    }

    fn attach(&mut self, rx: Cap<RxQueue>, tx: Cap<TxQueue>) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::WRITE) {
            return o;
        }
        let Some(i) = slot_of(self.0.badge) else {
            return azos_devif::Uart::attach(&mut BridgePort::new(self.0.badge), rx, tx);
        };
        // The queues are resolved before the port's lock is taken (the cap
        // table and the region table are read; the port lock stays a leaf).
        let rx_end = match QueueEnd::resolve::<CHUNK_WORDS>(&self.0, rx.raw(), CapPerms::WRITE) {
            Ok(e) => e,
            Err(c) => return Out::err(c),
        };
        let tx_end = match QueueEnd::resolve::<CHUNK_WORDS>(&self.0, tx.raw(), CapPerms::READ) {
            Ok(e) => e,
            Err(c) => return Out::err(c),
        };
        if rx_end.region == tx_end.region {
            // One ring cannot be both directions: the kernel would read back
            // the bytes it just received.
            return Out::err(outcome::BAD_ARGUMENT);
        }
        attach_slot(i, (Dest::Ring(rx_end), Dest::Ring(tx_end)), self.0.tid, |line| {
            azos_devif::Uart::attach(line, rx, tx)
        })
    }

    fn detach(&mut self) -> Out<()> {
        if let Err(o) = self.0.gate::<()>(CapPerms::WRITE) {
            return o;
        }
        let Some(i) = slot_of(self.0.badge) else {
            return azos_devif::Uart::detach(&mut BridgePort::new(self.0.badge));
        };
        let ended = {
            let mut t = PORTS.lock();
            if t[i].owner == KERNEL_OWNER && t[i].ends.is_some() {
                // The kernel's own attachment (the console) is not the business
                // of a task that holds the port.
                return Out::err(outcome::REFUSED);
            }
            end_ends(&mut t[i])
        };
        ended.finish()
    }

    fn status(&self) -> Out<uart::Status> {
        if let Err(o) = self.0.gate::<uart::Status>(CapPerms::READ) {
            return o;
        }
        let lost = match slot_of(self.0.badge) {
            Some(i) => match PORTS.lock()[i].ends {
                Some((_, Dest::Client(c))) => Some(c),
                _ => None,
            },
            None => None,
        };
        let mut r = azos_devif::Uart::status(&self.line());
        if let (Some(c), true) = (lost, r.code == outcome::OK) {
            r.value.tx_lost = r.value.tx_lost.wrapping_add(c.lost());
        }
        r
    }
}

/// The rows of `Gpio`, `I2c`, `Pwm`, `Spi`, `Can` and `Uart` in the kernel's endpoint table.
pub const GPIO_ROW: crate::row::Hosted =
    crate::hosted!(ring = gpio_ring_served; azos_devif::key::GPIO, azos_devif::GpioIdl, GpioServer);
pub const I2C_ROW: crate::row::Hosted =
    crate::hosted!(ring = i2c_ring_served; azos_devif::key::I2C, azos_devif::I2cIdl, I2cServer);
pub const PWM_ROW: crate::row::Hosted =
    crate::hosted!(ring = pwm_ring_served; azos_devif::key::PWM, azos_devif::PwmIdl, PwmServer);
pub const SPI_ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::SPI, azos_devif::SpiIdl, SpiServer);
pub const CAN_ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::CAN, azos_devif::CanIdl, CanServer);
pub const UART_ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::UART, azos_devif::UartIdl, UartServer);
