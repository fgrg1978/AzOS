// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The i8042 PS/2 controller, over [`PortIo`]. Every wait is at most `spins` status reads
//! (Kconfig `PS2_WAIT_SPINS`); a missing controller fails the step. Translation stays off.
//! The caller routes the lines, then calls [`enable_irqs`].
//! [`enable_irqs`], so an edge is never raised into a masked entry.

use azos_drvkit::PortIo;

pub const PORT_DATA: u16 = 0x60;
pub const PORT_CMD: u16 = 0x64;

/// Output buffer full: a byte is waiting at [`PORT_DATA`].
pub const ST_OBF: u8 = 0x01;
/// Input buffer full: the controller has not taken the last byte we wrote.
pub const ST_IBF: u8 = 0x02;
/// The byte waiting at [`PORT_DATA`] came from the mouse port.
pub const ST_AUX: u8 = 0x20;

const CMD_READ_CFG: u8 = 0x20;
const CMD_WRITE_CFG: u8 = 0x60;
const CMD_AUX_OFF: u8 = 0xA7;
const CMD_AUX_ON: u8 = 0xA8;
const CMD_AUX_TEST: u8 = 0xA9;
const CMD_SELF_TEST: u8 = 0xAA;
const CMD_KBD_TEST: u8 = 0xAB;
const CMD_KBD_OFF: u8 = 0xAD;
const CMD_KBD_ON: u8 = 0xAE;
const CMD_TO_AUX: u8 = 0xD4;

const CFG_KBD_IRQ: u8 = 0x01;
const CFG_AUX_IRQ: u8 = 0x02;
const CFG_KBD_CLOCK_OFF: u8 = 0x10;
const CFG_AUX_CLOCK_OFF: u8 = 0x20;
const CFG_TRANSLATE: u8 = 0x40;

const SELF_TEST_OK: u8 = 0x55;
const PORT_TEST_OK: u8 = 0x00;

const DEV_ACK: u8 = 0xFA;
const DEV_RESEND: u8 = 0xFE;
const DEV_SELF_TEST_OK: u8 = 0xAA;
const DEV_RESET: u8 = 0xFF;
const KBD_SET_SCANCODE: u8 = 0xF0;
const KBD_SET_2: u8 = 0x02;
const DEV_ENABLE_STREAM: u8 = 0xF4;
const MOUSE_SET_RATE: u8 = 0xF3;
const MOUSE_GET_ID: u8 = 0xF2;
/// Device id of a wheel mouse (IntelliMouse).
const MOUSE_ID_WHEEL: u8 = 3;
/// Sample rates which, in this order, switch an IntelliMouse to four-byte packets.
const WHEEL_KNOCK: [u8; 3] = [200, 100, 80];

/// How many times to resend a device command after it answers `0xFE`.
const RESENDS: u32 = 3;
/// Output bytes to discard before giving up. The buffer is only a few deep.
/// A longer run means this data port is not a controller's.
const DRAIN_MAX: u32 = 64;
/// Extra waits, in multiples of `spins`, for a device to finish reset. A
/// keyboard self-test can take about half a second. An absent device never
/// acknowledges the reset, so it never reaches this wait.
const RESET_WAIT_FACTOR: u32 = 8;

/// Why the controller did not come up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// The status port reads all ones: nothing answers.
    Floating,
    /// A wait ran out.
    Timeout(&'static str),
    /// Controller self-test answered with something other than `0x55`.
    SelfTest(u8),
    /// No port passed its interface test, or no device acknowledged its reset.
    NoDevice,
}

impl Fail {
    pub const fn describe(&self) -> &'static str {
        match self {
            Fail::Floating => "status port floats (no controller)",
            Fail::Timeout(w) => w,
            Fail::SelfTest(_) => "controller self-test failed",
            Fail::NoDevice => "no keyboard or mouse answered",
        }
    }
}

/// What is attached after [`init`], plus the configuration byte [`enable_irqs`] writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub kbd: bool,
    pub aux: bool,
    /// The mouse has a wheel, so its packets are four bytes.
    pub wheel: bool,
    cfg: u8,
}

fn wait_write<P: PortIo>(p: &P, spins: u32, what: &'static str) -> Result<(), Fail> {
    for _ in 0..spins {
        if p.inb(PORT_CMD) & ST_IBF == 0 {
            return Ok(());
        }
    }
    Err(Fail::Timeout(what))
}

fn wait_read<P: PortIo>(p: &P, spins: u32, what: &'static str) -> Result<u8, Fail> {
    for _ in 0..spins {
        if p.inb(PORT_CMD) & ST_OBF != 0 {
            return Ok(p.inb(PORT_DATA));
        }
    }
    Err(Fail::Timeout(what))
}

fn send_cmd<P: PortIo>(p: &P, spins: u32, cmd: u8) -> Result<(), Fail> {
    wait_write(p, spins, "controller did not take a command")?;
    p.outb(PORT_CMD, cmd);
    Ok(())
}

fn send_data<P: PortIo>(p: &P, spins: u32, v: u8) -> Result<(), Fail> {
    wait_write(p, spins, "controller did not take a data byte")?;
    p.outb(PORT_DATA, v);
    Ok(())
}

fn query<P: PortIo>(p: &P, spins: u32, cmd: u8, what: &'static str) -> Result<u8, Fail> {
    send_cmd(p, spins, cmd)?;
    wait_read(p, spins, what)
}

fn write_cfg<P: PortIo>(p: &P, spins: u32, cfg: u8) -> Result<(), Fail> {
    send_cmd(p, spins, CMD_WRITE_CFG)?;
    send_data(p, spins, cfg)
}

/// Discard whatever the output buffer holds. `false` when it never empties.
fn drain<P: PortIo>(p: &P) -> bool {
    for _ in 0..DRAIN_MAX {
        if p.inb(PORT_CMD) & ST_OBF == 0 {
            return true;
        }
        let _ = p.inb(PORT_DATA);
    }
    false
}

/// One byte to a device (`aux`: the mouse, via `0xD4`), then its ack.
/// A `0xFE` answer is resent. `false` when no ack arrives.
fn dev_send<P: PortIo>(p: &P, spins: u32, aux: bool, v: u8) -> bool {
    for _ in 0..=RESENDS {
        let sent = (!aux || send_cmd(p, spins, CMD_TO_AUX).is_ok()) && send_data(p, spins, v).is_ok();
        if !sent {
            return false;
        }
        match wait_read(p, spins, "device did not answer") {
            Ok(DEV_ACK) => return true,
            Ok(DEV_RESEND) => continue,
            _ => return false,
        }
    }
    false
}

/// Reset one device: ack, then self-test `0xAA`. A mouse then sends its id byte, which is read and dropped.
fn dev_reset<P: PortIo>(p: &P, spins: u32, aux: bool) -> bool {
    if !dev_send(p, spins, aux, DEV_RESET) {
        return false;
    }
    let long = spins.saturating_mul(RESET_WAIT_FACTOR);
    if wait_read(p, long, "device reset").ok() != Some(DEV_SELF_TEST_OK) {
        return false;
    }
    if aux {
        let _ = wait_read(p, spins, "mouse id");
    }
    true
}

/// The sample-rate knock, then the id byte. A mouse that does not know the
/// commands answers `0xFE`. [`dev_send`] gives up, and it stays a three-byte mouse.
fn mouse_has_wheel<P: PortIo>(p: &P, spins: u32) -> bool {
    for rate in WHEEL_KNOCK {
        if !(dev_send(p, spins, true, MOUSE_SET_RATE) && dev_send(p, spins, true, rate)) {
            return false;
        }
    }
    dev_send(p, spins, true, MOUSE_GET_ID) && wait_read(p, spins, "mouse id").ok() == Some(MOUSE_ID_WHEEL)
}

pub fn init<P: PortIo>(p: &P, spins: u32) -> Result<Found, Fail> {
    if p.inb(PORT_CMD) == 0xFF {
        return Err(Fail::Floating);
    }
    send_cmd(p, spins, CMD_KBD_OFF)?;
    send_cmd(p, spins, CMD_AUX_OFF)?;
    if !drain(p) {
        return Err(Fail::Floating);
    }
    let cfg = query(p, spins, CMD_READ_CFG, "configuration byte")?;
    // Aux was just turned off. A controller with a second port shows that by
    // setting the aux clock-disable bit.
    let aux_off_seen = cfg & CFG_AUX_CLOCK_OFF != 0;
    let cfg = cfg & !(CFG_KBD_IRQ | CFG_AUX_IRQ | CFG_TRANSLATE);
    write_cfg(p, spins, cfg)?;

    let st = query(p, spins, CMD_SELF_TEST, "controller self-test")?;
    if st != SELF_TEST_OK {
        return Err(Fail::SelfTest(st));
    }
    // The self-test can clear the configuration byte.
    write_cfg(p, spins, cfg)?;

    // A second port is present when disable set the clock-disable bit and enable cleared it.
    send_cmd(p, spins, CMD_AUX_ON)?;
    let dual = aux_off_seen
        && query(p, spins, CMD_READ_CFG, "configuration byte")? & CFG_AUX_CLOCK_OFF == 0;
    send_cmd(p, spins, CMD_AUX_OFF)?;

    let mut kbd = query(p, spins, CMD_KBD_TEST, "keyboard port test")? == PORT_TEST_OK;
    let mut aux = dual && query(p, spins, CMD_AUX_TEST, "mouse port test")? == PORT_TEST_OK;
    if !kbd && !aux {
        return Err(Fail::NoDevice);
    }

    let mut cfg = cfg;
    if kbd {
        send_cmd(p, spins, CMD_KBD_ON)?;
        cfg &= !CFG_KBD_CLOCK_OFF;
    }
    if aux {
        send_cmd(p, spins, CMD_AUX_ON)?;
        cfg &= !CFG_AUX_CLOCK_OFF;
    }
    let _ = drain(p);

    kbd = kbd && dev_reset(p, spins, false)
        && dev_send(p, spins, false, KBD_SET_SCANCODE) && dev_send(p, spins, false, KBD_SET_2)
        && dev_send(p, spins, false, DEV_ENABLE_STREAM);
    aux = aux && dev_reset(p, spins, true);
    let wheel = aux && mouse_has_wheel(p, spins);
    aux = aux && dev_send(p, spins, true, DEV_ENABLE_STREAM);
    if !kbd && !aux {
        return Err(Fail::NoDevice);
    }
    if !kbd {
        send_cmd(p, spins, CMD_KBD_OFF)?;
        cfg |= CFG_KBD_CLOCK_OFF;
    }
    if !aux {
        send_cmd(p, spins, CMD_AUX_OFF)?;
        cfg |= CFG_AUX_CLOCK_OFF;
    }
    write_cfg(p, spins, cfg)?;
    let _ = drain(p);
    Ok(Found { kbd, aux, wheel: aux && wheel, cfg })
}

/// Enable interrupts for the ports in `found`. The lines are already routed.
/// Writes only. A byte that arrives between the two accesses is left for the handler.
pub fn enable_irqs<P: PortIo>(p: &P, spins: u32, found: &Found) -> Result<(), Fail> {
    let mut cfg = found.cfg;
    if found.kbd {
        cfg |= CFG_KBD_IRQ;
    }
    if found.aux {
        cfg |= CFG_AUX_IRQ;
    }
    write_cfg(p, spins, cfg)
}
