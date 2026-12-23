// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A call is answered from the chip's state after the use, never from the sample taken before the pause.
//! A suspended chip is resumed and re-measured first. A chip that could not be resumed answers nothing.

/// The endpoints the driver serves, by the word an accepted call names them with; 0 for one the row does not grant.
#[derive(Clone, Copy)]
pub struct Endpoints {
    pub powermon: u64,
    pub power: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Iface {
    PowerMon,
    DevicePower,
}

impl Endpoints {
    /// The one interface a call may reach: that of the endpoint its caller holds. The header is the caller's own word.
    pub fn iface(&self, endpoint: u64) -> Option<Iface> {
        match endpoint {
            0 => None,
            e if e == self.powermon => Some(Iface::PowerMon),
            e if e == self.power => Some(Iface::DevicePower),
            _ => None,
        }
    }
}

pub trait Unit {
    /// Resume the chip if it is suspended and start its idle clock.
    /// `Some(true)` if it was resumed, `Some(false)` if it was running, `None` if it could not be resumed.
    fn begin(&mut self) -> Option<bool>;
    /// Take a fresh sample once the chip is running again after a pause.
    fn woke(&mut self);
    /// Start the idle clock once the call is served.
    fn done(&mut self);
}

/// `serve` reads the state the use leaves. `None` if the chip could not be resumed and `serve` did not run.
pub fn serve_use<U: Unit, R>(unit: &mut U, serve: impl FnOnce(&mut U) -> R) -> Option<R> {
    match unit.begin() {
        Some(true) => unit.woke(),
        Some(false) => {}
        None => return None,
    }
    let out = serve(unit);
    unit.done();
    Some(out)
}
