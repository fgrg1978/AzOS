// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real-time clock chip as a [`DeviceHost`]: one chip driver
//! (`crates/drivers/rtc`) behind the host's lock, serving the `RtcChip`
//! interface. The ring-3 host (`userspace/drivers/rtc_drv`) is this over the
//! chip its register window or I2C endpoint opens and its program's lock; the
//! kernel's own host (`kernel/src/boot/rtc.rs`) calls the same `Rtc` trait on
//! the same chip types directly, so the contract test
//! (`tests/host/devhost-tests`) runs both shapes over one register model.
//!
//! The lock is held across one chip transfer, never across a wait.

use core::marker::PhantomData;

use azos_abi::ipc_msg::MsgDesc;
use azos_devif::outcome;
use azos_devif::{Out, RtcChip, RtcChipIdl};
use azos_hwbus::Device;
use azos_rtc::{Error, Rtc};
use azos_safety_list::PlaceSpec;

use crate::host::{DeviceHost, HostError, HostLock, Who};

/// A chip's refusal as the outcome the interface carries it in; the kernel's
/// client reads the same three back into the chip's own errors.
pub const fn outcome_of(e: Error) -> u32 {
    match e {
        Error::Lost => outcome::NOT_READY,
        Error::Range => outcome::BAD_ARGUMENT,
        Error::Bus | Error::NoDevice => outcome::FAULT,
    }
}

/// The chip as the interface's server: each op is one chip call.
struct Serving<'a, R: Rtc>(&'a mut R);

impl<R: Rtc> RtcChip for Serving<'_, R> {
    fn read(&mut self) -> Out<u64> {
        match self.0.read() {
            // Canary: a time the chip says is lost is served as the epoch
            // (`a_lost_time_is_refused_under_both_harnesses` goes red).
            Err(Error::Lost) if cfg!(feature = "rtc-lost-as-zero-canary") => Out::ok(0),
            Ok(t) => Out::ok(t),
            Err(e) => Out::err(outcome_of(e)),
        }
    }

    fn set(&mut self, unix_secs: u64) -> Out<()> {
        match self.0.set(unix_secs) {
            Ok(()) => Out::ok(()),
            Err(e) => Out::err(outcome_of(e)),
        }
    }
}

/// The real-time clock chip `R`, behind the host's lock `L`.
pub struct RtcChipHost<R: Rtc, L: HostLock<R>> {
    state: L,
    chip: PhantomData<fn() -> R>,
}

impl<R: Rtc, L: HostLock<R>> RtcChipHost<R, L> {
    /// The host over `state`, not yet bound.
    pub const fn new(state: L) -> Self {
        RtcChipHost { state, chip: PhantomData }
    }

    /// The lock itself: a host that fills its state late (a ring-3 program
    /// opens its chip at start) reaches it here.
    pub fn lock(&self) -> &L {
        &self.state
    }

    /// Run `f` on the chip under the host's lock.
    pub fn with<T>(&self, f: impl FnOnce(&mut R) -> T) -> T {
        self.state.with(f)
    }
}

impl<R: Rtc + Send, L: HostLock<R>> DeviceHost for RtcChipHost<R, L> {
    /// A task-hosted endpoint (`endpoint.rtc`), not a kernel-table row.
    const KEY: u16 = 0;
    /// The chip keeps the time; the host holds nothing a restart rebuilds.
    const STATELESS: bool = true;
    const DRIVER: &'static str = azos_safety_list::RTC.driver;

    /// Nothing to take the chip to: it is read and set, never configured. A
    /// row may not say `stateless` of a host that is not.
    fn bind(&self, _: Option<&Device>, place: &PlaceSpec) -> Result<(), HostError> {
        if place.stateless && !Self::STATELESS { Err(HostError::NotBound) } else { Ok(()) }
    }

    fn quiesce(&self) -> Result<(), HostError> {
        Ok(())
    }

    /// The host writes no register but the time: the alarm and interrupt
    /// registers stay as they were, which is the power-on state.
    fn reset(&self) -> Result<(), HostError> {
        Ok(())
    }

    fn unbind(&self) {}

    fn serve<W: Who>(&self, _: &W, req: &MsgDesc, rep: &mut MsgDesc) {
        self.with(|c| {
            let _ = RtcChipIdl::dispatch(&mut Serving(c), req, rep);
        });
    }
}
