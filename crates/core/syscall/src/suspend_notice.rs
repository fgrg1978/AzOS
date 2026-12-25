// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ring-3 half of a system suspend: a `DevicePower` call, the kernel's own, to each endpoint whose signed name is a device's.

use azos_abi::cap::CapPerms;
use azos_devif::power::runtime::{device_named, kernel_badge};
use azos_devif::power::{DevicePowerCall, DevicePowerClient, PM_SUSPENDED};
use azos_devif::{IdlError, IdlResult, MsgDesc, Transport};
use azos_drv_power::pm::notice::{Answer, Drivers, Notified};
use azos_ipc::endpoint::{endpoint_name_owner, MAX_ENDPOINTS, UNCLAIMED};

static NOTIFIED: Notified<MAX_ENDPOINTS> = Notified::new();

/// The caller of the suspend waits here for each driver, at most `POWER_DEVICE_ANSWER_MS`. `Err`: how many devices stayed up.
pub fn down() -> Result<(), u32> {
    NOTIFIED.down(&Served)
}

/// How many devices did not come back.
pub fn up() -> u32 {
    NOTIFIED.up(&Served)
}

/// Every task the round of [`down`] asks: a freeze before it leaves them running.
pub fn each_server(mut f: impl FnMut(u32)) {
    for slot in 0..MAX_ENDPOINTS {
        if let Some((_, _, server)) = device_at(slot) {
            f(server);
        }
    }
}

/// `(name, its length, the server's TID)` of the device served at `slot`.
fn device_at(slot: usize) -> Option<([u8; azos_ipc::endpoint::ENDPOINT_NAME_MAX], usize, u32)> {
    endpoint_name_owner(slot)
        .filter(|e| e.2 != UNCLAIMED)
        .filter(|e| e.0.get(..e.1).and_then(|n| core::str::from_utf8(n).ok()).is_some_and(|n| device_named(n).is_some()))
}

struct Served;

/// The badge the kernel stamps is its own: the caller of the suspend lends no right to it.
pub struct Named<'a> {
    name: &'a [u8],
    badge: u32,
}

impl Transport for Named<'_> {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        crate::kcall::call_named_badged(self.name, crate::kcall::Purpose::Act, self.badge, msg)
            .map_err(|e| IdlError::Transport(e as isize))
    }
}

/// The kernel's own client of the device endpoint `name` (`pm-<class>-<device>`), `None` for any other name. Its calls end at
/// one deadline, `POWER_DEVICE_ANSWER_MS` from now.
pub fn client(name: &str) -> Option<DevicePowerClient<Named<'_>>> {
    let (class, _) = device_named(name)?;
    let rights = if cfg!(feature = "notice-no-exec-canary") { CapPerms::NONE } else { CapPerms::EXEC };
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    let deadline = now.saturating_add(azos_limits::POWER_DEVICE_ANSWER_MS as u64 * 1_000_000);
    let badge = kernel_badge(class, rights.bits());
    Some(DevicePowerClient::new(Named { name: name.as_bytes(), badge }).with_deadline(deadline))
}

/// Run `f` on the client of the device served at `slot`, `None` when that endpoint is no device's or has no server.
fn with_device<R>(slot: usize, f: impl FnOnce(&str, DevicePowerClient<Named<'_>>) -> R) -> Option<R> {
    let (name, len, _) = device_at(slot)?;
    let name = core::str::from_utf8(name.get(..len)?).ok()?;
    Some(f(name, client(name)?))
}

impl Drivers for Served {
    fn suspend(&self, slot: usize) -> Answer {
        with_device(slot, |name, mut device| {
            if matches!(device.state(), Ok(o) if o.is_ok() && o.value == PM_SUSPENDED) {
                return Answer::Idle;
            }
            match device.suspend() {
                Ok(o) if o.is_ok() => Answer::Down,
                Ok(o) => {
                    azos_records::kwarn!("[PM] {}: its device stays up, outcome {}", name, o.code);
                    Answer::Up
                }
                Err(e) => {
                    azos_records::kwarn!("[PM] {}: no answer to the suspend ({:?})", name, e);
                    Answer::Up
                }
            }
        })
        .unwrap_or(Answer::Idle)
    }

    /// A server that is gone, or came back since, has no suspended device.
    fn resume(&self, slot: usize) -> bool {
        with_device(slot, |name, mut device| {
            let back = matches!(device.resume(), Ok(o) if o.is_ok());
            if !back {
                azos_records::kwarn!("[PM] {}: its device did not resume", name);
            }
            back
        })
        .unwrap_or(true)
    }
}
