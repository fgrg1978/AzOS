// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Sensor` interface the kernel hosts, one instance per badge. `READ` is
//! the authority. The badge names a granted sensor. A reading is the newest
//! sample, with the stamp it was acquired. A record that does not fit a reply
//! (a LiDAR scan, a camera frame) is `UNSUPPORTED`.

use azos_abi::cap::CapPerms;
use azos_devif::sensor::{Sample, TYPES};
use azos_devif::{outcome, Out};
use azos_drv_base::sensors::{self, ReadError};

use azos_abi::error::Status;
use azos_abi::sensor_sample::instance::{ENCODER, ODOM};

use crate::caller::Caller;

/// An io_ring pass serves a published stream, or a chip whose read does not sleep. Unregistered is refused without a read.
pub(crate) fn ring_served(badge: u32) -> bool {
    sensors::get(badge).is_none_or(|s| !s.may_sleep())
}

/// The `Sensor` interface for one caller.
pub struct SensorServer(pub Caller);

impl azos_devif::Sensor for SensorServer {
    fn read(&self) -> Out<Sample> {
        if let Err(o) = self.0.gate::<Sample>(CapPerms::READ) {
            return o;
        }
        let Some(sensor) = sensors::get(self.0.badge) else {
            return Out::err(if (self.0.badge as usize) < sensors::INSTANCES { outcome::NOT_READY } else { outcome::BAD_ARGUMENT });
        };
        match sensor.read() {
            Ok(s) => Out::ok(s),
            Err(ReadError::Unsupported) => Out::err(outcome::UNSUPPORTED),
            Err(ReadError::NotReady | ReadError::Io) => Out::err(outcome::NOT_READY),
        }
    }

    fn bind_vdso(&mut self) -> Out<bool> {
        if let Err(o) = self.0.gate::<bool>(CapPerms::READ) {
            return o;
        }
        if self.0.badge >= TYPES {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        // CANARY, never in a real build: the bind skips the image's answer.
        // A producer this image does not build leaves the slot vacant, and a
        // bind would have the timer publish a slot nothing feeds.
        if !cfg!(feature = "vdso-bind-canary") && sensors::get(self.0.badge).is_none() {
            return Out::err(outcome::NOT_READY);
        }
        match bind_sensor(self.0.tid, self.0.badge) {
            Ok(published) => Out::ok(published),
            Err(_) => Out::err(outcome::NOT_READY),
        }
    }
}

/// Types the timer interrupt can sample: encoder and odometry, both lock-free.
pub(crate) fn isr_sampled(t: u32) -> bool {
    matches!(t, ENCODER | ODOM)
}

/// Publish sensor type `t` into the caller's vDSO page. `Ok(true)` when the
/// timer samples it, `Ok(false)` when it has no interrupt-safe source.
fn bind_sensor(tid: u32, t: u32) -> Result<bool, Status> {
    let Some(f) = azos_sched::scheduler::current_task_vdso_facts() else {
        return Err(Status::Invalid);
    };
    if !azos_mm::vdso::task_page_bind_sensor(f.idx, tid, t) {
        return Err(Status::NotFound);
    }
    Ok(isr_sampled(t))
}

/// The row of `Sensor` in the kernel's endpoint table.
pub const ROW: crate::row::Hosted =
    crate::hosted!(ring = ring_served; azos_devif::key::SENSOR, azos_devif::SensorIdl, SensorServer);
