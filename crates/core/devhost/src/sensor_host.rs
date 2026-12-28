// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel `Sensor` host, one instance per badge. `READ` is the authority. The badge names a granted sensor.
//! A reading is the newest sample, with the stamp it was acquired. A record that does not fit a reply (a LiDAR scan, a camera frame) is `UNSUPPORTED`.

use azos_abi::cap::{ty, CapHandle, CapPerms, HandleWord, CAP_NULL};
use azos_abi::vdso::VTP_SENSOR_SLOTS;
use azos_caps::{cap::{sweep_epoch, swept_epoch, CapTable}, cap_store};
use azos_common::hook::AtomicFn;
use azos_devif::sensor::{Channel, Sample};
use azos_devif::{outcome, Out};
use azos_drv_base::instances::Lease;
use azos_drv_base::sensors::{self, ReadError, Sensor, Stream};
use azos_mm::vdso::{SlotUpdate, VDSO_SENSOR_DATA_MAX};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::caller::Caller;

/// An io_ring pass serves a published stream, or a chip whose read does not sleep. Unregistered is refused without a read.
pub(crate) fn ring_served(badge: u32) -> bool {
    sensors::get(badge).is_none_or(|s| !s.may_sleep())
}

/// Runtime canary `sensor-describe-short` (set by the kernel at boot): a description starts at a record's second value. Read only in a `canary-runtime` build.
static DESCRIBE_SHORT: AtomicBool = AtomicBool::new(false);

/// Arm the runtime canary `sensor-describe-short`.
pub fn canary_describe_short() {
    DESCRIBE_SHORT.store(true, Ordering::Relaxed);
}

pub struct SensorServer(pub Caller);

impl SensorServer {
    /// The sensor the badge names, or what a call on it answers.
    fn sensor(&self) -> Result<Lease<'static, Sensor>, u32> {
        let past = self.0.badge as usize >= sensors::INSTANCES;
        sensors::get(self.0.badge).ok_or(if past { outcome::BAD_ARGUMENT } else { outcome::NOT_READY })
    }
}

impl azos_devif::Sensor for SensorServer {
    fn read(&self) -> Out<Sample> {
        if let Err(o) = self.0.gate::<Sample>(CapPerms::READ) {
            return o;
        }
        let sensor = match self.sensor() {
            Ok(s) => s,
            Err(code) => return Out::err(code),
        };
        match sensor.read() {
            Ok(s) => Out::ok(s),
            Err(ReadError::Unsupported) => Out::err(outcome::UNSUPPORTED),
            Err(ReadError::NotReady | ReadError::Io) => Out::err(outcome::NOT_READY),
        }
    }

    fn describe(&self, index: u32) -> Out<Channel> {
        if let Err(o) = self.0.gate::<Channel>(CapPerms::READ) {
            return o;
        }
        let index = index as usize + usize::from(cfg!(feature = "canary-runtime") && DESCRIBE_SHORT.load(Ordering::Relaxed));
        match self.sensor() {
            Ok(s) => s.channels().get(index).map_or(Out::err(outcome::UNSUPPORTED), |c| Out::ok(c.describe())),
            Err(code) => Out::err(code),
        }
    }

    fn bind_vdso(&mut self) -> Out<bool> {
        if let Err(o) = self.0.gate::<bool>(CapPerms::READ) {
            return o;
        }
        let Some(slot) = STREAMS.get(self.0.badge as usize) else {
            return Out::err(outcome::BAD_ARGUMENT);
        };
        let sensor = sensors::get(self.0.badge);
        // CANARY, never in a real build: the bind skips the image's answer.
        // A producer this image does not build leaves the number vacant, and a bind would promise a slot nothing feeds.
        if !cfg!(feature = "vdso-bind-canary") && sensor.is_none() {
            return Out::err(outcome::NOT_READY);
        }
        let Some(stream) = sensor.and_then(|s| s.stream()) else {
            return Out::ok(false);
        };
        if word_reads(self.0.tid, self.0.ep) != Some(true) {
            return Out::ok(false);
        }
        slot.set(Some(stream));
        let bound = azos_sched::scheduler::current_task_vdso_facts()
            .is_some_and(|f| azos_mm::vdso::task_page_bind_sensor(f.idx, self.0.tid, self.0.badge, self.0.ep));
        if bound { Out::ok(true) } else { Out::err(outcome::NOT_READY) }
    }
}

/// The stream behind each slot of the per-task page, set at a bind: the timer interrupt copies from it and cannot take the
/// registry's lock.
static STREAMS: [AtomicFn<&'static Stream>; VTP_SENSOR_SLOTS] = [const { AtomicFn::new() }; VTP_SENSOR_SLOTS];

/// Per task slot, the revocations its page waits to see swept before a slot word is believed again. 0: it waits for none.
static AWAITED: [AtomicU64; azos_limits::MAX_TASKS] = [const { AtomicU64::new(0) }; azos_limits::MAX_TASKS];

/// Whether this tick may believe the slot words of the task in slot `idx`. Asked once a tick, before a word is loaded.
pub fn settled(idx: usize) -> bool {
    // `swept` first: a revocation counted between the two loads reads as one in flight.
    let swept = swept_epoch();
    AWAITED.get(idx).is_some_and(|a| settle(a, swept, sweep_epoch()))
}

/// While a revocation is swept, a slot below the revoked one still has a live word. A tick waits for the sweep of what it
/// saw made, never for one made later: a program that revokes in a loop delays another's slots by a sweep at a time and
/// cannot stop them. A revocation made during such a wait takes effect one tick after its own sweep.
pub(crate) fn settle(awaited: &AtomicU64, swept: u64, cleared: u64) -> bool {
    let waits = awaited.load(Ordering::Relaxed);
    if swept == cleared {
        if waits != 0 {
            awaited.store(0, Ordering::Relaxed);
        }
        return true;
    }
    if waits != 0 && swept < waits {
        return false;
    }
    awaited.store(cleared, Ordering::Relaxed);
    waits != 0
}

/// Whether the endpoint capability `cap` of `tid` lets it read, by its slot word alone, so an interrupt can ask. `None`
/// when no table can be read without its lock. A capability with a deadline or a caveat is a no: its warrant is what says,
/// and `read` asks it.
fn word_reads(tid: u32, cap: HandleWord) -> Option<bool> {
    let h = CapHandle::from_word(cap).unwrap_or(CAP_NULL);
    let w = cap_store::slot_word(cap_store::table_of(tid)?, h);
    Some(CapTable::word_names(w, h, ty::ENDPOINT, CapPerms::READ).is_some())
}

/// The timer interrupt's copy of sensor `n` for `tid`, bound with `cap`: the stream's newest sample, with its flags and
/// stamp. `settled` is [`settled`]'s answer for this tick.
pub fn timer_sample(settled: bool, tid: u32, n: u32, cap: HandleWord, buf: &mut [u8; VDSO_SENSOR_DATA_MAX]) -> SlotUpdate {
    match word_reads(tid, cap) {
        Some(true) if settled => {}
        // A dead word is dead whatever is being swept.
        Some(false) => return SlotUpdate::Revoked,
        _ => return SlotUpdate::Unchanged,
    }
    match STREAMS.get(n as usize).and_then(AtomicFn::get).map(|s| s.latest()) {
        Some((seq, s)) if seq != 0 => SlotUpdate::Sample { len: s.copy_to(buf), flags: s.flags, acq_ns: s.acq_ns },
        _ => SlotUpdate::Unchanged,
    }
}

pub const ROW: crate::row::Hosted =
    crate::hosted!(ring = ring_served; azos_devif::key::SENSOR, azos_devif::SensorIdl, SensorServer);
