// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `Sensor::bind_vdso` also builds without `use-robot`, so the generic image's answer comes from the real `SensorServer`.

use super::harness::serial;
use crate::khost::Caller;
use crate::sensor_host::SensorServer;
use azos_abi::cap::{CapHandle, CapPerms};
use azos_devif::sensor::instance::{BATTERY, ENCODER, GPS, IMU, ODOM, POWER};
use azos_devif::{key, outcome, Sensor};

const TID: u32 = 0x7e51_0002;
const SLOT: usize = 43;

/// The task that binds, with an empty table and the page of slot 0, whose frame this answers.
fn scene() -> usize {
    ipc_task_pool::shim_bind(TID, SLOT);
    azos_caps::cap_store::reset(TID);
    azos_sched::set_current_task_tid(TID);
    // Another owner in between: the claim zeroes what an earlier test left.
    azos_mm::vdso::task_page_claim(0, TID + 1).expect("a page for the slot");
    azos_mm::vdso::task_page_claim(0, TID).expect("a page for the slot").phys
}

/// A `sensor.<n>` capability with `READ` in the task's own table; `ops` of 0 is no mask.
fn sensor_cap(n: u32, ops: u64) -> CapHandle {
    azos_ipc::endpoint::kernel_endpoint_cap_ops(TID, CapPerms::READ, key::SENSOR, n, ops).expect("a free slot").raw()
}

fn bind(n: u32, cap: CapHandle) -> azos_devif::Out<bool> {
    SensorServer(Caller { tid: TID, badge: n, rights: CapPerms::READ, ep: cap.to_word() }).bind_vdso()
}

/// **A bind to the vDSO page, with the page mapped, answers by what the image
/// attached.** A number whose producer is not built in is vacant and refused
/// like a read of it (`NOT_READY`). With the robot extension a sensor with a
/// stream binds and the interrupt publishes it; the encoder is a chip here,
/// which only a read samples. Without it the robot's numbers are vacant, and
/// the power monitor, the board I/O's, binds only with `board-io`.
/// Run both ways: the default features, and `--no-default-features` with
/// `board-io` (a board-io image without the robot) and without it.
///
/// **Canary** (`vdso-bind-canary`, a gate row, run without `use-robot`):
/// `bind_vdso` skips the vacancy check, so the build without the robot answers
/// `Ok` for all five.
#[test]
fn a_vdso_bind_of_a_robot_sensor_follows_the_robot_domain() {
    let _g = serial();
    scene();
    for n in [IMU, ODOM, ENCODER, GPS, BATTERY] {
        let out = bind(n, sensor_cap(n, 0));
        if cfg!(feature = "use-robot") {
            assert!(out.is_ok(), "sensor {n} with the Robot domain: code {}", out.code);
            assert_eq!(out.value, n != ENCODER, "sensor {n}");
        } else {
            assert_eq!(out.code, outcome::NOT_READY, "sensor {n} without the Robot domain");
        }
    }
    let power = bind(POWER, sensor_cap(POWER, 0));
    if cfg!(feature = "board-io") {
        assert!(power.is_ok() && !power.value, "the board I/O's power monitor binds as read-only, code {}", power.code);
    } else {
        assert_eq!(power.code, outcome::NOT_READY, "the power monitor without the board's I/O");
    }
    azos_caps::cap_store::reset(TID);
}

#[cfg(feature = "use-robot")]
mod page {
    use super::*;
    use azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_SYNTHETIC;
    use azos_abi::vdso::*;
    use azos_robot_sensors as board;

    fn word(phys: usize, off: usize) -> u32 {
        // SAFETY: `phys` is the page the slot's claim allocated; every offset here is inside it.
        unsafe { core::ptr::read_volatile((azos_mm::addr::phys_to_virt(phys) + off) as *const u32) }
    }

    /// `[seq, len, flags, instance, first payload word]` of the odometry's slot.
    fn slot(phys: usize) -> [u32; 5] {
        let s = VTP_SENSORS + ODOM as usize * VTP_SENSOR_STRIDE;
        [s, s + 4, s + VTP_SENSOR_FLAGS, s + VTP_SENSOR_INSTANCE, s + VTP_SENSOR_DATA].map(|o| word(phys, o))
    }

    /// **A bound sensor's slot carries the sample's flags, and ends with the
    /// capability it was bound with.** Canaries `sensor-vdso-flags-dropped`
    /// (the flags word is written 0) and `sensor-vdso-kept-after-revoke` (the
    /// publisher does not ask for the capability again).
    #[test]
    fn revoked_sensor_leaves_the_page() {
        let _g = serial();
        let phys = scene();
        let cap = sensor_cap(ODOM, 0);
        assert!(bind(ODOM, cap).value);
        assert_eq!(word(phys, VTP_SENSOR_COUNT), ODOM + 1);
        let mut tx = board::ODOM_SENSOR.producer().expect("the test is the producer");
        tx.publish(board::odom_sample(1200, 90, 5));
        crate::vdso_notify::vdso_task_tick(1_000);
        assert_eq!(slot(phys), [1, 16, SENSOR_SAMPLE_FLAG_SYNTHETIC, ODOM, 1200]);

        assert!(azos_caps::cap_store::delete_moved(TID, cap), "the capability is gone");
        tx.publish(board::odom_sample(1300, 90, 6));
        crate::vdso_notify::vdso_task_tick(2_000);
        assert_eq!(slot(phys), [0; 5], "a reading outlived the capability");
        assert_eq!(word(phys, VTP_SENSOR_MASK), 0);
    }

    /// **A producer that stopped does not look alive**: a tick that finds the sample the slot holds changes nothing in it.
    /// Canary `sensor-vdso-restamps`.
    #[test]
    fn stopped_sensor_keeps_its_slot() {
        let _g = serial();
        let phys = scene();
        assert!(bind(ODOM, sensor_cap(ODOM, 0)).value);
        let mut tx = board::ODOM_SENSOR.producer().expect("the test is the producer");
        tx.publish(board::odom_sample(1200, 90, 50));
        let stamp = VTP_SENSORS + ODOM as usize * VTP_SENSOR_STRIDE + 8;
        crate::vdso_notify::vdso_task_tick(1_000);
        let first = (slot(phys), word(phys, stamp));
        crate::vdso_notify::vdso_task_tick(2_000);
        assert_eq!((slot(phys), word(phys, stamp)), first, "the same sample again");
        tx.publish(board::odom_sample(1300, 90, 60));
        crate::vdso_notify::vdso_task_tick(3_000);
        assert_eq!((slot(phys)[0], slot(phys)[4], word(phys, stamp)), (2, 1300, 3_000));
        azos_caps::cap_store::reset(TID);
    }

    /// **No table to ask is not a revocation**, and neither is a sweep under way: the slot waits. A dead word is one at once.
    /// Canary `sensor-vdso-no-table-revokes`.
    #[test]
    fn unasked_capability_is_not_revoked() {
        use crate::sensor_host::timer_sample;
        use azos_mm::vdso::SlotUpdate;
        let _g = serial();
        scene();
        let cap = sensor_cap(ODOM, 0);
        let ask = |settled, tid, cap: CapHandle| timer_sample(settled, tid, ODOM, cap.to_word(), &mut [0; 32]);
        assert!(matches!(ask(true, TID + 1, cap), SlotUpdate::Unchanged), "a task with no table");
        assert!(matches!(ask(false, TID, cap), SlotUpdate::Unchanged));
        assert!(azos_caps::cap_store::delete_moved(TID, cap));
        assert!(matches!(ask(false, TID, cap), SlotUpdate::Revoked));
    }

    /// **A loop of revocations does not stop another task's slots.** A tick waits for the sweep of the revocations it saw,
    /// not for the ones made since. Canary `sensor-vdso-waits-for-all`.
    #[test]
    fn revocation_loop_does_not_freeze() {
        use crate::sensor_host::settle;
        use core::sync::atomic::AtomicU64;
        let a = AtomicU64::new(0);
        assert!(settle(&a, 7, 7), "nothing in flight");
        assert!(!settle(&a, 7, 8), "the first tick that sees one waits");
        assert!(!settle(&a, 7, 9), "and waits while its sweep runs");
        // From here the loop never leaves an instant with nothing in flight.
        let believed = (8..40).filter(|&swept| settle(&a, swept, swept + 2)).count();
        assert!(believed >= 10, "{believed} of 32 ticks");
        assert!(settle(&a, 50, 50));
        assert!(!settle(&a, 50, 51), "a new one is waited for again");
    }

    /// **A capability with a caveat is not bound**: its warrant, which the
    /// interrupt cannot ask, is what admits a use. The holder reads with `read`.
    #[test]
    fn masked_sensor_cap_binds_nothing() {
        let _g = serial();
        let phys = scene();
        let out = bind(ODOM, sensor_cap(ODOM, 0b110));
        assert!(out.is_ok() && !out.value, "code {}", out.code);
        assert_eq!(word(phys, VTP_SENSOR_MASK), 0);
        azos_caps::cap_store::reset(TID);
    }
}
