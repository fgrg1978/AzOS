// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// How far a control write reaches, how a sample bounds itself, and the flush before a reset.

use super::harness::serial;
use crate::devices::pwm_control_reaches_a_motor;
use azos_abi::cap::{CapKind, CapPerms};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7000_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, Ordering::SeqCst)
}

const SLOT: usize = 58;

/// Two task tables: `cap_store` goes through `ipc_task_pool`. A non-zero `user_pt` is enough.
fn as_user(tid: u32) {
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0xBAD0_0000);
    azos_sched::set_current_task_tid(tid);
}

fn hold(tid: u32, kind: CapType, resource: u32, perms: CapPerms) {
    assert!(
        azos_caps::cap_store::with_table(tid, |t| t.grant_raw(kind, perms, resource))
            .flatten()
            .is_some(),
        "could not grant {kind:?} {resource:#x} to {tid:#x}"
    );
}

#[test]
fn a_control_write_on_a_free_channel_reaches_no_motor_on_independent_hardware() {
    let _g = serial();
    azos_robot::motor::shim_clear_motor_channels();
    azos_robot::motor::shim_bind_motor_channel(0);   // motor 0 -> PWM channel 0

    use azos_drv_actuator::pwm_domain::PWM_DOMAIN_INDEPENDENT_8;

    assert!(
        !pwm_control_reaches_a_motor(PWM_DOMAIN_INDEPENDENT_8, 2),
        "the OpenCores core gives channel 2 its own register block, so a \
         control write named for it cannot change motor 0's timing"
    );
    assert!(
        !pwm_control_reaches_a_motor(PWM_DOMAIN_INDEPENDENT_8, 3),
        "same independence, any channel of the instance"
    );
    azos_robot::motor::shim_clear_motor_channels();
}

#[test]
fn a_control_write_on_a_free_channel_reaches_the_motor_on_the_vf2_driver_domain() {
    let _g = serial();
    azos_robot::motor::shim_clear_motor_channels();
    azos_robot::motor::shim_bind_motor_channel(0);   // motor 0 -> PWM channel 0

    use azos_drv_actuator::pwm_domain::PwmDomain;
    const SHARED_TEST_DOMAIN: PwmDomain = azos_drv_actuator::pwm_domain::PWM_DOMAIN_VF2_DRIVER;

    assert!(
        pwm_control_reaches_a_motor(SHARED_TEST_DOMAIN, 2),
        "one shared control register serves all four channels, so a write \
         named for channel 2 changes motor 0's timing"
    );
    assert!(
        pwm_control_reaches_a_motor(SHARED_TEST_DOMAIN, 3),
        "same register, any channel of the instance"
    );
    azos_robot::motor::shim_clear_motor_channels();
}

#[test]
fn a_control_write_on_the_motors_own_channel_is_always_refused() {
    let _g = serial();
    azos_robot::motor::shim_clear_motor_channels();
    azos_robot::motor::shim_bind_motor_channel(0);
    use azos_drv_actuator::pwm_domain::{PWM_DOMAIN_INDEPENDENT_8, PWM_DOMAIN_VF2_DRIVER};
    assert!(pwm_control_reaches_a_motor(PWM_DOMAIN_INDEPENDENT_8, 0));
    assert!(pwm_control_reaches_a_motor(PWM_DOMAIN_VF2_DRIVER, 0));
    azos_robot::motor::shim_clear_motor_channels();
}

#[test]
fn with_no_motor_bound_a_control_write_reaches_nothing() {
    let _g = serial();
    azos_robot::motor::shim_clear_motor_channels();
    use azos_drv_actuator::pwm_domain::{PWM_DOMAIN_INDEPENDENT_8, PWM_DOMAIN_VF2_DRIVER};
    assert!(!pwm_control_reaches_a_motor(PWM_DOMAIN_INDEPENDENT_8, 2));
    assert!(!pwm_control_reaches_a_motor(PWM_DOMAIN_VF2_DRIVER, 2));
}


/// Canary. Copy `self.len` bytes instead of `min(len, out.len())` in `Sample::copy_to`: the sentinel bytes are overwritten.
#[test]
fn a_sample_never_copies_past_the_callers_buffer() {
    use azos_devif::sensor::{Sample, SAMPLE_BYTES};
    let data = [0xA5u8; 8];
    let s = Sample::new(&data, 0, 0);

    let mut dst = [0u8; 16];
    dst[8..].copy_from_slice(&[0x5Au8; 8]);

    assert_eq!(s.copy_to(&mut dst[..8]), 8);
    assert_eq!(&dst[..8], &data[..], "the fitting copy did not land");
    assert_eq!(&dst[8..], &[0x5Au8; 8], "the fitting copy ran past its own length");

    for declared in [0usize, 1, 7] {
        let mut probe = [0u8; 16];
        probe[8..].copy_from_slice(&[0x5Au8; 8]);
        assert_eq!(s.copy_to(&mut probe[..declared]), declared, "declared {declared}");
        assert!(probe[declared..8].iter().all(|&b| b == 0), "declared {declared}: bytes past the slice");
        assert_eq!(&probe[8..], &[0x5Au8; 8], "declared {declared}: the sentinel was touched");
    }

    let mut big = [0u8; 64];
    assert_eq!(s.copy_to(&mut big), 8);

    let long = [1u8; 100];
    let c = Sample::new(&long, 0, 0);
    assert_eq!(c.len as usize, SAMPLE_BYTES);
}

struct SyncRecorder;
impl crate::file_ops::FileOps for SyncRecorder {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { -1 }
    fn close(&self, _: i32) -> i64 { -1 }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { -1 }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { -1 }
    fn dup(&self, _: i32) -> i64 { -1 }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn release_all(&self, _: u32) -> usize { 0 }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { 0 }
    fn sync_all(&self) -> crate::file_ops::SyncAllOut {
        syscall_test_drivers::shim_fwd::note("sync_all");
        crate::file_ops::SyncAllOut { volumes: 1, failed: 0, timed_out: 0 }
    }
}
static SYNC_RECORDER: SyncRecorder = SyncRecorder;
static ARMED_FOR_FLIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn records_hook() -> bool {
    syscall_test_drivers::shim_fwd::note("records_hook");
    !ARMED_FOR_FLIGHT.load(std::sync::atomic::Ordering::SeqCst)
}
fn devices_hook(power_off: bool) {
    syscall_test_drivers::shim_fwd::note(if power_off { "devices_off" } else { "devices_kept" });
}

/// Canaries. Delete `orderly_storage_down()` from `power_off_orderly`: the shutdown log has no sync. Swap its sync and disk lines: the disk shuts down first. Delete the flush from `reboot_orderly`: no console flush. Pass the same word to the devices from both: the watchdog runs on through a power-off, or stops before a reset that may hang.
#[test]
fn an_orderly_reset_makes_data_durable_then_flushes_the_console() {
    let _g = serial();
    crate::file_ops::set_file_ops(&SYNC_RECORDER);
    crate::handlers::set_orderly_power_hook(records_hook);
    crate::handlers::set_orderly_devices_hook(devices_hook);
    let calls: [(&str, &str, fn() -> crate::handlers::ArmedForFlight); 2] = [
        ("reboot", "devices_kept", crate::handlers::reboot_orderly),
        ("shutdown", "devices_off", crate::handlers::power_off_orderly),
    ];
    for (name, devices, call) in calls {
        syscall_test_drivers::shim_fwd::arm(Default::default());
        let r = std::panic::catch_unwind(call);
        let mut log = syscall_test_drivers::shim_fwd::disarm().expect("recorder armed").log;
        // The clock reads that time the steps are not steps.
        log.retain(|e| e != "get_time");
        assert!(r.is_err(), "{name}: the reset stand-in was not reached");
        assert_eq!(
            log,
            ["records_hook", "sync_all", "blkdev_shutdown", devices, "console_flush_for_reboot"],
            "{name}",
        );
    }
    crate::file_ops::__file_ops_clear_for_tests();
}

/// A power-off or reboot asked in the air is refused before anything goes down, and the caller is told.
///
/// **Mutation.** Ignore the hook's answer in `power_off_orderly` or `reboot_orderly`: the volumes are synced and the firmware is asked.
#[test]
fn armed_vehicle_keeps_the_power() {
    let _g = serial();
    crate::file_ops::set_file_ops(&SYNC_RECORDER);
    crate::handlers::set_orderly_power_hook(records_hook);
    crate::handlers::set_orderly_devices_hook(devices_hook);
    ARMED_FOR_FLIGHT.store(true, std::sync::atomic::Ordering::SeqCst);
    let calls: [fn() -> crate::handlers::ArmedForFlight; 2] = [crate::handlers::reboot_orderly, crate::handlers::power_off_orderly];
    let answers = calls.map(|call| {
        syscall_test_drivers::shim_fwd::arm(Default::default());
        let returned = std::panic::catch_unwind(call).is_ok();
        (returned, syscall_test_drivers::shim_fwd::disarm().expect("recorder armed").log)
    });
    ARMED_FOR_FLIGHT.store(false, std::sync::atomic::Ordering::SeqCst);
    crate::file_ops::__file_ops_clear_for_tests();
    for (returned, log) in answers {
        assert!(returned, "the firmware was asked with the vehicle in the air");
        assert_eq!(log, ["records_hook"]);
    }
}
