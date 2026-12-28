// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The numbers the `power` endpoint answers a refusal with are the ones the kernel's own reasons have.

use azos_abi::power::*;
use azos_drv_power::pm::suspend::Reason;
use azos_sched::smp::hart_set::HotplugReason;

const _: () = {
    assert!(Reason::Disabled.code() == SUSPEND_REFUSED_DISABLED);
    assert!(Reason::NoFirmware.code() == SUSPEND_REFUSED_NO_FIRMWARE);
    assert!(Reason::NoResumeEntry.code() == SUSPEND_REFUSED_NO_RESUME_ENTRY);
    assert!(Reason::NoAcpiS3.code() == SUSPEND_REFUSED_NO_ACPI_S3);
    assert!(Reason::CpusOnline.code() == SUSPEND_REFUSED_CPUS_ONLINE);
    assert!(Reason::NoWakeSource.code() == SUSPEND_REFUSED_NO_WAKE_SOURCE);
    assert!(Reason::FreezeFailed.code() == SUSPEND_REFUSED_FREEZE_FAILED);
    assert!(Reason::DeviceBusy.code() == SUSPEND_REFUSED_DEVICE_BUSY);
    assert!(Reason::SaveFailed.code() == SUSPEND_REFUSED_SAVE_FAILED);
    assert!(Reason::EnterFailed.code() == SUSPEND_REFUSED_ENTER_FAILED);
    assert!(Reason::NoFreezer.code() == SUSPEND_REFUSED_NO_FREEZER);
    assert!(Reason::InProgress.code() == SUSPEND_REFUSED_IN_PROGRESS);
    assert!(Reason::Asserted.code() == SUSPEND_REFUSED_ASSERTED);
    assert!(Reason::EffectLive.code() == SUSPEND_REFUSED_EFFECT_LIVE);
    assert!(Reason::WakePending.code() == SUSPEND_REFUSED_WAKE_PENDING);
    assert!(Reason::DriverBusy.code() == SUSPEND_REFUSED_DRIVER_BUSY);
    assert!(Reason::GuestRuns.code() == SUSPEND_REFUSED_GUEST_RUNS);
    // The endpoint's own answer: no suspend was asked for.
    assert!(Reason::of(SUSPEND_REFUSED_PROVENANCE as u8).is_none());
};

const _: () = {
    assert!(HotplugReason::NotPossible.code() == HOTPLUG_REFUSED_NOT_POSSIBLE);
    assert!(HotplugReason::NoChange.code() == HOTPLUG_REFUSED_NO_CHANGE);
    assert!(HotplugReason::BootCpu.code() == HOTPLUG_REFUSED_BOOT_CPU);
    assert!(HotplugReason::LastCpu.code() == HOTPLUG_REFUSED_LAST_CPU);
    assert!(HotplugReason::CallerCpu.code() == HOTPLUG_REFUSED_CALLER_CPU);
    assert!(HotplugReason::RealTime.code() == HOTPLUG_REFUSED_REAL_TIME);
    assert!(HotplugReason::Isolated.code() == HOTPLUG_REFUSED_ISOLATED);
    assert!(HotplugReason::Pinned.code() == HOTPLUG_REFUSED_PINNED);
    assert!(HotplugReason::NotAtPrefixEdge.code() == HOTPLUG_REFUSED_NOT_AT_PREFIX_EDGE);
    assert!(HotplugReason::NoFirmware.code() == HOTPLUG_REFUSED_NO_FIRMWARE);
    assert!(HotplugReason::Busy.code() == HOTPLUG_REFUSED_BUSY);
    assert!(HotplugReason::Timeout.code() == HOTPLUG_REFUSED_TIMEOUT);
    assert!(HotplugReason::FirmwareRefused.code() == HOTPLUG_REFUSED_FIRMWARE_REFUSED);
    assert!(HotplugReason::NeverStopped.code() == HOTPLUG_REFUSED_NEVER_STOPPED);
    assert!(HotplugReason::InterruptStays.code() == HOTPLUG_REFUSED_INTERRUPT_STAYS);
    assert!(HotplugReason::ALL.len() as u32 + 1 == HOTPLUG_REFUSED_COUNT);
};
