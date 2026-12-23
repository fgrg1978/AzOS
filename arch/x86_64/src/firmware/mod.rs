// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub mod acpi;
pub mod bootinfo;
pub mod efi;
pub mod ir_policy;
pub mod suspend;
pub mod power;
pub use suspend::SystemSuspendMissing;
pub mod limine;
pub mod platform;

pub fn system_suspend_support() -> Result<(), SystemSuspendMissing> {
    suspend::s3_available(crate::firmware::platform::platform().acpi.fadt.as_ref())
}
