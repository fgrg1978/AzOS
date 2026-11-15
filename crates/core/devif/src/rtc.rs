// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `RtcChip` interface: the one real-time clock chip of the machine, as a
//! ring-3 driver serves it to the kernel.
//!
//! Present only when the chip is placed in ring 3 (Kconfig
//! `DRV_RTC_PLACEMENT`): the ring-3 host (`userspace/drivers/rtc_drv`) serves
//! it from the endpoint [`ENDPOINT`] its topology row declares, and the
//! kernel's RTC host (`kernel/src/boot/rtc.rs`) is its only client. A task
//! reaches the chip through the `Clock` interface's `rtc_read` and `rtc_set`,
//! which the kernel serves in either placement; the write-ahead record of a
//! set is the kernel's, so the endpoint carries no `WRITE` capability for
//! anyone else.
//!
//! This is a task-hosted endpoint, not a kernel-hosted interface: it is not in
//! [`crate::IFACES`] and no host key stands for it.
//!
//! Time is UTC seconds since 1970-01-01, as `azos_rtc::Rtc` reads and sets it.
//! A chip's own refusals travel as the outcome of the op: `NOT_READY` for a
//! time the chip says is lost, `FAULT` for a bus or a device that is not the
//! chip, `BAD_ARGUMENT` for a time the chip cannot hold.
//!
//! Register-form interface (`words = 4`).

use crate::outcome::Out;
use azos_idl::azos_interface;

/// The interface id (ASCII "RTCD").
pub const RTC_CHIP_ID: u32 = 0x5254_4344;

/// The endpoint a topology row declares for this object.
pub const ENDPOINT: &str = "endpoint.rtc";

/// The name that endpoint has in the kernel's pool (the grant without its
/// `endpoint.` prefix), which is how the kernel finds it to call it.
pub const ENDPOINT_NAME: &str = "rtc";

#[azos_interface(id = 0x5254_4344, level = 1, words = 4)]
pub trait RtcChip {
    /// The chip's time. The chip's own verdict when it has none to give.
    #[idempotent]
    fn read(&mut self) -> Out<u64>;
    /// Set the chip; it counts on from the instant of the write.
    #[idempotent]
    fn set(&mut self, unix_secs: u64) -> Out<()>;
}

/// The ops of [`RtcChip`] that only read, by name: what the kernel's call by
/// name under containment (`azos_syscall::kcall::Purpose`) declares for each.
/// Every op not named here, a new one included, acts.
pub const OBSERVING_OPS: &[&str] = &["read"];

/// Does the request whose header word is `h` only read? Its interface is
/// [`RTC_CHIP_ID`] and its op is one of [`OBSERVING_OPS`]; anything else, an
/// unknown op included, is taken to act.
pub fn request_observes(h: u64) -> bool {
    azos_idl::header_id(h) == RTC_CHIP_ID
        && RtcChipIdl::OPS.iter().any(|o| o.op == azos_idl::header_op(h) && OBSERVING_OPS.contains(&o.name))
}
