// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a USB network function is to the kernel NIC adapter
//! (`crates/drivers/usb-net`): CDC-ECM/NCM and SMSC LAN95xx share one trait,
//! one lock and one turn of the `usb` task.

use super::cdc::SendError;
use super::{Claim, Match, UsbClass, UsbDevice};

/// A network function's protocol, as the adapter drives it. Everything is
/// called under the adapter's lock; nothing here waits for the device.
pub trait NetFunction: UsbClass {
    /// The rules to register the class driver under, one registry entry each
    /// (a CDC function has two interfaces, a vendor one one).
    const RULES: &'static [Match];
    /// The claim to open a session for next; `None` when there is none.
    fn session_wanted(&self) -> Option<Claim>;
    /// Open the pipes of the claim [`NetFunction::session_wanted`] named.
    fn open(&mut self, dev: &mut dyn UsbDevice);
    /// Advance setup, reap completions, post receive buffers, clean up after
    /// an unplug.
    fn service(&mut self);
    fn is_ready(&self) -> bool;
    /// Received frames wait for the stack.
    fn rx_pending(&self) -> bool;
    /// A transfer went into a pipe since the last call.
    fn take_submitted(&mut self) -> bool;
    /// Claim whose port is owed one strike ([`UsbDevice::misbehaved`]), if the driver gave up.
    fn strike_owed(&mut self) -> Option<Claim>;
    /// The function's MAC address; all-zero while it is not ready.
    fn mac(&self) -> [u8; 6];
    /// Queue a whole Ethernet frame.
    fn send(&mut self, frame: &[u8]) -> Result<(), SendError>;
    /// The next received frame into `out`; its length, 0 when none waits.
    fn recv(&mut self, out: &mut [u8]) -> usize;
    /// Submit what [`NetFunction::send`] queued. A function that packs frames closes the open block here.
    fn ring(&mut self);
}
