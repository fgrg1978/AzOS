// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::cdc::SendError;
use super::{Claim, Match, UsbClass, UsbDevice};

/// Asked for the address of a function whose device has none: its controller's index, and [`UsbDevice::info`] 8. `None`: there is none to give.
pub type AddressOf = fn(controller: u8, port_path: u64) -> Option<[u8; 6]>;

/// The machine's own word for it (`given`, the device tree's) before the one the board makes (`own`).
pub fn address(given: Option<[u8; 6]>, own: impl FnOnce() -> Option<[u8; 6]>) -> Option<[u8; 6]> {
    // Not all zero (a tree the firmware did not fill in), not multicast.
    given.filter(|m| *m != [0; 6] && m[0] & 1 == 0).or_else(own)
}

/// Called under the adapter's lock. Nothing here waits on the device.
pub trait NetFunction: UsbClass {
    const RULES: &'static [Match];
    fn session_wanted(&self) -> Option<Claim>;
    fn open(&mut self, dev: &mut dyn UsbDevice);
    fn service(&mut self);
    fn is_ready(&self) -> bool;
    fn rx_pending(&self) -> bool;
    fn take_submitted(&mut self) -> bool;
    fn strike_owed(&mut self) -> Option<Claim>;
    fn mac(&self) -> [u8; 6];
    fn send(&mut self, frame: &[u8]) -> Result<(), SendError>;
    fn recv(&mut self, out: &mut [u8]) -> usize;
    fn ring(&mut self);
}
