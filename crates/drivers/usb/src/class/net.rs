// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::cdc::SendError;
use super::{Claim, Match, UsbClass, UsbDevice};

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
