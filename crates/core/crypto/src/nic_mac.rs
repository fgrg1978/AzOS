// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The station address of a network controller that brings none: the board's own from its seed, or a new one at each boot.

use crate::hkdf::hmac_sha256;

pub type Mac = [u8; 6];

/// Where [`station`] took the address from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    BoardSeed,
    /// Drawn now, so the next boot has another.
    Random,
}

/// Locally administered, unicast.
const fn local(mut mac: Mac) -> Mac {
    mac[0] = mac[0] & 0xFC | 0x02;
    mac
}

/// The address of the interface `selector` names, under the seed's key for `board_seed::Use::NicMac`.
/// `selector` says where the interface sits, the same at every boot: never the order it came up in, never a serial number.
pub fn fallback_mac(key: &[u8; 32], selector: &[u8]) -> Mac {
    let tag = hmac_sha256(key, &[selector]);
    local(core::array::from_fn(|i| tag[i]))
}

/// Longest controller place [`usb_place`] takes.
pub const USB_AT_MAX: usize = 58;

/// The selector of the function on `root_port`, and the hub ports in `route` behind it, of the USB controller at `at`, with its length.
/// The zero after `at` is in no other interface's selector. `None`: `at` is too long.
pub fn usb_place(at: &[u8], root_port: u8, route: u32) -> Option<([u8; USB_AT_MAX + 6], usize)> {
    let mut place = [0; USB_AT_MAX + 6];
    let n = at.len();
    place.get_mut(..n).filter(|_| n <= USB_AT_MAX)?.copy_from_slice(at);
    place[n + 1] = root_port;
    place[n + 2..n + 6].copy_from_slice(&route.to_be_bytes());
    Some((place, n + 6))
}

/// The seed's address with a `key`, else one that `draw` fills. `None` when `draw` has no entropy: the interface stays down.
pub fn station(key: Option<&[u8; 32]>, selector: &[u8], draw: impl FnOnce(&mut Mac) -> bool) -> Option<(Source, Mac)> {
    if let Some(key) = key {
        return Some((Source::BoardSeed, fallback_mac(key, selector)));
    }
    let mut mac = [0; 6];
    draw(&mut mac).then(|| (Source::Random, local(mac)))
}
