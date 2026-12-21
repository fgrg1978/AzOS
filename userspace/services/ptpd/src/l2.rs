// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const ETHERTYPE: u16 = 0x88F7;
/// Destination for every message except peer-delay (Annex F).
pub const GROUP: [u8; 6] = [0x01, 0x1B, 0x19, 0x00, 0x00, 0x00];
pub const HDR: usize = 14;
const VLAN: u16 = 0x8100;

pub fn frame(src: [u8; 6], msg: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = HDR + msg.len();
    let f = out.get_mut(..n)?;
    f[..6].copy_from_slice(&GROUP);
    f[6..12].copy_from_slice(&src);
    f[12..14].copy_from_slice(&ETHERTYPE.to_be_bytes());
    f[HDR..].copy_from_slice(msg);
    Some(n)
}

pub fn message(frame: &[u8]) -> Option<&[u8]> {
    let ty = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
    let (ty, at) = if ty == VLAN { (u16::from_be_bytes([*frame.get(16)?, *frame.get(17)?]), HDR + 4) } else { (ty, HDR) };
    (ty == ETHERTYPE).then(|| &frame[at..])
}

/// Clock identity from `mac`, EUI-64 form, as IEEE 1588 §7.5.2.2.2 suggests.
pub fn mac_identity(mac: [u8; 6]) -> [u8; 8] {
    [mac[0], mac[1], mac[2], 0xFF, 0xFE, mac[3], mac[4], mac[5]]
}

/// Wall time of monotonic `stamp_ns`. `wall_now` and `mono_now` are one paired reading.
pub fn wall_of(stamp_ns: u64, wall_now: i128, mono_now: u64) -> i128 {
    wall_now - (mono_now as i128 - stamp_ns as i128)
}
