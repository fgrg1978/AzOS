// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Sync and Delay_Req (event messages).
pub const PORT_EVENT: u16 = 319;
/// Announce, Follow_Up, and Delay_Resp (general messages).
pub const PORT_GENERAL: u16 = 320;
/// IPv4 group every PTP port joins (`PTP-primary`, IEEE 1588 Annex D).
pub const GROUP: [u8; 4] = [224, 0, 1, 129];

/// Clock identity for `ip`: the tag `AzPT` plus the address. IEEE 1588 §7.5.2.2.2 requires a value unique on the network, and two nodes here never share an address.
pub fn ip_identity(ip: [u8; 4]) -> [u8; 8] {
    [b'A', b'z', b'P', b'T', ip[0], ip[1], ip[2], ip[3]]
}

/// Domain the `[clock]` row declares (`MemObj inspect.clock`, `clock/ptp_domain`). Missing when the row declares none. A value past `u8` is no domain; truncating it would invent one.
pub fn domain_of(v: Option<u64>) -> Option<u8> {
    u8::try_from(v?).ok()
}
