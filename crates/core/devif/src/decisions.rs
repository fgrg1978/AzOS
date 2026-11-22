// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The decision server's endpoint: the badge of its export-only right.
//!
//! The `Decisions` object itself is `userspace/lib/decisions`; what the kernel
//! needs to know is here, because the seeder (`azos_ipc::cap_seed`) stamps the
//! badge and the crates under `crates/` cannot depend on userspace.

/// The endpoint a topology row declares for the decision server.
pub const ENDPOINT: &str = "endpoint.decisions";

/// The sticky badge the kernel stamps on the lend right of [`ENDPOINT`]
/// (`DUP` beside the call right, no `READ`): the right of a gateway that
/// forwards records off the machine (`RPCSRV.ELF`, `ZENOHD.ELF`, `MCPD.ELF`).
/// Every copy it derives keeps the bit (`CapExt::STICKY`), and the server
/// answers a call that carries it from the records of exporting Domains only.
pub const EXPORT_BADGE: u32 = azos_abi::cap::DECISIONS_EXPORT_BADGE;

/// The badge the kernel stamps on a calling grant of [`ENDPOINT`] with rights
/// `perms` (`CapPerms` bits), `None` for a plain grant (a reader on the machine).
pub const fn grant_badge(perms: u8) -> Option<u32> {
    use azos_abi::cap::CapPerms;
    if perms & CapPerms::DUP.bits() != 0 && perms & CapPerms::READ.bits() == 0 {
        Some(EXPORT_BADGE)
    } else {
        None
    }
}
