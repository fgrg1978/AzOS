// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Places kept on frozen surfaces for what no kernel serves yet (`Documentation/abi.md`, "Places kept").
//!
//! Whatever a program can set here is refused with `Invalid`; whatever a kernel answers here is 0, "not told". The places
//! are the same in every build. A constant moves to the surface it belongs to, with that surface's minor raised, when a
//! kernel serves it.

/// Lowest bit of the outcome a server states in the `flags` of a reply.
pub const MSG_OUTCOME_SHIFT: u32 = 3;
/// The bits of the outcome.
pub const MSG_OUTCOME_MASK: u32 = 3 << MSG_OUTCOME_SHIFT;
/// Not told, or not known. A reply that says nothing reads as this and never as done.
pub const OUTCOME_UNCERTAIN: u32 = 0;
/// Allowed, and not sent yet.
pub const OUTCOME_AUTHORISED: u32 = 1;
/// Sent; what became of it is not known.
pub const OUTCOME_SENT: u32 = 2;
/// The other side confirmed it.
pub const OUTCOME_CONFIRMED: u32 = 3;

/// `label_wide` bit, a secrecy class: the data does not leave this machine.
pub const LABEL_WIDE_STAYS: u64 = 1 << 32;

/// `SpawnReq::flags`: the child holds what it is lent and can receive no new way out.
pub const SPAWN_F_CLOSED: u32 = 64;
/// `SpawnReq::flags`: the child runs as a rehearsal: what it writes and the effects it asks for are held.
pub const SPAWN_F_REHEARSE: u32 = 128;

/// The argument of `SYS_CAP_REVOKE` that takes how long the caller waits for the access to end: absolute nanoseconds on
/// `MONO`, 0 the kernel's own bound.
pub const REVOKE_DEADLINE_ARG: usize = 1;
/// The result register of `SYS_CAP_REVOKE` that gives the number of its receipt; 0 none.
pub const REVOKE_RECEIPT_REG: usize = 2;
/// Bit of the first extra result of `SYS_CAP_REVOKE`, beside `CAP_REVOKE_PENDING`: another machine has not confirmed yet.
/// Only 0 says that it ended.
pub const CAP_REVOKE_REMOTE: u64 = 2;

/// Value of the closed word of a shared ring (0 open, 1 closed and not told why): the link to the other machine was cut.
/// Whatever is not 0 is closed.
pub const CLOSED_LINK_CUT: u32 = 2;
/// Closed: the lender took it back.
pub const CLOSED_WITHDRAWN: u32 = 3;
/// Closed: its time ran out.
pub const CLOSED_EXPIRED: u32 = 4;

/// Lowest bit, in the answer of `CAP_INFO_QUERY`, of where the endpoint's server lives.
pub const CAP_INFO_PLACE_SHIFT: u32 = 25;
/// Width of that field.
pub const CAP_INFO_PLACE_BITS: u32 = 2;
/// Not told.
pub const PLACE_UNTOLD: u8 = 0;
/// Inside the kernel.
pub const PLACE_KERNEL: u8 = 1;
/// In a program of its own.
pub const PLACE_RING3: u8 = 2;
/// In another machine. The answer for a proxy endpoint, whose server here only carries the calls: never [`PLACE_RING3`].
pub const PLACE_REMOTE: u8 = 3;

/// Budget kind: bytes read from and written to storage.
pub const BUDGET_STORAGE_BYTES: u8 = 8;
/// Budget kind: bytes that leave the machine.
pub const BUDGET_EGRESS_BYTES: u8 = 9;
