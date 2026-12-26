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
pub const MSG_OUTCOME_MASK: u32 = 7 << MSG_OUTCOME_SHIFT;
/// Not told, or not known. A reply that says nothing reads as this and never as done.
pub const OUTCOME_UNCERTAIN: u32 = 0;
/// Allowed, and not sent yet.
pub const OUTCOME_AUTHORISED: u32 = 1;
/// Sent; what became of it is not known.
pub const OUTCOME_SENT: u32 = 2;
/// The other side confirmed it.
pub const OUTCOME_CONFIRMED: u32 = 3;
/// Held: it waits for a person, and is not sent.
pub const OUTCOME_HELD: u32 = 4;
/// It was held and let go, and is not sent yet.
pub const OUTCOME_RELEASED: u32 = 5;
/// It was held and dropped: it will not be sent.
pub const OUTCOME_DROPPED: u32 = 6;

/// Flight-recorder record kind: `[permit id u32][action id]`, which action the effect of that permit belongs to. Like
/// [`crate::permit::INTENT_RECORD_KIND`] it is named by a permit id, and every id but 0 is refused.
pub const ACTION_RECORD_KIND: u8 = 0x0A;
/// Bytes of an action id. Drawn at random where the action starts, so two machines never give the same one.
pub const ACTION_ID_BYTES: usize = 16;
/// Flight-recorder record kind: what became of the effect of a permit, `[permit id u32]` and the fields at the
/// `STEP_*` offsets of the 20-byte payload, little-endian.
pub const STEP_RECORD_KIND: u8 = 0x0B;
/// `u32`: the permit whose effect must have happened first; 0 none.
pub const STEP_DEPENDS_ON: usize = 4;
/// `u8`: who allowed it ([`approver`]).
pub const STEP_APPROVER: usize = 8;
/// `u8`: the service it left by ([`counter_kind`]).
pub const STEP_COUNTER: usize = 9;
/// `u8`: what the action is ([`action_kind`]).
pub const STEP_ACTION_KIND: usize = 10;
/// `u8`: an `OUTCOME_*` in the low three bits, the rest 0.
pub const STEP_OUTCOME: usize = 11;
/// `u64`: energy charged to the action so far, in millijoules; 0 not measured.
pub const STEP_ENERGY: usize = 12;

const _: () = assert!(crate::permit::PERMIT_ID_BYTES + ACTION_ID_BYTES == 20 && STEP_ENERGY + 8 == 20);
const _: () = assert!(STEP_DEPENDS_ON == crate::permit::PERMIT_ID_BYTES && STEP_APPROVER == STEP_DEPENDS_ON + crate::permit::PERMIT_ID_BYTES);

/// What an action is.
pub mod action_kind {
    /// Not told.
    pub const UNTOLD: u8 = 0;
    /// An update of the system or of a package.
    pub const UPDATE: u8 = 1;
    /// A driver at work.
    pub const DRIVER: u8 = 2;
    /// A helper program started for one job.
    pub const HELPER: u8 = 3;
    /// A task handed to an agent.
    pub const AGENT: u8 = 4;
}

/// Who allowed an effect.
pub mod approver {
    /// Not told.
    pub const UNTOLD: u8 = 0;
    /// A person at the trusted surface.
    pub const PERSON: u8 = 1;
    /// A device that shows the intent and answers for the person.
    pub const WITNESS: u8 = 2;
    /// A rule the owner left standing.
    pub const RULE: u8 = 3;
    /// A second owner, beside the first.
    pub const SECOND_OWNER: u8 = 4;
}

/// Which kind of service an effect leaves by.
pub mod counter_kind {
    /// Not told.
    pub const UNTOLD: u8 = 0;
    /// A message to a person.
    pub const MESSAGE: u8 = 1;
    /// A read of a named place.
    pub const FETCH: u8 = 2;
    /// A payment.
    pub const PAY: u8 = 3;
    /// Files handed to a named place.
    pub const PUT: u8 = 4;
    /// A login made for the user.
    pub const LOG_IN: u8 = 5;
}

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
pub const CAP_INFO_PLACE_BITS: u32 = 3;
/// Not told. Always the answer for a handle that is no endpoint (a file, a socket): it never means "here".
pub const PLACE_UNTOLD: u8 = 0;
/// Inside the kernel.
pub const PLACE_KERNEL: u8 = 1;
/// In a program of its own.
pub const PLACE_RING3: u8 = 2;
/// In another machine. The answer for a proxy endpoint, whose server here only carries the calls: never [`PLACE_RING3`].
pub const PLACE_REMOTE: u8 = 3;
/// In a virtual machine of this one, over the same interface as a native server of the class.
pub const PLACE_GUEST: u8 = 4;

/// The port keys with this bit belong to the runtime library's own sources, so a notice of the library never shares a key
/// with one of the program's. The kernel takes any key; libsys answers `Denied` to a program's bind or unbind of one.
pub const PORT_KEY_LIBRARY: u64 = 1 << 63;

/// Budget kind: bytes read from and written to storage.
pub const BUDGET_STORAGE_BYTES: u8 = 8;
/// Budget kind: bytes that leave the machine.
pub const BUDGET_EGRESS_BYTES: u8 = 9;
/// Bits of a budget's kind byte that name the resource.
pub const BUDGET_KIND_BITS: u32 = 7;
/// The bit above them: the amount is for each second. Without it the amount is a total.
pub const BUDGET_RATE: u8 = 1 << BUDGET_KIND_BITS;

/// Op numbers of the `keys` interface for the sealed secrets of a program. No kernel has them, and no op mask names them.
pub mod secret_op {
    /// Keep a secret for the caller's user and signed program.
    pub const SAVE: u64 = 21;
    /// Use it without reading it.
    pub const USE: u64 = 22;
    /// Erase it.
    pub const FORGET: u64 = 23;
}
