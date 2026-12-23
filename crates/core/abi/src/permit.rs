// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The once-only effect permit: the room kept so that one approved physical
//! or external effect can later run exactly once and a replay is refused.
//!
//! A permit is an id and the hash of the intent it allows. Nothing mints or
//! consumes one yet, so [`PERMIT_NONE`] is the only id a reader accepts: any other
//! value is refused by [`permit_check`], never skipped. Where the words sit:
//!
//! | what | where |
//! |------|-------|
//! | the id, a little-endian `u32` ([`PERMIT_ID_BYTES`]) | bytes [`PERMIT_RECORD_OFFSET`]`..20` of an effect record's payload |
//! | the intent hash, [`INTENT_HASH_BYTES`] of SHA-256 | the permit itself; a second record of kind [`INTENT_RECORD_KIND`] carries the id and the first [`INTENT_RECORD_HASH_BYTES`] |
//!
//! An effect record that carries an id belongs to a flight-recorder file of
//! version [`EFFECT_RECORD_RESERVED_PERMIT`] or later; every writer today
//! writes zero there.

/// No permit: every effect today.
pub const PERMIT_NONE: u32 = 0;
/// Bytes of a permit id.
pub const PERMIT_ID_BYTES: usize = 4;
/// Where the id starts in an effect record's 20-byte payload, after kind, class, subject, task, `a0` and `a1`.
pub const PERMIT_RECORD_OFFSET: usize = 16;
/// Bytes of an intent hash: a SHA-256 digest.
pub const INTENT_HASH_BYTES: usize = 32;
/// Reserved: the flight-recorder record kind of the second record, `[id u32][first INTENT_RECORD_HASH_BYTES of the hash]`. No writer exists.
pub const INTENT_RECORD_KIND: u8 = 0x09;
/// Bytes of the intent hash the second record carries.
pub const INTENT_RECORD_HASH_BYTES: usize = 16;
/// The flight-recorder file version in which an effect record may carry an id. It becomes a `_MINOR_` constant when a kernel writes one.
pub const EFFECT_RECORD_RESERVED_PERMIT: u16 = 3;

/// A permit id this reader does not serve.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PermitRefused {
    /// The id refused.
    pub id: u32,
}

/// Does this reader serve permits? Not yet. Canary `permit-served-canary`: it does.
#[inline(always)]
pub const fn permit_served() -> bool {
    cfg!(feature = "permit-served-canary")
}

/// `Ok` for [`PERMIT_NONE`], and for any id once permits are served; otherwise the id is refused.
#[inline]
pub const fn permit_check(id: u32) -> Result<(), PermitRefused> {
    if id == PERMIT_NONE || permit_served() {
        Ok(())
    } else {
        Err(PermitRefused { id })
    }
}

/// [`permit_check`] of the id written in `tail`, the [`PERMIT_ID_BYTES`] at [`PERMIT_RECORD_OFFSET`] of an effect record's payload.
#[inline]
pub const fn permit_check_tail(tail: [u8; PERMIT_ID_BYTES]) -> Result<(), PermitRefused> {
    permit_check(u32::from_le_bytes(tail))
}

const _: () = assert!(PERMIT_RECORD_OFFSET + PERMIT_ID_BYTES == 20 && PERMIT_ID_BYTES + INTENT_RECORD_HASH_BYTES == 20);
const _: () = assert!(INTENT_RECORD_HASH_BYTES <= INTENT_HASH_BYTES);
