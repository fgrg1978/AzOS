// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words a Linux futex call names: how each is keyed, and the PI word of either kind.

use super::{le, neg};

/// Key and value of the word at `uaddr` from one look (`vdso_notify::futex_look`). Without `FUTEX_PRIVATE_FLAG`, a shm word (Kconfig `FUTEX_SHARED`) is keyed by its region, any other by the process.
pub(super) fn futex_look(uaddr: u64, private: bool) -> Option<(azos_sched::futex::Key, u32)> {
    crate::vdso_notify::futex_look(uaddr, shm_keyed(private))
}

/// Without `FUTEX_PRIVATE_FLAG`, a word of a shm region (Kconfig `FUTEX_SHARED`) is keyed by the region.
pub(super) fn shm_keyed(private: bool) -> bool {
    !private && azos_sched::futex_table::SHARED
}

/// The shm word at `uaddr` the caller maps, when its call keys shm words by region.
fn shm_word(uaddr: u64, private: bool) -> Option<crate::vdso_notify::ShmPiWord> {
    if shm_keyed(private) { crate::vdso_notify::shm_word(uaddr) } else { None }
}

/// Futex-table key of the word at `uaddr`, and whether it is a shm word, for calls that compare nothing there (a wake, a requeue's target). A call that compares the word keys it by [`futex_look`].
pub(super) fn futex_word(uaddr: u64, private: bool) -> Result<(azos_sched::futex::Key, bool), i64> {
    if uaddr & 3 != 0 {
        return Err(neg(le::EINVAL));
    }
    if let Some(w) = shm_word(uaddr, private) {
        return Ok((w.futex_key(), true));
    }
    azos_sched::futex::private_key(uaddr).map(|key| (key, false)).ok_or(neg(le::EFAULT))
}

/// Key and word of the PI word at `uaddr` (requeue-PI's `uaddr2`), keyed as `FUTEX_LOCK_PI` keys it: a shm word without `FUTEX_PRIVATE_FLAG` by its region, any other by the caller's process.
pub(super) fn pi_word(uaddr: u64, private: bool) -> Result<(azos_sched::futex::Key, LxPiWord), i64> {
    if let Some(w) = shm_word(uaddr, private) {
        return Ok((w.futex_key(), LxPiWord::Shm(w)));
    }
    let key = azos_sched::futex::private_key(uaddr).ok_or(neg(le::EFAULT))?;
    Ok((key, LxPiWord::User(azos_sched::futex::UserWord(uaddr))))
}

/// A PI word of either kind ([`pi_word`]).
pub(super) enum LxPiWord {
    Shm(crate::vdso_notify::ShmPiWord),
    User(azos_sched::futex::UserWord),
}

impl azos_sched::futex::PiWord for LxPiWord {
    fn read(&self) -> Result<u32, azos_sync::pi_futex::UserFault> {
        match self {
            LxPiWord::Shm(w) => w.read(),
            LxPiWord::User(w) => w.read(),
        }
    }
    fn cmpxchg(&self, expected: u32, new: u32) -> Result<u32, azos_sync::pi_futex::UserFault> {
        match self {
            LxPiWord::Shm(w) => w.cmpxchg(expected, new),
            LxPiWord::User(w) => w.cmpxchg(expected, new),
        }
    }
    fn fault_in(&self) -> Result<(), azos_sched::UserError> {
        let r = match self {
            LxPiWord::Shm(w) => w.fault_in(),
            LxPiWord::User(w) => w.fault_in(),
        };
        r.map_err(|_| azos_sched::UserError::Fault)
    }
}
