// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who may use the state the two threads share. No system call happens here: the host suite includes this file.

/// The lock of the state, as the calling thread takes it.
pub trait StateLock {
    type Error;
    fn lock(&self) -> Result<(), Self::Error>;
    /// The caller holds it, and the thread that held it before ended without letting go.
    fn owner_died(&self) -> bool;
    fn unlock(&self) -> Result<(), Self::Error>;
}

/// Why the state is of no use any more. The program ends: its row starts it again with a new one.
#[derive(Debug, PartialEq, Eq)]
pub enum Lost<E> {
    /// The thread that held it ended half-way through a change, which nothing can finish. Still held, so no other thread uses it.
    HolderDied,
    Lock(E),
    Unlock(E),
}

/// Run `f` with the lock held.
pub fn with<L: StateLock, R>(lock: &L, f: impl FnOnce() -> R) -> Result<R, Lost<L::Error>> {
    lock.lock().map_err(Lost::Lock)?;
    if lock.owner_died() {
        return Err(Lost::HolderDied);
    }
    let r = f();
    lock.unlock().map_err(Lost::Unlock)?;
    Ok(r)
}
