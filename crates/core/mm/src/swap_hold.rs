// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an attached swap area holds on the volume, and the `[swap.NAME]` row it was attached for. Only that row gives the hold back, and one control call runs at a time.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_sync::SpinLock;

/// Longest row name; `azos_abi::cap::swap_name::MAX` is the same number.
pub const ROW_MAX: usize = 24;

/// Why a hold was not taken or not given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Another control call is running.
    Busy,
    /// An area is attached already.
    Held,
    /// Nothing is held for this row.
    NotHeld,
    /// The name is past [`ROW_MAX`].
    Row,
}

struct Held<T> {
    row: [u8; ROW_MAX],
    len: usize,
    hold: T,
}

pub struct Hold<T> {
    held: SpinLock<Option<Held<T>>>,
    busy: AtomicBool,
}

/// The right to run a control call; dropping it lets the next one in.
pub struct Claim<'a>(&'a AtomicBool);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<T> Hold<T> {
    pub const fn new() -> Self {
        Self { held: SpinLock::new(None), busy: AtomicBool::new(false) }
    }

    /// Canary `swap-claim-shared-canary`: every call is let in.
    pub fn claim(&self) -> Result<Claim<'_>, Refusal> {
        if self.busy.swap(true, Ordering::AcqRel) && !cfg!(feature = "swap-claim-shared-canary") {
            return Err(Refusal::Busy);
        }
        Ok(Claim(&self.busy))
    }

    pub fn is_held(&self) -> bool {
        self.held.lock().is_some()
    }

    /// Is the area held for `row`?
    pub fn holds(&self, row: &[u8]) -> bool {
        self.held.lock().as_ref().is_some_and(|h| &h.row[..h.len] == row)
    }

    /// Keep `hold` for `row`. `Held` when an area is attached already.
    pub fn put(&self, row: &[u8], hold: T) -> Result<(), (Refusal, T)> {
        if row.len() > ROW_MAX {
            return Err((Refusal::Row, hold));
        }
        let mut slot = self.held.lock();
        if slot.is_some() {
            return Err((Refusal::Held, hold));
        }
        let mut name = [0u8; ROW_MAX];
        name[..row.len()].copy_from_slice(row);
        *slot = Some(Held { row: name, len: row.len(), hold });
        Ok(())
    }

    /// The hold of `row`, taken out; the hold of another row stays. Canary `swap-hold-any-row-canary`: any row takes it.
    pub fn take(&self, row: &[u8]) -> Result<T, Refusal> {
        let mut slot = self.held.lock();
        let mine = slot.as_ref().is_some_and(|h| &h.row[..h.len] == row);
        if !mine && !(cfg!(feature = "swap-hold-any-row-canary") && slot.is_some()) {
            return Err(Refusal::NotHeld);
        }
        slot.take().map(|h| h.hold).ok_or(Refusal::NotHeld)
    }
}

impl<T> Default for Hold<T> {
    fn default() -> Self {
        Self::new()
    }
}
