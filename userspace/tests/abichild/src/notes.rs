// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Exit notes of the children a wait for any child reaped while another one was asked for.

use azos_abi::error::Status;

/// `(tid, note)`. Tid 0 is an empty place.
pub struct Notes([(u32, i32); 8]);

impl Notes {
    pub const fn new() -> Self {
        Notes([(0, 0); 8])
    }

    /// Any kept note, taken out.
    pub fn take_first(&mut self) -> Option<(u32, i32)> {
        self.0.iter_mut().find(|k| k.0 != 0).map(core::mem::take)
    }

    /// One look for the child `tid`: its kept note, else what `reap` (a wait for any child) answers. The note of another child is kept, and the answer is `TimedOut`.
    ///
    /// `reap` must ask the kernel, never [`Notes::take_first`]: a note kept here would come back at every look and `tid` would never be asked for.
    pub fn wait_for(&mut self, tid: u32, reap: impl FnOnce() -> Result<(u32, i32), isize>) -> Result<i32, isize> {
        if let Some(k) = self.0.iter_mut().find(|k| k.0 == tid && tid != 0) {
            return Ok(core::mem::take(k).1);
        }
        let (got, note) = reap()?;
        if got == tid {
            return Ok(note);
        }
        if let Some(k) = self.0.iter_mut().find(|k| k.0 == 0) {
            *k = (got, note);
        }
        Err(-(Status::TimedOut as isize))
    }
}
