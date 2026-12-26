// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a real-time request of the running task is admitted when it names no CPU: on its own CPU if that has room, else on another one,
//! and the task goes there before it is booked, so nothing is ever booked for a task that runs elsewhere. No kernel state: the host suite
//! includes this file.

use crate::rt_core::Refusal;

/// The running task, as the walk moves it.
pub trait Caller {
    /// The CPU it runs on.
    fn cpu(&self) -> usize;
    /// A CPU of `mask` with room for the request now. Books nothing.
    fn room(&self, mask: u64) -> Option<usize>;
    /// Pin it to `cpu` and take it there. Whether it runs there.
    fn go(&mut self, cpu: usize) -> bool;
    /// End the pin of [`Self::go`], if there is one.
    fn unpin(&mut self);
    /// It changed Domain since the request was asked: every CPU gives the same refusal.
    fn has_moved(&self) -> bool;
}

/// Could another CPU answer the request otherwise?
const fn is_about_room(e: Refusal) -> bool {
    matches!(e, Refusal::NoRoom | Refusal::BandCap | Refusal::Busy | Refusal::Levels | Refusal::Unschedulable | Refusal::RunAhead)
}

/// `book` on a CPU of `mask` that has room, its own first: the booking may still lose the room to another request, and then the next CPU
/// is tried, each once. With room on none, `book` gives the refusal where the task runs. `mask` 0: the task stays where it is.
pub fn admit<T>(c: &mut impl Caller, mask: u64, mut book: impl FnMut() -> Result<T, Refusal>) -> Result<T, Refusal> {
    let mut left = mask;
    while left != 0 {
        let own = 1u64.checked_shl(c.cpu() as u32).unwrap_or(0);
        let Some(to) = c.room(left & own).or_else(|| c.room(left)) else { break };
        left &= !(1u64 << to);
        if !c.go(to) {
            continue;
        }
        match book() {
            Err(e) if is_about_room(e) && left != 0 && !c.has_moved() => {}
            Err(e) => {
                c.unpin();
                return Err(e);
            }
            admitted => return admitted,
        }
    }
    c.unpin();
    book()
}
