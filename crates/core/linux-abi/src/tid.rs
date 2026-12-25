// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Thread ids the personality assigns. The native ABI names a thread by a
//! handle (`Cap<Thread>`) and a process by its id, and gives a thread no
//! number. The first thread is the process id, as on Linux. A thread
//! `clone` made is the process id, plus one, plus its slot.
//!
//! The ring-3 runtime runs on the stack of the thread that trapped (the
//! foreign-ABI reflect pushes its frame there). The caller is the thread
//! whose stack top is the lowest one at or above the frame's stack pointer.
//! Stacks do not overlap, so that is exact for a call on a thread's own
//! stack. A handler on an alternate signal stack is answered as the thread
//! that stack sits under.

use azos_abi::cap::HandleWord;

/// Threads `clone` made in one process, and the stacks they were given.
#[derive(Clone, Copy, Debug)]
pub struct ThreadIds<const N: usize> {
    /// Stack top of each live thread (0 is a free slot) and the native
    /// handle the runtime holds for it.
    slots: [(u64, HandleWord); N],
}

impl<const N: usize> Default for ThreadIds<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ThreadIds<N> {
    /// No cloned thread yet. The first thread is not stored here.
    pub const fn new() -> Self {
        Self { slots: [(0, 0); N] }
    }

    #[inline]
    fn id(pid: i32, i: usize) -> i32 {
        pid.saturating_add(1 + i as i32)
    }

    fn slot(&self, pid: i32, tid: i32) -> Option<usize> {
        let i = tid.checked_sub(pid)?.checked_sub(1)?;
        let i = usize::try_from(i).ok()?;
        (i < N && self.slots[i].0 != 0).then_some(i)
    }

    /// Book a thread whose stack top is `top`. Zero is refused: 0 marks a
    /// free slot. `None` when every slot is taken.
    pub fn add(&mut self, pid: i32, top: u64) -> Option<i32> {
        if top == 0 {
            return None;
        }
        let i = self.slots.iter().position(|s| s.0 == 0)?;
        self.slots[i] = (top, 0);
        Some(Self::id(pid, i))
    }

    /// Record the native handle of thread `tid`.
    pub fn set_handle(&mut self, pid: i32, tid: i32, handle: HandleWord) {
        if let Some(i) = self.slot(pid, tid) {
            self.slots[i].1 = handle;
        }
    }

    /// `tid` ended, or was never started. The slot is freed. The returned
    /// handle (0 if there was none) is the caller's to close.
    pub fn remove(&mut self, pid: i32, tid: i32) -> Option<HandleWord> {
        let i = self.slot(pid, tid)?;
        let h = self.slots[i].1;
        self.slots[i] = (0, 0);
        Some(h)
    }

    /// `tid` names a live thread that `clone` made.
    pub fn contains(&self, pid: i32, tid: i32) -> bool {
        self.slot(pid, tid).is_some()
    }

    /// Id of the thread whose stack holds `sp`: the lowest stack top at or
    /// above it. That is the process id when the winner is the first thread
    /// (`first_top`), or when no stack covers `sp`.
    pub fn of_sp(&self, pid: i32, first_top: u64, sp: u64) -> i32 {
        if cfg!(feature = "gettid-is-pid-canary") {
            return pid;
        }
        let mut best = (if first_top >= sp { first_top } else { u64::MAX }, pid);
        for (i, &(top, _)) in self.slots.iter().enumerate() {
            if top != 0 && top >= sp && top < best.0 {
                best = (top, Self::id(pid, i));
            }
        }
        best.1
    }

    /// Drop every thread `clone` made. A `fork` child keeps only its first.
    pub fn clear(&mut self) {
        self.slots = [(0, 0); N];
    }
}
