// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Linux thread ids, which the personality makes: the native ABI names a
//! thread by a handle (`Cap<Thread>`) and a process by its id, and gives a
//! thread no number. The process's first thread is the process id, as in
//! Linux; a thread `clone` made is the process id plus one plus its slot.
//!
//! A ring-3 runtime runs on the stack of the thread that trapped (the
//! foreign-ABI reflect pushes its frame there), so the calling thread is the
//! one whose stack holds the frame's stack pointer: the thread whose stack
//! top is the lowest one at or above it. Stacks do not overlap, so that is
//! exact for a call made on a thread's own stack; a handler running on an
//! alternate signal stack is answered for the thread the alternate stack
//! sits under.

/// The threads `clone` made in one process and the stacks they were given.
#[derive(Clone, Copy, Debug)]
pub struct ThreadIds<const N: usize> {
    /// The top of each live thread's stack (0: a free slot) and the native
    /// handle the runtime holds for it.
    slots: [(u64, u32); N],
}

impl<const N: usize> Default for ThreadIds<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ThreadIds<N> {
    /// No thread but the first.
    pub const fn new() -> Self {
        Self { slots: [(0, 0); N] }
    }

    /// The id slot `i` of process `pid` names.
    #[inline]
    fn id(pid: i32, i: usize) -> i32 {
        pid.saturating_add(1 + i as i32)
    }

    /// The slot `tid` of process `pid` names, if a live thread holds it.
    fn slot(&self, pid: i32, tid: i32) -> Option<usize> {
        let i = tid.checked_sub(pid)?.checked_sub(1)?;
        let i = usize::try_from(i).ok()?;
        (i < N && self.slots[i].0 != 0).then_some(i)
    }

    /// Book a thread whose stack top is `top` (not 0): its id. `None` when
    /// every slot is taken.
    pub fn add(&mut self, pid: i32, top: u64) -> Option<i32> {
        if top == 0 {
            return None;
        }
        let i = self.slots.iter().position(|s| s.0 == 0)?;
        self.slots[i] = (top, 0);
        Some(Self::id(pid, i))
    }

    /// Keep the native handle of the thread `tid`.
    pub fn set_handle(&mut self, pid: i32, tid: i32, handle: u32) {
        if let Some(i) = self.slot(pid, tid) {
            self.slots[i].1 = handle;
        }
    }

    /// The thread `tid` ended (or was never started): its slot is free, and
    /// the native handle it kept (0: none) is the caller's to close.
    pub fn remove(&mut self, pid: i32, tid: i32) -> Option<u32> {
        let i = self.slot(pid, tid)?;
        let h = self.slots[i].1;
        self.slots[i] = (0, 0);
        Some(h)
    }

    /// `tid` is a live thread `clone` made.
    pub fn contains(&self, pid: i32, tid: i32) -> bool {
        self.slot(pid, tid).is_some()
    }

    /// The id of the thread whose stack holds `sp`: the one with the lowest
    /// stack top at or above it, the process's own id when that is the first
    /// thread's stack (top `first_top`) or no thread's.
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

    /// Every thread `clone` made is gone (a `fork` child has only its first).
    pub fn clear(&mut self) {
        self.slots = [(0, 0); N];
    }
}
