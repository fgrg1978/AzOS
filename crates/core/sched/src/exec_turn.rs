// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where an exec from a process with threads stands, under the lock of the group's entry.
//!
//! The process goes on in its leader's slot, whoever execs: a TID never changes slot. A thread that is not the leader
//! offers the new image; the leader, stopped like the others and on its way out, claims it, takes what the image keeps of
//! the thread, lets the thread end, and once alone enters the image. The image has one owner at every step.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    /// The other threads are being ended.
    Ending,
    /// The image is here. The thread may still take it back.
    Offered,
    /// The leader reads the thread's slot.
    Claimed,
    /// The thread ends, and the leader enters the image.
    Released,
}

pub struct ExecTurn<I> {
    /// The thread that execs; 0: no exec.
    by: u32,
    step: Step,
    image: Option<I>,
}

impl<I> ExecTurn<I> {
    pub const NONE: Self = ExecTurn { by: 0, step: Step::Ending, image: None };

    pub fn idle(&self) -> bool {
        self.by == 0
    }

    /// Who waits for the other threads to end, and is to look again now that `gone` (0: a thread that never ran) has.
    pub fn waiter(&self, gone: u32) -> Option<u32> {
        (self.by != 0 && self.by != gone).then_some(self.by)
    }

    /// `false`: another thread is exec'ing.
    pub fn begin(&mut self, by: u32) -> bool {
        let free = self.idle();
        if free {
            *self = ExecTurn { by, ..Self::NONE };
        }
        free
    }

    /// Thread `by` gives the image away. `Err`: it has no exec to give one to.
    pub fn offer(&mut self, by: u32, image: I) -> Result<(), I> {
        if self.by != by || self.step != Step::Ending {
            return Err(image);
        }
        (self.step, self.image) = (Step::Offered, Some(image));
        Ok(())
    }

    /// `by` gives its exec up, and has the image again if it had offered it. `None`: the leader has claimed it.
    pub fn abandon(&mut self, by: u32) -> Option<Option<I>> {
        if self.by != by {
            return Some(None);
        }
        if matches!(self.step, Step::Claimed | Step::Released) {
            return None;
        }
        let image = self.image.take();
        *self = Self::NONE;
        Some(image)
    }

    /// The leader, once `live` counts only it and the thread: the thread whose slot it may read.
    pub fn claim(&mut self, live: u32) -> Option<u32> {
        if self.step != Step::Offered || live != 2 {
            return None;
        }
        self.step = Step::Claimed;
        Some(self.by)
    }

    pub fn release(&mut self) {
        if self.step == Step::Claimed {
            self.step = Step::Released;
        }
    }

    pub fn released(&self, by: u32) -> bool {
        self.by == by && self.step == Step::Released
    }

    /// The group outlives its last thread's exit.
    pub fn holds_image(&self) -> bool {
        self.image.is_some()
    }

    /// The leader is alone: the image to enter, once.
    pub fn take(&mut self) -> Option<I> {
        if self.step != Step::Released {
            return None;
        }
        let image = self.image.take();
        *self = Self::NONE;
        image
    }
}
