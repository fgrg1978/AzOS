// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The shell's jobs. A job is the stages of one pipeline, and each stage is the Domain its spawn handed over: it is waited on and stopped by that handle, and the shell waits on nothing it did not start.
//! What a stage leaves running when it ends is no job of the shell. The kernel gives it no other parent.

use azos_abi::cap::HandleWord;

use crate::parse::MAX_STAGES;

/// The status of a stage whose end nobody can tell any more: another wait took it, or its spawn handed no handle over.
pub const LOST: i32 = 127;

/// What a look at a stage's handle found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Look {
    Running,
    /// It ended with this exit note, which the kernel tells once.
    Ended(i32),
    Lost,
}

#[derive(Clone, Copy)]
pub struct Job {
    pub used: bool,
    /// Terminal id for this job: the focus it is given, and the badge on the
    /// terminal lent to it.
    pub id: u32,
    /// Kernel name of each stage. Printed by `jobs` and by the job line.
    pub tids: [u32; MAX_STAGES],
    /// Domain handle passed to stop and to wait. 0 after the stage is reaped and
    /// the handle is closed.
    doms: [HandleWord; MAX_STAGES],
    done: [bool; MAX_STAGES],
    pub n: usize,
    /// Exit note of the last stage, recorded once that stage is reaped.
    pub status: i32,
}

pub const NO_JOB: Job =
    Job { used: false, id: 0, tids: [0; MAX_STAGES], doms: [0; MAX_STAGES], done: [false; MAX_STAGES], n: 0, status: 0 };

impl Job {
    pub fn new(id: u32) -> Self {
        Self { used: true, id, ..NO_JOB }
    }

    /// Add the stage a spawn just started. The caller has room for it: a line holds at most `MAX_STAGES`.
    pub fn started(&mut self, tid: u32, dom: HandleWord) {
        self.tids[self.n] = tid;
        self.doms[self.n] = dom;
        self.n += 1;
    }

    pub fn finished(&self) -> bool {
        self.done[..self.n].iter().all(|&d| d)
    }

    /// The handles of the stages still running.
    pub fn running(&self) -> impl Iterator<Item = HandleWord> + '_ {
        (0..self.n).filter(|&i| !self.done[i] && self.doms[i] != 0).map(|i| self.doms[i])
    }

    /// The handle of the running stage the kernel names `tid`.
    pub fn stage(&self, tid: u32) -> Option<HandleWord> {
        (0..self.n).find(|&i| !self.done[i] && self.tids[i] == tid).map(|i| self.doms[i]).filter(|&d| d != 0)
    }

    /// Look at each stage still running through its own handle, and close the handle of one that ended. `true` when any did.
    pub fn reap(&mut self, mut look: impl FnMut(HandleWord) -> Look, mut close: impl FnMut(HandleWord)) -> bool {
        let mut any = false;
        for i in 0..self.n {
            if self.done[i] {
                continue;
            }
            let found = if self.doms[i] == 0 { Look::Lost } else { look(self.doms[i]) };
            let status = match found {
                Look::Running => continue,
                Look::Ended(note) => note,
                Look::Lost => LOST,
            };
            self.done[i] = true;
            if self.doms[i] != 0 {
                close(self.doms[i]);
                self.doms[i] = 0;
            }
            if i == self.n - 1 {
                self.status = status;
            }
            any = true;
        }
        any
    }
}
