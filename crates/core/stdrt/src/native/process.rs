// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The child of a `std::process::Command`: started under the launch grant its file name has, waited for and stopped through the handle on its Domain. No signal, no process number and no wait for any child.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::call_error::{SpawnError, StopError, WaitError};
use azos_abi::cap::{targets::Domain, Cap};
pub use azos_abi::exit_note::ExitNote;
use azos_abi::invoke::WAIT_FOREVER;
pub use azos_abi::ushell::{Move, Role};
use azos_abi::ushell::{StopReason, SPAWN_REQ_SIZE};

use super::{domain, spawn};

/// Children started so far.
static STARTED: AtomicU32 = AtomicU32::new(0);

pub struct Child {
    task: Cap<Domain>,
    id: u32,
    /// How it ended, once reaped: the kernel tells it one time.
    ended: Option<ExitNote>,
}

/// Bytes [`start`] needs for a request of `moves` entries and `argv` bytes of arguments.
pub const fn request_len(moves: usize, argv: usize) -> usize {
    SPAWN_REQ_SIZE + moves * core::mem::size_of::<Move>() + argv
}

/// Start the image at NUL-terminated `path` with the NUL-terminated strings of `argv`. It holds what its topology row grants and what `moves` lends, nothing else of this process.
pub fn start(path: &[u8], argv: &[u8], moves: &[Move], request: &mut [u8]) -> Result<Child, SpawnError> {
    let request = spawn::encode(request, 0, moves, argv, &[]).ok_or(SpawnError::Invalid)?;
    let started = domain::spawn(domain::launch_for(path)?, path, Some(request))?;
    // The kernel writes the handle before the child runs. A start without one is not a child this process could wait for.
    let task = started.task.ok_or(SpawnError::Refused)?;
    let id = STARTED.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    Ok(Child { task, id, ended: None })
}

impl Child {
    /// A number for this child among this process's own, counted from 1. The kernel takes it nowhere, and it says nothing of the handle.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Wait for the end. The same answer every time after the first.
    pub fn wait(&mut self) -> Result<ExitNote, WaitError> {
        self.reap(WAIT_FOREVER)
    }

    /// [`wait`](Self::wait) that does not sleep: `None` while the child runs.
    pub fn try_wait(&mut self) -> Result<Option<ExitNote>, WaitError> {
        match self.reap(0) {
            Err(WaitError::Pending) => Ok(None),
            r => r.map(Some),
        }
    }

    fn reap(&mut self, timeout_ns: u64) -> Result<ExitNote, WaitError> {
        if let Some(note) = self.ended {
            return Ok(note);
        }
        let note = domain::wait(self.task.as_ref(), timeout_ns)?;
        self.ended = Some(note);
        Ok(note)
    }

    /// End the child at its next return to user mode. One that already ended is no error.
    pub fn stop(&mut self) -> Result<(), StopError> {
        if self.ended.is_some() {
            return Ok(());
        }
        match domain::stop(&self.task, domain::Stop::force(StopReason::SUPERVISOR)) {
            Ok(_) | Err(StopError::NoTask) => Ok(()),
            Err(e) => Err(e),
        }
    }
}
