// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tasks and the caller's own Domain, typed: start a task and hold its
//! `Cap<Domain>`, stop it through that handle, wait for its end, narrow what
//! the caller may ask of the kernel.
//!
//! Every call is one trap; a failure is decoded once, out of line, into the
//! call's family error.

use azos_abi::call_error::{DomainError, SpawnError, WaitError};
#[cfg(not(target_arch = "riscv32"))]
use azos_abi::call_error::StopError;
use azos_abi::exit_note::ExitNote;
use azos_abi::cap::{targets::{Domain, Launch}, Cap, CapRef};
use azos_abi::invoke::{DOMAIN_EXIT_STATS, DOMAIN_PLEDGE, DOMAIN_SELF, DOMAIN_SET_FILTER, DOMAIN_SUBREAPER, DOMAIN_WAIT};
use azos_abi::syscall_nr::{SUBREAPER_CLEAR, SUBREAPER_GET, SUBREAPER_SET, SYS_SPAWN_EX};
#[cfg(not(target_arch = "riscv32"))]
use azos_abi::syscall_nr::SYS_GETPID;
use azos_abi::ushell::SpawnReq;
#[cfg(not(target_arch = "riscv32"))]
use azos_abi::{
    syscall_nr::SYS_STOP,
    ushell::{StopReason, KILL_FORCE, KILL_REQUEST, KILL_SUBTREE, SPAWN_F_DOMAIN_CAP, SPAWN_REQ_VERSION},
};

use super::{invoke, syscall3};
#[cfg(not(target_arch = "riscv32"))]
use super::has_nul;
#[cfg(not(target_arch = "riscv32"))]
use super::{syscall0, syscall5};

/// The kernel's name for a task: what a debug record prints and the kernel
/// writes a task's decisions under. It confers nothing: a stop and a wait take
/// the task's `Cap<Domain>`, and no call takes an id.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TaskId(u32);

impl TaskId {
    #[inline(always)]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline(always)]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// The caller's own task id (its process's, from any of its threads). A
/// pledge without the domain family refuses it.
#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
pub fn self_id() -> Result<TaskId, DomainError> {
    let r = unsafe { syscall0(SYS_GETPID) };
    if r > 0 {
        Ok(TaskId(r as u32))
    } else {
        Err(domain_error(r))
    }
}

/// A started task: the handle to its Domain and the kernel's id for it.
#[must_use = "dropping it closes the handle to the task's Domain"]
#[derive(Debug)]
pub struct Spawned {
    /// `READ | WRITE` on the child's Domain: stop it, and with Kconfig
    /// `DOMAIN_CAP` narrow and watch it. `None` when the kernel wrote none.
    pub task: Option<Cap<Domain>>,
    /// The kernel's name for the task, as [`reap_any`] answers it.
    pub id: u32,
}

/// The launch grant on the image `path`'s last component names
/// (`/fat/TOOLBOX.ELF`: `TOOLBOX.ELF`); `NoGrant` when the caller holds none.
/// The kernel checks it against what the bytes are, not their name.
pub fn launch_for(path: &[u8]) -> Result<CapRef<'static, Launch>, SpawnError> {
    let path = path.split(|&b| b == 0).next().unwrap_or(path);
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    match super::caps::launch(name) {
        Ok(l) => Ok(l),
        Err(azos_abi::call_error::TableError::NotFound) => Err(SpawnError::NoGrant),
        Err(e) => Err(spawn_error(e.word())),
    }
}

/// Start the bytes at `path` (NUL-terminated) under the launch grant `launch`
/// with `req` (arguments, environment, working directory, move list; `None`:
/// none). The child's Domain handle is always asked for, so `req.flags` gains
/// `SPAWN_F_DOMAIN_CAP` and `req.domain_cap` is the kernel's to write.
/// On riscv32 (AzOS-micro) the grant names the row: `path` is not passed,
/// `req` goes as given (micro takes none) and `task` is `None`.
#[inline(always)]
pub fn spawn(launch: CapRef<'_, Launch>, path: &[u8], req: Option<&mut SpawnReq>) -> Result<Spawned, SpawnError> {
    #[cfg(target_arch = "riscv32")]
    {
        let _ = path;
        let block = req.map_or(0, |r| r as *mut SpawnReq as u64);
        let r = unsafe { syscall3(SYS_SPAWN_EX, launch.raw() as u64, block, 0) };
        if r <= 0 {
            return Err(spawn_error(r));
        }
        return Ok(Spawned { task: None, id: r as u32 });
    }
    #[cfg(not(target_arch = "riscv32"))]
    spawn_with_domain(launch, path, req)
}

#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
fn spawn_with_domain(launch: CapRef<'_, Launch>, path: &[u8], req: Option<&mut SpawnReq>) -> Result<Spawned, SpawnError> {
    if !has_nul(path) {
        return Err(SpawnError::Invalid);
    }
    let mut own = SpawnReq { version: SPAWN_REQ_VERSION, ..SpawnReq::default() };
    let req = match req {
        Some(r) => r,
        None => &mut own,
    };
    req.flags |= SPAWN_F_DOMAIN_CAP;
    req.domain_cap = 0;
    let r = unsafe { syscall3(SYS_SPAWN_EX, launch.raw() as u64, req as *mut SpawnReq as u64, path.as_ptr() as u64) };
    if r <= 0 {
        return Err(spawn_error(r));
    }
    #[cfg(not(feature = "spawned-task-is-tid-canary"))]
    let task = Cap::from_raw(req.domain_cap);
    #[cfg(feature = "spawned-task-is-tid-canary")]
    let task = Some(unsafe { Cap::from_raw_unchecked(r as u32) });
    Ok(Spawned { task, id: r as u32 })
}

/// How [`stop`] ends a Domain, and why. Not on riscv32: AzOS-micro has no
/// Domain handles to stop through (its component manager stops a task by the
/// topology).
#[cfg(not(target_arch = "riscv32"))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stop {
    how: u64,
    reason: StopReason,
    flags: u64,
}

#[cfg(not(target_arch = "riscv32"))]
impl Stop {
    /// Ask the tasks to stop: their interruptible waits end with `Interrupted`.
    #[inline(always)]
    pub const fn request(reason: StopReason) -> Self {
        Self { how: KILL_REQUEST, reason, flags: 0 }
    }

    /// End the tasks at their next return to user mode.
    #[inline(always)]
    pub const fn force(reason: StopReason) -> Self {
        Self { how: KILL_FORCE, reason, flags: 0 }
    }

    /// The Domain and every Domain beneath it.
    #[inline(always)]
    pub const fn subtree(self) -> Self {
        Self { flags: KILL_SUBTREE, ..self }
    }
}

/// Stop the Domain `task` names (it needs `WRITE`), for the reason `how`
/// carries, which the kernel records: the number of tasks told.
#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
pub fn stop(task: &Cap<Domain>, how: Stop) -> Result<u32, StopError> {
    let r = unsafe { syscall5(SYS_STOP, task.raw() as u64, how.how, u64::from(how.reason.word()), how.flags, 0) };
    if r > 0 {
        Ok(r as u32)
    } else {
        Err(stop_error(r))
    }
}

/// Reap the child whose Domain `task` names (it needs `READ`) and learn how
/// it ended, waiting at most `timeout_ns` (0: do not block;
/// `azos_abi::invoke::WAIT_FOREVER`: no limit). `Err(Pending)` when it has not
/// ended in time; `Err(NotHeld)` when the Domain holds no child of the caller
/// or it was reaped. The handle stays the caller's to close. A reaped child's
/// note always decodes: one this ABI does not name is `ExitNote::Other`, the
/// word kept.
#[inline(always)]
pub fn wait(task: CapRef<'_, Domain>, timeout_ns: u64) -> Result<ExitNote, WaitError> {
    let (r, rep) = invoke(task.raw(), DOMAIN_WAIT, [timeout_ns, 0, 0, 0]);
    if r <= 0 {
        return Err(wait_error(r));
    }
    Ok(ExitNote::from_code(rep[0] as u32 as i32))
}

/// Reap whichever child ended first, waiting at most `timeout_ns` (as
/// [`wait`]): its id and how it ended. An orphan this task adopted as a
/// subreaper is reaped here, since no handle names it. `Err(Pending)` when
/// none ended in time; with `timeout_ns` 0 also when there is no child at all.
/// A wait that would sleep with no child that could end is `Err(NotHeld)`.
#[inline(always)]
pub fn reap_any(timeout_ns: u64) -> Result<(TaskId, ExitNote), WaitError> {
    let (r, rep) = invoke(DOMAIN_SELF.as_raw(), DOMAIN_WAIT, [timeout_ns, 0, 0, 0]);
    if r <= 0 {
        return Err(wait_error(r));
    }
    Ok((TaskId(r as u32), ExitNote::from_code(rep[0] as u32 as i32)))
}

/// Whether this task adopts its orphaned descendants (the subreaper mark):
/// [`subreaper`] sets, clears or reads it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Subreaper {
    Get,
    Set,
    Clear,
}

/// The subreaper mark after `op`. A marked task is where its orphaned
/// descendants go, so [`reap_any`] reaches them.
#[inline(always)]
pub fn subreaper(op: Subreaper) -> Result<bool, DomainError> {
    let w = match op {
        Subreaper::Get => SUBREAPER_GET,
        Subreaper::Set => SUBREAPER_SET,
        Subreaper::Clear => SUBREAPER_CLEAR,
    };
    let r = invoke(DOMAIN_SELF.as_raw(), DOMAIN_SUBREAPER, [w, 0, 0, 0]).0;
    if r >= 0 {
        Ok(r != 0)
    } else {
        Err(domain_error(r))
    }
}

/// Narrow what this Domain may ask of the kernel to `mask`
/// (`azos_abi::invoke::pledge_case` and `pledge_class` bits), one way: the
/// mask now in force. The Domains created afterwards start narrowed.
#[inline(always)]
pub fn pledge(mask: u32) -> Result<u32, DomainError> {
    let r = invoke(DOMAIN_SELF.as_raw(), DOMAIN_PLEDGE, [mask as u64, 0, 0, 0]).0;
    if r >= 0 {
        Ok(r as u32)
    } else {
        Err(domain_error(r))
    }
}

/// Put this Domain under the syscall filter `profile`, one way.
#[inline(always)]
pub fn filter(profile: u64) -> Result<(), DomainError> {
    let r = invoke(DOMAIN_SELF.as_raw(), DOMAIN_SET_FILTER, [profile, 0, 0, 0]).0;
    if r >= 0 {
        Ok(())
    } else {
        Err(domain_error(r))
    }
}

/// One exit-path counter since boot, over every task
/// (`azos_abi::syscall_nr::EXIT_STAT_*`).
#[inline(always)]
pub fn exit_stat(which: u64) -> Result<u64, DomainError> {
    let r = invoke(DOMAIN_SELF.as_raw(), DOMAIN_EXIT_STATS, [which, 0, 0, 0]).0;
    if r >= 0 {
        Ok(r as u64)
    } else {
        Err(domain_error(r))
    }
}

#[cold]
#[inline(never)]
fn spawn_error(w: isize) -> SpawnError {
    SpawnError::from_word(w)
}

#[cfg(not(target_arch = "riscv32"))]
#[cold]
#[inline(never)]
fn stop_error(w: isize) -> StopError {
    StopError::from_word(w)
}

#[cold]
#[inline(never)]
fn wait_error(w: isize) -> WaitError {
    WaitError::from_word(w)
}

#[cold]
#[inline(never)]
fn domain_error(w: isize) -> DomainError {
    DomainError::from_word(w)
}
