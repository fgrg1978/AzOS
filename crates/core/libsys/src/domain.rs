// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Start a task and hold its `Cap<Domain>`, stop it, wait for it, and narrow what this caller may ask of the kernel.

use azos_abi::call_error::{DomainError, SpawnError, WaitError};
use azos_abi::exit_note::ExitNote;
use azos_abi::cap::{rights::{Has, Read}, targets::{Domain, Launch}, Cap, CapRef};
use azos_abi::invoke::{DomainMemory, DOMAIN_INFO, DOMAIN_MEMORY, DOMAIN_NARROW, DOMAIN_PLEDGE, DOMAIN_SELF, DOMAIN_SET_FILTER, DOMAIN_TRIM, DOMAIN_WAIT, WAIT_SUBTREE};
use azos_abi::syscall_nr::SYS_SPAWN_EX;
use azos_abi::ushell::SpawnReq;
use super::{invoke_args, invoke_values, syscall3};

word64! {
use azos_abi::call_error::StopError;
use azos_abi::invoke::{DOMAIN_LABEL, DOMAIN_TASKINFO};
use azos_abi::syscall_nr::{STOP_LOANS_LEFT, SYS_STOP};
use azos_abi::ushell::{StopReason, KILL_FORCE, KILL_REQUEST, KILL_SUBTREE, SPAWN_F_DOMAIN_CAP, STOP_WITHDRAW, SPAWN_REQ_VERSION};

use super::caps::{Names, Revoked};
use super::{has_nul, invoke_writes, syscall5, syscall_replies};
}

/// The kernel's name for a task. It confers nothing: stop and wait take the `Cap<Domain>`, and no call takes an id.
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

word64! {
/// The calling thread's task id, the subject its decision records are written under. It is no process id, and names nothing to
/// the kernel; [`self_label`] is the number that names the process in a log.
pub fn task_id() -> Result<TaskId, DomainError> {
    task_info_id(0)
}

/// [`task_id`], and a kernel built with `PMM_COUNTERS` prints its allocator counters to its console beside it.
pub fn task_id_with_pmm_snapshot() -> Result<TaskId, DomainError> {
    task_info_id(azos_abi::syscall_nr::TASKINFO_PMM_SNAPSHOT)
}

fn task_info_id(flags: u64) -> Result<TaskId, DomainError> {
    let mut facts = [0u8; azos_abi::syscall_nr::TASKINFO_BYTES];
    let (r, _) = invoke_writes::<DOMAIN_TASKINFO>(DOMAIN_SELF.to_word(), &mut facts, flags, 0);
    if r < 0 {
        return Err(domain_error(r));
    }
    Ok(TaskId(u32::from_le_bytes([facts[0], facts[1], facts[2], facts[3]])))
}
}

#[must_use = "dropping it closes the handle to the task's Domain"]
#[derive(Debug)]
pub struct Spawned {
    /// `READ | WRITE` on the child's Domain: stop it, and with Kconfig `DOMAIN_CAP` narrow and watch it. `None` when the kernel wrote none.
    pub task: Option<Cap<Domain>>,
    /// The kernel's id for the task, the same number [`next_child_exit`] returns.
    pub id: u32,
}

/// Launch grant named by `path`'s last component (`/fat/TOOLBOX.ELF` is `TOOLBOX.ELF`). `NoGrant` if the caller holds none.
/// The kernel checks the grant against the bytes, not the name.
pub fn launch_for(path: &[u8]) -> Result<CapRef<'static, Launch>, SpawnError> {
    let path = path.split(|&b| b == 0).next().unwrap_or(path);
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    match super::caps::launch(name) {
        Ok(l) => Ok(l),
        Err(azos_abi::call_error::TableError::NotFound) => Err(SpawnError::NoGrant),
        Err(e) => Err(spawn_error(e.word())),
    }
}

/// Start NUL-terminated `path` under `launch`. `req` is arguments and the move list (`None`: none): what it moves is gone, or closed when the spawn fails after the move. Always requests the child Domain handle (`SPAWN_F_DOMAIN_CAP`, and the kernel writes `domain_cap`).
/// On riscv32 the grant names the row: `path` is not passed, `req` goes as given, and `task` is `None`.
#[inline(always)]
pub fn spawn(launch: CapRef<'_, Launch>, path: &[u8], req: Option<&mut [u8]>) -> Result<Spawned, SpawnError> {
    #[cfg(target_arch = "riscv32")]
    {
        let _ = path;
        let block = match req {
            Some(r) => {
                if !SpawnReq::from_bytes(r).is_some_and(|h| h.version.size as usize == r.len()) {
                    return Err(SpawnError::Invalid);
                }
                r.as_mut_ptr() as u64
            }
            None => 0,
        };
        let r = unsafe { syscall3(SYS_SPAWN_EX, launch.raw() as u64, block, 0) };
        if r <= 0 {
            return Err(spawn_error(r));
        }
        return Ok(Spawned { task: None, id: r as u32 });
    }
    #[cfg(not(target_arch = "riscv32"))]
    spawn_with_domain(launch, path, req)
}

word64! {
/// [`spawn`] of a child this process keeps no handle on: `req` goes as it is, and nobody can stop the child or wait for it by name.
#[inline(always)]
pub fn spawn_unheld(launch: CapRef<'_, Launch>, path: &[u8], req: Option<&mut [u8]>) -> Result<TaskId, SpawnError> {
    let r = start(launch, path, req)?;
    if r > 0 { Ok(TaskId(r as u32)) } else { Err(spawn_error(r)) }
}

/// `SYS_SPAWN_EX` of `path` under `launch`, with the encoded request `req` lent for the call; a failure closes what came back of
/// its move list. `Invalid` before the trap for a path without its NUL or a request whose header gives another length.
#[inline(always)]
fn start(launch: CapRef<'_, Launch>, path: &[u8], mut req: Option<&mut [u8]>) -> Result<isize, SpawnError> {
    if !has_nul(path) || req.as_ref().is_some_and(|r| !SpawnReq::from_bytes(r).is_some_and(|h| h.version.size as usize == r.len())) {
        return Err(SpawnError::Invalid);
    }
    let sent = req.as_deref().map(super::spawn::lent);
    let block = req.as_deref_mut().map_or(0, |r| r.as_mut_ptr() as u64);
    // SAFETY: the kernel reads `path` up to its NUL, and reads and writes the request in place, for the length its header gives,
    // which is the slice's.
    let r = unsafe { syscall3(SYS_SPAWN_EX, launch.raw() as u64, block, path.as_ptr() as u64) };
    if let (true, Some(req), Some(sent)) = (r <= 0, req, sent) {
        super::spawn::close_returned(req, &sent);
    }
    Ok(r)
}

#[inline(always)]
fn spawn_with_domain(launch: CapRef<'_, Launch>, path: &[u8], req: Option<&mut [u8]>) -> Result<Spawned, SpawnError> {
    if !has_nul(path) {
        return Err(SpawnError::Invalid);
    }
    let mut own = SpawnReq { version: SPAWN_REQ_VERSION, ..SpawnReq::default() }.to_bytes();
    let req = match req {
        Some(r) => r,
        None => &mut own,
    };
    let mut prefix = SpawnReq::from_bytes(req).ok_or(SpawnError::Invalid)?;
    if prefix.version.size as usize != req.len() { return Err(SpawnError::Invalid); }
    prefix.flags |= SPAWN_F_DOMAIN_CAP;
    prefix.domain_cap = 0;
    let fixed = prefix.fixed_len();
    req.get_mut(..fixed).ok_or(SpawnError::Invalid)?.copy_from_slice(&prefix.to_bytes()[..fixed]);
    let r = start(launch, path, Some(&mut *req))?;
    if r <= 0 {
        return Err(spawn_error(r));
    }
    #[cfg(not(feature = "spawned-task-is-tid-canary"))]
    let task = super::spawn::domain_cap(req).and_then(Cap::from_raw);
    #[cfg(feature = "spawned-task-is-tid-canary")]
    let task = Some(unsafe { Cap::from_raw_unchecked(r as azos_abi::cap::HandleWord) });
    Ok(Spawned { task, id: r as u32 })
}

/// How [`stop`] ends a Domain, and why. riscv32 has no Domain handles. Its component manager stops a task by the topology.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stop {
    how: u64,
    reason: StopReason,
    flags: u64,
}

impl Stop {
    /// Ask the tasks to stop. Interruptible waits end with `Interrupted`.
    #[inline(always)]
    pub const fn request(reason: StopReason) -> Self {
        Self { how: KILL_REQUEST, reason, flags: 0 }
    }

    /// End the tasks at their next return to user mode.
    #[inline(always)]
    pub const fn force(reason: StopReason) -> Self {
        Self { how: KILL_FORCE, reason, flags: 0 }
    }

    /// [`force`](Self::force) or [`request`](Self::request).
    #[inline(always)]
    pub const fn new(forced: bool, reason: StopReason) -> Self {
        if forced { Self::force(reason) } else { Self::request(reason) }
    }

    /// The Domain and every Domain beneath it.
    #[inline(always)]
    pub const fn subtree(self) -> Self {
        Self { flags: KILL_SUBTREE, ..self }
    }
}

/// Stop the Domain `task` names (`WRITE`). Returns how many tasks were told. The kernel records `how`.
#[inline(always)]
pub fn stop(task: impl Names<Domain>, how: Stop) -> Result<u32, StopError> {
    let r = unsafe { syscall5(SYS_STOP, task.name() as u64, how.how, u64::from(how.reason.word()), how.flags, 0) };
    if r > 0 {
        Ok(r as u32)
    } else {
        Err(stop_error(r))
    }
}

/// [`stop`] that also takes back all the Domain lent, once it ends: how many tasks were told, and whether all of it has ended. Ask
/// again while it is [`Revoked::Pending`]: with nobody left to tell, the answer is 0 and what is still to end.
#[inline(always)]
pub fn stop_and_withdraw(task: impl Names<Domain>, how: Stop) -> Result<(u32, Revoked), StopError> {
    let words = [task.name() as u64, how.how, u64::from(how.reason.word()), how.flags | STOP_WITHDRAW, 0, 0];
    // SAFETY: `SYS_STOP` takes a handle and three numbers; it reads and writes no memory.
    let (r, [owed, ..]) = unsafe { syscall_replies(SYS_STOP, words) };
    if r < 0 {
        return Err(stop_error(r));
    }
    let how_far = match owed {
        0 => Revoked::Done,
        STOP_LOANS_LEFT => Revoked::LoansLeft,
        _ => Revoked::Pending,
    };
    Ok((r as u32, how_far))
}
}

/// Ask the Domain `task` names (`WRITE`) to give `pages` back and keep running, and tell it it has `wait_ms` milliseconds (1 to `TRIM_WAIT_MS_MAX`). The Domain gets a `PORT_EVENT_TRIM` on the port it bound for its own pressure and sends no reply: its next pressure event shows what it released. `NotFound` when it has no such port, `Again` when that port's queue was full.
#[inline(always)]
pub fn trim(task: CapRef<'_, Domain>, pages: u32, wait_ms: u32) -> Result<(), DomainError> {
    let r = invoke_values::<DOMAIN_TRIM>(task.raw(), [u64::from(pages), u64::from(wait_ms), 0, 0]).0;
    if r >= 0 {
        Ok(())
    } else {
        Err(domain_error(r))
    }
}

/// Hold the child Domain `task` names (`WRITE`) to `pages` frames of the running kernel's size, one way (`DOMAIN_NARROW`).
/// The Domains it creates afterwards start with the same limit. `Denied` for a limit above the one in force, and nothing
/// changes. `pages` is at least 1: the kernel reads 0 as "leave it", so 0 is refused here before the call.
#[inline(always)]
pub fn limit_pages(task: CapRef<'_, Domain>, pages: u32) -> Result<(), DomainError> {
    if pages == 0 {
        return Err(DomainError::Denied);
    }
    let r = invoke_values::<DOMAIN_NARROW>(task.raw(), [0, 0, u64::from(pages), 0]).0;
    if r >= 0 {
        Ok(())
    } else {
        Err(domain_error(r))
    }
}

/// Reap the child `task` names (`READ`). `timeout_ns` of 0 does not block. `WAIT_FOREVER` has no limit. `Pending` if it has not ended. `NotHeld` if it is not this caller's unreaped child.
/// The handle stays open. A note this ABI does not name is `ExitNote::Other`, and the word is kept.
#[inline(always)]
pub fn wait(task: CapRef<'_, Domain, impl Has<Read>>, timeout_ns: u64) -> Result<ExitNote, WaitError> {
    wait_for(task.raw(), timeout_ns, 0)
}

/// [`wait`] for the child and for every process ever started beneath it, those that outlived the one that started them too. The child is
/// reaped only then: after a `Pending` it still can be, by either wait. `Cap(TooDeep)` when the kernel cannot tell; [`wait`] still answers.
#[inline(always)]
pub fn wait_subtree(task: CapRef<'_, Domain, impl Has<Read>>, timeout_ns: u64) -> Result<ExitNote, WaitError> {
    wait_for(task.raw(), timeout_ns, WAIT_SUBTREE)
}

#[inline(always)]
fn wait_for(task: azos_abi::cap::HandleWord, timeout_ns: u64, flags: u64) -> Result<ExitNote, WaitError> {
    let (r, rep) = invoke_values::<DOMAIN_WAIT>(task, [timeout_ns, flags, 0, 0]);
    if r <= 0 {
        return Err(wait_error(r));
    }
    Ok(ExitNote::from_code(rep[0] as u32 as i32))
}

word64! {
/// The number that names a child's Domain in a log or a file name (`READ`), alive or ended, for as long as `task` is held.
/// No other Domain gets it, nor after a restart while the device keeps count of its boots, and no call takes it.
#[inline(always)]
pub fn label(task: CapRef<'_, Domain, impl Has<Read>>) -> Result<u64, DomainError> {
    label_of(task.raw())
}

/// [`label`] of the caller's own process, the same from any of its threads.
#[inline(always)]
pub fn self_label() -> Result<u64, DomainError> {
    label_of(DOMAIN_SELF.to_word())
}

#[inline(always)]
fn label_of(task: azos_abi::cap::HandleWord) -> Result<u64, DomainError> {
    let (r, rep) = invoke_values::<DOMAIN_LABEL>(task, [0; 4]);
    if r < 0 {
        return Err(domain_error(r));
    }
    Ok(rep[0])
}
}

/// Take the next child exit notice from the caller's Domain, with timeout as in [`wait`]. `Pending` if none ended, and also when `timeout_ns` is 0 and there is no child.
/// `NotHeld` when the wait would sleep and no child could end.
#[inline(always)]
pub fn next_child_exit(timeout_ns: u64) -> Result<(TaskId, ExitNote), WaitError> {
    let (r, rep) = invoke_values::<DOMAIN_WAIT>(DOMAIN_SELF.to_word(), [timeout_ns, 0, 0, 0]);
    if r <= 0 {
        return Err(wait_error(r));
    }
    Ok((TaskId(r as u32), ExitNote::from_code(rep[0] as u32 as i32)))
}

/// This Domain's own numbers ([`own`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Own {
    /// Its live tasks.
    pub members: u32,
    /// Pages charged to it, of the running kernel's size.
    pub pages_used: u32,
    /// The most it may be charged, or `None`. A Domain above it may refuse earlier.
    pub page_limit: Option<u32>,
}

/// How much memory this Domain uses and may use. The machine's free memory is in the introspection region.
pub fn own() -> Result<Own, DomainError> {
    let (r, w) = invoke_values::<DOMAIN_INFO>(DOMAIN_SELF.to_word(), [0; 4]);
    if r < 0 {
        return Err(domain_error(r));
    }
    let limit = (w[1] >> 32) as u32;
    Ok(Own { members: w[0] as u32, pages_used: w[1] as u32, page_limit: (limit != 0).then_some(limit) })
}

/// What this Domain's memory is made of, in bytes ([`DomainMemory::get`]). A word this kernel does not count is not told.
pub fn memory() -> Result<DomainMemory, DomainError> {
    let mut told = DomainMemory::NONE;
    let r = invoke_args::<DOMAIN_MEMORY, _>(DOMAIN_SELF.to_word(), (&mut told,)).0;
    if r < 0 {
        return Err(domain_error(r));
    }
    Ok(told)
}

/// Narrow what this Domain may ask to `mask` (pledge case and class bits), one way. Returns the mask now in force. Domains created later start narrowed.
#[inline(always)]
pub fn pledge(mask: u32) -> Result<u32, DomainError> {
    let r = invoke_values::<DOMAIN_PLEDGE>(DOMAIN_SELF.to_word(), [mask as u64, 0, 0, 0]).0;
    if r >= 0 {
        Ok(r as u32)
    } else {
        Err(domain_error(r))
    }
}

/// Put this Domain under the syscall filter `profile`, one way.
#[inline(always)]
pub fn filter(profile: u64) -> Result<(), DomainError> {
    let r = invoke_values::<DOMAIN_SET_FILTER>(DOMAIN_SELF.to_word(), [profile, 0, 0, 0]).0;
    if r >= 0 {
        Ok(())
    } else {
        Err(domain_error(r))
    }
}

#[cold]
#[inline(never)]
fn spawn_error(w: isize) -> SpawnError {
    SpawnError::from_word(w)
}

word64! {
#[cold]
#[inline(never)]
fn stop_error(w: isize) -> StopError {
    StopError::from_word(w)
}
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
