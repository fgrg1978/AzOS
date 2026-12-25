// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The children of a check: a program started as `<area>-<mode>`, waited for, and never left behind.

use azos_abi::exit_note::ExitNote;
use azos_abi::ushell::SPAWN_REQ_SIZE;
use azos_libsys as sys;
use sys::targets::Domain;

/// The image every child runs, as `SYS_SPAWN_EX` and the launch grant name it.
pub const IMAGE: &[u8] = b"/fat/NTEST.ELF\0";

/// Start [`IMAGE`] as `<area>-<mode>` with `flags` on top of its Domain handle, lending `moves`. The child ends with
/// this process. The kernel's refusal word otherwise.
pub fn spawn(area: &[u8], mode: &[u8], flags: u32, moves: &[sys::Move]) -> Result<sys::Cap<Domain>, isize> {
    spawn_as(IMAGE, area, mode, flags, moves)
}

/// [`spawn`] of `image`, which this program's row may start.
pub fn spawn_as(image: &[u8], area: &[u8], mode: &[u8], flags: u32, moves: &[sys::Move]) -> Result<sys::Cap<Domain>, isize> {
    const MOVES_MAX: usize = 4;
    const ARGV_MAX: usize = 64;
    const NAME: &[u8] = b"ntest\0";
    let n = NAME.len() + area.len() + 1 + mode.len() + 1;
    if moves.len() > MOVES_MAX || n > ARGV_MAX {
        return Err(sys::E_INVAL);
    }
    let mut argv = [0u8; ARGV_MAX];
    let mut at = NAME.len();
    argv[..at].copy_from_slice(NAME);
    argv[at..at + area.len()].copy_from_slice(area);
    at += area.len();
    argv[at] = b'-';
    argv[at + 1..at + 1 + mode.len()].copy_from_slice(mode);
    let mut storage = [0u8; SPAWN_REQ_SIZE + MOVES_MAX * core::mem::size_of::<sys::Move>() + ARGV_MAX];
    let flags = flags | sys::SPAWN_F_DOMAIN_CAP | sys::SPAWN_F_DIE_WITH_PARENT;
    let req = sys::spawn::encode(&mut storage, flags, moves, &argv[..n], &[]).ok_or(sys::E_INVAL)?;
    let launch = sys::domain::launch_for(image).map_err(|e| e.word())?;
    let child = sys::domain::spawn(launch, image, Some(req)).map_err(|e| e.word())?;
    child.task.ok_or(sys::E_INVAL)
}

/// How `task` ended, waiting at most `ms`; `None` while it runs on or when the wait is refused.
pub fn reap(task: &sys::Cap<Domain>, ms: u64) -> Option<ExitNote> {
    sys::domain::wait(task.as_ref(), ms.saturating_mul(1_000_000)).ok()
}

/// Stop `task` and reap it: no child outlives the check that started it.
pub fn end(task: sys::Cap<Domain>) {
    if reap(&task, 0).is_none() {
        let _ = sys::domain::stop(task.as_ref(), sys::domain::Stop::force(sys::StopReason::TEST));
        let _ = reap(&task, 5_000);
    }
}

/// Run `<area>-<mode>` with nothing lent and wait at most `ms`: its exit note's code (a fault's included), or the
/// spawn's refusal word, or -1 for a child stopped past `ms`.
pub fn run_child(area: &[u8], mode: &[u8], ms: u64) -> isize {
    run_child_as(IMAGE, area, mode, ms)
}

/// [`run_child`] of `image`.
pub fn run_child_as(image: &[u8], area: &[u8], mode: &[u8], ms: u64) -> isize {
    let task = match spawn_as(image, area, mode, 0, &[]) {
        Ok(task) => task,
        Err(e) => return e,
    };
    match reap(&task, ms) {
        Some(note) => note.code() as isize,
        None => {
            end(task);
            -1
        }
    }
}
