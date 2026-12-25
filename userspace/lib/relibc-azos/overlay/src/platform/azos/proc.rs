// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `posix_spawn` is `SYS_SPAWN_EX`. `waitpid` is `DOMAIN_WAIT` on the child's
//! domain handle; the pid is our name for that handle. Threads are
//! `SYS_THREAD_CREATE`. Futexes are `SYS_FUTEX_WAIT` and `SYS_FUTEX_WAKE`.
//!
//! The native ABI has no `fork` and no `exec`. `SpawnReq` carries the
//! arguments, environment, working directory, and the lends. A C child's
//! starting descriptors are `pure::child_fd` roles, numbered again by the
//! child's runtime.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::AtomicU32;

use azos_abi::{
    error::Status,
    ushell::{
        Move, Role, SPAWN_REQ_SIZE, SPAWN_F_CONSOLE_IN, SPAWN_F_DOMAIN_CAP,
    },
};

use super::{
    errno_of,
    fdtab::{self, Kind, OpenFile},
    fs, pure,
    time::now_ns,
};
use crate::{
    c_str::CStr,
    error::{Errno, Result},
    header::{
        errno::{E2BIG, EACCES, EBADF, ECHILD, EINVAL, EMFILE, ENOMEM, ETIMEDOUT},
        fcntl::AT_FDCWD,
        spawn::{posix_spawn_file_actions_t, posix_spawnattr_t, Action},
        sys_wait::WNOHANG,
        time::timespec,
    },
    iter::NulTerminated,
    pthread::OsTid,
    platform::{
        environ_iter,
        types::{c_char, c_int, pid_t},
    },
    sync::Mutex,
};

pub(crate) unsafe fn futex_wait(addr: *mut u32, val: u32, deadline: Option<&timespec>) -> Result<()> {
    // Callers race on this word only through atomics.
    let word = unsafe { &*addr.cast::<AtomicU32>() };
    let timeout = match deadline {
        None => azos_libsys::WAIT_FOREVER,
        Some(d) => {
            let at = (d.tv_sec as u64).saturating_mul(azos_abi::time::NS_PER_SEC).saturating_add(d.tv_nsec as u64);
            pure::futex_timeout(at, now_ns()).ok_or(Errno(ETIMEDOUT))?
        }
    };
    azos_libsys::futex::wait(word, val, timeout).map_err(errno_of)
}

pub(crate) unsafe fn futex_wake(addr: *mut u32, num: u32) -> Result<u32> {
    let word = unsafe { &*addr.cast::<AtomicU32>() };
    azos_libsys::futex::wake(word, num).map_err(errno_of)
}

/// Slot 0 on the new stack. `pthread::create` pushes, low address first:
/// shim, start routine, argument, TCB, mutex.
const SHIM: usize = 0;

type Shim = unsafe extern "C" fn(usize, usize, usize, usize) -> !;

/// `SYS_THREAD_CREATE` enters here as `(0, stack, arg)`. The words are the ones `rlct_clone` received.
extern "C" fn thread_entry(_zero: u64, _sp: u64, words: u64) -> ! {
    let w = words as *const usize;
    // SAFETY: `words` is the stack `pthread::create` built, which outlives the thread.
    unsafe {
        let shim: Shim = core::mem::transmute(*w.add(SHIM));
        shim(*w.add(1), *w.add(2), *w.add(3), *w.add(4))
    }
}

/// `OsTid` is the TCB address. `getpid` names the process, and a thread
/// cannot read its own task id. The creator and `current_os_tid` both see the TCB.
pub(crate) fn os_tid_of(tcb: usize) -> OsTid {
    OsTid { thread_id: tcb }
}

pub(crate) unsafe fn rlct_clone(stack: *mut usize) -> Result<OsTid> {
    // Frames grow down from a 16-byte aligned address. The words stay above it.
    let sp = stack as usize & !15;
    // SAFETY: `pthread::create` built `stack` for this thread alone, with the TCB its thread pointer comes from.
    let made = unsafe {
        let tls = thread_pointer_for(stack);
        azos_libsys::thread::create_with_tls(thread_entry, sp, stack as u64, core::ptr::null_mut(), tls)
    };
    // The TCB names the thread. The native handle is closed immediately.
    let _ = made.map_err(errno_of)?;
    // words[3] is the new thread's TCB.
    Ok(os_tid_of(unsafe { *stack.add(3) }))
}

/// Value the kernel writes as the thread pointer before the first instruction.
/// x86_64 ring 3 cannot set FS base, so the TCB's first field (`tls_end`) goes
/// with the create call. Other ISAs set `tp` or `TPIDR_EL0` in the shim, and start at 0.
unsafe fn thread_pointer_for(stack: *mut usize) -> u64 {
    if cfg!(target_arch = "x86_64") {
        // words[3] is the new TCB; `Tcb` is `repr(C)` with `tls_end` first.
        unsafe { *(*stack.add(3) as *const usize) as u64 }
    } else {
        0
    }
}

/// Unreaped children. `SYS_STOP` takes the handle. `waitpid` closes it when the child is reaped.
static CHILDREN: Mutex<Vec<pure::Child>> = Mutex::new(Vec::new());

/// Domain handle of an unreaped child this process spawned.
pub(crate) fn child_domain(pid: pid_t) -> Option<azos_abi::cap::HandleWord> {
    CHILDREN.lock().iter().find(|c| c.pid == pid).map(|c| c.handle)
}

/// The child that ran as `task` is reaped: its pid, and its domain handle dropped.
fn forget_child(task: u32) -> pid_t {
    let mut kids = CHILDREN.lock();
    let pid = pure::reaped_pid(&kids, task);
    if let Some(i) = kids.iter().position(|c| c.task == task) {
        let handle = kids.swap_remove(i).handle;
        drop(kids);
        let _ = azos_libsys::caps::close(handle);
    }
    pid
}

/// Non-blocking `DOMAIN_WAIT`: the task reaped, and its note in `code`. `DOMAIN_SELF` means any child. `TimedOut` means it is still running.
fn domain_wait(handle: azos_abi::cap::HandleWord, code: &mut i32) -> core::result::Result<u32, Status> {
    use azos_abi::invoke::DOMAIN_WAIT;
    let (r, rep) = azos_libsys::invoke(handle, DOMAIN_WAIT, [0, 0, 0, 0]);
    if r < 0 {
        return Err(Status::from_syscall_ret(r as i64).unwrap_or(Status::Io));
    }
    *code = rep[0] as u32 as i32;
    Ok(r as u32)
}

pub(crate) fn waitpid(pid: pid_t, stat_loc: Option<crate::out::Out<c_int>>, options: c_int) -> Result<pid_t> {
    let mut stat_loc = stat_loc;
    loop {
        let mut code = 0i32;
        let r = if pid > 0 {
            // Only a child spawned here can be waited on.
            domain_wait(child_domain(pid).ok_or(Errno(ECHILD))?, &mut code)
        } else if pid == -1 {
            domain_wait(azos_abi::invoke::DOMAIN_SELF.to_word(), &mut code)
        } else {
            // A process group is not a native object.
            return Err(Errno(ECHILD));
        };
        match pure::wait_step(r, options & WNOHANG != 0) {
            pure::WaitStep::NotYet => return Ok(0),
            pure::WaitStep::Again => azos_libsys::sleep(1),
            pure::WaitStep::Fail(s) => return Err(errno_of(s)),
            pure::WaitStep::Reaped(task) => {
                let pid = forget_child(task);
                if let Some(s) = stat_loc.as_mut() {
                    s.write(pure::wait_status(code));
                }
                return Ok(pid);
            }
        }
    }
}

fn blob<'a>(items: impl Iterator<Item = &'a [u8]>, max_n: usize, max_bytes: usize) -> Result<(Vec<u8>, u32)> {
    pure::cstr_blob(items, max_n, max_bytes).map_err(|_| Errno(E2BIG))
}

pub(crate) unsafe fn spawn(
    program: CStr,
    fac: Option<&posix_spawn_file_actions_t>,
    _fat: Option<&posix_spawnattr_t>,
    argv: NulTerminated<*mut c_char>,
    envp: Option<NulTerminated<*mut c_char>>,
) -> Result<pid_t> {
    let image = fs::resolve_cwd(program.to_bytes())?;

    let args: Vec<&[u8]> = argv.map(|a| unsafe { CStr::from_ptr(*a) }.to_bytes()).collect();
    let envs: Vec<&[u8]> = match envp {
        Some(e) => e.map(|v| unsafe { CStr::from_ptr(*v) }.to_bytes()).collect(),
        // No `envp`: pass this process's environment.
        None => environ_iter().map(|v| unsafe { CStr::from_ptr(v) }.to_bytes()).collect(),
    };
    let (argv_blob, _) = blob(args.into_iter(), u32::MAX as usize, u32::MAX as usize)?;
    let (env_blob, _) = blob(envs.into_iter(), u32::MAX as usize, u32::MAX as usize)?;

    let mut child = fdtab::spawn_slots();
    let mut cwd = fs::cwd_abs();
    if let Some(fac) = fac {
        for action in fac {
            match action {
                Action::Open { fd, path, flag, mode } => {
                    let slot = child_slot(fd)?;
                    let opened = fs::openat(AT_FDCWD, CStr::borrow(&path), flag, mode)?;
                    let file = fdtab::get(opened);
                    let _ = fdtab::close(opened);
                    child[slot] = Some((file?, flag & crate::header::fcntl::O_CLOEXEC != 0));
                }
                Action::Close(fd) => {
                    let i = usize::try_from(fd).ok().filter(|&i| i < child.len()).ok_or(Errno(EBADF))?;
                    child[i] = None;
                }
                Action::Dup2(from, to) => {
                    let to = child_slot(to)?;
                    let from = usize::try_from(from).map_err(|_| Errno(EBADF))?;
                    let (file, _) = child.get(from).and_then(Option::as_ref).ok_or(Errno(EBADF))?;
                    child[to] = Some((file.clone(), false));
                }
                Action::Chdir(path) => cwd = fs::resolve_cwd(path.as_bytes())?,
                // A directory fd cannot become the cwd. See `fs::fchdir`.
                Action::FChdir(fd) => fs::fchdir(fd)?,
            }
        }
    }
    let mut flags = SPAWN_F_DOMAIN_CAP;
    let mut moves = pure::ChildMoves::new();
    let mut cwd_dir = None;
    // A strict subdirectory can be minted, but the current jail cannot yet be aliased.
    if cwd == b"/\0" && azos_libsys::fs::startup_dir().is_some() {
        return Err(Errno(EACCES));
    }
    if cwd != b"/\0" {
        let root = azos_libsys::fs::root().map_err(errno_of)?;
        use azos_abi::{cap::{CapError, DirRights}, call_error::FsError};
        let mut rights = DirRights::ALL;
        let name = azos_libsys::below_root(&cwd);
        let mut dir = azos_libsys::fs::subdir(root, name, rights);
        if matches!(dir, Err(FsError::Denied | FsError::Cap(CapError::MissingPerms))) {
            rights = DirRights::VIEW | DirRights::LEND;
            dir = azos_libsys::fs::subdir(root, name, rights);
        }
        let dir = dir.map_err(errno_of)?;
        moves.push(Move::handle(Role::Dir, dir.raw() as u64).with_dir_rights(rights)).map_err(|_| Errno(EMFILE))?;
        cwd_dir = Some(dir);
    }
    let mut moved: Vec<Arc<OpenFile>> = Vec::new();
    // Pipe ends the child receives, plus the region cap the lend list names.
    // The kernel counts those ends during spawn.
    let mut pipes: Vec<(Arc<OpenFile>, azos_abi::cap::HandleWord)> = Vec::new();
    let mut console = false;
    for (fd, f) in child.iter().enumerate() {
        let Some((f, false)) = f else { continue };
        // A directory fd is not a handle the child can hold.
        if f.kind == Kind::Dir {
            continue;
        }
        let role = match pure::child_fd(fd, f.kind == Kind::Console) {
            Some(pure::ChildFd::Role(r)) => r,
            Some(pure::ChildFd::ConsoleIn) => {
                flags |= SPAWN_F_CONSOLE_IN;
                continue;
            }
            Some(pure::ChildFd::Console) => {
                console = true;
                continue;
            }
            None => return Err(Errno(EMFILE)),
        };
        let handle = match f.kind {
            Kind::File => f.handle,
            // A pipe end is shared, not moved. The region cap is lent and the
            // kernel copies it; this process keeps its end. `Role::reads` has
            // to match: a read end only as `In`, a write end as the rest.
            Kind::Pipe => {
                let end = f.pipe()?;
                if end.writes() == role.reads() {
                    return Err(Errno(EINVAL));
                }
                match pipes.iter().find(|(p, _)| Arc::ptr_eq(p, f)) {
                    Some((_, cap)) => *cap,
                    None => match azos_libsys::pipe::region_of(end) {
                        Ok((cap, _)) => {
                            pipes.push((f.clone(), cap));
                            cap
                        }
                        Err(e) => return Err(errno_of(e)),
                    },
                }
            }
            Kind::Console | Kind::Dir => continue,
        };
        let at = if f.kind == Kind::File { super::fs::place_of(f) } else { 0 };
        moves.push(Move::handle(role, handle as u64).starting_at(at)).map_err(|_| Errno(EMFILE))?;
        if f.kind == Kind::File && !moved.iter().any(|m| Arc::ptr_eq(m, f)) {
            moved.push(f.clone());
        }
    }
    if console {
        moves.push(Move::console()).map_err(|_| Errno(EMFILE))?;
    }

    let moves = moves.as_slice();
    let size = SPAWN_REQ_SIZE.checked_add(core::mem::size_of_val(moves))
        .and_then(|n| n.checked_add(argv_blob.len())).and_then(|n| n.checked_add(env_blob.len())).ok_or(Errno(E2BIG))?;
    u32::try_from(size).map_err(|_| Errno(E2BIG))?;
    let mut storage = Vec::new();
    storage.try_reserve_exact(size).map_err(|_| Errno(ENOMEM))?;
    storage.resize(size, 0);
    let req = azos_libsys::spawn::encode(&mut storage, flags, moves, &argv_blob, &env_blob).ok_or(Errno(EINVAL))?;
    let launch = azos_libsys::domain::launch_for(&image).map_err(errno_of)?;
    let started = azos_libsys::domain::spawn(launch, &image, Some(req)).map_err(errno_of)?;
    let task = started.id;
    // `domain_cap` is what `kill` stops the child with, and its label the pid the child gives itself. Every build mints one.
    let mut pid = task as pid_t;
    if let Some(cap) = started.task.map(azos_abi::cap::Cap::leak) {
        if let Ok(label) = azos_libsys::domain::label(cap) {
            pid = pure::pid_of(label);
        }
        CHILDREN.lock().push(pure::Child { pid, task, handle: cap.raw() });
    }
    // The directory was lent: the child has its own handle, and ours closes. File handles moved to the child. Pipe ends were shared
    // and stay here.
    drop(cwd_dir);
    for f in moved {
        f.mark_gone();
    }
    Ok(pid)
}

/// A file action only reaches an fd a role can number.
fn child_slot(fd: c_int) -> Result<usize> {
    usize::try_from(fd).ok().filter(|&f| f < pure::CHILD_FDS).ok_or(Errno(EMFILE))
}
