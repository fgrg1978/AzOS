// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Processes and threads: `posix_spawn` over `SYS_SPAWN_EX`, `waitpid` over
//! `DOMAIN_WAIT` on the child's Domain handle (a pid is this library's name
//! for the handle), pthreads over `SYS_THREAD_CREATE`, futexes over
//! `SYS_FUTEX_WAIT`/`SYS_FUTEX_WAKE`.
//!
//! There is no `fork` and no `exec` on the native ABI: a program is created by
//! spawning an image, which `SpawnReq` describes completely (arguments,
//! environment, working directory and what the child is lent, by role: the
//! descriptors a C child starts with are `pure::child_fd`'s roles, numbered
//! back by the child's runtime).

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::AtomicU32;

use azos_abi::{
    ushell::{
        Move, SpawnReq, SPAWN_ARGC_MAX, SPAWN_ARGV_MAX, SPAWN_CWD_MAX, SPAWN_ENVC_MAX, SPAWN_ENV_MAX,
        SPAWN_F_CONSOLE_IN, SPAWN_F_DOMAIN_CAP, SPAWN_MAX_MOVES, SPAWN_REQ_VERSION,
    },
};

use super::{
    check, errno_of,
    fdtab::{self, Kind, OpenFile},
    fs, pure,
    time::now_ns,
};
use crate::{
    c_str::CStr,
    error::{Errno, Result},
    header::{
        errno::{E2BIG, EBADF, ECHILD, EINVAL, EMFILE, ENAMETOOLONG, ETIMEDOUT},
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

// ── futex ────────────────────────────────────────────────────────────────────

pub(crate) unsafe fn futex_wait(addr: *mut u32, val: u32, deadline: Option<&timespec>) -> Result<()> {
    // The word is the futex's: only atomic accesses race on it.
    let word = unsafe { &*addr.cast::<AtomicU32>() };
    let timeout = match deadline {
        None => 0,
        Some(d) => {
            let at = (d.tv_sec as u64).saturating_mul(azos_abi::time::NS_PER_SEC).saturating_add(d.tv_nsec as u64);
            pure::futex_timeout(at, now_ns()).ok_or(Errno(ETIMEDOUT))?
        }
    };
    check(azos_libsys::futex_wait(word, val, timeout)).map(|_| ())
}

pub(crate) unsafe fn futex_wake(addr: *mut u32, num: u32) -> Result<u32> {
    let word = unsafe { &*addr.cast::<AtomicU32>() };
    check(azos_libsys::futex_wake(word, num)).map(|n| n as u32)
}

// ── threads ──────────────────────────────────────────────────────────────────

/// What `pthread::create` leaves on the new thread's stack, lowest address first
/// (its `push` order, reversed): the shim, the start routine and its argument,
/// the TCB and the synchronisation mutex.
const SHIM: usize = 0;

type Shim = unsafe extern "C" fn(usize, usize, usize, usize) -> !;

/// The thread's entry (`SYS_THREAD_CREATE` calls it with `(0, stack, arg)`): it
/// reads the shim and its four arguments from the words `rlct_clone` was given.
extern "C" fn thread_entry(_zero: u64, _sp: u64, words: u64) -> ! {
    let w = words as *const usize;
    // SAFETY: `words` is the stack `pthread::create` built, which outlives the thread.
    unsafe {
        let shim: Shim = core::mem::transmute(*w.add(SHIM));
        shim(*w.add(1), *w.add(2), *w.add(3), *w.add(4))
    }
}

/// The key relibc files a live thread under (\`OsTid\`): the address of its TCB.
/// The native \`SYS_GETPID\` names the process, also from a thread, and a thread
/// cannot learn its own task id; the TCB is unique per live thread and both the
/// creator (here) and the thread (\`current_os_tid\`) know it.
pub(crate) fn os_tid_of(tcb: usize) -> OsTid {
    OsTid { thread_id: tcb }
}

pub(crate) unsafe fn rlct_clone(stack: *mut usize) -> Result<OsTid> {
    // The thread's own frames grow down from the 16-byte aligned address at or
    // below the words, which stay above them.
    let sp = stack as usize & !15;
    let tls = unsafe { thread_pointer_for(stack) };
    // The thread is named by its TCB here; its native handle is closed at once.
    let _ = azos_libsys::thread::create_with_tls(thread_entry, sp, stack as u64, core::ptr::null_mut(), tls)
        .map_err(|e| errno_of(-(e.code() as isize)))?;
    // words[3] is the new thread's TCB.
    Ok(os_tid_of(unsafe { *stack.add(3) }))
}

/// The thread pointer the kernel installs before the thread's first instruction.
/// On x86_64 ring 3 cannot set its own FS base, so the TCB's TLS end (its first
/// field) goes with the create call; on the other ISAs the thread's shim sets
/// `tp` / `TPIDR_EL0` itself (0 here: the thread starts with 0 until then).
unsafe fn thread_pointer_for(stack: *mut usize) -> u64 {
    if cfg!(target_arch = "x86_64") {
        // words[3] is the new TCB; `Tcb` is `repr(C)` with `tls_end` first.
        unsafe { *(*stack.add(3) as *const usize) as u64 }
    } else {
        0
    }
}

// ── children ─────────────────────────────────────────────────────────────────

/// The Domain handle of each child this process spawned and has not reaped, by
/// pid. The native stop call takes the handle, not a pid (`SYS_STOP`): `kill`
/// finds it here, and `waitpid` closes it when the child is reaped.
static CHILDREN: Mutex<Vec<(pid_t, u32)>> = Mutex::new(Vec::new());

/// The Domain handle of the child `pid`, if this process spawned it and has not
/// reaped it.
pub(crate) fn child_domain(pid: pid_t) -> Option<u32> {
    CHILDREN.lock().iter().find(|(p, _)| *p == pid).map(|&(_, h)| h)
}

/// The child `pid` was reaped: its handle is let go.
fn forget_child(pid: pid_t) {
    let mut kids = CHILDREN.lock();
    if let Some(i) = kids.iter().position(|(p, _)| *p == pid) {
        let (_, handle) = kids.swap_remove(i);
        drop(kids);
        let _ = azos_libsys::close_typed(handle);
    }
}

// ── wait ─────────────────────────────────────────────────────────────────────

/// The domain's wait op on `handle` (`DOMAIN_SELF`: any child), not
/// blocking: the child's id with its note in `code`, `TimedOut` while it
/// runs, or the status of a child that can never answer.
fn domain_wait(handle: u32, code: &mut i32) -> isize {
    use azos_abi::invoke::DOMAIN_WAIT;
    let (r, rep) = azos_libsys::invoke(handle, DOMAIN_WAIT, [0, 0, 0, 0]);
    if r > 0 {
        *code = rep[0] as u32 as i32;
    }
    r
}

pub(crate) fn waitpid(pid: pid_t, stat_loc: Option<crate::out::Out<c_int>>, options: c_int) -> Result<pid_t> {
    let mut stat_loc = stat_loc;
    loop {
        let mut code = 0i32;
        let r = if pid > 0 {
            // A pid this process did not spawn names nothing it can wait on.
            domain_wait(child_domain(pid).ok_or(Errno(ECHILD))?, &mut code)
        } else if pid == -1 {
            domain_wait(azos_abi::invoke::DOMAIN_SELF.as_raw(), &mut code)
        } else {
            // A process group is not a native object.
            return Err(Errno(ECHILD));
        };
        match pure::wait_step(r, options & WNOHANG != 0) {
            pure::WaitStep::NotYet => return Ok(0),
            pure::WaitStep::Again => azos_libsys::sleep(1),
            pure::WaitStep::Fail(w) => return Err(errno_of(w)),
            pure::WaitStep::Reaped(tid) => {
                forget_child(tid as pid_t);
                if let Some(s) = stat_loc.as_mut() {
                    s.write(pure::wait_status(code));
                }
                return Ok(tid as pid_t);
            }
        }
    }
}

// ── spawn ────────────────────────────────────────────────────────────────────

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
        // No environment given: the child gets the caller's.
        None => environ_iter().map(|v| unsafe { CStr::from_ptr(v) }.to_bytes()).collect(),
    };
    let (argv_blob, argc) = blob(args.into_iter(), SPAWN_ARGC_MAX, SPAWN_ARGV_MAX)?;
    let (env_blob, envc) = blob(envs.into_iter(), SPAWN_ENVC_MAX, SPAWN_ENV_MAX)?;

    // The descriptors the child starts with: what the caller has on 0..8 and did
    // not mark close-on-exec, then the file actions, in order.
    let mut child: Vec<Option<Arc<OpenFile>>> = fdtab::inheritable();
    let mut cwd = fs::cwd_abs();
    if let Some(fac) = fac {
        for action in fac {
            match action {
                Action::Open { fd, path, flag, mode } => {
                    let slot = child_slot(fd)?;
                    let opened = fs::openat(AT_FDCWD, CStr::borrow(&path), flag, mode)?;
                    let file = fdtab::get(opened);
                    let _ = fdtab::close(opened);
                    child[slot] = Some(file?);
                }
                Action::Close(fd) => child[child_slot(fd)?] = None,
                Action::Dup2(from, to) => {
                    let to = child_slot(to)?;
                    // A small fd names what the child would have by now; a larger
                    // one is the caller's (the child inherits those too, but
                    // only 0..=7 can be handed over).
                    let file = match usize::try_from(from) {
                        Ok(f) if f < child.len() => child[f].clone().ok_or(Errno(EBADF))?,
                        _ => fdtab::get(from)?,
                    };
                    child[to] = Some(file);
                }
                Action::Chdir(path) => cwd = fs::resolve_cwd(path.as_bytes())?,
                // Refused: a directory descriptor holds no directory (see `fs`).
                Action::FChdir(fd) => fs::fchdir(fd)?,
            }
        }
    }
    // The path, NUL included, must fit the request's working directory.
    if cwd.len() > SPAWN_CWD_MAX + 1 {
        return Err(Errno(ENAMETOOLONG));
    }

    let mut req = SpawnReq {
        version: SPAWN_REQ_VERSION,
        argv_ptr: if argv_blob.is_empty() { 0 } else { argv_blob.as_ptr() as u64 },
        argv_bytes: argv_blob.len() as u32,
        argc,
        env_ptr: if env_blob.is_empty() { 0 } else { env_blob.as_ptr() as u64 },
        env_bytes: env_blob.len() as u32,
        envc,
        cwd_ptr: cwd.as_ptr() as u64,
        flags: SPAWN_F_DOMAIN_CAP,
        ..SpawnReq::default()
    };
    let mut moved: Vec<Arc<OpenFile>> = Vec::new();
    // The pipe ends the child gets, with the region capability the lend list
    // names (the kernel counts the ends for the child in the spawn).
    let mut pipes: Vec<(Arc<OpenFile>, u32)> = Vec::new();
    let mut console = false;
    for (fd, f) in child.iter().enumerate() {
        let Some(f) = f else { continue };
        // A directory is a path here, not a handle a child can be given.
        if f.kind == Kind::Dir {
            continue;
        }
        let role = match pure::child_fd(fd, f.kind == Kind::Console) {
            Some(pure::ChildFd::Role(r)) => r,
            Some(pure::ChildFd::ConsoleIn) => {
                req.flags |= SPAWN_F_CONSOLE_IN;
                continue;
            }
            Some(pure::ChildFd::Console) => {
                console = true;
                continue;
            }
            None => continue,
        };
        let handle = match f.kind {
            Kind::File => f.handle,
            // A pipe end is shared, not moved: the region's capability goes in
            // the list (the kernel derives a copy) and this process keeps its
            // own end. The role names the end it gets (`Role::reads`), so a
            // read end may only go as `In` and a write end as the others.
            Kind::Pipe => {
                use azos_libsys::pipe::End;
                match (azos_libsys::pipe::end_of(f.handle), role.reads()) {
                    (Some(End::Read), true) | (Some(End::Write), false) => {}
                    (Some(_), _) => return Err(Errno(EINVAL)),
                    (None, _) => return Err(Errno(EBADF)),
                }
                match pipes.iter().find(|(p, _)| Arc::ptr_eq(p, f)) {
                    Some((_, cap)) => *cap,
                    None => match azos_libsys::pipe::region_of(f.handle) {
                        Ok((cap, _)) => {
                            pipes.push((f.clone(), cap));
                            cap
                        }
                        Err(e) => return Err(super::errno_code(e.code())),
                    },
                }
            }
            Kind::Console | Kind::Dir => continue,
        };
        if req.nmoves as usize == SPAWN_MAX_MOVES {
            return Err(Errno(EMFILE));
        }
        req.moves[req.nmoves as usize] = Move::handle(role, handle);
        req.nmoves += 1;
        if f.kind == Kind::File && !moved.iter().any(|m| Arc::ptr_eq(m, f)) {
            moved.push(f.clone());
        }
    }
    if console {
        if req.nmoves as usize == SPAWN_MAX_MOVES {
            return Err(Errno(EMFILE));
        }
        req.moves[req.nmoves as usize] = Move::console();
        req.nmoves += 1;
    }

    let launch = azos_libsys::domain::launch_for(&image).map_err(|e| errno_of(e.word()))?;
    let tid = check(azos_libsys::spawn_ex(launch, &image, Some(&mut req)))?;
    // The child's Domain handle is what `kill` stops it with (0: a build
    // with no Domain handles, where nothing can).
    if req.domain_cap != 0 {
        CHILDREN.lock().push((tid as pid_t, req.domain_cap));
    }
    // The files' handles were moved: they are the child's now. A pipe end was
    // shared and stays this process's.
    for f in moved {
        f.mark_gone();
    }
    Ok(tid as pid_t)
}

/// The child fd a file action names: only the ones a role numbers reach a child.
fn child_slot(fd: c_int) -> Result<usize> {
    usize::try_from(fd).ok().filter(|&f| f < pure::CHILD_FDS).ok_or(Errno(EMFILE))
}
