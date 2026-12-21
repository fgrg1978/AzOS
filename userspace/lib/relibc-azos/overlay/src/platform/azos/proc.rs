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

pub(crate) unsafe fn futex_wait(addr: *mut u32, val: u32, deadline: Option<&timespec>) -> Result<()> {
    // Callers race on this word only through atomics.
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

/// `OsTid` is the TCB address. `SYS_GETPID` names the process, and a thread
/// cannot read its own task id. The creator and `current_os_tid` both see the TCB.
pub(crate) fn os_tid_of(tcb: usize) -> OsTid {
    OsTid { thread_id: tcb }
}

pub(crate) unsafe fn rlct_clone(stack: *mut usize) -> Result<OsTid> {
    // Frames grow down from a 16-byte aligned address. The words stay above it.
    let sp = stack as usize & !15;
    let tls = unsafe { thread_pointer_for(stack) };
    // The TCB names the thread. The native handle is closed immediately.
    let _ = azos_libsys::thread::create_with_tls(thread_entry, sp, stack as u64, core::ptr::null_mut(), tls)
        .map_err(|e| errno_of(-(e.code() as isize)))?;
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

/// Unreaped children, pid to domain handle. `SYS_STOP` takes the handle.
/// `waitpid` closes it when the child is reaped.
static CHILDREN: Mutex<Vec<(pid_t, u32)>> = Mutex::new(Vec::new());

/// Domain handle of an unreaped child this process spawned.
pub(crate) fn child_domain(pid: pid_t) -> Option<u32> {
    CHILDREN.lock().iter().find(|(p, _)| *p == pid).map(|&(_, h)| h)
}

/// Reaped. Drop the domain handle.
fn forget_child(pid: pid_t) {
    let mut kids = CHILDREN.lock();
    if let Some(i) = kids.iter().position(|(p, _)| *p == pid) {
        let (_, handle) = kids.swap_remove(i);
        drop(kids);
        let _ = azos_libsys::close_typed(handle);
    }
}

/// Non-blocking `DOMAIN_WAIT`. `DOMAIN_SELF` means any child. On success,
/// `code` holds the child's note. `TimedOut` means it is still running.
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
            // Only a child spawned here can be waited on.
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
    let (argv_blob, argc) = blob(args.into_iter(), SPAWN_ARGC_MAX, SPAWN_ARGV_MAX)?;
    let (env_blob, envc) = blob(envs.into_iter(), SPAWN_ENVC_MAX, SPAWN_ENV_MAX)?;

    // The child starts from the caller's fds 0..8 that are not close-on-exec,
    // then the file actions, in order.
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
                    // An fd inside the child table is what the child has so far.
                    // A larger one is still the caller's. Only 0..=7 can be handed over.
                    let file = match usize::try_from(from) {
                        Ok(f) if f < child.len() => child[f].clone().ok_or(Errno(EBADF))?,
                        _ => fdtab::get(from)?,
                    };
                    child[to] = Some(file);
                }
                Action::Chdir(path) => cwd = fs::resolve_cwd(path.as_bytes())?,
                // A directory fd cannot become the cwd. See `fs::fchdir`.
                Action::FChdir(fd) => fs::fchdir(fd)?,
            }
        }
    }
    // `cwd` includes the NUL and has to fit the request.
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
    // Pipe ends the child receives, plus the region cap the lend list names.
    // The kernel counts those ends during spawn.
    let mut pipes: Vec<(Arc<OpenFile>, u32)> = Vec::new();
    let mut console = false;
    for (fd, f) in child.iter().enumerate() {
        let Some(f) = f else { continue };
        // A directory fd is not a handle the child can hold.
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
            // A pipe end is shared, not moved. The region cap is lent and the
            // kernel copies it; this process keeps its end. `Role::reads` has
            // to match: a read end only as `In`, a write end as the rest.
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
    // `domain_cap` is what `kill` stops the child with. Zero means this build has no domain handles.
    if req.domain_cap != 0 {
        CHILDREN.lock().push((tid as pid_t, req.domain_cap));
    }
    // File handles moved to the child. Pipe ends were shared and stay here.
    for f in moved {
        f.mark_gone();
    }
    Ok(tid as pid_t)
}

/// A file action only reaches an fd a role can number.
fn child_slot(fd: c_int) -> Result<usize> {
    usize::try_from(fd).ok().filter(|&f| f < pure::CHILD_FDS).ok_or(Errno(EMFILE))
}
