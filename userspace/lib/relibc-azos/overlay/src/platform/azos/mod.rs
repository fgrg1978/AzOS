// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-process descriptor table.
//! `posix_spawn` lends file handles and shared pipe ends into a new domain.
//! `waitpid` waits on a child domain handle, or on `DOMAIN_SELF` for any child.
//! A program starts by spawn. `fork` and `execve` return `ENOSYS`.
//! Capability and topology errors become POSIX errno values.

use core::num::NonZeroU64;

use super::{types::*, Pal};
use crate::{
    c_str::CStr,
    error::{Errno, Result},
    header::{
        errno::*,
        sys_resource::{rlimit, rusage},
        sys_select::timeval,
        sys_ioctl::TCGETS,
        sys_stat::stat,
        sys_statvfs::statvfs,
        sys_time::timezone,
        sys_uio::iovec,
        sys_utsname::utsname,
        signal::sigevent,
        termios::{termios, CS8},
        time::{itimerspec, timespec},
    },
    iter::NulTerminated,
    ld_so::tcb::OsSpecific,
    out::Out,
    pthread,
};

use azos_abi::error::Status;
use azos_libsys::rand;

mod absent;
mod fdtab;
mod fs;
mod mem;
mod proc;
mod pure;
mod random;
pub(crate) mod start;
mod startup_layout;
mod time;

pub use self::start::thread_pointer;

/// The AzOS native-ABI implementation of [`Pal`].
pub struct Sys;

/// The errno of a native refusal: its status, or the call family's error that carries one.
pub(crate) fn errno_of(e: impl Into<Status>) -> Errno {
    Errno(pure::errno_of(e.into()))
}

/// The bytes of a read. The end of a stream is a clean end (0).
pub(crate) fn read_count(r: core::result::Result<usize, impl Into<Status>>) -> Result<usize> {
    pure::read_count(r.map_err(Into::into)).map_err(Errno)
}

pub(crate) const fn nosys<T>() -> Result<T> {
    Err(Errno(ENOSYS))
}

impl Sys {
    /// `TCGETS` succeeds so `isatty` can recognize the console. The line discipline does not change.
    pub unsafe fn ioctl(fd: c_int, request: c_ulong, out: *mut c_void) -> Result<c_int> {
        let f = fdtab::get(fd)?;
        if f.kind == fdtab::Kind::Console && request == TCGETS && !out.is_null() {
            // SAFETY: the caller passes a `termios` for this request, as ioctl(2) says.
            unsafe { out.cast::<termios>().write(termios { c_cflag: CS8 as _, ..termios::default() }) };
            return Ok(0);
        }
        Err(Errno(ENOTTY))
    }
}

impl Pal for Sys {
    fn faccessat(fd: c_int, path: CStr, amode: c_int, _flags: c_int) -> Result<()> {
        fs::access(fd, path, amode)
    }

    unsafe fn brk(addr: *mut c_void) -> Result<*mut c_void> {
        mem::brk(addr)
    }

    fn chdir(path: CStr) -> Result<()> {
        fs::chdir(path)
    }

    fn fchmodat(_dirfd: c_int, _path: Option<CStr>, _mode: mode_t, _flags: c_int) -> Result<()> {
        // The native model has capabilities, not mode bits.
        nosys()
    }

    fn fchownat(_fd: c_int, _path: CStr, _owner: uid_t, _group: gid_t, _flags: c_int) -> Result<()> {
        nosys()
    }

    fn clock_getres(clk_id: clockid_t, res: Option<Out<timespec>>) -> Result<()> {
        time::clock_getres(clk_id, res)
    }

    fn clock_gettime(clk_id: clockid_t, tp: Out<timespec>) -> Result<()> {
        time::clock_gettime(clk_id, tp)
    }

    unsafe fn clock_settime(_clk_id: clockid_t, _tp: *const timespec) -> Result<()> {
        // Setting the wall clock requires authority this layer does not hold.
        Err(Errno(EPERM))
    }

    fn close(fildes: c_int) -> Result<()> {
        fdtab::close(fildes)
    }

    fn dup(fildes: c_int) -> Result<c_int> {
        fdtab::dup(fildes, 0, false)
    }

    fn dup2(fildes: c_int, fildes2: c_int) -> Result<c_int> {
        fdtab::dup2(fildes, fildes2)
    }

    unsafe fn execve(_path: CStr, _argv: *const *mut c_char, _envp: *const *mut c_char) -> Result<()> {
        nosys()
    }

    unsafe fn fexecve(_fildes: c_int, _argv: *const *mut c_char, _envp: *const *mut c_char) -> Result<()> {
        nosys()
    }

    fn exit(status: c_int) -> ! {
        azos_libsys::exit(status)
    }

    unsafe fn exit_thread(_stack_base: *mut (), _stack_size: usize) -> ! {
        // The exiting thread still uses its stack, so the stack and TCB stay allocated.
        azos_libsys::thread_exit(0)
    }

    fn fchdir(fildes: c_int) -> Result<()> {
        fs::fchdir(fildes)
    }

    fn fdatasync(fildes: c_int) -> Result<()> {
        fs::fsync(fildes)
    }

    fn flock(_fd: c_int, _operation: c_int) -> Result<()> {
        nosys()
    }

    fn fstatat(fildes: c_int, path: Option<CStr>, buf: Out<stat>, flags: c_int) -> Result<()> {
        fs::fstatat(fildes, path, buf, flags)
    }

    fn fstatvfs(fildes: c_int, buf: Out<statvfs>) -> Result<()> {
        fs::fstatvfs(fildes, buf)
    }

    fn fcntl(fildes: c_int, cmd: c_int, arg: c_ulonglong) -> Result<c_int> {
        fdtab::fcntl(fildes, cmd, arg)
    }

    unsafe fn fork() -> Result<pid_t> {
        nosys()
    }

    fn fpath(fildes: c_int, out: &mut [u8]) -> Result<usize> {
        fs::fpath(fildes, out)
    }

    fn fsync(fildes: c_int) -> Result<()> {
        fs::fsync(fildes)
    }

    fn ftruncate(fildes: c_int, length: off_t) -> Result<()> {
        fs::ftruncate(fildes, length)
    }

    unsafe fn futex_wait(addr: *mut u32, val: u32, deadline: Option<&timespec>) -> Result<()> {
        unsafe { proc::futex_wait(addr, val, deadline) }
    }

    unsafe fn futex_wake(addr: *mut u32, num: u32) -> Result<u32> {
        unsafe { proc::futex_wake(addr, num) }
    }

    /// The volumes make no links, so `AT_SYMLINK_NOFOLLOW` changes nothing.
    unsafe fn utimensat(dirfd: c_int, path: CStr, times: *const timespec, _flag: c_int) -> Result<()> {
        unsafe { fs::utimensat(dirfd, path, times) }
    }

    fn getcwd(buf: Out<[u8]>) -> Result<()> {
        fs::getcwd(buf)
    }

    fn getdents(fd: c_int, buf: &mut [u8], opaque_offset: u64) -> Result<usize> {
        fs::getdents(fd, buf, opaque_offset)
    }

    fn dir_seek(fd: c_int, opaque_offset: u64) -> Result<()> {
        fs::dir_seek(fd, opaque_offset)
    }

    unsafe fn dent_reclen_offset(this_dent: &[u8], _offset: usize) -> Option<(u16, u64)> {
        fs::dent_reclen_offset(this_dent)
    }

    // Native authority comes from capabilities. POSIX sees a single identity.
    fn getegid() -> gid_t {
        0
    }

    fn geteuid() -> uid_t {
        0
    }

    fn getgid() -> gid_t {
        0
    }

    fn getgroups(_list: Out<[gid_t]>) -> Result<c_int> {
        Ok(0)
    }

    fn getpagesize() -> usize {
        azos_libsys::page_size()
    }

    fn getpgid(pid: pid_t) -> Result<pid_t> {
        // No process groups: every task is its own group.
        Ok(if pid == 0 { Self::getpid() } else { pid })
    }

    fn getpid() -> pid_t {
        use core::sync::atomic::{AtomicI32, Ordering};
        // Asked once: a relibc process never forks.
        static PID: AtomicI32 = AtomicI32::new(0);
        match PID.load(Ordering::Relaxed) {
            0 => azos_libsys::domain::self_label().map_or(-1, |label| {
                let pid = pure::pid_of(label);
                PID.store(pid, Ordering::Relaxed);
                pid
            }),
            pid => pid,
        }
    }

    fn getppid() -> pid_t {
        // The kernel keeps no parent link a task can read.
        0
    }

    fn getpriority(_which: c_int, _who: id_t) -> Result<c_int> {
        nosys()
    }

    fn getrandom(buf: &mut [u8], flags: c_uint) -> Result<usize> {
        use crate::header::sys_random::{GRND_INSECURE, GRND_NONBLOCK, GRND_RANDOM};
        use azos_linux_abi::random as lx;
        const _: () = assert!(GRND_NONBLOCK == lx::GRND_NONBLOCK
            && GRND_RANDOM == lx::GRND_RANDOM && GRND_INSECURE == lx::GRND_INSECURE);

        let fail_closed = option_env!("AZOS_ENTROPY_UNSEEDED_FAIL_CLOSED") != Some("0");
        random::getrandom(buf, flags, fail_closed, rand::fill, rand::fill_any).map_err(Errno)
    }

    fn getresgid(
        rgid: Option<Out<gid_t>>,
        egid: Option<Out<gid_t>>,
        sgid: Option<Out<gid_t>>,
    ) -> Result<()> {
        for o in [rgid, egid, sgid].into_iter().flatten() {
            let mut o = o;
            o.write(0);
        }
        Ok(())
    }

    fn getresuid(
        ruid: Option<Out<uid_t>>,
        euid: Option<Out<uid_t>>,
        suid: Option<Out<uid_t>>,
    ) -> Result<()> {
        for o in [ruid, euid, suid].into_iter().flatten() {
            let mut o = o;
            o.write(0);
        }
        Ok(())
    }

    fn getrlimit(_resource: c_int, _rlim: Out<rlimit>) -> Result<()> {
        nosys()
    }

    unsafe fn setrlimit(_resource: c_int, _rlimit: *const rlimit) -> Result<()> {
        nosys()
    }

    fn getrusage(_who: c_int, _r_usage: Out<rusage>) -> Result<()> {
        nosys()
    }

    fn getsid(pid: pid_t) -> Result<pid_t> {
        Ok(if pid == 0 { Self::getpid() } else { pid })
    }

    fn gettid() -> pid_t {
        Self::getpid()
    }

    fn gettimeofday(tp: Out<timeval>, tzp: Option<Out<timezone>>) -> Result<()> {
        time::gettimeofday(tp, tzp)
    }

    fn getuid() -> uid_t {
        0
    }

    fn linkat(_fd1: c_int, _oldpath: CStr, _fd2: c_int, _newpath: CStr, _flags: c_int) -> Result<()> {
        nosys()
    }

    fn lseek(fildes: c_int, offset: off_t, whence: c_int) -> Result<off_t> {
        fs::lseek(fildes, offset, whence)
    }

    fn mkdirat(fildes: c_int, path: CStr, _mode: mode_t) -> Result<()> {
        fs::mkdirat(fildes, path)
    }

    fn mkfifoat(_dir_fd: c_int, _path: CStr, _mode: mode_t) -> Result<()> {
        nosys()
    }

    fn mknodat(_fildes: c_int, _path: CStr, _mode: mode_t, _dev: dev_t) -> Result<()> {
        nosys()
    }

    unsafe fn mlock(_addr: *const c_void, _len: usize) -> Result<()> {
        // Nothing is ever paged out of a native image.
        Ok(())
    }

    unsafe fn mlockall(_flags: c_int) -> Result<()> {
        Ok(())
    }

    unsafe fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fildes: c_int,
        off: off_t,
    ) -> Result<*mut c_void> {
        unsafe { mem::mmap(addr, len, prot, flags, fildes, off) }
    }

    unsafe fn mremap(
        _addr: *mut c_void,
        _len: usize,
        _new_len: usize,
        _flags: c_int,
        _args: *mut c_void,
    ) -> Result<*mut c_void> {
        nosys()
    }

    unsafe fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> Result<()> {
        unsafe { mem::mprotect(addr, len, prot) }
    }

    unsafe fn msync(_addr: *mut c_void, _len: usize, _flags: c_int) -> Result<()> {
        // Only anonymous memory can be mapped: nothing to write back.
        Ok(())
    }

    unsafe fn munlock(_addr: *const c_void, _len: usize) -> Result<()> {
        Ok(())
    }

    unsafe fn madvise(_addr: *mut c_void, _len: usize, _flags: c_int) -> Result<()> {
        Ok(())
    }

    unsafe fn munlockall() -> Result<()> {
        Ok(())
    }

    unsafe fn munmap(addr: *mut c_void, len: usize) -> Result<()> {
        unsafe { mem::munmap(addr, len) }
    }

    unsafe fn nanosleep(rqtp: *const timespec, rmtp: *mut timespec) -> Result<()> {
        unsafe { time::nanosleep(rqtp, rmtp) }
    }

    fn openat(dirfd: c_int, path: CStr, oflag: c_int, mode: mode_t) -> Result<c_int> {
        fs::openat(dirfd, path, oflag, mode)
    }

    fn pipe2(fildes: Out<[c_int; 2]>, flags: c_int) -> Result<()> {
        fdtab::pipe2(fildes, flags)
    }

    fn posix_fallocate(_fd: c_int, _offset: u64, _length: NonZeroU64) -> Result<()> {
        nosys()
    }

    fn posix_getdents(fildes: c_int, buf: &mut [u8]) -> Result<usize> {
        fs::posix_getdents(fildes, buf)
    }

    unsafe fn rlct_clone(stack: *mut usize, _os_specific: &mut OsSpecific) -> Result<pthread::OsTid> {
        unsafe { proc::rlct_clone(stack) }
    }

    unsafe fn rlct_kill(_os_tid: pthread::OsTid, _signal: usize) -> Result<()> {
        // Cancellation by signal: a native thread is stopped with SYS_STOP.
        nosys()
    }

    fn current_os_tid() -> pthread::OsTid {
        // SAFETY: only the pointer is taken, not a reference that outlives this call.
        proc::os_tid_of(unsafe { crate::ld_so::tcb::Tcb::current() }.map_or(0, |t| core::ptr::from_mut(t) as usize))
    }

    fn read(fildes: c_int, buf: &mut [u8]) -> Result<usize> {
        fs::read(fildes, buf)
    }

    fn pread(fildes: c_int, buf: &mut [u8], offset: off_t) -> Result<usize> {
        fs::pread(fildes, buf, offset)
    }

    unsafe fn readv(fildes: c_int, iov: *const iovec, iovcnt: c_int) -> Result<usize> {
        unsafe { fs::readv(fildes, iov, iovcnt) }
    }

    fn readlinkat(_dirfd: c_int, _pathname: CStr, _out: &mut [u8]) -> Result<usize> {
        // No symbolic links on the native volumes.
        Err(Errno(EINVAL))
    }

    fn renameat2(
        old_dir: c_int,
        old_path: CStr,
        new_dir: c_int,
        new_path: CStr,
        flags: c_uint,
    ) -> Result<()> {
        fs::renameat(old_dir, old_path, new_dir, new_path, flags)
    }

    fn sched_yield() -> Result<()> {
        azos_libsys::yield_now();
        Ok(())
    }

    unsafe fn setgroups(_size: size_t, _list: *const gid_t) -> Result<()> {
        nosys()
    }

    fn setpgid(_pid: pid_t, _pgid: pid_t) -> Result<()> {
        nosys()
    }

    fn setpriority(_which: c_int, _who: id_t, _prio: c_int) -> Result<()> {
        nosys()
    }

    fn setresgid(_rgid: gid_t, _egid: gid_t, _sgid: gid_t) -> Result<()> {
        nosys()
    }

    fn setresuid(_ruid: uid_t, _euid: uid_t, _suid: uid_t) -> Result<()> {
        nosys()
    }

    fn setsid() -> Result<c_int> {
        nosys()
    }

    unsafe fn spawn(
        program: CStr,
        fac: Option<&crate::header::spawn::posix_spawn_file_actions_t>,
        fat: Option<&crate::header::spawn::posix_spawnattr_t>,
        argv: NulTerminated<*mut c_char>,
        envp: Option<NulTerminated<*mut c_char>>,
    ) -> Result<pid_t> {
        unsafe { proc::spawn(program, fac, fat, argv, envp) }
    }

    fn symlinkat(_path1: CStr, _fd: c_int, _path2: CStr) -> Result<()> {
        nosys()
    }

    fn sync() -> Result<()> {
        nosys()
    }

    fn timer_create(_clock_id: clockid_t, _evp: &sigevent) -> Result<timer_t> {
        nosys()
    }

    fn timer_delete(_timerid: timer_t) -> Result<()> {
        nosys()
    }

    fn timer_gettime(_timerid: timer_t) -> Result<itimerspec> {
        nosys()
    }

    fn timer_settime(
        _timerid: timer_t,
        _flags: c_int,
        _value: &itimerspec,
        _ovalue: Option<Out<itimerspec>>,
    ) -> Result<()> {
        nosys()
    }

    fn umask(mask: mode_t) -> mode_t {
        fs::umask(mask)
    }

    fn uname(utsname: Out<utsname>) -> Result<()> {
        fs::uname(utsname)
    }

    fn unlinkat(fd: c_int, path: CStr, flags: c_int) -> Result<()> {
        fs::unlinkat(fd, path, flags)
    }

    fn waitpid(pid: pid_t, stat_loc: Option<Out<c_int>>, options: c_int) -> Result<pid_t> {
        proc::waitpid(pid, stat_loc, options)
    }

    fn write(fildes: c_int, buf: &[u8]) -> Result<usize> {
        fs::write(fildes, buf)
    }

    fn pwrite(fildes: c_int, buf: &[u8], offset: off_t) -> Result<usize> {
        fs::pwrite(fildes, buf, offset)
    }

    unsafe fn writev(fildes: c_int, iov: *const iovec, iovcnt: c_int) -> Result<usize> {
        unsafe { fs::writev(fildes, iov, iovcnt) }
    }

    fn verify() -> bool {
        azos_libsys::abi_matches()
    }
}
