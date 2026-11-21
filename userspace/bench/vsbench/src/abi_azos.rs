// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Azos backend: the same measurements over `libsys`.
//!
//! Deliberately thin. Anything clever here — batching, caching, a fast path
//! that the Linux side does not get — would be measuring this file instead of
//! the kernel.

use super::bench_core::{
    Abi, Ipc, Mem, Net, Proc, Role, Shell, Vdso, NET_PAYLOAD, NET_POLL_BUDGET, SPAWN_NAP_NS,
};
use azos_libsys as sys;

/// A file read and written whole: made when missing, cut to zero.
const REWRITE: sys::OpenFlags = sys::OpenFlags::READ_WRITE.union(sys::OpenFlags::CREATE).union(sys::OpenFlags::TRUNCATE);

pub struct AzosAbi;

impl super::bench_core::Threads for AzosAbi {
    const AGAIN: i64 = sys::Status::Again.to_syscall_ret();
    fn thread_spawn(entry: extern "C" fn() -> !, stack_top: usize, ctid: &'static core::sync::atomic::AtomicU32) -> i64 {
        ctid.store(u32::MAX, core::sync::atomic::Ordering::Release);
        // The native entry is called with `(0, stack, arg)`; a body that takes
        // nothing ignores them (the C ABI passes them in registers).
        let entry: sys::ThreadEntry = unsafe { core::mem::transmute(entry) };
        // The handle is closed at once: the lane joins through `ctid`.
        match sys::thread::create(entry, stack_top, 0, ctid.as_ptr()) {
            Ok(_) => 1,
            Err(e) => -i64::from(e.code()),
        }
    }
    fn thread_exit() -> ! { sys::thread_exit(0) }
    fn futex_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 { sys::futex_wait(w, val, 0) as i64 }
    fn futex_wake(w: &core::sync::atomic::AtomicU32, n: u32) -> i64 { sys::futex_wake(w, n) as i64 }
    fn join_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 { sys::futex_wait(w, val, 0) as i64 }
    fn thread_yield() { core::hint::black_box(sys::yield_now()); }
}

impl super::bench_core::Scale for AzosAbi {
    fn shared_page() -> Result<usize, i64> {
        let cap = sys::shm_create_typed(1, sys::SHM_RW);
        if cap <= 0 { return Err(cap as i64); }
        match sys::shm_map_typed(cap as u32) {
            va if va <= 0 => Err(va as i64),
            va => Ok(va as usize),
        }
    }
    /// The native call on a word of a mapped shm region IS the shared futex
    /// (the kernel keys it by the mapping it resolves).
    fn shared_wake(w: &core::sync::atomic::AtomicU32, n: u32) -> i64 { sys::futex_wake(w, n) as i64 }
    fn shared_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 { sys::futex_wait(w, val, 0) as i64 }
    fn map_cycle() -> i64 {
        let cap = sys::shm_create_typed(1, sys::SHM_RW);
        if cap <= 0 { return if cap == 0 { -1 } else { cap as i64 }; }
        let va = sys::shm_map_typed(cap as u32);
        if va > 0 {
            // SAFETY: the first word of the page just mapped read-write.
            unsafe { core::ptr::write_volatile(va as *mut u32, 1) };
        }
        let rel = sys::shm_release_typed(cap as u32);
        if va <= 0 { return if va == 0 { -1 } else { va as i64 }; }
        if rel < 0 { rel as i64 } else { 0 }
    }
    fn cpu_now() -> Option<u64> { AzosAbi.current_cpu() }
    fn floor_call() { AzosAbi.null_syscall() }
}

impl super::bench_core::Handles for AzosAbi {
    /// Nothing to acquire: the bench endpoint capability is in this task's
    /// table from boot (`spawn_peer` resolves the same one).
    fn handle_setup(&self) -> Result<u64, i64> {
        match sys::cap_lookup(sys::ty::ENDPOINT.raw(), 1) {
            h if h > 0 => Ok(1),
            rc => Err(rc as i64),
        }
    }
    #[inline(always)]
    fn handle_lookup(&self, res: u64) -> i64 {
        sys::cap_lookup(sys::ty::ENDPOINT.raw(), res as u32) as i64
    }
    fn handle_release(&self, _h: u64) {}
}

impl Abi for AzosAbi {
    /// `getpid`: this kernel's cheapest ring crossing, and the one `latbench`
    /// already uses as its floor — so the two benchmarks are quoting the same
    /// baseline and their numbers can be read side by side.
    #[inline(always)]
    fn ctx_switches(&self) -> Option<(u64, u64)> {
        let mut buf = [0u8; sys::TASKINFO_BYTES];
        if sys::taskinfo(&mut buf) != Ok(sys::TASKINFO_BYTES) { return None; }
        // Fields 2 and 3 of the blob: voluntary, preempted. See DOMAIN_TASKINFO.
        let g = |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
        Some((g(2), g(3)))
    }

    /// Slot 4 of the same blob.
    fn current_cpu(&self) -> Option<u64> {
        let mut buf = [0u8; sys::TASKINFO_BYTES];
        if sys::taskinfo(&mut buf) != Ok(sys::TASKINFO_BYTES) { return None; }
        Some(u64::from_le_bytes(buf[32..40].try_into().unwrap()))
    }

    fn null_syscall(&self) {
        let _ = core::hint::black_box(sys::domain::self_id());
    }

    #[inline(always)]
    fn yield_now(&self) {
        core::hint::black_box(sys::yield_now());
    }

    fn write(&self, bytes: &[u8]) {
        sys::print(bytes);
    }

    /// The vDSO hwcap word says which counters the kernel opened to ring 3
    /// (Kconfig PMU_USER) and the probe found live; a bit not set is a read
    /// that would trap.
    fn pmc(&self) -> u8 {
        use super::bench_core::{PMC_CYCLES, PMC_INSTR, PMC_X86_FIXED};
        let h = sys::vdso_hwcap();
        #[cfg(target_arch = "riscv64")]
        let (c, i, f) = (sys::hwcap::HWCAP_RV_PMU_CYCLES, sys::hwcap::HWCAP_RV_PMU_INSTR, 0);
        #[cfg(target_arch = "aarch64")]
        let (c, i, f) = (sys::hwcap::HWCAP_A64_PMU_CYCLES, sys::hwcap::HWCAP_A64_PMU_INSTR, 0);
        #[cfg(target_arch = "x86_64")]
        let (c, i, f) = (sys::hwcap::HWCAP_X86_PMU_CYCLES, sys::hwcap::HWCAP_X86_PMU_INSTR, sys::hwcap::HWCAP_X86_PMU_FIXED);
        #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
        let (c, i, f) = (0u64, 0u64, 0u64);
        (if h & c != 0 { PMC_CYCLES } else { 0 })
            | (if h & i != 0 { PMC_INSTR } else { 0 })
            | (if h & f != 0 { PMC_X86_FIXED } else { 0 })
    }

    /// CPU number and preempted count (slots 4 and 3 of `DOMAIN_TASKINFO`). A
    /// task changes CPU only when it loses the CPU, and a voluntary block that
    /// wakes on another CPU shows as a different CPU number; a preemption that
    /// could have moved it away and back shows in the count. Equal stamps:
    /// one CPU for the whole span (a wake that moved away and back during a
    /// voluntary block is the one case the stamp cannot see).
    fn placement(&self) -> fn() -> Option<u64> {
        fn stamp() -> Option<u64> {
            let mut buf = [0u8; sys::TASKINFO_BYTES];
            if sys::taskinfo(&mut buf) != Ok(sys::TASKINFO_BYTES) { return None; }
            let g = |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
            Some(g(3) << 16 | (g(4) & 0xFFFF))
        }
        stamp
    }

    /// `/fat/VSBLANES.TXT`, which only a filtered run's disk carries.
    fn lanes(&self) -> super::bench_core::Lanes {
        let h = open_root(b"/fat/VSBLANES.TXT\0", sys::OpenFlags::READ);
        if h < 0 { return super::bench_core::Lanes::all(); }
        let mut buf = [0u8; super::bench_core::LANES_MAX];
        let n = sys::posix::file_read_typed(h as u32, &mut buf);
        let _ = sys::close_typed(h as u32);
        if n <= 0 { return super::bench_core::Lanes::all(); }
        super::bench_core::Lanes::from_bytes(&buf[..n as usize])
    }
}

impl Ipc for AzosAbi {
    /// The peer is an **exec'd image**, not a `fork()`ed child, and
    /// `Role::Server` is therefore never returned on this ABI.
    ///
    /// **Why it had to change.** A forked child
    /// cannot be addressed by capability: it inherits no capability table
    /// (`sched::process::sys_fork_impl` touches none) and an endpoint's owner
    /// is fixed when the capability is SEEDED, by image name. Retiring
    /// `SYS_IPC_FAST_CALL` required this lane to stop naming a TID, and
    /// that required the peer to become `VSSRV.ELF`.
    ///
    /// **This changes what the lane measures**, and not only its addressing:
    /// the peer is now a separate address space rather than a COW fork of
    /// this one. The figure is not comparable with the published 2,806 for
    /// that reason as well.
    ///
    /// The returned `u64` is a capability HANDLE, not a TID. `round_trip`
    /// below is the only reader and passes it to `SYS_IPC_CALL`.
    fn spawn_peer(&self) -> Option<Role> {
        let path = sys::cstr!(b"/fat/VSSRV.ELF");
        let launch = sys::domain::launch_for(path).ok()?;
        if sys::spawn_ex(launch, path, None) <= 0 {
            return None;
        }
        // Pool index 1 is `endpoint.bench`; 0 is `endpoint.demo`. Ring 3 has
        // no by-name endpoint lookup, so this depends on the order of the
        // topology rows (the boot creates their endpoints in it before any
        // spawn) — which `tests/host/topology-tests` asserts, so a
        // reordering fails a test instead of pointing this benchmark at the
        // wrong service.
        match sys::cap_lookup(sys::ty::ENDPOINT.raw(), 1) {
            h if h > 0 => Some(Role::Client(h as u64)),
            _ => None,
        }
    }

    /// One `SYS_IPC_CALL`: request, block, and collect the reply in a
    /// single ring crossing. That this is *one* syscall where the Linux side
    /// needs two is the thing being measured.
    ///
    /// `peer` is a `Cap<Endpoint>` handle, not a TID — see `spawn_peer`. The
    /// kernel resolves it through this task's own capability table, so a
    /// caller holding no endpoint capability can reach nothing, which is the
    /// property 108 never had and the reason this lane moved.
    #[inline(always)]
    fn round_trip(&self, peer: u64, val: u64) -> Result<u64, i64> {
        // SAFETY: `peer` is the non-zero handle `spawn_peer` looked up.
        let ep = unsafe { sys::CapRef::<sys::targets::Endpoint>::from_raw_unchecked(peer as u32) };
        // The error is not decoded here: a failed round trip is retried and
        // never timed, and a decode would cost the timed path its frame.
        match sys::ipc::call(ep, [val, 0, 0, 0]) {
            Ok(r) => Ok(r[0]),
            Err(_) => Err(-1),
        }
    }

    /// The server half, written the way a real server is: `SYS_IPC_REPLY_ACCEPT`
    /// answers one request and takes the next in a single ring crossing, so a
    /// round trip is TWO traps (the client's call, the server's reply-and-accept)
    /// rather than three. That is seL4's `Call` + `ReplyRecv` pair, which is the
    /// figure its published IPC numbers describe; a server that replies and then
    /// accepts as two calls pays a whole extra trap per exchange for nothing.
    ///
    /// **This changed what `ipc-roundtrip` measures.** The server
    /// used to reply and accept separately (3,706 instructions per round trip at
    /// one hart, 4,021 before the TID lookup change). Recorded because
    /// a lane that quietly measures a different protocol is how a "win" is born.
    /// **Unreachable on this ABI.** Since the peer became
    /// an exec'd image (`VSSRV.ELF`), so `spawn_peer` never answers
    /// `Role::Server` and nothing calls this.
    ///
    /// It exits rather than serving, and that is the point: carrying the loop
    /// here would put `SYS_IPC_ACCEPT`, `_REPLY` and `_REPLY_ACCEPT` in
    /// `VSBENCH.ELF`'s seccomp profile — authority the client does not need,
    /// which `tests/host/seccomp-tests` correctly refuses to let a row grant.
    fn serve(&self, _bound: u64) -> ! {
        sys::println(b"[vsbench] BUG: serve() reached; the peer is VSSRV.ELF");
        sys::exit(2);
        #[allow(unreachable_code)]
        loop {}
    }
}

impl Mem for AzosAbi {
    /// Anonymous memory placed by the kernel, read-write (the Linux side's
    /// `PROT_READ | PROT_WRITE`).
    fn map(&self, len: u64) -> Result<u64, i64> {
        sys::mem::map_anon(len as usize, sys::Prot::READ_WRITE).map(|p| p.as_ptr() as u64).map_err(|e| e.word() as i64)
    }

    fn unmap(&self, base: u64, len: u64) -> Result<(), i64> {
        let at = core::ptr::NonNull::new(base as usize as *mut u8).ok_or(sys::call_error::MemError::Invalid.word() as i64)?;
        sys::mem::unmap_anon(at, len as usize).map_err(|e| e.word() as i64)
    }
}

impl Proc for AzosAbi {
    fn time_protect_self(&self, _on: bool) -> Result<(), i64> {
        Ok(())
    }

    fn brk_grow(&self, delta: u64) -> Result<u64, i64> {
        // AzOS has no program break: the heap grows by mapping a page.
        self.map(delta)
    }

    fn spawn_peer_raw(&self) -> Option<bool> {
        fork_gate();
        match sys::foreign_fork() {
            0 => Some(true),
            tid if tid > 0 => Some(false),
            _ => None,
        }
    }

    fn exit_child(&self) -> ! { sys::exit(0) }

    fn fork_exit(&self) -> Result<(), i64> {
        // The full cycle, the child's exit inside the caller's window: see
        // `Proc::fork_exit`.
        self.fork_exit_wait()
    }

    fn fork_exit_wait(&self) -> Result<(), i64> {
        fork_gate();
        let child = match sys::foreign_fork() {
            0 => sys::exit(0),
            tid if tid > 0 => tid,
            e => return Err(e as i64),
        };
        // A forked child has no handle (no spawn minted one), so it is reaped by
        // the wait for any child, which answers its id. This task has this one
        // child at a time, so that is the Linux side's `wait4(pid, ..)`: another
        // id would be a notice left by an earlier lane, and is reported.
        //
        // `Pending` (`TimedOut`) means "no child has finished yet"; `NotHeld` means there
        // is no child to wait for, and no amount of polling changes that — so
        // an unexpected `NotHeld` is reported rather than spun on.
        for _ in 0..POLL_BOUND {
            match sys::domain::reap_any(0) {
                Ok((t, _)) if t.raw() == child as u32 => return Ok(()),
                Ok(_) => return Err(LANE_OTHER_CHILD),
                // Notices are kept until reaped, so this is a real loss and
                // not a slow child.
                Err(sys::call_error::WaitError::NotHeld) => return Err(-2003),
                Err(_) => {}
            }
            self.yield_now();
        }
        Err(-2002)
    }
}

/// The fork lane reaped a child that is not the one it forked: a notice an
/// earlier lane left.
const LANE_OTHER_CHILD: i64 = -2004;
/// The spawn lane's spawn gave no Domain handle to wait on.
const LANE_NO_HANDLE: i64 = -2006;

/// The image the `spawn+wait` lane starts, NUL-terminated for
/// `SYS_SPAWN_EX`: the shell's multicall tool, which the volume carries for
/// this lane (`$AZOS_OUT/build/disk-vsbench.img`). `VSBENCH.ELF` runs under the
/// `autorun` row, which grants `Cap<Launch>` on it in QEMU builds only
/// (`azos_topology`, feature `ipc-endpoint-canary`).
const SPAWN_IMAGE: &[u8] = b"/fat/TOOLBOX.ELF\0";
/// argv: the applet that exits 0 at once.
const SPAWN_ARGV: &[u8] = b"true\0";

/// The lane's launch grant on [`SPAWN_IMAGE`], looked up once and held, as a
/// native spawner holds its grants: the lookup is not what the lane measures.
static SPAWN_LAUNCH: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn spawn_launch() -> Result<sys::CapRef<'static, sys::targets::Launch>, i64> {
    if let Some(l) = sys::CapRef::from_raw(SPAWN_LAUNCH.load(core::sync::atomic::Ordering::Relaxed)) {
        return Ok(l);
    }
    let l = sys::domain::launch_for(SPAWN_IMAGE).map_err(|e| -i64::from(e.code()))?;
    SPAWN_LAUNCH.store(l.raw(), core::sync::atomic::Ordering::Relaxed);
    Ok(l)
}

/// The trap entry this program registers to be allowed to fork. The copy of
/// an address space is the foreign-ABI family's (`SYS_FOREIGN_FORK`): only a
/// thread that registered an entry may ask, and a native program creates a
/// process with `SYS_SPAWN_EX`. The lanes below that need a peer which is a
/// COPY of this process (it shares the pipes and statics it set up before
/// the fork, the same code on both kernels) register one; it is never
/// entered, as this program resumes into no foreign program.
extern "C" fn fork_gate_entry() -> ! {
    sys::exit(1)
}

/// Register [`fork_gate_entry`] once.
/// A typed pipe transfer as the lane's word: the count, or the negative status.
fn io_word(r: Result<usize, sys::call_error::IoError>) -> isize {
    r.map_or_else(|e| e.word(), |n| n as isize)
}

/// `sys::fs::open_root` as the lane's word: the handle, or the negative status.
fn open_root(path: &[u8], flags: sys::OpenFlags) -> isize {
    sys::fs::open_root(path, flags).map_or_else(|e| e.word(), |f| f.into_raw() as isize)
}

fn fork_gate() {
    static DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !DONE.swap(true, core::sync::atomic::Ordering::Relaxed) {
        let _ = sys::foreign_entry(fork_gate_entry as *const () as usize as u64);
    }
}

impl Shell for AzosAbi {
    fn spawn_wait(&self) -> Result<(), i64> {
        let mut req = sys::SpawnReq {
            version: sys::SPAWN_REQ_VERSION,
            argv_ptr: SPAWN_ARGV.as_ptr() as u64,
            argv_bytes: SPAWN_ARGV.len() as u32,
            argc: 1,
            ..sys::SpawnReq::default()
        };
        // The native idiom: the spawn mints the child's `Cap<Domain>`, the
        // wait takes it, and the handle is closed after (the Linux side's pid
        // is freed by its `waitpid`).
        let child = match sys::domain::spawn(spawn_launch()?, SPAWN_IMAGE, Some(&mut req)) {
            Ok(c) => c,
            Err(e) => return Err(-i64::from(e.code())),
        };
        let Some(task) = child.task.as_ref() else { return Err(LANE_NO_HANDLE) };
        // Targeted, polled, and a SLEEP between looks (`SPAWN_NAP_NS`): the
        // child runs below this task's priority.
        for _ in 0..POLL_BOUND {
            let r = sys::domain::wait(task.as_ref(), 0);
            if let Ok(status) = r {
                return if status.is_success() { Ok(()) } else { Err(-2005) };
            }
            if r == Err(sys::call_error::WaitError::NotHeld) {
                return Err(-2003);
            }
            let _ = sys::time::sleep_until(sys::vdso_now_ns() + SPAWN_NAP_NS);
        }
        Err(-2002)
    }

    fn pipe_open(&self) -> Result<(u64, u64), i64> {
        // A byte ring in a shared region (`azos_libsys::pipe`): the ends are
        // tokens, read and written with no kernel entry.
        match sys::pipe::create() {
            Ok(ends) => Ok((ends[0] as u64, ends[1] as u64)),
            Err(e) => Err(e.word() as i64),
        }
    }

    fn pipe_rw(&self, r: u64, w: u64, buf: &mut [u8]) -> Result<(), i64> {
        let n = io_word(sys::pipe::write(w as u32, buf));
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        let m = io_word(sys::pipe::read(r as u32, buf));
        if m != buf.len() as isize {
            return Err(m as i64);
        }
        Ok(())
    }

    fn pipe_close(&self, r: u64, w: u64) {
        let _ = sys::pipe::close(r as u32);
        let _ = sys::pipe::close(w as u32);
    }

    fn fd_read(&self, fd: u64, buf: &mut [u8]) -> isize { io_word(sys::pipe::read(fd as u32, buf)) }

    fn fd_write(&self, fd: u64, buf: &[u8]) -> isize { io_word(sys::pipe::write(fd as u32, buf)) }

    fn fd_close(&self, fd: u64) { let _ = sys::pipe::close(fd as u32); }

    fn file_open_read_close(&self, buf: &mut [u8]) -> Result<(), i64> {
        let h = open_root(b"/fat/VSBENCH.ELF\0", sys::OpenFlags::READ);
        if h < 0 {
            return Err(h as i64);
        }
        let n = sys::posix::file_read_typed(h as u32, buf);
        let _ = sys::close_typed(h as u32);
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        Ok(())
    }

    /// No native `dup`: a handle is not a number with aliases (the C
    /// library's `dup` is a copy in its own descriptor table).
    fn file_dup_close(&self, _fd: u64) -> Option<Result<(), i64>> {
        None
    }

    /// `VSBENCH.ELF` opened read-only.
    fn file_hold(&self) -> Result<u64, i64> {
        let h = open_root(b"/fat/VSBENCH.ELF ", sys::OpenFlags::READ);
        if h < 0 {
            return Err(h as i64);
        }
        Ok(h as u64)
    }

    fn file_release(&self, fd: u64) {
        let _ = sys::close_typed(fd as u32);
    }

    fn tmp_setup(&self) -> Result<(), i64> {
        // The tree grant on `/tmp` admits the create.
        let h = open_root(TMP_PATH, sys::OpenFlags::READ_WRITE | sys::OpenFlags::CREATE);
        if h < 0 {
            return Err(h as i64);
        }
        let n = sys::posix::file_write_typed(h as u32, &[0x5Au8; 64]);
        let _ = sys::close_typed(h as u32);
        if n != 64 {
            return Err(n as i64);
        }
        Ok(())
    }

    fn disk_setup(&self) -> Result<(), i64> { Ok(()) }

    fn disk_write_close(&self, data: &[u8], fsync: bool) -> Result<(), i64> {
        let h = open_root(DISK_PATH, REWRITE);
        if h < 0 {
            return Err(h as i64);
        }
        let n = sys::posix::file_write_typed(h as u32, data);
        let s = if fsync { sys::posix::fsync_typed(h as u32) } else { 0 };
        let c = sys::close_typed(h as u32);
        if n != data.len() as isize { return Err(n as i64); }
        if s != 0 { return Err(s as i64); }
        if c != 0 { return Err(c as i64); }
        Ok(())
    }

    fn tmp_open_read_close(&self, buf: &mut [u8]) -> Result<(), i64> {
        let h = open_root(TMP_PATH, sys::OpenFlags::READ);
        if h < 0 {
            return Err(h as i64);
        }
        let n = sys::posix::file_read_typed(h as u32, buf);
        let _ = sys::close_typed(h as u32);
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        Ok(())
    }
}

/// `tmp-ord`'s file: tmpfs, under the autorun row's `/tmp` tree grant.
const TMP_PATH: &[u8] = b"/tmp/VSB.TMP\0";
/// `uaccess-read-*`'s file: tmpfs, under the same grant.
const UA_PATH: &[u8] = b"/tmp/VSBUA.TMP\0";
/// Bytes per native `read`/`write` call: the ABI's clamp.
const UA_CALL_MAX: usize = 4096;

impl super::bench_core::Uaccess for AzosAbi {
    const UA_AGAIN: i64 = sys::Status::Again.to_syscall_ret();
    const UA_NOT_FOUND: i64 = sys::Status::NotFound.to_syscall_ret();
    fn ua_get(&self, w: &core::sync::atomic::AtomicU32, wrong: u32) -> i64 {
        sys::futex_wait(w, wrong, 0) as i64
    }

    /// `NODE_STATAT` beneath the root directory, straight: `sys::posix::stat_at`
    /// first scans the name for its NUL in ring 3, which the Linux side
    /// (`newfstatat(AT_FDCWD, ..)`) does not do. The kernel copies the whole
    /// name before it resolves it.
    fn ua_cstr(&self, path: &[u8]) -> i64 {
        let mut st = [0u8; 64];
        let root = match sys::fs::root() {
            Ok(d) => d.raw(),
            Err(e) => return e.word() as i64,
        };
        let name = sys::below_root(path);
        sys::invoke(root, sys::invoke_abi::NODE_STATAT, [name.as_ptr() as u64, st.as_mut_ptr() as u64, 0, 0]).0 as i64
    }

    fn ua_file_setup(&self) -> Result<(), i64> {
        let h = open_root(UA_PATH, REWRITE);
        if h < 0 {
            return Err(h as i64);
        }
        let chunk = [0x5Au8; UA_CALL_MAX];
        let mut done = 0;
        while done < super::bench_core::UA_FILE_BYTES {
            let n = sys::posix::file_write_typed(h as u32, &chunk);
            if n != UA_CALL_MAX as isize {
                let _ = sys::close_typed(h as u32);
                return Err(n as i64);
            }
            done += UA_CALL_MAX;
        }
        let _ = sys::close_typed(h as u32);
        Ok(())
    }

    fn ua_read(&self, buf: &mut [u8]) -> Result<(), i64> {
        let h = open_root(UA_PATH, sys::OpenFlags::READ);
        if h < 0 {
            return Err(h as i64);
        }
        let mut done = 0;
        while done < buf.len() {
            let n = sys::posix::file_read_typed(h as u32, &mut buf[done..]);
            if n <= 0 {
                let _ = sys::close_typed(h as u32);
                return Err(if n < 0 { n as i64 } else { -(sys::Status::Io as i64) });
            }
            done += n as usize;
        }
        let _ = sys::close_typed(h as u32);
        Ok(())
    }
}
/// `file-write`: a FAT32 file on the boot disk.
const DISK_PATH: &[u8] = b"/fat/VSBW.DAT\0";

/// Poll attempts before `fork_exit_wait` gives up.
///
/// Sized to be unreachable in a working system and small enough that a broken
/// one fails in seconds instead of hanging the gate.
const POLL_BOUND: u32 = 100_000;

impl Vdso for AzosAbi {
    /// The page is mapped into every process, and `vdso_uptime_ticks` returns
    /// 0 if the magic does not match. A 0 here would mean "no vDSO", not "the
    /// clock reads zero": the counter is monotonic and has already advanced by
    /// the time this runs.
    fn vdso_ready(&self) -> bool {
        sys::vdso_uptime_ticks() != 0
    }

    #[inline(always)]
    fn clock_vdso(&self) -> u64 {
        // **Exact nanoseconds**, not the page's cooked value.
        //
        // This used to be `vdso_uptime_ms()`, which is cheap (28 ns) and hands
        // back a number with **10 ms granularity**: refreshed by the ISR at
        // 100 Hz. Comparing that with Linux's `__vdso_clock_gettime`, which
        // gives exact nanoseconds, was comparing two different products under
        // the same label.
        //
        // It now does what Linux does: read `rdtime` and convert with the
        // frequency the page publishes. Same product, so the price can finally
        // be compared.
        sys::vdso_now_ns()
    }

    #[inline(always)]
    fn clock_syscall(&self) -> u64 {
        // `DOMAIN_UPTIME`: the SAME quantity the page serves, via the trap.
        // Them being the same quantity is what makes the ratio mean anything:
        // if one gave ticks and the other milliseconds, the difference would
        // include the conversion arithmetic and not just the mechanism.
        sys::uptime_ecall() as u64
    }

    /// This kernel does not publish CPU identity in the vDSO page.
    ///
    /// Reported as absent rather than improvising an equivalent: the Linux
    /// vDSO serves `getcpu`, and our not doing so is precisely the kind of
    /// difference this lane exists to show.
    fn cpu_vdso(&self) -> Option<u64> { None }
    fn cpu_syscall(&self) -> Option<u64> { None }
}

/// The process's local socket, set by `net_setup`. An `UnsafeCell` rather than
/// `static mut` to avoid the `static_mut_refs` lint — this tree treats warnings
/// as failures.
struct NetSlot(core::cell::UnsafeCell<(isize, bool)>);
unsafe impl Sync for NetSlot {}
static NET: NetSlot = NetSlot(core::cell::UnsafeCell::new((-1isize, false)));
/// The egress lane's socket (`egress_setup`).
static EGRESS: NetSlot = NetSlot(core::cell::UnsafeCell::new((-1isize, false)));
/// The TCP bulk lanes' stream (`tcp_open`).
static TCP: NetSlot = NetSlot(core::cell::UnsafeCell::new((-1isize, false)));
/// How many sends the current TCP bulk stream had refused (see `tcp_send`).
static TCP_REFUSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

impl Net for AzosAbi {
    fn net_ready(&self) -> bool {
        // With no IP assigned there is no local delivery: the loopback in
        // `ip::send` is conditioned on `dst == our_ip` and with `0.0.0.0` it is
        // deliberately off.
        sys::net_getip() > 0
    }

    fn net_setup(&self, local_port: u16, peer_port: u16) -> Result<(), i64> {
        let raw = sys::net_getip();
        if raw <= 0 { return Err(-1); }
        let ip = (raw as u32).to_be_bytes();

        let fd = sys::socket_typed(sys::SocketKind::UDP4, None);
        if fd < 0 { return Err(-2000 + fd as i64); }
        let rb = sys::bind_typed(fd as u32, &sys::SockAddr::v4(ip, local_port));
        if rb != 0 { return Err(-3000 + rb as i64); }
        let rc = sys::connect_typed(fd as u32, &sys::SockAddr::v4(ip, peer_port), sys::NO_DEADLINE);
        if rc != 0 { return Err(-4000 + rc as i64); }
        unsafe { *NET.0.get() = (fd, true) };
        Ok(())
    }

    #[inline(always)]
    fn net_round_trip(&self) -> Option<usize> {
        let (fd, ok) = unsafe { *NET.0.get() };
        if !ok { return None; }
        let out = [0xA5u8; NET_PAYLOAD];
        if sys::send_typed(fd as u32, &out) != NET_PAYLOAD as isize { return None; }

        // Poll with yield: this kernel's `recv` does not block. The Linux side
        // does the same with `MSG_DONTWAIT` so the comparison is of one
        // algorithm and not "blocking versus polling".
        let mut buf = [0u8; NET_PAYLOAD];
        for _ in 0..NET_POLL_BUDGET {
            let n = sys::recv_typed(fd as u32, &mut buf);
            if n > 0 { return Some(n as usize); }
            sys::yield_now();
        }
        None
    }

    fn net_stop_echo(&self) {
        let (fd, ok) = unsafe { *NET.0.get() };
        if !ok { return; }
        let _ = sys::send_typed(fd as u32, &[super::bench_core::NET_STOP; NET_PAYLOAD]);
    }

    fn egress_setup(&self) -> Result<(), i64> {
        if sys::net_getip() <= 0 { return Err(-1); }
        let fd = sys::socket_typed(sys::SocketKind::UDP4, None);
        if fd < 0 { return Err(-2000 + fd as i64); }
        let rc = sys::connect_typed(fd as u32, &sys::SockAddr::v4([255, 255, 255, 255], 9), sys::NO_DEADLINE);
        if rc != 0 { return Err(-4000 + rc as i64); }
        unsafe { *EGRESS.0.get() = (fd, true) };
        Ok(())
    }

    #[inline(always)]
    fn egress_send(&self) -> bool {
        let (fd, ok) = unsafe { *EGRESS.0.get() };
        if !ok { return false; }
        let out = [0x5Au8; NET_PAYLOAD];
        sys::send_typed(fd as u32, &out) == NET_PAYLOAD as isize
    }

    /// `/fat/VSBTCP.TXT`: the port, in decimal. Only the TCP pass's disk
    /// carries it.
    fn tcp_peer_port(&self) -> Option<u16> {
        let h = open_root(b"/fat/VSBTCP.TXT\0", sys::OpenFlags::READ);
        if h < 0 { return None; }
        let mut buf = [0u8; 8];
        let n = sys::posix::file_read_typed(h as u32, &mut buf);
        let _ = sys::close_typed(h as u32);
        if n <= 0 { return None; }
        super::bench_core::parse_port(&buf[..n as usize])
    }

    /// The source port is the kernel's: `connect` asks for local port 0 and
    /// the TCP layer picks a free ephemeral one, so back-to-back streams
    /// never share a 4-tuple.
    fn tcp_open(&self, port: u16) -> Result<(), i64> {
        use core::sync::atomic::Ordering::Relaxed;
        let fd = sys::socket_typed(sys::SocketKind::TCP4, None);
        if fd < 0 { return Err(-2000 + fd as i64); }
        TCP_REFUSED.store(0, Relaxed);
        // Blocks until the handshake completes (or fails).
        let rc = sys::connect_typed(fd as u32, &sys::SockAddr::v4(super::bench_core::TCP_HOST_IP, port), sys::NO_DEADLINE);
        if rc != 0 {
            let _ = sys::close_typed(fd as u32);
            return Err(-4000 + rc as i64);
        }
        unsafe { *TCP.0.get() = (fd, true) };
        Ok(())
    }

    /// 0 when the send window or buffer is full; this kernel copies at most
    /// 1460 bytes per call.
    ///
    /// **-1 is answered as 0 and counted.** `tcp::send_data` answers -1 both
    /// for a connection that cannot send and for a segment that did not leave
    /// (`send_segment_with_window` failed, e.g. the NIC's TX ring full: it
    /// takes the bytes back, so nothing of the call is in the stream and the
    /// connection is intact). The lane cannot tell them apart from the
    /// return value, so it does not try: a dead connection is caught by the
    /// lane's next `recv`, which answers -1 for it, and a stream that stops
    /// moving fails on `TCP_STALL_NS`. The count is printed with the lane
    /// (`sends refused`); 0 in every run so far.
    #[inline(always)]
    fn tcp_send(&self, buf: &[u8]) -> isize {
        let (fd, ok) = unsafe { *TCP.0.get() };
        if !ok { return -1; }
        let r = sys::send_typed(fd as u32, buf);
        if r == -1 {
            TCP_REFUSED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return 0;
        }
        r
    }

    fn tcp_send_refused(&self) -> u64 {
        TCP_REFUSED.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Runs the stack's receive path (`net_poll`) first, then reads at most
    /// 4096 bytes; -1 once the peer has closed and nothing is left.
    #[inline(always)]
    fn tcp_recv(&self, buf: &mut [u8]) -> isize {
        let (fd, ok) = unsafe { *TCP.0.get() };
        if !ok { return -1; }
        sys::recv_typed(fd as u32, buf)
    }

    fn tcp_close(&self) {
        let (fd, ok) = unsafe { *TCP.0.get() };
        if !ok { return; }
        let _ = sys::close_typed(fd as u32);
        unsafe { *TCP.0.get() = (-1, false) };
    }

    fn net_echo(&self, n: u64) {
        let (fd, ok) = unsafe { *NET.0.get() };
        if !ok { return; }
        let mut buf = [0u8; NET_PAYLOAD];
        let mut served = 0u64;
        while served < n {
            let got = sys::recv_typed(fd as u32, &mut buf);
            if got > 0 && buf[0] == super::bench_core::NET_STOP { return; }
            if got > 0 {
                let _ = sys::send_typed(fd as u32, &buf[..got as usize]);
                served += 1;
            } else {
                sys::yield_now();
            }
        }
    }
}
