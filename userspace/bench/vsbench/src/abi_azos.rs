// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Azos backend: the same measurements over `libsys`.
//! Anything the Linux side does not get, batching or a private fast path, would measure this file instead of the kernel.

use super::bench_core::{
    Abi, Ipc, Mem, Net, Proc, Role, Shell, Vdso, Random, NET_PAYLOAD, NET_POLL_BUDGET, SPAWN_NAP_NS,
};
use azos_libsys as sys;

/// A file read and written whole: made when missing, cut to zero.
const REWRITE: sys::OpenFlags = sys::OpenFlags::READ_WRITE.union(sys::OpenFlags::CREATE).union(sys::OpenFlags::TRUNCATE);

pub struct AzosAbi;

impl super::bench_core::Threads for AzosAbi {
    const AGAIN: i64 = sys::Status::Again.to_syscall_ret();
    fn thread_spawn(entry: extern "C" fn() -> !, stack_top: usize, ctid: &'static core::sync::atomic::AtomicU32) -> i64 {
        ctid.store(u32::MAX, core::sync::atomic::Ordering::Release);
        // SAFETY: the native entry is called with `(0, stack, arg)`, in registers: a body that takes nothing ignores them. The lane
        // gives the thread a stack of its own until it joins through `ctid`, a static.
        let made = unsafe {
            let entry: sys::ThreadEntry = core::mem::transmute(entry);
            sys::thread::create_with_tls(entry, stack_top, 0, ctid.as_ptr(), 0)
        };
        // The handle is dropped at once.
        match made {
            Ok(_) => 1,
            Err(e) => -i64::from(e.code()),
        }
    }
    fn thread_exit() -> ! { sys::thread_exit(0) }
    fn futex_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 { sys::call_error::word_of(sys::futex::wait(w, val, sys::WAIT_FOREVER)) as i64 }
    fn futex_wake(w: &core::sync::atomic::AtomicU32, n: u32) -> i64 { sys::call_error::word_of(sys::futex::wake(w, n)) as i64 }
    fn join_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 { sys::call_error::word_of(sys::futex::wait(w, val, sys::WAIT_FOREVER)) as i64 }
    fn thread_yield() { core::hint::black_box(sys::yield_now()); }
}

impl super::bench_core::Sched for AzosAbi {
    fn now_ns() -> u64 { sys::vdso_now_ns() }
    fn sleep_until_ns(deadline_ns: u64) { let _ = sys::time::sleep_until(deadline_ns); }
    /// Needs the row's `time` endpoint with `WRITE`: the warrant `SYS_SCHEDCTL` checks.
    fn declare_rt(prio: u32) -> Result<(), i64> {
        let ep = sys::caps::lookup_endpoint(b"time", sys::CapPerms::WRITE, sys::CapPerms::NONE)
            .map_err(|e| e.word() as i64)?;
        sys::sched::schedule(sys::sched::Class::RealTime { prio, runtime_ns: 900_000_000, period_ns: 1_000_000_000, warrant: ep.as_ref() })
            .map_err(|e| e.word() as i64)
    }
    fn fd_read(fd: u64, buf: &mut [u8]) -> isize { Shell::fd_read(&AzosAbi, fd, buf) }
    fn fd_write(fd: u64, buf: &[u8]) -> isize { Shell::fd_write(&AzosAbi, fd, buf) }
    fn fd_close(fd: u64) { Shell::fd_close(&AzosAbi, fd) }
}

/// The end `pipe_open` handed the bench as a word.
#[inline(always)]
fn pipe_end(w: u64) -> sys::pipe::PipeEnd {
    sys::pipe::PipeEnd::from_word(w as usize).expect("a word pipe_open made")
}

impl super::bench_core::Scale for AzosAbi {
    fn shared_page() -> Result<usize, i64> {
        let cap = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
        if cap <= 0 { return Err(cap as i64); }
        match sys::call_error::word_of(sys::mem::map(cap as azos_libsys::HandleWord)) {
            va if va <= 0 => Err(va as i64),
            va => Ok(va as usize),
        }
    }
    /// The native call on a word of a mapped shm region is the shared futex. The kernel keys it by the mapping it resolves.
    fn shared_wake(w: &core::sync::atomic::AtomicU32, n: u32) -> i64 { sys::call_error::word_of(sys::futex::wake(w, n)) as i64 }
    fn shared_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 { sys::call_error::word_of(sys::futex::wait(w, val, sys::WAIT_FOREVER)) as i64 }
    fn map_cycle() -> i64 {
        let cap = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
        if cap <= 0 { return if cap == 0 { -1 } else { cap as i64 }; }
        let va = sys::call_error::word_of(sys::mem::map(cap as azos_libsys::HandleWord));
        if va > 0 {
            // SAFETY: the first word of the page just mapped read-write.
            unsafe { core::sync::atomic::AtomicU32::from_ptr(va as *mut u32) }.store(1, core::sync::atomic::Ordering::Relaxed);
        }
        let rel = sys::Cap::from_raw(cap as azos_libsys::HandleWord).map_or(-1, |c| sys::call_error::word_of(sys::mem::release(c)));
        if va <= 0 { return if va == 0 { -1 } else { va as i64 }; }
        if rel < 0 { rel as i64 } else { 0 }
    }
    fn cpu_now() -> Option<u64> { AzosAbi.current_cpu() }
    fn floor_call() { AzosAbi.null_syscall() }
}

impl super::bench_core::Handles for AzosAbi {
    /// Nothing to acquire. The bench endpoint capability is in this task's table from boot. `spawn_peer` resolves the same one.
    fn handle_setup(&self) -> Result<u64, i64> {
        sys::caps::find::<sys::targets::Endpoint>(1).map(|_| 1).map_err(|e| e.word() as i64)
    }
    #[inline(always)]
    fn handle_lookup(&self, res: u64) -> i64 {
        sys::call_error::word_of(sys::caps::find::<sys::targets::Endpoint>(res as u32)) as i64
    }
    fn handle_release(&self, _h: u64) {}
}

impl Abi for AzosAbi {
    #[inline(always)]
    fn ctx_switches(&self) -> Option<(u64, u64)> {
        let mut buf = [0u8; sys::TASKINFO_BYTES];
        if sys::taskinfo(&mut buf) != Ok(sys::TASKINFO_BYTES) { return None; }
        // Fields 2 and 3 of the blob: voluntary, preempted.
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
        let _ = core::hint::black_box(azos_lx_sys::null_call());
    }

    #[inline(always)]
    fn yield_now(&self) {
        core::hint::black_box(sys::yield_now());
    }

    fn write(&self, bytes: &[u8]) {
        sys::print(bytes);
    }

    /// vDSO hwcap bits the kernel opened to ring 3 (Kconfig `PMU_USER`) and the probe found live. A clear bit is a read that would trap.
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

    /// CPU number and preempted count, slots 4 and 3 of `DOMAIN_TASKINFO`. A task changes CPU only when it loses the CPU. A voluntary wake that leaves and returns is the case this stamp cannot see.
    fn placement(&self) -> fn() -> Option<u64> {
        fn stamp() -> Option<u64> {
            let mut buf = [0u8; sys::TASKINFO_BYTES];
            if sys::taskinfo(&mut buf) != Ok(sys::TASKINFO_BYTES) { return None; }
            let g = |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
            Some(g(3) << 16 | (g(4) & 0xFFFF))
        }
        stamp
    }

    /// The vDSO page's timer-interrupt count, every hart's entries; 0 is a page with bad magic.
    fn timer_irqs(&self) -> Option<u64> {
        Some(sys::vdso_uptime_ticks()).filter(|&t| t != 0)
    }

    /// `/fat/VSBLANES.TXT`, which only a filtered run's disk carries.
    fn lanes(&self) -> super::bench_core::Lanes {
        let h = open_root(b"/fat/VSBLANES.TXT\0", sys::OpenFlags::READ);
        if h < 0 { return super::bench_core::Lanes::all(); }
        let mut buf = [0u8; super::bench_core::LANES_MAX];
        let n = read_at_word(h, 0, &mut buf);
        let _ = sys::caps::close(h as azos_libsys::HandleWord);
        if n <= 0 { return super::bench_core::Lanes::all(); }
        super::bench_core::Lanes::from_bytes(&buf[..n as usize])
    }
}

impl Ipc for AzosAbi {
    /// The peer is exec'd `VSSRV.ELF`, so `Role::Server` is never returned. The `u64` is a capability handle, not a TID.
    /// A forked child inherits no capability table, and an endpoint's owner is fixed at seed time by image name. The peer is a separate address space, so the figure is not the published 2,806.
    fn spawn_peer(&self) -> Option<Role> {
        let path = sys::cstr!(b"/fat/VSSRV.ELF");
        let launch = sys::domain::launch_for(path).ok()?;
        sys::domain::spawn_unheld(launch, path, None).ok()?;
        // Pool index 1 is `endpoint.bench`. 0 is `endpoint.demo`. Ring 3 has no by-name lookup, so this is the topology row order. A reorder fails the topology test instead of aiming this bench at the wrong service.
        sys::caps::find::<sys::targets::Endpoint>(1).ok().map(|h| Role::Client(h.raw() as u64))
    }

    /// One `SYS_IPC_CALL`: request, block, and the reply. The Linux side needs two syscalls. That difference is what this measures.
    /// `peer` is a `Cap<Endpoint>` handle, resolved through this task's own capability table. No endpoint capability reaches nothing.
    #[inline(always)]
    fn round_trip(&self, peer: u64, val: u64) -> Result<u64, i64> {
        // SAFETY: `peer` is the non-zero handle `spawn_peer` looked up.
        let peer = unsafe { core::num::NonZeroUsize::new_unchecked(peer as azos_libsys::HandleWord) };
        let ep = sys::CapRef::<sys::targets::Endpoint>::from_nonzero(peer);
        // A failed round trip is retried and never timed. Decoding the error here would cost the timed path its frame.
        match sys::ipc::call(ep, [val, 0, 0, 0]) {
            Ok(r) => Ok(r[0]),
            Err(_) => Err(-1),
        }
    }

    /// Unreachable. `spawn_peer` never returns `Role::Server`. The loop lives in `VSSRV.ELF`.
    /// Carrying it here would put `SYS_IPC_ACCEPT`, `_REPLY` and `_REPLY_ACCEPT` in this image's seccomp profile, authority the client does not have.
    fn serve(&self, _bound: u64) -> ! {
        sys::println(b"[vsbench] BUG: serve() reached; the peer is VSSRV.ELF");
        sys::exit(2);
        #[expect(unreachable_code, reason = "The peer entry keeps a fallback after the exit syscall")]
        loop {}
    }
}

#[cfg(feature = "pmm-counters")]
pub(crate) fn pmm_begin() -> Option<u32> {
    let tid = sys::domain::task_id().ok()?.raw();
    AzosAbi.write(b"[VSBENCH] azos map+touch/pg PMM begin tid=");
    crate::put_u(&AzosAbi, u64::from(tid));
    AzosAbi.write(b"\n");
    sys::domain::task_id_with_pmm_snapshot().ok().map(|id| id.raw()).filter(|&id| id == tid)
}

#[cfg(feature = "pmm-counters")]
pub(crate) fn pmm_end(tid: Option<u32>) {
    if let Some(tid) = tid {
        if sys::domain::task_id_with_pmm_snapshot().is_ok_and(|id| id.raw() == tid) {
            AzosAbi.write(b"[VSBENCH] azos map+touch/pg PMM end tid=");
            crate::put_u(&AzosAbi, u64::from(tid));
            AzosAbi.write(b"\n");
            return;
        }
    }
    AzosAbi.write(b"[VSBENCH] azos map+touch/pg PMM snapshot unavailable\n");
}

impl Mem for AzosAbi {
    /// Anonymous memory placed by the kernel, read-write. The Linux side uses `PROT_READ | PROT_WRITE`.
    fn map(&self, len: u64) -> Result<u64, i64> {
        sys::mem::map_anon(len as usize, sys::Prot::READ_WRITE).map(|p| p.as_ptr() as u64).map_err(|e| e.word() as i64)
    }

    fn unmap(&self, base: u64, len: u64) -> Result<(), i64> {
        let at = core::ptr::NonNull::new(base as usize as *mut u8).ok_or(sys::call_error::MemError::Invalid.word() as i64)?;
        // SAFETY: the benchmark returns the range it mapped after the last access.
        unsafe { sys::mem::unmap_anon(at, len as usize) }.map_err(|e| e.word() as i64)
    }
}

/// The kernel has no per-Domain share or ceiling yet: the lanes print that and no number. The Domain group of `domain-share` and `domain-cap` goes here once the kernel has it.
impl super::bench_core::Domains for AzosAbi {
    fn domain_prepare(&self) -> Result<(), i64> { Err(sys::Status::Unsupported.to_syscall_ret()) }
    fn domain_group(&self, _g: u8, _weight: u32, _cap_pct: u32) -> Result<(), i64> { Err(sys::Status::Unsupported.to_syscall_ret()) }
    fn domain_enter(&self, _g: u8) -> Result<(), i64> { Err(sys::Status::Unsupported.to_syscall_ret()) }
    fn domain_id(&self) -> Option<u64> { None }
    fn domain_config(&self) {}
}

impl Proc for AzosAbi {
    fn time_protect_self(&self, _on: bool) -> Result<(), i64> {
        Ok(())
    }

    fn brk_grow(&self, delta: u64) -> Result<u64, i64> {
        // There is no program break. The heap grows by mapping a page.
        self.map(delta)
    }

    fn spawn_peer_raw(&self) -> Option<bool> {
        if !fork_gate() {
            return None;
        }
        match azos_lx_sys::foreign_fork() {
            0 => Some(true),
            tid if tid > 0 => Some(false),
            _ => None,
        }
    }

    fn exit_child(&self) -> ! { sys::exit(0) }

    fn fork_exit(&self) -> Result<(), i64> {
        // The child's exit stays inside the caller's window.
        self.fork_exit_wait()
    }

    fn fork_exit_wait(&self) -> Result<(), i64> {
        if !fork_gate() {
            return Err(sys::Status::Unsupported.to_syscall_ret());
        }
        let child = match azos_lx_sys::foreign_fork() {
            0 => sys::exit(0),
            tid if tid > 0 => tid,
            e => return Err(e as i64),
        };
        // A forked child has no handle, so it is reaped by the wait for any child. This task has one child at a time. Another id is a notice an earlier lane left.
        // `NotHeld` means there is no child, and polling will not create one.
        for _ in 0..POLL_BOUND {
            match sys::domain::next_child_exit(0) {
                Ok((t, _)) if t.raw() == child as u32 => return Ok(()),
                Ok(_) => return Err(LANE_OTHER_CHILD),
                // Notices are kept until reaped, so this is a real loss, not a slow child.
                Err(sys::call_error::WaitError::NotHeld) => return Err(-2003),
                Err(_) => {}
            }
            self.yield_now();
        }
        Err(-2002)
    }
}

/// The fork lane reaped a child that is not the one it forked. An earlier lane left the notice.
const LANE_OTHER_CHILD: i64 = -2004;
/// The spawn lane's spawn gave no Domain handle to wait on.
const LANE_NO_HANDLE: i64 = -2006;

/// Image the `spawn+wait` lane starts, NUL-terminated for `SYS_SPAWN_EX`. The autorun row grants `Cap<Launch>` on it in QEMU builds only (feature `ipc-endpoint-canary`).
const SPAWN_IMAGE: &[u8] = b"/fat/TOOLBOX.ELF\0";
/// argv: the word for which it exits 0 at once.
const SPAWN_ARGV: &[u8] = b"--exit\0one\0two\0";

/// Launch grant on [`SPAWN_IMAGE`], looked up once. The lookup is not what the lane measures.
static SPAWN_LAUNCH: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn spawn_launch() -> Result<sys::CapRef<'static, sys::targets::Launch>, i64> {
    if let Some(l) = sys::CapRef::from_raw(SPAWN_LAUNCH.load(core::sync::atomic::Ordering::Relaxed)) {
        return Ok(l);
    }
    let l = sys::domain::launch_for(SPAWN_IMAGE).map_err(|e| -i64::from(e.code()))?;
    SPAWN_LAUNCH.store(l.raw(), core::sync::atomic::Ordering::Relaxed);
    Ok(l)
}

/// Entry registered so `SYS_FOREIGN_FORK` is allowed. Only a thread that registered one may ask. It is never entered.
/// The lanes that need a copy of this process share the pipes and statics set up before the fork. A native program creates a process with `SYS_SPAWN_EX`.
extern "C" fn fork_gate_entry() -> ! {
    sys::exit(1)
}

/// A typed pipe transfer as the lane's word: the count, or the negative status.
fn io_word(r: Result<usize, sys::call_error::IoError>) -> isize {
    r.map_or_else(|e| e.word(), |n| n as isize)
}

/// `sys::fs::open_root` as the lane's word: the handle, or the negative status.
fn open_root(path: &[u8], flags: sys::OpenFlags) -> isize {
    sys::fs::open_root(path, flags).map_or_else(|e| e.word(), |f| f.into_raw() as isize)
}

/// The file a lane's word names: a handle `open_root` returned, never 0.
fn file_of(h: isize) -> Result<sys::CapRef<'static, sys::targets::File>, isize> {
    sys::CapRef::from_raw(h as sys::HandleWord).ok_or(-(sys::Status::CapKind as isize))
}

fn read_at_word(h: isize, at: u64, buf: &mut [u8]) -> isize {
    file_of(h).map_or_else(|e| e, |f| io_word(sys::fs::read_at(f, at, buf)))
}

fn write_at_word(h: isize, at: u64, buf: &[u8]) -> isize {
    file_of(h).map_or_else(|e| e, |f| io_word(sys::fs::write_at(f, at, buf)))
}

fn file_fsync(h: isize) -> isize {
    file_of(h).map_or_else(|e| e, |f| sys::fs::fsync(f).map_or_else(|e| e.word(), |()| 0))
}

/// `false`: a kernel without the foreign-ABI family, whose profile ends a process that asks for it.
fn fork_gate() -> bool {
    static DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !azos_limits::PERSONALITY_FOREIGN {
        return false;
    }
    if !DONE.swap(true, core::sync::atomic::Ordering::Relaxed) {
        // SAFETY: an entry nothing reaches: this program makes no foreign call.
        let _ = unsafe { azos_lx_sys::foreign_entry(fork_gate_entry as *const () as usize as u64) };
    }
    true
}

impl AzosAbi {
    fn measure_spawn(&self, label: &[u8], storage: &mut [u8], moves: &[sys::Move], argv: &[u8], pers: &[u8]) {
        use super::bench_core::{batch_tail, ticks_to_ns, N_SPAWN};
        let mut error = 0;
        let samples = batch_tail(N_SPAWN, || {
            if error == 0 {
                let result = sys::spawn::encode(storage, 0, moves, argv, pers).ok_or(-22i64)
                    .and_then(|req| self.spawn_request(req));
                if let Err(e) = result { error = e; }
            }
        });
        if error != 0 { crate::fail_line(self, label, error); return; }
        self.write(b"[VSBENCH] "); self.write(label);
        self.write(b" p50 ns="); crate::put_u(self, ticks_to_ns(samples.quantile_ticks(500)));
        self.write(b" p99 ns="); crate::put_u(self, ticks_to_ns(samples.quantile_ticks(990)));
        self.write(b"\n");
    }

    fn spawn_request(&self, req: &mut [u8]) -> Result<(), i64> {
        // The spawn mints the child's `Cap<Domain>` and the wait takes it. The Linux side frees the pid in `waitpid`.
        let child = match sys::domain::spawn(spawn_launch()?, SPAWN_IMAGE, Some(req)) {
            Ok(c) => c,
            Err(e) => return Err(-i64::from(e.code())),
        };
        let Some(task) = child.task.as_ref() else { return Err(LANE_NO_HANDLE) };
        // Sleep between looks (`SPAWN_NAP_NS`). The child runs below this task's priority.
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

}

impl Shell for AzosAbi {
    fn spawn_wait(&self) -> Result<(), i64> {
        let mut storage = [0; core::mem::size_of::<sys::SpawnReq>() + SPAWN_ARGV.len()];
        let req = sys::spawn::encode(&mut storage, 0, &[], SPAWN_ARGV, &[]).ok_or(-22i64)?;
        self.spawn_request(req)
    }

    fn spawn_variants(&self) {
        const LARGE_BYTES: usize = 100 * 1024;
        const PREFIX: usize = core::mem::size_of::<sys::SpawnReq>();
        static ARGV: [u8; LARGE_BYTES] = {
            let mut a = [b'x'; LARGE_BYTES];
            const NAME: &[u8; 7] = b"--exit\0";
            a.split_at_mut(NAME.len()).0.copy_from_slice(NAME);
            a[LARGE_BYTES - 1] = 0;
            a
        };
        static STORAGE: sys::Lock<[u8; PREFIX + LARGE_BYTES + 32 * core::mem::size_of::<sys::Move>()]> =
            sys::Lock::new([0; PREFIX + LARGE_BYTES + 32 * core::mem::size_of::<sys::Move>()]);
        let mut storage = STORAGE.lock();
        self.measure_spawn(b"spawn-3-args", &mut *storage, &[], SPAWN_ARGV, &[]);
        self.measure_spawn(b"spawn-100KiB-argv", &mut *storage, &[], &ARGV, &[]);
        self.measure_spawn(b"spawn-100KiB-pers", &mut *storage, &[], SPAWN_ARGV, &ARGV);
        let Ok(ends) = sys::pipe::create() else {
            crate::fail_line(self, b"spawn-32-moves: pipe", -1);
            return;
        };
        if let Ok((cap, _)) = sys::pipe::region_of(ends[1]) {
            let mut moves = core::array::from_fn::<_, 32, _>(|i| sys::Move::handle(sys::Role::Grant(i as u8), cap as u64));
            self.measure_spawn(b"spawn-32-moves", &mut *storage, &moves, SPAWN_ARGV, &[]);
            let expiry = sys::vdso_now_ns().saturating_add(60_000_000_000);
            for m in &mut moves { m.expiry_ns = expiry; }
            self.measure_spawn(b"spawn-32-expiry", &mut *storage, &moves, SPAWN_ARGV, &[]);
        } else {
            crate::fail_line(self, b"spawn-32-moves: region", -1);
        }
        for end in ends { let _ = sys::pipe::close(end); }
    }

    fn pipe_open(&self) -> Result<(u64, u64), i64> {
        // A byte ring in a shared region. The ends are tokens, read and written with no kernel entry.
        match sys::pipe::create() {
            Ok(ends) => Ok((ends[0].to_word() as u64, ends[1].to_word() as u64)),
            Err(e) => Err(e.word() as i64),
        }
    }

    fn pipe_rw(&self, r: u64, w: u64, buf: &mut [u8]) -> Result<(), i64> {
        let n = io_word(sys::pipe::write(pipe_end(w), buf));
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        let m = io_word(sys::pipe::read(pipe_end(r), buf));
        if m != buf.len() as isize {
            return Err(m as i64);
        }
        Ok(())
    }

    fn pipe_close(&self, r: u64, w: u64) {
        let _ = sys::pipe::close(pipe_end(r));
        let _ = sys::pipe::close(pipe_end(w));
    }

    fn fd_read(&self, fd: u64, buf: &mut [u8]) -> isize { io_word(sys::pipe::read(pipe_end(fd), buf)) }

    fn fd_write(&self, fd: u64, buf: &[u8]) -> isize { io_word(sys::pipe::write(pipe_end(fd), buf)) }

    fn fd_close(&self, fd: u64) { let _ = sys::pipe::close(pipe_end(fd)); }

    fn file_open_read_close(&self, buf: &mut [u8]) -> Result<(), i64> {
        let h = open_root(b"/fat/VSBENCH.ELF\0", sys::OpenFlags::READ);
        if h < 0 {
            return Err(h as i64);
        }
        let n = read_at_word(h, 0, buf);
        let _ = sys::caps::close(h as azos_libsys::HandleWord);
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        Ok(())
    }

    /// No native `dup`. A handle is not a number with aliases. The C library copies inside its own descriptor table.
    fn file_dup_close(&self, _fd: u64) -> Option<Result<(), i64>> {
        None
    }

    fn file_hold(&self) -> Result<u64, i64> {
        let h = open_root(b"/fat/VSBENCH.ELF ", sys::OpenFlags::READ);
        if h < 0 {
            return Err(h as i64);
        }
        Ok(h as u64)
    }

    fn file_release(&self, fd: u64) {
        let _ = sys::caps::close(fd as azos_libsys::HandleWord);
    }

    fn tmp_setup(&self) -> Result<(), i64> {
        // The autorun row's scratch tree grant is what admits the create.
        scratch_ready();
        let h = open_root(TMP_PATH, sys::OpenFlags::READ_WRITE | sys::OpenFlags::CREATE);
        if h < 0 {
            return Err(h as i64);
        }
        let n = write_at_word(h, 0, &[0x5Au8; 64]);
        let _ = sys::caps::close(h as azos_libsys::HandleWord);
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
        let n = write_at_word(h, 0, data);
        let s = if fsync { file_fsync(h) } else { 0 };
        let c = sys::call_error::word_of(sys::caps::close(h as azos_libsys::HandleWord));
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
        let n = read_at_word(h, 0, buf);
        let _ = sys::caps::close(h as azos_libsys::HandleWord);
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        Ok(())
    }
}

/// The autorun row's scratch: the tree itself where it is private (the
/// loader made it), a directory of a shared `/tmp` otherwise, made here.
const SCRATCH_DIR: &[u8] = b"tmp/captest.d\0";
/// `tmp-ord`'s file: tmpfs, beneath the scratch.
const TMP_PATH: &[u8] = b"/tmp/captest.d/VSB.TMP\0";
/// `uaccess-read-*`'s file, beside it.
const UA_PATH: &[u8] = b"/tmp/captest.d/VSBUA.TMP\0";
/// `file-read-1m`'s file, beside it.
const UA_BIG_PATH: &[u8] = b"/tmp/captest.d/VSB1M.TMP\0";

fn scratch_ready() {
    if let Ok(root) = sys::fs::root() {
        if sys::fs::stat_at(root, SCRATCH_DIR).is_err() {
            let _ = sys::fs::mkdir_at(root, SCRATCH_DIR);
        }
    }
}
/// Bytes per native `read`/`write` call: the ABI's clamp.
const UA_CALL_MAX: usize = 4096;

impl super::bench_core::Uaccess for AzosAbi {
    const UA_AGAIN: i64 = sys::Status::Again.to_syscall_ret();
    const UA_NOT_FOUND: i64 = sys::Status::NotFound.to_syscall_ret();
    fn ua_get(&self, w: &core::sync::atomic::AtomicU32, wrong: u32) -> i64 {
        sys::call_error::word_of(sys::futex::wait(w, wrong, sys::WAIT_FOREVER)) as i64
    }

    /// `NODE_STATAT` under the root. The bench's paths end with their NUL, so ring 3 reads one byte of them and the kernel copies the whole name before it resolves it, as Linux `newfstatat` does.
    fn ua_cstr(&self, path: &[u8]) -> i64 {
        let mut st = [0u8; 64];
        let root = match sys::fs::root() {
            Ok(d) => d.raw(),
            Err(e) => return e.word() as i64,
        };
        let Some(name) = sys::Name::new(sys::below_root(path)) else { return sys::Status::Invalid.to_syscall_ret() };
        sys::invoke_args::<{ sys::invoke_abi::NODE_STATAT }, _>(root, (name, &mut st)).0 as i64
    }

    fn ua_file_setup(&self) -> Result<(), i64> {
        scratch_ready();
        let h = open_root(UA_PATH, REWRITE);
        if h < 0 {
            return Err(h as i64);
        }
        let chunk = [0x5Au8; UA_CALL_MAX];
        let mut done = 0;
        while done < super::bench_core::UA_FILE_BYTES {
            let n = write_at_word(h, done as u64, &chunk);
            if n != UA_CALL_MAX as isize {
                let _ = sys::caps::close(h as azos_libsys::HandleWord);
                return Err(n as i64);
            }
            done += UA_CALL_MAX;
        }
        let _ = sys::caps::close(h as azos_libsys::HandleWord);
        Ok(())
    }

    fn ua_read(&self, buf: &mut [u8]) -> Result<(), i64> {
        let h = open_root(UA_PATH, sys::OpenFlags::READ);
        if h < 0 {
            return Err(h as i64);
        }
        let mut done = 0;
        while done < buf.len() {
            let n = read_at_word(h, done as u64, &mut buf[done..]);
            if n <= 0 {
                let _ = sys::caps::close(h as azos_libsys::HandleWord);
                return Err(if n < 0 { n as i64 } else { -(sys::Status::Io as i64) });
            }
            done += n as usize;
        }
        let _ = sys::caps::close(h as azos_libsys::HandleWord);
        Ok(())
    }

    fn ua_big_open(&self, data: &[u8]) -> Result<u64, i64> {
        scratch_ready();
        let file = sys::fs::open_root(UA_BIG_PATH, REWRITE).map_err(|e| e.word() as i64)?;
        let mut done = 0;
        while done < data.len() {
            match sys::fs::write_at(file.as_ref(), done as u64, &data[done..]) {
                Ok(0) => return Err(-(sys::Status::Io as i64)),
                Ok(n) => done += n,
                Err(e) => return Err(e.word() as i64),
            }
        }
        Ok(file.into_raw() as u64)
    }

    fn ua_big_read(&self, h: u64, buf: &mut [u8]) -> Result<(), i64> {
        let mut done = 0;
        while done < buf.len() {
            let n = sys::invoke_writes::<{ sys::invoke_abi::NODE_READ }>(h as _, &mut buf[done..], done as u64, 0).0;
            if n <= 0 {
                return Err(if n < 0 { n as i64 } else { -(sys::Status::Io as i64) });
            }
            done += n as usize;
        }
        Ok(())
    }

    fn ua_big_close(&self, h: u64) {
        let _ = sys::caps::close(h as azos_libsys::HandleWord);
        let _ = sys::fs::open_root(UA_BIG_PATH, REWRITE);
    }
}
/// `file-write`: a FAT32 file on the boot disk.
const DISK_PATH: &[u8] = b"/fat/VSBW.DAT\0";

/// Poll attempts before `fork_exit_wait` gives up. Unreachable when healthy, and short enough that a broken run fails the gate.
const POLL_BOUND: u32 = 100_000;

/// The entropy endpoint, looked up once by `random_open`; 0 before.
static ENTROPY_EP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

impl Random for AzosAbi {
    fn random_open(&self) -> bool {
        let Some(ep) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else { return false };
        ENTROPY_EP.store(ep, core::sync::atomic::Ordering::Relaxed);
        true
    }

    #[inline(always)]
    fn random(&self, buf: &mut [u8]) -> bool {
        sys::dev::entropy_read(ENTROPY_EP.load(core::sync::atomic::Ordering::Relaxed), buf).is_ok()
    }
}

impl Vdso for AzosAbi {
    /// `vdso_uptime_ticks` is 0 when the page magic does not match. By the time this runs the counter has advanced, so 0 means there is no vDSO.
    fn vdso_ready(&self) -> bool {
        sys::vdso_uptime_ticks() != 0
    }

    #[inline(always)]
    fn clock_vdso(&self) -> u64 {
        // Exact nanoseconds: `rdtime` converted with the frequency the page publishes. `vdso_uptime_ms` is 10 ms, refreshed at 100 Hz, which is a different product from Linux `__vdso_clock_gettime`.
        sys::vdso_now_ns()
    }

    #[inline(always)]
    fn clock_syscall(&self) -> u64 {
        // `DOMAIN_UPTIME`: the nanoseconds `clock_vdso` reads, through the trap.
        sys::uptime_ecall()
    }

    /// No CPU identity in the vDSO page. Reported absent. The Linux vDSO serves `getcpu`, and a substitute would hide that.
    fn cpu_vdso(&self) -> Option<u64> { None }
    fn cpu_syscall(&self) -> Option<u64> { None }
}

/// A datagram socket and the IPv4 peer it sends to, once set. Atomics, so the lanes read them without a lock.
struct Datagram {
    /// 0: not set.
    socket: core::sync::atomic::AtomicUsize,
    /// The address over the port.
    peer: core::sync::atomic::AtomicU64,
}

impl Datagram {
    const fn new() -> Self {
        Self { socket: core::sync::atomic::AtomicUsize::new(0), peer: core::sync::atomic::AtomicU64::new(0) }
    }

    fn set(&self, socket: sys::HandleWord, ip: [u8; 4], port: u16) {
        self.peer.store(u64::from(u32::from_be_bytes(ip)) << 16 | u64::from(port), core::sync::atomic::Ordering::Relaxed);
        self.socket.store(socket, core::sync::atomic::Ordering::Release);
    }

    #[inline(always)]
    fn get(&self) -> Option<(sys::HandleWord, sys::SockAddr)> {
        let socket = self.socket.load(core::sync::atomic::Ordering::Acquire);
        let peer = self.peer.load(core::sync::atomic::Ordering::Relaxed);
        (socket != 0).then(|| (socket, sys::SockAddr::v4(((peer >> 16) as u32).to_be_bytes(), peer as u16)))
    }
}

/// The process's local socket and peer, set by `net_setup`.
static NET: Datagram = Datagram::new();
/// The egress lane's socket and destination (`egress_setup`).
static EGRESS: Datagram = Datagram::new();

/// The `nicq` lanes' queue (`nicq_open`).
struct Queue {
    rings: sys::device::NicRings,
    /// A push since the last flush found nobody draining the ring.
    wake: bool,
}
struct QueueSlot(core::cell::UnsafeCell<Option<Queue>>);
// SAFETY: only the thread that runs the lanes touches the slot.
unsafe impl Sync for QueueSlot {}
static QUEUE: QueueSlot = QueueSlot(core::cell::UnsafeCell::new(None));

/// Single-threaded: the only reference while a lane calls.
fn queue() -> &'static mut Option<Queue> {
    // SAFETY: one thread runs the lanes, and no other reference to the slot is alive.
    unsafe { &mut *QUEUE.0.get() }
}
/// The TCP bulk lanes' stream (`tcp_open`), 0 without one.
static TCP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[inline(always)]
fn tcp_stream() -> Option<sys::HandleWord> {
    Some(TCP.load(core::sync::atomic::Ordering::Relaxed)).filter(|&h| h != 0)
}
/// Sends the current TCP bulk stream answered with a refusal. See `tcp_send`.
static TCP_REFUSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

impl Net for AzosAbi {
    fn net_ready(&self) -> bool {
        // With no address there is no local delivery. Loopback in `ip::send` requires `dst == our_ip`, and `0.0.0.0` leaves it off.
        sys::net::address().is_ok_and(|ip| ip != 0)
    }

    fn net_setup(&self, local_port: u16, peer_port: u16) -> Result<(), i64> {
        let raw = sys::net::address().map_err(|_| -1i64)?;
        if raw == 0 { return Err(-1); }
        let ip = raw.to_be_bytes();

        let fd = sys::net::datagram(&sys::SockAddr::v4(ip, local_port)).map_err(|e| -2000 + e.word() as i64)?.into_raw();
        NET.set(fd, ip, peer_port);
        Ok(())
    }

    #[inline(always)]
    fn net_round_trip(&self) -> Option<usize> {
        let (fd, peer) = NET.get()?;
        let out = [0xA5u8; NET_PAYLOAD];
        if sys::call_error::word_of(sys::net::send_to(fd, &out, &peer)) != NET_PAYLOAD as isize { return None; }

        // `recv` does not block, so this polls and yields. The Linux side uses `MSG_DONTWAIT` for the same algorithm.
        let mut buf = [0u8; NET_PAYLOAD];
        for _ in 0..NET_POLL_BUDGET {
            let mut from = sys::SockAddr::v4([0; 4], 0);
            let n = sys::call_error::word_of(sys::net::recv_from(fd, &mut buf, Some(&mut from)));
            if n > 0 && from == peer { return Some(n as usize); }
            sys::yield_now();
        }
        None
    }

    fn net_stop_echo(&self) {
        let Some((fd, peer)) = NET.get() else { return };
        let _ = sys::net::send_to(fd, &[super::bench_core::NET_STOP; NET_PAYLOAD], &peer);
    }

    fn egress_setup(&self) -> Result<(), i64> {
        if !self.net_ready() { return Err(-1); }
        let fd = sys::net::datagram(&sys::SockAddr::v4([0; 4], 0)).map_err(|e| -2000 + e.word() as i64)?.into_raw();
        EGRESS.set(fd, [255; 4], 9);
        Ok(())
    }

    #[inline(always)]
    fn egress_send(&self) -> bool {
        let Some((fd, peer)) = EGRESS.get() else { return false };
        let out = [0x5Au8; NET_PAYLOAD];
        sys::call_error::word_of(sys::net::send_to(fd, &out, &peer)) == NET_PAYLOAD as isize
    }

    #[inline(always)]
    fn egress_send_len(&self, len: usize) -> bool {
        let Some((fd, peer)) = EGRESS.get() else { return false };
        sys::call_error::word_of(sys::net::send_to(fd, &super::bench_core::PPS_DATA[..len], &peer)) == len as isize
    }

    /// `eth1`, which the bench topology grants (`nicq.eth1.0`): the primary interface is never handed over.
    fn nicq_open(&self) -> Result<[u8; 6], i64> {
        use azos_abi::nic_queue as nq;
        let cap = sys::device::nicq(nq::resource(2, 0)).map_err(|_| -1i64)?;
        let rings = sys::device::nicq_attach(cap, super::bench_core::NICQ_SLOTS as u32).map_err(|_| -3000i64)?;
        let mac = rings.mac();
        *queue() = Some(Queue { rings, wake: false });
        Ok(mac)
    }

    #[inline(always)]
    fn nicq_push(&self, frame: &[u8]) -> bool {
        use azos_abi::nic_queue::{Desc, DESC_TX};
        let Some(q) = queue() else { return false };
        // Asked first: the ring counts a push it drops.
        if q.rings.tx().is_full() { return false; }
        q.wake |= q.rings.push_parts(0, &Desc { kind: DESC_TX, ..Desc::default() }.encode(), frame) == sys::Publish::Wake;
        true
    }

    #[inline(always)]
    fn nicq_flush(&self) {
        let Some(q) = queue() else { return };
        let pushed = if core::mem::take(&mut q.wake) { sys::Publish::Wake } else { sys::Publish::Done };
        let _ = sys::device::nicq_publish(&q.rings, pushed);
    }

    #[inline(always)]
    fn nicq_all_sent(&self) -> bool {
        queue().as_ref().is_some_and(|q| q.rings.tx().ring().is_empty())
    }

    #[inline(always)]
    fn nicq_pop(&self, buf: &mut [u8; super::bench_core::NICQ_BUF]) -> Option<(usize, usize)> {
        use azos_abi::nic_queue::DESC_BYTES;
        let (step, info) = queue().as_ref()?.rings.rx().try_pop(buf);
        if step == sys::RingStep::Blocked { return None; }
        Some((DESC_BYTES, (info.len as usize).min(buf.len()).saturating_sub(DESC_BYTES)))
    }

    /// `/fat/VSBTCP.TXT`: the port, in decimal. Only the TCP pass's disk
    /// carries it.
    fn tcp_peer_port(&self) -> Option<u16> {
        let h = open_root(b"/fat/VSBTCP.TXT\0", sys::OpenFlags::READ);
        if h < 0 { return None; }
        let mut buf = [0u8; 8];
        let n = read_at_word(h, 0, &mut buf);
        let _ = sys::caps::close(h as azos_libsys::HandleWord);
        if n <= 0 { return None; }
        super::bench_core::parse_port(&buf[..n as usize])
    }

    /// `connect` asks for local port 0. The TCP layer picks a free ephemeral port, so back-to-back streams never share a 4-tuple.
    fn tcp_open(&self, port: u16) -> Result<(), i64> {
        use core::sync::atomic::Ordering::Relaxed;
        TCP_REFUSED.store(0, Relaxed);
        // Blocks until the handshake completes or fails.
        let fd = sys::net::connect(&sys::SockAddr::v4(super::bench_core::TCP_HOST_IP, port), sys::NO_DEADLINE)
            .map_err(|e| -4000 + e.word() as i64)?.into_raw();
        TCP.store(fd, Relaxed);
        Ok(())
    }

    /// 0 when the send window or buffer is full. This kernel copies at most 1460 bytes per call.
    /// -1 is answered as 0 and counted. `tcp::send_data` uses -1 both when the connection cannot send and when the segment did not leave (the bytes come back, the connection stays up). The next `recv` catches a dead connection. A stream that stops moving fails on `TCP_STALL_NS`.
    #[inline(always)]
    fn tcp_send(&self, buf: &[u8]) -> isize {
        let Some(fd) = tcp_stream() else { return -1 };
        let r = sys::call_error::word_of(sys::net::send(fd, buf));
        if r == -1 {
            TCP_REFUSED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return 0;
        }
        r
    }

    fn tcp_send_refused(&self) -> u64 {
        TCP_REFUSED.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Runs the stack's receive path (`net_poll`) first, then at most 4096 bytes. -1 once the peer has closed and nothing is left.
    #[inline(always)]
    fn tcp_recv(&self, buf: &mut [u8]) -> isize {
        let Some(fd) = tcp_stream() else { return -1 };
        sys::call_error::word_of(sys::net::recv(fd, buf))
    }

    fn tcp_close(&self) {
        let Some(fd) = tcp_stream() else { return };
        let _ = sys::caps::close(fd);
        TCP.store(0, core::sync::atomic::Ordering::Relaxed);
    }

    fn net_echo(&self, n: u64) {
        let Some((fd, peer)) = NET.get() else { return };
        let mut buf = [0u8; NET_PAYLOAD];
        let mut served = 0u64;
        while served < n {
            let mut from = sys::SockAddr::v4([0; 4], 0);
            let got = sys::call_error::word_of(sys::net::recv_from(fd, &mut buf, Some(&mut from)));
            if got > 0 && from != peer { continue; }
            if got > 0 && buf[0] == super::bench_core::NET_STOP { return; }
            if got > 0 {
                let _ = sys::net::send_to(fd, &buf[..got as usize], &peer);
                served += 1;
            } else {
                sys::yield_now();
            }
        }
    }
}
