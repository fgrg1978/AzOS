// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared measurement core for the Azos-vs-Linux comparison.
//!
//! The two builds differ only in the `Abi` implementation they link: same loop bodies,
//! iteration counts, arithmetic and clock.
//!
//! The clock is the time counter ring 3 can read (RISC-V `time`, aarch64 `cntvct_el0`,
//! x86_64 TSC): the one clock both sides have without a syscall. `clock_gettime` would be a
//! vDSO read on Linux and measure a different mechanism.
//!
//! Absolute nanoseconds under QEMU TCG do not transfer between runs; ratios within one run
//! do. Each report prints the raw ticks and the per-op cost relative to that run's syscall
//! floor.

#![expect(dead_code, reason = "Each benchmark image includes the common definitions for lanes selected by its backend")]

// Every clock site below has one branch per ISA; a fourth ISA must add its own.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("vsbench: riscv64, aarch64 and x86_64 only (bench_core's clock)");

/// Iterations per batch: enough that the 100 ns tick granularity is noise, few enough for TCG.
pub const N: u64 = 2000;

/// Fewer iterations for lanes whose per-op cost is orders of magnitude higher (devices, fork).
pub const N_SLOW: u64 = 64;

/// Counter ticks to nanoseconds per iteration, at the rate of the counter [`rdtime`] reads.
#[inline(always)]
fn scale_ticks(ticks: u64, iters: u64) -> u64 {
    // u128: at 1 GHz, `ticks * 1e9` overflows u64 after ~18 s of ticks.
    (ticks as u128 * 1_000_000_000 / counter_hz().max(1) as u128 / iters.max(1) as u128) as u64
}

/// The counter's rate: `CNTFRQ_EL0` on aarch64. The other two ISAs have no register that says it, so the entry point
/// stores it before any lane runs ([`set_counter_hz`], [`calibrate_counter`]).
#[inline(always)]
fn counter_hz() -> u64 {
    // arch-only: the one ISA whose counter states its rate.
    #[cfg(target_arch = "aarch64")]
    {
        let hz: u64;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nomem, nostack)) };
        hz
    }
    #[cfg(not(target_arch = "aarch64"))]
    { COUNTER_HZ.load(core::sync::atomic::Ordering::Relaxed) }
}

/// The AzOS side takes the rate from the vDSO. x86_64 measures it on both sides, one way for the two kernels.
pub const RATE_PUBLISHED: bool = cfg!(target_arch = "riscv64");

/// 0 until the entry point stores the rate.
static COUNTER_HZ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn set_counter_hz(hz: u64) {
    COUNTER_HZ.store(hz, core::sync::atomic::Ordering::Relaxed);
}

/// Length of [`calibrate_counter`]'s window in the kernel clock's ns: a million guest instructions
/// under `-icount shift=0`, so the clock reads' own cost stays under 0.1 % of it.
pub const CALIBRATE_NS: u64 = 1_000_000;

/// Give-up bound of [`calibrate_counter`] in counter ticks: a 100 GHz counter (the kernel's `TSC_HZ_MAX`)
/// over one window. Past it with the ns clock short of the window, that clock is not advancing.
pub const CALIBRATE_GIVEUP_TICKS: u64 = 100 * CALIBRATE_NS;

/// Measure the counter against `now_ns` (the kernel's monotonic ns clock) where nothing states its rate: the TSC (CPUID
/// 15H/16H are optional and unreliable under TCG) and riscv64's `time` under Linux. `None` when `now_ns` does not
/// advance: the caller refuses the run.
pub fn calibrate_counter(now_ns: impl Fn() -> u64) -> Option<u64> {
    let (n0, t0) = (now_ns(), rdtime());
    let mut n1 = now_ns();
    let mut t1 = rdtime();
    while n1.wrapping_sub(n0) < CALIBRATE_NS && t1.wrapping_sub(t0) < CALIBRATE_GIVEUP_TICKS {
        n1 = now_ns();
        t1 = rdtime();
    }
    let dn = n1.wrapping_sub(n0);
    if dn < CALIBRATE_NS { return None; }
    Some((t1.wrapping_sub(t0) as u128 * 1_000_000_000 / dn as u128) as u64)
}

#[inline(always)]
pub fn rdtime() -> u64 {
    let t: u64;
    // `nomem`/`nostack`: the counter read touches no memory. aarch64 orders it with an `isb`, as both kernels' clocks do.
    #[cfg(target_arch = "riscv64")]
    unsafe { core::arch::asm!("rdtime {}", out(reg) t, options(nomem, nostack)) };
    #[cfg(target_arch = "aarch64")]
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) t, options(nomem, nostack)) };
    // x86_64: the TSC (`CR4.TSD` clear on both kernels); unfenced, like `rdtime`.
    #[cfg(target_arch = "x86_64")]
    {
        let (lo, hi): (u32, u32);
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)) };
        t = ((hi as u64) << 32) | lo as u64;
    }
    t
}

// ── Ring-3 performance counters (cycle lanes) ──────────────────────────────
//
// Where ring 3 can read the cycle and retired-instruction counters, every [`batch`] lane also
// reports cycles and instructions per op. AzOS publishes them in the vDSO hwcap word
// (PMU_CYCLES, PMU_INSTR; Kconfig PMU_USER); Linux gives ring 3 neither without a perf event,
// so its [`Abi::pmc`] is 0 and no line is printed. Under TCG `-icount` a cycle is the
// emulator's.

/// [`Abi::pmc`] bits.
pub const PMC_CYCLES: u8 = 1;
pub const PMC_INSTR: u8 = 2;
/// x86_64 only: the counters are Intel's fixed-function ones (`rdpmc` index
/// `1 << 30`, `(1 << 30) | 1`), not core counters 0 and 1.
pub const PMC_X86_FIXED: u8 = 4;

/// Counter widths: a delta is masked to them (x86 48 bits; aarch64 event counters 32, which a
/// batch stays far below).
#[cfg(target_arch = "x86_64")]
const PMC_CYCLE_MASK: u64 = (1 << 48) - 1;
#[cfg(not(target_arch = "x86_64"))]
const PMC_CYCLE_MASK: u64 = !0;
#[cfg(target_arch = "x86_64")]
const PMC_INSTR_MASK: u64 = (1 << 48) - 1;
#[cfg(target_arch = "aarch64")]
const PMC_INSTR_MASK: u64 = (1 << 32) - 1;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const PMC_INSTR_MASK: u64 = !0;

static PMC_MASK: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
/// The latest [`batch`]: its ticks (the key a [`report`](crate) must match),
/// then its cycles and instructions.
static PMC_LAST: [core::sync::atomic::AtomicU64; 3] = [
    core::sync::atomic::AtomicU64::new(u64::MAX),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
];

/// [`Abi::placement`] of this run, as a `usize` (0: none).
static PMC_PLACE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Turn the counters on, once at start: `mask` is [`Abi::pmc`], `place` is [`Abi::placement`].
///
/// Counters are per CPU and started at different moments, so [`batch`] keeps its cycle figures
/// only when the placement stamps before and after match.
pub fn pmc_enable(mask: u8, place: fn() -> Option<u64>) {
    PMC_PLACE.store(place as usize, core::sync::atomic::Ordering::Relaxed);
    PMC_MASK.store(mask, core::sync::atomic::Ordering::Relaxed);
}

/// The placement stamp now, outside any timed region (it may be a system
/// call); `None` when the platform cannot say.
fn pmc_place() -> Option<u64> {
    let f = PMC_PLACE.load(core::sync::atomic::Ordering::Relaxed);
    if f == 0 {
        return None;
    }
    // SAFETY: `f` is a `fn() -> Option<u64>` stored by `pmc_enable`, never 0 otherwise.
    let f: fn() -> Option<u64> = unsafe { core::mem::transmute::<usize, fn() -> Option<u64>>(f) };
    f()
}

#[inline(always)]
fn pmc_cycles() -> u64 {
    let m = PMC_MASK.load(core::sync::atomic::Ordering::Relaxed);
    if m & PMC_CYCLES == 0 {
        return 0;
    }
    let v: u64;
    // SAFETY: `m` has the bit only when the kernel's hwcap said ring 3 may read
    // this counter; the read touches no memory.
    #[cfg(target_arch = "riscv64")]
    unsafe { core::arch::asm!("rdcycle {}", out(reg) v, options(nomem, nostack)) };
    #[cfg(target_arch = "aarch64")]
    unsafe { core::arch::asm!("mrs {}, PMCCNTR_EL0", out(reg) v, options(nomem, nostack)) };
    #[cfg(target_arch = "x86_64")]
    {
        let (lo, hi): (u32, u32);
        let idx: u32 = if m & PMC_X86_FIXED != 0 { (1 << 30) | 1 } else { 0 };
        unsafe { core::arch::asm!("rdpmc", in("ecx") idx, out("eax") lo, out("edx") hi, options(nomem, nostack)) };
        v = ((hi as u64) << 32) | lo as u64;
    }
    v
}

#[inline(always)]
fn pmc_instret() -> u64 {
    let m = PMC_MASK.load(core::sync::atomic::Ordering::Relaxed);
    if m & PMC_INSTR == 0 {
        return 0;
    }
    let v: u64;
    // SAFETY: as `pmc_cycles`.
    #[cfg(target_arch = "riscv64")]
    unsafe { core::arch::asm!("rdinstret {}", out(reg) v, options(nomem, nostack)) };
    #[cfg(target_arch = "aarch64")]
    unsafe { core::arch::asm!("mrs {}, PMEVCNTR0_EL0", out(reg) v, options(nomem, nostack)) };
    #[cfg(target_arch = "x86_64")]
    {
        let (lo, hi): (u32, u32);
        let idx: u32 = if m & PMC_X86_FIXED != 0 { 1 << 30 } else { 1 };
        unsafe { core::arch::asm!("rdpmc", in("ecx") idx, out("eax") lo, out("edx") hi, options(nomem, nostack)) };
        v = ((hi as u64) << 32) | lo as u64;
    }
    v
}

fn pmc_note(ticks: u64, cycles: u64, instr: u64) {
    use core::sync::atomic::Ordering::Relaxed;
    if PMC_MASK.load(Relaxed) == 0 {
        return;
    }
    PMC_LAST[1].store(cycles, Relaxed);
    PMC_LAST[2].store(instr, Relaxed);
    PMC_LAST[0].store(ticks, Relaxed);
}

/// The cycles and instructions of the batch that took exactly `ticks`, once:
/// `None` when counters are off or the latest batch was another one (a lane
/// that reports something other than its last batch gets no line, never a
/// wrong one).
pub fn pmc_take(ticks: u64) -> Option<(u64, u64)> {
    use core::sync::atomic::Ordering::Relaxed;
    if PMC_LAST[0].swap(u64::MAX, Relaxed) != ticks {
        return None;
    }
    Some((PMC_LAST[1].load(Relaxed), PMC_LAST[2].load(Relaxed)))
}

/// Units per op, tenths-free: `total / iters`, 0 when there are no iterations.
pub fn per_op(total: u64, iters: u64) -> u64 {
    if iters == 0 { 0 } else { total / iters }
}

/// Everything the core needs from the host kernel; one impl per side.
pub trait Abi {
    /// `(voluntary, involuntary)` context switches this task has performed, or `None`.
    ///
    /// The unit is switches, not calls: Linux answers from `getrusage`'s `ru_nvcsw`, AzOS from
    /// `DOMAIN_TASKINFO`, which counts where a task actually loses the CPU. A yield that
    /// switched nothing is in neither number.
    fn ctx_switches(&self) -> Option<(u64, u64)>;

    /// The hart (CPU) this task is running on, or `None` if the kernel cannot
    /// say. Linux answers from `getcpu`; AzOS from slot 4 of `DOMAIN_TASKINFO`.
    /// Only ever read outside a measured batch.
    fn current_cpu(&self) -> Option<u64>;

    /// The cheapest syscall that crosses the ring boundary: the floor every number is quoted against.
    fn null_syscall(&self);
    /// Give up the CPU voluntarily.
    fn yield_now(&self);
    /// Write bytes to the console/stderr; never inside a measured batch.
    fn write(&self, bytes: &[u8]);
    /// The lane filter this run was given ([`Lanes`]); all lanes by default.
    fn lanes(&self) -> Lanes { Lanes::all() }
    /// The counters ring 3 may read on this platform ([`PMC_CYCLES`],
    /// [`PMC_INSTR`], [`PMC_X86_FIXED`]); none by default (Linux).
    fn pmc(&self) -> u8 { 0 }
    /// A stamp of where this task runs, equal at two moments only if no CPU
    /// change happened between them (see [`pmc_enable`]); it may be a system
    /// call, and is read outside every timed span. `None`: unknown, so no
    /// batch reports cycles.
    fn placement(&self) -> fn() -> Option<u64> { || None }
    /// Timer interrupts taken so far on every CPU, read without the reader causing one; `None`: not exposed.
    fn timer_irqs(&self) -> Option<u64> { None }
}

/// The lane filter (`VSBENCH_LANES`): a comma list of section keys
/// that runs only those sections, on both sides, so one change can be
/// measured without the whole suite. Empty (the default) runs everything,
/// exactly as before. The floor, the unloaded yield and the closing floor
/// always run: every other number is quoted against them.
///
/// Keys: `ipc` (ipc-roundtrip and the ring/drv/frame lanes on its peer),
/// `mem`, `proc`, `thread`, `vdso`, `ioring`, `shell`, `timer`, `net`
/// (nic-egress, udp-roundtrip), `chain` (pipe-chain-3), `tcp` (tcp-bulk-tx, tcp-bulk-rx: only with a
/// host peer, see [`Net::tcp_peer_port`]), `switch` (switch-loaded,
/// yield-switch), `disk` (file-write, file-wr+fsync), `uaccess`
/// (the kernel's user-memory accesses, [`Uaccess`]), `scale` (futex calls
/// on several harts at once, [`Scale`]; run only when named, never by an
/// empty filter), `tp` (tp-pingpong, [`Proc::time_protect_self`]; only when
/// named), `sched` (`sched-wake`, `hackbench`, `cyclic-load`, [`Sched`]), `domain`
/// (domain-share and domain-cap, [`Domains`]; only when named, after every other lane), `idle`
/// (idle-wakeups/s, [`Abi::timer_irqs`]; only when named).
/// AzOS reads it from `/fat/VSBLANES.TXT`, Linux from its environment;
/// `tools/bench/vsbench_compare.sh` puts it in both.
pub struct Lanes {
    buf: [u8; LANES_MAX],
    len: usize,
}

/// Longest `VSBENCH_LANES` value read; the script refuses a longer one.
pub const LANES_MAX: usize = 128;

impl Lanes {
    pub const fn all() -> Self { Lanes { buf: [0; LANES_MAX], len: 0 } }

    pub fn from_bytes(src: &[u8]) -> Self {
        let mut l = Lanes::all();
        for &b in src.iter().take(LANES_MAX) {
            if b == 0 || b == b'\n' || b == b'\r' { break; }
            if b == b' ' { continue; }
            l.buf[l.len] = b;
            l.len += 1;
        }
        l
    }

    /// Is the section `key` selected?
    pub fn on(&self, key: &[u8]) -> bool {
        if self.len == 0 { return true; }
        self.buf[..self.len].split(|&b| b == b',').any(|k| k == key)
    }

    pub fn is_all(&self) -> bool { self.len == 0 }
}

/// One measured batch: `iters` calls of `body`, returning elapsed ticks.
///
/// `#[inline(never)]` so both builds run the same loop shape: folding a trivial `body` into the
/// timing brackets on one side would be an inlining artefact.
#[inline(never)]
pub fn batch<F: FnMut()>(iters: u64, mut body: F) -> u64 {
    // Placement stamps bracket the counter reads, outside the timed span; counters off: no stamp.
    let on = PMC_MASK.load(core::sync::atomic::Ordering::Relaxed) != 0;
    let p0 = if on { pmc_place() } else { None };
    let (c0, i0) = (pmc_cycles(), pmc_instret());
    let t0 = rdtime();
    let mut i = 0u64;
    while i < iters {
        body();
        i += 1;
    }
    let ticks = rdtime() - t0;
    let (dc, di) = (pmc_cycles().wrapping_sub(c0) & PMC_CYCLE_MASK, pmc_instret().wrapping_sub(i0) & PMC_INSTR_MASK);
    // A batch that moved CPU subtracts unrelated counters: no cycle line rather than a wrong one.
    if on && p0.is_some() && pmc_place() == p0 {
        pmc_note(ticks, dc, di);
    }
    ticks
}

/// Nanoseconds per operation, integer-only (neither build has an FPU).
pub fn ns_per_op(ticks: u64, iters: u64) -> u64 {
    scale_ticks(ticks, iters)
}

/// Cost relative to the syscall floor, in hundredths (so 250 = 2.50x).
/// This is the figure that survives the emulator.
pub fn rel_x100(ticks: u64, iters: u64, floor_ns: u64) -> u64 {
    if floor_ns == 0 { return 0; }
    ns_per_op(ticks, iters) * 100 / floor_ns
}

// ── IPC round trip ─────────────────────────────────────────────────────────
//
// The unit is one request/response round trip between two tasks, measured from the client, not
// one syscall: AzOS merges request, block and reply-receive into one `SYS_IPC_FAST_CALL`, a
// Linux pipe pair costs the client a `write` and a `read`. Quoting round trips against each
// side's own syscall floor makes the shapes comparable.

/// Measured round trips.
pub const N_IPC: u64 = 500;

/// Round trips run and discarded before the measured batch: they absorb the startup race (the
/// parent can reach its first call before the forked child accepts, and a failed call would
/// count as a fast one) and the icache warm-up.
pub const N_IPC_WARM: u64 = 50;

/// Request word that tells the server to stop and exit.
///
/// A sentinel rather than a shared count: the client's rendezvous retries make the number of
/// round trips reaching the server unknown in advance. Defined in `serve.rs` (the server binary
/// pulls it with `#[path]`) and re-exported here so the two halves cannot drift.
pub use crate::ipc_proto::IPC_SENTINEL;

/// Bound on the round trips the server serves before exiting on its own, should the sentinel be lost.
pub const N_IPC_TOTAL: u64 = (N_IPC_WARM + N_IPC) * 4;

/// Retries of the client's first call while the freshly forked child gets to its first
/// `accept`: the kernel's fast-path call gives up instead of blocking on a server that is not
/// accepting yet. Strictly before the measured batch; inside it a failure stays fatal.
pub const IPC_RENDEZVOUS_TRIES: u64 = 20_000;

/// Which side of the fork this process ended up on.
pub enum Role {
    /// Parent. Carries whatever the client needs to address the server —
    /// a TID on Azos, unused on Linux where the pipes are inherited fds.
    Client(u64),
    /// Child.
    Server,
}

/// The part of the ABI that needs a peer process, split from [`Abi`] so the single-task lanes stay usable if the fork fails.
pub trait Ipc {
    /// Fork. `Some(Role::Client)` in the parent, `Some(Role::Server)` in the child, `None` on
    /// failure. Shared state (Linux's pipe fds) must exist before the fork returns: afterwards
    /// the address spaces are copy-on-write.
    fn spawn_peer(&self) -> Option<Role>;

    /// One round trip. `Err(code)` is the kernel's own error, never a substituted value: a failed
    /// call is fast and would flatter the result.
    fn round_trip(&self, peer: u64, val: u64) -> Result<u64, i64>;

    /// Serve round trips until a request whose first word is [`IPC_SENTINEL`]
    /// arrives, then exit. `bound` caps the loop so a lost sentinel cannot
    /// hang the run. Never returns.
    fn serve(&self, bound: u64) -> !;
}

// ── Memory ─────────────────────────────────────────────────────────────────
//
// `mmap+munmap` is bookkeeping: create and destroy an anonymous mapping, no page touched.
// `page-fault` is the demand path: map once, write one byte per page, so every iteration is a
// fault that allocates and installs a frame. Both kernels demand-page anonymous memory (AzOS
// through its `demand` module), which is what makes the fault lane comparable.

/// Page size on both sides.
pub const PAGE: u64 = 4096;

/// `mmap`+`munmap` pairs per measured batch. Lower than [`N`] because each
/// iteration is two syscalls and real page-table work.
pub const N_MEM: u64 = 200;

/// Pages touched in the demand-fault batch. 512 pages = 2 MiB, comfortably
/// under any per-process cap on either side.
pub const N_FAULT_PAGES: u64 = 512;

/// Anonymous memory mapping, the half of the ABI that needs no peer.
pub trait Mem {
    /// Map `len` bytes of anonymous, readable, writable memory.
    fn map(&self, len: u64) -> Result<u64, i64>;
    /// Unmap what [`Mem::map`] returned.
    fn unmap(&self, base: u64, len: u64) -> Result<(), i64>;
}

/// Retries of one round trip before giving up: a failed fast call on Azos can be the K-C10
/// spurious-wake backstop (after `MAX_SPURIOUS_WAKES`) with the server still alive. The
/// measurement retries like a real caller and counts the retries.
pub const IPC_RETRY_BUDGET: u64 = 64;

/// Map-and-touch rounds. Each round maps [`N_FAULT_PAGES`] pages, writes one
/// byte in each, and unmaps; the report divides by the total pages.
pub const N_MEM_ROUNDS: u64 = 8;

// ── Tail latency ───────────────────────────────────────────────────────────
//
// The mean says nothing about the worst case a control loop must meet (one call in a thousand
// at 30 ms misses a 25 ms deadline), and it hid the spurious `-1` of fast IPC (~1 call in 30).
// Each operation is bracketed by `rdtime` and its delta filed in a log2 histogram (no
// allocation, 32 octaves); the shape, bimodal or long-tailed, is what matters.
//
// The two `rdtime` reads per operation cost something (a helper call under TCG), so these
// numbers are comparable only with the same lane on the other kernel, not with the mean lanes.

/// Octaves tracked; anything above saturates into the top bucket and is reported by `max`.
const TAIL_OCTAVES: usize = 32;
/// Linear sub-buckets per octave: one bucket per octave gave `p50 == p99` on a tight
/// distribution; four give ~19 % resolution, enough to tell "predictable" from "has a shoulder".
const TAIL_SUB: usize = 4;
const TAIL_BUCKETS: usize = TAIL_OCTAVES * TAIL_SUB;

/// Histogram of per-operation latencies, in timer ticks.
pub struct Tail {
    /// Bucket `e * TAIL_SUB + m` holds deltas whose leading bit is `e` and
    /// whose next two bits are `m` — i.e. `[2^e * (4+m)/4, 2^e * (5+m)/4)`.
    pub buckets: [u32; TAIL_BUCKETS],
    pub min: u64,
    pub max: u64,
    pub n: u64,
}

impl Tail {
    pub const fn new() -> Self {
        Tail { buckets: [0; TAIL_BUCKETS], min: u64::MAX, max: 0, n: 0 }
    }

    fn bucket_of(d: u64) -> usize {
        if d < 4 { return d as usize; }
        let e = 63 - d.leading_zeros() as usize;       // floor(log2 d)
        // The two bits just below the leading one: d >> (e-2) is in [4,8).
        let m = ((d >> (e - 2)) & 3) as usize;
        (e * TAIL_SUB + m).min(TAIL_BUCKETS - 1)
    }

    /// Lower edge of bucket `k`, in ticks.
    fn edge_of(k: usize) -> u64 {
        if k < 4 { return k as u64; }
        let e = k / TAIL_SUB;
        let m = (k % TAIL_SUB) as u64;
        (1u64 << e) * (4 + m) / 4
    }

    /// Count one latency of `d` ticks.
    pub fn record(&mut self, d: u64) {
        self.n += 1;
        if d < self.min { self.min = d; }
        if d > self.max { self.max = d; }
        self.buckets[Self::bucket_of(d)] += 1;
    }

    /// Lower edge of the bucket holding the `q`-th permille sample, in ticks: a lower bound on the
    /// true quantile, so a tail is never overstated.
    pub fn quantile_ticks(&self, permille: u64) -> u64 {
        if self.n == 0 { return 0; }
        let target = self.n * permille / 1000;
        let mut seen = 0u64;
        for (k, c) in self.buckets.iter().enumerate() {
            seen += *c as u64;
            if seen >= target { return Self::edge_of(k); }
        }
        self.max
    }

    /// Fold `o`'s samples into this histogram (the `scale` lanes merge one
    /// histogram per thread).
    pub fn absorb(&mut self, o: &Tail) {
        for (a, b) in self.buckets.iter_mut().zip(o.buckets.iter()) {
            *a += *b;
        }
        self.min = self.min.min(o.min);
        self.max = self.max.max(o.max);
        self.n += o.n;
    }
}

/// Run `body` `iters` times, timing each call; `#[inline(never)]` as [`batch`].
#[inline(never)]
pub fn batch_tail<F: FnMut()>(iters: u64, mut body: F) -> Tail {
    let mut t = Tail::new();
    for _ in 0..iters {
        let a = rdtime();
        body();
        let b = rdtime();
        t.record(b.wrapping_sub(a));
    }
    t
}

/// Ticks → ns, for a single sample rather than a batch average.
pub fn ticks_to_ns(ticks: u64) -> u64 {
    scale_ticks(ticks, 1)
}

// ── Heap growth and process creation ───────────────────────────────────────

/// `brk` steps per batch. Each grows the heap by one page.
pub const N_BRK: u64 = 200;

/// fork + immediate child exit + parent reap, per batch. Low because process
/// creation is the most expensive thing either kernel does here.
pub const N_PROC: u64 = 40;

/// The `brk` and fork lanes: process creation is among the most expensive things either kernel does.
pub trait Proc {
    /// Grow the heap by `delta` bytes: Linux moves the program break, AzOS (no break) maps `delta`
    /// bytes. `Err` on refusal. Growth only: a kernel keeping pages on shrink would answer a
    /// regrow for free.
    fn brk_grow(&self, delta: u64) -> Result<u64, i64>;

    /// Time-protect this process's switches, or stop (`tp-pingpong`). AzOS
    /// answers `Ok`: the protection is its topology row, not a call.
    fn time_protect_self(&self, on: bool) -> Result<(), i64>;

    /// Fork a peer. `Some(true)` in the child, `Some(false)` in the parent,
    /// `None` if the fork failed. Unlike [`Ipc::spawn_peer`], the child
    /// **returns** to do its own work rather than being handed a role.
    fn spawn_peer_raw(&self) -> Option<bool>;

    /// Terminate the child process. Never returns.
    fn exit_child(&self) -> !;

    /// Fork; the child exits; the parent reaps that child before returning (fork, the child's
    /// teardown, the reap).
    ///
    /// The child's exit is inside the timed window: `Ok` only once a targeted non-blocking reap
    /// answered with that child's id, anything else is `Err` and the lane reports no number.
    /// Polling once for any finished child let the children run after the batch on a scheduler
    /// that kept the parent running (`bench-minimal`).
    ///
    /// The same operation as [`fork_exit_wait`](Proc::fork_exit_wait), implemented by it; the two
    /// lanes repeat each other and differ only by noise.
    fn fork_exit(&self) -> Result<(), i64>;

    /// Fork; the child exits; the parent reaps it.
    ///
    /// Both sides poll with `WNOHANG` and yield between attempts: Linux's `wait4` blocks by
    /// default and AzOS's `wait` is `WNOHANG` and cannot block, so timing one against the other
    /// would pit a sleep against a spin.
    ///
    /// The number is fork + the scheduler getting round to the child + exit + reap, scheduler
    /// dependent on both sides.
    ///
    /// "No child finished yet" is `0` from Linux's `wait4(WNOHANG)` and `-1` from AzOS's `wait`;
    /// a shared "not positive" test would swallow Linux's real `-1` (no children) and spin to
    /// the bound instead of failing. Each implementation checks its own sentinel.
    fn fork_exit_wait(&self) -> Result<(), i64>;
}

// ── vDSO ───────────────────────────────────────────────────────────────────
//
// The only lane that measures what it costs not to enter the kernel. Both systems publish a
// read-only page the program reads without an `ecall`. Calling `clock_gettime` as a syscall on
// Linux would pit our page read against their trap, so `__vdso_clock_gettime` is resolved for
// real (auxiliary vector and vDSO ELF, without libc). The Linux vDSO returns a `timespec`; ours
// does the same conversion through `vdso_now_ns`, so both deliver the same product.

/// vDSO clock reads per measured batch.
pub const N_VDSO: u64 = 2000;

/// Spawns per `spawn+wait` batch: as [`N_PROC`], process start is the
/// expensive end of what either kernel does here.
pub const N_SPAWN: u64 = 40;
/// The sleep between two reap polls of `spawn+wait`, both sides. A sleep, not a yield: AzOS
/// starts the child at its row's priority (TOOLBOX.ELF `best_effort`, 26) below the bench's 16,
/// and a yield never hands the hart down (polling with yields never saw the child finish on
/// `-smp 1`).
pub const SPAWN_NAP_NS: u64 = 50_000;
/// Write-then-read round trips per `pipe-rw` batch.
pub const N_PIPE: u64 = 2000;
/// Create-and-close pairs per `pipe+close` batch.
pub const N_PIPE_OPEN: u64 = 400;
/// Bytes per `pipe-rw` round trip: one small message, under both kernels'
/// atomic-write bound (AzOS `azos_bytepipe::PIPE_BUF`, Linux `PIPE_BUF`).
pub const PIPE_MSG: usize = 64;

/// Threads of one process: the primitives the thread lanes are built from. AzOS:
/// `SYS_THREAD_CREATE` / `SYS_THREAD_EXIT` / `SYS_FUTEX_WAIT` / `SYS_FUTEX_WAKE`. Linux: raw
/// `clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM |
/// CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)`, `exit` and private `futex`, which is what
/// musl's `pthread_create`/`pthread_join` reduce to. Associated functions, not methods: thread
/// bodies have no ABI value.
pub trait Threads {
    /// What a futex wait on a word that differs answers (`Again`, `-EAGAIN`).
    const AGAIN: i64;
    /// Start `entry` as a thread of this process on the stack whose 16-byte
    /// aligned top is `stack_top`. `ctid` holds a non-zero value until the
    /// thread's exit clears it (and wakes it). Positive, or a negative error.
    fn thread_spawn(entry: extern "C" fn() -> !, stack_top: usize, ctid: &'static core::sync::atomic::AtomicU32) -> i64;
    /// End the calling thread only.
    fn thread_exit() -> !;
    /// Wait while `*w == val` (no timeout).
    fn futex_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64;
    /// Wake at most `n` waiters on `w`.
    fn futex_wake(w: &core::sync::atomic::AtomicU32, n: u32) -> i64;
    /// Wait while a thread's clear-tid word `w` holds `val`: the word its exit
    /// clears and wakes. Linux wakes it with a SHARED futex wake, which a
    /// private waiter does not see (the keys differ), so the join waits
    /// shared there; AzOS has one kind.
    fn join_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64;
    /// Give up the CPU from a thread body (`sched_yield` / AzOS yield): the
    /// same call as [`Abi::yield_now`], callable without the ABI value.
    fn thread_yield();
}

/// What the `sched` lanes need beyond [`Threads`]: a clock and an absolute sleep a thread body can call, and the real-time declaration. Associated functions, as thread bodies have no ABI value.
pub trait Sched {
    /// The clock the sleep below is defined on (AzOS vDSO ns clock, Linux `CLOCK_MONOTONIC`).
    fn now_ns() -> u64;
    /// Sleep to the absolute `deadline_ns` of [`Sched::now_ns`].
    fn sleep_until_ns(deadline_ns: u64);
    /// Put the calling thread in the kernel's real-time class at `prio` (AzOS `SYS_SCHEDCTL` on the row's `time` warrant, Linux `SCHED_FIFO`). `Err` is the kernel's word.
    fn declare_rt(prio: u32) -> Result<(), i64>;
    /// [`Shell::fd_read`], [`Shell::fd_write`] and [`Shell::fd_close`] callable from a thread body.
    fn fd_read(fd: u64, buf: &mut [u8]) -> isize;
    fn fd_write(fd: u64, buf: &[u8]) -> isize;
    fn fd_close(fd: u64);
}

/// What the `scale` lanes need beyond [`Threads`], as associated functions because their thread
/// bodies have no ABI value.
pub trait Scale {
    /// One page every thread of this process maps, on whose words a futex is
    /// keyed by the object and not by the address: AzOS a shm region
    /// (`SYS_MO_CREATE` + `SYS_MO_MAP`, keyed `(region, offset)` through the
    /// region table, `MEMOBJS`), Linux `MAP_SHARED | MAP_ANONYMOUS` with the
    /// futex calls WITHOUT `FUTEX_PRIVATE_FLAG` (keyed by the shmem page).
    /// Its address, touched.
    fn shared_page() -> Result<usize, i64>;
    /// Wake at most `n` waiters on a word of [`Scale::shared_page`].
    fn shared_wake(w: &core::sync::atomic::AtomicU32, n: u32) -> i64;
    /// Wait while a word of [`Scale::shared_page`] holds `val` (no timeout).
    fn shared_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64;
    /// One map cycle: a one-page shared object created, mapped, written once
    /// and unmapped. AzOS: `SYS_MO_CREATE`, `SYS_MO_MAP`, a store,
    /// `SYS_MO_UNMAP` (each takes `MEMOBJS`; the map moves its epoch). Linux:
    /// `mmap(MAP_SHARED | MAP_ANONYMOUS)`, a store (the shmem page), `munmap`.
    /// 0, or the first negative return.
    fn map_cycle() -> i64;
    /// The CPU the calling thread runs on ([`Abi::current_cpu`] without the
    /// ABI value); a system call, so only ever outside a timed span.
    fn cpu_now() -> Option<u64>;
    /// The cheapest system call ([`Abi::null_syscall`] without the ABI
    /// value): the `scale floor` control, which takes no lock that the
    /// threads of a process share.
    fn floor_call();
}

/// Resolving a handle this task already holds, in its own table: AzOS `SYS_CAP_INFO` on the
/// bench endpoint capability, Linux `fcntl(fd, F_GETFD)` on a held descriptor (`fdget` under
/// RCU). One syscall whose work is the handle table's read side, which is what QSBR on the
/// capability tables moves.
pub trait Handles {
    /// Acquire the handle the lane resolves. `Err` if there is none.
    fn handle_setup(&self) -> Result<u64, i64>;
    /// Resolve it once; negative on failure.
    fn handle_lookup(&self, h: u64) -> i64;
    /// Drop what `handle_setup` acquired.
    fn handle_release(&self, h: u64);
}

/// Groups of processes the kernel shares the CPU between as units: AzOS Domains, Linux cgroup v2 groups (`cpu.weight`, `cpu.max`). The `domain-share` and `domain-cap` lanes.
pub trait Domains {
    /// Make the control usable (Linux mounts cgroup v2 and enables the `cpu` controller). `Err`: this kernel has no such control, and the lanes print that and no number.
    fn domain_prepare(&self) -> Result<(), i64>;
    /// Create group `g` (idempotent) with CPU `weight` and a ceiling of `cap_pct` percent of one CPU (0 = none).
    fn domain_group(&self, g: u8, weight: u32, cap_pct: u32) -> Result<(), i64>;
    /// Move the calling process into group `g`; its later forks inherit it.
    fn domain_enter(&self, g: u8) -> Result<(), i64>;
    /// An id the kernel gives the caller's group: equal for two processes only if they share it.
    fn domain_id(&self) -> Option<u64>;
    /// Print the kernel configuration the comparison depends on.
    fn domain_config(&self);
}

/// Iterations of the thread lanes.
pub const N_THR: u64 = 200;

/// The user shell's two primitives, starting a program by path and the pipe between two of them.
///
/// Process start has posix_spawn's shape on both sides, with no copy of the address space: AzOS
/// `SYS_SPAWN_EX` of `TOOLBOX.ELF` as `--exit` (read, hash for the seccomp digest binding, load),
/// Linux `clone(CLONE_VM | CLONE_VFORK)` + `execve` of this binary with `--exit`. Both reap with
/// WNOHANG polls and a [`SPAWN_NAP_NS`] sleep. The images differ (Linux has no toolbox): read
/// the two numbers with their sizes beside them.
///
/// The pipe is used within one task (write, then read back), so the lane prices two syscalls
/// and the copy, not a wake-up.
pub trait Shell {
    /// Start the side's exit-at-once program and reap it. `Err` carries the
    /// errno, or a `-200x` code from the reap loop.
    fn spawn_wait(&self) -> Result<(), i64>;
    #[cfg(feature = "azos")]
    fn spawn_variants(&self);
    /// A new pipe: `(read end, write end)`.
    fn pipe_open(&self) -> Result<(u64, u64), i64>;
    /// Write `buf` into `w`, then read the same number of bytes from `r`.
    fn pipe_rw(&self, r: u64, w: u64, buf: &mut [u8]) -> Result<(), i64>;
    /// Close both ends.
    fn pipe_close(&self, r: u64, w: u64);
    /// One `read` on a descriptor: bytes read, or a negative error (AzOS
    /// answers an empty pipe with `Again`-class codes; callers retry).
    fn fd_read(&self, fd: u64, buf: &mut [u8]) -> isize;
    /// One `write` on a descriptor: bytes written, or a negative error.
    fn fd_write(&self, fd: u64, buf: &[u8]) -> isize;
    /// Close one end of a pipe from [`Shell::pipe_open`].
    fn fd_close(&self, fd: u64);
    /// Open the side's own executable read-only, read 64 bytes, close it (AzOS `/fat/VSBENCH.ELF`
    /// through `Cap<File>` 563/564/566; Linux `/init`, the same binary in its initramfs): the
    /// open file description is on this path.
    fn file_open_read_close(&self, buf: &mut [u8]) -> Result<(), i64>;
    /// `dup` a held descriptor and close the duplicate (two
    /// descriptors on one description). `None` where a side offers no `dup`:
    /// the native AzOS side, which has no descriptor numbers.
    fn file_dup_close(&self, fd: u64) -> Option<Result<(), i64>>;
    /// The descriptor `file_dup_close` duplicates: the side's executable,
    /// opened read-only; closed with `pipe_close(fd, fd)`'s single half.
    fn file_hold(&self) -> Result<u64, i64>;
    fn file_release(&self, fd: u64);
    /// Create the side's RAM-backed 64-byte file for `tmp-ord`
    /// (AzOS `/tmp/captest.d/VSB.TMP`, tmpfs, through the autorun row's
    /// scratch tree grant; Linux `/vsb.tmp` in its initramfs root). Once, untimed.
    fn tmp_setup(&self) -> Result<(), i64>;
    /// Open that file read-only, read its 64 bytes, close it — the
    /// open file description's whole life with no disk under it. `file-ord`
    /// reads `/fat` on AzOS (FAT32 over virtio-blk) and the initramfs on
    /// Linux, so its gap is mostly the disk; this lane is RAM on both sides.
    fn tmp_open_read_close(&self, buf: &mut [u8]) -> Result<(), i64>;
    /// Make the side's DISK file system writable (AzOS: `/fat`,
    /// FAT32 over virtio-blk, nothing to do; Linux: devtmpfs, then the same
    /// kind of FAT32 image on its own virtio-blk disk mounted `vfat` at
    /// `/mnt`). Once, untimed.
    fn disk_setup(&self) -> Result<(), i64>;
    /// `file-write`: create-or-truncate the disk file, write `data`,
    /// `fsync` it when asked, close it.
    fn disk_write_close(&self, data: &[u8], fsync: bool) -> Result<(), i64>;
}

/// The kernel's user-memory accesses (`uaccess`): calls
/// whose kernel work is a read or a write of the caller's memory, the same
/// call with the same semantics on both sides. AzOS's native ABI returns
/// results in registers by design, so no native call writes a small block
/// and does nothing else; the write side is measured through `read`, whose
/// last step is the copy out.
pub trait Uaccess {
    /// What [`Uaccess::ua_get`] answers (`Again`, `-EAGAIN`).
    const UA_AGAIN: i64;
    /// What [`Uaccess::ua_cstr`] answers (`NotFound`, `-ENOENT`).
    const UA_NOT_FOUND: i64;
    /// A futex wait on `w` expecting `wrong`, which `w` does not hold: the kernel reads the 4-byte
    /// word, compares and answers `Again`.
    fn ua_get(&self, w: &core::sync::atomic::AtomicU32, wrong: u32) -> i64;
    /// `stat` of `path` (NUL-terminated) whose first component does not exist: the kernel copies
    /// the whole string in, then the lookup stops at once.
    fn ua_cstr(&self, path: &[u8]) -> i64;
    /// Create the RAM file `ua_read` reads, [`UA_FILE_BYTES`] long. Untimed.
    fn ua_file_setup(&self) -> Result<(), i64>;
    /// Open the file, read `buf.len()` bytes from its start, close.
    fn ua_read(&self, buf: &mut [u8]) -> Result<(), i64>;
    /// `file-read-1m`: a RAM file that holds `data`, left open. Untimed.
    fn ua_big_open(&self, data: &[u8]) -> Result<u64, i64>;
    /// Fill `buf` from the file's start, in one call where the kernel takes the whole count.
    fn ua_big_read(&self, h: u64, buf: &mut [u8]) -> Result<(), i64>;
    /// Close it and empty the file.
    fn ua_big_close(&self, h: u64);
}

/// `uaccess`: iterations per lane.
pub const N_UA: u64 = 400;
/// `uaccess-read-*`: the RAM file's size (the largest read).
pub const UA_FILE_BYTES: usize = 64 * 1024;
/// `file-read-1m`: bytes per read.
pub const UA_BIG_BYTES: usize = 1024 * 1024;
/// `file-read-1m`: reads per batch.
pub const N_UA_BIG: u64 = 40;

/// `file-write`: iterations of create/truncate + write 4 KiB + close.
pub const N_DISK: u64 = 40;
/// Bytes per `file-write` iteration.
pub const DISK_WRITE_BYTES: usize = 4096;

/// `file-ord`: iterations of open + read 64 B + close.
pub const N_FILE: u64 = 200;
/// `file-dup`: iterations of dup + close.
pub const N_DUP: u64 = 400;

/// Operations each system offers by two paths, the vDSO page and the trap.
///
/// The figure that matters is their ratio, what the vDSO buys on that system: it cancels the
/// trap cost, which differs per kernel.
///
/// `None` means the system does not offer the operation by this path, and is reported as such
/// (the Linux vDSO serves `clock_gettime`, `gettimeofday`, `clock_getres` and `getcpu`; ours the
/// clock and the kernel version).
pub trait Vdso {
    /// `false` if the vDSO could not be located. Then no number is reported,
    /// rather than one that would measure something else.
    fn vdso_ready(&self) -> bool;

    /// Clock, via the page.
    fn clock_vdso(&self) -> u64;
    /// The same clock, via the trap.
    fn clock_syscall(&self) -> u64;

    /// CPU identity, via the page. `None` if not offered.
    fn cpu_vdso(&self) -> Option<u64>;
    /// The same identity, via the trap. `None` if not offered.
    fn cpu_syscall(&self) -> Option<u64>;
}

/// Random bytes from the kernel's generator. Each call fills `buf` whole or reports `false`.
pub trait Random {
    /// `false`: the source is not offered; no number is reported.
    fn random_open(&self) -> bool;
    fn random(&self, buf: &mut [u8]) -> bool;
}

pub const N_RANDOM_16: u64 = 2000;
pub const N_RANDOM_4K: u64 = 200;
pub const RANDOM_4K: usize = 4096;

/// Two draws that differ and are not all zero: what a stubbed source cannot pass.
pub fn draws_differ(a: &[u8], b: &[u8]) -> bool {
    a != b && a.iter().any(|&x| x != 0) && b.iter().any(|&x| x != 0)
}

// ── Context switching under load ───────────────────────────────────────────
//
// `sched-yield` yields with a single runnable task: the cost of the mechanism, the easy case.
// What decides a control loop's deadline is how long it takes to run again when other tasks
// are ready (selection, a real context switch, the dispatch policy), where the two schedulers
// differ. This lane measures the cost per yield with `N_LOAD_PEERS` runnable competitors.

/// Runnable competitors during the measurement. Four resembles a robot's
/// profile — control loop, sensors, telemetry, network — without saturating.
pub const N_LOAD_PEERS: u64 = 4;

/// Yields measured with the competitors running.
pub const N_LOAD_YIELDS: u64 = 500;

/// Yields each competitor performs before exiting: oversized so it outlives the measurement (a
/// competitor finishing early drops the load mid-batch, one finishing late spoils nothing).
pub const N_LOAD_PEER_ITERS: u64 = 200_000;

/// Yields the measurer spends before its batch so every competitor has run its prelude (the
/// timestamp buffer is touched there) and is in the ready queue; assuming one is enough
/// presumes the round-robin order under test.
pub const N_LOAD_WARMUP: u64 = 8;

/// Yields each competitor timestamps (one `u32` tick delta per yield): the instrument behind
/// `yield-switch`.
///
/// The measurer's own counter says only that it switched on every yield; how many competitor
/// yields ran between two of its yields decides what one `switch-loaded` op contains, and the
/// schedulers need not agree. Each competitor stamps its first `N_LOAD_PEER_STAMPS` yields,
/// learns the measurer's window afterwards through a pipe and reports how many of its yields
/// fell inside it; a count that does not reach the window's end is a lower bound. 16 KiB per
/// competitor, touched before its first yield, the same work on both sides.
pub const N_LOAD_PEER_STAMPS: usize = 4096;

// ── Network: local UDP round trip ──────────────────────────────────────────
//
// UDP and not TCP: TCP would compare congestion algorithms, Nagle and window sizes, not the
// mechanism; a datagram out and back measures the stack (syscall, IP, delivery, waking the
// receiver). Local and not over the wire: a NIC would measure the emulated driver and the host
// bridge, which belong to neither kernel.

/// Round trips measured. Low because each is four syscalls and two wakes.
pub const N_NET: u64 = 200;

/// After this many tries with nothing received, give up. Each turn yields the
/// CPU, so the budget is in yields, not time: under a loaded emulator a
/// wall-clock deadline would produce false negatives.
pub const NET_POLL_BUDGET: u64 = 200_000;

/// Bytes per datagram. Deliberately small: what matters is the cost of the
/// path, not of the copy.
pub const NET_PAYLOAD: usize = 32;

/// The byte of [`Net::net_stop_echo`]'s datagram; the measured payload is
/// `0xA5`, so the echo can tell them apart by the first byte.
pub const NET_STOP: u8 = 0x5A;

/// UDP round trip against a local peer.
pub trait Net {
    /// `false` if the system cannot set the pair up; then no number is
    /// reported.
    fn net_ready(&self) -> bool;

    /// Set the pair up: create the local socket bound to `local_port` and connect it to the peer
    /// at `peer_port`. `Err(code)` names which step failed: -1 no IP, -2 socket, -3 bind,
    /// -4 connect.
    fn net_setup(&self, local_port: u16, peer_port: u16) -> Result<(), i64>;

    /// Send `NET_PAYLOAD` bytes and wait for the reply. `None` if it did not
    /// arrive within budget.
    fn net_round_trip(&self) -> Option<usize>;

    /// Echo side: receive and send back, `n` times. For the child.
    fn net_echo(&self, n: u64);

    /// Stop the echo started by [`Net::net_echo`]: one datagram whose bytes are all [`NET_STOP`].
    /// An echo outliving the lane sat in `switch-loaded`'s window as a sixth runnable task on
    /// both kernels.
    fn net_stop_echo(&self);

    /// NIC egress lane: a UDP socket connected to the limited broadcast
    /// `255.255.255.255:9` (discard). Broadcast needs no ARP, so the lane
    /// never depends on received frames being processed. `Err` as for
    /// `net_setup`. Default: not implemented, no number.
    fn egress_setup(&self) -> Result<(), i64> { Err(-1) }

    /// Send one `NET_PAYLOAD`-byte datagram on the egress socket. `false`
    /// when the kernel refused it (no NIC, or its TX ring was full).
    fn egress_send(&self) -> bool { false }

    /// Send the first `len` bytes of [`PPS_DATA`] on the egress socket, or `false` when the kernel took nothing.
    fn egress_send_len(&self, _len: usize) -> bool { false }

    /// TCP bulk lanes: the TCP port of the host peer
    /// (`tools/bench/vsbench_tcp_peer.py`), reached at [`TCP_HOST_IP`] through QEMU
    /// user networking. Only the TCP pass of `tools/bench/vsbench_compare.sh` boots
    /// with a NIC and hands one over (AzOS: `/fat/VSBTCP.TXT`, Linux:
    /// `VSBENCH_TCP_PORT=` in init's environment); `None` everywhere else,
    /// and then the lanes print why they have no number.
    fn tcp_peer_port(&self) -> Option<u16> { None }

    /// Open a TCP stream to `TCP_HOST_IP:port`. `Err` as for `net_setup`:
    /// -2xxx socket, -4xxx connect.
    fn tcp_open(&self, _port: u16) -> Result<(), i64> { Err(-1) }

    /// Non-blocking send on the stream: bytes taken (> 0), 0 when the stack
    /// took nothing now (window or buffer full), < 0 on error.
    fn tcp_send(&self, _buf: &[u8]) -> isize { -1 }

    /// Non-blocking receive: bytes read (> 0), 0 when nothing is there yet,
    /// < 0 on error or when the peer closed.
    fn tcp_recv(&self, _buf: &mut [u8]) -> isize { -1 }

    /// Close the stream opened by [`Net::tcp_open`].
    fn tcp_close(&self) {}

    /// `nicq` lanes: take the second NIC's queue for this program, [`NICQ_SLOTS`] frames each way: `QUEUE_NICQ_ATTACH` on AzOS, an
    /// `AF_XDP` socket in copy mode on Linux. The NIC's MAC. `Err(-1)`: this boot has no such queue; else the step that failed.
    fn nicq_open(&self) -> Result<[u8; 6], i64> { Err(-1) }

    /// Put `frame` on the transmit ring. `false`: it is full.
    fn nicq_push(&self, _frame: &[u8]) -> bool { false }

    /// Get what was pushed sent, with a call only when the kernel asked for one.
    fn nicq_flush(&self) {}

    /// The kernel handed every pushed frame to the NIC.
    fn nicq_all_sent(&self) -> bool { false }

    /// Take the oldest received frame: where it lies in `buf`. `None` when there is none.
    fn nicq_pop(&self, _buf: &mut [u8; NICQ_BUF]) -> Option<(usize, usize)> { None }

    /// Sends of the current stream the kernel refused without closing it,
    /// which `tcp_send` answered as 0 (AzOS: the NIC's TX ring full).
    fn tcp_send_refused(&self) -> u64 { 0 }
}

/// A decimal port from a file or an environment value: digits up to the
/// first non-digit; `None` for no digits, 0, or more than 65535.
pub fn parse_port(src: &[u8]) -> Option<u16> {
    let mut v = 0u32;
    let mut any = false;
    for &b in src {
        if !b.is_ascii_digit() { break; }
        v = v * 10 + (b - b'0') as u32;
        if v > u16::MAX as u32 { return None; }
        any = true;
    }
    if any && v != 0 { Some(v as u16) } else { None }
}

/// Bytes each TCP bulk lane moves, one way.
pub const TCP_BULK_BYTES: u64 = 4 << 20;

/// Bytes handed to one `send`, and the size of one `recv` buffer, on both
/// sides. What a kernel takes per call is its own (AzOS copies at most 1460
/// per `send` and 4096 per `recv`); the application asks the same on both.
pub const TCP_CHUNK: usize = 16 * 1024;

/// QEMU user networking's address for the host (`-netdev user`).
pub const TCP_HOST_IP: [u8; 4] = [10, 0, 2, 2];

/// Give a TCP bulk lane up after this long without a byte of progress, in
/// guest nanoseconds (under `-icount shift=0`, instructions).
pub const TCP_STALL_NS: u64 = 4_000_000_000;

/// The request a lane sends first: one of these, then the byte count as a
/// big-endian `u32`. `TX`: the guest sends the bytes and the peer answers
/// [`TCP_DONE`] once it has read them all. `RX`: the peer sends them.
pub const TCP_CMD_TX: u8 = b'S';
pub const TCP_CMD_RX: u8 = b'R';
pub const TCP_DONE: u8 = b'K';

/// Datagrams timed by the NIC egress lane. Each one leaves through the NIC:
/// syscall, UDP/IP, and the driver's descriptor + notify.
pub const N_EGRESS: u64 = 1000;

/// Frames of one sustained-rate lane (`net-pps-*`).
pub const N_PPS: u64 = 5_000;
/// UDP payload of a 64-byte frame and of a 1518-byte one, FCS included: Ethernet, IPv4 and UDP headers off.
pub const PPS_SMALL: usize = 18;
pub const PPS_FULL: usize = 1472;
pub static PPS_DATA: [u8; PPS_FULL] = [0x5A; PPS_FULL];

/// The NIC whose other end is the frame source (`tools/bench/vsbench_nicq.sh`): a lane on another one would measure something else.
pub const NICQ_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x57];
/// Slots of each ring of the `nicq` lanes, and frames between two flushes.
pub const NICQ_SLOTS: usize = 64;
pub const NICQ_BATCH: u64 = 32;
/// Room for a received slot: a descriptor and the longest frame.
pub const NICQ_BUF: usize = 1536;
/// EtherType of the `nicq` lanes and their frame source, `tools/bench/vsbench_l2_source.py` (IEEE local experimental 2).
/// The byte after it is one of `NICQ_*` below; in [`NICQ_DATA`] a big-endian sequence number follows.
pub const NICQ_ETHERTYPE: [u8; 2] = [0x88, 0xb6];
/// Ask the source for frames, as fast as it can send them, until [`NICQ_STOP`].
pub const NICQ_START: u8 = b'S';
pub const NICQ_STOP: u8 = b'E';
pub const NICQ_DATA: u8 = b'D';
/// A 64-byte frame, its FCS left to the NIC.
pub const NICQ_FRAME: usize = 60;
