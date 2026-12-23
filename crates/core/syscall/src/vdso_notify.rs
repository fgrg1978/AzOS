// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Syscall edge for the vDSO map and the futex calls. A shared-memory futex key is the region plus the word's offset.

#[cfg(not(feature = "use-robot"))]
use crate::no_robot::{robot as azos_robot};
use azos_ipc::memobj;
use azos_sched::{current_proc_tid, futex, futex_table, UserPtr};
use core::sync::atomic::{AtomicU64, Ordering};
use azos_abi::error::Status;

use azos_abi::sensor_sample::instance::{ENCODER, ODOM};

/// A hart past this charges nothing instead of indexing off the end. Gate canary `vdso-8cpu-canary`: eight, so later CPUs keep `cpu_time` 0.
const TICK_HARTS: usize = if cfg!(feature = "vdso-8cpu-canary") { 8 } else { azos_limits::NR_CPUS };
static LAST_TICK: [AtomicU64; TICK_HARTS] = [const { AtomicU64::new(0) }; TICK_HARTS];

/// The time since `hart`'s previous timer interrupt, which becomes the CPU time
/// of the task found running; 0 for the first interrupt of a hart and for a
/// clock that went back.
pub fn tick_interval(hart: usize, now: u64) -> u64 {
    let last = match LAST_TICK.get(hart) {
        Some(a) => a.swap(now, Ordering::Relaxed),
        None => now,
    };
    if last == 0 || now < last { 0 } else { now - last }
}

/// Fill `buf` with sensor type `t` in the `Sensor` interface's record format,
/// from interrupt context, with its acquisition time (vDSO-clock ns, the stamp
/// of the integration tick behind both wheel readings).
/// `None` for a type `sensor_host::isr_sampled` refuses.
fn sample_isr(t: u32, buf: &mut [u8; azos_mm::vdso::VDSO_SENSOR_DATA_MAX]) -> Option<(usize, u64)> {
    let reading = match t {
        ENCODER => azos_robot::encoder_read_stamped(),
        ODOM => azos_robot::odom_get_stamped(),
        _ => return None,
    };
    let ((a, b), acq) = azos_abi::sensor_sample::wheel_reading(reading)?;
    buf[0..8].copy_from_slice(&a.to_le_bytes());
    buf[8..16].copy_from_slice(&b.to_le_bytes());
    Some((16, azos_time::vdso_ns(acq)))
}

/// Refresh the per-task page of the task running on this hart, and give the
/// clock discipline its tick. Called from the timer interrupt on every hart,
/// next to `vdso_update`.
///
/// Charges the interval since this hart's previous interrupt to the task it
/// finds running — sampled accounting, exact only to a tick — and copies the
/// scheduler's counters and the bound sensors. A task that never mapped its
/// page costs one table load here.
pub fn vdso_task_tick(now: u64) {
    // The clock discipline's slice of the wall clock's slew (a flag read when
    // nothing is standing), whatever runs on this hart.
    crate::clock::tick();
    let Some(f) = azos_sched::scheduler::current_task_vdso_facts() else { return };
    let cpu_delta = tick_interval(f.hart, now);
    azos_mm::vdso::task_page_publish(
        &azos_mm::vdso::TaskFacts {
            idx: f.idx,
            tid: f.tid,
            cpu_delta,
            switches_voluntary: f.switches_voluntary,
            switches_preempted: f.switches_preempted,
            syscalls: f.syscalls,
            ready_site: f.ready_site as u32,
            now,
        },
        &sample_isr,
    );
}

/// `DOMAIN_VDSO_MAP`: map the caller's per-task page read-only and
/// return its user address. Idempotent while the mapping stands.
pub fn sys_vdso_task_map() -> i64 {
    let Some(f) = azos_sched::scheduler::current_task_vdso_facts() else {
        return Status::Invalid.to_syscall_ret();
    };
    let user_pt = azos_sched::current_user_pt();
    if user_pt == 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let Some(claim) = azos_mm::vdso::task_page_claim(f.idx, f.tid) else {
        return Status::NoMemory.to_syscall_ret();
    };
    azos_mm::vdso::task_page_set_label(f.idx, f.tid, azos_sched::domain::label(azos_sched::task_domain(f.idx)));
    if let Some(va) = claim.mapped_va {
        // Still mapped in THIS address space (an exec replaced it otherwise).
        if azos_mm::vmm::user_frame(user_pt, va) == Some(claim.phys) {
            return va as i64;
        }
    }
    let grant = crate::phys_map::Grant { pa: claim.phys, pages: 1, write: false, mem: azos_arch_api::MemType::WB };
    match crate::phys_map::map_user(&grant) {
        Some(va) => {
            azos_mm::vdso::task_page_set_va(f.idx, f.tid, va);
            va as i64
        }
        None => Status::NoMemory.to_syscall_ret(),
    }
}

/// A task ends: its per-task page leaves the address space it was mapped in.
/// The page is the pool slot's, and the slot goes to another task whose claim
/// zeroes the frame and makes it theirs; a thread-group member's record outlives
/// the member in the group's space, where the next owner's counters and sensor
/// samples would show. Called with the dying task current.
///
/// Canary `vdso-page-kept-canary`: the record stays.
pub fn release_task_page(tid: u32) {
    if cfg!(feature = "vdso-page-kept-canary") {
        return;
    }
    let Some(f) = azos_sched::scheduler::current_task_vdso_facts() else { return };
    if f.tid != tid {
        return;
    }
    if let Some((phys, va)) = azos_mm::vdso::task_page_take_va(f.idx, tid) {
        crate::phys_map::unmap_user(va, phys, 1);
    }
}


/// The kernel's wake of a shared word and its doorbells (`azos_ipc::port`):
/// below the device hosts, which wake their queues' readers through it.
pub use azos_ipc::port::{notify_wake_kernel, ring_word, wake_word};

/// The futex key of the aligned word at `uaddr`, and whether the word lives
/// in a shm region the caller's process maps. The key of such a word is
/// (region, offset), never an address, so two tasks that map the region at
/// different addresses meet on it; any other word is keyed by the process
/// (what its threads share).
///
/// The region is found from the process's RECORDED MAPPING of it
/// (`memobj_resolve_mapped`), not from a `Cap<Shm>` handle: a mapping is
/// only ever recorded by `SYS_MO_MAP`, which demands `READ` on the
/// capability, so the authority is the same; and capabilities MOVE
/// (`cap_store::move_cap`), so a creator that gives its region to a peer
/// keeps the mapping and loses the handle. Asked on every call, so a
/// released mapping stops resolving at once.
///
/// For the calls that check nothing at the word (a wake, a requeue's target);
/// a call that compares the word takes its key from [`futex_look`].
fn futex_word(uaddr: u64) -> Result<(futex::Key, bool), i64> {
    if uaddr & 3 != 0 {
        return Err(Status::Invalid.to_syscall_ret());
    }
    if let Some(key) = shm_key(uaddr) {
        return Ok((key, true));
    }
    futex::private_key(uaddr)
        .map(|key| (key, false))
        .ok_or(Status::Fault.to_syscall_ret())
}

/// The key AND the value of the 4-aligned futex word at `uaddr`, from ONE look
/// (`azos_sched::futex::Look`; front futex-single-section): with `shared`, a
/// word of a shm region the caller's process maps is keyed as [`futex_word`]
/// keys it and read through the kernel's map of its frame, both from one
/// lookup with the region table held across the load
/// (`memobj_with_mapped_word`: the frame cannot go back to the PMM under the
/// load); any other word, and every word without `shared` (a Linux futex with
/// `FUTEX_PRIVATE_FLAG`), is the process's private key and a user read.
/// `None`: the word cannot be read.
///
/// One look, not a key and then a read: between two lookups another thread
/// may map another region at `uaddr`, and a waiter would then be filed under
/// the first region's key against the second region's value, where no waker
/// of the word it checked looks.
pub fn futex_look(uaddr: u64, shared: bool) -> Option<(futex::Key, u32)> {
    use futex::Key;
    if shared {
        let tid = current_proc_tid();
        let shm = memobj::memobj_try_with_mapped_word(tid, uaddr as usize, false, |obj, off, w| {
            (Key::Shared { obj, offset: off as u32 }, w.load(Ordering::Acquire))
        });
        match shm {
            Ok(Some(l)) => return Some(l),
            Ok(None) => {}
            Err(_) => return None,
        }
    }
    let key = futex::private_key(uaddr)?;
    let word = UserPtr::<u32>::new(uaddr);
    // Canary `futex-look-faults-canary`: the look faults the page in under the
    // table lock.
    let v = if cfg!(feature = "futex-look-faults-canary") { word.read() } else { word.read_resident() };
    v.ok().map(|v| (key, v))
}

/// [`futex_look`] answered `None`: with no lock held, wait for the region
/// table and fault the page in. `false` when the word cannot be read at all
/// (`azos_sched::futex::Settle`).
pub fn futex_settle(uaddr: u64) -> bool {
    memobj::memobj_wait_unlocked();
    futex::private_key(uaddr).is_some() && UserPtr::<u32>::new(uaddr).read().is_ok()
}

/// Run `f` on the shm futex word at `uaddr` (process `tid`'s mapping) while it
/// is still the word of `key`, the (region, offset) an earlier lookup gave
/// the operation's key: with the region table held across `f`, as
/// [`azos_ipc::memobj::memobj_with_mapped_word`] (and its `write` checks).
/// `None` when the mapping at `uaddr` now names another word, or none, or the
/// region table is busy ([`keyed_shm_word_settle`] tells them apart with no
/// lock held): a PI step under its key's table hold reads and swaps that key's
/// word or nothing, never the word of a region mapped there since.
///
/// Canary `futex-key-outside-canary`: the identity is not checked.
#[cfg(any(test, feature = "personality-linux"))]
pub fn with_keyed_shm_word<R>(
    tid: u32, uaddr: u64, key: (u32, usize), write: bool, f: impl FnOnce(&core::sync::atomic::AtomicU32) -> R,
) -> Option<R> {
    let any = cfg!(feature = "futex-key-outside-canary");
    memobj::memobj_try_with_mapped_word(tid, uaddr as usize, write, |obj, off, w| {
        (any || (obj, off) == key).then(|| f(w))
    })
    .ok()
    .flatten()
    .flatten()
}

/// A [`with_keyed_shm_word`] that answered `None` under the futex table, with
/// no lock held: can it succeed if tried again? `false` when the mapping at
/// `uaddr` names another word or none, or (for `write`) is not writable.
#[cfg(any(test, feature = "personality-linux"))]
pub fn keyed_shm_word_settle(tid: u32, uaddr: u64, key: (u32, usize), write: bool) -> bool {
    let any = cfg!(feature = "futex-key-outside-canary");
    match memobj::memobj_with_mapped_word(tid, uaddr as usize, write, |obj, off, _| any || (obj, off) == key) {
        Ok(same) => same == Some(true),
        // The word's page is out: reading it through the user's mapping faults
        // it in, and the step can be tried again. Canary `swap-settle-canary`:
        // it cannot, and the step gives up for good.
        Err(_) => !cfg!(feature = "swap-settle-canary") && UserPtr::<u32>::new(uaddr).read().is_ok(),
    }
}

/// One read of the futex word at `uaddr` through the caller's own mapping
/// before a wait takes the futex table (`azos_sched::futex::wait`): a word
/// that cannot be read is refused (`Fault`) and one that does not hold
/// `expected` answered (`Again`: it did not at a point of the call, all
/// `Again` promises) with neither the table nor a look at the mappings,
/// and a word that matches is then at a resolved page for the look under the
/// lock, the look that decides. A shm word is read here through the user's
/// mapping as any other word: which word it is, is the look's to decide.
pub fn futex_precheck(uaddr: u64, expected: u32) -> Result<(), i64> {
    match UserPtr::<u32>::new(uaddr).read() {
        Err(_) => Err(Status::Fault.to_syscall_ret()),
        Ok(v) if v != expected => Err(Status::Again.to_syscall_ret()),
        Ok(_) => Ok(()),
    }
}

/// The answer to a futex operation (the high half of `a1`) this kernel does
/// not have: `Unsupported`. Canary `futex-unknown-op-invalid-canary`:
/// `Invalid`.
const UNKNOWN_FUTEX_OP: i64 = if cfg!(feature = "futex-unknown-op-invalid-canary") {
    Status::Invalid.to_syscall_ret()
} else {
    Status::Unsupported.to_syscall_ret()
};

/// `SYS_FUTEX_WAIT`: `a0 = uaddr`, `a1 = expected`, `a2 = timeout_ns`
/// (0: do not wait, `WAIT_FOREVER`: no limit), `a3` the PI word of `FUTEX_OP_PI_WAIT_REQUEUE`. `0` woken by a
/// `SYS_FUTEX_WAKE` on the same word; `Again` the word did not hold
/// `expected` (nothing blocked); `TimedOut`; `Interrupted` a stop, or the
/// scheduler refused to block (preemption disabled); `Invalid` misaligned;
/// `Fault` unreadable.
pub fn sys_futex_wait(uaddr: u64, a1: u64, timeout_ns: u64, pi: u64) -> i64 {
    use azos_abi::syscall_nr::{futex_op, FUTEX_OP_PI_LOCK, FUTEX_OP_PI_TRYLOCK, FUTEX_OP_PI_WAIT_REQUEUE};
    use azos_sync::pi_futex::PiCmd;
    if uaddr & 3 != 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let (op, expected) = futex_op(a1);
    match op {
        0 => {}
        FUTEX_OP_PI_LOCK => return native_pi(uaddr, expected, PiCmd::Lock { deadline: deadline_after(timeout_ns) }),
        FUTEX_OP_PI_TRYLOCK => return native_pi(uaddr, expected, PiCmd::TryLock),
        FUTEX_OP_PI_WAIT_REQUEUE => return wait_requeue_pi(uaddr, expected, timeout_ns, pi),
        _ => return UNKNOWN_FUTEX_OP,
    }
    if let Err(e) = futex_precheck(uaddr, expected) {
        return e;
    }
    let deadline = deadline_after(timeout_ns);
    // Canary `futex-key-outside-canary`: the key from a lookup before the
    // table's section (the shape before front futex-single-section), the
    // value from the look inside it.
    let early = if cfg!(feature = "futex-key-outside-canary") { futex_word(uaddr).ok().map(|w| w.0) } else { None };
    let look = || futex_look(uaddr, true).map(|(k, v)| (early.unwrap_or(k), v));
    futex::wait(&look, &|| futex_settle(uaddr), expected, deadline)
}

/// The absolute deadline `timeout_ns` from now, in timer ticks (`WAIT_FOREVER`: none).
fn deadline_after(timeout_ns: u64) -> Option<u64> {
    let forever = if cfg!(feature = "futex-zero-forever-canary") { 0 } else { azos_abi::invoke::WAIT_FOREVER };
    (timeout_ns != forever).then(|| {
        azos_time::now().saturating_add(azos_abi::time::ns_to_ticks_ceil(
            timeout_ns,
            azos_time::TIMER_FREQ,
        ))
    })
}

/// A native `FUTEX_OP_PI_*` call on the aligned word at `uaddr`; `flags` is
/// the low half of `a1`: [`FUTEX_PI_FOREIGN`] picks the names threads gave
/// themselves ([`FUTEX_OP_PI_NAME`]) over the native ones, any other bit is
/// `Invalid`. A name means a thread only in the process that wrote it, so a
/// word of a shm region, which another process may write, is `Invalid`.
///
/// [`FUTEX_PI_FOREIGN`]: azos_abi::syscall_nr::FUTEX_PI_FOREIGN
/// [`FUTEX_OP_PI_NAME`]: azos_abi::syscall_nr::FUTEX_OP_PI_NAME
fn native_pi(uaddr: u64, flags: u32, cmd: azos_sync::pi_futex::PiCmd) -> i64 {
    use azos_abi::syscall_nr::FUTEX_PI_FOREIGN;
    use azos_sync::pi_futex::Names;
    let names = match flags {
        0 => Names::Native,
        FUTEX_PI_FOREIGN => Names::Foreign,
        _ => return Status::Invalid.to_syscall_ret(),
    };
    if futex_table::SHARED
        && !cfg!(feature = "pi-native-shared-canary")
        && shm_key(uaddr).is_some()
    {
        return Status::Invalid.to_syscall_ret();
    }
    azos_sync::pi_futex::sys_futex_pi(uaddr, cmd, names)
}

/// The refusals of `FUTEX_OP_PI_WAIT_REQUEUE` and `FUTEX_OP_PI_REQUEUE` on the
/// PI word `pi` of a condition variable on the word `cond`. Native names only,
/// so both words are the process's, as [`native_pi`] requires of its word.
fn cond_pi_check(cond: u64, pi: u64) -> Result<(), i64> {
    if !azos_sync::pi_futex::ENABLED {
        return Err(Status::Unsupported.to_syscall_ret());
    }
    let invalid = Err(Status::Invalid.to_syscall_ret());
    if cond & 3 != 0 || pi & 3 != 0 || cond == pi {
        return invalid;
    }
    if futex_table::SHARED && (shm_key(cond).is_some() || shm_key(pi).is_some()) {
        return invalid;
    }
    Ok(())
}

/// `FUTEX_OP_PI_WAIT_REQUEUE`: sleep on `cond` while it holds `expected`; 0
/// means the caller woke owning `pi`, any other answer owns nothing.
fn wait_requeue_pi(cond: u64, expected: u32, timeout_ns: u64, pi: u64) -> i64 {
    if let Err(e) = cond_pi_check(cond, pi).and_then(|()| futex_precheck(cond, expected)) {
        return e;
    }
    futex::wait_requeue_pi_native(
        &|| futex_look(cond, false),
        &|| futex_settle(cond),
        pi,
        expected,
        deadline_after(timeout_ns),
    )
}

/// `FUTEX_OP_PI_REQUEUE`: the top waiter on `cond` wakes owning `pi` if it
/// was free, up to `nr_requeue` more wait for `pi`. A 32-bit word never holds
/// an `expected` wider than 32 bits: `Again`.
fn cmp_requeue_pi(cond: u64, nr_requeue: u32, pi: u64, expected: u64) -> i64 {
    if let Err(e) = cond_pi_check(cond, pi) {
        return e;
    }
    let Ok(expected) = u32::try_from(expected) else { return Status::Again.to_syscall_ret() };
    futex::cmp_requeue_pi_native(
        &|| futex_look(cond, false),
        &|| futex_settle(cond),
        pi,
        nr_requeue,
        expected,
    )
}

/// `FUTEX_OP_REQUEUE`: wake `nr_wake` waiters of `from` and move up to
/// `nr_requeue` others to `to` when `from` holds `expected`. Both words are
/// keyed as a plain wait keys them; the table refuses keys of two kinds.
/// Answers woken | moved << 32.
fn requeue(from: u64, nr_wake: u32, to: u64, nr_requeue: u64, expected: u64) -> i64 {
    if !futex_table::REQUEUE {
        return Status::Unsupported.to_syscall_ret();
    }
    if from & 3 != 0 || expected > u64::from(u32::MAX) {
        return Status::Invalid.to_syscall_ret();
    }
    let to = match futex_word(to) {
        Ok((k, _)) => k,
        Err(e) => return e,
    };
    let nr_requeue = nr_requeue.min(u64::from(u32::MAX)) as u32;
    let look = || futex_look(from, true);
    match futex::requeue_user(&look, &|| futex_settle(from), to, nr_wake, nr_requeue, Some(expected as u32), &ring_word)
    {
        Ok((woken, moved)) => (u64::from(woken) | u64::from(moved) << 32) as i64,
        Err(e) => e,
    }
}

/// `FUTEX_OP_PI_NAME`: the calling thread's name in foreign PI words
/// (`name`, at most `FUTEX_TID_MASK`; 0 drops it). `a0` must be 0.
fn pi_name(uaddr: u64, name: u32) -> i64 {
    if uaddr != 0 || name > azos_sync::pi_futex::FUTEX_TID_MASK {
        return Status::Invalid.to_syscall_ret();
    }
    if !azos_sync::pi_futex::ENABLED {
        return Status::Unsupported.to_syscall_ret();
    }
    let Some((me, _)) = azos_sched::current_task_slot() else { return Status::NoTask.to_syscall_ret() };
    // Canary `pi-name-unset-canary`: the call answers 0 and names nobody.
    if !cfg!(feature = "pi-name-unset-canary") {
        azos_sync::pi_names::NAMES.set_foreign(me as u32, azos_sync::pi_futex::PiName::new(name));
    }
    0
}

/// Linux's `FUTEX_*_PI` on the aligned word at `uaddr`: with `shared`, a word
/// of a shm region the caller maps is keyed by the region (N10b), so two
/// processes sharing it share one pi_state; any other word by the process.
#[cfg(feature = "personality-linux")]
pub fn futex_pi_linux(uaddr: u64, shared: bool, cmd: azos_sync::pi_futex::PiCmd) -> i64 {
    let names = azos_sync::pi_futex::Names::LinuxTid;
    match shared.then(|| shm_word(uaddr)).flatten() {
        Some(w) => futex::pi_call_key(w.futex_key(), &w, names, cmd),
        None => azos_sync::pi_futex::sys_futex_pi(uaddr, cmd, names),
    }
}

/// A PI word of a shm region, resolved through the caller's process mapping
/// on every access (N10b): a relock after the sleep never trusts a page
/// taken before it, and an unmapped region answers `Fault`. Each access runs
/// with the region table held (`vdso_notify::with_keyed_shm_word`), so the
/// frame cannot change owner under it, and only while the mapping still names
/// the word of `key` (the region and offset the call is keyed by): a region
/// mapped at `uaddr` since answers `Fault`, so the PI state of one key never
/// reads or swaps another key's word. The swap also needs the mapping writable
/// now, a writable object and a page no clone shares, else `Fault`. Its only
/// fault-in is waiting for the region table: only the owner's `SYS_MO_MAP`
/// protect changes a shm mapping's access (no kernel path write-protects one
/// for a while), and a writable mapping has no clone-shared page (the map and
/// the protect break them).
#[cfg(feature = "personality-linux")]
pub(crate) struct ShmPiWord {
    pub(crate) tid: u32,
    pub(crate) uaddr: u64,
    /// `(region, offset)`: the word's identity when the call was keyed.
    pub(crate) key: (u32, usize),
}

#[cfg(feature = "personality-linux")]
impl ShmPiWord {
    pub(crate) fn futex_key(&self) -> futex::Key {
        futex::Key::Shared { obj: self.key.0, offset: self.key.1 as u32 }
    }
}

/// The futex key of the shm word at `uaddr`, when the caller's process maps one there.
fn shm_key(uaddr: u64) -> Option<futex::Key> {
    let (obj, offset) = memobj::memobj_resolve_mapped(current_proc_tid(), uaddr as usize)?;
    Some(futex::Key::Shared { obj, offset: offset as u32 })
}

/// The shm word at `uaddr` the caller's process maps (the mapping is the process's, whichever thread asks).
#[cfg(feature = "personality-linux")]
pub(crate) fn shm_word(uaddr: u64) -> Option<ShmPiWord> {
    let tid = current_proc_tid();
    memobj::memobj_resolve_mapped(tid, uaddr as usize).map(|key| ShmPiWord { tid, uaddr, key })
}

#[cfg(feature = "personality-linux")]
impl futex::PiWord for ShmPiWord {
    fn read(&self) -> Result<u32, azos_sync::pi_futex::UserFault> {
        use core::sync::atomic::Ordering::Acquire;
        with_keyed_shm_word(self.tid, self.uaddr, self.key, false, |w| w.load(Acquire))
            .ok_or(azos_sync::pi_futex::UserFault)
    }
    fn cmpxchg(&self, expected: u32, new: u32) -> Result<u32, azos_sync::pi_futex::UserFault> {
        use core::sync::atomic::Ordering::{AcqRel, Acquire};
        with_keyed_shm_word(self.tid, self.uaddr, self.key, true, |w| {
            match w.compare_exchange(expected, new, AcqRel, Acquire) {
                Ok(v) | Err(v) => v,
            }
        })
        .ok_or(azos_sync::pi_futex::UserFault)
    }
    fn fault_in(&self) -> bool {
        keyed_shm_word_settle(self.tid, self.uaddr, self.key, true)
    }
}

/// `SYS_FUTEX_WAKE`: `a0 = uaddr`, `a1 = n`. Wakes up to `n` waiters on the
/// word and returns how many; `Invalid`/`Fault` as [`sys_futex_wait`] (a
/// word nobody can read is no futex). `a2..a4` are the requeue operations'.
pub fn sys_futex_wake(uaddr: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    use azos_abi::syscall_nr::{futex_op, FUTEX_OP_PI_NAME, FUTEX_OP_PI_REQUEUE, FUTEX_OP_PI_UNLOCK, FUTEX_OP_REQUEUE};
    let (op, n) = futex_op(a1);
    match op {
        0 => {}
        FUTEX_OP_PI_UNLOCK if uaddr & 3 == 0 => return native_pi(uaddr, n, azos_sync::pi_futex::PiCmd::Unlock),
        FUTEX_OP_PI_UNLOCK => return Status::Invalid.to_syscall_ret(),
        FUTEX_OP_PI_NAME => return pi_name(uaddr, n),
        FUTEX_OP_REQUEUE => return requeue(uaddr, n, a2, a3, a4),
        FUTEX_OP_PI_REQUEUE => return cmp_requeue_pi(uaddr, n, a2, a3),
        _ => return UNKNOWN_FUTEX_OP,
    }
    let (key, shm) = match futex_word(uaddr) {
        Ok(w) => w,
        Err(e) => return e,
    };
    if !shm && UserPtr::<u32>::new(uaddr).read().is_err() {
        return Status::Fault.to_syscall_ret();
    }
    wake_word(key, n)
}
