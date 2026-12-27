// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two address spaces map one VA to different frames and take the same ASID across a forced rollover (`ASID_BITS=1` makes every allocation one). Both tasks share a hart, so Y must read B's frame: the switch flushes a generation this hart has not flushed.
//! Canary (runtime): `canary=asid-rollover-noflush` skips that generation flush, so Y reads A's frame through the stale entry: `not ok`.
//! Canary (runtime): `canary=asid-partner-absent`: X never hands Y its root; both give up at half the late-test limit and the test says so.
//! QEMU discriminates only where an unchanged tag keeps TLB entries across a root write (aarch64: `TTBR0_EL1` writes flush only on an ASID change, so the armed canary goes red). riscv64 stays green: a STALE hart still flushes, and the boot does not separate that from a `satp` write dropping the entry.
//! x86_64 `-cpu max` (microvm) probes no PCID: `retaining()` is false, the test returns `ok` without running, so neither the row nor its canary says anything there.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_arch::{ArchPlatform, PagePerms};
use azos_mm::{addr, pmm, vmm};

const PRIO: u32 = 4;

/// Far from every mapping: riscv64 vpn2 = 128, inside aarch64's 39-bit TTBR0 range, x86_64 PML4 slot 1.
#[cfg(not(target_arch = "x86_64"))]
const VA: usize = 0x20_0000_0000 + 0x10_0000;
#[cfg(target_arch = "x86_64")]
const VA: usize = 0x80_0000_0000 + 0x10_0000;

const A_VAL: u64 = 0xA11C_EA11_CEA1_1CE0;
const B_VAL: u64 = 0xB0B0_B0B0_B0B0_B0B0;

static STAGE: AtomicU32 = AtomicU32::new(0);
static WA: AtomicUsize = AtomicUsize::new(0);
static ROOT_B: AtomicUsize = AtomicUsize::new(0);
static WB: AtomicUsize = AtomicUsize::new(0);
static RA: AtomicU64 = AtomicU64::new(0);
static RB: AtomicU64 = AtomicU64::new(0);
/// 0 ok, 1 X never ran on A, 2 Y never ran on B, 3 the ASIDs differ, 4 a read faulted, 5 one task waited for the other past
/// [`GIVE_UP`]. The first failure wins.
static WHY: AtomicU32 = AtomicU32::new(0);
/// The instant X and Y stop waiting for each other. Both outrank the test's task and wait by yielding, so on a CPU they share it runs
/// only once they give up, and only then can its own limit report.
static GIVE_UP: AtomicU64 = AtomicU64::new(0);

fn fail(why: u32) {
    let _ = WHY.compare_exchange(0, why, Ordering::SeqCst, Ordering::SeqCst);
}

#[repr(C)]
struct Load { value: u64, cause: u64 }

unsafe extern "C" {
    /// Fault-safe 8-byte load. Cause 0 means no fault.
    fn azos_tlb_probe_load(va: usize) -> Load;
}

/// Live root word, comparable with `asid::new_root_word`.
/// x86_64 clears CR3 bit 63, the write-only no-flush bit. riscv64 bit 63 is `satp.MODE` (Sv39 = 8) and is compared, never masked.
fn live_word() -> usize {
    #[cfg(target_arch = "riscv64")]
    { azos_arch::cpu::read_satp() }
    #[cfg(target_arch = "aarch64")]
    { azos_arch::sysregs::read_ttbr0_el1() as usize }
    #[cfg(target_arch = "x86_64")]
    { (azos_arch::mmu::cpu::read_cr3() & !azos_arch::mmu::CR3_NOFLUSH) as usize }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
    compile_error!("asid_rollover: no translation-root read for this ISA")
}

fn new_root(frame: usize) -> Option<usize> {
    let pt = vmm::create_pagetable().ok()?;
    if vmm::va_is_kernel_mapped(VA) || vmm::map(pt, VA, frame, PagePerms::KERNEL_RW).is_err() {
        return None;
    }
    vmm::copy_kernel_entries_to_user(pt);
    Some(pt)
}

fn fill(frame: usize, word: u64) {
    let p = addr::phys_to_virt(frame) as *mut u64;
    for i in 0..(azos_arch::PAGE_SIZE / 8) {
        unsafe { core::ptr::write_volatile(p.add(i), word) };
    }
    core::sync::atomic::fence(Ordering::SeqCst);
}

fn read(out: &AtomicU64) {
    let r = unsafe { azos_tlb_probe_load(VA) };
    if r.cause != 0 {
        fail(4);
    }
    out.store(r.value, Ordering::SeqCst);
}

/// Who has Y's slot: X writes Y's root into it only while Y has not given up, and Y gives up only while X has not begun to.
static HANDOFF: AtomicU32 = AtomicU32::new(OPEN);
const OPEN: u32 = 0;
const HANDED: u32 = 1;
const Y_GONE: u32 = 2;

/// Yields until the other task reaches `stage`; `false` past [`GIVE_UP`] once `may_leave` agrees.
fn reached(stage: u32, may_leave: impl Fn() -> bool) -> bool {
    while STAGE.load(Ordering::SeqCst) < stage {
        if azos_time::now() >= GIVE_UP.load(Ordering::SeqCst) && may_leave() {
            fail(5);
            return false;
        }
        azos_sched::task_yield();
    }
    true
}

/// Back on the kernel's own root before the roots are left behind.
fn leave() {
    azos_sched::set_current_user_info(azos_sched::kernel_task_satp(), None, 0);
    azos_sched::task_yield();
}

/// X creates Y. Created by the test's task, a Y that ran before X existed would keep a shared CPU: it only yields, and it outranks that task.
fn task_x(hart: usize) {
    let y = azos_sched::task_create_affinity("asid-y", task_y, 0, PRIO, hart as i8);
    let wa = WA.load(Ordering::SeqCst);
    azos_sched::set_current_user_info(wa as u64, None, 0);
    azos_sched::task_yield(); // to Y; the switch back in installs A
    if live_word() != wa {
        fail(1);
    }
    read(&RA); // A's translation is now cached under A's ASID
    // The rollover: B gets A's ASID in the next generation.
    azos_sched::asid::force_rollover_next();
    let b = ROOT_B.load(Ordering::SeqCst);
    let wb = azos_sched::asid::new_root_word(b);
    let arch = &azos_arch::ARCH;
    if arch.user_root_asid(wb) != arch.user_root_asid(wa) {
        fail(3);
    }
    WB.store(wb, Ordering::SeqCst);
    // Canary `asid-partner-absent`: X never hands Y its root, so both wait until GIVE_UP.
    let handed = !canary!("asid-partner-absent")
        && HANDOFF.compare_exchange(OPEN, HANDED, Ordering::SeqCst, Ordering::SeqCst).is_ok();
    if handed {
        azos_sched::set_task_user_info(y, wb as u64, None, 0, 0);
        STAGE.store(1, Ordering::SeqCst);
        azos_sched::task_yield(); // straight to Y: A -> B, same ASID
    }
    let _ = reached(2, || true);
    leave();
    STAGE.store(3, Ordering::SeqCst);
}

fn task_y(_: usize) {
    let gone = || HANDOFF.compare_exchange(OPEN, Y_GONE, Ordering::SeqCst, Ordering::SeqCst).is_ok();
    if !reached(1, gone) {
        leave();
        return;
    }
    // Switched in on B (X set this task's word before yielding).
    if live_word() != WB.load(Ordering::SeqCst) {
        fail(2);
    }
    read(&RB);
    STAGE.store(2, Ordering::SeqCst);
    leave();
}

azos_ktest::ktest_late! {
    fn asid_rollover_no_stale_translation() {
        if !azos_sched::asid::retaining() {
            // TLB_RETAIN=n or no ASID bits: every switch flushes, nothing to test.
            return Ok(());
        }
        let (fa, fb) = match (pmm::alloc_page(), pmm::alloc_page()) {
            (Ok(p), Ok(q)) => (p.as_usize(), q.as_usize()),
            _ => return Err("no frame"),
        };
        fill(fa, A_VAL);
        fill(fb, B_VAL);
        let (Some(a), Some(b)) = (new_root(fa), new_root(fb)) else {
            return Err("could not build the two roots");
        };
        ROOT_B.store(b, Ordering::SeqCst);
        // A takes ASID 1 of a fresh generation; B will take it in the next.
        azos_sched::asid::force_rollover_next();
        WA.store(azos_sched::asid::new_root_word(a), Ordering::SeqCst);
        let half = azos_time::TIMER_FREQ.saturating_mul(azos_limits::KTEST_LATE_TIMEOUT_MS as u64) / 2_000;
        HANDOFF.store(OPEN, Ordering::SeqCst);
        GIVE_UP.store(azos_time::now().saturating_add(half), Ordering::SeqCst);
        let hart = azos_percpu::nr_cpu_ids() - 1;
        azos_sched::task_create_affinity("asid-x", task_x, hart, PRIO, hart as i8);
        crate::ktest::wait("the two tasks never finished", || STAGE.load(Ordering::SeqCst) >= 3)?;
        // The roots and frames stay allocated: two pages each, once per boot.
        match WHY.load(Ordering::SeqCst) {
            0 => {}
            1 => return Err("X never ran on A"),
            2 => return Err("Y never ran on B"),
            3 => return Err("A and B did not share an ASID"),
            5 => return Err("X or Y waited for the other past half the limit of the test"),
            _ => return Err("a probe read faulted"),
        }
        if RA.load(Ordering::SeqCst) != A_VAL {
            return Err("X read the wrong frame through A");
        }
        match RB.load(Ordering::SeqCst) {
            B_VAL => Ok(()),
            A_VAL => Err("stale translation: B read A's frame after the ASID rollover"),
            _ => Err("Y read neither frame"),
        }
    }
}
