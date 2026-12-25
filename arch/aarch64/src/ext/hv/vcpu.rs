// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! vCPU state is the [`Block`] (~2.4 KiB) plus the list-register queue, not the 48-word `GuestCtx` frame.
//! `frame[0]` is the slot plus one, `frame[1]` the key (stage-2 root and index). Released with the VM's stage-2 tables: the root names the VM.
//! Interrupts stay masked until the guest runs (`HCR_EL2.IMO`). A guest that loops on one trap is resumed at most [`RESUME_BUDGET`] times.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use azos_arch_api::{Exit, GuestCtx, HypercallHost, HypercallOutcome};

use super::clock::VmClocks;
use super::inject::GuestIrq;
use super::vgic::nr_lrs_from_vtr;
use super::world::{self, Block, Start, Step};
use super::{cfg_of, serve, stub};
use crate::irq::gic;

const SLOTS: usize = azos_limits::HV_MAX_VCPUS as usize;

/// Entries in a row before returning to the monitor, which checks the stop flag.
const RESUME_BUDGET: u32 = 32;

/// The EL2 physical timer's PPI: the host's deadline while a guest runs.
const PPI_HYP_TIMER: u32 = 26;

/// Harts the redistributor cache covers. A hart id past this refuses the entry.
const HARTS: usize = azos_limits::NR_CPUS;

struct State {
    block: Block,
    irq: GuestIrq,
}

struct Slot {
    /// 0: free; else [`key`] of the vCPU that owns it.
    key: AtomicU64,
    state: UnsafeCell<core::mem::MaybeUninit<State>>,
}

struct Pool {
    slots: [Slot; SLOTS],
    clocks: VmClocks<SLOTS>,
    /// This hart's redistributor frame, found on its first entry; 0 unknown.
    rd: [AtomicUsize; HARTS],
}

// SAFETY: a slot's `state` is touched only by the thread of the vCPU that holds its key (one thread per vCPU) and by `release`, which only clears the key. Everything else is atomic.
unsafe impl Sync for Pool {}

static POOL: Pool = Pool {
    slots: [const { Slot { key: AtomicU64::new(0), state: UnsafeCell::new(core::mem::MaybeUninit::zeroed()) } }; SLOTS],
    clocks: VmClocks::new(),
    rd: [const { AtomicUsize::new(0) }; HARTS],
};

const USED: u64 = 1 << 63;
const ROOT_MASK: u64 = (1 << 48) - 1;

/// VM stage-2 root and vCPU index, packed together.
const fn key(root: u64, vcpu: u8) -> u64 {
    USED | (vcpu as u64) << 48 | (root & ROOT_MASK)
}

fn claim(k: u64) -> Option<usize> {
    if let Some(i) = POOL.slots.iter().position(|s| s.key.load(Ordering::Acquire) == k) {
        return Some(i);
    }
    POOL.slots.iter().position(|s| s.key.compare_exchange(0, k, Ordering::AcqRel, Ordering::Relaxed).is_ok())
}

/// Give back every slot and the clock of the VM whose stage-2 root is `root`.
pub(super) fn release(root: u64) {
    POOL.clocks.release(root);
    for s in &POOL.slots {
        let k = s.key.load(Ordering::Acquire);
        if k != 0 && k & ROOT_MASK == root & ROOT_MASK {
            s.key.store(0, Ordering::Release);
        }
    }
}

fn read_cntpct() -> u64 {
    let v: u64;
    // SAFETY: a counter read; the host may read the physical count (`CNTHCTL_EL2.EL1PCTEN`, as `_azos_drop_to_el1` leaves it).
    unsafe { core::arch::asm!("isb", "mrs {0}, CNTPCT_EL0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

fn id_reg_features() -> u64 {
    let (isar1, isar2, pfr0, pfr1): (u64, u64, u64, u64);
    // SAFETY: reads of ID registers.
    unsafe {
        core::arch::asm!(
            "mrs {0}, ID_AA64ISAR1_EL1",
            "mrs {1}, ID_AA64PFR0_EL1",
            "mrs {2}, ID_AA64PFR1_EL1",
            "mrs {3}, S3_0_C0_C6_2", // ID_AA64ISAR2_EL1, 0 on a core that predates it
            out(reg) isar1, out(reg) pfr0, out(reg) pfr1, out(reg) isar2,
            options(nomem, nostack, preserves_flags),
        );
    }
    world::features_from_ids(isar1, isar2, pfr0, pfr1)
}

/// GICv3 virtual CPU interface. A GICv2 machine refuses the guest.
pub(super) fn can_enter() -> bool {
    let pfr0: u64;
    // SAFETY: a read of an ID register.
    unsafe {
        core::arch::asm!("mrs {0}, ID_AA64PFR0_EL1", out(reg) pfr0, options(nomem, nostack, preserves_flags));
    }
    super::availability() == super::Availability::Resident && world::gic_v3_sysregs(pfr0)
}

/// State for this vCPU. The first entry creates it.
fn state_of(ctx: &mut GuestCtx) -> Option<*mut State> {
    let k = key(ctx.s2.root, ctx.vcpu);
    if ctx.started {
        let idx = (ctx.frame[0] as usize).checked_sub(1)?;
        let slot = POOL.slots.get(idx)?;
        if ctx.frame[1] != k || slot.key.load(Ordering::Acquire) != k {
            return None;
        }
        return Some(slot.state.get().cast());
    }
    let cfg = cfg_of(&ctx.s2).ok()?;
    let vttbr = cfg.vttbr(ctx.s2.root, ctx.vmid).ok()?;
    let vtr = stub::gic_info();
    let nlr = nr_lrs_from_vtr(vtr);
    // Claim and the VM clock wait on other vCPU threads. An interrupt between the two steps would leave the waiter spinning on a hart this thread may share.
    let daif = crate::sysregs::disable_irq_fiq();
    let claimed = claim(k).and_then(|idx| POOL.clocks.offset(ctx.s2.root, read_cntpct).map(|offset| (idx, offset)));
    crate::sysregs::write_daif(daif);
    let (idx, cntvoff) = claimed?;
    let p: *mut State = POOL.slots[idx].state.get().cast();
    // SAFETY: the slot is this vCPU's (claimed above); an all-zero `Block` is a valid one (integers), and `GuestIrq` is written whole.
    unsafe {
        core::ptr::write_bytes(core::ptr::addr_of_mut!((*p).block), 0, 1);
        core::ptr::write(core::ptr::addr_of_mut!((*p).irq), GuestIrq::new(nlr, cntvoff));
        (*p).block.start(&Start {
            vcpu: ctx.vcpu,
            entry_pc: ctx.entry_pc,
            entry_arg: ctx.entry_arg,
            vttbr,
            vtcr: cfg.value(),
            cntvoff,
            nlr,
            prebits: (vtr >> 26) & 7,
            features: id_reg_features(),
        });
    }
    // The guest's first fetch must not see stale instruction lines.
    crate::cache::icache_invalidate_all();
    ctx.frame[0] = idx as u64 + 1;
    ctx.frame[1] = k;
    Some(p)
}

/// This CPU's redistributor, with the host's own hypervisor line enabled on it.
fn redistributor() -> Option<usize> {
    let slot = POOL.rd.get(crate::cpu::hart_id())?;
    let known = slot.load(Ordering::Relaxed);
    if known != 0 {
        return Some(known);
    }
    let rd = gic::find_redistributor(crate::cpu::read_mpidr().affinity_key())?;
    // The EL2 physical timer carries the host's deadline while a guest runs (the stub programs it). Its PPI must reach this CPU or a run that never exits misses the tick.
    gic::enable_ppi_at(rd, PPI_HYP_TIMER);
    slot.store(rd, Ordering::Relaxed);
    Some(rd)
}

/// [`Hypervisor::enter`](azos_arch_api::Hypervisor::enter).
pub(super) fn enter(ctx: &mut GuestCtx) -> Exit {
    if !can_enter() {
        return Exit::InvalidState;
    }
    let Some(st) = state_of(ctx) else { return Exit::InvalidState };
    // SAFETY: the slot is this vCPU's and this is its only thread.
    let st = unsafe { &mut *st };
    if let Some(done) = ctx.completed.take() {
        st.block.complete(done);
    }
    // The time the vCPU was held is not the guest's.
    if ctx.time_skip != 0 {
        st.irq.skip_time(ctx.time_skip, crate::timer::ticks_to_counter_scale());
    }
    let mut lines = core::mem::take(&mut ctx.irqs);
    let mut resumes = 0;
    loop {
        let daif = crate::sysregs::disable_irq_fiq();
        let (Some(rd), Some(bhb)) = (redistributor(), crate::ext::mitigations::guest_exit_word()) else {
            crate::sysregs::write_daif(daif);
            return Exit::InvalidState;
        };
        let plan = st.irq.pre_entry(lines, read_cntpct());
        lines = 0;
        let b = &mut st.block;
        b.cntv_ctl = plan.timer.ctl;
        b.cntv_cval = plan.timer.cval;
        b.ich_hcr = st.irq.hcr();
        b.cntvoff = st.irq.cntvoff();
        b.bhb = bhb;
        let n = b.nlr as usize;
        b.lr[..n].copy_from_slice(&st.irq.lrs()[..n]);
        let tick = gic::virt_timer_ppi();
        if plan.silence_ppi {
            gic::disable_ppi_at(rd, tick);
        }
        // SAFETY: the block is in the kernel's own memory (mapped, and the linear map reaches it from its physical address); EL2 is resident (`can_enter`); interrupts are masked on the CPU the entry was prepared on.
        unsafe {
            crate::cache::dcache_clean_and_invalidate(b as *mut Block as usize, core::mem::size_of::<Block>());
            stub::run_guest(b as *mut Block);
            crate::cache::dcache_clean_and_invalidate(b as *mut Block as usize, core::mem::size_of::<Block>());
        }
        if plan.silence_ppi {
            gic::enable_ppi_at(rd, tick);
        }
        // A physical interrupt that ended the run is taken here, on the way out.
        crate::sysregs::write_daif(daif);
        st.irq.after_exit(&st.block.lr[..n], st.block.cntv_ctl, st.block.cntv_cval);
        match st.block.after_exit(&mut ctx.mmio_value) {
            Step::Report(e) => return e,
            Step::Resume if resumes < RESUME_BUDGET => resumes += 1,
            Step::Resume => return Exit::HostInterrupt,
        }
    }
}

/// [`Hypervisor::hypercall`](azos_arch_api::Hypervisor::hypercall).
pub(super) fn hypercall(ctx: &mut GuestCtx, host: &mut dyn HypercallHost) -> HypercallOutcome {
    let Some(st) = state_of(ctx).filter(|_| ctx.started) else { return HypercallOutcome::Unserved };
    // SAFETY: as in `enter`: this vCPU's slot, this thread.
    let b = unsafe { &mut (*st).block };
    serve::hypercall(&mut b.gpr, &mut b.pc, b.esr, ctx.vcpu as usize, host)
}
