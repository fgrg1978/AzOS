// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task's user FP/SIMD state, moved by one state machine for every ISA.
//!
//! The ISA supplies the primitives ([`UserFp`], a supertrait of
//! `ArchPlatform`): how to save and load the register file, which word says
//! whose state this CPU holds, and how the next user FP instruction is made
//! to ask for the state ([`FpFirstUse`]). [`LazyFp`] is what was a copy in
//! each ISA's kernel code: the per-slot save areas with the TID that owns
//! each, the hand-off when a task makes its state live, the fork snapshot,
//! the exec discard and the fork child's adoption.
//!
//! One invariant, per CPU: the live word is non-zero if and only if the
//! registers hold the user state of the area it names, which belongs to the
//! task running here. The switch-out side stays in each ISA's
//! `context_switch.S`, which must save before it releases the outgoing
//! slot; it reads the live word and calls the ISA's own save.
//!
//! Every method runs with interrupts masked on the calling CPU (a switch
//! between "is it live here" and the register access would act on another
//! task's registers): the callers hold the mask.

use core::cell::UnsafeCell;

/// How a task's user FP state becomes live on the CPU it runs on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FpFirstUse {
    /// The first user FP instruction after a switch traps and the handler
    /// makes the state live (aarch64 `CPACR_EL1.FPEN`).
    Trap,
    /// No trap: the return to user mode makes it live when the CPU holds
    /// none (x86_64, which never arms `#NM`: LazyFP, CVE-2018-3665).
    BeforeUserReturn,
}

/// The ISA's side of a task's user FP/SIMD state: the primitives
/// [`LazyFp`] drives. Static dispatch, `#[inline]` impls.
pub trait UserFp {
    /// One task's saved register file, at the alignment its save and load
    /// instructions need (the area starts with it: the ISA's asm stores
    /// through the area address).
    type State: Copy;

    /// The all-zero image a slot starts from (never loaded: a slot whose tag
    /// is not its task's gets [`UserFp::fp_init`] first).
    const ZERO_STATE: Self::State;

    /// How the state becomes live.
    const FIRST_USE: FpFirstUse;

    /// The state of a task that has not used the file: what its first use,
    /// or a fork child of such a task, starts from.
    fn fp_init(&self, s: &mut Self::State);

    /// Store the registers into `s`.
    ///
    /// # Safety
    /// `s` is writable, aligned for `State`, and the registers hold the
    /// state of the task running here.
    unsafe fn fp_save(&self, s: *mut Self::State);

    /// Load the registers from `s`.
    ///
    /// # Safety
    /// `s` holds a state [`UserFp::fp_init`] or `fp_save` wrote.
    unsafe fn fp_load(&self, s: *const Self::State);

    /// The area whose state `cpu`'s registers hold (an address; 0: none).
    fn fp_live(&self, cpu: usize) -> usize;

    /// Set that word.
    fn fp_set_live(&self, cpu: usize, area: usize);

    /// The registers belong to the task running here: let it use them
    /// (aarch64: EL0 FP untrapped). Nothing where [`FpFirstUse::BeforeUserReturn`].
    fn fp_user_enable(&self);

    /// The registers belong to no one here: the next user FP instruction
    /// must ask (aarch64: EL0 FP traps).
    fn fp_user_disable(&self);

    /// The state is wanted with no current task to charge it to: `true`
    /// when the CPU was given a state anyway (x86_64 loads the initial image
    /// so ring 3 never runs on the previous task's registers), `false` when
    /// the request is not valid (aarch64: an FP trap with no task).
    fn fp_without_task(&self) -> bool;
}

/// A task slot's saved state and the TID it belongs to. `repr(C)` with the
/// state first: the ISA's switch asm stores through the area's address.
#[repr(C)]
pub struct Area<S> {
    pub state: S,
    /// 0: none (TID 0 never names a task).
    tid: u32,
}

/// The save areas of `N` task slots and the moves between them and the
/// registers. One static per kernel.
pub struct LazyFp<H: UserFp, const N: usize> {
    areas: UnsafeCell<[Area<H::State>; N]>,
}

// SAFETY: an area is touched only by the CPU running its task with
// interrupts masked, or by that task's own `context_switch`, which ends
// before the task can run anywhere else (`context_saving`, crates/core/sched).
unsafe impl<H: UserFp, const N: usize> Sync for LazyFp<H, N> {}

impl<H: UserFp, const N: usize> Default for LazyFp<H, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: UserFp, const N: usize> LazyFp<H, N> {
    pub const fn new() -> Self {
        LazyFp { areas: UnsafeCell::new([const { Area { state: H::ZERO_STATE, tid: 0 } }; N]) }
    }

    /// The area of slot `slot` (a CPU's live word names one of these).
    fn area(&self, slot: usize) -> *mut Area<H::State> {
        debug_assert!(slot < N);
        // SAFETY: in bounds, callers pass a checked slot.
        unsafe { (*self.areas.get()).as_mut_ptr().add(slot) }
    }

    /// The area and TID of `cur`, `None` for "no current task" or a slot past
    /// the table.
    fn of(&self, cur: Option<(usize, u32)>) -> Option<(*mut Area<H::State>, u32)> {
        let (slot, tid) = cur?;
        (slot < N).then(|| (self.area(slot), tid))
    }

    /// The current task's state goes into the registers and `cpu` records
    /// it as live: aarch64's FP trap handler, x86_64's return to ring 3 with
    /// nothing live. A slot whose tag is another TID (a new task in a reused
    /// slot) starts from the initial state, so none crosses from a dead task.
    /// `false`: no current task and the ISA does not accept that.
    ///
    /// # Safety
    /// Interrupts masked; `cur` is the task running on `cpu`.
    pub unsafe fn make_live(&self, hw: &H, cpu: usize, cur: Option<(usize, u32)>) -> bool {
        let Some((area, tid)) = self.of(cur) else { return hw.fp_without_task() };
        // SAFETY: the area of the task running here, per the `Sync` contract.
        unsafe {
            // Gate canary `lazy-fp-stale-tag-canary`: a reused slot's old state is loaded.
            if (*area).tid != tid && !cfg!(feature = "lazy-fp-stale-tag-canary") {
                hw.fp_init(&mut (*area).state);
                (*area).tid = tid;
            }
            hw.fp_load(&(*area).state);
        }
        hw.fp_set_live(cpu, area as usize);
        hw.fp_user_enable();
        true
    }

    /// The current task's user state, for a fork, into `out`: from the
    /// registers when they are its, else its area, else the initial state.
    /// `false` (and the initial state) when the task has none and `only_used`.
    ///
    /// # Safety
    /// Interrupts masked; `cur` is the task running on `cpu`.
    pub unsafe fn snapshot(&self, hw: &H, cpu: usize, cur: Option<(usize, u32)>, only_used: bool, out: &mut H::State) -> bool {
        let Some((area, tid)) = self.of(cur) else {
            hw.fp_init(out);
            return !only_used;
        };
        // SAFETY: as `make_live`.
        unsafe {
            // Gate canary `lazy-fp-snapshot-regs-canary`: the registers are read
            // whoever's they are (another CPU's task's, here).
            if hw.fp_live(cpu) == area as usize || cfg!(feature = "lazy-fp-snapshot-regs-canary") {
                hw.fp_save(out);
            } else if (*area).tid == tid {
                *out = (*area).state;
            } else {
                hw.fp_init(out);
                return !only_used;
            }
        }
        true
    }

    /// An exec: the new image starts from the initial state. Drops the live
    /// state without saving it, and the area's tag.
    ///
    /// # Safety
    /// Interrupts masked; `cur` is the task running on `cpu`.
    pub unsafe fn discard(&self, hw: &H, cpu: usize, cur: Option<(usize, u32)>) {
        let Some((area, _)) = self.of(cur) else { return };
        // Gate canary `lazy-fp-discard-canary`: the exec'd image keeps the old state.
        if cfg!(feature = "lazy-fp-discard-canary") {
            return;
        }
        self.drop_live_if(hw, cpu, area as usize);
        // SAFETY: as `make_live`.
        unsafe { (*area).tid = 0 };
    }

    /// A fork child on its own stack before its first user entry: `state`
    /// becomes its saved state. Nothing is loaded; its first use loads it.
    ///
    /// # Safety
    /// Interrupts masked; `cur` is the child, running on `cpu`.
    pub unsafe fn adopt(&self, hw: &H, cpu: usize, cur: Option<(usize, u32)>, state: &H::State) {
        let Some((area, tid)) = self.of(cur) else { return };
        self.drop_live_if(hw, cpu, area as usize);
        // SAFETY: as `make_live`.
        unsafe {
            (*area).state = *state;
            (*area).tid = tid;
            // Gate canary `lazy-fp-adopt-load-canary`: the registers take it at once.
            if cfg!(feature = "lazy-fp-adopt-load-canary") {
                hw.fp_load(&(*area).state);
            }
        }
    }

    /// The registers are needed for kernel use: a user state live on `cpu`
    /// is saved into its area and the next user FP instruction asks again.
    ///
    /// # Safety
    /// Interrupts masked.
    pub unsafe fn take_live(&self, hw: &H, cpu: usize) {
        let live = hw.fp_live(cpu);
        if live != 0 {
            hw.fp_set_live(cpu, 0);
            // Gate canary `lazy-fp-drop-canary`: the live state is dropped, not saved.
            // SAFETY: `live` is the area of the task running here (the
            // invariant), which `Area` starts with the state.
            if !cfg!(feature = "lazy-fp-drop-canary") {
                unsafe { hw.fp_save(live as *mut H::State) };
            }
            // Gate canary `lazy-fp-keep-enabled-canary`: user FP stays enabled for
            // whoever runs next.
            if !cfg!(feature = "lazy-fp-keep-enabled-canary") {
                hw.fp_user_disable();
            }
        }
    }

    fn drop_live_if(&self, hw: &H, cpu: usize, area: usize) {
        if hw.fp_live(cpu) == area {
            hw.fp_set_live(cpu, 0);
            hw.fp_user_disable();
        }
    }
}
