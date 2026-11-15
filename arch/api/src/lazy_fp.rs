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
//! A second one: once a state stops being live the registers are scrubbed
//! ([`UserFp::fp_scrub`]), so no task's values wait in them for a speculative
//! read past the disabled-FP check (LazyFP, CVE-2018-3665).
//!
//! One invariant, per CPU: the live word is non-zero if and only if the
//! registers hold the user state of the area it names, which belongs to the
//! task running here. The switch-out side is [`LazyFp::release`]; aarch64 and
//! x86_64 do the same in `context_switch.S`, which must save before it
//! releases the outgoing slot (it reads the live word and calls the ISA's own
//! save), riscv64 in the scheduler's `set_current_task`.
//!
//! A state that is live was made so by a first use, which also names the
//! user trap frame the task's next return to user mode reloads (`frame`, an
//! address; 0 where the ISA keeps no per-frame state). The ISA may keep the
//! file's enable and dirty state in that frame (riscv64 `sstatus.FS`): the
//! area records it, so the switch-out finds it again, and a state the task
//! did not write since it was loaded ([`UserFp::fp_dirty`]) is not saved.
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
    /// No trap: the state is loaded before the task runs in user mode (x86_64
    /// on its way back to ring 3; riscv64 at the switch-in), because a trap on
    /// first use leaves the previous task's values in the registers
    /// meanwhile (LazyFP, CVE-2018-3665). A task's very first use is the
    /// exception where the ISA has no frame to enable yet.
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

    /// The registers belong to the task running here, whose next return to
    /// user mode reloads `frame`: let it use them (aarch64: EL0 FP untrapped;
    /// riscv64: `FS = Clean` in the frame, the registers equal the area).
    /// Nothing where [`FpFirstUse::BeforeUserReturn`].
    fn fp_user_enable(&self, frame: usize);

    /// The registers belong to no one here: the next user FP instruction must
    /// ask (aarch64: EL0 FP traps; riscv64: `FS = Off` in `frame`, 0: no
    /// frame left to change).
    fn fp_user_disable(&self, frame: usize);

    /// Leave the registers holding no task's values (zeroes): a state that
    /// stops being live must not stay in them while the next user FP
    /// instruction is disabled or trapped, because a core that speculates past
    /// that check could read it (LazyFP). Where ring 3 never runs before its
    /// own state is loaded, nothing.
    fn fp_scrub(&self);

    /// The task wrote the registers since they were loaded or last saved
    /// (riscv64: `FS = Dirty` in `frame`). Where the hardware cannot say,
    /// always `true`: the state is saved whenever it is live.
    fn fp_dirty(&self, frame: usize) -> bool;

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
    /// The user trap frame of the first use that made this state live.
    frame: usize,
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
        LazyFp { areas: UnsafeCell::new([const { Area { state: H::ZERO_STATE, tid: 0, frame: 0 } }; N]) }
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
    /// `false`: no current task and the ISA does not accept that. `frame` is
    /// the user trap frame the task returns through next.
    ///
    /// # Safety
    /// Interrupts masked; `cur` is the task running on `cpu`.
    pub unsafe fn make_live(&self, hw: &H, cpu: usize, cur: Option<(usize, u32)>, frame: usize) -> bool {
        let Some((area, tid)) = self.of(cur) else { return hw.fp_without_task() };
        // SAFETY: the area of the task running here, per the `Sync` contract.
        unsafe {
            // Gate canary `lazy-fp-stale-tag-canary`: a reused slot's old state is loaded.
            if (*area).tid != tid && !cfg!(feature = "lazy-fp-stale-tag-canary") {
                hw.fp_init(&mut (*area).state);
                (*area).tid = tid;
            }
            hw.fp_load(&(*area).state);
            (*area).frame = frame;
        }
        hw.fp_set_live(cpu, area as usize);
        hw.fp_user_enable(frame);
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
        self.drop_live_if(hw, cpu, area);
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
        self.drop_live_if(hw, cpu, area);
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

    /// The task whose state is live on `cpu` stops using the registers (a
    /// switch away from it, or the kernel needing them): its state is saved
    /// into its area if it wrote the registers since they were loaded, the
    /// registers are scrubbed ([`UserFp::fp_scrub`]) and the next user FP
    /// instruction asks again. `exists`: the task and its slot
    /// are still there; a task that has exited cannot be written to, so its
    /// state is dropped (`context_switch.S` does the same with a NULL old).
    ///
    /// # Safety
    /// Interrupts masked.
    pub unsafe fn release(&self, hw: &H, cpu: usize, exists: bool) {
        let live = hw.fp_live(cpu);
        if live == 0 {
            return;
        }
        hw.fp_set_live(cpu, 0);
        let area = live as *mut Area<H::State>;
        if !exists && !cfg!(feature = "lazy-fp-freed-canary") {
            hw.fp_user_disable(0);
            Self::scrub(hw);
            return;
        }
        // SAFETY: `live` is the area of the task running here (the
        // invariant), which `Area` starts with the state.
        unsafe {
            // Gate canary `lazy-fp-clean-save-canary`: a state nobody wrote is saved too.
            // Gate canary `lazy-fp-drop-canary`: the live state is dropped, not saved.
            if (hw.fp_dirty((*area).frame) || cfg!(feature = "lazy-fp-clean-save-canary"))
                && !cfg!(feature = "lazy-fp-drop-canary")
            {
                hw.fp_save(&mut (*area).state);
            }
            // Gate canary `lazy-fp-keep-enabled-canary`: user FP stays enabled for
            // whoever runs next.
            if !cfg!(feature = "lazy-fp-keep-enabled-canary") {
                hw.fp_user_disable((*area).frame);
            }
        }
        Self::scrub(hw);
    }

    /// Gate canary `lazy-fp-scrub-canary`: the leaver's values stay in the registers.
    fn scrub(hw: &H) {
        if !cfg!(feature = "lazy-fp-scrub-canary") {
            hw.fp_scrub();
        }
    }

    /// The task about to run on `cpu` has used the file before: its state goes
    /// into the registers now, before it can run in user mode, and
    /// the frame it returns through is marked unwritten (eager ISAs; a task
    /// that has not used the file, or whose first use has not named a frame,
    /// is left to its first use). The CPU holds none live at this point: the
    /// task that left it was released.
    ///
    /// # Safety
    /// Interrupts masked; `next` is parked, about to run on `cpu`.
    #[inline]
    pub unsafe fn acquire(&self, hw: &H, cpu: usize, next: (usize, u32)) {
        let Some((area, tid)) = self.of(Some(next)) else { return };
        // SAFETY: the parked task's area.
        unsafe {
            // Gate canary `lazy-fp-acquire-canary`: the task runs on the registers it finds.
            if (*area).tid != tid || (*area).frame == 0 || cfg!(feature = "lazy-fp-acquire-canary") {
                return;
            }
            hw.fp_load(&(*area).state);
            hw.fp_set_live(cpu, area as usize);
            hw.fp_user_enable((*area).frame);
        }
    }

    /// A forked child's state, written by its parent while the child is not
    /// runnable: `state` is what the child's first use loads. The child's
    /// slot is live on no CPU (its previous task left it at its last switch).
    ///
    /// # Safety
    /// Interrupts masked; the slot is parked, as a new child's is.
    pub unsafe fn install(&self, slot: usize, tid: u32, state: &H::State) {
        let Some((area, tid)) = self.of(Some((slot, tid))) else { return };
        // SAFETY: as `make_live`; the slot belongs to the caller until its hand-off.
        unsafe {
            (*area).state = *state;
            (*area).tid = tid;
            (*area).frame = 0;
        }
    }

    /// The current task's state is replaced by `state` (a sigreturn), when it
    /// has one: the area takes it and, if it is live here, the registers too,
    /// so the two stay equal and a clean state stays clean.
    ///
    /// # Safety
    /// Interrupts masked; `cur` is the task running on `cpu`.
    pub unsafe fn replace(&self, hw: &H, cpu: usize, cur: Option<(usize, u32)>, state: &H::State) {
        let Some((area, tid)) = self.of(cur) else { return };
        // SAFETY: as `make_live`.
        unsafe {
            if (*area).tid != tid {
                return;
            }
            // Gate canary `lazy-fp-replace-area-canary`: the area keeps the old state.
            if !cfg!(feature = "lazy-fp-replace-area-canary") {
                (*area).state = *state;
            }
            if hw.fp_live(cpu) == area as usize {
                hw.fp_load(&(*area).state);
            }
        }
    }

    fn drop_live_if(&self, hw: &H, cpu: usize, area: *mut Area<H::State>) {
        if hw.fp_live(cpu) == area as usize {
            hw.fp_set_live(cpu, 0);
            // SAFETY: as `make_live`.
            hw.fp_user_disable(unsafe { (*area).frame });
            Self::scrub(hw);
        }
    }
}
