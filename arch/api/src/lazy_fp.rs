// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per CPU, the live word is non-zero iff the registers hold that area's user state.
//! Registers are scrubbed once a state stops being live (LazyFP, CVE-2018-3665). Callers hold interrupts masked.

use core::cell::UnsafeCell;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FpFirstUse {
    /// aarch64 `CPACR_EL1.FPEN`.
    Trap,
    /// Loaded before user mode. A trap on first use would leave the previous task's registers live (LazyFP, CVE-2018-3665).
    BeforeUserReturn,
}

pub trait UserFp {
    /// The area starts with this. The ISA's asm stores through the area address.
    type State: Copy;

    const ZERO_STATE: Self::State;

    const FIRST_USE: FpFirstUse;

    fn fp_init(&self, s: &mut Self::State);

    /// # Safety
    /// `s` is writable, aligned for `State`, and the registers hold the
    /// state of the task running here.
    unsafe fn fp_save(&self, s: *mut Self::State);

    /// # Safety
    /// `s` holds a state [`UserFp::fp_init`] or `fp_save` wrote.
    unsafe fn fp_load(&self, s: *const Self::State);

    fn fp_live(&self, cpu: usize) -> usize;

    fn fp_set_live(&self, cpu: usize, area: usize);

    /// aarch64 untraps EL0 FP. riscv64 sets `FS = Clean` in `frame`. Nothing for [`FpFirstUse::BeforeUserReturn`].
    fn fp_user_enable(&self, frame: usize);

    /// aarch64 traps EL0 FP. Nothing where the state is loaded before user mode. `frame` 0: no frame left.
    fn fp_user_disable(&self, frame: usize);

    fn fp_scrub(&self);

    /// riscv64: `FS = Dirty`. Where the hardware cannot say, always `true`.
    fn fp_dirty(&self, frame: usize) -> bool;

    fn fp_without_task(&self) -> bool;
}

/// `repr(C)`, state first: the switch asm stores through the area address.
#[repr(C)]
pub struct Area<S> {
    pub state: S,
    /// 0: none (TID 0 never names a task).
    tid: u32,
    frame: usize,
}

pub struct LazyFp<H: UserFp, const N: usize> {
    areas: UnsafeCell<[Area<H::State>; N]>,
}

// SAFETY: an area is touched only by the CPU running its task with interrupts masked, or by that task's own `context_switch` before it can run elsewhere.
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

    fn area(&self, slot: usize) -> *mut Area<H::State> {
        debug_assert!(slot < N);
        // SAFETY: in bounds, callers pass a checked slot.
        unsafe { (*self.areas.get()).as_mut_ptr().add(slot) }
    }

    fn of(&self, cur: Option<(usize, u32)>) -> Option<(*mut Area<H::State>, u32)> {
        let (slot, tid) = cur?;
        (slot < N).then(|| (self.area(slot), tid))
    }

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

    /// # Safety
    /// Interrupts masked; `cur` is the task running on `cpu`.
    pub unsafe fn snapshot(&self, hw: &H, cpu: usize, cur: Option<(usize, u32)>, only_used: bool, out: &mut H::State) -> bool {
        let Some((area, tid)) = self.of(cur) else {
            hw.fp_init(out);
            return !only_used;
        };
        // SAFETY: as `make_live`.
        unsafe {
            // Gate canary `lazy-fp-snapshot-regs-canary`: the registers are read whoever's they are (another CPU's task's, here).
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
        // SAFETY: `live` is the area of the task running here (the invariant), which `Area` starts with the state.
        unsafe {
            // Gate canary `lazy-fp-clean-save-canary`: a state nobody wrote is saved too.
            // Gate canary `lazy-fp-drop-canary`: the live state is dropped, not saved.
            if (hw.fp_dirty((*area).frame) || cfg!(feature = "lazy-fp-clean-save-canary"))
                && !cfg!(feature = "lazy-fp-drop-canary")
            {
                hw.fp_save(&mut (*area).state);
            }
            // Gate canary `lazy-fp-keep-enabled-canary`: user FP stays enabled for whoever runs next.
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

    /// # Safety
    /// Interrupts masked; `cur` is the task running on `cpu`.
    pub unsafe fn replace(&self, hw: &H, cpu: usize, cur: Option<(usize, u32)>, state: &H::State) {
        let Some((area, tid)) = self.of(cur) else { return };
        // SAFETY: as `make_live`.
        unsafe {
            if (*area).tid != tid {
                // A task that never used the file takes the state too, as `adopt` does on every ISA.
                self.adopt(hw, cpu, cur, state);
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
