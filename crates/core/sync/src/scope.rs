// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who may touch a piece of state is part of its type. [`PerCpu`]: own CPU, preemption off, no lock. [`CpuOwned`]: own CPU, or another CPU from task context, one spinlock per CPU. [`Global`]: any CPU, one spinlock, never an unbounded IRQs-off spin. [`Object`]: any CPU, in a fixed level order, one spinlock per object.
//! Lockdep checks what the type cannot: another CPU's `CpuOwned` from an interrupt, a `PerCpu` with preemption on, an `Object` taken under an equal or higher level outside [`Object::lock_pair`], a hold past `LOCK_MAX_HOLD_US`.
//! A [`PreemptOff`] value proves preemption is off on this CPU while it lives. None is `Send`. Without lockdep a scoped access compiles to the bare one.

use core::marker::PhantomData;

use azos_arch::{Cpu as _, Interrupts as _, InterruptState, ARCH};
use azos_percpu::{PerCpuRemote, PerCpuVar};

use crate::preempt::PreemptGuard;
use crate::spinlock::{IrqSaveGuard, SpinLock, SpinLockGuard};

/// # Safety
/// Implement only for a type whose live values keep this CPU from being preempted, and that is not `Send`.
pub unsafe trait PreemptOff {}

// SAFETY: each holds preemption off (`critical_section`) while it lives; none is Send.
unsafe impl PreemptOff for PreemptGuard {}
unsafe impl<T> PreemptOff for SpinLockGuard<'_, T> {}
unsafe impl<T> PreemptOff for IrqSaveGuard<'_, T> {}
unsafe impl PreemptOff for IrqOff {}

/// Interrupts off on this CPU, so preemption too, while it lives.
pub struct IrqOff {
    /// What [`IrqOff::new`] masked, restored on drop. `None` restores nothing.
    prev: Option<InterruptState>,
    _not_send: PhantomData<*mut ()>,
}

impl IrqOff {
    #[inline(always)]
    #[must_use = "interrupts are restored the instant the token is dropped"]
    pub fn new() -> Self {
        IrqOff { prev: Some(ARCH.disable_all()), _not_send: PhantomData }
    }

    /// # Safety
    /// Interrupts are off on this CPU for as long as the token lives. Lockdep checks the claim at each scoped access.
    #[inline(always)]
    pub unsafe fn assume() -> Self {
        IrqOff { prev: None, _not_send: PhantomData }
    }
}

impl Default for IrqOff {
    fn default() -> Self { Self::new() }
}

impl Drop for IrqOff {
    #[inline(always)]
    fn drop(&mut self) {
        if let Some(p) = self.prev {
            ARCH.restore(p);
        }
    }
}

/// Own CPU, preemption off, no lock. `REMOTE_READ` gives every CPU `&T` and a lock-free read of another CPU. The rest give this CPU `&mut T` under interrupts off.
#[repr(transparent)]
pub struct PerCpu<T, const REMOTE_READ: bool = false> {
    v: PerCpuRemote<T>,
}

// `Send`: each CPU has its own instance, but the task that uses one is not the one that made it.
impl<T: Send, const R: bool> PerCpu<T, R> {
    /// # Safety
    /// All-zero bytes must be a valid `T`.
    pub const unsafe fn zeroed() -> Self {
        // SAFETY: the caller's contract.
        PerCpu { v: unsafe { PerCpuRemote::zeroed() } }
    }

    pub const fn with_init(init: unsafe fn(*mut T)) -> Self {
        PerCpu { v: PerCpuRemote::with_init(init) }
    }

    #[inline(always)]
    pub fn attached(&self, cpu: usize) -> bool {
        self.v.attached(cpu)
    }

    #[inline(always)]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn with<X>(&self, _p: &impl PreemptOff, f: impl FnOnce(&T) -> X) -> X {
        crate::lockdep::scope_per_cpu();
        // SAFETY: this CPU's instance (attached before any task runs, never
        // freed), shared: the only `&mut` is `with_mut`, under IrqOff.
        // percpu-hint: the `&impl PreemptOff` token proves preemption is off
        f(unsafe { &*self.v.ptr(ARCH.hart_id()) })
    }

    pub fn var(&self) -> &dyn PerCpuVar where T: 'static {
        &self.v
    }

    /// # Safety
    /// The caller provides the exclusion the shared instance needs.
    #[inline(always)]
    pub unsafe fn storage(&self) -> &PerCpuRemote<T> {
        &self.v
    }
}

impl<T: Send> PerCpu<T, false> {
    #[inline(always)]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn with_mut<X>(&self, _irq: &IrqOff, f: impl FnOnce(&mut T) -> X) -> X {
        crate::lockdep::scope_per_cpu();
        // SAFETY: see above; one `with_mut` at a time per CPU (do not nest
        // two on one variable).
        // percpu-hint: the `&IrqOff` token proves interrupts are off
        f(unsafe { &mut *self.v.ptr(ARCH.hart_id()) })
    }

    /// `cpu` was read as this CPU under the same `IrqOff`. Lockdep checks that.
    #[inline(always)]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn with_mut_on<X>(&self, _irq: &IrqOff, cpu: usize, f: impl FnOnce(&mut T) -> X) -> X {
        crate::lockdep::scope_per_cpu_on(cpu);
        // SAFETY: as `with_mut`; `cpu` is this CPU (the caller's contract,
        // checked by lockdep).
        f(unsafe { &mut *self.v.ptr(cpu) })
    }
}

impl<T: Send + Sync> PerCpu<T, true> {
    /// Another CPU's instance, no lock. `T` is atomics read `Relaxed`, and the owner only ever has `&T`. `None` if that CPU has no area.
    #[inline(always)]
    pub fn remote_read<X>(&self, cpu: usize, f: impl FnOnce(&T) -> X) -> Option<X> {
        // SAFETY: attached instances are never freed; everyone has `&T`.
        self.v.get(cpu).map(|p| f(unsafe { &*p }))
    }
}

impl<T: Send + 'static, const R: bool> PerCpuVar for PerCpu<T, R> {
    fn size(&self) -> usize { self.v.size() }
    fn align(&self) -> usize { self.v.align() }
    fn attached(&self, cpu: usize) -> bool { PerCpuVar::attached(&self.v, cpu) }
    unsafe fn attach(&self, cpu: usize, p: *mut u8) {
        // SAFETY: the caller's contract, passed through.
        unsafe { self.v.attach(cpu, p) }
    }
}

/// One spinlock per CPU. Another CPU only from task context. Interrupt context reaches only its own. `lock_irqsave` because the owner's handler takes it too.
#[repr(transparent)]
pub struct CpuOwned<T> {
    v: PerCpuRemote<SpinLock<T>>,
}

impl<T: Send> CpuOwned<T> {
    /// One constructor site, so one lockdep class for every CPU's lock.
    pub const fn with_init(init: unsafe fn(*mut SpinLock<T>)) -> Self {
        CpuOwned { v: PerCpuRemote::with_init(init) }
    }

    #[inline(always)]
    pub fn attached(&self, cpu: usize) -> bool {
        self.v.attached(cpu)
    }

    /// Another CPU's only from task context. `cpu` must already have an area.
    #[inline(always)]
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock_on(&self, cpu: usize) -> IrqSaveGuard<'_, T> {
        crate::lockdep::scope_cpu_owned(cpu);
        // SAFETY: the caller's contract: attached, never freed.
        unsafe { &*self.v.ptr(cpu) }.lock_irqsave()
    }

    pub fn var(&self) -> &dyn PerCpuVar where T: 'static {
        &self.v
    }
}

impl<T: Send + 'static> PerCpuVar for CpuOwned<T> {
    fn size(&self) -> usize { self.v.size() }
    fn align(&self) -> usize { self.v.align() }
    fn attached(&self, cpu: usize) -> bool { PerCpuVar::attached(&self.v, cpu) }
    unsafe fn attach(&self, cpu: usize, p: *mut u8) {
        // SAFETY: the caller's contract, passed through.
        unsafe { self.v.attach(cpu, p) }
    }
}

/// Any CPU. `lock_irqsave` is for classes taken in interrupt context too. Lockdep keeps every hold under `LOCK_MAX_HOLD_US`.
#[repr(transparent)]
pub struct Global<T> {
    l: SpinLock<T>,
}

impl<T> Global<T> {
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub const fn new(v: T) -> Self {
        Global { l: SpinLock::new(v) }
    }

    #[inline(always)]
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        self.l.lock()
    }

    #[inline(always)]
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock_irqsave(&self) -> IrqSaveGuard<'_, T> {
        self.l.lock_irqsave()
    }
}

/// Level order AS, then MemObj, then frame, and object wait_lock, then owner pi_lock, then run queue. Level L is taken only while every held Object is lower. Two of one level go through [`Object::lock_pair`] in address order.
#[repr(transparent)]
pub struct Object<T, const LEVEL: u8> {
    l: SpinLock<T>,
}

/// The held object's level stays in the type.
pub struct ObjectGuard<'a, T, const LEVEL: u8> {
    g: SpinLockGuard<'a, T>,
}

impl<T, const LEVEL: u8> core::ops::Deref for ObjectGuard<'_, T, LEVEL> {
    type Target = T;
    fn deref(&self) -> &T { &self.g }
}

impl<T, const LEVEL: u8> core::ops::DerefMut for ObjectGuard<'_, T, LEVEL> {
    fn deref_mut(&mut self) -> &mut T { &mut self.g }
}

// SAFETY: it holds a SpinLock guard, which holds preemption off.
unsafe impl<T, const LEVEL: u8> PreemptOff for ObjectGuard<'_, T, LEVEL> {}

impl<T, const LEVEL: u8> Object<T, LEVEL> {
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub const fn new(v: T) -> Self {
        const { assert!(LEVEL > 0, "Object levels start at 1") };
        Object { l: SpinLock::new(v) }
    }

    /// Lockdep reports a held Object of level >= LEVEL.
    #[inline(always)]
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock(&self) -> ObjectGuard<'_, T, LEVEL> {
        ObjectGuard { g: self.l.lock_level(LEVEL, false) }
    }

    /// `OUTER < LEVEL` is a compile-time fact.
    #[inline(always)]
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock_under<U, const OUTER: u8>(&self, _outer: &ObjectGuard<'_, U, OUTER>) -> ObjectGuard<'_, T, LEVEL> {
        const { assert!(OUTER < LEVEL, "Object level order: the outer lock's level must be lower") };
        ObjectGuard { g: self.l.lock_level(LEVEL, false) }
    }

    /// Lower address first. Lockdep allows the second's equal level.
    #[inline(always)]
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock_pair<'a>(a: &'a Self, b: &'a Self) -> (ObjectGuard<'a, T, LEVEL>, ObjectGuard<'a, T, LEVEL>) {
        assert!(!core::ptr::eq(a, b), "lock_pair of one object");
        if (a as *const Self as usize) < (b as *const Self as usize) {
            let ga = ObjectGuard { g: a.l.lock_level(LEVEL, false) };
            let gb = ObjectGuard { g: b.l.lock_level(LEVEL, true) };
            (ga, gb)
        } else {
            let gb = ObjectGuard { g: b.l.lock_level(LEVEL, false) };
            let ga = ObjectGuard { g: a.l.lock_level(LEVEL, true) };
            (ga, gb)
        }
    }
}
