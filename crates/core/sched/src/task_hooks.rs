// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Lifecycle points the kernel installs once. Before that each call is a no-op.
//! One `ro_after_init` slot per point: the call site loads a fixed offset, no pointer chase.

use azos_common::hook::Hook;

pub struct TaskHooks {
    /// A shared ring may still contain entries this RT thread published.
    pub rt_left: fn(u32, u32, u32),
    /// Before the address space goes.
    pub exit: fn(u32),
    /// `(tid, old_root)`. `old_root` 0 means none. Before the old space is destroyed.
    pub exec: fn(u32, usize),
    /// `(thread_idx, leader_idx)`: an exec by a thread that is not the leader. What the new image keeps of the thread goes to the leader, which runs it.
    #[cfg(any(test, feature = "personality-linux"))]
    pub carried: fn(usize, usize),
    /// Interrupts off, sometimes under the pool lock: takes no lock and does not wait.
    pub view: Option<fn(usize)>,
    /// After the address space is gone, before the exit notice.
    pub exit_late: fn(u32),
    /// `(parent_tid, child_tid)`, before the child can run.
    #[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
    pub fork: fn(u32, u32),
}

#[repr(C)]
struct Slots {
    rt_left: Hook<fn(u32, u32, u32)>,
    exit: Hook<fn(u32)>,
    exec: Hook<fn(u32, usize)>,
    #[cfg(any(test, feature = "personality-linux"))]
    carried: Hook<fn(usize, usize)>,
    view: Hook<fn(usize)>,
    exit_late: Hook<fn(u32)>,
    #[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
    fork: Hook<fn(u32, u32)>,
}

#[cfg_attr(target_os = "none", link_section = ".data.ro_after_init")]
static SLOTS: Slots = Slots {
    rt_left: Hook::new("TaskHooks::rt_left"),
    exit: Hook::new("TaskHooks::exit"),
    exec: Hook::new("TaskHooks::exec"),
    #[cfg(any(test, feature = "personality-linux"))]
    carried: Hook::new("TaskHooks::carried"),
    view: Hook::new("TaskHooks::view"),
    exit_late: Hook::new("TaskHooks::exit_late"),
    #[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
    fork: Hook::new("TaskHooks::fork"),
};

/// `None` when `admin_pages == 0`: nothing to publish, so a slot change pays no call.
pub const fn view_hook(admin_pages: usize, f: fn(usize)) -> Option<fn(usize)> {
    if admin_pages == 0 && !cfg!(feature = "view-hook-always-canary") { None } else { Some(f) }
}

/// Once, during boot, before the seal.
pub fn install_task_hooks(h: &'static TaskHooks) {
    SLOTS.rt_left.set(h.rt_left);
    SLOTS.exit.set(h.exit);
    SLOTS.exec.set(h.exec);
    #[cfg(any(test, feature = "personality-linux"))]
    SLOTS.carried.set(h.carried);
    if let Some(v) = h.view {
        SLOTS.view.set(v);
    }
    SLOTS.exit_late.set(h.exit_late);
    #[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
    if !cfg!(feature = "task-hook-unset-canary") {
        SLOTS.fork.set(h.fork);
    }
}

#[inline]
pub(crate) fn rt_left(owner: u32, tid: u32, priority: u32) {
    if let Some(f) = SLOTS.rt_left.get() {
        f(owner, tid, priority);
    }
}

#[inline]
pub(crate) fn exit(tid: u32) {
    if let Some(f) = SLOTS.exit.get() {
        f(tid);
    }
}

#[inline]
pub(crate) fn exec(tid: u32, old_root: usize) {
    if let Some(f) = SLOTS.exec.get() {
        f(tid, old_root);
    }
}

#[inline]
#[cfg(any(test, feature = "personality-linux"))]
pub(crate) fn carried(thread: usize, leader: usize) {
    if let Some(f) = SLOTS.carried.get() {
        f(thread, leader);
    }
}

#[inline]
pub(crate) fn view(idx: usize) {
    if let Some(f) = SLOTS.view.get() {
        f(idx);
    }
}

#[inline]
pub(crate) fn exit_late(tid: u32) {
    if let Some(f) = SLOTS.exit_late.get() {
        f(tid);
    }
}

#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
#[inline]
pub(crate) fn forked(parent: u32, child: u32) {
    if let Some(f) = SLOTS.fork.get() {
        f(parent, child);
    }
}
