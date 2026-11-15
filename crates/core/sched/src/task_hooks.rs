// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What other crates keep per task, told at the task's lifecycle points.
//!
//! The crates that keep it (`azos_ipc`'s capability tables and mapping
//! records, the driver supervisor, the introspection tree) depend on this one,
//! so the scheduler reaches them through functions the kernel installs once at
//! boot: one [`TaskHooks`], every field given, so an installer cannot leave a
//! lifecycle point out. Before the install each point is a no-op (an early
//! boot or a host test has no subscriber).
//!
//! The six are copied into one `ro_after_init` static: a call site loads its
//! function at a fixed offset from one base, as each separate hook did, with
//! no pointer to chase.

use azos_common::hook::Hook;

/// The lifecycle points and the function each one calls.
pub struct TaskHooks {
    /// A task exits, with its TID, from `task_exit_with_code` before its
    /// address space goes: everything it held is released.
    pub exit: fn(u32),
    /// An exec's commit, with the process's TID and the page-table root of the
    /// space it leaves (0: none), once the task has the new image and before
    /// the old address space is destroyed: what names the old image's page
    /// tables is forgotten.
    pub exec: fn(u32, usize),
    /// An exec'ing thread takes its process's identity from the leader
    /// (`exec_take_over`), `(from_idx, to_idx, tid)`, with interrupts off and
    /// before the TID swap: what is kept per pool slot moves with it.
    pub identity: fn(usize, usize, u32),
    /// A pool slot's row of the task list changed (`task_row_at`). Called with
    /// interrupts off and under the pool lock at some sites: it takes no lock
    /// and does not wait. `None` when nothing shows the task list.
    pub view: Option<fn(usize)>,
    /// The exiting task's TID, after its address space is torn down and
    /// before its exit notice.
    pub exit_late: fn(u32),
    /// A fork, `(parent_tid, child_tid)`, before the child can run.
    pub fork: fn(u32, u32),
}

#[repr(C)]
struct Slots {
    exit: Hook<fn(u32)>,
    exec: Hook<fn(u32, usize)>,
    identity: Hook<fn(usize, usize, u32)>,
    view: Hook<fn(usize)>,
    exit_late: Hook<fn(u32)>,
    fork: Hook<fn(u32, u32)>,
}

#[cfg_attr(target_os = "none", link_section = ".data.ro_after_init")]
static SLOTS: Slots = Slots {
    exit: Hook::new("TaskHooks::exit"),
    exec: Hook::new("TaskHooks::exec"),
    identity: Hook::new("TaskHooks::identity"),
    view: Hook::new("TaskHooks::view"),
    exit_late: Hook::new("TaskHooks::exit_late"),
    fork: Hook::new("TaskHooks::fork"),
};

/// The view hook a kernel installs: none when its task list has no pages
/// (`admin_pages == 0`), so a kernel with nothing to publish pays no call at
/// each change of a slot.
pub const fn view_hook(admin_pages: usize, f: fn(usize)) -> Option<fn(usize)> {
    if admin_pages == 0 && !cfg!(feature = "view-hook-always-canary") { None } else { Some(f) }
}

/// Install the lifecycle hooks. Once, during boot, before the seal.
pub fn install_task_hooks(h: &'static TaskHooks) {
    SLOTS.exit.set(h.exit);
    SLOTS.exec.set(h.exec);
    SLOTS.identity.set(h.identity);
    if let Some(v) = h.view {
        SLOTS.view.set(v);
    }
    SLOTS.exit_late.set(h.exit_late);
    if !cfg!(feature = "task-hook-unset-canary") {
        SLOTS.fork.set(h.fork);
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
pub(crate) fn identity(from: usize, to: usize, tid: u32) {
    if let Some(f) = SLOTS.identity.get() {
        f(from, to, tid);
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

#[inline]
pub(crate) fn forked(parent: u32, child: u32) {
    if let Some(f) = SLOTS.fork.get() {
        f(parent, child);
    }
}
