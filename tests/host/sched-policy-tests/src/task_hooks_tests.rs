// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use std::sync::atomic::{AtomicU32, Ordering};

use crate::task_hooks::{self, install_task_hooks, view_hook, TaskHooks};

static CALLS: [AtomicU32; 7] = [const { AtomicU32::new(0) }; 7];

fn calls() -> [u32; 7] {
    core::array::from_fn(|i| CALLS[i].load(Ordering::Relaxed))
}

fn view(idx: usize) {
    CALLS[3].store(idx as u32, Ordering::Relaxed);
}

const fn hooks(view: Option<fn(usize)>) -> TaskHooks {
    TaskHooks {
        rt_left: |owner, tid, priority| CALLS[6].store(100 * owner + 10 * tid + priority, Ordering::Relaxed),
        exit: |tid| CALLS[0].store(tid, Ordering::Relaxed),
        exec: |tid, _| CALLS[1].store(tid, Ordering::Relaxed),
        carried: |thread, leader| CALLS[2].store(thread as u32 * 10 + leader as u32, Ordering::Relaxed),
        view,
        exit_late: |tid| CALLS[4].store(tid, Ordering::Relaxed),
        fork: |parent, child| CALLS[5].store(parent * 100 + child, Ordering::Relaxed),
    }
}

static NO_VIEW: TaskHooks = hooks(None);
static HOOKS: TaskHooks = hooks(Some(view));

fn fire() {
    task_hooks::rt_left(2, 1, 7);
    task_hooks::exit(11);
    task_hooks::exec(12, 0);
    task_hooks::carried(1, 3);
    task_hooks::view(14);
    task_hooks::exit_late(15);
    task_hooks::forked(1, 6);
}

// One test owns the hooks: they are one process-wide static.
#[test]
fn every_lifecycle_point_reaches_its_hook_after_the_install() {
    fire();
    assert_eq!(calls(), [0; 7], "a lifecycle point reached a hook before the install");
    install_task_hooks(&NO_VIEW);
    fire();
    assert_eq!(calls(), [11, 12, 13, 0, 15, 106, 217], "a lifecycle point did not reach its hook, or a view hook ran with none installed");
    install_task_hooks(&HOOKS);
    fire();
    assert_eq!(calls(), [11, 12, 13, 14, 15, 106, 217], "a lifecycle point did not reach its hook");
}

#[test]
fn the_view_hook_follows_the_admin_pages() {
    assert!(view_hook(0, view).is_none(), "a kernel with no admin pages installs a view hook");
    assert!(view_hook(16, view).is_some(), "a kernel with admin pages installs no view hook");
}
