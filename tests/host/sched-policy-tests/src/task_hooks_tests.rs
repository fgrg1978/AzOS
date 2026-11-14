// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use std::sync::atomic::{AtomicU32, Ordering};

use crate::task_hooks::{self, install_task_hooks, TaskHooks};

static CALLS: [AtomicU32; 6] = [const { AtomicU32::new(0) }; 6];

fn calls() -> [u32; 6] {
    core::array::from_fn(|i| CALLS[i].load(Ordering::Relaxed))
}

static HOOKS: TaskHooks = TaskHooks {
    exit: |tid| CALLS[0].store(tid, Ordering::Relaxed),
    exec: |tid, _| CALLS[1].store(tid, Ordering::Relaxed),
    identity: |from, to, tid| CALLS[2].store(tid + from as u32 + to as u32, Ordering::Relaxed),
    view: Some(|idx| CALLS[3].store(idx as u32, Ordering::Relaxed)),
    exit_late: |tid| CALLS[4].store(tid, Ordering::Relaxed),
    fork: |parent, child| CALLS[5].store(parent * 100 + child, Ordering::Relaxed),
};

fn fire() {
    task_hooks::exit(11);
    task_hooks::exec(12, 0);
    task_hooks::identity(1, 2, 10);
    task_hooks::view(14);
    task_hooks::exit_late(15);
    task_hooks::fork(1, 6);
}

// One test owns the hooks: they are one process-wide static.
#[test]
fn every_lifecycle_point_reaches_its_hook_after_the_install() {
    fire();
    assert_eq!(calls(), [0; 6], "a lifecycle point reached a hook before the install");
    install_task_hooks(&HOOKS);
    fire();
    assert_eq!(calls(), [11, 12, 13, 14, 15, 106], "a lifecycle point did not reach its hook");
}
