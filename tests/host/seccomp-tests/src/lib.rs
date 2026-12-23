// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for the syscall filter (AQ11).
//!
//! **WHY.** The filter is this kernel's seccomp: the only thing standing
//! between a ring-3 driver and the whole syscall table. It had zero host
//! coverage, and its default state is `SyscallFilter::disabled()`, which
//! means *allow everything* — so every failure mode here is fail-open unless
//! the code is careful, and "careful" is exactly what a test is for.
//!
//! The real modules are pulled in with `#[path]`. `seccomp.rs` reaches for
//! `crate::task` and `crate::scheduler`; the first is re-exported straight
//! from the real `filter.rs`, and the second is the one stand-in here — it
//! holds the current task's filter in a static instead of a TCB slot. That
//! is a faithful model: the kernel's versions are plain field accessors
//! (`TASKS[idx].syscall_filter`), so what these tests exercise is
//! `activate_profile`'s policy, which is where the decisions live.

#[expect(dead_code, reason = "The host calls only the filter operations needed by seccomp")]
#[path = "../../../../crates/core/sched/src/filter.rs"]
mod filter;

/// `seccomp.rs` says `crate::task::SyscallFilter`. In the kernel those types
/// live in `task.rs`, which re-exports them from `filter.rs`; here the
/// re-export is all that is needed.
mod task {
    // Mirrors the kernel's re-export surface; `seccomp.rs` uses only the first.
    #[expect(unused_imports, reason = "The task stand-in mirrors the kernel's filter re-exports")]
    pub use crate::filter::{SyscallFilter, TaskInit, SYSCALL_FILTER_MAX};
}

/// Stand-in for the two TCB accessors `activate_profile` calls.
mod scheduler {
    use crate::filter::SyscallFilter;
    use std::sync::Mutex;

    static CURRENT: Mutex<SyscallFilter> = Mutex::new(SyscallFilter::disabled());

    pub fn current_syscall_filter() -> SyscallFilter {
        *CURRENT.lock().unwrap()
    }

    pub fn set_current_syscall_filter(f: SyscallFilter) {
        *CURRENT.lock().unwrap() = f;
    }

    /// Not a kernel function: the tests need to put the "current task" back to
    /// its birth state, which in the kernel is what slot reuse does.
    #[allow(dead_code, reason = "The scheduler reset is only called under cfg(test)")]
    pub fn reset_for_test() {
        *CURRENT.lock().unwrap() = SyscallFilter::disabled();
    }
}

#[expect(dead_code, reason = "The host drives profile activation without the full syscall entry path")]
#[path = "../../../../crates/core/caps/src/seccomp.rs"]
mod seccomp;

/// `SYS_SPAWN_EX`'s decisions (native spawn). It names `crate::seccomp` and
/// `crate::filter`, the two modules above, and nothing of the scheduler.
#[allow(dead_code, reason = "The spawn-policy paths are exercised only under cfg(test)")]
#[path = "../../../../crates/core/caps/src/spawn_policy.rs"]
mod spawn_policy;

#[cfg(test)]
fn row(image: &str) -> &'static seccomp::ImageProfile {
    seccomp::profile_named(image.as_bytes()).expect(image)
}

#[cfg(test)]
mod filter_semantics;

#[cfg(test)]
mod bitmap_equivalence;

#[cfg(test)]
mod exec_filter_carry;

#[cfg(test)]
mod profiles;

#[cfg(test)]
mod activation;

#[cfg(test)]
mod metadata_wrapper;

#[cfg(test)]
mod dispatch_guards;

#[cfg(test)]
mod locked_rows;

#[cfg(test)]
mod fork_capable_rows;

#[cfg(test)]
mod syscall_entry_order;

#[cfg(test)]
mod package_images;

#[cfg(test)]
mod image_profiles;

#[cfg(test)]
mod test_images;
