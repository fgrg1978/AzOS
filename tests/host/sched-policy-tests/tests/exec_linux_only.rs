// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an exec from a thread needs is not in a native kernel.

fn code(src: &str) -> String {
    src.lines().map(|l| l.split("//").next().unwrap_or_default()).collect::<Vec<_>>().join("\n")
}

/// Only a Linux `execve` by a thread hands an image to its leader: the hook that carries the thread's labels, the exec
/// turn of a group and the scheduler's exec module are compiled out of a kernel without the Linux personality. Mutants
/// `carry-hook-native`, `exec-module-native`.
#[test]
fn exec_hand_over_linux_only() {
    let gated = |src: &str, starts: &[&str], uses: usize, name: &str| {
        let lines: Vec<&str> = src.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        let at: Vec<usize> = (1..lines.len()).filter(|&i| starts.iter().any(|p| lines[i].starts_with(p))).collect();
        assert_eq!(at.len(), uses, "{name}: the exec hand-over's lines moved");
        for i in at {
            assert!(lines[i - 1].starts_with("#[cfg(") && lines[i - 1].contains("feature = \"personality-linux\"")
                && !lines[i - 1].contains("personality-foreign"), "{name}: {} is in a native kernel", lines[i]);
        }
    };
    let boot = code(include_str!("../../../../kernel/src/boot/sched/task.rs"));
    let hooks = code(include_str!("../../../../crates/core/sched/src/task_hooks.rs"));
    let sched = code(include_str!("../../../../crates/core/sched/src/scheduler/mod.rs"));
    let life = code(include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"));
    gated(&boot, &["carried:"], 1, "boot/sched/task.rs");
    gated(&hooks, &["pub carried:", "carried:", "SLOTS.carried.set(", "pub(crate) fn carried("], 5, "task_hooks.rs");
    gated(&sched, &["mod exec;", "pub use exec::", "pub(crate) use exec::"], 3, "scheduler/mod.rs");
    gated(&life, &["super::exec::"], 2, "scheduler/lifecycle.rs");
}
