// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use std::path::Path;
use std::sync::Mutex;

use azos_abi::ushell::StopReason;

use crate::linux_hooks::{self, install, LinuxHooks, LinuxRuns};

static ROBUST: Mutex<Option<(u32, usize, u64, u32)>> = Mutex::new(None);

static HOOKS: LinuxHooks = LinuxHooks {
    runs: || LinuxRuns { runs: true, in_kernel_table: false },
    stop_signal: |r| 100 + r.tag() as u32,
    robust_exit: |proc_id, idx, head, tid| *ROBUST.lock().unwrap() = Some((proc_id, idx, head, tid)),
};

// One test owns the hooks: they are one process-wide static.
#[test]
fn hooks_answer_closed_until_installed() {
    assert_eq!(linux_hooks::runs(), LinuxRuns::NONE, "a Linux row can be spawned before the personality is installed");
    assert_eq!(linux_hooks::stop_signal(StopReason::OPERATOR), None, "a stop is posted as a signal before the install");
    linux_hooks::robust_exit(1, 2, 0x1000, 3);
    assert_eq!(*ROBUST.lock().unwrap(), None, "a robust list was walked before the install");

    install(&HOOKS);
    assert_eq!(linux_hooks::runs(), LinuxRuns { runs: true, in_kernel_table: false }, "the spawn check does not reach the personality");
    assert_eq!(linux_hooks::stop_signal(StopReason::OPERATOR.with_tag(2)), Some(102), "the stop reason does not reach the personality");
    linux_hooks::robust_exit(1, 2, 0x1000, 3);
    assert_eq!(*ROBUST.lock().unwrap(), Some((1, 2, 0x1000, 3)), "the robust list walk does not reach the personality");
}

fn rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).expect("sched source dir") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn sched_names_no_linux_crate() {
    let sched = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../crates/core/sched");
    let manifest = std::fs::read_to_string(sched.join("Cargo.toml")).expect("sched manifest");
    let dep = manifest.lines().filter(|l| !l.trim_start().starts_with('#')).find(|l| l.contains("azos_linux_abi") || l.contains("azos-linux-abi"));
    assert!(dep.is_none(), "the scheduler depends on the Linux personality's crate: {dep:?}");
    let mut files = Vec::new();
    rs_files(&sched.join("src"), &mut files);
    assert!(files.len() > 40, "the sched sources moved: {} files", files.len());
    for f in files {
        let text = std::fs::read_to_string(&f).expect("sched source");
        let hit = text.lines().filter(|l| !l.trim_start().starts_with("//")).find(|l| l.contains("azos_linux_abi"));
        assert!(hit.is_none(), "{} names the Linux personality's crate: {hit:?}", f.display());
    }
}
