// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// What the boot reads from the volume, and what the recovery console and the crash log copy, is owned or handed to one holder.
/// Mutant `boot-text-static-mut`.
#[test]
fn boot_and_recovery_keep_no_static_mut() {
    for (name, src) in [
        ("topology", include_str!("../../../../kernel/src/boot/topology.rs")),
        ("config_auth", include_str!("../../../../kernel/src/boot/config_auth.rs")),
        ("loader", include_str!("../../../../kernel/src/tasks/loader.rs")),
        ("recovery", include_str!("../../../../crates/core/recovery/src/lib.rs")),
        ("ota", include_str!("../../../../crates/core/recovery/src/ota.rs")),
        ("crash_log", include_str!("../../../../crates/fs/src/crash_log.rs")),
        ("display", include_str!("../../../../crates/drivers/display/src/lib.rs")),
        ("ramfb", include_str!("../../../../crates/drivers/display/src/ramfb.rs")),
        ("console", include_str!("../../../../crates/drivers/console/src/uart_console.rs")),
        ("blk_ktests", include_str!("../../../../kernel/src/boot/blk_ktests.rs")),
    ] {
        assert!(!src.contains("static mut "), "{name} shares a buffer that nothing guards");
    }
}

/// The buffers of the boot's files come from `vfs_read_owned`, for which an exhausted heap is a failed read, and what it said
/// is what the policy of each file judges.
/// Mutants `boot-text-heap-panics`, `boot-config-heap-as-absent`.
#[test]
fn boot_reads_survive_an_exhausted_heap() {
    let topology = include_str!("../../../../kernel/src/boot/topology.rs");
    let config = include_str!("../../../../kernel/src/boot/config_auth.rs");
    for (name, src) in [("topology", topology), ("config_auth", config)] {
        for panics in ["vec![", "with_capacity", "Box::new", "to_vec()", "shrink_to_fit"] {
            assert!(!src.contains(panics), "{name}: `{panics}` stops the machine when the heap is exhausted");
        }
    }
    assert_eq!(topology.matches("vfs_read_owned(").count(), 3);
    assert_eq!(config.matches("vfs_read_owned(").count(), 4);
    assert!(config.contains("} else if ini_read == FileRead::Failed {\n        ConfigSigCheck::Unreadable\n"));
    assert!(config.contains("            FileRead::Failed => ConfigSigCheck::Unreadable,\n"));
    assert!(topology.contains("if *r == FileRead::Absent { m } else { m | 1 << i }"), "a failed read is a file that is there");
}
