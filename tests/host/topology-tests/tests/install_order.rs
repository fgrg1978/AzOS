// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Nothing acts on a topology that is not installed yet. Its own binary: the slot is set once per process.

use azos_topology::{early_read, fill_default_minimal, get, init_with, installed, peek};

/// One function: the slot is a `static`, and the order is what is tested.
///
/// **Canary.** `topology-early-read-canary`: the early `get` is not kept.
#[test]
fn early_read_is_kept() {
    assert!(installed().is_none(), "no install, nothing to hand a boot step");
    assert!(peek().is_none());
    assert_eq!(early_read(), None, "asking whether there is one is no early read");

    let line = line!() + 1;
    assert!(get().is_none());
    let first = early_read().expect("the read before the install");
    assert_eq!(first.line, line);
    assert!(first.file().ends_with("install_order.rs"), "{}", first.file());
    assert!(get().is_none());
    assert_eq!(early_read(), Some(first), "the first one stands");

    init_with(|t| {
        fill_default_minimal(t);
        t.set_operator_pubkey([7; 32]);
    })
    .expect("installs");
    assert_eq!(installed().expect("installed").operator_pubkey(), [7; 32], "a step that takes it reads the key");
    assert!(get().is_some());
    assert_eq!(early_read(), Some(first));
}

/// The boot files that run before `init_scheduler` installs the topology ask for none: they take [`peek`] and have an answer, or wait.
///
/// **Canary.** Put `azos_topology::get()` back in `persist.rs`: this names the file.
#[test]
fn early_files_read_no_topology() {
    const BEFORE: [(&str, &str); 9] = [
        ("early.rs", include_str!("../../../../kernel/src/boot/early.rs")),
        ("devices.rs", include_str!("../../../../kernel/src/boot/devices.rs")),
        ("entropy.rs", include_str!("../../../../kernel/src/boot/entropy.rs")),
        ("config_auth.rs", include_str!("../../../../kernel/src/boot/config_auth.rs")),
        ("persist.rs", include_str!("../../../../kernel/src/boot/persist.rs")),
        ("network.rs", include_str!("../../../../kernel/src/boot/network.rs")),
        ("security.rs", include_str!("../../../../kernel/src/boot/security.rs")),
        ("robot.rs", include_str!("../../../../kernel/src/boot/robot.rs")),
        ("hwbus.rs", include_str!("../../../../kernel/src/boot/hwbus.rs")),
    ];
    for (name, text) in BEFORE {
        assert!(!text.contains("azos_topology::get()"), "{name} runs before the topology is installed");
    }
}

/// **Canary.** Move the call above `install_topology`: there is no value to pass, and this is red as well.
#[test]
fn safety_authority_takes_the_install() {
    const SCHED_INIT: &str = include_str!("../../../../kernel/src/boot/sched_init.rs");
    let install = SCHED_INIT.find("let installed = install_topology(num_cpus, dtb_ptr);").expect("the install");
    let authority = SCHED_INIT.find("install_safety_authority(installed);").expect("the operator key and the fence's sources");
    let ingress = SCHED_INIT.find("azos_safety_core::estop_in::provision();").expect("the release over the network");
    assert!(install < authority && authority < ingress);
}
