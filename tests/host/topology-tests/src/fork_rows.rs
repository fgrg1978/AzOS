// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A fork child is one of its row's live instances (`row_claim_for_fork`), so
//! an image whose seccomp profile lists `SYS_FOREIGN_FORK` must run under a row
//! that declares more than one; the `autorun` fallback declares one.

use azos_topology::{default_minimal, AUTORUN_ROW, RING3_DEFAULT_PAGES};

/// Read as text: compiling `seccomp.rs` needs the build's image digests.
const SECCOMP_RS: &str = include_str!("../../../../crates/core/caps/src/seccomp.rs");
#[cfg(feature = "vsbench-row")]
const VSBENCH_CORE_RS: &str = include_str!("../../../../userspace/bench/vsbench/src/bench_core.rs");

/// Each image whose profile lists the fork, and whether this build pushes the
/// row it runs under: the condition its row is built under.
const FORKING_ROWS: &[(&str, bool)] = &[
    ("IPCTEST.ELF", cfg!(feature = "ipc-endpoint-canary") && azos_limits::USERSPACE_IPCTEST && !cfg!(feature = "vsbench-row")),
    ("VSBENCH.ELF", cfg!(feature = "vsbench-row")),
    ("LXHELLO.ELF", azos_topology::builder::LXHELLO_ROW),
    ("BUSYBOX.ELF", azos_topology::builder::BUSYBOX_ROW),
    ("LXTHR.ELF", azos_topology::builder::LXTHR_ROW),
];

struct Profile {
    image: &'static str,
    fork: Fork,
}

enum Fork {
    Listed,
    AuditOnly,
    Denied,
}

fn profiles() -> Vec<Profile> {
    SECCOMP_RS
        .split("ImageProfile {")
        .skip(1)
        .filter_map(|block| {
            let code: Vec<&str> =
                block.lines().take_while(|l| *l != "    },").map(|l| l.split("//").next().unwrap_or("")).collect();
            let code = code.join("\n");
            let image = block.split("image: \"").nth(1)?.split('"').next()?;
            let audit = match (code.contains("audit: true"), code.contains("audit: false")) {
                (true, false) => true,
                (false, true) => false,
                _ => panic!("{image}: no literal audit mode"),
            };
            let fork = match (code.contains("SYS_FOREIGN_FORK"), audit) {
                (true, _) => Fork::Listed,
                (false, true) => Fork::AuditOnly,
                (false, false) => Fork::Denied,
            };
            Some(Profile { image, fork })
        })
        .collect()
}

#[cfg(feature = "vsbench-row")]
fn bench_const(name: &str) -> u64 {
    let decl = format!("pub const {name}: u64 = ");
    let tail = VSBENCH_CORE_RS.split(decl.as_str()).nth(1).unwrap_or_else(|| panic!("bench_core.rs has no {name}"));
    tail.split(';').next().unwrap().trim().parse().unwrap()
}

/// An audit-mode profile lets any call through, so it says nothing about what
/// its image issues: only a listed fork counts.
#[test]
fn forking_image_row_admits_children() {
    let forking: Vec<&str> = profiles().into_iter().filter(|p| matches!(p.fork, Fork::Listed)).map(|p| p.image).collect();
    let mut named: Vec<&str> = FORKING_ROWS.iter().map(|(image, _)| *image).collect();
    let mut found = forking.clone();
    named.sort_unstable();
    found.sort_unstable();
    assert_eq!(found, named, "a profile that forks needs its row condition here");
    let topo = default_minimal();
    for &(image, _) in FORKING_ROWS.iter().filter(|(_, built)| *built) {
        let row = topo.row_mem(image.as_bytes(), Some(AUTORUN_ROW), RING3_DEFAULT_PAGES).expect(image);
        assert_eq!(row.row, image.as_bytes(), "{image} forks under the `autorun` row");
        assert!(row.instances > 1, "{image} forks under a row of {} instance", row.instances);
    }
}

#[cfg(feature = "vsbench-row")]
#[test]
fn vsbench_row_holds_its_lanes() {
    use azos_topology::MaybeStr;
    let topo = default_minimal();
    let row = topo.find_task(&MaybeStr::from_bytes(b"VSBENCH.ELF")).expect("VSBENCH.ELF");
    let autorun = topo.find_task(&MaybeStr::from_bytes(AUTORUN_ROW)).expect("autorun");
    assert!(u64::from(row.instance_count()) >= bench_const("N_LOAD_PEERS") + 2, "the parent, competitors and exiting peer");
    let fault_lane = bench_const("N_FAULT_PAGES") * bench_const("PAGE") / azos_topology::TOPOLOGY_PAGE;
    assert!(row.mem_pages as u64 > fault_lane, "the map+touch lane alone needs {fault_lane} pages");
    assert_eq!((row.class_name, row.priority), (autorun.class_name, autorun.priority));
    assert!(topo.caps_of(row).is_empty(), "its capabilities stay the autorun row's");
}

/// Boot admission's inputs (`kernel/src/boot/topology.rs`): a row forks unless
/// its image's profile neither lists the fork nor is in audit mode; the
/// reserve is Kconfig's plus one vDSO frame per task slot.
#[cfg(feature = "vsbench-row")]
#[test]
fn vsbench_topology_admitted_128_mib() {
    // The fewest free pages a 128 MiB QEMU gate boot has measured.
    const FREE_128_MIB: u64 = 28_640;
    let profiles = profiles();
    let may_fork = |t: &azos_topology::TaskSpec<'_>| {
        let name = t.name.as_bytes();
        name == AUTORUN_ROW
            || profiles.iter().find(|p| p.image.as_bytes() == name).is_none_or(|p| !matches!(p.fork, Fork::Denied))
    };
    let reserve = (azos_limits::MEM_KERNEL_RESERVE_KB as u64).div_ceil(4)
        + azos_topology::units_for(azos_limits::MAX_TASKS as u64, 1 << azos_limits::PAGE_SHIFT);
    let topo = default_minimal();
    let r = topo.memory_admission(FREE_128_MIB, reserve, RING3_DEFAULT_PAGES, &may_fork);
    assert!(r.is_ok(), "{r:?}");
    assert!(topo.find_task(&azos_topology::MaybeStr::from_bytes(b"IPCTEST.ELF")).is_none(), "a vsbench kernel carries no row for the IPC probe");
}
