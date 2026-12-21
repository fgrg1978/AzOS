// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::builder::{manager_caps, manager_starts, MANAGER_CAPS_MAX, TASK_COMPMGR_IMAGE};

/// The built-in topology has the manager's row exactly when the build has
/// its image (Kconfig `USERSPACE_COMPMGR`): a row for an image the volume
/// lacks would be started, and refused, on every boot.
///
/// **Canary.** Push the row unconditionally in `default_minimal_topology`:
/// with the image off, the row is there and this fails.
#[test]
fn the_managers_row_follows_its_image() {
    let topo = azos_topology::default_minimal();
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(TASK_COMPMGR_IMAGE));
    assert_eq!(row.is_some(), azos_topology::builder::COMPMGR_ROW);
    assert_eq!(azos_topology::builder::COMPMGR_ROW, azos_limits::USERSPACE_COMPMGR);
}

/// The manager's budget holds what it takes at spawn (33 pages measured on
/// x86_64) and the largest components view the kernel publishes: with the
/// view at its cap the manager still maps its plan.
///
/// **Canary.** Feature `compmgr-budget-canary` puts back the fixed 32 pages
/// that broke the boot (`cannot map the plan`): this fails.
#[test]
fn compmgr_budget() {
    if !azos_topology::builder::COMPMGR_ROW {
        return;
    }
    let topo = azos_topology::default_minimal();
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(TASK_COMPMGR_IMAGE)).expect("COMPMGR.ELF row");
    let view = azos_topology::memory::units_for(azos_topology::builder::INSPECT_VIEW_PAGES_MAX as u64, 1u64 << azos_limits::PAGE_SHIFT);
    assert!(u64::from(row.mem_pages) >= 33 + view, "{} pages: the 33 of its image and {} of the largest view", row.mem_pages, view);
}

fn manager_launches(topo: &azos_topology::Topology<'_>) -> Vec<String> {
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(TASK_COMPMGR_IMAGE)).expect("COMPMGR.ELF row");
    topo.caps_of(row)
        .iter()
        .filter(|c| c.kind == CapKind::Node && c.perms == CapPerms::EXEC)
        .map(|c| c.target.as_str().to_string())
        .collect()
}

/// The manager's launch grants are exactly the rows it starts, in row
/// order, and it starts: every `start = true` row but its own. The buzzer's
/// ring-3 host, the row of a driver that moves between hosts, is one of
/// them like any other.
///
/// **Canary.** Start the grants one row late (skip the first startable
/// row in `default_minimal_topology`): the lists differ. Put back the
/// `!place.elastic()` clause in `manager_starts`: the buzzer's row is
/// started (`start = true`) and not in `wanted`, so the last assertion
/// of the buzzer fails.
#[test]
fn the_manager_may_launch_exactly_the_rows_it_starts() {
    if !azos_topology::builder::COMPMGR_ROW {
        return; // no row, no grants (`the_managers_row_follows_its_image`)
    }
    let topo = azos_topology::default_minimal();
    let wanted: Vec<String> = topo.tasks().iter().filter(|r| manager_starts(r)).map(|r| r.name.as_str().to_string()).collect();
    assert_eq!(manager_launches(&topo), wanted);
    assert!(wanted.len() < MANAGER_CAPS_MAX, "{} startable rows past the manager's table", wanted.len());
    // The elastic row is the manager's like any other: started, it is in
    // the list, and its launch grant is minted (the list above).
    let Some(buzz) = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"BUZZDRV.ELF")) else {
        assert!(!azos_topology::builder::BUZZDRV_ROW);
        return;
    };
    assert!(buzz.place.elastic());
    assert_eq!(wanted.iter().any(|n| n == "BUZZDRV.ELF"), buzz.start);
    // Nor is the manager its own component.
    assert!(!wanted.iter().any(|n| n.as_bytes() == TASK_COMPMGR_IMAGE));
    // The row starts, so the kernel starts it, and restarts it.
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(TASK_COMPMGR_IMAGE)).unwrap();
    assert!(row.start);
    assert_eq!(row.restart, azos_topology::RestartPolicy::OnFailure);
}

/// A fixed driver placed in the kernel has one host, the kernel's task:
/// the manager does not start its ring-3 image beside it, so two hosts
/// never drive the same device. `stateless` does not make a
/// driver move: only one with a placement controller (`MOVABLE_DRIVERS`,
/// the buzzer) does, and keeps its ring-3 standby wherever it starts
///. A fixed ring-3 driver starts.
///
/// **Canary.** Drop the `!(host == Kernel && !moves_at_run_time())` clause
/// from `manager_starts`: `INA.ELF` is started and the first assertion
/// fails. Make `moves_at_run_time` read `stateless` alone: `INAS.ELF` is
/// started and the second fails.
#[test]
fn the_manager_does_not_start_a_fixed_driver_placed_in_the_kernel() {
    let mut topo = azos_topology::Topology::empty();
    azos_topology::parse_caps(
        b"format = 1\n[task.INA.ELF]\nplace = \"kernel\"\nstart = true\ncaps = []\n\
              [task.INAS.ELF]\nplace = \"kernel\"\nstateless = true\nstart = true\ncaps = []\n\
              [task.BUZZDRV.ELF]\nplace = \"kernel\"\nstateless = true\nstart = true\ncaps = []\n\
              [task.R3.ELF]\nstart = true\ncaps = []\n\
              [task.OFF.ELF]\nplace = \"ring3\"\ncaps = []\n",
        &mut topo,
    )
    .unwrap();
    let starts = |n: &[u8]| manager_starts(topo.find_task(&azos_topology::MaybeStr::from_bytes(n)).unwrap());
    assert!(!starts(b"INA.ELF"), "a fixed driver placed in the kernel got a ring-3 host too");
    assert!(!starts(b"INAS.ELF"), "a stateless row of a driver the kernel does not move got a ring-3 host too");
    assert!(starts(b"BUZZDRV.ELF"), "the standby ring-3 host of a driver that moves was not started");
    assert!(starts(b"R3.ELF"));
    assert!(!starts(b"OFF.ELF"));
}

/// The row's cap slots and the manager's table agree.
#[test]
fn the_caps_slots_follow_the_managers_table() {
    assert_eq!(MANAGER_CAPS_MAX, 1 + crate::tree::MAX_COMPONENTS);
}

/// A row the manager would start past its table is refused, not left
/// without its launch grant.
///
/// **Canary.** Delete the `TooManyComponents` return in `manager_caps`: the
/// last assertion fails (the row past the table has no slot).
#[test]
fn the_manager_refuses_rows_past_its_table() {
    let rows = |n: usize| {
        let mut t = Box::new(azos_topology::Topology::empty());
        let body: String = (0..n).map(|i| format!("[task.R{i}.ELF]\nstart = true\ncaps = []\n")).collect();
        azos_topology::parse_caps(crate::topo_rows::leak(format!("format = 1\n{body}")).as_bytes(), &mut t).unwrap();
        t
    };
    let full = rows(crate::tree::MAX_COMPONENTS);
    let (caps, n) = manager_caps(&full).expect("a full table");
    assert_eq!(n, 1 + azos_topology::builder::PRIVATE_SCRATCH as usize + crate::tree::MAX_COMPONENTS);
    let last = format!("R{}.ELF", crate::tree::MAX_COMPONENTS - 1);
    assert!(caps[..n].iter().any(|c| c.target.as_bytes() == last.as_bytes() && c.perms == CapPerms::EXEC));
    assert_eq!(manager_caps(&rows(crate::tree::MAX_COMPONENTS + 1)).err(), Some(azos_topology::AdmissionError::TooManyComponents));
}

/// Every distinct image any row may launch is interned in the kernel's
/// launch-name table (`azos_ipc::launch_cap::MAX_LAUNCH_NAMES`); a name
/// past it is a grant the kernel refuses to mint.
#[test]
fn the_launch_names_fit_the_kernels_table() {
    let max = crate::launch_cap::MAX_LAUNCH_NAMES;
    let topo = azos_topology::default_minimal();
    let mut names: Vec<&str> = Vec::new();
    for r in topo.tasks() {
        for c in topo.caps_of(r) {
            if c.kind == CapKind::Node && c.perms == CapPerms::EXEC && !c.target.as_str().starts_with('/')
                && !c.target.as_str().starts_with("pkg.")
                && !names.contains(&c.target.as_str())
            {
                names.push(c.target.as_str());
            }
        }
    }
    assert!(names.len() <= max, "{} launch names ({names:?}) for a table of {max}", names.len());
}
