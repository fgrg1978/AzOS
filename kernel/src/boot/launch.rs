// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel starts the component manager and nothing else in ring 3.
//! A supervisor cannot supervise itself. Nothing starts before the actuation gate, or in safe mode.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::*;

/// "/fat/" plus an 8.3 name.
const PATH_MAX: usize = 5 + 12;

const WORDS: usize = azos_limits::MAX_TASKS.div_ceil(64);

/// Said once and left out of the plan. A restart budget would otherwise keep trying.
static UNSTARTABLE: [AtomicU64; WORDS] = {
    const NONE: AtomicU64 = AtomicU64::new(0);
    [NONE; WORDS]
};

pub(crate) fn mark_unstartable(row: usize) {
    if let Some(w) = UNSTARTABLE.get(row / 64) {
        w.fetch_or(1 << (row % 64), Ordering::Release);
    }
    // The plan the manager reads says so before it runs.
    #[cfg(feature = "inspect")]
    super::inspect_views::component_unstartable(row);
}

pub(crate) fn row_startable(row: usize) -> bool {
    UNSTARTABLE.get(row / 64).is_none_or(|w| w.load(Ordering::Acquire) & (1 << (row % 64)) == 0)
}

pub(crate) fn is_component_manager(r: &azos_topology::TaskSpec) -> bool {
    r.name.as_bytes() == azos_topology::builder::TASK_COMPMGR_IMAGE
}

/// `None` when the name is not an 8.3 image directly under `/fat`.
fn image_path(row: &azos_topology::TaskSpec, buf: &mut [u8; PATH_MAX]) -> Option<usize> {
    let name = row.name.as_bytes();
    if name.len() > PATH_MAX - 5 || name.contains(&b'/') || !name.ends_with(b".ELF") {
        return None;
    }
    buf[..5].copy_from_slice(b"/fat/");
    buf[5..5 + name.len()].copy_from_slice(name);
    Some(5 + name.len())
}

pub(crate) fn on_volume(path: &[u8]) -> bool {
    let mut fds = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fds, path, azos_fs::O_RDONLY);
    if fd < 0 {
        return false;
    }
    azos_fs::vfs_close(&mut fds, fd);
    true
}

/// Kconfig CONSOLE_PROGRAM, or `init=`.
fn is_console_row(r: &azos_topology::TaskSpec) -> bool {
    let n = r.name.as_bytes();
    let configured = crate::console_mode::configured_row();
    (!configured.is_empty() && n == configured)
        || crate::console_mode::console_path().is_some_and(|c| n == c.name())
}

/// An `lx_class` row waits until the bus has bound a device of that class.
#[cfg(feature = "lx-server")]
fn launch_row_wanted(r: &azos_topology::TaskSpec) -> bool {
    r.lx_class.is_empty() || azos_drv_bus::hwbus::with(|b| b.foreign_class_bound(r.lx_class.as_str()).is_some())
}
#[cfg(not(feature = "lx-server"))]
fn launch_row_wanted(_: &azos_topology::TaskSpec) -> bool {
    true
}

/// The console row is last. The shell that follows a terminal server starts after it, or its first call has nobody to answer.
pub(crate) fn for_each_launch_row<'a>(
    topo: &'a azos_topology::Topology<'a>,
    f: &mut dyn FnMut(usize, &'a azos_topology::TaskSpec<'a>),
) {
    let console = crate::console_mode::console_path();
    let session_follower = |r: &azos_topology::TaskSpec| {
        r.name.as_bytes() == azos_topology::builder::TASK_SH_IMAGE
            && console.is_some_and(|c| c.name() == azos_topology::builder::TASK_TERMD_IMAGE)
    };
    let rows = topo.tasks();
    let console_row = console.and_then(|c| {
        rows.iter().enumerate().find(|(_, r)| r.name.as_bytes() == c.name()).filter(|(_, r)| r.start)
    });
    // With users enrolled, the login service starts the shell. With nobody enrolled, it starts here.
    let gated = azos_topology::builder::console_gated(topo.logins().len());
    let follower_row = rows
        .iter()
        .enumerate()
        .find(|(_, r)| r.start && session_follower(r))
        .filter(|_| console_row.is_some() && !gated);
    for (i, r) in rows.iter().enumerate().filter(|(_, r)| {
        r.start && !is_console_row(r) && !session_follower(r) && launch_row_wanted(r)
    }) {
        f(i, r);
    }
    if let Some((i, r)) = console_row {
        f(i, r);
    }
    if let Some((i, r)) = follower_row {
        f(i, r);
    }
}

/// The one ring-3 image the kernel supervises. Nothing in ring 3 could restart it.
fn start_manager(row: &azos_topology::TaskSpec) {
    let shown = row.name.as_str();
    let mut buf = [0u8; PATH_MAX];
    let Some(len) = image_path(row, &mut buf) else {
        kprintln!("[DRVLAUNCH] row {} has start = true but names no image on /fat -- not started", shown);
        return;
    };
    let path = &buf[..len];
    if !on_volume(path) {
        kprintln!("[DRVLAUNCH] {} is not on this volume -- not started", shown);
        return;
    }
    match drv_supervisor::spawn_supervised(path) {
        tid if tid > 0 => kprintln!("[DRVLAUNCH] {} started tid={} (start = true)", shown, tid),
        rc => kprintln!("[DRVLAUNCH] {} not started (spawn rc={})", shown, rc),
    }
}

pub(crate) fn boot_launch_task(_: usize) {
    if !azos_actuation::gate::gate_installed() {
        azos_records::kwarn!("[DRVLAUNCH] REFUSED: actuation gate is not installed -- \
                   refusing to start any ring-3 driver");
        return;
    }
    // Gate canary `safe-mode-launch-canary`: safe mode is ignored here, so
    // the `sh: safe mode` row's forbidden `[compmgr] start SH.ELF` binds.
    if azos_actuation::estop::safe_mode_active() && !cfg!(feature = "safe-mode-launch-canary") {
        azos_records::kwarn!("[DRVLAUNCH] REFUSED: safe mode -- no ring-3 driver started");
        return;
    }
    let Some(topo) = azos_topology::get() else { return };
    if let Some(c) = crate::console_mode::console_path() {
        if c.overridden && !topo.tasks().iter().any(|r| r.start && r.name.as_bytes() == c.name()) {
            azos_records::kwarn!("[DRVLAUNCH] init={} has no topology row that starts it -- not started",
                core::str::from_utf8(c.path()).unwrap_or("?"));
        }
    }
    #[cfg(feature = "lx-server")]
    for (i, r) in topo.tasks().iter().enumerate().filter(|(_, r)| r.start && !r.lx_class.is_empty()) {
        if !crate::boot::hwbus::place_linux_class(i as u32, r.lx_class.as_str()) {
            kprintln!("[DRVLAUNCH] {} waits: no device of Linux class {} was admitted",
                r.name.as_str(), r.lx_class.as_str());
        }
    }
    let mut manager = false;
    for_each_launch_row(topo, &mut |i, row| {
        manager |= is_component_manager(row);
        if !azos_topology::builder::manager_starts(row) {
            return;
        }
        // A packaged row runs from the staging volume, not from a same-named file on /fat.
        #[cfg(feature = "pkg-boot-apply")]
        let mut applied = [0u8; 48];
        #[cfg(feature = "pkg-boot-apply")]
        if let Some(path) = crate::boot::pkg_boot::image_path(row.name.as_bytes(), &mut applied) {
            if !on_volume(path) {
                kprintln!("[DRVLAUNCH] {} is not on this volume -- the component manager does not start it",
                    row.name.as_str());
                mark_unstartable(i);
            }
            return;
        }
        let mut buf = [0u8; PATH_MAX];
        match image_path(row, &mut buf) {
            Some(len) if on_volume(&buf[..len]) => {}
            Some(_) => {
                kprintln!("[DRVLAUNCH] {} is not on this volume -- the component manager does not start it",
                    row.name.as_str());
                mark_unstartable(i);
            }
            None => {
                kprintln!("[DRVLAUNCH] row {} has start = true but names no image on /fat -- the component \
                           manager does not start it", row.name.as_str());
                mark_unstartable(i);
            }
        }
    });
    if !manager {
        azos_records::kwarn!("[DRVLAUNCH] the topology has no {} row: no ring-3 row is started",
            core::str::from_utf8(azos_topology::builder::TASK_COMPMGR_IMAGE).unwrap_or("?"));
    }
    for_each_launch_row(topo, &mut |_, row| {
        if is_component_manager(row) {
            start_manager(row);
        }
    });
}
