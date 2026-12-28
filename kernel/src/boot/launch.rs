// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel starts the component manager and nothing else in ring 3.
//! A supervisor cannot supervise itself. Nothing starts before the actuation gate; in safe mode only the safe set.

use azos_actuation::manager_lost::FirstStart;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::*;

// x86 can select five-level paging at boot. Sv39 and AArch64 use three levels.
const MANAGER_LEVELS: u32 = if super::isa::ISA_CODE == super::isa::ISA_X86_64 { 5 } else { 3 };

/// Frames the manager's image takes at spawn, at most (`image_frames`), from the table of shipped images.
fn manager_image_need() -> Option<u64> {
    azos_topology::memory::image_frames(
        azos_caps::seccomp::COMPMGR_LAYOUT?,
        azos_sched::process::USER_STACK_TOP as u64,
        azos_arch::PAGE_SIZE.trailing_zeros(),
        MANAGER_LEVELS,
    )
}

// The negative boot fixture must reach the runtime refusal with its deliberately short row.
#[cfg(not(feature = "compmgr-budget-canary"))]
const _: () = if azos_topology::builder::COMPMGR_ROW {
    match azos_caps::seccomp::COMPMGR_LAYOUT {
        Some(layout) => assert!(azos_topology::memory::image_fits(
            layout, azos_sched::process::USER_STACK_TOP as u64, azos_arch::PAGE_SIZE.trailing_zeros(), MANAGER_LEVELS,
            azos_limits::COMPMGR_SPAWN_FRAMES as u64,
        ), "COMPMGR.ELF exceeds COMPMGR_SPAWN_FRAMES or USER_STACK_MAX_KB"),
        None => assert!(azos_topology::builder::STAND_IN_IMAGES, "enabled COMPMGR.ELF missing from the image table"),
    }
};

const IMAGE_DIR: &[u8] = b"/fat/";
/// The longest 8.3 image name under [`IMAGE_DIR`].
const IMAGE_NAME_MAX: usize = 12;
/// A row's declared path or "/fat/" plus an 8.3 name.
const PATH_MAX: usize = {
    let (declared, fat) = (azos_topology::types::MAX_IMAGE_PATH_LEN, IMAGE_DIR.len() + IMAGE_NAME_MAX);
    if declared > fat { declared } else { fat }
};

const WORDS: usize = azos_limits::MAX_TASKS.div_ceil(64);

/// Said once and left out of the plan. A restart budget would otherwise keep trying.
static UNSTARTABLE: [AtomicU64; WORDS] = {
    const NONE: AtomicU64 = AtomicU64::new(0);
    [NONE; WORDS]
};

/// Rows with nothing to do on this boot: left out of the plan, and no fault.
static UNNEEDED: [AtomicU64; WORDS] = {
    const NONE: AtomicU64 = AtomicU64::new(0);
    [NONE; WORDS]
};

fn leave_out(marks: &[AtomicU64; WORDS], row: usize) {
    if let Some(w) = marks.get(row / 64) {
        w.fetch_or(1 << (row % 64), Ordering::Release);
    }
    // The plan the manager reads says so before it runs.
    #[cfg(feature = "inspect")]
    super::inspect_views::component_left_out(row);
}

pub(crate) fn mark_unstartable(row: usize) {
    leave_out(&UNSTARTABLE, row);
}

/// The row of `image` has nothing to serve on this boot: left out of the plan and said once, not started to have its grants refused.
// A machine whose firmware gives no device tree asks too: its ACPI service may have no table to run.
#[cfg(any(feature = "hv", feature = "fs-ext4-ring3", feature = "usb-hid-ring3", not(feature = "fw-device-tree")))]
pub(crate) fn leave_unneeded(tag: &str, image: &[u8], why: core::fmt::Arguments<'_>) {
    let Some(topo) = azos_topology::get() else { return };
    let Some(row) = topo.tasks().iter().position(|r| r.name.as_bytes() == image) else { return };
    leave_out(&UNNEEDED, row);
    azos_records::kprintln!("{} {} not needed: {}", tag, image.escape_ascii(), why);
}

/// The image of a row the manager would start is not on the volume. The row is left out of the plan and the miss is recorded.
/// A row that holds the boot (the manager, or `required = true`) makes the build react
/// ([`azos_topology::install::on_missing_image`]), a deferred one waits for its package, any other is only left out: safe mode
/// never confirms a boot, so one absent optional program must not hold back an update.
fn image_missing(i: usize, row: &azos_topology::TaskSpec<'_>) {
    use azos_topology::install::{on_missing_image, InstallMode, MissingImageAction};
    if cfg!(feature = "launch-missing-ignored-canary") {
        return;
    }
    mark_unstartable(i);
    if row.install == InstallMode::Deferred && !cfg!(feature = "launch-deferred-required-canary") {
        kprintln!("[DRVLAUNCH] {} waits for its image (install = deferred)", row.name.as_str());
        return;
    }
    let to_safe_mode = azos_limits::TOPOLOGY_MISSING_IMAGE_SAFE_MODE;
    let reaction = on_missing_image(is_component_manager(row) || row.required, to_safe_mode, azos_limits::SAFE_MODE_SET_SIGNED_MINIMAL);
    if reaction.record {
        azos_decision::record(
            azos_decision::Rule::ImageMissing,
            azos_decision::Verdict::Refuse,
            i as u32,
            [reaction.action as u64, to_safe_mode as u64, row.start as u64],
        );
    }
    let shown = row.name.as_str();
    match reaction.action {
        MissingImageAction::Warn => {
            azos_records::kwarn!("[DRVLAUNCH] required image of {} is missing: the row is not started", shown);
        }
        MissingImageAction::SafeMode => {
            azos_records::kwarn!("[DRVLAUNCH] required image of {} is missing: safe mode", shown);
            super::safe_set::enter();
        }
        MissingImageAction::RefuseAlarm => {
            azos_records::kerr!("[DRVLAUNCH] ALARM: required image of {} is missing and the build has no safe set: the row is refused", shown);
        }
        MissingImageAction::Left => {
            azos_records::kwarn!("[DRVLAUNCH] image of {} is missing: the row is not started, the boot is not held", shown);
        }
    }
}

pub(crate) fn row_startable(row: usize) -> bool {
    UNSTARTABLE.get(row / 64).is_none_or(|w| w.load(Ordering::Acquire) & (1 << (row % 64)) == 0)
}

pub(crate) fn row_unneeded(row: usize) -> bool {
    UNNEEDED.get(row / 64).is_some_and(|w| w.load(Ordering::Acquire) & (1 << (row % 64)) != 0)
}

pub(crate) fn is_component_manager(r: &azos_topology::TaskSpec) -> bool {
    r.name.as_bytes() == azos_topology::builder::TASK_COMPMGR_IMAGE
}

/// `None` when the name is not an 8.3 image directly under `/fat`.
fn image_path(row: &azos_topology::TaskSpec, buf: &mut [u8; PATH_MAX]) -> Option<usize> {
    let declared = row.image.as_bytes();
    if !declared.is_empty() && !cfg!(feature = "launch-fat-only-canary") {
        if !azos_topology::types::image_path_ok(declared) {
            return None;
        }
        buf[..declared.len()].copy_from_slice(declared);
        return Some(declared.len());
    }
    let name = row.name.as_bytes();
    if name.len() > IMAGE_NAME_MAX || name.contains(&b'/') || !name.ends_with(b".ELF") {
        return None;
    }
    buf[..5].copy_from_slice(IMAGE_DIR);
    buf[5..5 + name.len()].copy_from_slice(name);
    Some(5 + name.len())
}

/// The row name `image_path` made `path` from; `None` for any other path.
pub(crate) fn row_of_image_path(path: &[u8]) -> Option<&[u8]> {
    path.strip_prefix(IMAGE_DIR).filter(|n| !n.is_empty() && !n.contains(&b'/'))
}

/// Is there a file at `path`? `Err`: the volume cannot say.
pub(crate) fn on_volume(path: &[u8]) -> Result<bool, azos_fs::vfs::FsErr> {
    match azos_fs::vfs::vfs_stat_beneath(azos_fs::vfs::ROOT_DIR, path) {
        Ok(_) => Ok(true),
        Err(azos_fs::vfs::FsErr::NotFound) => Ok(false),
        Err(e) => Err(e),
    }
}

/// `row`'s image cannot be read: a line and a record with the first 8 bytes of its name, 0 and the reason (1).
pub(crate) fn refuse_unreadable(row: &[u8]) {
    let mut head = [0u8; 8];
    for (d, s) in head.iter_mut().zip(row) {
        *d = *s;
    }
    azos_records::kerr!("[DRVLAUNCH] {} cannot be read from its volume: it counts as a missing component",
        core::str::from_utf8(row).unwrap_or("?"));
    azos_decision::numbers::record_boot_stage(azos_decision::Verdict::Refuse, azos_decision::numbers::BootStage::ProgramImage, [u64::from_be_bytes(head), 0, 1]);
}

/// Leave row `i` out of the manager's plan when its image at `path` is not there or cannot be read.
fn check_image(i: usize, row: &azos_topology::TaskSpec, path: &[u8]) {
    match on_volume(path) {
        Ok(true) => return,
        Ok(false) => {
            kprintln!("[DRVLAUNCH] {} is not on this volume -- the component manager does not start it", row.name.as_str());
            image_missing(i, row);
        }
        Err(_) => {
            crate::console_mode::note_unreadable(row.name.as_bytes());
            mark_unstartable(i);
        }
    }
}

/// Kconfig CONSOLE_PROGRAM, or `init=`.
fn is_console_row(r: &azos_topology::TaskSpec) -> bool {
    let n = r.name.as_bytes();
    let configured = crate::console_mode::configured_row();
    (!configured.is_empty() && n == configured)
        || crate::console_mode::console_path().is_some_and(|c| n == c.name())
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
        r.start && !is_console_row(r) && !session_follower(r) && super::safe_set::admits(r)
    }) {
        f(i, r);
    }
    for (i, r) in console_row.into_iter().chain(follower_row).filter(|(_, r)| super::safe_set::admits(r)) {
        f(i, r);
    }
}

/// The one ring-3 image the kernel supervises. Nothing in ring 3 could restart it.
fn start_manager(row: &azos_topology::TaskSpec) -> FirstStart {
    let shown = row.name.as_str();
    let mut buf = [0u8; PATH_MAX];
    let Some(len) = image_path(row, &mut buf) else {
        kprintln!("[DRVLAUNCH] row {} has start = true but names no image on /fat -- not started", shown);
        return FirstStart::NoImage;
    };
    let path = &buf[..len];
    match on_volume(path) {
        Ok(true) => {}
        Ok(false) => {
            kprintln!("[DRVLAUNCH] {} is not on this volume -- not started", shown);
            return FirstStart::NoImage;
        }
        Err(_) => {
            refuse_unreadable(row.name.as_bytes());
            return FirstStart::Refused;
        }
    }
    // A signed topology brings its own budget for the row; name it before the spawn refuses.
    let have = azos_topology::memory::frames_for(row.mem_pages.into(), azos_arch::PAGE_SIZE as u64);
    if let Some(need) = manager_image_need().filter(|&need| row.mem_pages != 0 && need > have) {
        azos_records::kwarn!("[DRVLAUNCH] {} row budget is {} frames, its image needs up to {}", shown, have, need);
    }
    match drv_supervisor::spawn_supervised(path) {
        tid if tid > 0 => {
            kprintln!("[DRVLAUNCH] {} started tid={} (start = true)", shown, tid);
            FirstStart::Started
        }
        rc => {
            kprintln!("[DRVLAUNCH] {} not started (spawn rc={})", shown, rc);
            FirstStart::Refused
        }
    }
}

pub(crate) fn boot_launch_task(_: usize) {
    super::seed_hold::wait();
    if !azos_actuation::gate::gate_installed() {
        azos_records::kwarn!("[DRVLAUNCH] REFUSED: actuation gate is not installed -- \
                   refusing to start any ring-3 driver");
        return;
    }
    // Gate canary `safe-mode-launch-canary`: safe mode is ignored here, so
    // the `sh: safe mode` row's forbidden `[compmgr] start SH.ELF` binds.
    if !super::safe_set::launcher_runs() && !cfg!(feature = "safe-mode-launch-canary") {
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
    let mut manager = false;
    for_each_launch_row(topo, &mut |i, row| {
        manager |= is_component_manager(row);
        if !azos_topology::builder::manager_starts(row) || row_unneeded(i) {
            return;
        }
        // A packaged row runs from the staging volume, not from a same-named file on /fat.
        #[cfg(feature = "pkg-boot-apply")]
        let mut applied = [0u8; 48];
        #[cfg(feature = "pkg-boot-apply")]
        if let Some(path) = crate::boot::pkg_boot::image_path(row.name.as_bytes(), &mut applied) {
            check_image(i, row, path);
            return;
        }
        let mut buf = [0u8; PATH_MAX];
        match image_path(row, &mut buf) {
            Some(len) => check_image(i, row, &buf[..len]),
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
        if is_component_manager(row) && start_manager(row).lost(azos_limits::BUILD_TYPE_DEV) {
            super::manager_lost();
        }
    });
}
