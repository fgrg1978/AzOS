// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The capabilities a topology row gives the task that runs it, minted before the task's first instruction. A spawn, the
//! autorun loader and a Linux `execve` seed through here, and a fork's child mints each grant through `mint_row_grant`.
//! For want of room the walk stops, and the image does not run.

use azos_abi::cap::{CapKind, CapPerms};
#[cfg(any(test, feature = "personality-linux"))]
use azos_abi::cap::{ty, CapType};
use azos_caps::cap_store;
#[cfg(any(test, feature = "personality-linux"))]
use azos_caps::file_cap;
use azos_ipc::cap_seed::{self, SeedOutcome, Seeding};
use azos_topology::{builder::{login_call_withheld, session_sound}, signed::launch_grant_withheld, CapSpec, EffectKind, TaskSpec, Topology};

/// A row that grants nothing and a missing row are different answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seeded {
    /// A row was found and walked.
    Caps {
        /// Capabilities minted into the task's table.
        minted: u32,
        /// Declared capabilities that produced nothing, by a decision of the topology or of the minter.
        skipped: u32,
    },
    /// A mint was refused for want of room (a full capability table or a refused kernel-memory charge), or a `shadow` row's table
    /// could not be marked. The walk stopped there.
    NoRoom {
        /// Capabilities minted before it.
        minted: u32,
    },
    /// No topology task has the row's name.
    NoRow,
    /// No topology is installed at all.
    NoTopology,
}

impl Seeded {
    /// `(minted, skipped)`, or `Err`: the image would run with fewer capabilities than its row gives, so it may not run.
    pub fn whole(self) -> Result<(u32, u32), Self> {
        match self {
            Self::Caps { minted, skipped } => Ok((minted, skipped)),
            short => Err(short),
        }
    }
}

/// What a walk mints.
#[derive(Clone, Copy)]
pub enum Grant<'a> {
    Row(&'a CapSpec<'a>),
    /// The name service, for a row with imports.
    Names,
    /// Every task's. The image profile's op-class mask withholds it, not the row.
    Console,
}

/// What a task keeps when an exec puts it in another row: the files its descriptors name and these pipe regions.
#[cfg(any(test, feature = "personality-linux"))]
pub struct Kept<'a> {
    pub pipes: &'a [u32],
}

#[cfg(any(test, feature = "personality-linux"))]
impl Kept<'_> {
    fn holds(&self, kind: CapType, resource: u32) -> bool {
        (kind == ty::SHM && self.pipes.contains(&resource)) || (kind == ty::FILE && !file_cap::is_tree_resource(resource))
    }
}

/// Goes only to an image whose profile lists `azos_devif::key::INFER`.
pub(crate) fn infer_call_withheld(spec: &CapSpec) -> bool {
    cap_seed::is_infer_call(spec.kind, spec.target.as_str(), spec.perms)
}

/// Is `spec` a kernel-hosted endpoint whose interface is not among `ifaces`, those of the image's profile? For the autorun loader:
/// its row names no image, and the image has no filter in force yet.
fn withheld_by_profile(spec: &CapSpec, ifaces: &[u16]) -> bool {
    if spec.kind != CapKind::Endpoint {
        return false;
    }
    match azos_devif::parse_target(spec.target.as_str()) {
        Some((iface, _)) => !ifaces.contains(&iface.key),
        None => infer_call_withheld(spec) && !ifaces.contains(&azos_devif::key::INFER),
    }
}

/// Does `tid` run in the session of a person who logged in at the console? A login by a key over SSH is no such session, for its
/// first program or any that one starts.
pub(crate) fn in_session(tid: u32) -> bool {
    azos_sched::domain::info(azos_sched::domain_of_tid(tid)).is_some_and(|d| d.console_login)
}

/// Is `cap`, a grant of `task`, sound that a locked console gives to nobody but who logged in?
pub(crate) fn sound_withheld(locked: bool, task: &TaskSpec<'_>, cap: &CapSpec<'_>, in_session: impl FnOnce() -> bool) -> bool {
    locked && session_sound(task, cap) && !in_session()
}

/// Is `cap`, a grant of `task`, left out of the seed: a login right with no gated console, a launch right this boot withholds,
/// the sound of a locked console with nobody logged in?
pub(crate) fn grant_withheld(topo: &Topology<'_>, task: &TaskSpec<'_>, cap: &CapSpec<'_>, in_session: impl FnOnce() -> bool) -> bool {
    login_call_withheld(cap, topo.logins().len())
        || launch_grant_withheld(topo, cap)
        || sound_withheld(azos_limits::CONSOLE_LOCKDOWN, task, cap, in_session)
}

/// Mint one grant of `task`, the topology's row `row`, with the badge the row carries to that server.
pub(crate) fn mint_row_grant(topo: &Topology<'_>, task: &TaskSpec<'_>, tid: u32, row: usize, cap: &CapSpec<'_>) -> SeedOutcome {
    let (target, perms): (&str, CapPerms) = (cap.target.as_str(), cap.grant_perms());
    if cap_seed::is_packages_call(cap.kind, target, cap.perms) {
        // The installer asks the `ota` envelope of the row that called it:
        // the call right carries that ceiling, stamped here.
        let level = topo.effect_ceiling(task.class_name.as_bytes(), EffectKind::Ota) as u8;
        cap_seed::seed_packages_call(tid, perms, azos_common::envelope::ota_badge(level))
    } else {
        cap_seed::seed_row_cap_ops(tid, row, cap.kind, perms, target, cap.ops)
    }
}

/// Is one of `rows` a `shadow` row? Its table is marked while it is empty, so only a new task enters it, and nothing leaves it.
pub fn any_shadow(topo: &Topology<'_>, rows: &[&str]) -> bool {
    topo.tasks().iter().any(|t| t.shadow && rows.iter().any(|r| t.name.as_bytes() == r.as_bytes()))
}

/// Mint the grants of the topology's row `row` into the table of `tid`, whose slot is claimed. `weak`: the table is a `shadow`
/// row's whatever this row says. `ifaces`: the interfaces of the image's profile, where the row names no image. `note` hears each
/// grant and what came of it, `None` for one the profile withholds.
pub fn seed(
    topo: &Topology<'_>, tid: u32, row: usize, weak: bool, ifaces: Option<&[u16]>, note: impl FnMut(Grant<'_>, Option<SeedOutcome>),
) -> Seeded {
    let Some(task) = topo.tasks().get(row) else { return Seeded::NoRow };
    if (weak || task.shadow) && !cap_store::mark_weak(tid) {
        return Seeded::NoRoom { minted: 0 };
    }
    let mut walk = Walk { tid, minted: 0, skipped: 0, note };
    let whole = topo.caps_of(task).iter().filter(|c| !grant_withheld(topo, task, c, || in_session(tid))).all(|cap| {
        let withheld = ifaces.is_some_and(|l| withheld_by_profile(cap, l));
        walk.mint(Grant::Row(cap), withheld, || mint_row_grant(topo, task, tid, row, cap))
    }) && (topo.imports_of(task).is_empty() || walk.mint(Grant::Names, false, || cap_seed::seed_names_import(tid, cap_seed::row_badge(row))))
        && walk.mint(Grant::Console, false, || cap_seed::seed_console(tid).map_or(SeedOutcome::Refused, SeedOutcome::Minted));
    let Walk { minted, skipped, .. } = walk;
    if !whole {
        return Seeded::NoRoom { minted };
    }
    crate::ioring_sqpoll::apply_permit(tid, task.sqpoll_idle_ms);
    Seeded::Caps { minted, skipped }
}

struct Walk<N> {
    tid: u32,
    minted: u32,
    skipped: u32,
    note: N,
}

impl<N: FnMut(Grant<'_>, Option<SeedOutcome>)> Walk<N> {
    /// `false`: there was no room for it.
    fn mint(&mut self, grant: Grant<'_>, withheld: bool, mint: impl FnOnce() -> SeedOutcome) -> bool {
        let outcome = if withheld {
            None
        } else {
            let Seeding::Outcome(o) = cap_seed::seed_with_room_check(self.tid, mint) else { return false };
            Some(o)
        };
        if matches!(outcome, Some(SeedOutcome::Minted(_))) {
            self.minted += 1;
        } else {
            self.skipped += 1;
        }
        (self.note)(grant, outcome);
        true
    }
}

/// Would the row `row` find room in the table of `tid` once everything but `kept` is gone? Asked before an exec commits. The kernel
/// memory a mint may still be refused is not known here.
#[cfg(any(test, feature = "personality-linux"))]
pub fn fits(topo: &Topology<'_>, tid: u32, row: usize, kept: &Kept<'_>) -> bool {
    let Some(task) = topo.tasks().get(row) else { return false };
    let grants = topo.caps_of(task).iter().filter(|c| !grant_withheld(topo, task, c, || in_session(tid))).count();
    let wanted = grants + usize::from(!topo.imports_of(task).is_empty()) + 1;
    cap_store::with_table(tid, |t| t.free_slots() + t.count_where(|kind, res| !kept.holds(kind, res))).is_some_and(|room| room >= wanted)
}

/// `tid` leaves its row for `row`: every capability goes but `kept`, `between` runs, and the new row's are minted. The number that
/// went, and what [`seed`] says.
#[cfg(any(test, feature = "personality-linux"))]
pub fn reseat(
    topo: &Topology<'_>, tid: u32, row: usize, kept: &Kept<'_>, between: impl FnOnce(), note: impl FnMut(Grant<'_>, Option<SeedOutcome>),
) -> (usize, Seeded) {
    let gone = cap_store::with_table(tid, |t| t.delete_where(|kind, res| !kept.holds(kind, res))).unwrap_or(0);
    between();
    (gone, seed(topo, tid, row, false, None, note))
}
