// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whether a row's image must be on the volume at boot (`install`), who may bring it when it is
//! deferred (`filled_by`), and what the boot does when a required image is missing.

use crate::memory::RING3_DEFAULT_PAGES;
use crate::types::{CapSpec, MaybeStr, TaskSpec, Topology, WakeSpec};

/// Whether a row's image must be on the volume at boot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InstallMode {
    /// The image is on the volume; a missing one is recorded and the row refused.
    Required,
    /// The image arrives by package; the row is pending until it is installed.
    Deferred,
}

impl InstallMode {
    /// The row value: `"required"` or `"deferred"`.
    pub fn from_bytes(v: &[u8]) -> Option<Self> {
        match v {
            b"required" => Some(InstallMode::Required),
            b"deferred" => Some(InstallMode::Deferred),
            _ => None,
        }
    }

    /// The row value [`InstallMode::from_bytes`] reads back.
    pub const fn as_str(self) -> &'static str {
        match self {
            InstallMode::Required => "required",
            InstallMode::Deferred => "deferred",
        }
    }
}

/// Who may fill a deferred row: a package signer by name and/or one image by digest.
/// A package fills the row only when every field present matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilledBy<'a> {
    /// A `[signer.NAME]` row; empty when the digest alone names the filler.
    pub signer: MaybeStr<'a>,
    /// The SHA-256 of the one image that fills the row.
    pub image_sha256: Option<[u8; 32]>,
}

impl FilledBy<'_> {
    /// Does a package from `signer` bringing an image of `digest` fill the row?
    pub fn admits(&self, signer: &[u8], digest: &[u8; 32]) -> bool {
        if cfg!(feature = "deferred-any-filler-canary") {
            return true;
        }
        (self.signer.is_empty() || self.signer.as_bytes() == signer)
            && self.image_sha256.map_or(true, |d| &d == digest)
            && !(self.signer.is_empty() && self.image_sha256.is_none())
    }
}

/// May a topology carry deferred rows? `accepted` is Kconfig `TOPOLOGY_DEFERRED_ROWS`: without it
/// every row's image is there when the topology is signed.
pub const fn deferred_allowed(accepted: bool) -> bool {
    cfg!(feature = "deferred-static-canary") || accepted
}

/// What the boot does about a required row whose image is not on the volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingImageAction {
    /// A warning; the row stays out of the plan.
    Warn,
    /// Safe mode, with the build's safe set.
    SafeMode,
    /// The row is refused with an alarm: the build has no safe set to fall back to.
    RefuseAlarm,
    /// The row does not hold the boot (not the manager, not `required = true`): it is recorded and left out.
    Left,
}

/// The reaction to a missing image: always recorded, then `action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingImage {
    /// A decision record is written.
    pub record: bool,
    /// What the boot does next.
    pub action: MissingImageAction,
}

/// The reaction for a row whose image is not on the volume. A row that holds the boot confirmation (`holds_boot`: the component
/// manager, or a row that says `required = true`) makes a build with Kconfig `TOPOLOGY_MISSING_IMAGE_SAFE_MODE` (`to_safe_mode`) and a safe
/// set (`safe_set`, Kconfig `SAFE_MODE_SET_SIGNED_MINIMAL`) enter safe mode, which never confirms a boot; without a safe set
/// it would be a guess that no row is left to run. Any other row is recorded and left out of the plan.
pub const fn on_missing_image(holds_boot: bool, to_safe_mode: bool, safe_set: bool) -> MissingImage {
    let action = match (holds_boot, safe_set, to_safe_mode) {
        (false, _, _) if !cfg!(feature = "missing-optional-holds-boot-canary") => MissingImageAction::Left,
        (_, true, true) => MissingImageAction::SafeMode,
        (_, true, false) => MissingImageAction::Warn,
        (_, false, _) => MissingImageAction::RefuseAlarm,
    };
    MissingImage { record: !cfg!(feature = "missing-image-silent-canary"), action }
}

/// Why a package row may not take the place of a deferred row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FillWhy {
    /// The package's signer or image is not the row's `filled_by`.
    Filler = 1,
    /// Not a deferred, unfilled row of that name, or the package row is itself deferred or names a filler.
    Shape = 2,
    /// The package row asks for more than the deferred row declares.
    Envelope = 3,
    /// The table of fills (Kconfig `TOPOLOGY_FILLS_MAX`) is full.
    Room = 4,
}

/// What fills a deferred row while a package's rows are read ([`crate::parser::parse_caps_filling`]).
pub struct Fill<'c> {
    /// The name of the package's signer (its `[signer.NAME]` row).
    pub signer: &'c [u8],
    /// The SHA-256 of the image of the row named so, from the signed metadata.
    pub digest_of: &'c dyn Fn(&[u8]) -> Option<[u8; 32]>,
}

/// The frames one instance of a row may reach, as admission counts them.
fn frames(t: &TaskSpec<'_>) -> u64 {
    let base = u64::from(if t.mem_pages == 0 { RING3_DEFAULT_PAGES } else { t.mem_pages });
    base.max(u64::from(t.mem_pages_max)) + u64::from(t.mem_huge_mib) * 256
}

/// May a package row filling a slot declare the wake source `spec`? Only as the slot itself does: a filler restates
/// the slot's sources and adds none.
pub fn wake_in_slot(topo: &Topology<'_>, spec: &WakeSpec<'_>) -> bool {
    topo.wakes().iter().any(|w| w == spec)
}

/// May a package row filling the slot `root` declare the `wake_closure` `rows`? Only the slot's own.
pub fn closure_in_slot(topo: &Topology<'_>, root: &[u8], rows: &[MaybeStr<'_>]) -> bool {
    topo.closure_of(root).is_some_and(|c| c.rows() == rows)
}

fn cap_within(slot: &CapSpec<'_>, c: &CapSpec<'_>) -> bool {
    if let (Some(most), Some(asked)) = (slot.dir_rights(), c.dir_rights()) {
        return slot.target == c.target && most.allows(asked);
    }
    slot.kind == c.kind
        && slot.target == c.target
        && slot.perms.contains(c.perms)
        && (!c.transfer || slot.transfer)
        && (slot.ops == 0 || (c.ops != 0 && c.ops & !slot.ops == 0))
}

/// Does `row`, a package's row, stay inside `slot`, the deferred row it replaces? The slot says what the
/// row is (class, priority, profile, placement, personality, isolation, restart, timer slack, trust class, period)
/// and the row restates it; a grant, an import, a received or exported name, the instances and each instance's frames
/// may be fewer, never more. Wake sources and the wake closure are compared as the row is read ([`wake_in_slot`]).
pub fn within_slot<'a>(topo: &Topology<'a>, slot: &TaskSpec<'a>, row: &TaskSpec<'a>) -> bool {
    if cfg!(feature = "fill-envelope-canary") {
        return true;
    }
    let names = |a: &[MaybeStr<'a>], b: &[MaybeStr<'a>]| a.iter().all(|n| b.iter().any(|m| m == n));
    let same = row.class_name == slot.class_name
        && row.priority == slot.priority
        && row.profile == slot.profile
        && row.cpu_weight == slot.cpu_weight
        && row.cpu_max_us == slot.cpu_max_us
        && row.cpu_period_us == slot.cpu_period_us
        && row.mem_locked == slot.mem_locked
        && row.sqpoll_idle_ms == slot.sqpoll_idle_ms
        && row.abi == slot.abi
        && row.receives_dir == slot.receives_dir
        && row.place == slot.place
        && row.shadow == slot.shadow
        && row.isolated == slot.isolated
        && row.kmem_kib == slot.kmem_kib
        && row.principal == slot.principal
        && row.requests_apart == slot.requests_apart
        && row.security_boundary == slot.security_boundary
        && row.partition_id == slot.partition_id
        && row.time_protection == slot.time_protection
        && row.trust_class == slot.trust_class
        && row.export_decisions == slot.export_decisions
        && row.sees_origin == slot.sees_origin
        && row.nodump == slot.nodump
        && row.lazy == slot.lazy
        && row.restart == slot.restart
        && row.timer_slack == slot.timer_slack
        && row.periodic == slot.periodic
        && row.required == slot.required;
    #[cfg(feature = "foreign-drivers-lx")]
    let same = same && row.lx_class == slot.lx_class;
    let narrower = (!row.start || slot.start)
        && (!row.safe || slot.safe)
        && (!row.auditor || slot.auditor)
        && (!row.kernel_proxy || slot.kernel_proxy)
        && (!row.wide_va || slot.wide_va)
        && row.instance_count() <= slot.instance_count()
        && frames(row) <= frames(slot);
    let grants = topo.caps_of(row).iter().all(|c| topo.caps_of(slot).iter().any(|s| cap_within(s, c)));
    let exports = topo
        .exports_of(row)
        .iter()
        .all(|e| topo.exports_of(slot).iter().any(|s| s.endpoint == e.endpoint && s.peer == e.peer));
    same && narrower
        && grants
        && exports
        && names(topo.imports_of(row), topo.imports_of(slot))
        && names(topo.receives_of(row), topo.receives_of(slot))
}
