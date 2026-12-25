// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Same `Topology::admission_check` as a signed CAPS.TOM, plus the signer's ceiling.
//! A refusal rolls `topo` back. Rows borrow the caller's text, so a later read must not overwrite it.

use azos_abi::cap::CapKind;
use azos_topology::install::Fill;
use azos_topology::{parse_caps_filling, Topology};

use crate::meta::HwClass;
use crate::verify::Verified;
use crate::Refusal;

/// The device a package is admitted on.
#[derive(Clone, Copy, Debug)]
pub struct Device<'d> {
    /// The hardware class (Kconfig `HWCLASS`, [`HwClass::THIS`]).
    pub hwclass: HwClass,
    /// `azos_abi::ABI_VERSION`: same major, and a minor no newer than the device.
    pub abi: u32,
    /// BOOTMETA `min_sec_epoch`, lifted by the hardware floor. Callers that cannot read it pass 0.
    pub epoch_floor: u32,
    /// Served interface names and levels, used to check the package's `[api]` requirements.
    pub api: &'d [(&'d str, u32)],
    /// The security floor the device remembers for the package being admitted (its name under its signer,
    /// [`crate::index::Marks::floor`]); `None` when it remembers none. Callers that cannot read it pass `None`.
    pub floor: Option<crate::index::Version>,
}

impl<'d> Device<'d> {
    /// This build's class and ABI, with the interface table `api`.
    pub const fn this(api: &'d [(&'d str, u32)]) -> Self {
        Self { hwclass: HwClass::THIS, abi: azos_abi::ABI_VERSION, epoch_floor: 0, api, floor: None }
    }

    /// The same device with epoch floor `floor`.
    pub const fn with_epoch_floor(mut self, floor: u32) -> Self {
        self.epoch_floor = floor;
        self
    }

    /// The same device with the remembered security floor `floor` of the package to admit.
    pub const fn with_floor(mut self, floor: Option<crate::index::Version>) -> Self {
        self.floor = floor;
        self
    }
}

/// What a package added.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Admitted {
    /// Index of the first row the package added to the topology.
    pub first_row: usize,
    /// How many rows it appended.
    pub rows: usize,
    /// How many deferred rows it filled in place: `rows + filled` is one per image.
    pub filled: usize,
    /// Index of the first row it filled; meaningful when `filled` is not 0.
    pub first_filled: usize,
}

/// Every section must be `[task.NAME]`. Grant-list continuation lines begin with `{` or `]`.
fn only_task_sections(rows: &[u8]) -> bool {
    rows.split(|&b| b == b'\n').all(|l| {
        let l = &l[l.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(l.len())..];
        !l.starts_with(b"[") || l.starts_with(b"[task.")
    })
}

/// Merge the signed rows into `topo`. Pass `v.pkg.rows` or a byte-for-byte copy that lives as long as `topo`.
pub fn admit<'a>(
    v: &Verified<'_, 'a>,
    rows: &'a [u8],
    topo: &mut Topology<'a>,
    dev: &Device<'_>,
) -> Result<Admitted, Refusal> {
    let meta = &v.meta;
    if !meta.runs_on(dev.hwclass) {
        return Err(Refusal::Hardware);
    }
    use azos_abi::version::Version;
    if Version::from_word(dev.abi).serves(Version::from_word(meta.abi)).is_err() {
        return Err(Refusal::Abi { wanted: meta.abi, have: dev.abi });
    }
    if !cfg!(feature = "pkg-epoch-canary") && meta.sec_epoch < dev.epoch_floor {
        return Err(Refusal::Epoch { have: meta.sec_epoch, floor: dev.epoch_floor });
    }
    // A version that has no order cannot show it meets a floor the device remembers.
    if let Some(floor) = dev.floor {
        let meets = crate::index::Version::parse(meta.version).is_ok_and(|have| have >= floor);
        if !meets && !cfg!(feature = "pkg-manifest-floor-canary") {
            return Err(Refusal::Upgrade(crate::index::UpgradeWhy::BelowFloor));
        }
    }
    for (i, (name, need)) in meta.api().iter().enumerate() {
        if !dev.api.iter().any(|(n, have)| n == name && have >= need) {
            return Err(Refusal::Api(i as u16));
        }
    }
    // A package gives calls up; it never asks for one past the ceiling, and one that does is not cut down in silence.
    use azos_abi::package::{OPS, SYSCALLS};
    let past = |calls: Option<crate::meta::Calls<'_>>, ceiling: &[u16]| calls.is_some_and(|c| c.iter().any(|n| !ceiling.contains(&n)));
    if let Some(i) = meta.images().iter().position(|i| past(i.syscalls, SYSCALLS) || past(i.ops, OPS)) {
        return Err(Refusal::Profile(i as u16));
    }
    if !only_task_sections(rows) {
        return Err(Refusal::ForeignSection);
    }
    // Before the rows are parsed, so a wrong filler is named and not reported as a duplicate row. Every program that would run
    // under the deferred row is asked, not only the one that has its name.
    for (n, i) in meta.images().iter().enumerate() {
        let wrong = [i.name, i.row_name()].iter().any(|name| {
            topo.filler_of(name.as_bytes()).is_some_and(|f| !f.admits(v.signer.name.as_bytes(), &i.sha256))
        });
        if wrong && !cfg!(feature = "pkg-filler-canary") {
            return Err(Refusal::DeferredFiller(n as u16));
        }
    }
    let mark = topo.checkpoint();
    let r = merge(v, rows, topo);
    if r.is_err() {
        topo.rollback(mark);
    }
    r
}

fn merge<'a>(v: &Verified<'_, 'a>, rows: &'a [u8], topo: &mut Topology<'a>) -> Result<Admitted, Refusal> {
    let meta = &v.meta;
    let first_row = topo.tasks_len();
    let fills_before = topo.fills_len();
    let digest_of = |name: &[u8]| meta.images().iter().find(|i| i.name.as_bytes() == name).map(|i| i.sha256);
    parse_caps_filling(rows, topo, &Fill { signer: v.signer.name.as_bytes(), digest_of: &digest_of }).map_err(Refusal::Rows)?;
    let added = topo.tasks_len() - first_row;
    let filled = topo.fills_len() - fills_before;
    let total = added + filled;
    // The rows touched: those appended, then those a deferred row was replaced by.
    let row_at = |topo: &Topology<'a>, r: usize| if r < added { Some(first_row + r) } else { topo.fill_slot(fills_before + r - added) };

    // One row per leading image, by name, and every image under a row of this package. A repeated row name would leave
    // an image without a row; an image that names the row of another package, or of none, has no row here. Membership is
    // decided against the verified table, never the file system.
    let leaders = meta.images().iter().filter(|i| i.row.is_empty()).count();
    let leads = |ti: usize| meta.images().iter().any(|i| i.row.is_empty() && i.name.as_bytes() == topo.tasks()[ti].name.as_bytes());
    let covered = |image: &crate::meta::Image<'_>| (0..total).any(|r| row_at(topo, r).is_some_and(|ti| topo.tasks()[ti].name.as_bytes() == image.row_name().as_bytes()));
    if total == 0
        || total != leaders
        || !(0..total).all(|r| row_at(topo, r).is_some_and(&leads))
        || (!cfg!(feature = "pkg-row-any-image-canary") && !meta.images().iter().all(covered))
    {
        return Err(Refusal::RowsImages);
    }

    let signer = &v.signer;
    let held = if cfg!(feature = "pkg-fill-ceiling-canary") { added } else { total };
    for r in 0..held {
        let ti = row_at(topo, r).ok_or(Refusal::RowsImages)?;
        let task = &topo.tasks()[ti];
        for (g, c) in topo.caps_of(task).iter().enumerate() {
            if !topo.signer_covers(signer, c) {
                return Err(Refusal::OutsideWarrants { row: r as u16, grant: g as u16 });
            }
            // A NIC queue is a share of the stack's device, which stays the stack's to drive.
            let drives = c.kind == CapKind::Device && !c.target.as_str().starts_with("nicq.");
            let ours = meta.driver().is_some_and(|d| d.covers(c.target.as_str()));
            if drives && !ours && !cfg!(feature = "pkg-driver-match-canary") {
                return Err(Refusal::OutsideMatch { row: r as u16, grant: g as u16 });
            }
        }
        // An import borrows a held endpoint, so the signer's ceiling caps it like an endpoint grant.
        for (m, name) in topo.imports_of(task).iter().enumerate() {
            if !cfg!(feature = "pkg-import-canary") && !topo.signer_covers_import(signer, name) {
                return Err(Refusal::OutsideImports { row: r as u16, import: m as u16 });
            }
        }
        // A received name is the same: a lent endpoint is moved into any row that receives it.
        for (m, name) in topo.receives_of(task).iter().enumerate() {
            if !cfg!(feature = "pkg-receive-canary") && !topo.signer_covers_import(signer, name) {
                return Err(Refusal::OutsideReceives { row: r as u16, receive: m as u16 });
            }
        }
        // The class carries the row's effect ceilings and who it acts as. A deferred row's principal is the topology's own word.
        if !topo.signer_covers_class(signer, &task.class_name) {
            return Err(Refusal::OutsideClass(r as u16));
        }
        let of_class = topo.find_class(&task.class_name).map(|c| c.principal);
        if r < added && task.principal.is_some() && task.principal != of_class {
            return Err(Refusal::OutsidePrincipal(r as u16));
        }
        // These are real time. Only the signer's ceiling grants them.
        let rt = task.profile != azos_topology::SchedProfile::NONE
            || topo.row_band_entry(ti) != azos_topology::BandEntry::NotBand
            || task.mem_locked
            || task.mem_huge_mib != 0
            || task.sqpoll_idle_ms != 0;
        if rt && !signer.rt {
            return Err(Refusal::RealTime(r as u16));
        }
        // The auditor reads the sealed log past `neverallow`. Only the signer's ceiling grants it.
        if task.auditor && !signer.auditor && !cfg!(feature = "pkg-auditor-ceiling-canary") {
            return Err(Refusal::Auditor(r as u16));
        }
        if task.required && !cfg!(feature = "pkg-required-row-canary") {
            return Err(Refusal::Required(r as u16));
        }
        // The ceiling covers every instance, growth to `mem_pages_max`, and 256 pages per huge MiB.
        let base = if task.mem_pages == 0 { azos_topology::RING3_DEFAULT_PAGES } else { task.mem_pages } as u64;
        let one = base.max(task.mem_pages_max as u64);
        let frames = (one + task.mem_huge_mib as u64 * 256) * task.instance_count() as u64;
        if frames > signer.mem_pages_max as u64 {
            return Err(Refusal::Frames(r as u16));
        }
    }

    for r in 0..total {
        topo.mark_package_row(row_at(topo, r).ok_or(Refusal::RowsImages)?, v.signer_index);
    }
    for r in 0..total {
        let ti = row_at(topo, r).ok_or(Refusal::RowsImages)?;
        topo.bind_package_row(ti).map_err(|key| Refusal::OutsideKey { row: r as u16, key })?;
    }
    topo.admission_check().map_err(Refusal::Admission)?;
    Ok(Admitted { first_row, rows: added, filled, first_filled: topo.fill_slot(fills_before).unwrap_or(first_row) })
}
