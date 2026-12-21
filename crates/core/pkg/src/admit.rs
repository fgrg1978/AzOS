// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Same `Topology::admission_check` as a signed CAPS.TOM, plus the signer's ceiling.
//! A refusal rolls `topo` back. Rows borrow the caller's text, so a later read must not overwrite it.

use azos_topology::{parse_caps, Topology};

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
}

impl<'d> Device<'d> {
    /// This build's class and ABI, with the interface table `api`.
    pub const fn this(api: &'d [(&'d str, u32)]) -> Self {
        Self { hwclass: HwClass::THIS, abi: azos_abi::ABI_VERSION, epoch_floor: 0, api }
    }

    /// The same device with epoch floor `floor`.
    pub const fn with_epoch_floor(mut self, floor: u32) -> Self {
        self.epoch_floor = floor;
        self
    }
}

/// What a package added.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Admitted {
    /// Index of the first row the package added to the topology.
    pub first_row: usize,
    /// How many rows it added: one per image.
    pub rows: usize,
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
    for (i, (name, need)) in meta.api().iter().enumerate() {
        if !dev.api.iter().any(|(n, have)| n == name && have >= need) {
            return Err(Refusal::Api(i as u16));
        }
    }
    if !only_task_sections(rows) {
        return Err(Refusal::ForeignSection);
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
    parse_caps(rows, topo).map_err(Refusal::Rows)?;
    let rows = topo.tasks_len() - first_row;

    // One row per image, by name. A repeated name would leave an image without a row.
    if rows == 0
        || rows != meta.images().len()
        || !topo.tasks()[first_row..].iter().all(|t| meta.images().iter().any(|i| i.name.as_bytes() == t.name.as_bytes()))
    {
        return Err(Refusal::RowsImages);
    }

    let signer = &v.signer;
    for (r, ti) in (first_row..first_row + rows).enumerate() {
        let task = &topo.tasks()[ti];
        for (g, c) in topo.caps_of(task).iter().enumerate() {
            if !topo.signer_covers(signer, c) {
                return Err(Refusal::OutsideWarrants { row: r as u16, grant: g as u16 });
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
        // The ceiling covers every instance, growth to `mem_pages_max`, and 256 pages per huge MiB.
        let base = if task.mem_pages == 0 { azos_topology::RING3_DEFAULT_PAGES } else { task.mem_pages } as u64;
        let one = base.max(task.mem_pages_max as u64);
        let frames = (one + task.mem_huge_mib as u64 * 256) * task.instance_count() as u64;
        if frames > signer.mem_pages_max as u64 {
            return Err(Refusal::Frames(r as u16));
        }
    }

    topo.admission_check().map_err(Refusal::Admission)?;
    Ok(Admitted { first_row, rows })
}
