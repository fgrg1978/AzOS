// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring 3 cannot write the kernel ring. The installer appends the 152-byte
//! `ProvenanceRecord::to_bytes` form to a volume journal; boot copies it in.

use azos_decision::{ProvenanceRecord, Rule, Verdict};

use crate::admit::Admitted;
use crate::apply::BootWhy;
use crate::verify::Verified;
use crate::Refusal;

/// `ProvenanceRecord::site` for an install record.
const SITE_INSTALL: u8 = 1;
const SITE_INDEX: u8 = 2;

/// Topology index plus one, or 0, and the writer site, when `RECEIPT_PROVENANCE` is on.
fn name_signer(p: &mut ProvenanceRecord, signer: u64, site: u8) {
    if (azos_decision::PROVENANCE && !cfg!(feature = "receipt-package-skip-fill-canary")) || cfg!(feature = "receipt-package-leak-canary") {
        if signer != 0 {
            p.set_row(p.topology_row_id, signer as u16);
        }
        p.set_site(site);
    }
}

/// Install admit. The first added row is stored plus one, or the first filled one for a package that adds none.
pub fn admitted(v: &Verified<'_, '_>, a: &Admitted, clock_ns: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(
        Rule::PackageInstall as u8,
        Verdict::Admit as u8,
        a.rows as u32,
        [v.meta.images().len() as u64, v.signer_index as u64 + 1, 0],
    );
    p.set_image(id_prefix(&v.id));
    let row = if a.rows == 0 && a.filled != 0 { a.first_filled } else { a.first_row };
    p.set_row(row as u32 + 1, 0);
    p.set_clock(clock_ns);
    name_signer(&mut p, v.signer_index as u64 + 1, SITE_INSTALL);
    p
}

/// Refuse record. `id` is zero when parsing never reached one; `signer` is the topology index plus one, or 0.
pub fn refused(id: &[u8; 32], signer: u64, r: &Refusal, clock_ns: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(Rule::PackageInstall as u8, Verdict::Refuse as u8, 0, [0, signer, r.code()]);
    p.set_image(id_prefix(id));
    p.set_clock(clock_ns);
    name_signer(&mut p, signer, SITE_INSTALL);
    p
}

/// Why a boot goes on record that runs with `now` packages (`None`: the volume gave nothing) where the last confirmed one had
/// `had`. Nothing is on record when that one had none.
#[must_use]
pub fn lacking(now: Option<usize>, had: u32) -> Option<BootWhy> {
    (had != 0).then_some(if now.is_some() { BootWhy::Fewer } else { BootWhy::NoVolume })
}

/// First eight bytes, big-endian: `ProvenanceRecord::image_hash_prefix`.
pub fn id_prefix(id: &[u8; 32]) -> u64 {
    u64::from_be_bytes([id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]])
}

/// Index admit: entry count, signer index plus one, serial, and the body prefix.
pub fn index_accepted(ix: &crate::index::Index<'_, '_>, clock_ns: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(
        Rule::PackageIndex as u8,
        Verdict::Admit as u8,
        ix.signer_index as u32 + 1,
        [ix.entries as u64, ix.serial as u64, 0],
    );
    p.set_image(id_prefix(&ix.digest));
    p.set_clock(clock_ns);
    name_signer(&mut p, ix.signer_index as u64 + 1, SITE_INDEX);
    p
}

/// [`index_accepted`] after index memory was gone, so nothing could be compared.
pub fn index_rebuilt(ix: &crate::index::Index<'_, '_>, clock_ns: u64) -> ProvenanceRecord {
    let mut p = index_accepted(ix, clock_ns);
    p.n[2] = crate::index::MarkEvent::Rebuilt as u64;
    p
}

/// [`index_accepted`] when the newest copy of the index memory did not read.
pub fn index_recovered(ix: &crate::index::Index<'_, '_>, clock_ns: u64) -> ProvenanceRecord {
    let mut p = index_accepted(ix, clock_ns);
    p.n[2] = crate::index::MarkEvent::Recovered as u64;
    p
}

/// Index-memory refusal. `signer` is the topology index plus one, or 0 for the whole memory; `serial` is 0 if none.
pub fn index_event(signer: u32, detail: u64, serial: u32, event: crate::index::MarkEvent, clock_ns: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(Rule::PackageIndex as u8, Verdict::Refuse as u8, signer, [detail, serial as u64, event as u64]);
    p.set_clock(clock_ns);
    name_signer(&mut p, signer as u64, SITE_INDEX);
    p
}
