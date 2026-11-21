// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Decision records for an install and for a repository index.
//!
//! An install is recorded like any other admission:
//! [`azos_decision::Rule::PackageInstall`], the verdict, the row count, and
//! as provenance the first eight bytes of the package id
//! (`image_hash_prefix`) plus the first row it added. Ring 3 cannot write
//! the kernel's ring, so the installer appends the same 152-byte form
//! (`ProvenanceRecord::to_bytes`) to a journal on the volume. At boot the
//! kernel writes that record into its own ring.

use azos_decision::{ProvenanceRecord, Rule, Verdict};

use crate::admit::Admitted;
use crate::verify::Verified;
use crate::Refusal;

/// `ProvenanceRecord::site` for an install record.
const SITE_INSTALL: u8 = 1;
const SITE_INDEX: u8 = 2;

/// Stamp the signer (topology index plus one, or 0) and the writer site
/// when Kconfig `RECEIPT_PROVENANCE` captures them.
fn name_signer(p: &mut ProvenanceRecord, signer: u64, site: u8) {
    if (azos_decision::PROVENANCE && !cfg!(feature = "receipt-package-skip-fill-canary")) || cfg!(feature = "receipt-package-leak-canary") {
        if signer != 0 {
            p.set_row(p.topology_row_id, signer as u16);
        }
        p.set_site(site);
    }
}

/// Admitted package: the row count, the image count, and the topology signer.
pub fn admitted(v: &Verified<'_, '_>, a: &Admitted, clock_ns: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(
        Rule::PackageInstall as u8,
        Verdict::Admit as u8,
        a.rows as u32,
        [v.meta.images().len() as u64, v.signer_index as u64 + 1, 0],
    );
    p.set_image(id_prefix(&v.id));
    p.set_row(a.first_row as u32 + 1, 0);
    p.set_clock(clock_ns);
    name_signer(&mut p, v.signer_index as u64 + 1, SITE_INSTALL);
    p
}

/// A refused package. `id` is the package id when parsing got that far,
/// otherwise zero. `signer` is the matching signer's topology index plus
/// one, or 0 when none matched.
pub fn refused(id: &[u8; 32], signer: u64, r: &Refusal, clock_ns: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(Rule::PackageInstall as u8, Verdict::Refuse as u8, 0, [0, signer, r.code()]);
    p.set_image(id_prefix(id));
    p.set_clock(clock_ns);
    name_signer(&mut p, signer, SITE_INSTALL);
    p
}

/// First eight bytes of an id as a big-endian number, which is what
/// `ProvenanceRecord::image_hash_prefix` stores.
pub fn id_prefix(id: &[u8; 32]) -> u64 {
    u64::from_be_bytes([id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]])
}

/// Accepted repository index ([`Rule::PackageIndex`]). Carries the entry
/// count, the signer's topology index plus one, the serial, and the first
/// eight bytes of the body SHA-256.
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

/// [`index_accepted`] when the boot apply's memory of indexes was gone
/// ([`MarkEvent::Rebuilt`](crate::index::MarkEvent)). Nothing stored could
/// be compared with the index.
pub fn index_rebuilt(ix: &crate::index::Index<'_, '_>, clock_ns: u64) -> ProvenanceRecord {
    let mut p = index_accepted(ix, clock_ns);
    p.n[2] = crate::index::MarkEvent::Rebuilt as u64;
    p
}

/// [`index_accepted`] when the newest copy of the index memory did not read
/// ([`MarkEvent::Recovered`](crate::index::MarkEvent)).
pub fn index_recovered(ix: &crate::index::Index<'_, '_>, clock_ns: u64) -> ProvenanceRecord {
    let mut p = index_accepted(ix, clock_ns);
    p.n[2] = crate::index::MarkEvent::Recovered as u64;
    p
}

/// Boot-apply refusal about the device's index memory
/// ([`Rule::PackageIndex`]). `signer` is the topology index plus one, or 0
/// for the memory as a whole. `detail` travels with `event`. `serial` is 0
/// when there is none.
pub fn index_event(signer: u32, detail: u64, serial: u32, event: crate::index::MarkEvent, clock_ns: u64) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(Rule::PackageIndex as u8, Verdict::Refuse as u8, signer, [detail, serial as u64, event as u64]);
    p.set_clock(clock_ns);
    name_signer(&mut p, signer as u64, SITE_INDEX);
    p
}
