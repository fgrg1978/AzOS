// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signed application packages: images and a manifest, signed by an author
//! the topology already names.
//!
//! The signer table is the `[signer.NAME]` sections of the signed CAPS.TOM.
//! A package cannot add a signer, and a device with none admits nothing.
//! A signer's ceiling (`warrants`, `rt`, `mem_pages_max`, `auditor`) bounds
//! what that author's packages may ask for. The installer
//! (`userspace/services/pkgd`) runs the checks in ring 3 and stages what
//! passes. The kernel applies at boot (`crates/core/ota/src/pkg_apply.rs`) and
//! repeats [`verify`] and [`admit`], including the security epoch floor
//! ([`Device::epoch_floor`]), which ring 3 cannot read. The staging volume
//! is an ordinary file system, so the installer's verdict is not trusted.
//! Rows that pass join the topology before the kernel's own boot admission.
//! Programs are written after a snapshot, and that boot is a trial the later
//! boots confirm or roll back ([`apply`]). Admission and refusal are both
//! decision records ([`receipt`]).
//!
//! Rows may only be `[task.NAME]`. A duplicate name fails admission. Each
//! image has one row and each row one image that leads it, the file is a `.ELF`
//! in the volume root, and a `neverallow` rule still applies. An image named
//! like a deferred row, or that runs under one, is refused unless that row's
//! `filled_by` names its signer or digest.

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod admit;
pub mod api;
pub mod apply;
pub mod container;
pub mod driver;
pub mod index;
pub mod meta;
pub mod receipt;
pub mod staged;
pub mod step;
pub mod verify;

pub use admit::{admit, Admitted, Device};
pub use driver::Driver;
pub use step::Step;
pub use container::{key_id, message, Package, ParseError, SigAlg, MESSAGE_LEN};
pub use meta::{HwClass, Image, Meta, MetaError, MAX_API, MAX_IMAGES};
pub use verify::{service_owner, verify, verify_head, Verified};

use azos_topology::{AdmissionError, ParseError as RowsError};

/// Why a package was refused. The first check that failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// The bytes are not a package.
    Container(ParseError),
    /// Algorithm id this build does not verify, or a key or signature length
    /// that algorithm never uses.
    Algorithm(u16),
    /// The author's key is not one of the topology's signers.
    UnknownSigner,
    /// The topology names no signer: the device installs no package, whoever signed it.
    NoSigner,
    /// The signature does not verify.
    Signature,
    /// The metadata is malformed.
    Meta(MetaError),
    /// The images are not the length the metadata says, or image `n`'s hash is
    /// not the signed one.
    Images(u16),
    /// The package does not run on this device's hardware class.
    Hardware,
    /// The package was signed against a security epoch below the device's
    /// floor: its author has not seen a fix the device has confirmed.
    Epoch {
        /// The epoch the package carries.
        have: u32,
        /// The device's floor.
        floor: u32,
    },
    /// The package was built for another ABI version.
    Abi {
        /// The version it asks for.
        wanted: u32,
        /// This device's.
        have: u32,
    },
    /// Interface `n` of the package's `[api]` is missing here, or older than
    /// the level it needs.
    Api(u16),
    /// The rows hold a section other than `[task.NAME]`.
    ForeignSection,
    /// The rows do not parse into the topology.
    Rows(RowsError),
    /// The rows and the images do not correspond one to one: a row without an
    /// image of its name, an image without a row, or no row at all.
    RowsImages,
    /// Grant `grant` of row `row` is outside the warrant ceiling of the
    /// package's signer.
    OutsideWarrants {
        /// Which of the rows this package added.
        row: u16,
        /// Which grant in that row.
        grant: u16,
    },
    /// Import `import` of row `row` names an endpoint outside the warrant
    /// ceiling of the package's signer (an import is authority by name).
    OutsideImports {
        /// Index into the rows this package added.
        row: u16,
        /// Index of the import in the row.
        import: u16,
    },
    /// Received name `receive` of row `row` is outside the signer's warrant
    /// ceiling. Receiving `term` is how a shell hands its job the terminal.
    OutsideReceives {
        /// Package-local row index, not the topology's.
        row: u16,
        /// Which received name in that row.
        receive: u16,
    },
    /// Row `row` is of a class the signer's ceiling does not list.
    OutsideClass(u16),
    /// Row `row` names a principal other than its class's.
    OutsidePrincipal(u16),
    /// Row `row` asks for a key that is not a package's to choose, or for more of it than a package has.
    OutsideKey {
        /// Which of the rows this package added.
        row: u16,
        /// Which key.
        key: azos_topology::PackageKey,
    },
    /// Row `row` asks for real-time scheduling and the signer may not.
    RealTime(u16),
    /// Row `row` asks for more frames than the signer's ceiling.
    Frames(u16),
    /// Row `row` takes the auditor role (`auditor = true`) and the signer's
    /// ceiling does not certify auditors.
    Auditor(u16),
    /// Row `row` says `required = true`: a package never holds back the
    /// confirmation of a boot.
    Required(u16),
    /// Image `n` has the name of a deferred row of the topology, or runs under
    /// it, and its `filled_by` does not name this package's signer or this
    /// image's digest.
    DeferredFiller(u16),
    /// Image `n` declares a call no package's program may make.
    Profile(u16),
    /// Device grant `grant` of row `row` is of no device the package's `[driver]` matches, or the package has no `[driver]`.
    OutsideMatch {
        /// Which of the rows this package added.
        row: u16,
        /// Which grant in that row.
        grant: u16,
    },
    /// The merged topology is refused by admission.
    Admission(AdmissionError),
    /// Refused by the boot-time apply after the installer admitted it.
    Boot(apply::BootWhy),
    /// The repository index was refused.
    Index(index::IndexWhy),
    /// An upgrade was refused.
    Upgrade(index::UpgradeWhy),
    /// Would push the signer past the floors remembered per signer. The value
    /// is Kconfig `PKG_INDEX_FLOORS_PER_SIGNER`: the stored index already
    /// floors this package and that many other staged packages of the signer.
    FloorQuota(u16),
}

impl Refusal {
    /// One number for a decision record. Bits 24 and up are the step ([`Step`], in check order).
    /// Bits 0..24 are that step's own value (algorithm id, image or interface
    /// index, row, grant). For a row parse error it is
    /// `azos_topology::ParseError::code`.
    pub const fn code(&self) -> u64 {
        let (step, low) = match *self {
            Refusal::Container(_) => (Step::Container.number(), 0u64),
            Refusal::Algorithm(a) => (Step::Algorithm.number(), a as u64),
            Refusal::UnknownSigner => (Step::UnknownSigner.number(), 0),
            Refusal::NoSigner => (Step::UnknownSigner.number(), 1),
            Refusal::Signature => (Step::Signature.number(), 0),
            Refusal::Meta(_) => (Step::Meta.number(), 0),
            Refusal::Images(i) => (Step::Images.number(), i as u64),
            Refusal::Hardware => (Step::Hardware.number(), 0),
            Refusal::Abi { wanted, .. } => (Step::Abi.number(), wanted as u64 & 0xFF_FFFF),
            Refusal::Api(i) => (Step::Api.number(), i as u64),
            Refusal::ForeignSection => (Step::ForeignSection.number(), 0),
            Refusal::Rows(e) => (Step::Rows.number(), if cfg!(feature = "pkg-rows-reason-canary") { 0 } else { e.code() as u64 }),
            Refusal::RowsImages => (Step::RowsImages.number(), 0),
            Refusal::OutsideWarrants { row, grant } => (Step::OutsideWarrants.number(), (row as u64) << 12 | (grant as u64 & 0xFFF)),
            Refusal::OutsideClass(r) => (Step::OutsideWarrants.number(), (r as u64) << 12 | step::WARRANT_CLASS),
            Refusal::OutsidePrincipal(r) => (Step::OutsideWarrants.number(), (r as u64) << 12 | step::WARRANT_PRINCIPAL),
            Refusal::OutsideKey { row, key } => (Step::OutsideWarrants.number(), (row as u64) << 12 | step::warrant_key(key)),
            Refusal::RealTime(r) => (Step::RealTime.number(), r as u64),
            Refusal::Frames(r) => (Step::Frames.number(), r as u64),
            Refusal::Admission(e) => (Step::Admission.number(), e.code() as u64),
            Refusal::OutsideImports { row, import } => (Step::OutsideImports.number(), (row as u64) << 12 | (import as u64 & 0xFFF)),
            Refusal::Epoch { have, .. } => (Step::Epoch.number(), have as u64 & 0xFF_FFFF),
            Refusal::Boot(apply::BootWhy::Admission) => (Step::BootAdmission.number(), 0),
            Refusal::Boot(apply::BootWhy::Unconfirmed) => (Step::Unconfirmed.number(), 0),
            Refusal::Boot(apply::BootWhy::Volume) => (Step::Volume.number(), 0),
            Refusal::Boot(apply::BootWhy::StageLimit) => (Step::Volume.number(), 1),
            Refusal::Boot(apply::BootWhy::StageName) => (Step::Volume.number(), 2),
            Refusal::Boot(apply::BootWhy::Duplicate) => (Step::Volume.number(), 3),
            Refusal::Boot(apply::BootWhy::Binding) => (Step::Volume.number(), 4),
            Refusal::Boot(apply::BootWhy::NoVolume) => (Step::Volume.number(), 5),
            Refusal::Boot(apply::BootWhy::Fewer) => (Step::Volume.number(), 6),
            Refusal::Boot(apply::BootWhy::NotUndone) => (Step::Volume.number(), 7),
            Refusal::Index(w) => (Step::Index.number(), w as u64),
            Refusal::Upgrade(w) => (Step::Upgrade.number(), w as u64),
            Refusal::FloorQuota(q) => (Step::FloorQuota.number(), q as u64),
            Refusal::OutsideReceives { row, receive } => (Step::OutsideReceives.number(), (row as u64) << 12 | (receive as u64 & 0xFFF)),
            Refusal::Auditor(r) => (Step::Auditor.number(), r as u64),
            Refusal::Required(r) => (Step::Required.number(), r as u64),
            Refusal::DeferredFiller(i) => (Step::DeferredFiller.number(), i as u64),
            Refusal::Profile(i) => (Step::Profile.number(), i as u64),
            Refusal::OutsideMatch { row, grant } => (Step::OutsideMatch.number(), (row as u64) << 12 | (grant as u64 & 0xFFF)),
        };
        step << 24 | low
    }
}
