// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The steps of a package refusal, one list.
//!
//! The top byte of a status word is the step that refused ([`crate::Refusal::code`]); the bits below
//! are that step's own value. A step is a variant of [`Step`] with its number and the name the
//! installer's client prints (`azos_packages::step_name`). A layer that adds a refusal takes the next
//! number of [`RESERVED`] and moves its line into [`Step`]: a number is never repeated and never
//! skipped (`tools/lint/format_registry_lint.py`, and the assertions below).

/// The step of a refusal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Step {
    /// The bytes are not a package.
    Container = 1,
    /// An algorithm this build does not verify.
    Algorithm = 2,
    /// The author's key is not a signer of the topology.
    UnknownSigner = 3,
    /// The signature does not verify.
    Signature = 4,
    /// The metadata is malformed.
    Meta = 5,
    /// An image is not the length or hash the metadata states.
    Images = 6,
    /// The package is for another hardware class.
    Hardware = 7,
    /// The package is built for another ABI version.
    Abi = 8,
    /// An interface of the package's `[api]` is missing or too old.
    Api = 9,
    /// The rows hold a section other than `[task.NAME]`.
    ForeignSection = 10,
    /// The rows do not parse into the topology.
    Rows = 11,
    /// The rows and the images do not correspond one to one.
    RowsImages = 12,
    /// A grant is outside the signer's warrant ceiling.
    OutsideWarrants = 13,
    /// A row asks for real time and the signer may not.
    RealTime = 14,
    /// A row asks for more frames than the signer's ceiling.
    Frames = 15,
    /// The merged topology is refused by admission.
    Admission = 16,
    /// An import names an endpoint outside the signer's ceiling.
    OutsideImports = 17,
    /// The package's security epoch is below the device's floor.
    Epoch = 18,
    /// The boot-time apply refused the merged topology.
    BootAdmission = 19,
    /// The previous trial is not confirmed.
    Unconfirmed = 20,
    /// The staging volume refused the package.
    Volume = 21,
    /// The repository index was refused.
    Index = 22,
    /// An upgrade was refused.
    Upgrade = 23,
    /// The signer's floors are full.
    FloorQuota = 24,
    /// A received name is outside the signer's ceiling.
    OutsideReceives = 25,
    /// A row takes the auditor role and the signer may not.
    Auditor = 26,
    /// A row says `required = true`.
    Required = 27,
    /// A deferred row's filler is missing, or is not the one its row names.
    DeferredFiller = 28,
    /// An image declares a call past the ceiling of a package's program.
    Profile = 29,
}

impl Step {
    /// Every step in use, in number order.
    pub const ALL: [Step; 29] = [
        Step::Container,
        Step::Algorithm,
        Step::UnknownSigner,
        Step::Signature,
        Step::Meta,
        Step::Images,
        Step::Hardware,
        Step::Abi,
        Step::Api,
        Step::ForeignSection,
        Step::Rows,
        Step::RowsImages,
        Step::OutsideWarrants,
        Step::RealTime,
        Step::Frames,
        Step::Admission,
        Step::OutsideImports,
        Step::Epoch,
        Step::BootAdmission,
        Step::Unconfirmed,
        Step::Volume,
        Step::Index,
        Step::Upgrade,
        Step::FloorQuota,
        Step::OutsideReceives,
        Step::Auditor,
        Step::Required,
        Step::DeferredFiller,
        Step::Profile,
    ];

    /// The step number, the top byte of the status word.
    pub const fn number(self) -> u64 {
        self as u64
    }

    /// The name the client prints for the step.
    pub const fn name(self) -> &'static str {
        match self {
            Step::Container => "container",
            Step::Algorithm => "algorithm",
            Step::UnknownSigner => "signer",
            Step::Signature => "signature",
            Step::Meta => "metadata",
            Step::Images => "images",
            Step::Hardware => "hardware",
            Step::Abi => "abi",
            Step::Api => "interface level",
            Step::ForeignSection => "foreign section",
            Step::Rows => "rows",
            Step::RowsImages => "rows and images",
            Step::OutsideWarrants => "warrants",
            Step::RealTime => "real time",
            Step::Frames => "frames",
            Step::Admission => "admission",
            Step::OutsideImports => "imports",
            Step::Epoch => "epoch floor",
            Step::BootAdmission => "boot admission",
            Step::Unconfirmed => "unconfirmed trial",
            Step::Volume => "volume",
            Step::Index => "repository index",
            Step::Upgrade => "upgrade",
            Step::FloorQuota => "floor quota",
            Step::OutsideReceives => "receives",
            Step::Auditor => "auditor",
            Step::Required => "required",
            Step::DeferredFiller => "deferred filler",
            Step::Profile => "profile",
        }
    }
}

/// The numbers a later layer will take, in order, from the last step plus one: the number and the
/// name of its refusal. A number moves into [`Step`] with the code that needs it.
pub const RESERVED: [(u8, &str); 0] = [];

const _: () = {
    let mut i = 0;
    while i < Step::ALL.len() {
        assert!(Step::ALL[i].number() as usize == i + 1, "a refusal step is repeated or skipped");
        i += 1;
    }
    let mut r = 0;
    while r < RESERVED.len() {
        assert!(RESERVED[r].0 as usize == Step::ALL.len() + 1 + r, "a reserved refusal step is repeated or skipped");
        r += 1;
    }
};
