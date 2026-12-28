// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The format minors of CAPS.TOML, one list.
//!
//! A minor adds keys to the format of a major and nothing else. Each minor is a variant of [`Minor`]
//! with the number it carries and what a file of an older minor may not say; the parser asks the
//! variant ([`Minor::read_by`]) and the constants of [`crate::parser`] are its numbers (`CAPS_FORMAT_MINOR` is the newest, asserted below). A layer that
//! needs a minor takes its number of [`RESERVED`] and moves its line into [`Minor`]. The two lists hold
//! every number from 1 to the highest once: none is repeated and none is skipped
//! (`tools/lint/format_registry_lint.py`, and the assertions below). A reserved number may be below
//! [`Minor::LATEST`]: a file that says what it stands for is refused by any reader that does not have it.

/// A format minor of the `topology` surface, by the key or section that needs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum Minor {
    /// The value `start = "lazy"`.
    LazyStart = 1,
    /// `[peer.NAME]` no longer takes `measurement`.
    PeerMeasurement = 2,
    /// The task key `safe`.
    SafeKey = 3,
    /// The header `format = "1.N"` and the DTB source.
    StringHeader = 4,
    /// The task key `required`.
    RequiredKey = 5,
    /// The `[login.NAME]` keys `id` and `erased`.
    LoginKeys = 6,
    /// The task key `image`.
    ImageKey = 7,
    /// The task keys `install` and `filled_by`.
    InstallKeys = 8,
    /// The `[pressure_service]` section.
    PressureSection = 9,
    /// The section `[storage]`, whose name an older reader holds reserved and refuses.
    StorageSection = 10,
    /// The `[operator]` keys of a change of key: `previous`, `sequence`, `accepted`, `handover`, `lost`.
    OperatorRotation = 11,
    /// The grant key `class` and the task keys `period_us`, `stale_after_us` and `safe_op`.
    ActuatorKeys = 12,
    /// The `[device_allow.NAME]` section.
    DeviceAllow = 13,
    /// The `[usb.NAME]` key `hc`.
    UsbHc = 14,
    /// The `[device.NAME]` key `irq.vectors`, a name an older reader holds reserved and refuses.
    IrqVectors = 17,
    /// `[task.NAME]` `nodump`.
    TaskNodump = 18,
    /// The binding key `floor_now`.
    EarlyFloor = 19,
    /// The section `[sensor.NAME]`.
    SensorRows = 22,
    /// The grant kind `net`.
    NetGrant = 23,
    /// The grant key `ops` as a list of op class names on a device row.
    DeviceOps = 24,
    /// The `[usb.NAME]` key `transport`.
    UsbTransport = 26,
    /// The task key `wide_va`.
    TaskWideVa = 27,
    /// The `[irq_thread.CLASS]` section.
    IrqThreads = 29,
    /// The task keys of a Domain's CPU share.
    CpuShareKeys = 30,
    /// The letters `perm` spells on a directory, one for each class of what is done to it.
    FolderClasses = 31,
    /// The `[signer.NAME]` key `classes`.
    SignerClasses = 35,
    /// The `[login.NAME]` key `admin`.
    LoginAdmin = 37,
    /// The task key `fork_children`.
    ForkChildren = 38,
}

impl Minor {
    /// Every minor in use, in number order.
    pub const ALL: [Minor; 28] = [
        Minor::LazyStart,
        Minor::PeerMeasurement,
        Minor::SafeKey,
        Minor::StringHeader,
        Minor::RequiredKey,
        Minor::LoginKeys,
        Minor::ImageKey,
        Minor::InstallKeys,
        Minor::PressureSection,
        Minor::StorageSection,
        Minor::OperatorRotation,
        Minor::ActuatorKeys,
        Minor::DeviceAllow,
        Minor::UsbHc,
        Minor::IrqVectors,
        Minor::TaskNodump,
        Minor::EarlyFloor,
        Minor::SensorRows,
        Minor::NetGrant,
        Minor::DeviceOps,
        Minor::UsbTransport,
        Minor::TaskWideVa,
        Minor::IrqThreads,
        Minor::CpuShareKeys,
        Minor::FolderClasses,
        Minor::SignerClasses,
        Minor::LoginAdmin,
        Minor::ForkChildren,
    ];

    /// The newest minor: the one this parser reads and the emitter writes.
    pub const LATEST: Minor = Minor::ALL[Minor::ALL.len() - 1];

    /// The number a file's `format = "1.N"` carries.
    pub const fn number(self) -> u16 {
        self as u16
    }

    /// What a file of an older minor may not carry.
    pub const fn needs(self) -> &'static str {
        match self {
            Minor::LazyStart => "start = \"lazy\"",
            Minor::PeerMeasurement => "[peer.NAME] without measurement",
            Minor::SafeKey => "[task.NAME] safe",
            Minor::StringHeader => "format = \"1.N\" and the dtb key",
            Minor::RequiredKey => "[task.NAME] required",
            Minor::LoginKeys => "[login.NAME] id and erased",
            Minor::ImageKey => "[task.NAME] image",
            Minor::InstallKeys => "[task.NAME] install and filled_by",
            Minor::PressureSection => "[pressure_service]",
            Minor::StorageSection => "[storage]",
            Minor::OperatorRotation => "[operator] change of key",
            Minor::ActuatorKeys => "[task.NAME] period_us, stale_after_us, safe_op and the grant key class",
            Minor::DeviceAllow => "[device_allow.NAME]",
            Minor::UsbHc => "[usb.NAME] hc",
            Minor::IrqVectors => "[device.NAME] irq.vectors",
            Minor::TaskNodump => "[task.NAME] nodump",
            Minor::EarlyFloor => "floor_now",
            Minor::SensorRows => "[sensor.NAME]",
            Minor::NetGrant => "the grant kind net",
            Minor::DeviceOps => "ops as a list of op class names",
            Minor::UsbTransport => "[usb.NAME] transport",
            Minor::TaskWideVa => "[task.NAME] wide_va",
            Minor::IrqThreads => "[irq_thread.CLASS]",
            Minor::CpuShareKeys => "[task.NAME] cpu_weight, cpu_max_us and cpu_period_us",
            Minor::FolderClasses => "perm on a directory and [task.NAME] sees_origin",
            Minor::SignerClasses => "[signer.NAME] classes",
            Minor::ForkChildren => "[task.NAME] fork_children",
            Minor::LoginAdmin => "[login.NAME] admin",
        }
    }

    /// Does a file of minor `file_minor` carry what this minor adds? An older file that says it is
    /// refused by the parser, never dropped.
    pub const fn read_by(self, file_minor: u16) -> bool {
        cfg!(feature = "topo-minor-registry-canary") || file_minor >= self.number()
    }
}

/// The numbers a layer that is not here yet has taken, in order: the number and what it adds. A number moves into [`Minor`] with the code that needs it.
pub const RESERVED: [(u16, &str); 10] = [
    (15, "[signer.NAME] index_keys, index_threshold, stamp_key"),
    (16, "guest image keys"),
    (20, "[guest.NAME] initrd"),
    (21, "[login.NAME] sk"),
    (25, "[task.NAME] runs"),
    (28, "[guest.NAME] cpu_model"),
    (32, "[login.NAME] enrols"),
    (33, "the node target user.root"),
    (34, "[device.motor.N] full_speed"),
    (36, "[guest.NAME] restart"),
];

const _: () = {
    assert!(Minor::LATEST.number() == crate::parser::CAPS_FORMAT_MINOR, "CAPS_FORMAT_MINOR is not the newest minor");
    // Both lists rise, and each number in turn is the next of one of them.
    let (mut i, mut r) = (0, 0);
    while i + r < Minor::ALL.len() + RESERVED.len() {
        let next = i + r + 1;
        if i < Minor::ALL.len() && Minor::ALL[i].number() as usize == next {
            i += 1;
        } else {
            assert!(r < RESERVED.len() && RESERVED[r].0 as usize == next, "a format minor is repeated or skipped");
            r += 1;
        }
    }
};
