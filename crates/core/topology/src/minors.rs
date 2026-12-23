// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The format minors of CAPS.TOML, one list.
//!
//! A minor adds keys to the format of a major and nothing else. Each minor is a variant of [`Minor`]
//! with the number it carries and what a file of an older minor may not say; the parser asks the
//! variant ([`Minor::read_by`]) and the constants of [`crate::parser`] are its numbers (`CAPS_FORMAT_MINOR` is the newest, asserted below). A layer that
//! needs a minor takes the next number of [`RESERVED`] and moves its line into [`Minor`]: a number is
//! never repeated and never skipped (`tools/lint/format_registry_lint.py`, and the assertions below).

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
    /// Held by the block layer's `[storage]` section; this parser reads no key of it.
    StorageSection = 10,
    /// Held by the operator-key rotation section; this parser reads no key of it.
    OperatorRotation = 11,
    /// The grant key `class` and the task keys `period_us`, `stale_after_us` and `safe_op`.
    ActuatorKeys = 12,
    /// The `[device_allow.NAME]` section.
    DeviceAllow = 13,
    /// Held by `[usb.NAME]` `hc`; this parser reads no key of it.
    UsbHc = 14,
    /// Held by `[signer.NAME]` index keys; this parser reads no key of it.
    SignerIndexKeys = 15,
    /// Held by `[guest.NAME]` image keys; this parser reads no key of it.
    GuestImageKeys = 16,
    /// Held by `irq.vectors` of `[device.NAME]`; this parser reads no key of it.
    IrqVectors = 17,
    /// `[task.NAME]` `nodump`.
    TaskNodump = 18,
    /// The binding key `floor_now`.
    EarlyFloor = 19,
    /// Held by `[guest.NAME]` `initrd`; this parser reads no key of it.
    GuestInitrd = 20,
    /// Held by `sk` of `[login.NAME]`; this parser reads no key of it.
    LoginSk = 21,
    /// Held by `[sensor.NAME]` rows; this parser reads no key of it.
    SensorRows = 22,
    /// The grant kind `net`.
    NetGrant = 23,
    /// Held by `ops` of a device row; this parser reads no key of it.
    DeviceOps = 24,
    /// Held by `runs` of `[task.NAME]`; this parser reads no key of it.
    TaskRuns = 25,
    /// Held by `transport` of `[usb.NAME]`; this parser reads no key of it.
    UsbTransport = 26,
    /// Held by `wide_va` of `[task.NAME]`; this parser reads no key of it.
    TaskWideVa = 27,
    /// Held by `[guest.NAME]` `cpu_model`; this parser reads no key of it.
    GuestCpuModel = 28,
    /// The `[irq_thread.CLASS]` section.
    IrqThreads = 29,
    /// The task keys of a Domain's CPU share.
    CpuShareKeys = 30,
}

impl Minor {
    /// Every minor in use, in number order.
    pub const ALL: [Minor; 30] = [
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
        Minor::SignerIndexKeys,
        Minor::GuestImageKeys,
        Minor::IrqVectors,
        Minor::TaskNodump,
        Minor::EarlyFloor,
        Minor::GuestInitrd,
        Minor::LoginSk,
        Minor::SensorRows,
        Minor::NetGrant,
        Minor::DeviceOps,
        Minor::TaskRuns,
        Minor::UsbTransport,
        Minor::TaskWideVa,
        Minor::GuestCpuModel,
        Minor::IrqThreads,
        Minor::CpuShareKeys,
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
            Minor::OperatorRotation => "[operator] rotation",
            Minor::ActuatorKeys => "[task.NAME] period_us, stale_after_us, safe_op and the grant key class",
            Minor::DeviceAllow => "[device_allow.NAME]",
            Minor::UsbHc => "[usb.NAME] hc",
            Minor::SignerIndexKeys => "[signer.NAME] index keys",
            Minor::GuestImageKeys => "[guest.NAME] image keys",
            Minor::IrqVectors => "irq.vectors of [device.NAME]",
            Minor::TaskNodump => "[task.NAME] nodump",
            Minor::EarlyFloor => "floor_now",
            Minor::GuestInitrd => "[guest.NAME] initrd",
            Minor::LoginSk => "sk of [login.NAME]",
            Minor::SensorRows => "[sensor.NAME] rows",
            Minor::NetGrant => "the grant kind net",
            Minor::DeviceOps => "ops of a device row",
            Minor::TaskRuns => "runs of [task.NAME]",
            Minor::UsbTransport => "transport of [usb.NAME]",
            Minor::TaskWideVa => "wide_va of [task.NAME]",
            Minor::GuestCpuModel => "[guest.NAME] cpu_model",
            Minor::IrqThreads => "[irq_thread.CLASS]",
            Minor::CpuShareKeys => "[task.NAME] cpu_weight, cpu_max_us and cpu_period_us",
        }
    }

    /// Does a file of minor `file_minor` carry what this minor adds? An older file that says it is
    /// refused by the parser, never dropped.
    pub const fn read_by(self, file_minor: u16) -> bool {
        cfg!(feature = "topo-minor-registry-canary") || file_minor >= self.number()
    }
}

/// The numbers a later layer will take, in order, from [`Minor::LATEST`] plus one: the number and
/// what it adds. A number moves into [`Minor`] with the code that needs it.
pub const RESERVED: [(u16, &str); 0] = [];

const _: () = {
    assert!(Minor::LATEST.number() == crate::parser::CAPS_FORMAT_MINOR, "CAPS_FORMAT_MINOR is not the newest minor");
    let mut i = 0;
    while i < Minor::ALL.len() {
        assert!(Minor::ALL[i].number() as usize == i + 1, "a format minor is repeated or skipped");
        i += 1;
    }
    let mut r = 0;
    while r < RESERVED.len() {
        assert!(RESERVED[r].0 as usize == Minor::ALL.len() + 1 + r, "a reserved format minor is repeated or skipped");
        r += 1;
    }
};
