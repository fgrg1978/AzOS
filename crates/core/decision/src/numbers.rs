// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The coded numbers of the rules that more than one place writes: one enum per field, one writer per rule.
//! They are part of the record format. A number is added, never moved or given again. `tests/host/decisions-tests/src/record_numbers.tsv` pins these and the ones a single file owns.

use crate::{record_keyed_with, record_receipt, ProvenanceRecord, Rule, Verdict};

macro_rules! numbers {
    ($($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $n:expr,)* })*) => {
        $(
            $(#[$m])*
            #[derive(Clone, Copy, PartialEq, Eq, Debug)]
            #[repr(u64)]
            pub enum $name { $($(#[$vm])* $v = $n,)* }
            impl $name {
                pub const ALL: &'static [(&'static str, u64)] = &[$((stringify!($v), $n),)*];
                pub const fn code(self) -> u64 {
                    self as u64
                }
            }
        )*
        /// Every enum of this module, by name.
        pub const FAMILIES: &[(&str, &[(&str, u64)])] = &[$((stringify!($name), $name::ALL),)*];
    };
}

numbers! {
    /// `cap-denial` `reason` past `CapError::code`, which owns the numbers below 32.
    DenialWhy {
        /// A real-time caller on an endpoint another node serves.
        RealtimeOnProxy = 32,
        /// A task with a guarantee waits on a socket. The wait goes ahead.
        RealtimeSocketWait = 33,
        /// A fork would copy a quota.
        QuotaCopied = 34,
        /// The device was initialised again, and the call goes ahead because it can be a stop (an admit).
        StaleStop = 35,
        /// A launch grant names an image or a package past the table that interns them.
        LaunchTableFull = 36,
        /// A directory grant names a root past the table of seeded trees.
        TreeTableFull = 37,
    }
    /// `cap-revoke` third number.
    Revoked {
        Asked = 0,
        /// It descends from the warrant that was.
        Descendant = 1,
        /// The delete could not forward its children: they went too.
        ForwardFull = 2,
        /// An RPC session closed. The first number is what was abandoned, the second what was revoked.
        Session = 3,
    }
    /// `device-admission` `bus`.
    DeviceBus {
        Pci = 0,
        DeviceTree = 1,
        VirtioMmio = 2,
        Platform = 3,
        /// A `[volume.NAME]` row: `why` is a [`VolumeWhy`].
        Volume = 4,
        /// The blank disk an installer asked for: `why` is an [`InstallWhy`].
        InstallTarget = 5,
        /// What the ACPI firmware offers a ring-3 service: `id` is the FNV-1a hash of its name.
        AcpiFirmware = 6,
    }
    /// `device-admission` `why` on [`DeviceBus::Volume`]. The other buses have `hwbus::policy::Refusal::code`.
    VolumeWhy {
        NoKey = 3,
        WrongKey = 4,
        DamagedReadOnly = 5,
        DamagedNotMounted = 6,
    }
    /// `device-admission` `why` on [`DeviceBus::InstallTarget`]. A person answers on the trusted screen.
    InstallWhy {
        /// The disk is on the screen.
        Asked = 16,
        /// They said yes: the installer may write all of it.
        Opened = 17,
        /// They did not, in time.
        Refused = 18,
        /// No trusted screen to ask on.
        CannotAsk = 19,
        /// The screen asks whether a used disk may be erased.
        EraseAsked = 20,
        /// Zeros over its tables and the heads of its file systems: it has no command that erases it and nothing else.
        Erased = 21,
        /// They said yes, and the disk is not blank.
        EraseFailed = 22,
        /// The task that asked ended first.
        AskerEnded = 23,
        /// At boot, about no disk: what this build does with a used one is weaker than its security level's default.
        WeakerRule = 24,
        /// The disk erased all of itself, and what it held was looked for after.
        ErasedWhole = 26,
        /// As `Erased`, on a disk whose own erase failed or could not be proven.
        ErasedEdgesOnly = 27,
        /// They said yes, and it is not the disk that was on the screen, or something is written on it by now.
        Changed = 28,
    }
    /// `boot-chain` subject. `reason` is each stage's own.
    BootStage {
        Loader = 1,
        Kernel = 2,
        Config = 3,
        Topology = 4,
        ServiceImage = 5,
        Microcode = 6,
        SystemImage = 7,
        /// A program image that cannot be read at boot.
        ProgramImage = 8,
        /// The partition the loader booted from.
        BootPartition = 9,
        /// The kernel's own page-table protection, read back.
        PageTables = 0x4D4D_0001,
    }
    /// `cpu-refused` `fact`.
    CpuFact {
        AsidBits = 0,
        MustBeEqual = 1,
        SelectedFeature = 2,
        /// Refused from the device tree, never started: the third number is its hardware id.
        NeverStarted = 3,
        /// x86_64: a protection register reads back another value.
        ProtectionRegister = 4,
        /// x86_64: it cannot deny writes to the page-table pool.
        PageTableLock = 5,
        /// It is open to a core defect the boot CPU is not: the values are `azos_arch_api::vuln::open_mask`s. Admit: it runs.
        CoreDefect = 6,
    }
    /// `line-grant` `why`.
    LineWhy {
        /// `irq.<N>`: a device ring 3 may not have raises the line.
        KernelLine = 0,
        /// `irq.<selector>`: ring 3 may not have the device.
        DeviceNotOffered = 1,
        /// `irq.<selector>`: its line is shared with one ring 3 may not have.
        SharedLine = 2,
        NoSuchDevice = 3,
        NoLineKnown = 4,
        PastController = 5,
        /// `msi.<k>` where the platform has no MSI for ring 3, or past 16 bits.
        NoMsi = 6,
        NoReservation = 7,
        OtherCpu = 8,
        LineTaken = 9,
        TableFull = 10,
        /// A binding slot's incarnation wrapped (a place).
        SlotWrapped = 11,
        /// The line has no descriptor.
        NoDescriptor = 12,
        /// The line's capabilities are being revoked.
        Sweeping = 13,
        /// Shared legacy line cannot be mediated for this function.
        SharingRefused = 14,
        /// The sharer answered without a delivery and lost its place.
        FalseClaim = 15,
        /// No shared-line binding slot remains.
        SharerSlotsFull = 16,
        /// The line's CPU is offline. A refusal: the bind asks again. A denial: the controller would not move the line off it.
        CpuGone = 17,
    }
    /// `msi-vector` `why`.
    MsiWhy {
        /// Kept for its slot (a place).
        Kept = 0,
        SlotFull = 1,
        TableFull = 2,
        /// A device's registers or ports arrive in a task that holds a slot: the vector word is the capability's resource.
        BesideSlot = 3,
        /// A vector of a PCI function past the `irq.vectors` of its `[device.NAME]` row (one without it).
        OverCeiling = 4,
        /// A queue's vector whose device has no CPU left that is online and not isolated: held masked, the queue is polled. The vector word is its descriptor.
        NoHousekeeping = 5,
    }
    /// `ring3-dma` `why`.
    DmaWhy {
        /// An admit without an IOMMU (`DMA_RING3_WITHOUT_IOMMU`).
        Unconfined = 0,
        NoIommu = 1,
        /// An earlier binding's pages are kept.
        Parked = 2,
        /// The device could not be shown stopped, the unmap failed, or the flush was not confirmed.
        Kept = 3,
        /// A writable window of a device that masters the bus.
        Window = 4,
        /// A port range over a bus master's I/O BAR or the ISA DMA ports: `bytes` is `first | last << 16`.
        Ports = 5,
        /// A kernel driver owns the device or may still take it, or the hooks are not installed.
        Claimed = 6,
        NoDomain = 7,
        Busy = 8,
        /// No free record, or the caller holds its share.
        Full = 9,
        BadObject = 10,
        MapFailed = 11,
        /// An unmap the caller's process does not hold.
        NotBound = 12,
        /// A window that is not ring 3's whoever asks: `bytes` is what it shows (`hwbus::WindowRefusal`).
        WindowShows = 13,
    }
    /// `pin-restore` `site`.
    PinSite {
        /// A map by a process already admitted.
        Map = 1,
        /// A change to a real-time class or priority.
        ClassChange = 3,
        /// An exec that locks its Domain.
        DomainLock = 4,
        /// `MEMOBJ_RESTORE`.
        Restore = 5,
    }
    /// `swappable-ring` `site`.
    RingSite {
        DeviceOrSound = 1,
        NicQueue = 2,
        CallBuffer = 3,
    }
    /// `durability` subject.
    FloorRecord {
        Topology = 1,
        Config = 2,
    }
    /// `durability` `flush`.
    FloorWhy {
        /// The device has no cache control.
        FlushUnsupported = 1,
        /// The floor could not be read: the topology policy refuses the set or judges it against 0.
        Unreadable = 2,
        /// A signed early-floor mark raised the floor when the topology was admitted (an admit).
        EarlyMark = 3,
        /// The file carries the early-floor mark and the build does not honour it: the floor waits for boot-good.
        MarkIgnored = 4,
        /// The build does not honour the early-floor mark and the security level asks for it.
        PolicyWeaker = 5,
    }
    /// `purge` `what`.
    Purged {
        PageCache = 1,
        AnonPages = 2,
        KeyMaterial = 3,
        LogBuffers = 4,
        /// The verified images of the removable volume: `bytes` is the entries.
        RemovableImages = 5,
    }
    /// `purge` `reason`.
    PurgeWhy {
        Done = 0,
        WritingBack = 1,
        NoAuthority = 2,
        MediumChanged = 3,
    }
    /// `usb-authorize` `reason`: 0 to 3 are the HID driver's, the rest the bus's.
    UsbWhy {
        Authorized = 0,
        HidNoRow = 1,
        HubNotTrusted = 2,
        CompositeDiffers = 3,
        Row = 4,
        RowRefuses = 5,
        NoRowMatches = 6,
        NoRows = 7,
        OpenWithoutRows = 8,
        /// Too many failures: `class` is then the route.
        PortIgnored = 9,
        /// A device that can type, plugged in after boot: its code is on the trusted screen.
        AwaitingConfirm = 10,
        Confirmed = 11,
        /// Too many wrong codes, no code in time, or too soon after a refusal.
        ConfirmRefused = 12,
        FirstAtBoot = 13,
        /// No trusted screen can show a code.
        CannotAsk = 14,
        /// A signed row names the device.
        NamedByRow = 15,
        /// Let in from an accepted keyboard.
        Vouched = 16,
        /// Trusted before a reset of the controller, and never unplugged.
        KeptOverReset = 17,
        /// No row admits it: an administrator is asked.
        AwaitingApproval = 18,
        Approved = 19,
        ApprovalRefused = 20,
        /// Approved, and then it could not be read again or was not the device that was asked about.
        Changed = 21,
        /// No row admits it and the machine has no other keyboard: it is asked for a code.
        OnlyKeyboard = 22,
        /// An approved device left or was reset.
        ApprovalEnded = 23,
        /// The answer about a device came from an account that is no administrator's, or with no login before it. No port, device or class.
        NotAdministrator = 24,
        /// An administrator answered over SSH without the right passphrase. No port, device or class.
        NoPassphrase = 25,
        /// The machine is contained: the interface came since and is no keyboard, or an administrator said yes, which counts for nothing
        /// then. The second has no port, device or class.
        Contained = 26,
        /// An administrator answered, with the right passphrase, about a device that left or does not wait. No port, device or class.
        NotWaiting = 27,
    }
    /// `login` `method`.
    LoginMethod {
        Password = 1,
        Key = 2,
        Token = 3,
        Console = 4,
        /// The companion link's pre-shared key, checked at boot.
        CompanionLink = 5,
        SshKex = 6,
        SshRequest = 7,
        /// The passphrase of somebody already logged in over SSH, asked again for one act. No session starts. A right one
        /// is a `login` record only for an order: the answer about a device has its own.
        PassphraseAgain = 10,
    }
    /// `login` `reason`.
    LoginWhy {
        Admitted = 0,
        WrongSecret = 1,
        LockedOut = 2,
        /// The method is not allowed on this transport.
        NotAllowed = 3,
        /// Nothing to verify with: no root, or no link key.
        NoSecretToVerify = 4,
        /// No signed topology, so no table of accounts.
        NoTopology = 5,
    }
    /// `key-change` `act`. The first four are the operations of a record of the update key chain.
    KeyAct {
        ChainAdd = 1,
        ChainRotate = 2,
        ChainRevoke = 3,
        ChainRaise = 4,
        /// The first user's SSH key, set or replaced on the console.
        SshKeySet = 5,
        SshKeyRemoved = 6,
    }
    /// `key-change` `why`.
    KeyWhy {
        Made = 0,
        /// No login right before it, or somebody else's.
        WrongSecret = 1,
        /// The machine is contained, nobody can have such a key, or the key is unusable.
        NotAllowed = 2,
        /// The medium did not take it, or is not known to have taken it.
        NotKept = 3,
        /// The recorder could not keep that the change was about to be made, so it was not.
        NotAnnounced = 4,
        /// A boot found a change that nobody closed, and the medium holds it.
        FoundMade = 5,
        /// As before, and the medium does not hold it.
        FoundNotMade = 6,
        /// As before, and what the medium holds cannot be told.
        FoundUnknown = 7,
        /// A boot found a signed record in the chain that the boot before it did not know. It is in force.
        FoundNew = 8,
    }
    /// `accel-admission` third number, bits 32 on.
    AccelWhy {
        Admitted = 0,
        NoBackend = 1,
        DeviceMemory = 2,
        Deadline = 3,
        Energy = 4,
        NoContext = 5,
        DeviceTime = 6,
        DomainMemory = 7,
        DomainTime = 8,
        /// The arena is not what was reserved.
        Arena = 9,
    }
    /// `exec-grant` `basis`: what decided. The first three admit. The first number of the record is the digest prefix; with
    /// [`ExecSite::Module`], the address asked but where said.
    ExecBasis {
        /// The caller holds a launch grant on the image.
        Image = 1,
        /// The caller holds one on the package that carries it.
        Package = 2,
        /// An `execve` into an image of the caller's own row.
        OwnRow = 3,
        /// The grant named (an `execve`: any the task holds) is on neither the image nor its package, or a
        /// `SPAWN_F_USER` spawn holds no login grant (digest prefix 0).
        NoGrant = 4,
        /// The bytes are bound to no image.
        Unbound = 5,
        /// An `execve` into a native row.
        NotLinuxRow = 6,
        /// The image has no topology row.
        NoRow = 7,
        /// Its package is below the security floor the signed index names, whatever grant the caller holds.
        BelowSecFloor = 8,
        /// The module's name or digest is in no row the kernel admits. The first number is the digest's.
        ModuleUnlisted = 9,
        /// More pages than the verification allowed.
        ModulePages = 10,
        /// Outside the module window or past the user space.
        ModuleWindow = 11,
        /// Not the caller's own private read-write memory.
        ModuleMemory = 12,
        /// A page was still writable after the flip, and the range was unmapped.
        ModuleWx = 13,
        /// Not the relocated text whose digest the verification fixed.
        ModulePostReloc = 14,
        /// A native module started and its rollback floor could not be kept. The first number is its epoch.
        ModuleFloor = 15,
        /// An `execve` into a row that names a principal the process does not act as.
        OtherPrincipal = 16,
        /// A host exited before it confirmed that a native module started. The first number is the module's epoch.
        ModuleUnconfirmed = 17,
        /// An `execve` into a row that only a spawn starts, or whose capabilities the process has no room for.
        RowRefused = 18,
        /// The SSH server asked for a program it starts for an administrator alone, and the login grant it spent is of no
        /// administrator, or it spent none, or the build has no such programs (Kconfig `SSHD_ADMIN_TOOLS`).
        NotAdministrator = 19,
        /// An administrator asked for one over SSH with an order it does not take from there, or to outlive the connection.
        OrderRefused = 20,
        /// An administrator asked over SSH for an order that needs their passphrase, and gave none (Kconfig `SSHD_ADMIN_PASSPHRASE`).
        NoPassphrase = 21,
    }
    /// `exec-grant` `site`.
    ExecSite {
        /// `SYS_SPAWN_EX`.
        SpawnEx = 0,
        /// The Linux `execve`.
        Execve = 1,
        /// A native module asked a place in its host's executable space.
        Module = 2,
        /// The autorun loader, which only records a refusal.
        Autorun = 3,
    }
    /// `core-dump` third number when nothing was written.
    CoreWhy {
        Budget = 1,
        NoHeap = 2,
        RingFull = 3,
        /// Too many registers or runs.
        TooMany = 4,
    }
}

impl ExecBasis {
    /// Did the exec go ahead?
    pub const fn admitted(self) -> bool {
        self.code() < Self::NoGrant.code()
    }
}

/// `deadline-expired` third number. Bit 63 clear: the clock (`ClockId`) of a call's deadline. Bit 63 set: the deadline was a capability's, and bits
/// 0 to 62 are its handle in the subject's own table, the mask of `CAP_HANDLE_MASK` taken off; 0 there is a word that opened to no handle.
/// Bit 63 of a handle is always 0.
pub const fn expired_handle(word: u64) -> u64 {
    1 << 63 | word
}

/// `accel-admission` first number, which also says whose the subject is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accel {
    /// An accelerator server's device: `azos_accel::backend_id` in bits 32 to 62. The subject is the Domain charged.
    Device(u32),
    /// The inference service's candidate, bit 63 set: `azos_ml::bundle::BACKEND_*` in bits 32 to 62, the variant below. The subject is the client's badge.
    Bundle { backend: u32, variant: u32 },
}

impl Accel {
    pub const fn word(self) -> u64 {
        match self {
            Accel::Device(id) => (id as u64) << 32,
            Accel::Bundle { backend, variant } => 1 << 63 | (backend as u64) << 32 | variant as u64,
        }
    }
}

/// `need` and `free` are KiB, or microseconds for the two time refusals.
pub fn accel_admission(verdict: Verdict, subject: u32, accel: Accel, need: u64, free: u64, why: AccelWhy) -> ProvenanceRecord {
    let n = [accel.word(), need, free & 0xFFFF_FFFF | why.code() << 32];
    ProvenanceRecord::new(Rule::AccelAdmission as u8, verdict as u8, subject, n)
}

pub fn record_msi_vector(verdict: Verdict, subject: u32, vector: u32, slot: u32, why: MsiWhy) {
    record_receipt(Rule::MsiVector, verdict, subject, [u64::from(vector), u64::from(slot), why.code()]);
}

pub fn record_ring3_dma(verdict: Verdict, dev: u32, tid: u32, bytes: u64, why: DmaWhy) {
    record_receipt(Rule::Ring3Dma, verdict, dev, [u64::from(tid), bytes, why.code()]);
}

/// `errno` as the caller is answered, positive.
pub fn record_pin_restore(tid: u32, object: u64, site: PinSite, errno: u64) {
    record_receipt(Rule::PinRestore, Verdict::Refuse, tid, [object, site.code(), errno]);
}

pub fn record_floor(floor: FloorRecord, from: u64, to: u64, why: FloorWhy) {
    let verdict = if why == FloorWhy::EarlyMark { Verdict::Admit } else { Verdict::Refuse };
    record_receipt(Rule::Durability, verdict, floor as u32, [from, to, why.code()]);
}

/// `domain` 0 is the machine.
pub fn record_purge(domain: u32, what: Purged, bytes: u64, why: PurgeWhy) {
    record_receipt(Rule::Purge, Verdict::Admit, domain, [what.code(), bytes, why.code()]);
}

impl KeyAct {
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::ChainAdd,
            2 => Self::ChainRotate,
            3 => Self::ChainRevoke,
            4 => Self::ChainRaise,
            5 => Self::SshKeySet,
            6 => Self::SshKeyRemoved,
            _ => return None,
        })
    }

    pub const fn is_ssh(self) -> bool {
        matches!(self, Self::SshKeySet | Self::SshKeyRemoved)
    }
}

/// `subject`: the user, or the sequence number in the chain. `key`: the first eight bytes of the SHA-256 of the SSH key or of the
/// chain's record.
pub fn record_key_change(act: KeyAct, subject: u32, key: u64, why: KeyWhy) {
    let verdict = if matches!(why, KeyWhy::Made | KeyWhy::FoundMade | KeyWhy::FoundNew) { Verdict::Admit } else { Verdict::Refuse };
    record_receipt(Rule::KeyChange, verdict, subject, [act.code(), key, why.code()]);
}

pub fn record_boot_stage(verdict: Verdict, stage: BootStage, n: [u64; 3]) -> u64 {
    record_receipt(Rule::BootChain, verdict, stage as u32, n)
}

pub fn record_cpu_refused(verdict: Verdict, cpu: u32, fact: CpuFact, boot: u64, here: u64) {
    record_receipt(Rule::CpuRefused, verdict, cpu, [fact.code(), boot, here]);
}

/// The third number of an `exec-grant` record. `by`: the `[login.NAME]` row, from 1, of who came in over SSH and asked for one of the
/// administrator's tools, or 0 for the user the device made. It is kept one higher in the upper half, where 0 says that nobody is named.
/// It is no topology row of the receipt: an admission stays in the ring, which holds the three numbers alone.
pub const fn exec_site(site: ExecSite, by: Option<u32>) -> u64 {
    match by {
        Some(row) => (row as u64 + 1) << 32 | site.code(),
        None => site.code(),
    }
}

/// In [`record_usb`]'s `by`: the answer came over SSH, not from the console.
pub const OVER_SSH: u32 = 1 << 31;

/// `by` is the `[login.NAME]` row, from 1, of the account that answered for the device, and 0 without one. With [`OVER_SSH`]
/// in it, bit 32 of the record's second number is set.
pub fn record_usb(verdict: Verdict, port: u32, vid_pid: u32, class: u32, why: UsbWhy, by: u32) -> u64 {
    record_keyed_with(Rule::UsbAuthorize, verdict, port, port, [u64::from(vid_pid), u64::from(class) | u64::from(by & OVER_SSH != 0) << 32, why.code()], by & !OVER_SSH)
}
