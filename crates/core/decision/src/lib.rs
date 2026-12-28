// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Decision records (Kconfig `DECISION_RECORDS_DEV`) and durable refusal receipts (Kconfig `DECISION_REFUSALS_DURABLE`).
//! The ring is lock-free: the wake path writes it with the scheduler's locks held and interrupts masked. One `fetch_add` claims a slot, the record sits between the two stamps, and a reader keeps it only when the stamp matches and the envelope names that index.
//! The id is the index plus one, after the ring moves to the shared region too. Records hold numbers only, so a torn read is dropped. Anything stored takes an id first. Ids restart after a reset.
//! The sink is a function pointer because the flight recorder sits above this crate, and it must not block. A `Refuse` goes there, a [`Rule::caller_paced`] rule only with a token. The first drop writes [`Rule::RefusalLimited`]. [`lookup`] and [`query`] read the ring, then the journal.
#![no_std]

mod deny;
mod journal;
pub mod numbers;
mod launch;
pub use launch::set_launch_of;
pub mod owned;
mod query;
pub mod receipt;
pub mod rederive;
mod short;
pub mod slack;
mod gate;

mod prov;
pub use prov::{
    compact_key, origin, tier, warrant_ref, Cite, Compact, ProvError, ProvenanceRecord, COMPACT_BASE_CODE, COMPACT_BYTES,
    COMPACT_EXT_CODE, COMPACT_PARTS_MAX, COMPACT_VERSION, FULL_VERSION as PROVENANCE_VERSION, PRESENT_AUTHORITY,
    PRESENT_BOOT, PRESENT_CITES, PRESENT_CLOCK, PRESENT_IMAGE, PRESENT_ROW, PRESENT_SITE, PRESENT_SLACK,
    SIZE as PROVENANCE_SIZE, WARRANT_SLOT_BITS, WORDS as PROVENANCE_WORDS,
};
pub use short::set_irqs_off;
pub use slack::Slack;
pub use gate::{record_dma_gate, record_pcie_error, DmaGate};
pub use prov::{
    COMPACT_FORM, COMPACT_MAJOR, COMPACT_MINOR, FULL_FORM, FULL_MAJOR, FULL_MINOR, OFF_LAUNCH as PROVENANCE_OFF_LAUNCH,
    OFF_VERSION as PROVENANCE_OFF_VERSION, PART_CRITICAL, PRESENT_LAUNCH, SIZE_MINOR_0 as PROVENANCE_SIZE_MINOR_0,
};
pub use query::{for_each_held, lookup, query, Filter};
pub use owned::{Owned, OWNED_ROWS, OWNED_SIZE};

#[cfg(feature = "security")]
mod security;
#[cfg(feature = "security")]
pub use security::{hold_noted, security_class_of, security_tally, set_lineage, SecClass};

use azos_crng::atomic64::Atomic64 as AtomicU64;
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "on")]
use azos_records::record as rec_ring;

/// The ring is linked in this build.
pub const ON: bool = cfg!(feature = "on");

/// The durable refusal sink is built in (Kconfig `DECISION_REFUSALS_DURABLE`).
pub const DURABLE: bool = cfg!(feature = "durable");

/// A ring-3 refusal receipt carries the Domain's own id. Off, or with nothing stored, the answer is 0.
/// The record's own id stays in the kernel, except to a reader of the records.
pub const OWN_IDS: bool = azos_limits::DECISION_OWN_IDS && (ON || DURABLE);

/// Authority, signer and site are captured (Kconfig `RECEIPT_PROVENANCE`). Off, those [`Receipt`] setters compile to nothing and their bytes stay 0.
pub const PROVENANCE: bool = azos_limits::RECEIPT_PROVENANCE;

/// Host canaries: an off build still stores the groups, and the authority setter stores nothing when its symbol is on.
const STORE_ALWAYS: bool = cfg!(feature = "receipt-provenance-leak-canary");
const AUTHORITY_SKIPPED: bool = cfg!(feature = "receipt-authority-skip-canary");

/// Ring depth. Rounded up to a power of two, as `azos_records` lays the ring out.
pub const ENTRIES: usize = (azos_limits::DECISION_RECORDS_ENTRIES as usize).next_power_of_two();
const _: () = assert!(ENTRIES >= 8);

/// Journal depth. Read only with [`DURABLE`].
pub const JOURNAL_ENTRIES: usize = azos_limits::DECISION_JOURNAL_ENTRIES as usize;
const _: () = assert!(JOURNAL_ENTRIES >= 8);

/// Rows the admin view and the decision server both use (Kconfig `DECISION_VIEW_ROWS`).
pub const VIEW_ROWS: usize = azos_limits::DECISION_VIEW_ROWS as usize;

/// Run-time reservation refusal names, by `Refusal::code` (0 = none). The third number carries the code in bits 32..40.
pub const REFUSAL_REASONS: [&str; 11] =
    ["none", "malformed", "no-room", "band-cap", "busy", "levels", "class-off", "envelope", "core-class", "unschedulable", "run-ahead"];

/// Variants 15..=33 and 36..=62 keep fixed names, numbers and field names, and write nothing until a producer exists.
/// A rule after `RefusalLimited` takes no explicit discriminant. Its number is its place in this enum and in [`RULES`], so two additions cannot take the same number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Rule {
    /// Boot deadline admission of the topology's real-time rows.
    DeadlineAdmission = 0,
    /// The real-time band cap (`RT_BAND_CAP_PCT`) on one CPU.
    RtBandCap = 1,
    /// Boot memory admission of the topology's ring-3 rows.
    MemoryAdmission = 2,
    /// A woken, unpinned task placed on a CPU other than its last one.
    WakePlacement = 3,
    /// A typed capability check refused a handle.
    CapDenial = 4,
    /// A v2 IPC call whose deadline had already passed, refused before it was queued.
    DeadlineExpired = 5,
    /// A ring-3 task's locked atomic crossed a cache line (x86_64, Kconfig `X86_SPLIT_LOCK`) and the task was killed.
    SplitLock = 6,
    /// A warrant was derived from another, rights attenuated.
    CapDerive = 7,
    /// A warrant was revoked, with every descendant of it (`cap_store`).
    CapRevoke = 8,
    /// A row holds a grant a `neverallow` rule forbids, at build time or at admission.
    Neverallow = 9,
    DeviceAdmission = 10,
    /// An interrupt reservation ran out of budget. Its lines stay masked until it is replenished.
    IrqBudget = 11,
    /// A driver changed host, or was refused the move: to ring 3 after a fault, or back when its call cost broke the admitted budget.
    Placement = 12,
    /// A signed package was admitted (its rows join at the next boot) or refused. The boot-time apply repeats the decision.
    PackageInstall = 13,
    /// A wait would have closed a cycle of owners. Refused with `EDEADLK`.
    WaitCycle = 14,
    /// A physical effect whose device cannot commit it within its deadline (placement latency plus the device row's `commit_ns`): the actuation gate refuses to release it.
    EffectDeadline = 15,
    /// A device was driven into, or held out of, its declared safe state (a missed commit deadline, `azos_actuation::safe_state`).
    SafeState = 16,
    Compensation = 17,
    /// A receipt's caveat (a limit attached to a delegated authority) was checked and held, or cut an operation short.
    ReceiptCaveat = 18,
    /// A value was moved to a lower information label, or the move was refused.
    Declassify = 19,
    /// A refusal that a rule in shadow (audit-only) mode would have made; the operation went ahead.
    ShadowRefusal = 20,
    /// A policy set on a node of the domain tree decided an operation under it.
    SubtreePolicy = 21,
    /// A capability was revoked on behalf of another node, or the request was refused.
    RemoteRevoke = 22,
    /// Pages were compressed in memory instead of reclaimed another way.
    Compress = 23,
    /// Pages were written out to the backing store to free memory.
    SwapOut = 24,
    /// Kernel memory was charged to a domain's quota, or the charge was refused.
    KmemCharge = 25,
    /// A clock was stepped by more than its slew limit, or the step was refused.
    ClockStep = 26,
    /// A packet was dropped by the network stack's rules before it reached a socket.
    PacketRefused = 27,
    /// A guest (the Linux personality or a VM) tried to reach something outside its grant.
    GuestEgress = 28,
    /// A live patch of the running kernel was applied or refused.
    Livepatch = 29,
    /// A CPU was taken offline or brought online, or the change was refused.
    CpuHotplug = 30,
    /// The system, or a domain, was suspended, or the suspend was refused.
    Suspend = 31,
    /// The system dropped to a lower mode because the battery ran low.
    BatteryDegrade = 32,
    /// Two or more labelled inputs were combined and the result was given the meet of their provenance labels.
    ProvenanceMeet = 33,
    /// A physical effect was refused because its record could not be committed to the flight recorder first. The ring was at its effect limit.
    EffectRecord = 34,
    /// A boot stage's digest was extended into a TPM PCR, or the extend failed (Kconfig `TPM`). The first records of a boot.
    MeasuredBoot = 35,
    /// A user-memory guard (x86_64 SMEP/SMAP, aarch64 PAN) is `probe` and the CPU lacks it. The boot went on without it.
    HardeningFallback = 36,
    /// A call, at a trap's prologue or as an `io_ring` entry, was refused by the pledge mask of the caller's Domain (`azos_sched::domain::admit`, narrowed by `DOMAIN_PLEDGE`), or the mask was narrowed.
    Pledge = 37,
    /// A job was admitted to, or refused by, an accelerator (NPU, GPU or DSP): its memory and its time slice did not fit the accelerator's budget.
    AccelAdmission = 38,
    TsnAdmission = 39,
    EnvelopeConfig = 40,
    EnvelopeOta = 41,
    EnvelopeEgress = 42,
    EnvelopeDelete = 43,
    EnvelopeRtTime = 44,
    /// A Domain was frozen (its tasks stopped and kept in memory) or thawed, or the request was refused.
    Freeze = 45,
    ThreadControl = 46,
    Login = 47,
    KeyUse = 48,
    MemPressure = 49,
    Purge = 50,
    Wipe = 51,
    MissionEnergy = 52,
    DeferredActivity = 53,
    /// On a switch between two Domains the state that carries timing (caches, branch predictors, the TLB) was flushed or partitioned, or the flush could not be done.
    TimeProtection = 54,
    Attest = 55,
    /// A link of the boot chain (firmware, loader, kernel, configuration, topology) was verified before it ran, or refused.
    BootChain = 56,
    Ras = 57,
    /// A node or a frame on a fieldbus (CAN, EtherCAT, Modbus, serial) was admitted, or refused.
    Fieldbus = 58,
    AudioCapture = 59,
    Focus = 60,
    UsbAuthorize = 61,
    BlockTimeout = 62,
    /// A clock was set outright (not slewed or stepped within the limit, which `clock-step` records), or the set was refused.
    ClockSet = 63,
    /// An e-stop release proof verified and was still refused: its nonce floor could not be made durable, so the latch stays engaged.
    EstopRelease = 64,
    /// A thermal trip, a floor that holds a clock up, a degrade level, a lost sensor, or a critical shutdown (Kconfig `THERMAL`).
    Thermal = 65,
    /// An anti-rollback floor was written, but the device has no cache control, so the kernel does not claim it durable.
    Durability = 66,
    NetTimeout = 67,
    UsbHostFault = 68,
    CallAdmission = 69,
    /// The governor's OPP stopped reaching the clock, or reaches it again (Kconfig `ENERGY`).
    OppApply = 70,
    /// A power assertion was refused by its quota, or released because its timeout passed (Kconfig `ENERGY`).
    PowerAssertion = 71,
    NicQueue = 72,
    Clocksource = 73,
    /// A port range holding one the kernel drives itself (COM1, the CMOS clock, the PCI configuration pair, the 8042, the PIT's channel 0) was refused.
    IoportReserved = 74,
    /// A rangefinder with no driver stays not ready, instead of serving simulated distances.
    Rangefinder = 75,
    /// A task blocked on a wait with an owner, or a CPU with no progress. The action is Kconfig `HUNG_ACTION`.
    Hang = 76,
    /// A ring-3 core file was written whole, cut to its byte budget, or not written (Kconfig `CRASHDUMP_CORE_*`).
    CoreDump = 77,
    RefusalLimited = 78,

    /// The CPUs differ and `SCHED_ASYM_CPUS` is off, so every CPU counts as equal. Noted once at boot.
    AsymCpus = 79,
    /// A reservation on CPUs that differ binds to the core class it pinned to: the one named, or the CPU the task was on.
    RtCoreClass = 80,
    CpuRefused = 81,
    /// A slot's generation ran out and a sweep restarted it. A handle from the previous cycle can recur.
    CapSlotRestart = 82,
    /// A grant found no slot in the domain's capability table.
    CapTableFull = 83,
    /// Every CPU is real-time, so the RCU callback task runs on CPU 0. The one place those callbacks reach a real-time CPU.
    RcuCallbackCpu = 84,
    ExecGrant,
    /// An effect no installed provider owns was refused. The image has no such device.
    EffectUnserved,
    /// A signed repository index was accepted. The installer records which one it keeps. Boot judges the security floors by it.
    PackageIndex,
    /// A request grew a Domain's budget past its base, within `mem_pages_max`, or was refused at that ceiling.
    BudgetGrow,
    /// An op on a GPIO line the safety core reads (the kill switch, a `gpio-keys` line) was refused, whatever capability it came through.
    SafetyLine,
    Ring3Dma,
    LineGrant,
    MsiVector,
    CamCapture,
    MemKill,
    /// A swappable object was refused as a ring the kernel addresses. The kernel does not address memory that can be out.
    SwappableRing,
    /// A storm left a shared object's pages resident because a real-time or locked mapper pins them. Once per object per storm.
    ReclaimSkip,
    PinRestore,
    Speculative,
    CapQuota,
    /// The e-stop ingress refused a frame or a release, or released the latch (Kconfig `ESTOP_INGRESS`). A release that cleared the latch is an `Admit`.
    EstopIngress,
    /// A stop source stopped again while the latch already held. The arming moved on, so a release for the previous one is refused.
    EstopRestop,
    /// A key-set change (add, rotate, revoke, raise the epoch floor) was applied or refused, at boot replay and when one is applied.
    KeyRotation,
    /// MSI deliveries were dropped while the handler was out of budget. An MSI cannot be masked. One record per throttle episode.
    MsiDrop,
    /// The kernel's own lines stay unbudgeted in the handler. Beside real-time rows, with `IRQ_INLINE_REFUSES_RT`, the boot stops.
    IrqInline,
    /// A wait would pass `PI_MAX_DEPTH`. Refused with `Deadlock` on a PI futex or an IPC call. A kernel mutex cannot fail, so its wait goes on (Admit) and inheritance stops at the bound. A declared caller's call past `LEND_DEPTH` goes on too (Admit), once per caller.
    WaitDepth,
    /// A refused BOOTMETA was rewritten from the signed recovery image, or refused (`azos_ota::ota_repair_boot_meta`).
    BootMetaRepair,
    Partition,
    /// A PCI function was kept off the bus at boot: its bus master cleared, or placed into IOMMU Block.
    DmaGate,
    /// A declared real-time task ran its budget bucket empty and was demoted to fair, alone (`rt::flush_demote`).
    RtOverrun,
    /// A real-time task's block request was refused at the block layer: a disk wait has no bound.
    RtBlockIo,
    /// PMM refused to return frames to the allocator.
    BadFree,
    /// The image of a required topology row is not on the volume at boot.
    ImageMissing,
    /// A frame was taken out of service (`azos_mm::retire`), or refused at the retirement cap.
    FrameRetired,
    /// A call that would unmap, remap or make writable a range the loader sealed (an image's RELRO) was refused.
    SealedRange,
    /// A holder of a Domain's capability asked it to give memory back (`DOMAIN_TRIM`): posted (Admit) or refused (Deny).
    TrimRequest,
    /// A native image was placed at spawn (Kconfig `USER_ASLR`), or could have been and ran at its linked address for want of an entropy seed.
    AslrSpawn,
    /// The pressure service was late or dead while a listed Domain stayed `Critical`: the kernel ended the listed Domain with the most stall.
    LastResort,
    /// A native image's vDSO was placed in a 2 MiB slot of its new address space (Kconfig `USER_ASLR`), or stayed at its fixed base for want of a seed or of a free slot.
    VdsoPlace,
    /// A native image's stack and mmap area were placed below their fixed tops (Kconfig `USER_ASLR`), or stayed there for want of a seed.
    AslrAreas,
    /// A task was ended by a control-flow or data-integrity check of the hardware: a landing pad, a shadow stack, a signed pointer, a memory tag.
    HwIntegrity,
    /// A sensor answers with what cannot be a reading: its consumers get none.
    SensorFault,
    /// A PCI Express function reported an error that nothing mended.
    PcieError,
    /// A system image was placed at boot for all its clients (Kconfig `USER_ASLR`), or stayed at its linked address for want of a seed.
    SysimagePlace,
    /// A key that says who is trusted changed or was refused, or a boot found such a change cut short.
    KeyChange,
    /// A map found no room but the addresses its program gave back, which still wait: handed out early, or refused (Kconfig `MM_VA_EARLY_REUSE`).
    AddressReuse,
    /// A copied child would exceed the signed row's reservation for live children.
    CopiedChildren,
}

/// The rules [`Rule::is_safety`] names.
const SAFETY_RULES: [Rule; 11] = [
    Rule::EffectDeadline,
    Rule::SafeState,
    Rule::Compensation,
    Rule::EffectRecord,
    Rule::EffectUnserved,
    Rule::EnvelopeConfig,
    Rule::EnvelopeRtTime,
    Rule::EstopRelease,
    Rule::SafetyLine,
    Rule::Ring3Dma,
    Rule::LineGrant,
];

/// Third number when a per-window bound held capability-denial, seccomp-audit, or exec-refusal records back (Kconfig `CAP_DENIAL_RECORDS_PER_WINDOW`).
/// The first number is [`Rule::CapDenial`], the second the count, and the subject the denial kind of the class that was cut.
pub const LIMITED_BY_WINDOW: u64 = u64::MAX - 1;

/// Report that a window held back `count` records of class `kind_code` ([`LIMITED_BY_WINDOW`]).
pub fn report_window_suppressed(kind_code: u8, count: u32) {
    Receipt::new(Rule::RefusalLimited, Verdict::Refuse, kind_code as u32, [Rule::CapDenial as u64, count as u64, LIMITED_BY_WINDOW])
        .write();
}

pub fn rule_code_is_safety(code: u8) -> bool {
    SAFETY_RULES.iter().any(|r| *r as u8 == code)
}

/// Third number when the durable recorder could not take the refusals. The first number is the rule, the second how many.
/// A bucket's own report carries 0 or 1 (`started`) in that number instead.
pub const LIMITED_BY_RECORDER: u64 = u64::MAX;

/// Report that the recorder could not take `count` refusals of rule `rule` ([`LIMITED_BY_RECORDER`]).
pub fn report_recorder_loss(rule: u8, count: u32) {
    Receipt::new(Rule::RefusalLimited, Verdict::Refuse, 0, [rule as u64, count as u64, LIMITED_BY_RECORDER]).write();
}

impl Rule {
    /// Safety refusals. The durable receipt goes into the recorder's safety reserve and is not dropped for an ordinary record's slot.
    /// A drop of any rule is counted and reported. For these, that report is admitted the same way.
    pub const fn is_safety(self) -> bool {
        let mut i = 0;
        while i < SAFETY_RULES.len() {
            if SAFETY_RULES[i] as u8 == self as u8 {
                return true;
            }
            i += 1;
        }
        false
    }

    /// A task can raise one of these per syscall. The durable path is rate-limited per Domain, and what it holds back is [`Rule::RefusalLimited`].
    /// Every other rule's refusals are system events and are never limited.
    pub const fn caller_paced(self) -> bool {
        // Canary `pledge-unpaced-canary`: a pledge refusal after the first of a mask bit stays a ring-only `Deny`.
        if cfg!(feature = "pledge-unpaced-canary") && matches!(self, Rule::Pledge) {
            return false;
        }
        matches!(self, Rule::Pledge | Rule::CapDenial | Rule::DeadlineExpired | Rule::CallAdmission | Rule::WaitCycle | Rule::WaitDepth | Rule::ExecGrant
            | Rule::EffectUnserved | Rule::Speculative | Rule::BudgetGrow | Rule::SafetyLine | Rule::Ring3Dma
            | Rule::LineGrant | Rule::MsiVector | Rule::CamCapture | Rule::SealedRange | Rule::TrimRequest | Rule::HwIntegrity | Rule::AddressReuse | Rule::CopiedChildren)
    }
}

/// Why [`record_mem_kill`] killed a task, as `Rule::MemKill` numbers it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum MemKillReason {
    /// The page allocator was empty when the task broke copy-on-write.
    CowOom = 1,
    /// The Domain's own limit refused the page table an access needs. The machine may have had memory free.
    Quota = 2,
    /// The page allocator was empty at the first touch of a page the task may use.
    DemandOom = 3,
    /// The Domain was the furthest past its base while a program found no frame. The subject is its first task.
    OverPromise = 4,
    /// Nobody was past its base while a program found no frame, and the Domain is the first of the topology's pressure list that ran.
    /// The subject is its first task.
    Listed = 5,
    /// A real-time task found no frame. It ends if its next try finds none.
    RtNoFrame = 6,
}

/// The subject of a [`Rule::HardeningFallback`]: which defence the boot goes on without. One list, so no two share a number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Guard {
    Smep = 1,
    Smap = 2,
    Pan = 3,
    /// The OTA floor's TPM index is not the undeletable one (advisory).
    FloorAdvisory = 4,
    /// The TPM root's binding holds nothing external measured: used all the same.
    RootVacuous = 6,
    /// ... and refused.
    RootVacuousRefused = 7,
    /// TPM commands use password authorization until the entropy pool is seeded.
    NvPassword = 8,
    /// The kernel's page-table pool. Also written as an admit, when its protection holds.
    PageTablePool = 9,
    /// x86_64 interrupt remapping.
    InterruptRemapping = 10,
    /// A floor the PCR binding cannot protect: no index is defined.
    FloorUnmeasured = 11,
    /// The security log's indexes on a PCR set nothing external measured (advisory).
    SeclogAdvisory = 12,
    /// ... its seal refused for it: the seals are forward-only.
    SeclogRefused = 13,
    /// The handle mask came from the clock: the entropy pool was unseeded.
    HandleMaskUnseeded = 14,
    /// The boot record is lost.
    BootRecordLost = 15,
    /// The key set's floors are only in `BOOTMETA`, on the volume.
    KeyFloorOnVolume = 16,
    /// x86_64 PCID, off for the INVLPG erratum.
    PcidErratum = 17,
    /// A grant may name a NIC queue by the order the NICs came up in (Kconfig `NET_NICQ_ETH_NAMES` above the General level).
    NicByOrder = 22,
    /// A trust policy set weaker than the SECURITY posture's default (`kernel/src/boot/weaker.rs`): the posture, then how many.
    BelowLevel = 23,
    /// The build uses a TPM and none answers.
    TpmMissing = 24,
    /// A hardware rollback floor could not be read: the index, then the TPM's code or the driver's.
    FloorUnreadable = 25,
    /// What the boot CPU lacks above the General level: a mask of `azos_arch_api::isa::PROTECTIONS`, then its open core defects.
    CpuGaps = 26,
    /// The start is held for want of a seed: the seed bytes credited so far. Admitted: a person opened safe mode in it.
    SeedMissing = 27,
    /// The TPM does not say how many times the first user's SSH key changed, so none logs in: the times it was asked, then its code or
    /// the driver's. Admitted: a later try was answered.
    SshKeyUncounted = 28,
}

/// Write a [`Rule::HardeningFallback`]. Nothing else writes one: a number that is not a [`Guard`] has no owner.
#[inline(always)]
pub fn record_fallback(guard: Guard, verdict: Verdict, n: [u64; 3]) -> u64 {
    record_receipt(Rule::HardeningFallback, verdict, guard as u32, n)
}

/// Record that memory ran out under `victim` and it was killed. `charge` is the Domain's frames, `step` its pressure level.
/// Canary `mem-kill-unrecorded-canary`: the kill leaves no record.
pub fn record_mem_kill(victim: u32, reason: MemKillReason, charge: u32, step: u8) {
    if cfg!(feature = "mem-kill-unrecorded-canary") {
        return;
    }
    record(Rule::MemKill, Verdict::Refuse, victim, [reason as u64, u64::from(charge), u64::from(step)]);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Verdict {
    Admit = 0,
    Refuse = 1,
    Place = 2,
    Deny = 3,
}

pub const VERDICTS: [&str; 4] = ["admit", "refuse", "place", "deny"];

pub struct RuleInfo {
    pub name: &'static str,
    pub subject: &'static str,
    pub fields: [&'static str; 3],
    pub rejected_if_yes: &'static str,
    pub rejected_if_no: &'static str,
}

pub const RULES: &[RuleInfo] = &[
    RuleInfo {
        // Boot admission: subject cpus, fields placed, rows, and on a refusal the first refused row plus one (`DeadlineRefusal::record_row`, 0 when none). `rt::reserve`: subject tid. Fields runtime_us, period_us, and `reason << 32 | available_us`. The second writer is the name after `|`.
        name: "deadline-admission",
        subject: "cpus|tid",
        fields: ["placed|runtime_us", "rows|period_us", "?row+1|reason<<32+available_us"],
        rejected_if_yes: "refuse the topology: no CPU's density bound is exceeded",
        rejected_if_no: "run the rows (or the task): some row cannot meet its deadline on these CPUs",
    },
    RuleInfo {
        name: "rt-band-cap",
        subject: "cpus",
        fields: ["placed", "cap_pct", "?row+1"],
        rejected_if_yes: "refuse the topology: every CPU's band stays under the cap",
        rejected_if_no: "run the rows: the band's rows on one CPU exceed the cap",
    },
    RuleInfo {
        name: "memory-admission",
        subject: "rows",
        fields: ["need_pages", "free_pages", "reserve_pages"],
        rejected_if_yes: "refuse the topology: need fits in free",
        rejected_if_no: "run the rows and let one fault at run time: need exceeds free",
    },
    RuleInfo {
        name: "wake-placement",
        subject: "tid",
        fields: ["cpu", "last_cpu", "prio"],
        rejected_if_yes: "stay on last_cpu: another CPU ranked better (blocking, then load)",
        rejected_if_no: "-",
    },
    RuleInfo {
        name: "cap-denial",
        subject: "tid",
        // `reason` is `CapError::code`, or a [`numbers::DenialWhy`] from 32 on. `?dropped` prints only when not zero: denials the rate limit dropped since the last record written.
        fields: ["kind", "reason", "?dropped"],
        rejected_if_yes: "-",
        rejected_if_no: "grant: the handle is stale (1), of another kind (2), lacks the rights (3) or names a revoked or expired warrant (6), a quota is spent (7), or the caller is real-time and the endpoint a proxy (32)",
    },
    RuleInfo {
        // `clock` is the clock of a call's deadline, or [`numbers::expired_handle`] when the deadline was a capability's.
        name: "deadline-expired",
        subject: "tid",
        fields: ["deadline_ns", "now_ns", "clock"],
        rejected_if_yes: "-",
        rejected_if_no: "queue the call: the server would work on a request whose caller's deadline is already past",
    },
    RuleInfo {
        name: "split-lock",
        subject: "tid",
        fields: ["rip", "cpu", "-"],
        rejected_if_yes: "-",
        rejected_if_no: "let the task run: its locked access crosses a cache line, a bus lock that stalls every other core (RT jitter)",
    },
    RuleInfo {
        // `warrant` and `parent` are `domain_key << 32 | slot << 16 | generation`. The full record carries them as provenance.
        name: "cap-derive",
        subject: "domain",
        fields: ["-", "-", "expiry_ns"],
        rejected_if_yes: "leave the copy outside the tree: revoking its source could not reach it",
        rejected_if_no: "-",
    },
    RuleInfo {
        // `descendant` is [`numbers::Revoked`].
        name: "cap-revoke",
        subject: "domain",
        fields: ["-", "-", "descendant"],
        rejected_if_yes: "-",
        rejected_if_no: "revoke the one handle: the capabilities derived from it would outlive it",
    },
    RuleInfo {
        // Subject is the row index. `rule` indexes `neverallow::RULES`. `kind` is the grant's `CapKind` (0: a rule about the row, not a grant). `grant` is the grant's index.
        name: "neverallow",
        subject: "row",
        fields: ["rule", "kind", "grant"],
        rejected_if_yes: "-",
        rejected_if_no: "install the topology: a signed row holds an authority a neverallow rule forbids, whatever the file says",
    },
    RuleInfo {
        // Subject is the bus handle. `bus` 0 PCI, 1 device tree, 2 virtio-mmio, 3 platform. `id` is vendor<<16|device, the virtio id, or FNV-1a of the first `compatible`. `why` 1 no row, 2 a row refuses it.
        // Bus 4 is a `[volume.NAME]` row (subject and `id` are its place in the topology, from 1, and 0 the FAT32 boot volume). `why` is [`numbers::VolumeWhy`].
        // Bus 5 is the blank disk an installer asked for: `id` is made of its path and serial number, the same at every boot and not the number an installer asks for it by, and the subject its low half. `why` is [`numbers::InstallWhy`].
        name: "device-admission",
        subject: "device",
        fields: ["bus", "id", "why"],
        rejected_if_yes: "-",
        rejected_if_no: "bind the driver the table names: the signed topology does not admit this device, so it is left alone",
    },
    RuleInfo {
        // Subject is the handler task. `line` is the first overrun line. `masked` is how many are idle and masked now (the others stay masked until ACK). `overruns` is the count since boot.
        name: "irq-budget",
        subject: "tid",
        fields: ["line", "masked", "overruns"],
        rejected_if_yes: "-",
        rejected_if_no: "keep delivering: an interrupt storm would run the handler past its admitted budget and take the time of the tasks admitted beside it",
    },
    RuleInfo {
        // Subject is the row index. `move` is `cause << 24 | reason << 16 | from << 8 | to` (hosts 1 kernel, 2 ring 3; reasons 1 fault, 2 deadline; cause 0 if the move happened). A refusal's `limit_ns` is what the move would have had to fit.
        name: "placement",
        subject: "row",
        fields: ["move", "measured_ns", "limit_ns"],
        rejected_if_yes: "leave the driver on its host: it faulted there (to ring 3), or its measured call cost broke the row's admitted budget (to the kernel)",
        rejected_if_no: "move the driver: the other host's measured cost does not fit the row's admitted budget, the row does not allow the move (not stateless, or flapping), or a safety decision reads the driver",
    },
    RuleInfo {
        // Subject is the rows added. `image_hash_prefix` is the first 8 bytes of the package id, `topology_row_id` the first row added. `signer` is the signer's topology index plus one (0: none). `reason` is 0 for an admit, and for a refusal a step in bits 24 on with its own detail below: 1 to 27 `azos_pkg::Refusal::code`, 32 to 42 the installer's `step`, 48 on `update::Refusal::code`. An update admitted has no signer and `epoch << 8 | slot + 1`; a launch grant has bit 32 set (`azos_ota::pkg_apply::LAUNCH_GRANT`).
        name: "package-install",
        subject: "rows",
        fields: ["images", "signer", "reason"],
        rejected_if_yes: "run the package's programs as they are: unsigned or under any author's name, with whatever authority their own manifest asks for, instead of inside the ceiling the device gives that signer",
        rejected_if_no: "add the package's rows: it is unsigned, signed by a key the device does not admit, asks for more than its signer's ceiling, or the merged topology breaks a rule",
    },
    RuleInfo {
        // Subject is the waiter's task slot. `kind` is the `EdgeKind`. `owner` is the slot that closes the cycle. `links` is how many owner links the walk followed, 0 when the task was queued already.
        name: "wait-cycle",
        subject: "task",
        fields: ["kind", "owner", "links"],
        rejected_if_yes: "-",
        rejected_if_no: "let the task sleep: the owners it would wait behind end at the task itself, so nobody could ever release the object",
    },
    RuleInfo {
        // `effect` kind 1 a motor, class 1 reversible. `needed_ns` is placement latency plus the device row's `commit_ns`.
        name: "effect-deadline",
        subject: "tid",
        fields: ["effect", "deadline_ns", "needed_ns"],
        rejected_if_yes: "-",
        rejected_if_no: "release the effect: the device cannot commit it within its deadline, so it would act on the world after the moment it was meant for",
    },
    RuleInfo {
        // Subject is `kind << 16 | subject` (kind 1 a motor, its wheel). `from` and `to` are 1 commanded, 2 safe. `cause` is `tid << 8 | code`. Code 1 is a missed commit deadline (admit: driven safe, refuse: no such op or the driver refused). Code 2 is an effect refused because the device is held safe.
        name: "safe-state",
        subject: "device",
        fields: ["from", "to", "cause"],
        rejected_if_yes: "leave the device commanded: its commit deadline passed and the kernel drove it to its safe state",
        rejected_if_no: "assume the device is safe: the kernel could not drive it there, or it holds the device out of motion until a stop lands",
    },
    RuleInfo {
        // `action` is the row's `compensate` op (0 none). `status` 0 ran, 1 no inverse, 2 the kernel driver refused it.
        name: "compensation",
        subject: "tid",
        fields: ["effect", "action", "status"],
        rejected_if_yes: "leave the effect standing: a registered inverse can undo it",
        rejected_if_no: "do nothing: no inverse is registered, or running it would be worse than the effect",
    },
    RuleInfo {
        // `caveat` is the packed word (device, receipt kind, cause). `why` names the device and the receipt that was missing, old, or contradicted, with the newest receipt's age and the limit.
        name: "receipt-caveat",
        subject: "domain",
        fields: ["caveat", "age_ms", "limit_ms"],
        rejected_if_yes: "-",
        rejected_if_no: "honour the receipt as written: its caveat limits the operation more than the rights alone",
    },
    RuleInfo {
        name: "declassify",
        subject: "domain",
        fields: ["from_label", "to_label", "grant"],
        rejected_if_yes: "keep the label: nothing authorized lowering it",
        rejected_if_no: "refuse the move: no grant authorizes lowering the label",
    },
    RuleInfo {
        name: "shadow-refusal",
        subject: "tid",
        fields: ["rule", "verdict", "would_be"],
        rejected_if_yes: "-",
        rejected_if_no: "enforce at once: the rule is audited first so a wrong rule cannot stop the system",
    },
    RuleInfo {
        name: "subtree-policy",
        subject: "node",
        fields: ["policy", "depth", "action"],
        rejected_if_yes: "let the subtree decide for itself: no ancestor's policy applies",
        rejected_if_no: "apply the ancestor's policy: it bounds every domain below it",
    },
    RuleInfo {
        name: "remote-revoke",
        subject: "node",
        fields: ["domain", "cap", "epoch"],
        rejected_if_yes: "keep the capability: the remote node holds it until its lease ends",
        rejected_if_no: "-",
    },
    RuleInfo {
        name: "compress",
        subject: "pages",
        fields: ["pages", "bytes_in", "bytes_out"],
        rejected_if_yes: "write the pages out or drop them: compressed they cost less than the alternative",
        rejected_if_no: "keep the pages as they are: compression did not pay",
    },
    RuleInfo {
        name: "swap-out",
        subject: "pages",
        fields: ["pages", "reason", "free_pages"],
        rejected_if_yes: "keep the pages resident: free memory was below the reserve",
        rejected_if_no: "refuse the swap: the task is pinned or the store has no room",
    },
    RuleInfo {
        name: "kmem-charge",
        subject: "domain",
        fields: ["bytes", "used", "limit"],
        rejected_if_yes: "leave the allocation uncharged: one domain could take the kernel's memory from the rest",
        rejected_if_no: "fail the allocation: the charge would take the domain past its quota",
    },
    RuleInfo {
        name: "clock-step",
        subject: "clock",
        fields: ["clock", "delta_ns", "limit_ns"],
        rejected_if_yes: "slew the clock: a step is a jump of time every deadline would see",
        rejected_if_no: "refuse the step: it is larger than the limit the topology gives that clock",
    },
    RuleInfo {
        name: "packet-refused",
        subject: "iface",
        fields: ["proto", "reason", "len"],
        rejected_if_yes: "-",
        rejected_if_no: "deliver the packet: it breaks a rule the stack enforces for its interface",
    },
    RuleInfo {
        // `kind` is `azos_hv::backend::Backend`, `target` the guest-physical address (0 when attaching), `reason` the envelope that refused (`azos_topology::Envelope`).
        name: "guest-egress",
        subject: "guest",
        fields: ["kind", "target", "reason"],
        rejected_if_yes: "-",
        rejected_if_no: "let the guest through: its grant does not name this target",
    },
    RuleInfo {
        name: "livepatch",
        subject: "patch",
        fields: ["patch", "symbol", "reason"],
        rejected_if_yes: "leave the code as booted: the signed patch fixes a fault without a reboot",
        rejected_if_no: "apply the patch: it is unsigned, for another build, or touches code that is running",
    },
    RuleInfo {
        name: "cpu-hotplug",
        subject: "cpu",
        fields: ["op", "load", "reason"],
        rejected_if_yes: "keep the CPU as it is: the load or the power budget asked for the change",
        rejected_if_no: "refuse the change: a reservation is pinned to the CPU",
    },
    RuleInfo {
        name: "suspend",
        subject: "domain",
        fields: ["state", "blockers", "reason"],
        rejected_if_yes: "keep running: nothing asked for the suspend",
        rejected_if_no: "refuse the suspend: it is disabled or unsupported, a task holds a wake lock, another CPU is online, or the caller has no wake source",
    },
    RuleInfo {
        name: "battery-degrade",
        subject: "mode",
        fields: ["level_pct", "from_mode", "to_mode"],
        rejected_if_yes: "stay in the current mode: the charge covers the mode's draw",
        rejected_if_no: "-",
    },
    RuleInfo {
        name: "provenance-meet",
        subject: "tid",
        fields: ["inputs", "label", "result"],
        rejected_if_yes: "-",
        rejected_if_no: "keep the output's own label: the inputs' labels bound what it may be trusted for",
    },
    RuleInfo {
        // `effect` is `kind << 8 | class` (kind 1 a motor, class 1 reversible). `reason` 1 queue at its effect limit, 4 the deadline-watch table is full, 7 every recorder queue's writer stayed taken, 8 the record could not be made durable, 9 the task has ended. `ring_len` for reason 1 is the refusing queue in bits 32.. and its records in bits 0..31. For reason 4 it is the records the recorder holds, for reason 9 1 for a task that is gone and 2 for one whose slot was given to another while it was looked at. A task's number is given again: the subject of reason 9 names the task that ended.
        name: "effect-record",
        subject: "tid",
        fields: ["effect", "reason", "ring_len"],
        rejected_if_yes: "-",
        rejected_if_no: "issue the effect: its record would not be committed first, so a fault or a power cut could leave an effect nobody can account for, or its task has ended and has no envelope",
    },
    RuleInfo {
        // Subject is the PCR. `stage` 1 kernel image, 2 signed configuration, 3 topology. `digest` is the first eight bytes of the SHA-256, big endian. On an admit, `how` is the stage's detail (kernel: 0 build-id, 1 the text as it stands; topology: 0 the signed file, 1 the built-in). On a refuse it is the driver's error code.
        name: "measured-boot",
        subject: "pcr",
        fields: ["stage", "digest", "how"],
        rejected_if_yes: "boot the stage unmeasured: a verifier quoting the PCR could not tell which kernel, configuration or topology ran",
        rejected_if_no: "halt the boot: a TPM that fails would make the board unbootable; the stage stays out of the PCR, so a quote no longer matches the expected value",
    },
    RuleInfo {
        // Once per absent guard, after the decision sink is installed. The subject is a [`Guard`]. `isa` 0 riscv64, 1 aarch64, 2 x86_64.
        name: "hardening-fallback",
        subject: "guard",
        fields: ["isa", "-", "-"],
        rejected_if_yes: "n/a: a guard the CPU lacks is refused; the page-table pool (subject 9) also writes an admit when its protection holds",
        rejected_if_no: "refuse the boot (Kconfig `require`): a `probe` kernel is meant to run on CPUs without the guard, such as an Armv8.0 Cortex-A53 without PAN, with kernel accesses to user memory unchecked by hardware",
    },
    RuleInfo {
        // Subject is the caller. A ring entry names the ring's owner, never the SQ poller. `mask` is the Domain's pledge mask. `action` is `what | where << 8`: what 0 refused, 1 killed, 2 narrowed (admit). Where 0 is the trap prologue, 1 an `io_ring` entry. `nr` is the syscall or ring op.
        name: "pledge",
        subject: "tid",
        fields: ["mask", "action", "nr"],
        rejected_if_yes: "run the call: the mask still holds its class",
        rejected_if_no: "refuse the call at the door: the Domain gave the class up, whichever door (trap or ring) it came through",
    },
    RuleInfo {
        // `accel` is a [`numbers::Accel`], which says whether the subject is a Domain or a client's badge. `free` is bits 0 to 31, a [`numbers::AccelWhy`] above.
        name: "accel-admission",
        subject: "domain|badge",
        fields: ["accel", "need_kib", "free_kib"],
        rejected_if_yes: "run the job: it fits the accelerator's budget next to the jobs it already holds",
        rejected_if_no: "refuse the job: one tenant's job could starve the accelerator's other tenants or its real-time work",
    },
    RuleInfo {
        // Subject is the stream id. `reason` 0 admitted, 1 the slot overlaps another window, 2 latency is above the bound, 3 the port's reserved share is used up.
        name: "tsn-admission",
        subject: "stream",
        fields: ["period_ns", "frame_bytes", "reason"],
        rejected_if_yes: "open the stream: its window fits the port's gate schedule and its latency bound holds",
        rejected_if_no: "refuse the stream: an admitted stream's guaranteed latency would break",
    },
    RuleInfo {
        // `op` 1 a tuning key, 2 a key that arms or disarms a guard, 3 a key that opens a way in or changes what boots. `key` is the first eight bytes, little endian. `level` 1 cautious, 2 slow, 3 contained.
        name: "envelope-config",
        subject: "tid",
        fields: ["op", "key", "level"],
        rejected_if_yes: "write the key: the Domain's config row allows a key that can do this much",
        rejected_if_no: "keep the value: the Domain's config row (or the provenance of its data) does not allow a key that can do this much",
    },
    RuleInfo {
        // Subject is the task (`ota_apply`). `step` 1 stage the set in the inactive slot, 2 switch the boot record, 3 roll it back to the last good slot (`azos_common::envelope::OtaOp`). `slot` is 255 when the caller does not know it. `level` 1 cautious, 2 slow, 3 contained.
        name: "envelope-ota",
        subject: "tid",
        fields: ["step", "slot", "level"],
        rejected_if_yes: "take the step: the Domain's ota row allows an update to get this far",
        rejected_if_no: "leave the running system as it is: the Domain's ota row (or the provenance of its data) does not allow an update to get this far",
    },
    RuleInfo {
        // Subject is the task (`net_egress`). `dest` is IPv4 as a 32-bit word, or the last four bytes of IPv6. `class` 1 local link, 2 private, 3 anywhere. `level` 1 cautious, 2 slow, 3 contained. An admit (Kconfig SEC_LOG) has level 0. `level` `u64::MAX` is the one admission when a Domain-owned socket first sends with no egress gate: nothing was asked, subject is the owner, first two numbers 0.
        name: "envelope-egress",
        subject: "tid",
        fields: ["dest", "class", "level"],
        rejected_if_yes: "send the packet: the Domain's egress row reaches the destination's class",
        rejected_if_no: "keep the packet here: the Domain's egress row (or the provenance of its data) does not reach that far",
    },
    RuleInfo {
        // Subject is the task (`storage_delete`). `op` 1 cut a file below its size, 2 rename over, 3 unlink, 4 drop a snapshot. `volume` is the VFS mount index (azvol asked directly: the first eight bytes of its uuid). `level` 1 cautious, 2 slow, 3 contained.
        name: "envelope-delete",
        subject: "tid",
        fields: ["op", "volume", "level"],
        rejected_if_yes: "delete: the Domain's delete row allows an op that destroys this much",
        rejected_if_no: "keep the data: the Domain's delete row (or the provenance of its data) does not allow an op that destroys this much",
    },
    RuleInfo {
        // Subject is the task (`rt_time`, `rt::reserve`). `asked_ppm` is the density with what the Domain has booked already, in parts per million of a hart, `ceiling_ppm` the most the Domain's `rt_time` row lets it book. `level` 1 cautious, 2 slow, 3 contained.
        name: "envelope-rt-time",
        subject: "tid",
        fields: ["asked_ppm", "ceiling_ppm", "level"],
        rejected_if_yes: "admit the reservation: it fits the Domain's rt_time row and the hart's room",
        rejected_if_no: "refuse the reservation: it asks for more of a hart than the Domain's rt_time row (or the provenance of its data) allows",
    },
    RuleInfo {
        // Subject is the Domain. `op` 1 freeze, 2 thaw. `tasks` is how many it holds. `reason` 0 done, 1 a task holds a real-time reservation, 2 a task is inside an effect released but not committed, 3 the caller has no authority.
        name: "freeze",
        subject: "domain",
        fields: ["op", "tasks", "reason"],
        rejected_if_yes: "leave the Domain running: nothing asked for the freeze",
        rejected_if_no: "refuse the freeze: stopping the tasks would break a reservation or leave an effect half done",
    },
    RuleInfo {
        // Subject is the acting task. `target` is the task acted on. `op` 1 stop, 2 resume, 3 get registers, 4 set registers, 5 read memory, 6 kill. `reason` 0 allowed, 1 another Domain, 2 no right, 3 a service another task depends on.
        name: "thread-control",
        subject: "tid",
        fields: ["target", "op", "reason"],
        rejected_if_yes: "let the task act: it holds the right over the target",
        rejected_if_no: "refuse the action: a task may act only on tasks its capability reaches",
    },
    RuleInfo {
        // Subject is the session (0 before one exists; for a session, its user root). `method` 1 password, 2 key, 3 token, 4 local console, 5 the companion link (pre-shared link key, checked at boot: a keyless boot is refused, subject 0), 6 an SSH key exchange the server refused, 7 an SSH request refused after login (both reason 3; the topology row is the user's `[login.NAME]` row when one is named), 8 the first user's SSH key set on the console, 9 the same removed (reason 1 no fresh passphrase, 3 no such user or not a key). `attempt` is how many failed in a row. `reason` 0 admitted, 1 wrong secret, 2 locked out, 3 the method is not allowed on this transport, 4 no root to verify with, 5 no signed topology (no table of accounts). No secret is ever a number here.
        name: "login",
        subject: "session",
        fields: ["method", "attempt", "reason"],
        rejected_if_yes: "open the session: the secret held and the account was not locked",
        rejected_if_no: "refuse the session: an unproven caller would hold the account's authority",
    },
    RuleInfo {
        // Subject is the task. `key` is the handle id. `op` 1 sign, 2 decrypt, 3 derive, 4 wrap, 5 export. `reason` 0 allowed, 1 the key does not allow the operation, 2 not the owner, 3 the use count or the rate is used up, 4 expired.
        name: "key-use",
        subject: "tid",
        fields: ["key", "op", "reason"],
        rejected_if_yes: "use the key: the key allows the operation to this caller",
        rejected_if_no: "refuse the use: a key outside its policy would sign or open for a caller it was never meant for",
    },
    RuleInfo {
        // Subject is the Domain whose use set the level (0 for the whole machine). `level` 0 normal, 1 warning (reclaim is due), 2 critical. `free_pages` is what is free (for a Domain, what is left of its frame limit). `action` 0 none, 1 notify the Domain's Port, 2 reclaim cache, 3 compress, 4 swap, 5 kill the largest low-priority task.
        name: "mem-pressure",
        subject: "domain",
        fields: ["level", "free_pages", "action"],
        rejected_if_yes: "stay at the lower level: the free pages are above the level's mark",
        rejected_if_no: "-",
    },
    RuleInfo {
        // Subject is the Domain. `what` 1 page cache, 2 anonymous pages, 3 key material, 4 log buffers, 5 the verified-image cache of the removable volume (subject 0; `bytes` is then the entries dropped). `bytes` is how much. `reason` 0 purged, 1 a dirty page is still being written back, 2 no authority, 3 the medium behind the volume changed.
        name: "purge",
        subject: "domain",
        fields: ["what", "bytes", "reason"],
        rejected_if_yes: "keep the data: nothing asked for the purge",
        rejected_if_no: "refuse the purge: dirty data still being written back would be lost",
    },
    RuleInfo {
        // Subject is the device or partition (topology row id). `how` 1 overwrite, 2 key erase, 3 device secure-erase. `bytes` is how much. `status` 0 done, 1 no right, 2 the medium holds the running system, 3 failed on the device.
        name: "wipe",
        subject: "device",
        fields: ["how", "bytes", "status"],
        rejected_if_yes: "keep the data: nothing asked for the wipe",
        rejected_if_no: "refuse the wipe: it would destroy the running system's medium, or the caller had no right to",
    },
    RuleInfo {
        // Subject is the task. `need_mj` is the energy the activity needs, `left_mj` the battery above the safety floor, `reserve_mj` what the rest of the mission needs.
        name: "mission-energy",
        subject: "tid",
        fields: ["need_mj", "left_mj", "reserve_mj"],
        rejected_if_yes: "run the activity: the energy left covers it and the reserve for the rest of the mission",
        rejected_if_no: "refuse the activity: it would leave too little to finish the mission or to return safely",
    },
    RuleInfo {
        // Subject is the task. `kind` 1 sync, 2 index, 3 update, 4 upload. `wait_ms` is how long it was deferred. `reason` 0 deferred, 1 its deadline is nearer than the wait, 2 the system must not idle (a real-time reservation is active).
        name: "deferred-activity",
        subject: "tid",
        fields: ["kind", "wait_ms", "reason"],
        rejected_if_yes: "run it now: the energy and the load allow it",
        rejected_if_no: "run it now anyway: waiting would miss its deadline",
    },
    RuleInfo {
        // Subject is the Domain switched to, once per mechanism set (`azos_sched::timeprot`). `mechanism` is the `azos_arch_api::qos::mech` bits that ran; Deny with 0 when none could.
        name: "time-protection",
        subject: "domain",
        fields: ["from", "to", "mechanism"],
        rejected_if_yes: "switch without it: the two Domains share no timing-visible state the row cares about",
        rejected_if_no: "switch without the flush: the CPU has no way to do it; a timing channel between the two Domains stays open",
    },
    RuleInfo {
        // Subject is the task. `scope` 1 boot chain, 2 configuration, 3 one Domain's image. `nonce` is the first eight bytes of the verifier's nonce. `reason` 0 quoted, 1 no TPM, 2 the PCR does not match, 3 the caller may not attest.
        name: "attest",
        subject: "tid",
        fields: ["scope", "nonce", "reason"],
        rejected_if_yes: "give the quote: the measured state is the expected one",
        rejected_if_no: "give no quote: a quote of a state that does not match, or to a caller without the right, would vouch for a machine it should not",
    },
    RuleInfo {
        // Subject is a [`numbers::BootStage`]. `version` is the stage's version, `floor` the rollback floor. `reason` 0 verified, 1 bad signature, 2 version below the floor, 3 digest differs from the one the previous stage signed. Stage 6: `version` is the revision after, `floor` the one before. `reason` bits 0..8 are 0 applied, 1 bad signature, 4 no patch for the CPU, 5 written and not taken, 6 malformed container, 7 a hypervisor owns the microcode, 8 up to date, 9 a secondary unlike the boot CPU. The logical CPU is above those bits. Stage `SystemImage`: the file's digest prefix, the sealed one, and 1 not built, 2 missing, 3 another digest, 4 a bad layout, 5 a bad relocation, 6 no random place and Kconfig `SYSIMAGE_PLACE_REQUIRE`. Stage `PageTables`: 1 W^X, 2 NX, 3 the read-only alias, 4 the data alias; the first bad page and how many. Stage `BootPartition`: `version` and `floor` are the halves of the partition's GPT GUID as on the medium, `reason` 0 the loader named it, 1 the loader named none, 2 it named something that is no GUID (1 and 2: the first disk was searched), 3 no disk has it, 4 two disks have it, 5 one has it and a controller could not be asked, 6 the command line names another partition than the firmware's, whose GUID this is (the first disk was searched).
        name: "boot-chain",
        subject: "stage",
        fields: ["version", "floor", "reason"],
        rejected_if_yes: "run the stage: its signature, version and digest hold",
        rejected_if_no: "do not run the stage: the chain is broken, and everything after it would run on trust nobody checked",
    },
    RuleInfo {
        // Subject is the CPU that took the report (or the device). `kind` 1 corrected memory, 2 uncorrected, 3 cache, 4 bus or link, 5 device. `addr` is the page of the user address that reported it, or 0; never a physical address. `action` 1 logged, 2 page retired, 3 task killed, 4 device reset, 5 system stopped.
        name: "ras",
        subject: "cpu",
        fields: ["kind", "addr", "action"],
        rejected_if_yes: "carry on: a corrected error below the threshold",
        rejected_if_no: "-",
    },
    RuleInfo {
        // Subject is the bus (topology row id). `node` is the node address, `id` the frame or object id. `reason` 0 admitted, 1 the node is not one the row names, 2 the id is outside the node's allowed set, 3 the rate is above the node's bound, 4 the frame is malformed.
        name: "fieldbus",
        subject: "bus",
        fields: ["node", "id", "reason"],
        rejected_if_yes: "pass the frame: the node and the id are in the row",
        rejected_if_no: "drop the frame: a node or id the row does not name could command or spoof a device",
    },
    RuleInfo {
        // Subject is the requester: the task whose microphone effect decided the open, which is the caller unless it served another task (reason 4: the caller is named, there is no requester). `device` is the capture device's id, `rate_hz` the sample rate. `reason` 0 admitted (written once the stream is open), 1 no grant, 2 the live-microphone indicator is not available, 3 another task holds the device exclusively, 4 a warrant the caller is not serving, 5 the gate admitted and a later check or the device refused (a refusal), 6 the stream closed (an admit verdict that pairs with reason 0).
        name: "audio-capture",
        subject: "tid",
        fields: ["device", "rate_hz", "reason"],
        rejected_if_yes: "open the stream: the task holds the grant and the microphone indicator is lit",
        rejected_if_no: "refuse the stream: audio must not be captured without the grant and without the person being told",
    },
    RuleInfo {
        // Subject is the task. `from` held the focus, `to` gets it. `reason` 0 moved, 1 no grant, 2 a trusted surface (the lock or the safety screen) holds it.
        name: "focus",
        subject: "tid",
        fields: ["from", "to", "reason"],
        rejected_if_yes: "move the focus: the task holds the grant and no trusted surface has it",
        rejected_if_no: "keep the focus: a task that grabs the input could read what is typed for another",
    },
    RuleInfo {
        // Subject is the port. `vid_pid` is `vendor << 16 | product`. `class` is the device's class code; bit 32 is set when an administrator answered over SSH. `reason` is [`numbers::UsbWhy`].
        name: "usb-authorize",
        subject: "port",
        fields: ["vid_pid", "class", "reason"],
        rejected_if_yes: "bind the driver: a row admits the device's class on this port",
        rejected_if_no: "leave the device unbound: a device no row admits could present itself as a keyboard or a network card",
    },
    RuleInfo {
        // Subject is the block device (topology row id). `sector` is the first sector, `waited_ms` how long. `action` 1 retried, 2 reset the device (back in service), 3 failed the request, 4 took the device offline, 5 latched it dead with its resets spent, 6 the reset did not bring it back. 2, 5 and 6 are the driver's (`azos_drv_api::recovery`), 3 and 4 the request layer's. A latch is then also 4 when a request finds the device dead.
        name: "block-timeout",
        subject: "device",
        fields: ["sector", "waited_ms", "action"],
        rejected_if_yes: "retry: the device answered inside the retry budget",
        rejected_if_no: "-",
    },
    RuleInfo {
        // Subject is the task. `clock` is the clock's id, `new_ns` the value it was set to. `reason` 0 set, 1 no right, 2 the new value is before the last one a log record carries, 3 the clock is disciplined by a source.
        name: "clock-set",
        subject: "tid",
        fields: ["clock", "new_ns", "reason"],
        rejected_if_yes: "set the clock: the caller holds the right and the value does not go back before a record",
        rejected_if_no: "keep the clock: a clock set back would reorder records, and a clock a source disciplines would fight it",
    },
    RuleInfo {
        // No subject (0). `cause` 1 no durable recorder, 2 the active recorder refused the write. `floor` is the release-nonce floor, `nonce` the one offered. Only a proof whose signature and freshness already held is recorded, so a forger cannot fill the ring. Cause 7 (an Admit) is a release past a held source no longer evaluated that the warrant named: `floor` is then the source's action code and `nonce` the arming.
        name: "estop-release",
        subject: "-",
        fields: ["cause", "floor", "nonce"],
        rejected_if_yes: "-",
        rejected_if_no: "release the latch without a durable floor: a captured proof would verify again after a reset, and the operator could not tell",
    },
    RuleInfo {
        // `place` a trip that fired (the clock is capped by OPP steps). `refuse` what the heat asked and the machine could not do or declines to do (a floor holds a clock up, the level rose, a sensor was lost, the shutdown was requested). `admit` the relaxation (trip cleared, cooled, level lowered, sensor back). `event` is `azos_energy::thermal::Event`'s number, `arg` its trip, domain or level, `temp_mdeg` the reading in milli-degrees Celsius (0 for an event with no reading).
        name: "thermal",
        subject: "zone",
        fields: ["event", "arg", "temp_mdeg"],
        rejected_if_yes: "leave the clock where the governor put it: the zone is above a trip and the machine would run hot unannounced",
        rejected_if_no: "cool by the clock alone: a floor holds it up, or the clock will not move, so the machine slows down or shuts down instead",
    },
    RuleInfo {
        // Subject 1 the topology counter floor, 2 the CONFIG.SIG counter floor. `from` and `to` are the floor before and the one written. `flush` 1 is the device's `Unsupported`, 2 the floor could not be read (the reserved tail is not ours: `from` and `to` are 0 and the floor is 0 for the boot). Only `refuse` is recorded. The floor stays the old one for this boot.
        name: "durability",
        subject: "record",
        fields: ["from", "to", "flush"],
        rejected_if_yes: "-",
        rejected_if_no: "claim the floor raised: the device cannot confirm the write survives a power cut, so an older signed file could come back unannounced",
    },
    RuleInfo {
        // Subject is the NIC (topology row id). `pending` is the frames the transmit ring held, `waited_ms` how long with no progress. `action` 2 reset (back in service), 5 latched dead, 6 the reset did not bring it back (`azos_drv_api::recovery::Action`). There is no request layer above a NIC: the driver's latch is the only record.
        name: "net-timeout",
        subject: "device",
        fields: ["pending", "waited_ms", "action"],
        rejected_if_yes: "keep the device: frames sat in its ring and it took none of them",
        rejected_if_no: "reset again: the device wedged once more after a clean reset, and a NIC that keeps half-working is worse than one that is plainly gone",
    },
    RuleInfo {
        // Subject is the controller (topology row id). `cause_trb`'s second byte is `azos_usb::xhci::Fault`: 1 a command timed out, 2 USBSTS.HSE, 3 USBSTS.HCE, 4 a command that releases an endpoint was refused. On 1 and 4 the first byte is the unanswered command (xHCI 1.2 table 6-91: 9 Enable Slot, 11 Address Device, 12 Configure Endpoint, ...). `waited_ms` is 0 when the controller reported the error. `action` 2 reset (devices enumerated again), 5 latched dead, 6 the reset did not bring it back (`azos_drv_api::recovery::Action`).
        name: "usb-host-fault",
        subject: "device",
        fields: ["cause_trb", "waited_ms", "action"],
        rejected_if_yes: "keep the controller: it stopped answering or reported an error, and every device behind it is unreachable until it is reset",
        rejected_if_no: "reset again: the controller faulted once more after a clean reset, and a host that keeps half-working loses its devices at random",
    },
    RuleInfo {
        // Only refusals are written. `alt` is an absolute deadline in ns when `kind` is 1, a budget in us when 2. `kind<<32+server` also names the serving task.
        name: "call-admission",
        subject: "tid",
        fields: ["deadline_ns", "alt", "kind<<32+server"],
        rejected_if_yes: "refuse the call: the server's reservation or the budget the caller lends finishes it by its deadline",
        rejected_if_no: "queue the call and let the server miss the deadline: its scheduling context cannot finish it in the time left",
    },
    RuleInfo {
        // Subject is the performance domain. `choice` is the governor's OPP, `target` what the apply step asked (255: no apply step answered), `outcome` `azos_energy::opp::GovApply::code` (6: overdue). Refuse: the actuator refused. Deny: overdue, written from the tick. Admit: reached again.
        name: "opp-apply",
        subject: "domain",
        fields: ["choice", "target", "outcome"],
        rejected_if_yes: "keep counting the choice as lost: the clock is at it again",
        rejected_if_no: "count the choice as applied: the clock did not move, so the governor's decision would be a number nobody acted on",
    },
    RuleInfo {
        // Subject is the task that holds or asked for the assertion. `reason` is `azos_devif::power_assert::REASON_*`, `ttl_ms` the timeout asked, `id` the assertion (0 for a refusal). Refuse: reason, timeout, quota, or full. Deny: the kernel released it at the timeout. A grant is not recorded (`PowerAssert::stats` keeps it).
        name: "power-assertion",
        subject: "task",
        fields: ["reason", "ttl_ms", "id"],
        rejected_if_yes: "refuse the assertion: the machine could suspend in the middle of the holder's work",
        rejected_if_no: "grant it, or keep it past its timeout: one task could keep the machine awake for ever",
    },
    RuleInfo {
        // Subject is the task. `ifindex` 1 is eth0. `why` is `azos_net::nic_queue::Refusal::code`: 1 the primary interface, 2 the route to the link peer leaves by it. `deny` with 3 (`WHY_AUTHORITY_GONE`): the holder's capability was revoked or moved.
        name: "nic-queue",
        subject: "tid",
        fields: ["ifindex", "queue", "why"],
        rejected_if_yes: "-",
        rejected_if_no: "hand the queue over: the stack, or the e-stop and the link with it, would go deaf on that interface while the program holds it",
    },
    RuleInfo {
        // Subject is the clock after the decision (0 TSC, 1 HPET, 2 ACPI PM timer: `azos_arch::timer::Clocksource`). `reason` 1 not invariant at boot, 2 ran fast, 3 ran slow, 4 not invariant and stays because nothing else can be read. `drift_ppm` is what the watchdog measured (0 at boot), `limit_ppm` its bound. `refuse` for 1-3, `admit` for 4.
        name: "clocksource",
        subject: "clock",
        fields: ["reason", "drift_ppm", "limit_ppm"],
        rejected_if_yes: "refuse the TSC: it is the only counter the board has, so the clock keeps it and says it is not invariant",
        rejected_if_no: "keep the TSC as the clock: its rate is not constant (not invariant) or it left the reference by more than the bound, so every timeout would drift with it",
    },
    RuleInfo {
        // Subject is the task the row seeds. `first` and `last` are the range, `kernel_port` the first port of it a kernel driver bound.
        name: "ioport-reserved",
        subject: "tid",
        fields: ["first", "last", "kernel_port"],
        rejected_if_yes: "-",
        rejected_if_no: "grant the ports as the signed row asks: a ring-3 access would race the kernel's driver of that port (its console, clock, PCI configuration or timer)",
    },
    RuleInfo {
        // The subject is the sensor type: 0 ultrasonic, 1 time of flight.
        name: "rangefinder",
        subject: "kind",
        fields: ["asked", "max", "-"],
        rejected_if_yes: "-",
        rejected_if_no: "serve the simulated distances: obstacle avoidance would trust a clear path no sensor measured",
    },
    RuleInfo {
        // Subject is the hung task's tid, or the stuck CPU's id. Admit: reported and left. Refuse: the action ran. Field 1 is `kind << 32 | culprit tid` (0 a call waiting, 1 a wait on an owner, 2 a CPU). Field 2 is `action << 32 | detail` (0 none, 1 restart, 2 safe stop). Detail is the call handle, the edge kind, or the CPU's progress word, low 32 bits.
        name: "hang",
        subject: "tid|cpu",
        fields: ["waited_ms", "kind<<32|culprit", "action<<32|detail"],
        rejected_if_yes: "act on it: the wait may still end by itself",
        rejected_if_no: "keep waiting: the wait has no bound and nothing else will end it",
    },
    RuleInfo {
        // Refuse with `bytes_written` > 0 is a core cut to its budget. With 0, no core, and the third number is why: 1 the budget does not hold the headers, 2 the kernel heap refused the buffer, 3 the staging ring was full. Otherwise the third number is the bytes of the task's writable memory left out.
        name: "core-dump",
        subject: "tid",
        fields: ["bytes_written", "limit_bytes", "dropped_bytes|why"],
        rejected_if_yes: "-",
        rejected_if_no: "write the whole core: the task's writable memory does not fit CRASHDUMP_CORE_KB, or the kernel could not stage it",
    },
    RuleInfo {
        // Subject is the Domain key (the task id where the site cannot name the Domain). `started` is 1 when the run's first record was held back and counted in `held`, 0 for the rest. `u64::MAX` is refusals the durable recorder could not take: subject 0, `rule` the rule, `held` the count. `u64::MAX - 1` is a per-window capability-denial bound: `rule` cap-denial, `held` the count, subject the denial kind code of the class.
        name: "refusal-limited",
        subject: "domain",
        fields: ["rule", "held", "started"],
        rejected_if_yes: "-",
        rejected_if_no: "write every record of the rule: one Domain's loop would fill the medium and push other Domains' receipts out",
    },
    RuleInfo {
        // Place: the CPUs differ and SCHED_ASYM_CPUS is off; no class is checked.
        name: "asym-cpus",
        subject: "cpus",
        fields: ["classes", "asym_cpus", "0"],
        rejected_if_yes: "-",
        rejected_if_no: "treat the CPUs as unequal: build with SCHED_ASYM_CPUS, so a row's budget is admitted on the core class it declares, and a run-time budget binds to one class and is recorded with it",
    },
    RuleInfo {
        // Place: `azos_sched::rt::reserve`, on CPUs that differ.
        name: "rt-core-class",
        subject: "tid",
        fields: ["core_class", "cpu", "capacity"],
        rejected_if_yes: "-",
        rejected_if_no: "refuse: the task named no class and may have been moved before it asked",
    },
    RuleInfo {
        // Refuse: `boot::smp`, the CPU stays offline. `fact` is [`numbers::CpuFact`].
        name: "cpu-refused",
        subject: "cpu",
        fields: ["fact", "boot_value", "this_cpu_value"],
        rejected_if_yes: "bring the CPU up: code the boot CPU's facts selected would fault or corrupt state on it",
        rejected_if_no: "-",
    },
    RuleInfo {
        name: "cap-slot-restart",
        subject: "domain",
        fields: ["slot", "restarts", "-"],
        rejected_if_yes: "retire the slot for the domain's life: a long-running task would run out of slots",
        rejected_if_no: "-",
    },
    RuleInfo {
        // `parked` slots return with the sweep their park owed.
        name: "cap-table-full",
        subject: "domain",
        fields: ["live", "parked", "refusals"],
        rejected_if_yes: "-",
        rejected_if_no: "grant a slot: every one is live, or waits for the sweep that restarts it",
    },
    RuleInfo {
        name: "rcu-callback-cpu",
        subject: "cpus",
        fields: ["nocbs_mask", "callback_cpu", "-"],
        rejected_if_yes: "refuse a boot with no CPU outside the real-time set, or run callbacks on the last real-time CPU only while it is idle",
        rejected_if_no: "-",
    },
    RuleInfo {
        // `basis` is [`numbers::ExecBasis`], which says what `digest_prefix` is, and `site` [`numbers::exec_site`].
        name: "exec-grant",
        subject: "tid",
        fields: ["digest_prefix", "basis", "site"],
        rejected_if_yes: "judge the path the caller named: the grant is on the image the bytes are, or on the package that carries them",
        rejected_if_no: "start the image: the caller holds no launch grant on it, on its package, or the bytes are bound to no row",
    },
    RuleInfo {
        // effect: the kind in the high byte, the class in the low one.
        name: "effect-unserved",
        subject: "tid",
        fields: ["effect", "device", "-"],
        rejected_if_yes: "-",
        rejected_if_no: "hand the effect to a stand-in for the missing device: it would answer as a device fault and leave no record",
    },
    RuleInfo {
        // `signer` is the topology index plus one. `serial` is the index's own. `event` is `azos_pkg::index::MarkEvent`.
        name: "package-index",
        subject: "signer",
        fields: ["entries", "serial", "event"],
        rejected_if_yes: "-",
        rejected_if_no: "keep the index the signer last published: the one offered is older than the one the device recorded, or its body differs at the same serial",
    },
    RuleInfo {
        // An admit with a high half in `pages`: a grant within the limit past the base, that half the pages in the pool or on swap.
        name: "budget-grow",
        subject: "domain",
        fields: ["pages", "limit", "ceiling"],
        rejected_if_yes: "refuse the request at the base: the row's signed ceiling holds it",
        rejected_if_no: "grow past the ceiling: the signed row bounds the domain there",
    },
    RuleInfo {
        // op: the `Gpio` IDL op (write, set_dir).
        name: "safety-line",
        subject: "tid",
        fields: ["controller", "pin", "op"],
        rejected_if_yes: "-",
        rejected_if_no: "let a holder of the line's capability drive it: an output on the kill switch's input makes the switch read what the holder drives",
    },
    RuleInfo {
        // `why` is [`numbers::DmaWhy`]; for `Ports` `bytes` is `first | last << 16`.
        name: "ring3-dma",
        subject: "device",
        fields: ["tid", "bytes", "why"],
        rejected_if_yes: "refuse ring 3 every device no IOMMU confines: its drivers stay in the kernel",
        rejected_if_no: "let a ring-3 driver program a device that reaches any physical address: the kernel's memory is the driver's to write",
    },
    RuleInfo {
        // `why` is [`numbers::LineWhy`].
        name: "line-grant",
        subject: "tid",
        fields: ["line", "-", "why"],
        rejected_if_yes: "refuse a ring-3 driver every line a kernel driver's device raises, polled or not",
        rejected_if_no: "grant a line a kernel device shares: the ring-3 holder takes interrupts of a device it does not drive",
    },
    RuleInfo {
        // `why` is [`numbers::MsiWhy`].
        name: "msi-vector",
        subject: "tid",
        fields: ["vector", "slot", "why"],
        rejected_if_yes: "return a given-back vector to the pool: the next holder of it receives the old device's interrupts",
        rejected_if_no: "let one slot take the pool: a row that forks drains the vectors every other driver needs",
    },
    RuleInfo {
        // Subject is the task (0 for the pool). `camera` is the `frame.<n>` index. `seq` is the frame's sequence for reason 3, else 0. `reason` 0 became a reader, 1 no `cam` effect, 2 no reader slot, 3 the first frame was read, 4 the pool could not be made (`seq` is the buffers that were).
        name: "cam-capture",
        subject: "tid",
        fields: ["camera", "seq", "reason"],
        rejected_if_yes: "let the task read the camera: its class has the cam effect and a slot is free",
        rejected_if_no: "refuse the reader: a camera must not be read without the grant, and every read must have a record",
    },
    RuleInfo {
        // Subject is the victim, `reason` a `MemKillReason`. `charge` is the frames the victim's Domain held. `step` is the pressure level when the task died (0 normal, 1 warning: reclaim was due, 2 critical).
        name: "mem-kill",
        subject: "tid",
        fields: ["reason", "charge", "step"],
        rejected_if_yes: "-",
        rejected_if_no: "let the task run on: it could not be given the memory its access needs",
    },
    RuleInfo {
        // Subject is the task that handed the region. `region` is the object's packed reference, `pages` its size. `site` 1 a device or sound queue, 2 a NIC queue, 3 a buffer shared for one call.
        name: "swappable-ring",
        subject: "tid",
        fields: ["region", "pages", "site"],
        rejected_if_yes: "-",
        rejected_if_no: "address the object: a ring end that reads and writes by address cannot have its page taken out under it",
    },
    RuleInfo {
        // Subject is the Domain whose storm it was. `object` is the packed reference, `mapper` the process that pins it, `pages` the size.
        name: "reclaim-skip",
        subject: "domain",
        fields: ["object", "mapper", "pages"],
        rejected_if_yes: "-",
        rejected_if_no: "take the object's pages: a real-time or locked mapper would fault on memory that was out",
    },
    RuleInfo {
        // Subject is the task. `object` is the packed reference (0 for a class change or a Domain lock). `errno` is why it was refused. `site` 1 a map by a process already admitted, 3 a change to a real-time class or priority, 4 an exec that locks its Domain, 5 `MEMOBJ_RESTORE`.
        name: "pin-restore",
        subject: "tid",
        fields: ["object", "site", "errno"],
        rejected_if_yes: "-",
        rejected_if_no: "book the mapping or the class: a real-time task would take its first fault on memory that is out",
    },
    RuleInfo {
        // Subject is the task. `phase` 1 hold, 2 commit step, 3 abort, 4 deadline, 5 over the limit, 6 commit refused for a halted machine, 7 commit denied by the host. `effect` is `kind << 8 | class`. `detail` is the step, the count dropped (phases 3 and 4), or the limit (phase 5).
        name: "speculative",
        subject: "tid",
        fields: ["phase", "effect", "detail"],
        rejected_if_yes: "issue the effect when it was asked for: a plan that fails halfway leaves its first steps on the device",
        rejected_if_no: "hold it anyway: the chain would outgrow its buffer, or run against a world that has changed",
    },
    RuleInfo {
        // Subject is the Domain. `what` is the caveat kind (bits 0..8, the QUOTA kind 2), its index (bits 8..16) and the cause (bits 16..24: 1 a count spent, 2 a window's budget spent, 3 a stop through a spent quota, the verdict then Admit). `left` is what remained. `limit` is the window's budget (0 for a count). Written at powers of two of the table's count.
        name: "cap-quota",
        subject: "domain",
        fields: ["what", "left", "limit"],
        rejected_if_yes: "let the stop through: a stop is never refused by a quota, the overrun is the record",
        rejected_if_no: "refuse the use: the capability's quota is spent, and every refusal must name the caveat",
    },
    RuleInfo {
        // Subject is the transport (1 Ethernet, 2 UDP, 3 the serial line, 0 none). `why` is `estop_ingress::why_code` (1-13) or an `estop_ingress::refusal` code. `ordinal` counts that code since boot (the 1st, 10th, 100th..., but every refusal of a RELEASE frame whose tag verified). `detail` is the frame's counter, the release's nonce, or 0. For a verified warrant (16 denied, 17 raced, 22 released, 23 armed again, 24 a held source this kernel has not) `ordinal` is the denial's cause or the held source's action, and `detail` the arming.
        name: "estop-ingress",
        subject: "transport",
        fields: ["why", "ordinal", "detail"],
        rejected_if_yes: "release the latch: the operator's warrant named its arming and no held source asserts",
        rejected_if_no: "act on it: an unauthenticated, replayed or stale frame would stop or release the machine",
    },
    RuleInfo {
        // Subject is the source's `SAFETY_ESTOP` action (0 the companion's PKT_ESTOP, 2 the GPIO kill switch, the ring-3 code, 8 the geofence, 12 the RC lost link, 13 the RC kill switch, 15 a hang, 17 the flight failsafe, 19 an AZES frame, 20 the dead-man). `arming` is the latch's arming after the stop, `reason` that source's detail. One record on each new assertion, not each pass, and one when a release found the condition still set and armed the latch again (`reason` 2^32).
        name: "estop-restop",
        subject: "source",
        fields: ["arming", "reason", "-"],
        rejected_if_yes: "-",
        rejected_if_no: "keep the arming: a release signed before this stop would still clear the latch",
    },
    RuleInfo {
        // `op` 1 add, 2 rotate, 3 revoke, 4 raise (0: the record did not parse that far), plus 0x100 when it retires a key and was admitted with no proven recovery image (secure boot is not enforced) and 0x200 when one mirror of the chain only holds it (with `op` 0: a boot found it so). `key` is the first eight bytes of the key id. `result` is the epoch floor after it, or `azos_crypto::keyset::Refusal`.
        name: "key-rotation",
        subject: "seq",
        fields: ["op", "key", "result"],
        rejected_if_yes: "-",
        rejected_if_no: "keep the key set as it was: a record that does not hold changes no key",
    },
    RuleInfo {
        // `irq-budget` records the overrun that began the episode; its fields cannot carry a count.
        name: "msi-drop",
        subject: "tid",
        fields: ["line", "dropped", "total"],
        rejected_if_yes: "-",
        rejected_if_no: "queue the deliveries: an MSI cannot be masked, so a handler out of budget would be woken past its admitted share",
    },
    RuleInfo {
        // `cause` is `azos_topology::boot_admission::InlineCause::code`.
        name: "irq-inline",
        subject: "cpu",
        fields: ["lines", "cause", "rt_rows"],
        rejected_if_yes: "halt the boot: no real-time row is admitted beside the unbudgeted lines, or Kconfig IRQ_INLINE_REFUSES_RT is off, or the cause is a line registered after the boot or an ISA that threads none",
        rejected_if_no: "run the kernel's lines unbudgeted in the interrupt handler: the real-time rows were admitted on a CPU whose load does not count that time",
    },
    RuleInfo {
        // Subject is the waiter's task slot. `kind` is the `azos_sync::waitgraph::EdgeKind`, `owner` the first slot past the bound, `links` the bound. An admitted IPC call names the declared caller, and `links` is `LEND_DEPTH`.
        name: "wait-depth",
        subject: "task",
        fields: ["kind", "owner", "links"],
        rejected_if_yes: "refuse the wait: a kernel mutex cannot fail, so its caller would have no answer to act on; a call past its caller's budget is slower, not wrong",
        rejected_if_no: "let the task sleep behind the chain: its priority would stop at the bound, an inversion nobody is told of",
    },
    RuleInfo {
        // Subject is `azos_ota::RepairRefusal`'s code, 0 when written.
        name: "boot-meta-repair",
        subject: "refusal",
        fields: ["fw_floor", "epoch_floor", "key_seq"],
        rejected_if_yes: "-",
        rejected_if_no: "keep BOOTMETA refused: a record written from another slot, or below a floor the boot can still read, would lower the device's rollback floors",
    },
    RuleInfo {
        // Subject is the row index plus one. `controller` is `qos::Kind` << 16 | highest id. `why` 0 isolated, else `qos::Refusal`. Place means run not isolated.
        name: "partition",
        subject: "row",
        fields: ["partition", "controller", "why"],
        rejected_if_yes: "run it in the default partition: the controller gives it a cache share no other partition holds",
        rejected_if_no: "claim the partition isolated: the hardware cannot keep another Domain out of its cache share",
    },
    RuleInfo {
        // Subject is the requester id. `gate` 0 bus master cleared before the drivers bind, 1 after they settled, 2 placed into IOMMU Block, 3 (Admit) left mastering with nothing to confine it, 4 (Admit) left unconfined by a signed allowance, 5 (the subject is the place in the list of a unit) an IOMMU unit the firmware lists did not start. `why` is `azos_iommu::Why` for gate 2, 1 at gate 0 when the firmware did not give the function up, why the unit is not driven at gate 5, else 0. `standing` (gates 0, 1, 3, 4) bit 0 an IOMMU unit is up, bit 1 the unit holds it blocked or translating, bit 2 a kernel driver bound it.
        name: "dma-gate",
        subject: "rid",
        fields: ["gate", "why", "standing"],
        rejected_if_yes: "keep the function off the bus: no IOMMU can confine it, and the posture accepts its driver as kernel-trust",
        rejected_if_no: "leave the function mastering the bus: no domain confines its DMA, so it could write any memory",
    },
    RuleInfo {
        // Subject is the task. `runtime_ticks` and `period_ticks` are what it declared, `level` the band level it held.
        name: "rt-overrun",
        subject: "tid",
        fields: ["runtime_ticks", "period_ticks", "level"],
        rejected_if_yes: "let the declared task keep the band: it ran past its budget bucket and could starve the tasks below it",
        rejected_if_no: "demote the task to fair, alone: the rest of the band is untouched",
    },
    RuleInfo {
        // Subject is the refused task. `base_prio` its base priority, `op` 0 read, 1 write, 2 flush, 3 discard, 4 wait for a queued request, `sector` the first sector asked. Deny stays in the ring: the durable sink is a block write from the layer that refused.
        name: "rt-block-io",
        subject: "tid",
        fields: ["base_prio", "op", "sector"],
        rejected_if_yes: "-",
        rejected_if_no: "let the task wait on the disk: a block request has no time bound, so a real-time task would miss its deadline",
    },
    RuleInfo {
        // subject is the Domain that allocated the frame, 0 for none. site_omitted is the allocating site's hash << 32 | bit 31 when the frame was free and the subject and site are its last owner | refusals omitted since the last record; 0 for no site. offset is bytes from the managed RAM base, or u64::MAX when withheld or unmanaged.
        name: "bad-free",
        subject: "domain",
        fields: ["total", "site_omitted", "offset"],
        rejected_if_yes: "-",
        rejected_if_no: "return the frames to the allocator: another owner could still hold them",
    },
    RuleInfo {
        // Subject is the topology row index. `action` 0 warning, 1 safe mode entered, 2 row refused with an alarm (the build has no safe set), `hardened` 1 for a build of the hardened, static or confidential posture, `start` the row's `start` flag.
        name: "image-missing",
        subject: "row",
        fields: ["action", "hardened", "start"],
        rejected_if_yes: "-",
        rejected_if_no: "start the row from an image that is not there: the plan would list a component nothing can run",
    },
    RuleInfo {
        // Subject is the Domain that holds the frame, 0 for none or for a free frame. offset is bytes from the managed RAM base, never an address. total is the frames retired so far. cause is 0 reported, 1 patrol, 2 immutable frame changed, 3 corrected too often. Deny is the first retirement refused at the cap (`MM_RETIRE_MAX`): an alarm, recorded once.
        name: "frame-retired",
        subject: "domain",
        fields: ["offset", "total", "cause"],
        rejected_if_yes: "-",
        rejected_if_no: "keep using the frame: a cell with an error corrupts the next owner's data",
    },
    RuleInfo {
        // Subject is the task that made the call. op is 1 `mprotect`, 2 `munmap`. start is the first byte of the range asked for, pages its length.
        name: "sealed-range",
        subject: "tid",
        fields: ["op", "start", "pages"],
        rejected_if_yes: "-",
        rejected_if_no: "change the range: the relocation table the loader sealed read-only would be writable again, or gone",
    },
    RuleInfo {
        // Subject is the Domain asked to trim. `pages` the pages wanted (clamped to what it holds), `wait_ms` the wait it was given, `outcome` 0 posted, else the status that refused it (`NotFound` no pressure port, `Again` its queue was full).
        name: "trim-request",
        subject: "domain",
        fields: ["pages", "wait_ms", "outcome"],
        rejected_if_yes: "-",
        rejected_if_no: "post the request: the Domain would never be asked to release before it is stopped",
    },
    RuleInfo {
        // Subject is the low half of the spawn count of this boot. Admit: `displacement` is the bytes the image sits above its linked address (a multiple of the placement step), `places` how many displacements the image had room for, `spawn` the count. Deny: the boot had no seed, `displacement` is 0 and `places` is the reason (1 no seed); the image ran at its linked address. The key never appears.
        name: "aslr-spawn",
        subject: "spawn",
        fields: ["displacement", "places", "spawn"],
        rejected_if_yes: "-",
        rejected_if_no: "place the image from a seeded draw: without it the image runs at a known address",
    },
    RuleInfo {
        // Subject is the Domain ended. `stall` its stalled share (per mille), `place` its place in the service's list (0 the most expendable), `tasks` how many of its tasks were stopped.
        name: "last-resort",
        subject: "domain",
        fields: ["stall", "place", "tasks"],
        rejected_if_yes: "-",
        rejected_if_no: "keep waiting for the pressure service: a dead or stuck service would leave the system stalled with no bound",
    },
    RuleInfo {
        // Subject is the low half of the count of vDSO placements this boot. Admit: `base` is where the data page is (a 2 MiB slot of the window), `free` the slots the draw chose among, `count` the count. Deny: `base` is the fixed base and `free` the reason (1 no seed, 2 no free slot or every slot drawn was occupied). The key never appears.
        name: "vdso-place",
        subject: "count",
        fields: ["base", "free", "count"],
        rejected_if_yes: "-",
        rejected_if_no: "place the vDSO from a seeded draw: without it its sigreturn and syscall entries sit at a known address",
    },
    RuleInfo {
        // Subject is the low half of the count of native images placed this boot. Admit: `stack_top` is where the stack ends, `mmap_base` where the mmap area starts going down, `count` the count. Deny: both stayed at their fixed places, `stack_top` is 0 and `mmap_base` the reason (1 no seed, 2 a device window in each place drawn for the stack). The key never appears.
        name: "aslr-areas",
        subject: "count",
        fields: ["stack_top", "mmap_base", "count"],
        rejected_if_yes: "-",
        rejected_if_no: "place the stack and the mmap area from a seeded draw: without it they sit at known addresses",
    },
    RuleInfo {
        // Subject is the task. kind is the exit note's `FaultKind`: 64 landing pad, 65 shadow stack, 66 signed pointer, 67 memory tag. pc is the user address that faulted. cause is the ISA's own word (scause, ESR_EL1, vector).
        name: "hw-integrity",
        subject: "tid",
        fields: ["kind", "pc", "cause"],
        rejected_if_yes: "-",
        rejected_if_no: "let the task go on, or restart it as after a crash: a failed integrity check is what an exploit attempt looks like",
    },
    RuleInfo {
        // Subject is the I2C bus << 8 | address. why is 1 the calibration gives no answer (the sensor stays bad until it is probed again), 2 the value is outside what the part measures. value is that one, in the quantity's unit.
        name: "sensor-fault",
        subject: "bus<<8|addr",
        fields: ["why", "value", "-"],
        rejected_if_yes: "-",
        rejected_if_no: "publish the number: a barometer's 0 Pa reads as a real, extreme altitude",
    },
    RuleInfo {
        // Subject is the requester id. `severity` 1 a transaction was lost, 2 the link or the function is not to be trusted. The two status words hold the bits that are not masked.
        name: "pcie-error",
        subject: "rid",
        fields: ["severity", "uncorrectable", "corrected"],
        rejected_if_yes: "take the function out of service: its driver recovers it, or gives it up",
        rejected_if_no: "-",
    },
    RuleInfo {
        // Subject is the image (0 SYSIMG.ELF, 1 STDIMG.ELF). Admit: `place` is where its window starts, the same in every client until the next boot, `places` how many the draw chose among. Deny: `place` is the linked address, 0 if the image was refused for it, and `places` the reason (1 no seed, 2 no room). The key never appears.
        name: "sysimage-place",
        subject: "image",
        fields: ["place", "places", "image"],
        rejected_if_yes: "-",
        rejected_if_no: "place the image from a seeded draw: without it the code all programs share sits at a known address",
    },
    RuleInfo {
        // Subject is the user of an SSH key, or the number of a record of the update key chain. The numbers are `numbers::{KeyAct, KeyWhy}`; `key` is a fingerprint, never the key.
        name: "key-change",
        subject: "user|seq",
        fields: ["act", "key", "why"],
        rejected_if_yes: "leave the key as it was",
        rejected_if_no: "change it: an unrecorded change would say nothing of who is trusted now",
    },
    RuleInfo {
        // Subject is the task. `pages` is what the map asked for, `waiting` the pages it had given back that waited and `ranges` in how many ranges. Admit: none waits any more. Refuse: they wait on, or were no room for it either.
        name: "address-reuse",
        subject: "tid",
        fields: ["pages", "waiting", "ranges"],
        rejected_if_yes: "refuse the map: the program gave these addresses back",
        rejected_if_no: "hand them out before their turn: a stale pointer into them would reach the new mapping",
    },
    RuleInfo {
        name: "copied-children",
        subject: "tid",
        fields: ["row", "limit", "requested"],
        rejected_if_yes: "refuse a copied child within its row's reservation",
        rejected_if_no: "create a child beyond the memory reserved for the row",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub rule: u8,
    pub verdict: u8,
    pub subject: u32,
    pub n: [u64; 3],
    /// Timebase ticks when written ([`ticks_to_ns`]). 0 means no clock was installed.
    pub ts: u64,
    /// [`ProvenanceRecord::launch`].
    pub launch: u64,
}

/// Numbers from [`reserved_rule::FIRST`] for move, lend, confirm, forget and handover (`Declassify` already has its number). No variant and no [`RULES`] row yet, so [`rule_info`] is `None`.
/// The block sits at the top of the byte, away from where [`Rule`] grows by position.
pub mod reserved_rule {
    pub const FIRST: u8 = 240;
    /// An object moved to another node.
    pub const MOVE: u8 = FIRST;
    /// An object returned to the node it came from.
    pub const RETURN: u8 = FIRST + 1;
    /// An object's home moved.
    pub const HOME_TRANSFER: u8 = FIRST + 2;
    /// A node was fenced off.
    pub const FENCE: u8 = FIRST + 3;
    pub const LEASE_GRANT: u8 = FIRST + 4;
    pub const LEASE_EXPIRY: u8 = FIRST + 5;
    /// A node was asked to relocate something.
    pub const RELOCATE_ASK: u8 = FIRST + 6;
    /// The answer to a relocation request.
    pub const RELOCATE_ANSWER: u8 = FIRST + 7;
    pub const IMPORT_ADMIT: u8 = FIRST + 8;
    pub const IMPORT_REFUSE: u8 = FIRST + 9;
    pub const NODE_ADMIT: u8 = FIRST + 10;
    pub const NODE_EVICT: u8 = FIRST + 11;
    /// Data was forgotten: its key destroyed, the record chain kept.
    pub const FORGOTTEN: u8 = FIRST + 12;
    /// A person confirmed an irreversible effect.
    pub const CONFIRM: u8 = FIRST + 13;
    /// A service's state was handed to its successor, or the handover was stopped: the reason is the first word, one of [`handover_reason`].
    pub const HANDOVER: u8 = FIRST + 14;
    pub const LAST: u8 = HANDOVER;

    /// First-word reasons of a [`HANDOVER`] record.
    pub mod handover_reason {
        /// The successor was refused and the old instance keeps serving.
        pub const REFUSED: u64 = 1;
        /// The successor had taken over and the old instance was put back.
        pub const ROLLED_BACK: u64 = 2;
    }
}

const _: () = assert!(RULES.len() < reserved_rule::FIRST as usize);

/// Names of rule `code`, or `None` (the reserved block included).
/// Canary `reserved-rule-known-canary`: a reserved number names the first rule.
pub fn rule_info(code: u8) -> Option<&'static RuleInfo> {
    if cfg!(feature = "reserved-rule-known-canary") && code >= reserved_rule::FIRST && code <= reserved_rule::LAST {
        return RULES.first();
    }
    RULES.get(code as usize)
}

impl Record {
    pub fn rule_info(&self) -> Option<&'static RuleInfo> {
        rule_info(self.rule)
    }
    pub fn verdict_name(&self) -> &'static str {
        VERDICTS.get(self.verdict as usize).copied().unwrap_or("?")
    }
    pub fn rejected(&self) -> &'static str {
        match self.rule_info() {
            Some(r) if self.verdict == Verdict::Admit as u8 || self.verdict == Verdict::Place as u8 => r.rejected_if_yes,
            Some(r) => r.rejected_if_no,
            None => "?",
        }
    }
}

/// Ids claimed when the ring is not built (the durable path's alone).
static SEQ: AtomicU64 = AtomicU64::new(0);
/// Gate canary `canary=decision-skip`: [`record`] writes nothing.
static SKIP: AtomicBool = AtomicBool::new(false);
/// Gate canary `canary=refusal-limit-off`: no rule is caller-paced.
static PACE_OFF: AtomicBool = AtomicBool::new(false);

azos_common::ro_hook! {
    /// The durable sink: the refusal as a [`ProvenanceRecord`]. Unset: none.
    static SINK: fn(&ProvenanceRecord);
}

/// Durable denials per second per subject (Kconfig `DECISION_DENY_DURABLE_PER_SEC`). 0 means no durable denial record.
pub const DENY_DURABLE_PER_SEC: u64 = azos_limits::DECISION_DENY_DURABLE_PER_SEC as u64;
/// The bucket depth (Kconfig `DECISION_DENY_DURABLE_BURST`).
pub const DENY_DURABLE_BURST: u64 = azos_limits::DECISION_DENY_DURABLE_BURST as u64;
const _: () = assert!(DENY_DURABLE_BURST >= 1 && DENY_DURABLE_BURST <= 64);
const _: () = assert!(DENY_DURABLE_PER_SEC <= 1000);

azos_common::ro_hook! {
    /// Kernel clock in ticks ([`CLOCK_HZ`] per second). Denial buckets refill on it and every stored record is stamped with it.
    static CLOCK_NOW: fn() -> u64;
}
static CLOCK_HZ: AtomicU64 = AtomicU64::new(1);

azos_common::ro_hook! {
    /// Flags of a record stamped now (`azos_records::FLAG_CLOCK_UNCALIBRATED` while the clock does not run at its rate yet).
    static CLOCK_FLAGS: fn() -> u8;
}

/// Install the record flags source (the kernel, at boot, with the clock).
pub fn set_clock_flags(f: fn() -> u8) {
    CLOCK_FLAGS.set(f);
}

static DENY_DROPPED: AtomicU64 = AtomicU64::new(0);

static BUCKETS: short::Short<deny::Limiter> = short::Short::new(deny::Limiter::new());

/// Drops made while [`BUCKETS`] could not be had, by rule, and whether there are any. Their Domain is not known.
static UNBUCKETED: [core::sync::atomic::AtomicU32; RULES.len()] = [const { core::sync::atomic::AtomicU32::new(0) }; RULES.len()];
static UNBUCKETED_ANY: AtomicBool = AtomicBool::new(false);

/// Install the clock at boot: `now` in ticks, `hz` ticks a second. Buckets refill on it and every stored record is stamped with it.
/// Without it time stays 0, a subject keeps only its burst, and records carry no clock.
pub fn set_clock(now: fn() -> u64, hz: u64) {
    CLOCK_HZ.store(hz.max(1), Ordering::Relaxed);
    CLOCK_NOW.set(now);
}

pub(crate) fn clock_now() -> u64 {
    match CLOCK_NOW.get() {
        Some(f) => f(),
        None => 0,
    }
}

/// Monotonic nanoseconds for pacing reports, once the decision clock runs at its stated rate.
pub fn pacing_time_ns() -> Option<u64> {
    let now = CLOCK_NOW.get()?;
    if CLOCK_FLAGS.get().is_some_and(|flags| flags() != 0) {
        return None;
    }
    Some(ticks_to_ns(now()))
}

/// Timebase ticks to nanoseconds with the installed clock (0 without one).
pub fn ticks_to_ns(t: u64) -> u64 {
    if !CLOCK_NOW.is_set() {
        return 0;
    }
    scale_ns(t, CLOCK_HZ.load(Ordering::Relaxed))
}

/// `t` ticks at `hz` per second, in nanoseconds: `t * 1e9 / hz`, rounded down and clamped to `u64::MAX`.
/// Split into whole seconds and a remainder so no 128-bit division runs up to 18 GHz.
fn scale_ns(t: u64, hz: u64) -> u64 {
    const NS: u64 = 1_000_000_000;
    if hz > u64::MAX / NS {
        return ((t as u128 * NS as u128) / hz as u128).min(u64::MAX as u128) as u64;
    }
    let part = if cfg!(feature = "ticks-ns-truncate-canary") { 0 } else { (t % hz) * NS / hz };
    match (t / hz).checked_mul(NS) {
        Some(whole) => whole.saturating_add(part),
        None => u64::MAX,
    }
}

azos_common::ro_hook! {
    /// TAI-minus-monotonic offset in nanoseconds at a monotonic instant. `None` while the leap seconds are not known.
    static TAI_OFFSET: fn(u64) -> Option<u64>;
}

/// Install the TAI source at boot: TAI-minus-monotonic nanoseconds at a monotonic instant (`azos_abi::time::ClockOffsets::tai_offset`), `Some(0)` until
/// something sets the wall clock, `None` while it is set and the topology's leap seconds are not in.
/// Ring and journal records keep the timebase and get the offset at the stamp's own instant when read, so one written before the first sync reads on TAI
/// like one written after. A receipt leaves with what is known when it is written.
pub fn set_tai_offset(offset: fn(u64) -> Option<u64>) {
    TAI_OFFSET.set(offset);
}

/// Timebase ticks to TAI nanoseconds (0 without a clock or while the offset is not known): [`ticks_to_ns`] plus the installed offset.
pub fn ticks_to_tai_ns(t: u64) -> u64 {
    let ns = ticks_to_ns(t);
    match TAI_OFFSET.get() {
        Some(f) if ns != 0 => f(ns).map_or(0, |offset| ns.saturating_add(offset)),
        _ => ns,
    }
}

/// Caller-paced records the rate limit dropped since boot. Each is in a [`Rule::RefusalLimited`] report, not written on its own.
pub fn deny_dropped_total() -> u64 {
    DENY_DROPPED.load(Ordering::Relaxed)
}

/// `Some(since)`: the record may be durable. `since` is how many this (`bucket`, `rule`) pair dropped since its last one.
/// `None`: dropped, counted and reported.
#[inline(never)]
fn paced_admit(rule: Rule, bucket: u32) -> Option<u32> {
    let (now, hz) = (clock_now(), CLOCK_HZ.load(Ordering::Relaxed));
    let Some(o) = BUCKETS.with(|l| l.admit(bucket, rule as u8, now, DENY_DURABLE_PER_SEC, DENY_DURABLE_BURST, hz)) else {
        DENY_DROPPED.fetch_add(1, Ordering::Relaxed);
        UNBUCKETED[rule as usize].fetch_add(1, Ordering::Relaxed);
        UNBUCKETED_ANY.store(true, Ordering::Release);
        return None;
    };
    report_unbucketed();
    if let Some(r) = o.evicted {
        report_limited(r.key, r.rule, r.count, false);
    }
    match o.gate {
        deny::Gate::Admit { owed, since } => {
            // A denial carries its count in its own third number.
            if owed > 0 && rule != Rule::CapDenial {
                report_limited(bucket, rule as u8, owed, false);
            }
            Some(since)
        }
        deny::Gate::Drop { first } => {
            DENY_DROPPED.fetch_add(1, Ordering::Relaxed);
            if first {
                report_limited(bucket, rule as u8, 1, true);
            }
            None
        }
    }
}

#[inline(never)]
fn report_limited(key: u32, rule: u8, held: u32, started: bool) {
    Receipt::new(Rule::RefusalLimited, Verdict::Refuse, key, [rule as u64, held as u64, started as u64]).write();
}

/// The drops [`paced_admit`] made without a bucket, reported under key 0 (no Domain).
fn report_unbucketed() {
    if !UNBUCKETED_ANY.load(Ordering::Relaxed) || !UNBUCKETED_ANY.swap(false, Ordering::Acquire) {
        return;
    }
    for (rule, n) in UNBUCKETED.iter().enumerate() {
        let n = n.swap(0, Ordering::Relaxed);
        if n > 0 {
            report_limited(0, rule as u8, n, false);
        }
    }
}

/// Report every (Domain, rule) pair that dropped and has been quiet for a second, so a stopped flood leaves its count without waiting for the next record.
pub fn flush_limited() {
    if !DURABLE || DENY_DURABLE_PER_SEC == 0 || !SINK.is_set() {
        return;
    }
    let (now, hz) = (clock_now(), CLOCK_HZ.load(Ordering::Relaxed));
    let mut runs = [deny::Run { key: 0, rule: 0, count: 0 }; deny::SLOTS];
    let mut n = 0;
    // Busy: the pairs stay in their buckets for the next flush.
    BUCKETS.with(|l| {
        l.idle(now, hz, |r| {
            runs[n] = r;
            n += 1;
        })
    });
    report_unbucketed();
    for r in &runs[..n] {
        report_limited(r.key, r.rule, r.count, false);
    }
}

azos_common::ro_hook! {
    /// Called with a stored record's id, whether it was durable, and where it was recorded ([`view_slot`]).
    /// Takes no lock. The wake path calls it. Unset: none.
    static VIEW: fn(u64, bool, Option<&[u64; PROVENANCE_WORDS]>);
}

/// Install the [`VIEW`] hook (the kernel, at boot).
pub fn set_view_sink(f: fn(u64, bool, Option<&[u64; PROVENANCE_WORDS]>)) {
    VIEW.set(f);
}

/// Durable: the hook finds the record in the journal.
#[inline(never)]
fn view(seq: u64) {
    if let Some(f) = VIEW.get() {
        f(seq, true, None);
    }
}

/// Ring-only: the hook gets the widened words [`lookup`] would return, and does not read the ring back.
#[inline(never)]
fn view_ring(seq: u64, rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3], (ts, launch): (u64, u64)) {
    if let Some(f) = VIEW.get() {
        let ts = if cfg!(feature = "view-record-no-clock-canary") { 0 } else { ts };
        let r = Record { seq, rule: rule as u8, verdict: verdict as u8, subject, n, ts, launch };
        f(seq, false, Some(&ProvenanceRecord::from_record(&r).to_words()));
    }
}

/// Slot of record `seq` in a view of `rows`. `durable_nth` is how many durable records came before it, or `None`.
/// When `split`, durable records keep the first half by their own count and the rest the second half by id: an id-keyed view lost audit records to wake-path placements. Otherwise `seq % rows`.
pub const fn view_slot(rows: usize, split: bool, seq: u64, durable_nth: Option<u64>) -> usize {
    let half = rows / 2;
    if !split || half == 0 {
        return (seq % rows as u64) as usize;
    }
    match durable_nth {
        Some(n) => (n % half as u64) as usize,
        None => half + (seq % (rows - half) as u64) as usize,
    }
}

/// Whether `id` is in the journal, for a view filled after the fact ([`view_slot`]).
pub fn durable_held(id: u64) -> bool {
    DURABLE && journal::get(id).is_some()
}

/// Install the durable refusal sink once the flight recorder can take a record.
/// A refusal before that stays in the ring and the journal, and not on the medium.
pub fn set_durable_sink(f: fn(&ProvenanceRecord)) {
    SINK.set(f);
}

/// Write one record. Nothing when the ring and the durable sink are both off.
/// The ring takes every verdict. The sink takes a `Refuse` (a caller-paced rule only with a bucket token), a `Place` of [`Rule::Placement`], every [`Rule::Login`], and a `Deny` of [`Rule::CapDenial`] whose third number is then the dropped count, in the ring too. A literal verdict other than `Refuse` or `Deny` folds away.
#[inline(always)]
pub fn record(rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3]) {
    record_keyed(rule, verdict, subject, subject, n);
}

/// Id [`record`] returns. 0 was stored nowhere, so 0 is never a valid receipt.
/// Ring and sink both off, or the `decision-skip` gate canary is armed.
#[inline(always)]
pub fn record_receipt(rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3]) -> u64 {
    record_keyed(rule, verdict, subject, subject, n)
}

/// [`record`] with the durable bucket keyed by `bucket`, so one Domain's threads share a bucket.
/// Only a [`Rule::caller_paced`] rule uses it. A [`Rule::CapRevoke`] `Deny` stays in the ring, unlimited.
#[inline(always)]
pub fn record_keyed(rule: Rule, verdict: Verdict, subject: u32, bucket: u32, n: [u64; 3]) -> u64 {
    let r = Receipt::new(rule, verdict, subject, n).bucket(bucket);
    if cfg!(feature = "receipt-wrapper-diverges-canary") {
        return r.image(1).write();
    }
    r.write()
}

/// [`record_keyed`] with the subject's topology row. A login report names the user's `[login.NAME]` row.
#[inline(always)]
pub fn record_keyed_with(rule: Rule, verdict: Verdict, subject: u32, bucket: u32, n: [u64; 3], topology_row_id: u32) -> u64 {
    let row = if cfg!(feature = "canary-keyed-origin") { 0 } else { topology_row_id };
    Receipt::new(rule, verdict, subject, n).bucket(bucket).row(row, 0).write()
}

#[inline(always)]
pub fn record_slack(rule: Rule, verdict: Verdict, subject: u32, bucket: u32, n: [u64; 3], slack: Slack) -> u64 {
    Receipt::new(rule, verdict, subject, n).bucket(bucket).slack(slack).write()
}

/// Written once by [`Receipt::write`]. A setter whose group this build leaves out folds away.
/// `bucket` and `image` always. `row` always, its signer with [`PROVENANCE`]. `authority` and `site` with [`PROVENANCE`]. `slack` with Kconfig `DECISION_SLACK`.
#[derive(Clone, Copy)]
#[must_use = "a receipt is written by `write`"]
pub struct Receipt {
    rule: Rule,
    verdict: Verdict,
    subject: u32,
    bucket: u32,
    n: [u64; 3],
    row: u32,
    signer: u16,
    image: u64,
    warrant: u64,
    parent: u64,
    authority: bool,
    site: u8,
    slack: Slack,
}

impl Receipt {
    #[inline(always)]
    pub const fn new(rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3]) -> Self {
        Self {
            rule,
            verdict,
            subject,
            bucket: subject,
            n,
            row: 0,
            signer: 0,
            image: 0,
            warrant: 0,
            parent: 0,
            authority: false,
            site: 0,
            slack: Slack::NONE,
        }
    }

    /// Durable bucket key when it is not the subject: the subject's Domain.
    #[inline(always)]
    pub const fn bucket(mut self, key: u32) -> Self {
        self.bucket = key;
        self
    }

    /// The first 8 bytes of the subject's image hash (0 for none).
    #[inline(always)]
    pub const fn image(mut self, prefix: u64) -> Self {
        if !cfg!(feature = "receipt-builder-drops-origin-canary") {
            self.image = prefix;
        }
        self
    }

    /// Topology row the decision is about (1-based, 0 for none) and the 1-based signer (0 for none).
    #[inline(always)]
    pub const fn row(mut self, topology_row_id: u32, signer: u16) -> Self {
        if !cfg!(feature = "receipt-builder-drops-origin-canary") {
            self.row = topology_row_id;
        }
        if PROVENANCE || STORE_ALWAYS {
            self.signer = signer;
        }
        self
    }

    /// The capability the decision was about and the one it was derived from, as [`warrant_ref`] (`parent` 0 for a root).
    #[inline(always)]
    pub const fn authority(mut self, warrant: u64, parent: u64) -> Self {
        if (PROVENANCE && !AUTHORITY_SKIPPED) || STORE_ALWAYS {
            self.warrant = warrant;
            self.parent = parent;
            self.authority = true;
        }
        self
    }

    /// Which writer of the rule this is (1-based, 0 for none).
    #[inline(always)]
    pub const fn site(mut self, site: u8) -> Self {
        if PROVENANCE || STORE_ALWAYS {
            self.site = site;
        }
        self
    }

    /// The decision's margin. A site passes [`Slack::of`], which is [`Slack::NONE`] without Kconfig `DECISION_SLACK`.
    #[inline(always)]
    pub const fn slack(mut self, slack: Slack) -> Self {
        self.slack = slack;
        self
    }

    /// Write the decision. The id is 0 when it was stored nowhere ([`record_receipt`]).
    #[inline(always)]
    pub fn write(self) -> u64 {
        record_full(self)
    }
}

#[inline(always)]
fn record_full(r: Receipt) -> u64 {
    let Receipt { rule, verdict, subject, bucket, mut n, .. } = r;
    // A `Refuse` is a receipt. A caller-paced rule goes through the per-Domain bucket. A driver's move, every login and every change of a key are receipts too: the wake path would lose them from the ring.
    // The first refusal of a pledge bit is a `Refuse` and is never held back by
    // the bucket a `Deny` flood emptied (canary `pledge-refuse-paced-canary`).
    let paced = DURABLE
        && matches!(verdict, Verdict::Refuse | Verdict::Deny)
        && rule.caller_paced()
        && (cfg!(feature = "pledge-refuse-paced-canary") || !(matches!(rule, Rule::Pledge) && matches!(verdict, Verdict::Refuse)))
        && !PACE_OFF.load(Ordering::Relaxed);
    let mut to_sink = DURABLE
        && !paced
        && (matches!(verdict, Verdict::Refuse)
            || matches!(rule, Rule::Login | Rule::DmaGate | Rule::KeyChange)
            || (matches!(verdict, Verdict::Place) && matches!(rule, Rule::Placement)));
    // Held back: counted in the next `RefusalLimited` report. A rate of 0 writes no report, so the security ring still takes it.
    let mut held = false;
    if paced {
        if !SINK.is_set() {
            to_sink = matches!(verdict, Verdict::Refuse);
        } else if DENY_DURABLE_PER_SEC == 0 {
            DENY_DROPPED.fetch_add(1, Ordering::Relaxed);
        } else if let Some(since) = paced_admit(rule, bucket) {
            if rule == Rule::CapDenial {
                n[2] = since as u64;
            }
            to_sink = true;
        } else {
            held = true;
        }
    }
    // An id is claimed only when the record is stored (the ring's index claims it).
    // `SKIP` (gate canary) claims none, so nothing is stored.
    let launch = if ON || to_sink { launch::of(rule as u8, subject) } else { 0 };
    let (seq, ts) = if ON { write(rule, verdict, subject, n, launch) } else if to_sink { (claim(), 0) } else { (0, 0) };
    if to_sink {
        durable(&r, n, seq, launch);
    }
    // A held-back record is not copied. Its `RefusalLimited` report is, so a flood cannot push another record out of the security ring.
    #[cfg(feature = "security")]
    if azos_records::SECURITY && !held && !cfg!(feature = "canary-no-security-copy") {
        if let Some(class) = rule.security_class(n[0]) {
            security::copy(class, &r, n, seq);
        }
    }
    #[cfg(not(feature = "security"))]
    let _ = held;
    if seq != 0 {
        if to_sink {
            view(seq);
        } else {
            view_ring(seq, rule, verdict, subject, n, (ts, launch));
        }
    }
    seq
}

/// The sealed security log's record of an admitted exec's image (Kconfig `SEC_LOG_IMAGE`). Nothing without the security copy.
#[inline(always)]
pub fn image_admitted(digest: &[u8; 32], basis: u8, about: impl FnOnce() -> ([u8; 32], u32)) {
    #[cfg(feature = "security")]
    security::image_admitted(digest, basis, about);
    #[cfg(not(feature = "security"))]
    let _ = (digest, basis, about);
}

#[inline(never)]
fn durable(r: &Receipt, n: [u64; 3], seq: u64, launch: u64) {
    let mut p = ProvenanceRecord::new(r.rule as u8, r.verdict as u8, r.subject, n);
    p.seq = seq;
    p.set_launch(launch);
    if r.row != 0 || r.signer != 0 {
        p.set_row(r.row, r.signer);
    }
    if r.image != 0 {
        p.set_image(r.image);
    }
    if r.authority {
        p.set_authority(r.warrant, r.parent);
    }
    if r.site != 0 {
        p.set_site(r.site);
    }
    if r.slack.unit != 0 && !cfg!(feature = "canary-slack-dropped") {
        p.set_slack(r.slack.unit, r.slack.margin);
    }
    // A placement's subject is its topology row's index. The wire's row ids are 1-based (`ProvenanceRecord::topology_row_id`).
    if r.rule == Rule::Placement {
        p.set_row(r.subject.wrapping_add(1), 0);
    }
    // Stored before the sink. `lookup` and `query` read the journal when the ring is not built, and it does not wait for the recorder.
    if seq != 0 {
        let ts = clock_now();
        journal::store(p, ts);
        p.set_clock(ticks_to_tai_ns(ts));
    }
    if let Some(f) = SINK.get() {
        f(&p);
    }
}

/// Claim the next id without the ring; 0 under the gate canary `decision-skip`.
#[inline(never)]
fn claim() -> u64 {
    if SKIP.load(Ordering::Relaxed) {
        return 0;
    }
    SEQ.fetch_add(1, Ordering::Relaxed) + 1
}

/// Store in the ring and return the id (0 under `decision-skip`). With no ring, only the id is claimed.
#[inline(never)]
fn write(rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3], launch: u64) -> (u64, u64) {
    if SKIP.load(Ordering::Relaxed) {
        return (0, 0);
    }
    #[cfg(feature = "on")]
    if let Some(w) = azos_records::writer(azos_records::SOURCE_DECISION) {
        let ts = clock_now();
        let h = azos_records::Head {
            ts,
            clock: azos_records::CLOCK_TIMEBASE,
            kind: rule as u16 | (verdict as u16) << 8,
            len: azos_records::DECISION_PAYLOAD as u16,
            // The crate has no CPU id: a decision's envelope says 0.
            cpu: 0,
            flags: CLOCK_FLAGS.get().map_or(0, |f| f()),
        };
        let i = w.publish(&h, |p| {
            p.word(0, subject as u64);
            p.word(8, n[0]);
            p.word(16, n[1]);
            p.word(24, n[2]);
            p.word(32, launch);
        });
        return (i + 1, ts);
    }
    let _ = (rule, verdict, subject, n, launch);
    (claim(), 0)
}

/// Ids claimed since boot (the newest record's id).
pub fn total() -> u64 {
    #[cfg(feature = "on")]
    if let Some(r) = azos_records::reader(azos_records::SOURCE_DECISION) {
        return r.head();
    }
    SEQ.load(Ordering::Relaxed)
}

/// Record `seq`, if it is still in the ring and was not being rewritten.
pub fn get(seq: u64) -> Option<Record> {
    #[cfg(feature = "on")]
    {
        read_ring(seq).ok()
    }
    #[cfg(not(feature = "on"))]
    {
        let _ = seq;
        None
    }
}

/// Read one decision, distinguishing an in-flight publication from a lost record.
#[cfg(feature = "on")]
pub fn read_ring(seq: u64) -> Result<Record, rec_ring::Read> {
    let index = seq.checked_sub(1).ok_or(rec_ring::Read::Empty)?;
    let ring = azos_records::reader(azos_records::SOURCE_DECISION).ok_or(rec_ring::Read::Empty)?;
    let (mut c, mut env, mut p) = (index, rec_ring::Envelope::default(), [0u8; azos_records::DECISION_PAYLOAD]);
    let status = ring.read(&mut c, &mut env, &mut p);
    if status != rec_ring::Read::Record {
        return Err(status);
    }
    let w = |i: usize| u64::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3], p[i + 4], p[i + 5], p[i + 6], p[i + 7]]);
    Ok(Record {
        seq,
        rule: env.kind as u8,
        verdict: (env.kind >> 8) as u8,
        subject: w(0) as u32,
        n: [w(8), w(16), w(24)],
        ts: env.ts,
        launch: w(32),
    })
}

/// Every record still in the ring, oldest first.
pub fn for_each(mut f: impl FnMut(&Record)) {
    let last = total();
    let first = last.saturating_sub(ENTRIES as u64 - 1).max(1);
    for seq in first..=last {
        if let Some(r) = get(seq) {
            f(&r);
        }
    }
}

/// Gate canary `canary=decision-skip` (the kernel calls it at boot).
pub fn set_skip() {
    SKIP.store(true, Ordering::Relaxed);
}

/// Gate canary `canary=refusal-limit-off` (the kernel calls it at boot): the
/// durable rate limit holds nothing back.
pub fn set_pace_off() {
    PACE_OFF.store(true, Ordering::Relaxed);
}
