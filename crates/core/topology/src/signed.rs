// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `CAPS.SIG` is checked before any byte of `CAPS.TOM` is read. The binding names the `SCHED.TOM` hash, the device id and a counter. `SCHED.TOM` is parsed only after those pass, then the rows. A refusal is never published.
//! `SCHED.SIG` is ignored. One signature covers both files.

use crate::device_record::{DEVICE_ID_LEN, FLOOR_UNKNOWN};
use crate::parser::{parse_binding, parse_binding_at, parse_caps_at, parse_sched_at, Binding, ParseError, Place};
use crate::types::Topology;
use crate::verify::{verify_signature, VerifyError};
use crate::AdmissionError;

/// One of the two signed files.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignedFile {
    /// `CAPS.TOM` (the rows, their grants, the binding) or its sidecar.
    Caps = 1,
    /// `SCHED.TOM` (the scheduler classes).
    Sched = 2,
}

/// A binding key a policy requires and the file lacks (bit values of the
/// `Unbound` refusal's detail).
pub const UNBOUND_DEVICE: u8 = 1;
/// `counter` missing.
pub const UNBOUND_COUNTER: u8 = 2;
/// `sched_sha256` missing.
pub const UNBOUND_SCHED: u8 = 4;

/// Why a signed topology that is on the volume was not installed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignedRefusal {
    /// Some of the three files are on the volume and some are not
    /// (`present` bit 0 CAPS.TOM, 1 CAPS.SIG, 2 SCHED.TOM). A partial set is
    /// not an absent one: something removed or never wrote part of it.
    Incomplete {
        /// Which of the three files were found.
        present: u8,
    },
    /// A file is larger than its buffer (Kconfig `TOPOLOGY_CAPS_MAX_KB`,
    /// `TOPOLOGY_SCHED_MAX_KB`); nothing of it was verified.
    TooLarge(SignedFile),
    /// CAPS.SIG does not verify against the embedded key.
    Signature(SignedFile, VerifyError),
    /// A file does not parse (CAPS.TOM after its signature, SCHED.TOM after
    /// its hash).
    Parse(SignedFile, ParseError),
    /// The parsed topology is refused by `admission_check` or by the boot
    /// admission (deadlines, band, memory).
    Admission(AdmissionError),
    /// A row declares `mem_huge_mib` on a kernel built without
    /// `LOCKED_HUGE_LEAVES`.
    HugeLeaves,
    /// SCHED.TOM is not the file CAPS.TOM's `sched_sha256` names.
    SchedHashMismatch,
    /// CAPS.TOM names another device.
    WrongDevice,
    /// CAPS.TOM's counter is below this device's topology floor: an older
    /// signed topology put back.
    Replay {
        /// The file's counter.
        counter: u64,
        /// The device's floor.
        floor: u64,
    },
    /// A binding key the policy requires is missing (`UNBOUND_*` bits).
    Unbound {
        /// Which keys are missing.
        missing: u8,
    },
    /// The policy binds the topology to this device, and the device has no
    /// record (`tools/sign/device_provision.py`) to compare with.
    Unprovisioned,
    /// A row declares a cache partition the hardware cannot isolate, under
    /// Kconfig `QOS_PARTITION_REFUSE` (`boot_admission::partition_step`).
    Partition {
        /// The first such row.
        row: u16,
        /// `azos_arch_api::qos::Refusal` code.
        why: u8,
    },
    /// `[storage] root` names another partition than the one the files were
    /// read from.
    BootVolume,
    /// `dtb` names another source of the device tree than the one this boot read.
    DeviceTree,
    /// The device's counter floor cannot be read, so no counter can be shown to be recent
    /// (Kconfig `TOPOLOGY_FLOOR_REFUSE_UNREADABLE`).
    FloorUnreadable,
}

impl SignedRefusal {
    /// The `detail` word of the flight-recorder record: bits 28..31 the step
    /// that refused (1 incomplete, 2 too large, 3 signature, 4 parse,
    /// 5 admission, 6 huge leaves, 7 SCHED.TOM hash, 8 wrong device,
    /// 9 replay, 10 unbound, 11 unprovisioned, 12 partition, 13 boot volume,
    /// 14 device tree, 15 floor unreadable), bits 24..27 the
    /// file (1 CAPS, 2 SCHED, 0 none), bits 0..23 the step's own value: the
    /// `present` mask of an incomplete set, the missing-key bits of an unbound
    /// one, the replayed counter (saturated) of a replay, the file's major
    /// when it is later than the reader's, a partition's row << 8 | why.
    pub const fn code(&self) -> u32 {
        let (step, file, low) = match *self {
            SignedRefusal::Incomplete { present } => (1u32, 0u32, present as u32),
            SignedRefusal::TooLarge(f) => (2, f as u32, 0),
            SignedRefusal::Signature(f, _) => (3, f as u32, 0),
            SignedRefusal::Parse(f, ParseError::FormatTooNew(e)) => (4, f as u32, e.record.major as u32),
            SignedRefusal::Parse(f, _) => (4, f as u32, 0),
            SignedRefusal::Admission(_) => (5, 0, 0),
            SignedRefusal::HugeLeaves => (6, 0, 0),
            SignedRefusal::SchedHashMismatch => (7, SignedFile::Sched as u32, 0),
            SignedRefusal::WrongDevice => (8, SignedFile::Caps as u32, 0),
            SignedRefusal::Replay { counter, .. } => {
                (9, SignedFile::Caps as u32, if counter > 0xFF_FFFF { 0xFF_FFFF } else { counter as u32 })
            }
            SignedRefusal::Unbound { missing } => (10, SignedFile::Caps as u32, missing as u32),
            SignedRefusal::Unprovisioned => (11, 0, 0),
            SignedRefusal::Partition { row, why } => (12, SignedFile::Caps as u32, (row as u32) << 8 | why as u32),
            SignedRefusal::BootVolume => (13, SignedFile::Caps as u32, 0),
            SignedRefusal::DeviceTree => (14, SignedFile::Caps as u32, 0),
            SignedRefusal::FloorUnreadable => (15, 0, 0),
        };
        (step << 28) | (file << 24) | low
    }
}

/// The three files, as read off the volume. The two texts must outlive the
/// topology: every name and target in it borrows from them.
#[derive(Clone, Copy, Debug)]
pub struct SignedFiles<'a> {
    /// `CAPS.TOM`'s bytes.
    pub caps: &'a [u8],
    /// `CAPS.SIG`'s bytes (64 when well formed).
    pub caps_sig: &'a [u8],
    /// `SCHED.TOM`'s bytes.
    pub sched: &'a [u8],
}

/// What the loader checks the binding against, and how strictly. The kernel
/// and the package installer always bind ([`DeviceContext::bound`]); an image
/// with no device record and no floor store (the micro kernel, whose files
/// are linked in) checks the signature and SCHED.TOM's hash only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeviceContext {
    /// This device's id (the device record CONFIG.SIG v2 uses), if any.
    pub device_id: Option<[u8; DEVICE_ID_LEN]>,
    /// The topology counter floor (0: none accepted yet; [`FLOOR_UNKNOWN`]: it cannot be told, and no counter meets it).
    pub floor: u64,
    /// `device` is required and must be this device's id.
    pub bind_device: bool,
    /// `counter` is required and must be at least the floor.
    pub enforce_floor: bool,
}

impl DeviceContext {
    /// `device` and `counter` required, against this device's id and floor.
    pub const fn bound(device_id: Option<[u8; DEVICE_ID_LEN]>, floor: u64) -> Self {
        Self { device_id, floor, bind_device: true, enforce_floor: true }
    }
}

/// The binding checks, in order: SCHED.TOM's hash (always required: it is
/// what authenticates SCHED.TOM), then the device, then the counter. A key the
/// policy does not require is still checked when present, so a file never
/// boots on a device or below a floor it names. `Ok(counter)` is the counter
/// to raise the floor to, if the file has one.
pub fn check_binding(b: &Binding, sched: &[u8], ctx: &DeviceContext) -> Result<Option<u64>, SignedRefusal> {
    let mut missing = 0u8;
    if b.sched_sha256.is_none() {
        missing |= UNBOUND_SCHED;
    }
    if ctx.bind_device && b.device.is_none() {
        missing |= UNBOUND_DEVICE;
    }
    if (ctx.enforce_floor || b.floor_now) && b.counter.is_none() {
        missing |= UNBOUND_COUNTER;
    }
    if missing != 0 {
        return Err(SignedRefusal::Unbound { missing });
    }
    if !cfg!(feature = "topo-sched-hash-canary")
        && b.sched_sha256 != Some(azos_crypto::sha256::sha256(sched))
    {
        return Err(SignedRefusal::SchedHashMismatch);
    }
    if !cfg!(feature = "topo-device-canary") {
        match (b.device, ctx.device_id) {
            (Some(_), None) if ctx.bind_device || !cfg!(feature = "topo-lax-unprovisioned-canary") => {
                return Err(SignedRefusal::Unprovisioned)
            }
            (Some(want), Some(have)) if want != have => return Err(SignedRefusal::WrongDevice),
            _ => {}
        }
    }
    if ctx.floor == FLOOR_UNKNOWN {
        return Err(SignedRefusal::FloorUnreadable);
    }
    if let Some(c) = b.counter {
        if !cfg!(feature = "topo-replay-canary") && c < ctx.floor {
            return Err(SignedRefusal::Replay { counter: c, floor: ctx.floor });
        }
    }
    Ok(b.counter)
}

/// Does the binding of `caps` carry the signed early-floor mark with a counter to raise to? For bytes whose
/// signature the caller has checked.
pub fn floor_mark(caps: &[u8]) -> bool {
    parse_binding(caps).is_ok_and(|b| b.floor_now && b.counter.is_some())
}

/// Verify CAPS.TOM against `key`, check its binding against SCHED.TOM and
/// `ctx`, then parse SCHED.TOM and CAPS.TOM into `topo` (which the caller has
/// emptied). No byte of either file is interpreted before CAPS.SIG has
/// verified, and none of SCHED.TOM before its hash has matched. Returns the
/// counter to raise the floor to, if any.
///
/// Under the `topo-verify-skip-canary` feature the signature check is
/// skipped: the gate's tampered-file row must turn red on such a kernel.
/// `topo-sched-hash-canary`, `topo-device-canary` and `topo-replay-canary`
/// skip the binding checks one by one, for the anti-replay rows.
pub fn fill_signed<'a>(
    topo: &mut Topology<'a>,
    files: &SignedFiles<'a>,
    key: &[u8],
    ctx: &DeviceContext,
) -> Result<Option<u64>, SignedRefusal> {
    fill_signed_at(topo, files, key, ctx, &mut Place::default())
}

/// [`fill_signed`] that leaves in `place` the row and the key the parse was at: after a
/// [`SignedRefusal::Parse`], the ones refused.
pub fn fill_signed_at<'a>(
    topo: &mut Topology<'a>,
    files: &SignedFiles<'a>,
    key: &[u8],
    ctx: &DeviceContext,
    place: &mut Place<'a>,
) -> Result<Option<u64>, SignedRefusal> {
    if !cfg!(feature = "topo-verify-skip-canary") {
        verify_signature(files.caps, files.caps_sig, key)
            .map_err(|e| SignedRefusal::Signature(SignedFile::Caps, e))?;
    }
    let binding = parse_binding_at(files.caps, place).map_err(|e| SignedRefusal::Parse(SignedFile::Caps, e))?;
    let counter = check_binding(&binding, files.sched, ctx)?;
    parse_sched_at(files.sched, topo, place).map_err(|e| SignedRefusal::Parse(SignedFile::Sched, e))?;
    parse_caps_at(files.caps, topo, place).map_err(|e| SignedRefusal::Parse(SignedFile::Caps, e))?;
    Ok(counter)
}

const GENERATION_LEN: usize = 16;

/// Names one admitted policy: the first 16 bytes of the SHA-256 of its
/// `CAPS.TOM` and the counter that file binds (0 when it binds none). A
/// signed byte changed changes the digest; a later signing of the same
/// rows carries a higher counter.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Generation {
    /// The first bytes of `SHA-256(CAPS.TOM)`.
    pub digest: [u8; GENERATION_LEN],
    /// The binding key `counter`.
    pub counter: u64,
}

impl Generation {
    /// The generation of `caps`, bytes whose signature the caller checked
    /// (or the signing host is about to sign). [`generation`] checks it.
    pub fn of(caps: &[u8]) -> Result<Self, ParseError> {
        let counter = parse_binding(caps)?.counter.unwrap_or(0);
        let mut digest = [0u8; GENERATION_LEN];
        digest.copy_from_slice(&azos_crypto::sha256::sha256(caps)[..GENERATION_LEN]);
        Ok(Self { digest, counter })
    }
}

impl core::fmt::Display for Generation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.digest {
            write!(f, "{:02x}", b)?;
        }
        write!(f, ".{}", self.counter)
    }
}

/// The [`Generation`] of a signed pair, after `CAPS.SIG` verifies: a
/// generation never names bytes the key did not sign.
pub fn generation(files: &SignedFiles<'_>, key: &[u8]) -> Result<Generation, SignedRefusal> {
    verify_signature(files.caps, files.caps_sig, key).map_err(|e| SignedRefusal::Signature(SignedFile::Caps, e))?;
    Generation::of(files.caps).map_err(|e| SignedRefusal::Parse(SignedFile::Caps, e))
}

/// The `dtb` key of CAPS.TOM, whose signature has verified, against where this boot's device tree came from (`None`: the machine
/// has none, and the key says nothing about it). A file without the key takes either.
pub fn check_tree(caps: &[u8], in_use: Option<crate::parser::DtbSource>) -> Result<(), SignedRefusal> {
    let binding = parse_binding(caps).map_err(|e| SignedRefusal::Parse(SignedFile::Caps, e))?;
    match (binding.dtb, in_use) {
        (Some(want), Some(have)) if want != have => Err(SignedRefusal::DeviceTree),
        _ => Ok(()),
    }
}

/// [`fill_signed`] then `admission_check`: everything a host tool can check
/// about a signed pair without a machine (`verify_board_volume`, the host
/// suites). The kernel adds its boot admission on top.
pub fn load_signed<'a>(
    topo: &mut Topology<'a>,
    files: &SignedFiles<'a>,
    key: &[u8],
    ctx: &DeviceContext,
) -> Result<Option<u64>, SignedRefusal> {
    let counter = fill_signed(topo, files, key, ctx)?;
    topo.admission_check().map_err(SignedRefusal::Admission)?;
    Ok(counter)
}

/// May `row` start in safe mode given where the boot's topology came from? Only a
/// row of the signed topology that says `safe = true` may; a built-in topology, a
/// refused or a missing set admit none.
pub fn safe_mode_admits(action: SourceAction, row: &crate::types::TaskSpec<'_>) -> bool {
    matches!(action, SourceAction::Signed) && row.safe
}

/// The one question every safe-mode site asks: with the set `minimal` (Kconfig
/// `SAFE_MODE_SET_SIGNED_MINIMAL`), may this row run? The component manager runs so
/// that it can start the `safe` rows; with `minimal` off nothing does.
pub fn safe_set_admits(minimal: bool, action: SourceAction, row: &crate::types::TaskSpec<'_>) -> bool {
    minimal
        && matches!(action, SourceAction::Signed)
        && (row.safe || row.name.as_bytes() == crate::builder::TASK_COMPMGR_IMAGE)
}

/// Which rows the kernel mints launch rights for. Outside safe mode every row;
/// in safe mode only the rows [`safe_set_admits`] accepts, so the component
/// manager holds no right to start a row the safe set does not run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LaunchSet {
    safe_mode: bool,
    minimal: bool,
    signed: bool,
}

impl LaunchSet {
    /// Outside safe mode: nothing is withheld.
    pub const ALL: LaunchSet = LaunchSet { safe_mode: false, minimal: false, signed: false };

    /// The set of a boot: `safe_mode` as recovery decided it, `minimal` from Kconfig
    /// `SAFE_MODE_SET_SIGNED_MINIMAL`, `action` where the topology came from.
    pub const fn new(safe_mode: bool, minimal: bool, action: SourceAction) -> Self {
        LaunchSet { safe_mode, minimal, signed: matches!(action, SourceAction::Signed) }
    }

    /// May `row` run, and so be the target of a launch right?
    pub fn admits(self, row: &crate::types::TaskSpec<'_>) -> bool {
        let action = if self.signed { SourceAction::Signed } else { SourceAction::Builtin };
        !self.safe_mode || safe_set_admits(self.minimal, action, row)
    }

    /// May the row named exactly `name` run? In safe mode a name no row has may not.
    pub fn admits_name(self, topo: &Topology<'_>, name: &[u8]) -> bool {
        !self.safe_mode || topo.tasks().iter().any(|r| r.name.as_bytes() == name && self.admits(r))
    }

    /// Is `cap` a launch right this set does not mint? A `Node` whose target is
    /// no path is seeded as a launch right on an image or a package; a package
    /// or an image no row names is never admitted in safe mode.
    pub fn withholds(self, topo: &Topology<'_>, cap: &crate::types::CapSpec<'_>) -> bool {
        use azos_abi::cap::launch_name::{parse, Target};
        let target = cap.target.as_bytes();
        if cap.kind != azos_abi::cap::CapKind::Node || target.starts_with(b"/") {
            return false;
        }
        match parse(target) {
            Some(Target::Image(name)) => !self.admits_name(topo, name),
            _ => self.safe_mode,
        }
    }

    const fn bits(self) -> u8 {
        (self.safe_mode as u8) | ((self.minimal as u8) << 1) | ((self.signed as u8) << 2)
    }

    const fn from_bits(b: u8) -> Self {
        LaunchSet { safe_mode: b & 1 != 0, minimal: b & 2 != 0, signed: b & 4 != 0 }
    }
}

static LAUNCH_SET: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(LaunchSet::ALL.bits());

/// Fix the boot's launch set; the kernel calls it once safe mode is decided and
/// before any row is seeded.
pub fn set_launch_set(set: LaunchSet) {
    LAUNCH_SET.store(set.bits(), core::sync::atomic::Ordering::Release);
}

/// The launch set in force ([`LaunchSet::ALL`] until the kernel sets one).
pub fn launch_set() -> LaunchSet {
    LaunchSet::from_bits(LAUNCH_SET.load(core::sync::atomic::Ordering::Acquire))
}

/// Does seeding withhold `cap` from a row of `topo` under the launch set in force?
pub fn launch_grant_withheld(topo: &Topology<'_>, cap: &crate::types::CapSpec<'_>) -> bool {
    launch_set().withholds(topo, cap)
}

/// Kconfig `TOPOLOGY_SOURCE` (and `TOPOLOGY_INVALID` under the middle one).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SourcePolicy {
    /// Install the topology built into the image; never read the volume.
    Builtin,
    /// The signed topology when it is present and valid, else the built-in
    /// one. `invalid_halts`: a PRESENT but invalid set halts instead.
    SignedOrBuiltin {
        /// Kconfig `TOPOLOGY_INVALID_HALT`.
        invalid_halts: bool,
    },
    /// The signed topology or nothing: missing or invalid halts.
    SignedRequired,
}

impl SourcePolicy {
    /// The policy this kernel was configured with.
    pub const KCONFIG: SourcePolicy = if azos_limits::TOPOLOGY_SOURCE_SIGNED_REQUIRED {
        SourcePolicy::SignedRequired
    } else if azos_limits::TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN {
        SourcePolicy::SignedOrBuiltin { invalid_halts: azos_limits::TOPOLOGY_INVALID_HALT }
    } else {
        SourcePolicy::Builtin
    };
}

/// What the volume held, as far as the loader got.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Candidate {
    /// None of the four files is on the volume (or there is no volume).
    Absent,
    /// The set is there and was refused.
    Refused(SignedRefusal),
    /// The set verified, parsed and was admitted (and is installed).
    Valid,
}

/// What the boot does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SourceAction {
    /// The signed topology is installed.
    Signed,
    /// Policy `Builtin`: the built-in topology, nothing read, nothing recorded.
    Builtin,
    /// No signed set: the built-in topology, with a warning and a record.
    FallbackMissing,
    /// A signed set was refused: the built-in topology, with an error and a
    /// record.
    FallbackInvalid(SignedRefusal),
    /// No signed set under `SignedRequired`: record and halt.
    HaltMissing,
    /// A signed set was refused and the policy halts: record and halt.
    HaltInvalid(SignedRefusal),
}

// REQ-015
/// The policy table. `Builtin` ignores the candidate (the kernel does not
/// read the volume under it).
pub const fn decide(policy: SourcePolicy, candidate: Candidate) -> SourceAction {
    match (policy, candidate) {
        (SourcePolicy::Builtin, _) => SourceAction::Builtin,
        (_, Candidate::Valid) => SourceAction::Signed,
        (SourcePolicy::SignedOrBuiltin { .. }, Candidate::Absent) => SourceAction::FallbackMissing,
        (SourcePolicy::SignedOrBuiltin { invalid_halts: false }, Candidate::Refused(r)) => {
            SourceAction::FallbackInvalid(r)
        }
        (SourcePolicy::SignedOrBuiltin { invalid_halts: true }, Candidate::Refused(r)) => {
            SourceAction::HaltInvalid(r)
        }
        (SourcePolicy::SignedRequired, Candidate::Absent) => SourceAction::HaltMissing,
        (SourcePolicy::SignedRequired, Candidate::Refused(r)) => SourceAction::HaltInvalid(r),
    }
}
