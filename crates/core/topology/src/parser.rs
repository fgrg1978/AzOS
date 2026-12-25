// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hand-rolled TOML subset parser.
//!
//! This parser accepts only the subset that AZOS topology files use:
//!
//! - Section headers: `[class.NAME]`, `[task.NAME]`, `[sched]`.
//! - Comments: `# anything until end of line`.
//! - Scalars: bare integer, `"quoted string"`, `true` / `false`.
//! - Range: `[int, int]` (used only for `priority_range`).
//! - Array-of-inline-tables (multi-line):
//!
//!   ```toml
//!   caps = [
//!       { kind = "queue", target = "7", perm = "w" },
//!       { kind = "endpoint", target = "gpio.3", perm = "r" },
//!   ]
//!   ```
//!
//! Anything beyond this subset is rejected (`ParseError::Unsupported`).
//! That's deliberate: cert-grade input parsing means **less is more**.
//!
//! ## Implementation
//!
//! Single-pass, line-oriented, with a tiny state machine to handle
//! multi-line arrays. No allocation. No panics. All output strings
//! borrow from the input byte slice.
//!
//! ## Memory cost
//!
//! The capabilities of the row being read go straight to the free end of the topology's pool
//! (`Topology::open_caps`), which the end of its section makes the row's: hundreds of them do
//! not fit a user stack.

use azos_abi::cap::{CapKind, CapPerms};
pub use azos_rings::version::{FormatError, Version};

use crate::types::{
    BuildId, CapSpec, ClassSpec, DegradeSpec, DeviceSpec, Envelope, FirewallSpec, FwAction, FwDir, FwProto, GuestSpec, IpAddr, IpPrefix, LeapEntry, RouteSpec, LOGIN_KEYS, SwapSpec, VolumeSpec, LivepatchSpec, MaybeStr, PatchIsa, PolicyKind, PolicyScope,
    PolicySpec, Preemption, PrincipalKind, RestartPolicy, SchedConfig, PersonalityId, Topology,
    ActivitySpec, ActivityTrigger, Axis, LeaseFallback, AudioDir, AudioSpec, BootChainSpec, DisplaySpec, EffectKind, EnvelopeSpec, FieldbusKind,
    FieldbusSpec, IslandSpec, KeyPurpose, KeySource, KeySpec, MissionSpec, ModelSpec, NicSpec, NumaSpec, RtcSpec,
    TsnSpec, UsbAuthorize, UsbSpec, UserSpec, DeviceAllowSpec, DEVICE_ALLOW_REASON_MAX, DEVICE_ALLOW_ROUTE_MAX,
};
use crate::minors::Minor;
use crate::placement::{Host, PlaceSpec};
use crate::AdmissionError;

mod irq_thread;
mod lex;
mod operator;
mod pressure;
use irq_thread::IrqThreadStage;
use pressure::PressureStage;
mod sensor;
use lex::*;
mod grant;
pub use grant::{dir_letters, grant_keys, grant_reserved_keys, grant_takes_ops, perm_letters, task_endpoint_prefix, wake_grants, wake_source};

/// Errors returned by the parser.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParseError {
    /// Section header missing closing `]`.
    UnterminatedSection,
    /// Section header refers to an unknown top-level kind.
    UnknownSection,
    /// Key-value pair has no `=`.
    MissingEquals,
    /// Value cannot be parsed.
    BadValue,
    /// Value's type does not match the field's expected type.
    TypeMismatch,
    /// Field name is not in the section's schema.
    UnknownField,
    /// String literal not closed.
    UnterminatedString,
    /// Inline table not closed.
    UnterminatedInlineTable,
    /// Array of inline tables not closed.
    UnterminatedArray,
    /// Inline table is missing a required field.
    MissingField,
    /// Inline table field count exceeds [`MAX_INLINE_FIELDS`].
    TooManyInlineFields,
    /// More caps for one task than [`MAX_CAPS_PER_TASK_BUF`].
    TooManyCapsPerTask,
    /// The literal string used for an enum-typed field is unknown.
    UnknownEnumValue,
    /// Identifier or string longer than the configured maximum.
    NameTooLong,
    /// Encountered something the subset does not accept (floats,
    /// multi-section keys, multi-line strings, …).
    Unsupported,
    /// Admission error surfaced from the topology builder.
    Admission(AdmissionError),
    /// Two tasks declare WRITE on the same motor — see [`motor_write_conflict`].
    MotorWriteConflict,
    /// `format = 0` (a file older than 1.0) or a second `format` line.
    UnsupportedFormat,
    /// `format = N` with N above [`CAPS_FORMAT_MAX`]: a major this reader
    /// does not read, refused at its line, before any row is decoded.
    FormatTooNew(FormatError),
    /// A key this parser does not know with the [`OPT_PREFIX`] mark, in a
    /// file of a newer minor, whose value is not one plain scalar: a reader
    /// that drops it cannot tell what it held.
    OptNotScalar,
    /// A `[device.NAME]` key of the effect lease (`lease_period_us`,
    /// `fallback`, `axis`) in a build without Kconfig `EFFECT_LEASES`: the
    /// kernel would ignore the row's lease, so the file is refused instead.
    LeaseKeysOff,
    /// More energy domains, OPPs per domain or idle states per
    /// domain than `azos_energy`'s fixed pools hold.
    TooManyEnergyEntries,
    /// A key this format reserves (`telemetry`, `tripwire`, `ttl`,
    /// `raise_effect`), well formed, that no kernel reads yet:
    /// refused, so a file never asks for something it would not get.
    Reserved,
    /// `raise_effect` names a class below the one the IDL declares for the
    /// op ([`check_effect_raise`]).
    EffectLowered,
    /// `lx_class` in a build without the lx driver environment (Kconfig
    /// `FOREIGN_DRIVERS_LX`): no server of the row's class could ever start,
    /// so the file is refused instead.
    ForeignDriversOff,
    /// The build does not let the firmware supply the device tree (Kconfig `TOPOLOGY_FIRMWARE_DTB`).
    DtbPosture,
    /// `format = 1.6` written as a number: a TOML reader reads it as a float, and 1.10 as 1.1. The
    /// version is a string, `format = "1.6"`.
    FormatWriteAsString,
    /// A package's row named a deferred row and may not take its place.
    FillRefused(crate::install::FillWhy),
}

impl ParseError {
    /// The error as one number for a record (`azos_pkg::Refusal::code` carries
    /// it in its step's value): bits 16..24 the error, bits 0..16 the error's
    /// own value. The numbers are fixed; a new error takes the next one.
    pub const fn code(&self) -> u32 {
        let (error, value): (u32, u32) = match *self {
            ParseError::UnterminatedSection => (1, 0),
            ParseError::UnknownSection => (2, 0),
            ParseError::MissingEquals => (3, 0),
            ParseError::BadValue => (4, 0),
            ParseError::TypeMismatch => (5, 0),
            ParseError::UnknownField => (6, 0),
            ParseError::UnterminatedString => (7, 0),
            ParseError::UnterminatedInlineTable => (8, 0),
            ParseError::UnterminatedArray => (9, 0),
            ParseError::MissingField => (10, 0),
            ParseError::TooManyInlineFields => (11, 0),
            ParseError::TooManyCapsPerTask => (12, 0),
            ParseError::UnknownEnumValue => (13, 0),
            ParseError::NameTooLong => (14, 0),
            ParseError::Unsupported => (15, 0),
            ParseError::Admission(_) => (16, 0),
            ParseError::MotorWriteConflict => (17, 0),
            ParseError::UnsupportedFormat => (18, 0),
            ParseError::LeaseKeysOff => (20, 0),
            ParseError::TooManyEnergyEntries => (21, 0),
            ParseError::FormatTooNew(e) => (22, e.record.major as u32),
            ParseError::OptNotScalar => (23, 0),
            ParseError::Reserved => (24, 0),
            ParseError::EffectLowered => (25, 0),
            ParseError::ForeignDriversOff => (26, 0),
            ParseError::DtbPosture => (27, 0),
            ParseError::FormatWriteAsString => (28, 0),
            ParseError::FillRefused(why) => (29, why as u32),
        };
        error << 16 | value
    }
}

/// The major of the CAPS.TOML this parser reads: 1.
/// a file with no `format = N` line is read as 1.0, `format = 0` is refused
/// as older ([`ParseError::UnsupportedFormat`]) and a later major by name
/// ([`ParseError::FormatTooNew`]). The SCHED.TOML keys carry no format: that
/// file has none, and its hash is bound by the signed CAPS.TOML.
///
/// `format` is the major of the `topology` surface ([`SURFACE`]).
pub const CAPS_FORMAT_MAX: u8 = 1;

/// The minor of [`CAPS_FORMAT_MAX`] this parser reads: the one `format = "major.minor"` carries, 0 for a
/// bare `format = N`; the newest of [`Minor`], which lists each minor and what it adds.
/// A minor adds keys only (a section needs a new major, unless its name was reserved). In a file of a newer minor an unknown key is
/// refused like any other, except when its name starts with [`OPT_PREFIX`] and its value is one plain
/// scalar: then it is skipped. Unknown sections, enum values and cap kinds stay refused. A key of a
/// minor above the file's is refused, never dropped ([`SAFE_ROW_MINOR`], [`REQUIRED_ROW_MINOR`], [`IMAGE_ROW_MINOR`], [`INSTALL_ROW_MINOR`], [`PRESSURE_SECTION_MINOR`], [`ACTUATOR_ROW_MINOR`], [`DEVICE_ALLOW_MINOR`], [`EARLY_FLOOR_MINOR`], [`IRQ_THREAD_MINOR`], [`NET_GRANT_MINOR`], [`CPU_SHARE_ROW_MINOR`], [`FOLDER_CLASSES_MINOR`], [`SIGNER_CLASSES_MINOR`]).
pub const CAPS_FORMAT_MINOR: u16 = 35;

/// The minor from which `measurement` in `[peer.NAME]` is an unknown key.
pub const LEGACY_PEER_MEASUREMENT_BELOW: u16 = Minor::PeerMeasurement.number();

/// The minor that introduced the task key `safe`; a file of an older minor carrying it is refused.
pub const SAFE_ROW_MINOR: u16 = Minor::SafeKey.number();

/// The minor that introduced the task key `required`; a file of an older minor carrying it is refused.
pub const REQUIRED_ROW_MINOR: u16 = Minor::RequiredKey.number();

/// The minor that introduced the task key `image`; a file of an older minor carrying it is refused.
pub const IMAGE_ROW_MINOR: u16 = Minor::ImageKey.number();

/// The minor that introduced the task keys `install` and `filled_by`; a file of an older minor carrying either is refused.
pub const INSTALL_ROW_MINOR: u16 = Minor::InstallKeys.number();

/// The minor that introduced `[storage]`; a file of an older minor carrying it is refused.
pub const STORAGE_ROOT_MINOR: u16 = Minor::StorageSection.number();

/// The minor that introduced `previous`, `sequence`, `accepted`, `handover` and `lost` in `[operator]`; a file of an older minor carrying one is refused.
pub const OPERATOR_ROTATION_MINOR: u16 = Minor::OperatorRotation.number();

/// The minor that introduced `irq.vectors` in `[device.NAME]`; a file of an older minor carrying it is refused.
pub const DEVICE_VECTORS_MINOR: u16 = Minor::IrqVectors.number();

/// The minor that introduced the `[pressure_service]` section; a file of an older minor carrying it is refused.
pub const PRESSURE_SECTION_MINOR: u16 = Minor::PressureSection.number();

/// The minor that introduced the actuator class of a bus grant (`class`) and the periodic actuator keys
/// (`period_us`, `stale_after_us`, `safe_op`); a file of an older minor carrying any of them is refused.
pub const ACTUATOR_ROW_MINOR: u16 = Minor::ActuatorKeys.number();

/// The minor that introduced the `[device_allow.NAME]` section; a file of an older minor carrying it is refused.
pub const DEVICE_ALLOW_MINOR: u16 = Minor::DeviceAllow.number();
/// The minor that introduced the binding key `floor_now`; a file of an older minor carrying it is refused.
pub const EARLY_FLOOR_MINOR: u16 = Minor::EarlyFloor.number();

/// The minor that introduced the `[irq_thread.CLASS]` section; a file of an older minor carrying it is refused.
pub const IRQ_THREAD_MINOR: u16 = Minor::IrqThreads.number();

/// The minor that introduced the grant kind `net`; a file of an older minor carrying it is refused.
pub const NET_GRANT_MINOR: u16 = Minor::NetGrant.number();

/// The minor that introduced `ops = ["NAME", ...]` on a device row; a file of an older minor carrying it is refused.
pub const OPS_CLASS_MINOR: u16 = Minor::DeviceOps.number();

/// The minor from which `perm` on a directory spells its classes; a file of an older minor that grants a directory is refused.
pub const FOLDER_CLASSES_MINOR: u16 = Minor::FolderClasses.number();

/// The minor that introduced the task keys `cpu_weight`, `cpu_max_us` and `cpu_period_us`; a file of an older minor carrying any is refused.
pub const CPU_SHARE_ROW_MINOR: u16 = Minor::CpuShareKeys.number();

/// The minor that introduced `classes` in `[signer.NAME]`; a file of an older minor carrying it is refused.
pub const SIGNER_CLASSES_MINOR: u16 = Minor::SignerClasses.number();

/// The mark of a key a writer lets an older reader of the same major drop:
/// one that grants, limits and trusts nothing, so a row means the same
/// without it. A reader that knows such a key reads it like any other.
pub const OPT_PREFIX: &[u8] = b"opt_";

fn reserved() -> Result<(), ParseError> {
    if cfg!(feature = "topo-reserved-canary") {
        return Ok(());
    }
    Err(ParseError::Reserved)
}

/// The grant field that raises the effect class an op declares in its IDL
/// (`"safe"`, `"reversible"` or `"irreversible"`, the classes of
/// `azos_actuation::kind::Class`). A row may only raise: [`check_effect_raise`].
/// Reserved until the IDL carries `#[effect]`.
pub const EFFECT_RAISE_KEY: &str = "raise_effect";

/// The class a `raise_effect` word names, as the IDL's effect word spells it:
/// the `Class` value plus one, so 0 stays "undeclared".
pub const fn effect_class_word(word: &[u8]) -> Option<u8> {
    match word {
        b"safe" => Some(1),
        b"reversible" => Some(2),
        b"irreversible" => Some(3),
        _ => None,
    }
}

/// May a row ask `row` of an op whose IDL declares `declared` (both as
/// [`effect_class_word`] spells them, 0 = undeclared)? A row only raises: the
/// same class or a higher one passes, a lower one is [`ParseError::EffectLowered`].
pub const fn check_effect_raise(declared: u8, row: u8) -> Result<(), ParseError> {
    if row == 0 || (row < declared && !cfg!(feature = "topo-effect-lower-canary")) {
        return Err(ParseError::EffectLowered);
    }
    Ok(())
}

/// The surface a [`FormatError`] of CAPS.TOML names.
pub const SURFACE: &str = "topology";

/// `major.minor` of the CAPS.TOML this parser writes and reads.
pub const VERSION_OF: Version = Version::new(CAPS_FORMAT_MAX as u16, CAPS_FORMAT_MINOR);

/// The top-level keys of a CAPS.TOML that bind the signed file to one
/// device, to a counter the device never lets go backwards, and to the exact
/// SCHED.TOML it was signed with (TOPOSIGN). They sit inside the
/// signed bytes, so CAPS.SIG covers them; the sidecar format is unchanged.
///
/// ```toml
/// format = 1
/// device = "1b5a0a5b3f7d6a54263091faf0027124"   # 16 bytes, hex
/// counter = 2                                     # >= 1
/// floor_now = true                                # optional; needs counter
/// sched_sha256 = "<64 hex>"                       # SHA-256 of SCHED.TOML
/// ```
///
/// Each key at most once, before the first section; a malformed value is a
/// parse error, never a missing key. Whether a missing key is acceptable is
/// the loader's policy (`crate::signed`), not the parser's.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Binding {
    /// Major of `format` (1 when absent).
    pub format: u8,
    /// Minor of `format` (0 when absent, including the legacy spelling).
    pub minor: u16,
    /// `device = "<32 hex>"`.
    pub device: Option<[u8; crate::device_record::DEVICE_ID_LEN]>,
    /// `counter = N`, never 0.
    pub counter: Option<u64>,
    /// `floor_now = true`: the signed file asks for the counter floor to rise when it is admitted, not at boot-good.
    pub floor_now: bool,
    /// `sched_sha256 = "<64 hex>"`.
    pub sched_sha256: Option<[u8; 32]>,
    /// Explicit source of the device tree, if declared.
    pub dtb: Option<DtbSource>,
}

/// The signed topology's device tree source.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DtbSource {
    /// Device tree embedded in the signed image.
    Image,
    /// Device tree supplied by firmware.
    Firmware,
}

impl DtbSource {
    /// The spelling in the topology header.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Firmware => "firmware",
        }
    }
}

/// Read only the top-level lines of a CAPS.TOML (those before its first
/// section): `format` and the [`Binding`] keys. Run on verified bytes, before
/// SCHED.TOML is parsed: the loader needs `sched_sha256` to authenticate it.
pub fn parse_binding(input: &[u8]) -> Result<Binding, ParseError> {
    parse_binding_for_posture(input, !azos_limits::TOPOLOGY_FIRMWARE_DTB)
}

/// [`parse_binding`] with an explicit policy: `hardened` refuses `dtb = firmware`.
pub fn parse_binding_for_posture(input: &[u8], hardened: bool) -> Result<Binding, ParseError> {
    let mut b = Binding { format: 1, ..Binding::default() };
    let mut declared = Declared::default();
    let mut rest: &[u8] = input;
    while !rest.is_empty() {
        let (line, next) = take_line(rest);
        rest = next;
        let mut effective = line;
        if let Some(idx) = find_comment_start(effective) {
            effective = &effective[..idx];
        }
        let effective = trim_trailing_ws(skip_inline_ws(effective));
        if effective.is_empty() {
            continue;
        }
        if parse_section_line(effective)?.is_some() {
            break;
        }
        top_level_line(effective, &mut b, &mut declared, hardened)?;
    }
    Ok(b)
}

/// Which version lines a CAPS.TOML has shown so far.
#[derive(Clone, Copy, Default)]
struct Declared {
    format: bool,
}

/// One line before the first section of a CAPS.TOML: `format = N` or `format = "N.M"` (once, the
/// major this parser reads), or a [`Binding`] key (once). Any other key is an unknown key, and nothing may
/// come before the `format` line.
fn top_level_line(line: &[u8], b: &mut Binding, declared: &mut Declared, hardened: bool) -> Result<(), ParseError> {
    if let Some((n, minor)) = parse_format_line(line)? {
        if declared.format || n == 0 {
            return Err(ParseError::UnsupportedFormat);
        }
        if n > CAPS_FORMAT_MAX as u64 && !cfg!(feature = "topo-major-newer-canary") {
            let major = u16::try_from(n).unwrap_or(u16::MAX);
            return Err(ParseError::FormatTooNew(FormatError { surface: SURFACE, reader: VERSION_OF, record: Version::new(major, minor.unwrap_or(0)) }));
        }
        b.format = n.min(u8::MAX as u64) as u8;
        declared.format = true;
        b.minor = minor.unwrap_or(0);
        return Ok(());
    }
    let Ok((key, after)) = take_ident(line) else {
        return Err(ParseError::UnknownField);
    };
    if key != b"device" && key != b"counter" && key != b"sched_sha256" && key != b"dtb" && key != b"tpm_anchor" && key != b"floor_now" {
        return unknown_key(line, b);
    }
    if key == b"floor_now" && !Minor::EarlyFloor.read_by(b.minor) {
        return Err(ParseError::UnknownField);
    }
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    let after = skip_inline_ws(&after[1..]);
    match key {
        b"device" => {
            let (v, tail) = parse_quoted_string(after, 2 * crate::device_record::DEVICE_ID_LEN)?;
            if b.device.is_some() || !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            b.device = Some(parse_hex::<{ crate::device_record::DEVICE_ID_LEN }>(v)?);
        }
        b"counter" => {
            let (n, tail) = parse_unsigned_int(after)?;
            if b.counter.is_some() || n == 0 || !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            b.counter = Some(n);
        }
        b"tpm_anchor" => return Err(ParseError::Reserved),
        b"floor_now" => {
            let Some(tail) = strip_prefix(after, b"true") else {
                return Err(ParseError::BadValue);
            };
            if b.floor_now || !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            b.floor_now = true;
        }
        b"dtb" => {
            if b.dtb.is_some() {
                return Err(ParseError::BadValue);
            }
            b.dtb = Some(match quoted_only(after, 8).unwrap_or(after) {
                b"image" => DtbSource::Image,
                b"firmware" if !hardened => DtbSource::Firmware,
                b"firmware" => return Err(ParseError::DtbPosture),
                _ => return Err(ParseError::UnknownEnumValue),
            });
        }
        _ => {
            let (v, tail) = parse_quoted_string(after, 64)?;
            if b.sched_sha256.is_some() || !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            b.sched_sha256 = Some(parse_hex::<32>(v)?);
        }
    }
    Ok(())
}

/// Two tasks that both declare WRITE on one motor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MotorWriteConflict {
    /// The motor id both declarations resolve to.
    pub motor_id: u32,
    /// Index into [`Topology::tasks`] of the first task declaring WRITE.
    pub first_task: usize,
    /// Index of the second.
    pub second_task: usize,
}

/// The first pair of tasks declaring WRITE on the same motor, if any.
///
/// **One writer per motor**. A motor is commanded by one task;
/// a second holder of WRITE is a second source of commands the first cannot
/// see, and nothing downstream arbitrates between them. The capability model
/// grants at boot and never delegates, so the topology is the one place the
/// rule can be stated whole.
///
/// The motor id is read the way `azos_ipc::cap_seed::seed_one_cap` reads
/// it — `"motor."` then Rust's `u32` parse — so `motor.00` and `motor.+0` are
/// the same motor as `motor.0`, as they are once minted. Comparing target
/// strings would let one motor through under two spellings. A target that does
/// not parse mints nothing and conflicts with nothing. One task declaring the
/// same motor twice is one writer.
pub fn motor_write_conflict(topology: &Topology<'_>) -> Option<MotorWriteConflict> {
    let tasks = topology.tasks();
    for (a, first) in tasks.iter().enumerate() {
        for cap in topology.caps_of(first) {
            let Some(id) = motor_write_id(cap) else { continue };
            for (b, second) in tasks.iter().enumerate().skip(a + 1) {
                if topology.caps_of(second).iter().any(|c| motor_write_id(c) == Some(id)) {
                    return Some(MotorWriteConflict { motor_id: id, first_task: a, second_task: b });
                }
            }
        }
    }
    None
}

/// The first task holding `WRITE` on the `flight` endpoint without `WRITE` on
/// both wheels of the drivetrain, if any.
///
/// **Flight is pair-wide** (the console's `flight arm` rule): arming
/// the flight controller and the ESCs is authority over every motor, so only
/// the row that may command the whole drivetrain may hold the endpoint's
/// `WRITE`. The endpoint is a kernel-hosted interface and no longer shares a
/// kind with the motors, so the topology is where the old pair check lives.
/// A `READ`-only grant arms nothing and is free.
pub fn flight_without_drivetrain(topology: &Topology<'_>) -> Option<usize> {
    for (t, task) in topology.tasks().iter().enumerate() {
        let caps = topology.caps_of(task);
        let flies = caps.iter().any(|c| {
            c.kind == CapKind::Endpoint && c.perms.contains(CapPerms::WRITE) && c.target.as_str() == "flight"
        });
        if flies && !(0..2).all(|id| caps.iter().any(|c| motor_write_id(c) == Some(id))) {
            return Some(t);
        }
    }
    None
}

/// The wheel a WRITE-bearing `motor.<wheel>` endpoint grant names; `None` for
/// anything else (other kinds, other interfaces, a `READ`-only grant).
fn motor_write_id(cap: &CapSpec<'_>) -> Option<u32> {
    if cap.kind != CapKind::Endpoint || !cap.perms.contains(CapPerms::WRITE) {
        return None;
    }
    let digits = cap.target.as_str().strip_prefix("motor.")?;
    digits.parse::<u32>().ok()
}

impl From<AdmissionError> for ParseError {
    fn from(e: AdmissionError) -> Self {
        ParseError::Admission(e)
    }
}

// ──────────────────────────────────────────────────────────────────────────
// Tiny lexer helpers (operate on byte slices)
// ──────────────────────────────────────────────────────────────────────────

/// A quoted hex string of exactly `2 * N` digits with nothing after it.
fn hex_only<const N: usize>(value: &[u8]) -> Result<[u8; N], ParseError> {
    parse_hex::<N>(quoted_only(value, 2 * N)?)
}

// ──────────────────────────────────────────────────────────────────────────
// Section detection
// ──────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Section<'a> {
    Class(&'a [u8]),
    Task(&'a [u8]),
    Sched,
    /// `[operator]` — W2-B5: the e-stop release-authority public key.
    /// Declared in `CAPS.TOML` (it is a capability-adjacent authority, not
    /// a scheduler parameter), so `parse_sched` skips it the same way it
    /// already skips `Task`.
    Operator,
    /// `[storage]`: the partition the files are signed for. CAPS.TOML owns it; `parse_sched` skips it.
    Storage,
    /// `[pipeline.NAME]` — a data path and the DMA pool it
    /// needs (`dma_kb`). CAPS.TOML owns it; `parse_sched` skips it.
    Pipeline(&'a [u8]),
    /// `[device.NAME]` — what the hardware bus does with the
    /// devices `match` selects. CAPS.TOML owns it; `parse_sched` skips it.
    Device(&'a [u8]),
    /// `[signer.NAME]` — a package author the device admits and the
    /// ceiling of what the author's packages may ask for. CAPS.TOML owns it;
    /// `parse_sched` skips it.
    Signer(&'a [u8]),
    /// `[peer.NAME]` — a class of remote nodes (`nodes = [2, 3]`).
    /// CAPS.TOML owns it; `parse_sched` skips it.
    Peer(&'a [u8]),
    /// `[policy.NAME]` — a limit on a Domain and, with `scope =
    /// "subtree"`, its descendants. CAPS.TOML owns it; `parse_sched` skips it.
    Policy(&'a [u8]),
    /// `[livepatch.NAME]` — the admission of one signed kernel
    /// patch blob. CAPS.TOML owns it; `parse_sched` skips it.
    Livepatch(&'a [u8]),
    /// `[degrade.NAME]` — a battery threshold and the degrade level
    /// it enters. CAPS.TOML owns it; `parse_sched` skips it.
    Degrade(&'a [u8]),
    /// `[clock]` — the PTP domain and the TAI-UTC table. CAPS.TOML
    /// owns it; `parse_sched` skips it.
    Clock,
    /// `[swap.NAME]` — a swap area on a partition. CAPS.TOML owns
    /// it; `parse_sched` skips it.
    Swap(&'a [u8]),
    /// `[login.NAME]` — an SSH account and its public keys. CAPS.TOML
    /// owns it; `parse_sched` skips it.
    Login(&'a [u8]),
    /// `[volume.NAME]` — an azvol native volume and its mount point.
    /// CAPS.TOML owns it; `parse_sched` skips it.
    Volume(&'a [u8]),
    /// `[guest.NAME]` — a virtual machine. CAPS.TOML owns it;
    /// `parse_sched` skips it.
    Guest(&'a [u8]),
    /// `[route.NAME]` — a static route. CAPS.TOML owns it;
    /// `parse_sched` skips it.
    Route(&'a [u8]),
    /// `[firewall.NAME]` — a packet filter rule. CAPS.TOML owns it;
    /// `parse_sched` skips it.
    Firewall(&'a [u8]),
    /// A [`Kind8`] section, named or (`mission`, `rtc`) not.
    /// CAPS.TOML owns it; `parse_sched` skips it.
    V8(Kind8, &'a [u8]),
    /// `[energy]` — the energy mode. SCHED.TOML owns it
    /// ([`parse_energy`]); CAPS.TOML skips it.
    Energy,
    /// `[energy.domain.NAME]` — one performance domain of the
    /// energy model. SCHED.TOML owns it; CAPS.TOML skips it.
    EnergyDomain,
}

/// The sections of [`Kind8`]. `mission` and `rtc` are written alone;
/// the others as `[kind.NAME]`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind8 {
    Tsn,
    Fieldbus,
    Audio,
    Display,
    User,
    Key,
    Mission,
    PressureService,
    BootChain,
    Island,
    Activity,
    Numa,
    Envelope,
    Rtc,
    Nic,
    Model,
    Usb,
    Sensor,
    Geofence,
    DeviceAllow,
    IrqThread,
}

impl Kind8 {
    /// The `[kind.NAME]` sections: the word before the dot.
    const NAMED: [(&'static [u8], Kind8); 17] = [
        (b"tsn.", Kind8::Tsn),
        (b"fieldbus.", Kind8::Fieldbus),
        (b"audio.", Kind8::Audio),
        (b"display.", Kind8::Display),
        (b"user.", Kind8::User),
        (b"key.", Kind8::Key),
        (b"boot_chain.", Kind8::BootChain),
        (b"island.", Kind8::Island),
        (b"activity.", Kind8::Activity),
        (b"numa.", Kind8::Numa),
        (b"envelope.", Kind8::Envelope),
        (b"nic.", Kind8::Nic),
        (b"model.", Kind8::Model),
        (b"usb.", Kind8::Usb),
        (b"sensor.", Kind8::Sensor),
        (b"device_allow.", Kind8::DeviceAllow),
        (b"irq_thread.", Kind8::IrqThread),
    ];
}

/// The section name a later federation design takes for foreign issuers.
/// Reserved with no fields: any `[[issuer]]` is refused as [`ParseError::Reserved`].
const ISSUER_SECTION: &[u8] = b"[[issuer]]";

/// If `line` is a section header `[...]`, return the parsed Section.
fn parse_section_line(line: &[u8]) -> Result<Option<Section<'_>>, ParseError> {
    let trimmed = skip_inline_ws(line);
    if trimmed.is_empty() || trimmed[0] != b'[' {
        return Ok(None);
    }
    if let Some(rest) = strip_prefix(trimmed, ISSUER_SECTION) {
        let tail = skip_inline_ws(rest);
        if tail.is_empty() || tail[0] == b'#' {
            if cfg!(feature = "issuer-accept-canary") {
                return Ok(Some(Section::Operator));
            }
            return Err(ParseError::Reserved);
        }
    }
    // Find closing ']' on the same line.
    let body = &trimmed[1..];
    let mut close = 0;
    while close < body.len() && body[close] != b']' {
        close += 1;
    }
    if close >= body.len() {
        return Err(ParseError::UnterminatedSection);
    }
    let inner = &body[..close];
    // Whatever follows ']' must be only ws / comment.
    let trailing = skip_inline_ws(&body[close + 1..]);
    if !trailing.is_empty() && trailing[0] != b'#' {
        return Err(ParseError::Unsupported);
    }

    // Parse `class.NAME` / `task.NAME` / `sched`.
    let inner = skip_inline_ws(inner);
    if let Some(name) = strip_prefix(inner, b"class.") {
        let name = trim_trailing_ws(name);
        if name.is_empty() || name.len() > crate::types::MAX_TASK_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }
        Ok(Some(Section::Class(name)))
    } else if let Some(name) = strip_prefix(inner, b"task.") {
        let name = trim_trailing_ws(name);
        if name.is_empty() || name.len() > crate::types::MAX_TASK_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }
        Ok(Some(Section::Task(name)))
    } else if let Some(name) = strip_prefix(inner, b"pipeline.") {
        let name = trim_trailing_ws(name);
        if name.is_empty() || name.len() > crate::types::MAX_TASK_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }
        Ok(Some(Section::Pipeline(name)))
    } else if let Some(name) = strip_prefix(inner, b"device.") {
        let name = trim_trailing_ws(name);
        if name.is_empty() || name.len() > crate::types::MAX_TASK_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }
        Ok(Some(Section::Device(name)))
    } else if let Some(name) = strip_prefix(inner, b"signer.") {
        let name = trim_trailing_ws(name);
        if name.is_empty() || name.len() > crate::types::MAX_TASK_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }
        Ok(Some(Section::Signer(name)))
    } else if let Some(name) = strip_prefix(inner, b"peer.") {
        let name = trim_trailing_ws(name);
        if name.is_empty() || name.len() > crate::types::MAX_TASK_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }
        Ok(Some(Section::Peer(name)))
    } else if let Some(name) = strip_prefix(inner, b"policy.") {
        Ok(Some(Section::Policy(row_name(name)?)))
    } else if let Some(name) = strip_prefix(inner, b"livepatch.") {
        Ok(Some(Section::Livepatch(row_name(name)?)))
    } else if let Some(name) = strip_prefix(inner, b"degrade.") {
        Ok(Some(Section::Degrade(row_name(name)?)))
    } else if let Some(name) = strip_prefix(inner, b"energy.domain.") {
        let name = trim_trailing_ws(name);
        if name.is_empty() || name.len() > crate::types::MAX_TASK_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }
        Ok(Some(Section::EnergyDomain))
    } else if let Some(name) = strip_prefix(inner, b"swap.") {
        Ok(Some(Section::Swap(row_name(name)?)))
    } else if let Some(name) = strip_prefix(inner, b"login.") {
        Ok(Some(Section::Login(row_name(name)?)))
    } else if let Some(name) = strip_prefix(inner, b"volume.") {
        Ok(Some(Section::Volume(row_name(name)?)))
    } else if let Some(name) = strip_prefix(inner, b"guest.") {
        Ok(Some(Section::Guest(row_name(name)?)))
    } else if let Some(name) = strip_prefix(inner, b"route.") {
        Ok(Some(Section::Route(row_name(name)?)))
    } else if let Some(name) = strip_prefix(inner, b"firewall.") {
        Ok(Some(Section::Firewall(row_name(name)?)))
    } else if let Some((kind, name)) = Kind8::NAMED.iter().find_map(|(w, k)| strip_prefix(inner, w).map(|n| (*k, n))) {
        Ok(Some(Section::V8(kind, row_name(name)?)))
    } else if trim_trailing_ws(inner) == b"storage" {
        Ok(Some(Section::Storage))
    } else if inner.starts_with(b"image.") {
        Err(ParseError::Reserved)
    } else if trim_trailing_ws(inner) == b"mission" {
        Ok(Some(Section::V8(Kind8::Mission, &[])))
    } else if trim_trailing_ws(inner) == b"pressure_service" {
        Ok(Some(Section::V8(Kind8::PressureService, &[])))
    } else if trim_trailing_ws(inner) == b"rtc" {
        Ok(Some(Section::V8(Kind8::Rtc, &[])))
    } else if trim_trailing_ws(inner) == b"geofence" {
        Ok(Some(Section::V8(Kind8::Geofence, &[])))
    } else if trim_trailing_ws(inner) == b"clock" {
        Ok(Some(Section::Clock))
    } else if trim_trailing_ws(inner) == b"energy" {
        Ok(Some(Section::Energy))
    } else if trim_trailing_ws(inner) == b"sched" {
        Ok(Some(Section::Sched))
    } else if trim_trailing_ws(inner) == b"operator" {
        Ok(Some(Section::Operator))
    } else {
        Err(ParseError::UnknownSection)
    }
}

/// The NAME of a `[kind.NAME]` section: not empty, at most
/// `MAX_TASK_NAME_LEN` bytes. Its alphabet is the row's to check
/// (`Topology::push_*`).
fn row_name(name: &[u8]) -> Result<&[u8], ParseError> {
    let name = trim_trailing_ws(name);
    if name.is_empty() || name.len() > crate::types::MAX_TASK_NAME_LEN {
        return Err(ParseError::NameTooLong);
    }
    Ok(name)
}

fn strip_prefix<'a>(s: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if s.len() >= prefix.len() && &s[..prefix.len()] == prefix {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn trim_trailing_ws(s: &[u8]) -> &[u8] {
    let mut end = s.len();
    while end > 0 && is_ws(s[end - 1]) {
        end -= 1;
    }
    &s[..end]
}

// ──────────────────────────────────────────────────────────────────────────
// Inline-table parsing (for caps array)
// ──────────────────────────────────────────────────────────────────────────

/// One inline-table field as a (key, value) pair, used during parsing.
#[derive(Clone, Copy, Debug)]
enum InlineValue<'a> {
    Str(&'a [u8]),
    Int(u64),
    Bool(bool),
    /// `[...]`: the text between the brackets.
    List(&'a [u8]),
}

/// Maximum fields per inline table — over-provisioned for forward-compat
/// (Kconfig `TOPOLOGY_INLINE_FIELDS_MAX`).
const MAX_INLINE_FIELDS: usize = azos_limits::TOPOLOGY_INLINE_FIELDS_MAX;

/// Parse one `{ k = v, k = v, ... }` block. Returns the consumed bytes.
fn parse_inline_table<'a>(
    input: &'a [u8],
) -> Result<([(MaybeStr<'a>, InlineValue<'a>); MAX_INLINE_FIELDS], usize, &'a [u8]), ParseError>
{
    let r = skip_inline_ws(input);
    if r.is_empty() || r[0] != b'{' {
        return Err(ParseError::BadValue);
    }
    let mut r = &r[1..];
    let mut fields: [(MaybeStr<'a>, InlineValue<'a>); MAX_INLINE_FIELDS] =
        [(MaybeStr::from_bytes(&[]), InlineValue::Bool(false)); MAX_INLINE_FIELDS];
    let mut len = 0usize;
    loop {
        r = skip_inline_ws(r);
        if r.is_empty() {
            return Err(ParseError::UnterminatedInlineTable);
        }
        if r[0] == b'}' {
            return Ok((fields, len, &r[1..]));
        }
        if len >= MAX_INLINE_FIELDS {
            return Err(ParseError::TooManyInlineFields);
        }
        let (key_bytes, after) = take_ident(r)?;
        if key_bytes.len() > crate::types::MAX_TASK_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }
        let after = skip_inline_ws(after);
        if !after.starts_with(b"=") {
            return Err(ParseError::MissingEquals);
        }
        let after = skip_inline_ws(&after[1..]);
        // Value: string | int | bool | list
        let (value, after) = if after.starts_with(b"[") {
            let end = after.iter().position(|&b| b == b']').ok_or(ParseError::UnterminatedInlineTable)?;
            (InlineValue::List(&after[1..end]), &after[end + 1..])
        } else if after.starts_with(b"\"") {
            let (s, rest) = parse_quoted_string(after, crate::types::MAX_TARGET_LEN)?;
            (InlineValue::Str(s), rest)
        } else if after.starts_with(b"true") || after.starts_with(b"false") {
            let (b, rest) = parse_bool(after)?;
            (InlineValue::Bool(b), rest)
        } else {
            let (n, rest) = parse_unsigned_int(after)?;
            (InlineValue::Int(n), rest)
        };
        fields[len] = (MaybeStr::from_bytes(key_bytes), value);
        len += 1;
        let after = skip_inline_ws(after);
        if after.starts_with(b",") {
            r = &after[1..];
            continue;
        }
        if after.starts_with(b"}") {
            return Ok((fields, len, &after[1..]));
        }
        return Err(ParseError::UnterminatedInlineTable);
    }
}

/// The classes of `names` (`"PM", "PCI_CFG"`) on a capability of `kind` as a mask, bit n for class n. The list names
/// something, names it once, and names no escape class.
fn class_mask(kind: u8, names: &[u8]) -> Result<u64, ParseError> {
    use azos_abi::cap::registry::op_class::{class_of, grantable};
    let mut mask = 0u64;
    for item in names.split(|&b| b == b',') {
        let item = skip_inline_ws(item);
        let item = &item[..item.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(0, |p| p + 1)];
        let word = item.strip_prefix(b"\"").and_then(|r| r.strip_suffix(b"\"")).ok_or(ParseError::TypeMismatch)?;
        let class = class_of(kind, word).ok_or(ParseError::UnknownEnumValue)?;
        if !grantable(kind, class) || mask & (1u64 << class) != 0 {
            return Err(ParseError::BadValue);
        }
        mask |= 1u64 << class;
    }
    Ok(mask)
}

/// The kind of capability a device row mints, whose op classes `ops` names: a NIC queue for `nicq.*`, otherwise a device.
/// `None` for a grant of any other kind.
pub fn grant_class_kind(kind: CapKind, target: &[u8]) -> Option<u8> {
    match kind {
        CapKind::Device if target.starts_with(b"nicq.") => Some(CapKind::Queue as u8),
        CapKind::Device => Some(CapKind::Device as u8),
        _ => None,
    }
}

/// Convert a parsed inline table into a `CapSpec`.
fn cap_spec_from_inline<'a>(
    fields: &[(MaybeStr<'a>, InlineValue<'a>)],
) -> Result<(CapSpec<'a>, Option<(crate::types::WakeKind, MaybeStr<'a>)>), ParseError> {
    let mut kind: Option<CapKind> = None;
    let mut letters: Option<&'a [u8]> = None;
    let mut target: Option<MaybeStr<'a>> = None;
    // whether this grant carries `DELEGATE`
    // (`DUP` and `TRANSFER`: transferable via `move_cap`). Defaults to `false` below — a row
    // transfers authority only when it says so, never by omission.
    let mut transfer: Option<bool> = None;
    // The ops of a kernel-hosted interface the grant is limited to (bit n = the
    // op numbered n); absent, every op.
    let mut ops: Option<u64> = None;
    // `ops = ["PM", ...]` on a device row: op classes by name, resolved once the kind and target are known.
    let mut class_names: Option<&'a [u8]> = None;
    // `class = "actuator"`: the device behind an I2C or SPI grant moves something in the world.
    let mut actuator = false;
    // Reserved keys, well formed: refused once the whole grant is known.
    let mut tripwire = false;
    let mut thaws: Option<&'a [u8]> = None;
    let mut is_reserved = false;
    for (k, v) in fields {
        match k.as_str() {
            "tripwire" => match v {
                InlineValue::Bool(b) => tripwire = *b,
                _ => return Err(ParseError::TypeMismatch),
            },
            "thaws" => match v {
                InlineValue::Str(row) if !row.is_empty() && row.len() <= crate::types::MAX_TASK_NAME_LEN => thaws = Some(row),
                InlineValue::Str(_) => return Err(ParseError::BadValue),
                _ => return Err(ParseError::TypeMismatch),
            },
            "label" => match v {
                InlineValue::Str(_) => is_reserved = true,
                _ => return Err(ParseError::TypeMismatch),
            },
            "ttl" => match v {
                InlineValue::Int(n) if *n != 0 => is_reserved = true,
                InlineValue::Int(_) => return Err(ParseError::BadValue),
                _ => return Err(ParseError::TypeMismatch),
            },
            // Where the server must live, in the words of a driver row.
            "place" => match v {
                InlineValue::Str(w) if matches!(&w[..], b"kernel" | b"ring3" | b"remote") => is_reserved = true,
                InlineValue::Str(_) => return Err(ParseError::UnknownEnumValue),
                _ => return Err(ParseError::TypeMismatch),
            },
            EFFECT_RAISE_KEY => match v {
                InlineValue::Str(w) => {
                    effect_class_word(w).ok_or(ParseError::UnknownEnumValue)?;
                    is_reserved = true;
                }
                _ => return Err(ParseError::TypeMismatch),
            },
            "kind" => {
                let s = match v {
                    InlineValue::Str(s) => *s,
                    _ => return Err(ParseError::TypeMismatch),
                };
                kind = Some(parse_cap_kind(s)?);
            }
            "perm" | "perms" => {
                let s = match v {
                    InlineValue::Str(s) => *s,
                    _ => return Err(ParseError::TypeMismatch),
                };
                letters = Some(s);
            }
            "target" | "resource" => {
                let s = match v {
                    InlineValue::Str(s) => *s,
                    _ => return Err(ParseError::TypeMismatch),
                };
                target = Some(MaybeStr::from_bytes(s));
            }
            "transfer" => {
                let b = match v {
                    InlineValue::Bool(b) => *b,
                    _ => return Err(ParseError::TypeMismatch),
                };
                transfer = Some(b);
            }
            "class" => match v {
                InlineValue::Str(word) if **word == *b"actuator" => actuator = true,
                InlineValue::Str(_) => return Err(ParseError::UnknownEnumValue),
                _ => return Err(ParseError::TypeMismatch),
            },
            "ops" => {
                // 0 would read as "no op" and mean "every op": refused.
                match v {
                    InlineValue::Int(n) if *n != 0 => ops = Some(*n),
                    InlineValue::Int(_) => return Err(ParseError::BadValue),
                    InlineValue::List(names) => class_names = Some(*names),
                    _ => return Err(ParseError::TypeMismatch),
                }
            }
            _ => return Err(ParseError::UnknownField),
        }
    }
    let kind = kind.ok_or(ParseError::MissingField)?;
    if tripwire {
        if kind != CapKind::Node {
            return Err(ParseError::BadValue);
        }
        is_reserved = true;
    }
    let letters = letters.unwrap_or(b"r");
    let target = target.unwrap_or(MaybeStr::from_bytes(&[]));
    if kind == CapKind::Node && target.as_bytes().starts_with(b"/") {
        let spec = grant::folder(target, letters, transfer == Some(true), ops.is_some() || class_names.is_some() || actuator || thaws.is_some())?;
        return if is_reserved { reserved().map(|()| (spec, None)) } else { Ok((spec, None)) };
    }
    let perms = grant::cap_perms(letters)?;
    // The row a wake source thaws out of a system suspend. A wake source is
    // an interrupt the row is granted, or the kernel input drivers' stream,
    // whose interrupts the kernel takes.
    let wake = match thaws {
        None => None,
        Some(root) => {
            let source = wake_source(kind, target.as_bytes()).ok_or(ParseError::BadValue)?;
            if !azos_limits::SUSPEND_FREEZER {
                return Err(ParseError::Unsupported);
            }
            Some((source, MaybeStr::from_bytes(root)))
        }
    };
    // the drivetrain's endpoints (`motor.<wheel>`)
    // exist only in a build with the actuation profile. The seeder refuses
    // them too, but a refusal at parse time tells the OPERATOR that this
    // topology asks for something this build cannot honour, instead of the
    // drivetrain task getting no capabilities at boot with no indication why.
    #[cfg(not(feature = "profile-actuation"))]
    if kind == CapKind::Endpoint && target.as_str().strip_prefix("motor").is_some_and(|r| r.is_empty() || r.starts_with('.')) {
        return Err(ParseError::UnknownEnumValue);
    }
    // A node that is not a directory tree is a launch grant (EXEC on one image or one package) or a swap grant
    // (`swap.NAME`, WRITE alone). Anything else would be seeded to nothing at boot.
    if kind == CapKind::Node
        && !target.as_bytes().starts_with(b"/")
        && !azos_abi::cap::node_grant_ok(target.as_str(), perms, transfer.unwrap_or(false))
    {
        return Err(ParseError::BadValue);
    }
    let transfer = transfer.unwrap_or(false);
    if kind == CapKind::Net && (perms != CapPerms::RW || transfer || azos_abi::net::grant::parse(target.as_bytes()).is_none()) {
        return Err(ParseError::BadValue);
    }
    let mut ops = ops.unwrap_or(0);
    if let Some(names) = class_names {
        if ops != 0 {
            return Err(ParseError::BadValue);
        }
        ops = class_mask(grant_class_kind(kind, target.as_bytes()).ok_or(ParseError::BadValue)?, names)?;
        if cfg!(feature = "topo-ops-names-dropped-canary") {
            ops = 0;
        }
    }
    if ops != 0 && !grant_takes_ops(kind, target.as_bytes()) && class_names.is_none() {
        return Err(ParseError::BadValue);
    }
    if is_reserved {
        reserved()?;
    }
    let spec = CapSpec { kind, perms, target, transfer, actuator, ops };
    // The class names a device the bus proxy can tell apart: a grant of anything else has none to mark.
    if actuator && !spec.is_bus_device() {
        return Err(ParseError::BadValue);
    }
    Ok((spec, wake))
}

pub(crate) fn parse_cap_kind(s: &[u8]) -> Result<CapKind, ParseError> {
    let s = core::str::from_utf8(s).map_err(|_| ParseError::Unsupported)?;
    // One word per generic kind. The class within a kind is spelled by the
    // target, which `crates/core/ipc/src/cap_seed.rs` reads: a `device` row
    // names `irq.<N>`, `mmio.<selector>`, `ioport.<first>.<count>` (or a selector) or `nicq.<...>`; a
    // `node` row an absolute directory tree (`/fat`) or an image name
    // (`TOOLBOX.ELF`, perm `exec`); a `memobj` row `stream.<name>`; a `domain`
    // row `tasks`; a `log` row `trace`; a `net` row the objects it makes
    // (`connect+listen+dgram`, `azos_abi::net::grant`); an
    // `endpoint` row `endpoint.<name>` (a task-hosted endpoint) or
    // `<iface>[.<resource>]` (an interface the kernel hosts, `azos_devif`).
    // A kind this parser accepts but the seeder drops lets a topology ask for a
    // capability and receive nothing, with no error: every word below has a
    // minter, and a socket or a pipe end (minted by the call that creates it,
    // never granted by a row) has no word.
    let k = match s {
        "endpoint" => CapKind::Endpoint,
        "memobj" => CapKind::MemObj,
        "port" => CapKind::Port,
        "domain" => CapKind::Domain,
        "node" => CapKind::Node,
        "device" => CapKind::Device,
        "log" => CapKind::Log,
        "net" => CapKind::Net,
        _ => return Err(ParseError::UnknownEnumValue),
    };
    Ok(k)
}

/// The word [`parse_cap_kind`] reads as `kind`, or `None` for a kind no word
/// names (a signed CAPS.TOML cannot grant it). The inverse of that table, kept
/// next to it: `tests/host/topology-tests` checks every word maps back to the
/// kind it came from, so the emitter (`crate::emit`) and the parser cannot
/// drift apart.
pub fn cap_kind_word(kind: CapKind) -> Option<&'static str> {
    Some(match kind {
        CapKind::Endpoint => "endpoint",
        CapKind::MemObj => "memobj",
        CapKind::Port => "port",
        CapKind::Domain => "domain",
        CapKind::Node => "node",
        CapKind::Device => "device",
        CapKind::Log => "log",
        CapKind::Net => "net",
        _ => return None,
    })
}

// ──────────────────────────────────────────────────────────────────────────
// Public entry points
// ──────────────────────────────────────────────────────────────────────────

/// Maximum caps in the per-task scratch buffer. The topology pool is bounded
/// separately, to `MAX_CAPS_TOTAL`.
///
/// A row takes what a task's table holds, and never more than 512.
const MAX_CAPS_PER_TASK_BUF: usize = if azos_limits::MAX_CAPS_PER_TASK < 512 { azos_limits::MAX_CAPS_PER_TASK } else { 512 };

/// The later keys of the `[task.NAME]` row being read;
/// applied to the row when it is committed.
#[derive(Clone, Copy)]
struct TaskExt<'a> {
    shadow: bool,
    isolated: bool,
    kmem_kib: u32,
    principal: Option<PrincipalKind>,
    requests_apart: bool,
    security_boundary: bool,
    partition_id: u16,
    time_protection: bool,
    trust_class: Option<u8>,
    cpu_weight: Option<u16>,
    cpu_max_us: Option<u32>,
    cpu_period_us: Option<u32>,
    mem_pages_max: u32,
    auditor: bool,
    /// `export_decisions`, once per row.
    export_decisions: Option<bool>,
    nodump: Option<bool>,
    lazy: bool,
    safe: bool,
    image: Option<MaybeStr<'a>>,
    install: Option<crate::types::InstallMode>,
    filled_by: Option<crate::types::FilledBy<'a>>,
    required: bool,
    wide_va: bool,
    receives: [MaybeStr<'a>; crate::types::MAX_IMPORTS],
    receives_len: usize,
    receives_dir: bool,
    sees_origin: bool,
    period_us: Option<u32>,
    stale_after_us: Option<u32>,
    safe_op: Option<MaybeStr<'a>>,
    /// The row's `thaws` grants: kind, the row named, the grant's target.
    thaws: [(crate::types::WakeKind, MaybeStr<'a>, MaybeStr<'a>); THAWS_PER_ROW],
    thaws_len: usize,
    closure: [MaybeStr<'a>; crate::types::WAKE_CLOSURE_MAX],
    closure_len: usize,
}

/// `thaws` grants one row may carry.
const THAWS_PER_ROW: usize = 4;

impl Default for TaskExt<'_> {
    fn default() -> Self {
        Self {
            shadow: false,
            isolated: false,
            kmem_kib: 0,
            principal: None,
            requests_apart: false,
            security_boundary: false,
            partition_id: 0,
            time_protection: false,
            trust_class: None,
            cpu_weight: None,
            cpu_max_us: None,
            cpu_period_us: None,
            mem_pages_max: 0,
            auditor: false,
            export_decisions: None,
            nodump: None,
            lazy: false,
            safe: false,
            image: None,
            install: None,
            filled_by: None,
            required: false,
            wide_va: false,
            receives: [MaybeStr::from_bytes(&[]); crate::types::MAX_IMPORTS],
            receives_len: 0,
            receives_dir: false,
            sees_origin: false,
            period_us: None,
            stale_after_us: None,
            safe_op: None,
            thaws: [(crate::types::WakeKind::Irq, MaybeStr::from_bytes(&[]), MaybeStr::from_bytes(&[])); THAWS_PER_ROW],
            thaws_len: 0,
            closure: [MaybeStr::from_bytes(&[]); crate::types::WAKE_CLOSURE_MAX],
            closure_len: 0,
        }
    }
}

impl<'a> TaskExt<'a> {
    fn periodic_declared(&self) -> bool {
        self.stale_after_us.is_some() || self.safe_op.is_some()
    }

    /// `filling`: the row takes the place of a deferred row of the same name, whose wake sources and closure it may only
    /// restate.
    fn commit(self, topology: &mut Topology<'a>, filling: bool) -> Result<(), ParseError> {
        topology.set_last_task_receives(&self.receives[..self.receives_len]).map_err(ParseError::Admission)?;
        if !cfg!(feature = "receives-dir-skipped-canary") {
            topology.set_last_task_receives_dir(self.receives_dir);
        }
        // `stale_after_us` and `safe_op` come together and with the row's `period_us`: a safe state with no period, or a
        // stale bound with no safe state, is no row. A period alone is the real-time profile's.
        match (self.stale_after_us, self.safe_op) {
            (None, None) => {}
            (Some(stale_after_us), Some(safe_op)) => {
                let period_us = self.period_us.ok_or(ParseError::MissingField)?;
                let spec = crate::types::PeriodicSpec { period_us, stale_after_us, safe_op };
                topology.set_last_task_periodic(spec).map_err(ParseError::Admission)?;
            }
            _ => return Err(ParseError::MissingField),
        }
        topology.set_last_task_shadow(self.shadow);
        topology.set_last_task_isolated(self.isolated);
        topology.set_last_task_kmem_kib(self.kmem_kib);
        topology.set_last_task_principal(self.principal);
        topology.set_last_task_requests_apart(self.requests_apart);
        topology.set_last_task_mem_pages_max(self.mem_pages_max);
        topology.set_last_task_auditor(self.auditor);
        topology.set_last_task_required(self.required);
        topology.set_last_task_wide_va(self.wide_va);
        topology.set_last_task_sees_origin(self.sees_origin);
        topology.set_last_task_export_decisions(self.export_decisions == Some(true));
        topology.set_last_task_nodump(self.nodump == Some(true));
        if self.lazy {
            topology.set_last_task_lazy().map_err(ParseError::Admission)?;
        }
        if self.safe {
            topology.set_last_task_safe().map_err(ParseError::Admission)?;
        }
        if let Some(path) = self.image {
            topology.set_last_task_image(path).map_err(ParseError::Admission)?;
        }
        if self.install.is_some() || self.filled_by.is_some() {
            topology
                .set_last_task_install(self.install.unwrap_or(crate::types::InstallMode::Required), self.filled_by)
                .map_err(ParseError::Admission)?;
        }
        // A partition id on a row that is no security boundary is refused
        // here, not when the key is read: the keys come in any order.
        if !topology.set_last_task_boundary(self.security_boundary, self.partition_id)
            || !topology.set_last_task_time_protection(self.time_protection)
            || !topology.set_last_task_trust_class(self.trust_class.unwrap_or(0))
            || !topology.set_last_task_cpu_weight(self.cpu_weight.unwrap_or(0))
            || !topology.set_last_task_cpu_max(self.cpu_max_us.unwrap_or(0), self.cpu_period_us)
        {
            return Err(ParseError::Admission(AdmissionError::BadRow(crate::RowKind::Task)));
        }
        let holder = topology.tasks().last().map(|t| t.name).unwrap_or(MaybeStr::from_bytes(&[]));
        let outside = ParseError::FillRefused(crate::install::FillWhy::Envelope);
        for &(kind, root, target) in &self.thaws[..self.thaws_len] {
            let spec = crate::types::WakeSpec { kind, holder, root, target, period_ms: 0 };
            if filling {
                if !crate::install::wake_in_slot(topology, &spec) {
                    return Err(outside);
                }
                continue;
            }
            topology.push_wake(spec).map_err(ParseError::Admission)?;
        }
        let closure = &self.closure[..self.closure_len];
        if filling && !closure.is_empty() && !crate::install::closure_in_slot(topology, holder.as_bytes(), closure) {
            return Err(outside);
        }
        if !filling && !closure.is_empty() {
            topology.set_last_task_closure(closure).map_err(ParseError::Admission)?;
        }
        Ok(())
    }
}

/// Parse `CAPS.TOML` content into the topology.
///
/// The topology may already contain classes parsed from `SCHED.TOML`;
/// this call appends task entries.
pub fn parse_caps<'a>(
    input: &'a [u8],
    topology: &mut Topology<'a>,
) -> Result<(), ParseError> {
    parse_caps_with(input, topology, None)
}

/// [`parse_caps`] for a package's rows: a row named like a deferred row of `topology` takes its
/// place when `fill` is the one its `filled_by` names and the row stays inside it
/// ([`Topology::finish_fill`]); any other repeated name is refused as before.
pub fn parse_caps_filling<'a>(
    input: &'a [u8],
    topology: &mut Topology<'a>,
    fill: &crate::install::Fill<'_>,
) -> Result<(), ParseError> {
    parse_caps_with(input, topology, Some(fill))
}

/// The row of `topology` the task `name` would fill.
fn fill_target<'a>(topology: &Topology<'a>, fill: Option<&crate::install::Fill<'_>>, name: MaybeStr<'a>) -> Option<usize> {
    fill?;
    topology.tasks().iter().position(|t| t.name == name && t.install == crate::types::InstallMode::Deferred && !t.filled)
}

fn finish_fill_row(
    topology: &mut Topology<'_>,
    fill: Option<&crate::install::Fill<'_>>,
    slot: Option<usize>,
    name: &[u8],
) -> Result<(), ParseError> {
    let (Some(fill), Some(slot)) = (fill, slot) else { return Ok(()) };
    let digest = (fill.digest_of)(name).ok_or(ParseError::FillRefused(crate::install::FillWhy::Filler))?;
    topology.finish_fill(slot, fill.signer, &digest).map_err(ParseError::FillRefused)
}

fn parse_caps_with<'a>(
    input: &'a [u8],
    topology: &mut Topology<'a>,
    fill: Option<&crate::install::Fill<'_>>,
) -> Result<(), ParseError> {
    topology.parsed = true;
    let mut current_section: Option<Section<'_>> = None;
    let mut current_task_caps_len: usize = 0;
    let mut current_task_class: MaybeStr<'a> = MaybeStr::from_bytes(crate::types::DEFAULT_CLASS);
    let mut current_task_priority: u8 = 0;
    let mut current_task_mem_pages: u32 = 0;
    let mut current_task_mem_locked = false;
    let mut current_task_sqpoll_idle_ms: u32 = 0;
    let mut current_task_instances: u16 = 0;
    let mut current_task_start = false;
    let mut current_task_mem_huge_mib: u16 = 0;
    let mut current_task_restart = RestartPolicy::OnFailure;
    let mut current_task_abi = PersonalityId::NATIVE;
    let mut current_task_timer_slack = false;
    let mut current_task_lx_class = MaybeStr::from_bytes(&[]);
    let mut current_task_place = PlaceSpec::DEFAULT;
    let mut current_task_ext = TaskExt::default();
    let mut current_task_imports: [MaybeStr<'a>; crate::types::MAX_IMPORTS] =
        [MaybeStr::from_bytes(&[]); crate::types::MAX_IMPORTS];
    let mut current_task_imports_len: usize = 0;
    let mut current_task_exports: [crate::types::ExportSpec<'a>; crate::types::EXPORTS_TOTAL] =
        [crate::types::ExportSpec::empty(); crate::types::EXPORTS_TOTAL];
    let mut current_task_exports_len: usize = 0;
    // An open `[peer.NAME]`.
    let mut current_peer: Option<PeerStage<'a>> = None;
    // The binding keys are checked here as well (a malformed or
    // repeated one fails the parse) and read by the loader with
    // `parse_binding`.
    let mut binding = Binding { format: 1, ..Binding::default() };
    let mut declared = Declared::default();
    // An open `[pipeline.NAME]`: its name and `dma_kb` so far.
    let mut current_pipeline: Option<(MaybeStr<'a>, u32)> = None;
    // An open `[device.NAME]`: the row so far, and whether `match` was given.
    let mut current_device: Option<(DeviceSpec<'a>, bool)> = None;
    // An open `[signer.NAME]`.
    let mut current_signer: Option<SignerStage<'a>> = None;
    // An open section of the later kinds.
    let mut current_row: Option<RowStage<'a>> = None;
    let mut operator = operator::OperatorStage::default();
    let mut current_task_profile = crate::deadline::SchedProfile::NONE;
    let mut current_task_name: Option<MaybeStr<'a>> = None;

    let mut rest: &'a [u8] = input;
    while !rest.is_empty() {
        let (line, next) = take_line(rest);
        rest = next;

        // Strip comment + trailing whitespace.
        let mut effective = line;
        if let Some(idx) = find_comment_start(effective) {
            effective = &effective[..idx];
        }
        let effective = trim_trailing_ws(skip_inline_ws(effective));
        if effective.is_empty() {
            continue;
        }

        // Section?
        if let Some(section) = parse_section_line(effective)? {
            // Commit previous task before switching.
            if let Some(name) = current_task_name.take() {
                let slot = fill_target(topology, fill, name);
                topology
                    .push_open_task(name, current_task_class, current_task_priority, current_task_caps_len, current_task_profile, slot.is_some())
                    .map_err(ParseError::Admission)?;
                topology.set_last_task_mem_pages(current_task_mem_pages);
                topology.set_last_task_mem_locked(current_task_mem_locked);
                topology.set_last_task_sqpoll_idle_ms(current_task_sqpoll_idle_ms);
                if current_task_instances != 0 {
                    topology.set_last_task_instances(current_task_instances);
                }
                topology.set_last_task_start(current_task_start);
                topology.set_last_task_restart(current_task_restart);
                topology.set_last_task_abi(current_task_abi).map_err(ParseError::Admission)?;
                topology.set_last_task_timer_slack(current_task_timer_slack);
                #[cfg(feature = "foreign-drivers-lx")]
                if !current_task_lx_class.is_empty() {
                    topology.set_last_task_lx_class(current_task_lx_class).map_err(ParseError::Admission)?;
                }
                current_task_lx_class = MaybeStr::from_bytes(&[]);
                topology.set_last_task_place(current_task_place);
                topology
                    .set_last_task_imports(&current_task_imports[..current_task_imports_len])
                    .map_err(ParseError::Admission)?;
                topology
                    .set_last_task_exports(&current_task_exports[..current_task_exports_len])
                    .map_err(ParseError::Admission)?;
                current_task_ext.commit(topology, slot.is_some())?;
                current_task_ext = TaskExt::default();
                current_task_imports_len = 0;
                current_task_exports_len = 0;
                current_task_abi = PersonalityId::NATIVE;
                current_task_timer_slack = false;
                current_task_place = PlaceSpec::DEFAULT;
                if current_task_mem_huge_mib != 0
                    && !topology.set_last_task_mem_huge_mib(current_task_mem_huge_mib)
                {
                    return Err(ParseError::BadValue);
                }
                finish_fill_row(topology, fill, slot, name.as_bytes())?;
                current_task_mem_huge_mib = 0;
                current_task_restart = RestartPolicy::OnFailure;
                current_task_mem_pages = 0;
                current_task_mem_locked = false;
                current_task_sqpoll_idle_ms = 0;
                current_task_instances = 0;
                current_task_start = false;
                current_task_caps_len = 0;
                current_task_class = MaybeStr::from_bytes(crate::types::DEFAULT_CLASS);
                current_task_priority = 0;
                current_task_profile = crate::deadline::SchedProfile::NONE;
            }
            if let Some((name, kb)) = current_pipeline.take() {
                topology.push_pipeline(name, kb.div_ceil(4)).map_err(ParseError::Admission)?;
            }
            if let Some((spec, has_match)) = current_device.take() {
                commit_device(topology, spec, has_match)?;
            }
            if let Some(st) = current_signer.take() {
                st.commit(topology)?;
            }
            if let Some(st) = current_peer.take() {
                st.commit(topology)?;
            }
            if let Some(r) = current_row.take() {
                r.commit(topology)?;
            }
            match section {
                Section::Policy(_)
                | Section::Livepatch(_)
                | Section::Degrade(_)
                | Section::Clock
                | Section::Swap(_)
                | Section::Login(_)
                | Section::Volume(_)
                | Section::Guest(_)
                | Section::Route(_)
                | Section::Firewall(_) => {
                    current_task_name = None;
                    current_row = RowStage::open(section);
                }
                Section::V8(kind, _) => {
                    let too_new = match kind {
                        Kind8::PressureService => binding.minor < PRESSURE_SECTION_MINOR,
                        Kind8::DeviceAllow => binding.minor < DEVICE_ALLOW_MINOR,
                        Kind8::IrqThread => binding.minor < IRQ_THREAD_MINOR,
                        _ => false,
                    };
                    if too_new {
                        return Err(ParseError::UnknownSection);
                    }
                    current_task_name = None;
                    current_row = RowStage::open(section);
                }
                Section::Peer(name) => {
                    current_task_name = None;
                    current_peer = Some(PeerStage::new(MaybeStr::from_bytes(name), &binding));
                }
                Section::Pipeline(name) => {
                    current_task_name = None;
                    current_pipeline = Some((MaybeStr::from_bytes(name), 0));
                }
                Section::Device(name) => {
                    current_task_name = None;
                    current_device = Some((
                        DeviceSpec { name: MaybeStr::from_bytes(name), ..DeviceSpec::empty() },
                        false,
                    ));
                }
                Section::Task(name) => {
                    current_task_name = Some(MaybeStr::from_bytes(name));
                }
                Section::Signer(name) => {
                    current_task_name = None;
                    current_signer = Some(SignerStage::new(MaybeStr::from_bytes(name)));
                }
                Section::Class(_) | Section::Sched | Section::Energy | Section::EnergyDomain => {
                    return Err(ParseError::UnknownSection);
                }
                Section::Operator => {
                    // CAPS.TOML DOES own this one — it is a capability-
                    // adjacent authority, signed under the same `.SIG` as
                    // every `[task.*]` grant. No task is open, so there is
                    // nothing to commit.
                    current_task_name = None;
                }
                Section::Storage => {
                    if !Minor::StorageSection.read_by(binding.minor) {
                        reserved()?;
                    }
                    current_task_name = None;
                }
            }
            current_section = Some(section);
            continue;
        }

        // Otherwise it's a kv line within a section. A key the section does
        // not know ends at `unknown_key`, which permits only the legacy
        // split-header extension namespace.
        let kv = match current_section {
            Some(Section::Task(_)) => handle_task_kv(
                &mut rest,
                effective,
                topology.open_caps(),
                &mut current_task_caps_len,
                &mut current_task_class,
                &mut current_task_priority,
                &mut current_task_profile,
                &mut current_task_mem_pages,
                &mut current_task_mem_locked,
                &mut current_task_sqpoll_idle_ms,
                &mut current_task_instances,
                &mut current_task_start,
                &mut current_task_mem_huge_mib,
                &mut current_task_restart,
                &mut current_task_abi,
                &mut current_task_timer_slack,
                &mut current_task_lx_class,
                &mut current_task_place,
                &mut current_task_imports,
                &mut current_task_imports_len,
                &mut current_task_exports,
                &mut current_task_exports_len,
                &mut current_task_ext,
            ),
            Some(Section::Operator) => operator.kv(effective),
            Some(Section::Storage) => handle_storage_kv(effective, topology),
            Some(Section::Pipeline(_)) => match current_pipeline.as_mut() {
                Some((_, kb)) => handle_pipeline_kv(effective, kb),
                None => Err(ParseError::UnknownSection),
            },
            Some(Section::Device(_)) => match current_device.as_mut() {
                Some((spec, has_match)) => handle_device_kv(effective, spec, has_match, binding.minor),
                None => Err(ParseError::UnknownSection),
            },
            Some(Section::Signer(_)) => match current_signer.as_mut() {
                Some(st) => st.kv(effective, binding.minor),
                None => Err(ParseError::UnknownSection),
            },
            Some(Section::Peer(_)) => match current_peer.as_mut() {
                Some(st) => st.kv(effective),
                None => Err(ParseError::UnknownSection),
            },
            Some(
                Section::Policy(_)
                | Section::Livepatch(_)
                | Section::Degrade(_)
                | Section::Clock
                | Section::Swap(_)
                | Section::Login(_)
                | Section::Volume(_)
                | Section::Guest(_)
                | Section::Route(_)
                | Section::Firewall(_)
                | Section::V8(..),
            ) => match current_row.as_mut() {
                Some(r) => r.kv(effective),
                None => Err(ParseError::UnknownSection),
            },
            // `format = N` before the first section: once, and only the
            // major this parser reads.
            None => top_level_line(effective, &mut binding, &mut declared, !azos_limits::TOPOLOGY_FIRMWARE_DTB),
            _ => Err(ParseError::UnknownSection),
        };
        match kv {
            Err(ParseError::UnknownField) if current_section.is_some() => {
                unknown_key(effective, &binding)?;
            }
            r => r?,
        }
        if (current_task_ext.safe && !Minor::SafeKey.read_by(binding.minor))
            || (current_task_ext.required && !Minor::RequiredKey.read_by(binding.minor))
            || (current_task_ext.wide_va && !Minor::TaskWideVa.read_by(binding.minor))
            || (current_task_ext.sees_origin && !Minor::FolderClasses.read_by(binding.minor))
            || (current_task_ext.nodump.is_some() && !Minor::TaskNodump.read_by(binding.minor))
            || current_row.as_ref().and_then(RowStage::needs).is_some_and(|m| !m.read_by(binding.minor))
        {
            return Err(ParseError::UnknownField);
        }
        if (current_task_ext.cpu_weight.is_some() || current_task_ext.cpu_max_us.is_some() || current_task_ext.cpu_period_us.is_some())
            && binding.minor < CPU_SHARE_ROW_MINOR
        {
            return Err(ParseError::UnknownField);
        }
        if current_task_ext.image.is_some() && binding.minor < IMAGE_ROW_MINOR {
            return Err(ParseError::UnknownField);
        }
        if (current_task_ext.install.is_some() || current_task_ext.filled_by.is_some()) && binding.minor < INSTALL_ROW_MINOR {
            return Err(ParseError::UnknownField);
        }
        if (current_task_ext.periodic_declared() || topology.open_caps()[..current_task_caps_len].iter().any(|c| c.actuator))
            && binding.minor < ACTUATOR_ROW_MINOR
        {
            return Err(ParseError::UnknownField);
        }
        if binding.minor < NET_GRANT_MINOR && topology.open_caps()[..current_task_caps_len].iter().any(|c| c.kind == CapKind::Net) {
            return Err(ParseError::UnknownEnumValue);
        }
        if binding.minor < FOLDER_CLASSES_MINOR && topology.open_caps()[..current_task_caps_len].iter().any(CapSpec::is_folder) {
            return Err(ParseError::UnknownEnumValue);
        }
        if topology.open_caps()[..current_task_caps_len].iter().any(|c| c.ops != 0 && c.kind == CapKind::Device)
            && binding.minor < OPS_CLASS_MINOR
        {
            return Err(ParseError::UnknownField);
        }
    }

    // Commit the last task.
    if let Some(name) = current_task_name {
        let slot = fill_target(topology, fill, name);
        topology
            .push_open_task(name, current_task_class, current_task_priority, current_task_caps_len, current_task_profile, slot.is_some())
            .map_err(ParseError::Admission)?;
        topology.set_last_task_mem_pages(current_task_mem_pages);
        topology.set_last_task_mem_locked(current_task_mem_locked);
        topology.set_last_task_sqpoll_idle_ms(current_task_sqpoll_idle_ms);
        if current_task_instances != 0 {
            topology.set_last_task_instances(current_task_instances);
        }
        topology.set_last_task_start(current_task_start);
        topology.set_last_task_restart(current_task_restart);
        topology.set_last_task_abi(current_task_abi).map_err(ParseError::Admission)?;
        topology.set_last_task_timer_slack(current_task_timer_slack);
        #[cfg(feature = "foreign-drivers-lx")]
        if !current_task_lx_class.is_empty() {
            topology.set_last_task_lx_class(current_task_lx_class).map_err(ParseError::Admission)?;
        }
        topology.set_last_task_place(current_task_place);
        topology
            .set_last_task_imports(&current_task_imports[..current_task_imports_len])
            .map_err(ParseError::Admission)?;
        topology
            .set_last_task_exports(&current_task_exports[..current_task_exports_len])
            .map_err(ParseError::Admission)?;
        current_task_ext.commit(topology, slot.is_some())?;
        if current_task_mem_huge_mib != 0
            && !topology.set_last_task_mem_huge_mib(current_task_mem_huge_mib)
        {
            return Err(ParseError::BadValue);
        }
        finish_fill_row(topology, fill, slot, name.as_bytes())?;
    }
    if let Some((name, kb)) = current_pipeline {
        topology.push_pipeline(name, kb.div_ceil(4)).map_err(ParseError::Admission)?;
    }
    if let Some((spec, has_match)) = current_device {
        commit_device(topology, spec, has_match)?;
    }
    if let Some(st) = current_signer {
        st.commit(topology)?;
    }
    if let Some(st) = current_peer {
        st.commit(topology)?;
    }
    if let Some(r) = current_row {
        r.commit(topology)?;
    }
    operator.commit(topology, binding.minor)?;

    // Over the whole topology, not only the tasks this file added.
    if motor_write_conflict(topology).is_some() {
        return Err(ParseError::MotorWriteConflict);
    }
    if flight_without_drivetrain(topology).is_some() {
        return Err(ParseError::Admission(AdmissionError::FlightWithoutDrivetrain));
    }

    Ok(())
}

/// Read `format = "N.M"` (a string: a number would be a float, and 1.10 would read as 1.1) or the
/// bare major `format = N`. `format = N.M` without the quotes is [`ParseError::FormatWriteAsString`].
fn parse_format_line(line: &[u8]) -> Result<Option<(u64, Option<u16>)>, ParseError> {
    let Ok((key, after)) = take_ident(line) else { return Ok(None) };
    if key != b"format" {
        return Ok(None);
    }
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    let value = skip_inline_ws(&after[1..]);
    let (n, minor, tail) = if value.starts_with(b"\"") {
        let (text, tail) = parse_quoted_string(value, 11)?;
        let (major, rest) = parse_unsigned_int(text)?;
        let (minor, rest) = parse_unsigned_int(rest.strip_prefix(b".").ok_or(ParseError::BadValue)?)?;
        if !rest.is_empty() {
            return Err(ParseError::BadValue);
        }
        (major, Some(u16::try_from(minor).map_err(|_| ParseError::BadValue)?), tail)
    } else {
        let (n, tail) = parse_unsigned_int(value)?;
        if tail.starts_with(b".") {
            return Err(ParseError::FormatWriteAsString);
        }
        (n, None, tail)
    };
    if !skip_inline_ws(tail).is_empty() {
        return Err(ParseError::BadValue);
    }
    Ok(Some((n, minor)))
}

/// Is `b` a newer minor of the major this parser reads?
const fn newer_minor(b: &Binding) -> bool {
    if cfg!(feature = "topo-minor-exact-canary") {
        return false;
    }
    if cfg!(feature = "topo-same-lax-canary") {
        return b.format == CAPS_FORMAT_MAX && b.minor >= CAPS_FORMAT_MINOR;
    }
    b.format == CAPS_FORMAT_MAX && b.minor > CAPS_FORMAT_MINOR
}

/// One quoted string, unsigned integer or boolean, with nothing after it.
fn plain_scalar(value: &[u8]) -> bool {
    let tail = if value.starts_with(b"\"") {
        match parse_quoted_string(value, 255) {
            Ok((_, t)) => t,
            Err(_) => return false,
        }
    } else if let Some(t) = strip_prefix(value, b"true").or_else(|| strip_prefix(value, b"false")) {
        t
    } else {
        match parse_unsigned_int(value) {
            Ok((_, t)) => t,
            Err(_) => return false,
        }
    };
    skip_inline_ws(tail).is_empty()
}

/// A key this parser does not know, in a section or (in a file of
/// [`CAPS_FORMAT_MAX`]) before the first one. Refused as
/// [`ParseError::UnknownField`], unless the header names a newer minor
/// ([`CAPS_FORMAT_MINOR`]) and the key carries the [`OPT_PREFIX`] mark: then
/// it is skipped when its value is one plain scalar, and refused as
/// [`ParseError::OptNotScalar`] otherwise.
fn unknown_key(line: &[u8], b: &Binding) -> Result<(), ParseError> {
    if !newer_minor(b) {
        return Err(ParseError::UnknownField);
    }
    let (key, value) = split_kv(line)?;
    if !key.starts_with(OPT_PREFIX) && !cfg!(feature = "topo-minor-unmarked-canary") {
        return Err(ParseError::UnknownField);
    }
    if !plain_scalar(value) && !cfg!(feature = "topo-opt-nonscalar-canary") {
        return Err(ParseError::OptNotScalar);
    }
    Ok(())
}

/// Find the index of the first un-quoted `#` (start of a comment).
/// Returns `None` if there is no comment on the line.
fn find_comment_start(line: &[u8]) -> Option<usize> {
    let mut in_str = false;
    let mut i = 0;
    while i < line.len() {
        let b = line[i];
        if b == b'"' {
            in_str = !in_str;
        } else if b == b'#' && !in_str {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Handle one kv line inside a `[task.NAME]` section.
fn handle_task_kv<'a>(
    rest_in: &mut &'a [u8],
    line: &'a [u8],
    caps: &mut [CapSpec<'a>],
    caps_len: &mut usize,
    class_name: &mut MaybeStr<'a>,
    priority: &mut u8,
    profile: &mut crate::deadline::SchedProfile,
    mem_pages: &mut u32,
    mem_locked: &mut bool,
    sqpoll_idle_ms: &mut u32,
    instances: &mut u16,
    start: &mut bool,
    mem_huge_mib: &mut u16,
    restart: &mut RestartPolicy,
    abi: &mut PersonalityId,
    timer_slack: &mut bool,
    lx_class: &mut MaybeStr<'a>,
    place: &mut PlaceSpec,
    imports: &mut [MaybeStr<'a>; crate::types::MAX_IMPORTS],
    imports_len: &mut usize,
    exports: &mut [crate::types::ExportSpec<'a>; crate::types::EXPORTS_TOTAL],
    exports_len: &mut usize,
    ext: &mut TaskExt<'a>,
) -> Result<(), ParseError> {
    let (key, after) = take_ident(line)?;
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    let after = skip_inline_ws(&after[1..]);
    let key_str = core::str::from_utf8(key).map_err(|_| ParseError::Unsupported)?;
    match key_str {
        "caps" => {
            // Either a one-liner `[]` (empty caps) or multi-line array.
            let r = skip_inline_ws(after);
            if !r.starts_with(b"[") {
                return Err(ParseError::BadValue);
            }
            let body_after_bracket = &r[1..];
            // If the rest of the line (after `[`) closes immediately,
            // the array is empty.
            let line_tail = trim_trailing_ws(skip_inline_ws(body_after_bracket));
            if line_tail.starts_with(b"]") {
                return Ok(());
            }
            // Otherwise, accumulate inline tables across subsequent lines
            // until `]`.
            let mut r = body_after_bracket;
            // First, try to parse any inline tables already on this line.
            r = consume_inline_tables_on_line(r, caps, caps_len, ext)?;
            // r now points at the trailing portion of the first line
            // after the inline tables we read; if it's still in array,
            // continue reading subsequent lines.
            // Walk forward until we hit ']'.
            loop {
                let r2 = skip_inline_ws(r);
                if r2.starts_with(b"]") {
                    return Ok(());
                }
                if r2.is_empty() || is_eol(r2[0]) {
                    // EOF guard. `take_line` on an exhausted input returns
                    // `(&[], &[])` — an empty line and an unmoved cursor. A
                    // `caps = [` whose `]` never arrives therefore drove this
                    // loop forever: `r` was set to `b""` below, `continue`
                    // brought us straight back here, `rest_in` never shrank,
                    // and no state changed between iterations. Nothing breaks
                    // that cycle — this is boot-time parsing, so there is no
                    // preemption, no timeout and no watchdog kick to save us;
                    // the board simply never finishes booting. A malformed
                    // topology file must be *rejected*, and a reject that the
                    // operator can see beats a silent hang. Check before
                    // calling `take_line` so the cursor is known to advance.
                    if rest_in.is_empty() {
                        return Err(ParseError::UnterminatedArray);
                    }
                    // Move to next line.
                    let (next_line, next) = take_line(*rest_in);
                    *rest_in = next;
                    let mut nl = next_line;
                    if let Some(idx) = find_comment_start(nl) {
                        nl = &nl[..idx];
                    }
                    let nl = skip_inline_ws(nl);
                    let nl = trim_trailing_ws(nl);
                    if nl.is_empty() {
                        r = b"";
                        continue;
                    }
                    if nl.starts_with(b"]") {
                        return Ok(());
                    }
                    r = consume_inline_tables_on_line(nl, caps, caps_len, ext)?;
                    continue;
                }
                // Otherwise the line had stray characters.
                return Err(ParseError::UnterminatedArray);
            }
        }
        "class" => {
            let (s, _) = parse_quoted_string(after, crate::types::MAX_TASK_NAME_LEN)?;
            *class_name = MaybeStr::from_bytes(s);
            Ok(())
        }
        "priority" => {
            let (n, _) = parse_unsigned_int(after)?;
            if n > 255 {
                return Err(ParseError::BadValue);
            }
            *priority = n as u8;
            Ok(())
        }
        // This task's budget of 4 KiB frames. Omitted or
        // `0` means no limit. Rejected rather than truncated when it does not
        // fit a `u32`, for the same reason the real-time fields are: a budget
        // that wrapped is a different budget, and this one decides whether a
        // task can allocate at all.
        "mem_pages" => {
            let (n, _) = parse_unsigned_int(after)?;
            if n > u32::MAX as u64 {
                return Err(ParseError::BadValue);
            }
            *mem_pages = n as u32;
            Ok(())
        }
        // `"locked"` makes `mem_pages` a reservation and
        // takes fork and demand paging away from the task; `"ceiling"` is the
        // default, said explicitly. Anything else is refused rather than read
        // as the default: a typo in the word that decides whether a control
        // task may fault must not boot as "may fault".
        "mem" => {
            let (v, _) = parse_quoted_string(after, crate::types::MAX_TASK_NAME_LEN)?;
            *mem_locked = match v {
                b"locked" => true,
                b"ceiling" => false,
                _ => return Err(ParseError::UnknownEnumValue),
            };
            Ok(())
        }
        // Kconfig LOCKED_HUGE_LEAVES (riscv64): MiB of this locked row mapped
        // with 2 MiB leaves. Even, at most `MAX_HUGE_MIB`: refused rather
        // than rounded, because the size is what admission reserves and what
        // the task is told it has. Whether the row is locked, and whether the
        // kernel was built with the option, is decided at admission / boot.
        "mem_huge_mib" => {
            let (n, _) = parse_unsigned_int(after)?;
            if n == 0 || n % 2 != 0 || n > crate::types::MAX_HUGE_MIB as u64 {
                return Err(ParseError::BadValue);
            }
            *mem_huge_mib = n as u16;
            Ok(())
        }
        // Live instances of this row. 1..=MAX_TASKS;
        // 0 or more than the task pool can hold is refused, not clamped: an
        // instance count admission cannot honour is not a smaller one.
        "instances" => {
            let (n, _) = parse_unsigned_int(after)?;
            if n == 0 || n > crate::types::MAX_TASKS as u64 {
                return Err(ParseError::BadValue);
            }
            *instances = n as u16;
            Ok(())
        }
        // May this task start an io_ring SQ poller, and how long does it poll
        // an empty queue before parking. Omitted or `0`: it may not. Rejected
        // rather than truncated past `u32`, as `mem_pages` is.
        "sqpoll_idle_ms" => {
            let (n, _) = parse_unsigned_int(after)?;
            *sqpoll_idle_ms = u32::try_from(n).map_err(|_| ParseError::BadValue)?;
            Ok(())
        }
        // The system starts this image at boot. `true` or `false`
        // only, as `transfer`, or `"lazy"`: started by the component
        // manager on the first call to an endpoint the row serves
        // (Kconfig `LAZY_START`, refused without it at commit); a row that
        // says nothing is not started.
        // Nothing may follow the word: `start = trueish` is refused, not read
        // as `true`.
        "start" if after.starts_with(b"\"") => {
            let (v, tail) = parse_quoted_string(after, crate::types::MAX_TASK_NAME_LEN)?;
            if !skip_inline_ws(tail).is_empty() || v != b"lazy" {
                return Err(ParseError::BadValue);
            }
            *start = true;
            ext.lazy = true;
            Ok(())
        }
        "start" => {
            let (b, tail) = parse_bool(after)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            *start = b;
            ext.lazy = false;
            Ok(())
        }
        // What the supervisor does when a supervised task
        // of this row ends: "always", "on-failure" (the default) or "no".
        // Nothing may follow the value.
        "restart" => {
            let (v, tail) = parse_quoted_string(after, crate::types::MAX_TASK_NAME_LEN)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            *restart = RestartPolicy::from_bytes(v).ok_or(ParseError::UnknownEnumValue)?;
            Ok(())
        }
        // The syscall table the image is run
        // against, "native" (the default) or "linux".
        "abi" => {
            let (v, tail) = parse_quoted_string(after, crate::types::MAX_TASK_NAME_LEN)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            *abi = PersonalityId::by_name(v).ok_or(ParseError::UnknownEnumValue)?;
            Ok(())
        }
        // This row's task may have its timers coalesced by its QoS
        // tier (`QOS_TIMER_TOLERANCE_ROWS_ONLY`). `true` or `false` only, as
        // `start`.
        "timer_slack" => {
            let (b, tail) = parse_bool(after)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            *timer_slack = b;
            Ok(())
        }
        // This row serves a Linux driver class; the kernel starts it
        // only when an id of that class matched a device the hardware bus
        // admitted. A quoted word, nothing after it.
        #[cfg(not(feature = "foreign-drivers-lx"))]
        "lx_class" => {
            let _ = lx_class;
            if cfg!(feature = "lx-off-ignored-canary") {
                return Ok(());
            }
            Err(ParseError::ForeignDriversOff)
        }
        #[cfg(feature = "foreign-drivers-lx")]
        "lx_class" => {
            let (v, tail) = parse_quoted_string(after, crate::types::DEVICE_DRIVER_MAX)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            if v.is_empty() {
                return Err(ParseError::BadValue);
            }
            *lx_class = MaybeStr::from_bytes(v);
            Ok(())
        }
        // The placement of a driver row (`crate::placement`).
        // `stateless`: `true` or `false` only.
        "stateless" => {
            let (b, tail) = parse_bool(after)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            place.stateless = b;
            Ok(())
        }
        // `place`: the host the driver starts in, "kernel" or "ring3".
        "place" => {
            let (v, tail) = parse_quoted_string(after, crate::types::MAX_TASK_NAME_LEN)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            place.host = Host::from_bytes(v).ok_or(ParseError::UnknownEnumValue)?;
            Ok(())
        }
        // `call_budget_us`: a decimal `u32`; one that does not fit is rejected,
        // never truncated (a budget that wrapped admits a different move).
        "call_budget_us" => {
            let (n, tail) = parse_unsigned_int(after)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            place.call_budget_us = u32::try_from(n).map_err(|_| ParseError::BadValue)?;
            Ok(())
        }
        // The endpoint names the name server may hand this row,
        // `imports = ["term", "log"]` on one line. A name is never authority:
        // the list says what the row may ASK for, and the name server answers
        // it with a derived capability or a recorded refusal. Each name's
        // shape is checked when the row is committed
        // (`Topology::set_last_task_imports`); whether the server holds it,
        // at admission.
        "imports" => {
            *imports_len = 0;
            *imports_len = parse_string_array(
                after,
                crate::types::MAX_TASK_NAME_LEN,
                imports,
                ParseError::Admission(AdmissionError::TooManyImports),
            )?;
            Ok(())
        }
        // The endpoints this row may lend to remote nodes,
        // `export = ["decisions@fleet"]` on one line: the endpoint it holds
        // the lend right on (`WRITE` + `transfer`) and the peer class
        // (`[peer.fleet]`) whose nodes may ask for it. Refused in an earlier
        // format. Each entry's shape is checked when the row is committed
        // (`Topology::set_last_task_exports`); that the row holds the endpoint
        // and the class exists, at admission.
        "export" => {
            if !after.starts_with(b"[") {
                return Err(ParseError::BadValue);
            }
            let mut r = &after[1..];
            *exports_len = 0;
            loop {
                r = skip_inline_ws(r);
                if r.starts_with(b"]") {
                    return if skip_inline_ws(&r[1..]).is_empty() { Ok(()) } else { Err(ParseError::BadValue) };
                }
                let (v, tail) = parse_quoted_string(r, 2 * crate::types::MAX_TASK_NAME_LEN + 2)?;
                let at = v.iter().position(|&c| c == b'@').ok_or(ParseError::BadValue)?;
                if *exports_len >= exports.len() {
                    return Err(ParseError::Admission(AdmissionError::TooManyExports));
                }
                exports[*exports_len] = crate::types::ExportSpec {
                    endpoint: MaybeStr::from_bytes(&v[..at]),
                    peer: MaybeStr::from_bytes(&v[at + 1..]),
                };
                *exports_len += 1;
                r = skip_inline_ws(tail);
                if r.starts_with(b",") {
                    r = &r[1..];
                } else if !r.starts_with(b"]") {
                    return Err(ParseError::BadValue);
                }
            }
        }
        // Observe-only admission (`TaskSpec::shadow`), a CPU of its
        // own (`TaskSpec::isolated`, checked at admission against `isolcpus`
        // and the profile) and a kernel-memory ceiling in KiB
        // (`TaskSpec::kmem_kib`, a `u32`, refused rather than truncated), and
        // the principal the row acts as over its class's (`TaskSpec::principal`),
        // and whether it keeps its socket requests apart (`TaskSpec::requests_apart`).
        "shadow" | "isolated" | "kmem_kib" | "principal" | "requests_apart" => {
            match key_str {
                "shadow" => ext.shadow = bool_only(after)?,
                "isolated" => ext.isolated = bool_only(after)?,
                "requests_apart" => ext.requests_apart = bool_only(after)?,
                "principal" => {
                    if ext.principal.is_some() {
                        return Err(ParseError::BadValue);
                    }
                    ext.principal = Some(PrincipalKind::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?);
                }
                _ => ext.kmem_kib = uint_only(after, u32::MAX as u64)? as u32,
            }
            Ok(())
        }
        // The row's Domain is a security boundary
        // (`TaskSpec::security_boundary`), in a hardware partition
        // (`TaskSpec::partition_id`, 1 to 65535; refused rather than
        // truncated, and only with the boundary).
        // How far requests may grow the row's budget
        // (`TaskSpec::mem_pages_max`, a `u32`, refused rather than truncated;
        // 0 is no growth, said by leaving the key out). Admission checks it
        // against the base and the memory.
        // Time protection (`TaskSpec::time_protection`), only with the boundary.
        // The trust class (`TaskSpec::trust_class`), once per row.
        "security_boundary" | "partition_id" | "mem_pages_max" | "time_protection" | "trust_class" => {
            match key_str {
                "security_boundary" => ext.security_boundary = bool_only(after)?,
                "time_protection" => ext.time_protection = bool_only(after)?,
                "trust_class" => {
                    if ext.trust_class.is_some() {
                        return Err(ParseError::BadValue);
                    }
                    ext.trust_class = Some(uint_only(after, crate::types::TRUST_CLASS_MAX as u64)? as u8);
                }
                // Once per row: a second one would silently win.
                "mem_pages_max" => {
                    if ext.mem_pages_max != 0 {
                        return Err(ParseError::BadValue);
                    }
                    ext.mem_pages_max = uint_only(after, u32::MAX as u64)? as u32;
                    if ext.mem_pages_max == 0 {
                        return Err(ParseError::BadValue);
                    }
                }
                _ => {
                    if ext.partition_id != 0 {
                        return Err(ParseError::BadValue);
                    }
                    ext.partition_id = uint_only(after, u16::MAX as u64)? as u16;
                    if ext.partition_id == 0 {
                        return Err(ParseError::BadValue);
                    }
                }
            }
            Ok(())
        }
        // The CPU share and ceiling of the row's Domain (`TaskSpec::cpu_weight`, `TaskSpec::cpu_max_us`), each once per row, only where
        // the kernel shares by Domain.
        "cpu_weight" | "cpu_max_us" | "cpu_period_us" => {
            if !azos_limits::SCHED_DOMAIN_SHARE {
                return Err(ParseError::Unsupported);
            }
            let top = if key_str == "cpu_weight" { crate::types::CPU_WEIGHT_MAX as u64 } else { u32::MAX as u64 };
            let n = uint_only(after, top)? as u32;
            let twice = match key_str {
                "cpu_weight" => ext.cpu_weight.replace(n as u16).is_some(),
                "cpu_max_us" => ext.cpu_max_us.replace(n).is_some(),
                _ => ext.cpu_period_us.replace(n).is_some(),
            };
            if n == 0 || twice {
                return Err(ParseError::BadValue);
            }
            Ok(())
        }
        // The telemetry role: reserved, `true` is refused until a kernel
        // reads it; `false` is the default and says nothing.
        "telemetry" => {
            if bool_only(after)? {
                return reserved();
            }
            Ok(())
        }
        // Reserved row keys, whatever the value: the mobility class, the
        // replay class and the projection endpoint of a row, and how it is
        // launched (closed, as a rehearsal) and how soon it is stopped.
        "mobility" | "replay" | "projection" | "closed" | "rehearse" | "stop_bound_ms" => reserved(),
        // The auditor role (`TaskSpec::auditor`), which only a
        // kernel built with the auditor contract knows.
        "auditor" => {
            if !azos_limits::AUDIT {
                return Err(ParseError::Unsupported);
            }
            ext.auditor = bool_only(after)?;
            Ok(())
        }
        // The row's Domain lets its decision records leave the machine
        // (`TaskSpec::export_decisions`). Once per row: a second one would
        // silently win, and the answer decides what a peer reads.
        "safe" => bool_only(after).map(|on| ext.safe = on),
        // `"required"` (default) or `"deferred"`: whether the image must be on the volume at boot.
        // Once per row.
        "install" => {
            if ext.install.is_some() {
                return Err(ParseError::BadValue);
            }
            let (v, tail) = parse_quoted_string(after, crate::types::MAX_TASK_NAME_LEN)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            ext.install = Some(crate::types::InstallMode::from_bytes(v).ok_or(ParseError::UnknownEnumValue)?);
            Ok(())
        }
        // Who may fill a deferred row: `{ signer = "NAME", image_sha256 = "<64 hex>" }`, at least one
        // field. Once per row; whether the row is deferred is checked when the row is committed.
        "filled_by" => {
            if ext.filled_by.is_some() {
                return Err(ParseError::BadValue);
            }
            let (fields, n, tail) = parse_inline_table(after)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            let mut filled = crate::types::FilledBy { signer: MaybeStr::from_bytes(&[]), image_sha256: None };
            for (key, value) in &fields[..n] {
                let InlineValue::Str(s) = *value else { return Err(ParseError::TypeMismatch) };
                match key.as_bytes() {
                    b"signer" if filled.signer.is_empty() && !s.is_empty() && s.len() <= crate::types::MAX_TASK_NAME_LEN => {
                        filled.signer = MaybeStr::from_bytes(s);
                    }
                    b"image_sha256" if filled.image_sha256.is_none() => filled.image_sha256 = Some(parse_hex::<32>(s)?),
                    _ => return Err(ParseError::UnknownField),
                }
            }
            ext.filled_by = Some(filled);
            Ok(())
        }
        // Where the row's image file is read, an absolute path ([`TaskSpec::image`]).
        // Once per row; the shape is checked when the row is committed.
        "image" => {
            if ext.image.is_some() {
                return Err(ParseError::BadValue);
            }
            let (v, tail) = parse_quoted_string(after, crate::types::MAX_IMAGE_PATH_LEN)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            ext.image = Some(MaybeStr::from_bytes(v));
            Ok(())
        }
        "required" => bool_only(after).map(|on| ext.required = on),
        "wide_va" => bool_only(after).map(|on| ext.wide_va = on),
        "export_decisions" => {
            if ext.export_decisions.is_some() {
                return Err(ParseError::BadValue);
            }
            ext.export_decisions = Some(bool_only(after)?);
            Ok(())
        }
        "nodump" => {
            if ext.nodump.is_some() {
                return Err(ParseError::BadValue);
            }
            ext.nodump = Some(bool_only(after)?);
            Ok(())
        }
        // The endpoint names the row may be handed a call
        // capability on by its spawner (`receives = ["term"]`, the
        // `TaskSpec::receives_count` list). Once per row; the names' shape is
        // checked when the row is committed, that a row serves each one at
        // admission.
        // The rows a partial wake of this row thaws, as the signing tool
        // computed them (`Topology::wake_closure`).
        "wake_closure" => {
            if !azos_limits::SUSPEND_FREEZER {
                return Err(ParseError::Unsupported);
            }
            if ext.closure_len != 0 {
                return Err(ParseError::BadValue);
            }
            ext.closure_len = parse_string_array(
                after,
                crate::types::MAX_TASK_NAME_LEN,
                &mut ext.closure,
                ParseError::Admission(AdmissionError::BadRow(crate::RowKind::Wake)),
            )?;
            if ext.closure_len == 0 {
                return Err(ParseError::BadValue);
            }
            Ok(())
        }
        "receives" => {
            if ext.receives_len != 0 {
                return Err(ParseError::BadValue);
            }
            ext.receives_len = parse_string_array(
                after,
                crate::types::MAX_TASK_NAME_LEN,
                &mut ext.receives,
                ParseError::Admission(AdmissionError::TooManyImports),
            )?;
            Ok(())
        }
        // A periodic actuator (`TaskSpec::periodic`): with `period_us` and `safe_op`, once each per row and together
        // (checked when the row is committed).
        "stale_after_us" => {
            if ext.stale_after_us.is_some() {
                return Err(ParseError::BadValue);
            }
            ext.stale_after_us = Some(uint_only(after, u32::MAX as u64)? as u32);
            Ok(())
        }
        "safe_op" => {
            if ext.safe_op.is_some() {
                return Err(ParseError::BadValue);
            }
            let (v, tail) = parse_quoted_string(after, crate::types::MAX_TASK_NAME_LEN)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            ext.safe_op = Some(MaybeStr::from_bytes(v));
            Ok(())
        }
        // The row may be lent a directory by its spawner
        // (`TaskSpec::receives_dir`).
        "receives_dir" => bool_only(after).map(|on| ext.receives_dir = on),
        // The row's server is told the launch each message acts for ([`TaskSpec::sees_origin`]).
        "sees_origin" => bool_only(after).map(|on| ext.sees_origin = on),
        // Real-time profile, checked for feasibility by `Topology::deadline_admission`.
        // Decimal `u32`s; a value that does not fit is rejected, never truncated,
        // because a period that wrapped is a different schedule.
        "period_us" | "runtime_us" | "deadline_us" | "cpu_mask" | "core_class" => {
            let (n, _) = parse_unsigned_int(after)?;
            if key_str == "cpu_mask" {
                profile.cpu_mask = n;
                return Ok(());
            }
            let n = u32::try_from(n).map_err(|_| ParseError::BadValue)?;
            match key_str {
                "core_class" => profile.core_class = Some(u8::try_from(n).map_err(|_| ParseError::BadValue)?),
                // One key, one meaning: the real-time period, which a periodic actuator's spec takes too.
                "period_us" => {
                    if ext.period_us.is_some() {
                        return Err(ParseError::BadValue);
                    }
                    ext.period_us = Some(n);
                    if !cfg!(feature = "period-actuator-only-canary") {
                        profile.period_us = n;
                    }
                }
                "runtime_us" => profile.runtime_us = n,
                _ => profile.deadline_us = n,
            }
            Ok(())
        }
        _ => Err(ParseError::UnknownField),
    }
}

/// `["a", "b"]` on one line, each string at most `max_len` bytes, into `out`;
/// how many. `full` is the error when `out` cannot hold another.
fn parse_string_array<'a>(
    value: &'a [u8],
    max_len: usize,
    out: &mut [MaybeStr<'a>],
    full: ParseError,
) -> Result<usize, ParseError> {
    if !value.starts_with(b"[") {
        return Err(ParseError::BadValue);
    }
    let mut r = &value[1..];
    let mut n = 0;
    loop {
        r = skip_inline_ws(r);
        if r.starts_with(b"]") {
            return if skip_inline_ws(&r[1..]).is_empty() { Ok(n) } else { Err(ParseError::BadValue) };
        }
        let (v, tail) = parse_quoted_string(r, max_len)?;
        if n >= out.len() {
            return Err(full);
        }
        out[n] = MaybeStr::from_bytes(v);
        n += 1;
        r = skip_inline_ws(tail);
        if r.starts_with(b",") {
            r = &r[1..];
        } else if !r.starts_with(b"]") {
            return Err(ParseError::BadValue);
        }
    }
}


/// A `[peer.NAME]` section while it is being read: committed to the topology
/// when the next section (or the end of the file) closes it.
struct PeerStage<'a> {
    name: MaybeStr<'a>,
    nodes: [u32; crate::types::PEER_NODES],
    nodes_len: usize,
    pks: [[u8; 32]; crate::types::PEER_NODES],
    pks_len: usize,
    pks_declared: bool,
    legacy_measurement: bool,
    measurement_seen: bool,
}

impl<'a> PeerStage<'a> {
    fn new(name: MaybeStr<'a>, b: &Binding) -> Self {
        Self {
            name,
            nodes: [0; crate::types::PEER_NODES],
            nodes_len: 0,
            pks: [[0; 32]; crate::types::PEER_NODES],
            pks_len: 0,
            pks_declared: false,
            legacy_measurement: b.format == CAPS_FORMAT_MAX && b.minor < LEGACY_PEER_MEASUREMENT_BELOW,
            measurement_seen: false,
        }
    }

    /// One kv line: `nodes = [2, 3]` (decimal `u32`s on one line; a value that
    /// does not fit is refused, never truncated), and
    /// `noise_pk = ["<64 hex>", ...]` (one key per node, in order), and in a
    /// file older than [`LEGACY_PEER_MEASUREMENT_BELOW`] a `measurement` that is
    /// read and dropped. Repeating a key is refused. The completed row is checked
    /// when the section is committed ([`Topology::push_peer`]).
    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        match key {
            b"nodes" => {
                if !after.starts_with(b"[") {
                    return Err(ParseError::BadValue);
                }
                let mut r = &after[1..];
                self.nodes_len = 0;
                loop {
                    r = skip_inline_ws(r);
                    if r.starts_with(b"]") {
                        return if skip_inline_ws(&r[1..]).is_empty() { Ok(()) } else { Err(ParseError::BadValue) };
                    }
                    let (v, tail) = parse_unsigned_int(r)?;
                    let v = u32::try_from(v).map_err(|_| ParseError::BadValue)?;
                    if self.nodes_len >= self.nodes.len() {
                        return Err(ParseError::Admission(AdmissionError::BadPeer));
                    }
                    self.nodes[self.nodes_len] = v;
                    self.nodes_len += 1;
                    r = skip_inline_ws(tail);
                    if r.starts_with(b",") {
                        r = &r[1..];
                    } else if !r.starts_with(b"]") {
                        return Err(ParseError::BadValue);
                    }
                }
            }
            b"noise_pk" => {
                if self.pks_declared {
                    return Err(ParseError::BadValue);
                }
                self.pks_declared = true;
                let mut names = [MaybeStr::from_bytes(&[]); crate::types::PEER_NODES];
                let n = parse_string_array(after, 64, &mut names, ParseError::Admission(AdmissionError::BadPeer))?;
                for (i, k) in names[..n].iter().enumerate() {
                    self.pks[i] = parse_hex::<32>(k.as_bytes())?;
                }
                self.pks_len = n;
                Ok(())
            }
            b"measurement" if self.legacy_measurement => {
                if self.measurement_seen {
                    return Err(ParseError::BadValue);
                }
                self.measurement_seen = true;
                hex_only::<32>(after).map(|_| ())
            }
            _ => Err(ParseError::UnknownField),
        }
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        topology
            .push_peer(self.name, &self.nodes[..self.nodes_len], &self.pks[..self.pks_len])
            .map_err(ParseError::Admission)
    }
}

/// A section of one of the later kinds while it is being read:
/// committed to the topology when the next section (or the end of the file)
/// closes it. Every kind has the same shape: a `kv` per line, a `commit` that
/// checks what only the whole section can be checked for.
enum RowStage<'a> {
    Policy(PolicyStage<'a>),
    Livepatch(LivepatchStage<'a>),
    Degrade(DegradeStage<'a>),
    Clock(ClockStage),
    Swap(SwapStage<'a>),
    Login(LoginStage<'a>),
    Volume(VolumeStage<'a>),
    Guest(GuestStage<'a>),
    Route(RouteStage<'a>),
    Firewall(FirewallStage<'a>),
    V8(Stage8<'a>),
}

impl<'a> RowStage<'a> {
    /// The minor of the newest key the row has so far.
    fn needs(&self) -> Option<Minor> {
        match self {
            RowStage::V8(Stage8::Usb(row)) if row.seen & UsbStage::TRANSPORT != 0 => Some(Minor::UsbTransport),
            RowStage::V8(Stage8::Usb(row)) if row.seen & UsbStage::HC != 0 => Some(Minor::UsbHc),
            RowStage::V8(Stage8::Sensor(_)) => Some(Minor::SensorRows),
            _ => None,
        }
    }

    /// The stage a section header opens, for the kinds this enum holds.
    fn open(section: Section<'a>) -> Option<Self> {
        match section {
            Section::Policy(name) => Some(RowStage::Policy(PolicyStage::new(MaybeStr::from_bytes(name)))),
            Section::Livepatch(name) => Some(RowStage::Livepatch(LivepatchStage::new(MaybeStr::from_bytes(name)))),
            Section::Degrade(name) => Some(RowStage::Degrade(DegradeStage::new(MaybeStr::from_bytes(name)))),
            Section::Clock => Some(RowStage::Clock(ClockStage::new())),
            Section::Swap(name) => Some(RowStage::Swap(SwapStage::new(MaybeStr::from_bytes(name)))),
            Section::Login(name) => Some(RowStage::Login(LoginStage::new(MaybeStr::from_bytes(name)))),
            Section::Volume(name) => Some(RowStage::Volume(VolumeStage::new(MaybeStr::from_bytes(name)))),
            Section::Guest(name) => Some(RowStage::Guest(GuestStage::new(MaybeStr::from_bytes(name)))),
            Section::Route(name) => Some(RowStage::Route(RouteStage::new(MaybeStr::from_bytes(name)))),
            Section::Firewall(name) => Some(RowStage::Firewall(FirewallStage::new(MaybeStr::from_bytes(name)))),
            Section::V8(kind, name) => Some(RowStage::V8(Stage8::open(kind, MaybeStr::from_bytes(name)))),
            _ => None,
        }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        match self {
            RowStage::Policy(st) => st.kv(line),
            RowStage::Livepatch(st) => st.kv(line),
            RowStage::Degrade(st) => st.kv(line),
            RowStage::Clock(st) => st.kv(line),
            RowStage::Swap(st) => st.kv(line),
            RowStage::Login(st) => st.kv(line),
            RowStage::Volume(st) => st.kv(line),
            RowStage::Guest(st) => st.kv(line),
            RowStage::Route(st) => st.kv(line),
            RowStage::Firewall(st) => st.kv(line),
            RowStage::V8(st) => st.kv(line),
        }
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        match self {
            RowStage::Policy(st) => st.commit(topology),
            RowStage::Livepatch(st) => st.commit(topology),
            RowStage::Degrade(st) => st.commit(topology),
            RowStage::Clock(st) => st.commit(topology),
            RowStage::Swap(st) => st.commit(topology),
            RowStage::Login(st) => st.commit(topology),
            RowStage::Volume(st) => st.commit(topology),
            RowStage::Guest(st) => st.commit(topology),
            RowStage::Route(st) => st.commit(topology),
            RowStage::Firewall(st) => st.commit(topology),
            RowStage::V8(st) => st.commit(topology),
        }
    }
}

/// The stage of a [`Kind8`] section: one variant per [`Kind8`].
enum Stage8<'a> {
    Tsn(TsnStage<'a>),
    Fieldbus(FieldbusStage<'a>),
    Audio(AudioStage<'a>),
    Display(DisplayStage<'a>),
    User(UserStage<'a>),
    Key(KeyStage<'a>),
    Mission(MissionStage<'a>),
    PressureService(PressureStage<'a>),
    BootChain(BootChainStage<'a>),
    Island(IslandStage<'a>),
    Activity(ActivityStage<'a>),
    Numa(NumaStage<'a>),
    Envelope(EnvelopeStage<'a>),
    Rtc(RtcStage<'a>),
    Geofence(GeofenceStage),
    Nic(NicStage<'a>),
    Model(ModelStage<'a>),
    Usb(UsbStage<'a>),
    Sensor(sensor::SensorStage<'a>),
    DeviceAllow(DeviceAllowStage<'a>),
    IrqThread(IrqThreadStage),
}

impl<'a> Stage8<'a> {
    fn open(kind: Kind8, name: MaybeStr<'a>) -> Self {
        match kind {
            Kind8::Tsn => Stage8::Tsn(TsnStage::new(name)),
            Kind8::Fieldbus => Stage8::Fieldbus(FieldbusStage::new(name)),
            Kind8::Audio => Stage8::Audio(AudioStage::new(name)),
            Kind8::Display => Stage8::Display(DisplayStage::new(name)),
            Kind8::User => Stage8::User(UserStage::new(name)),
            Kind8::Key => Stage8::Key(KeyStage::new(name)),
            Kind8::Mission => Stage8::Mission(MissionStage::new()),
            Kind8::PressureService => Stage8::PressureService(PressureStage::new()),
            Kind8::BootChain => Stage8::BootChain(BootChainStage::new(name)),
            Kind8::Island => Stage8::Island(IslandStage::new(name)),
            Kind8::Activity => Stage8::Activity(ActivityStage::new(name)),
            Kind8::Numa => Stage8::Numa(NumaStage::new(name)),
            Kind8::Envelope => Stage8::Envelope(EnvelopeStage::new(name)),
            Kind8::Rtc => Stage8::Rtc(RtcStage::new()),
            Kind8::Geofence => Stage8::Geofence(GeofenceStage::new()),
            Kind8::Nic => Stage8::Nic(NicStage::new(name)),
            Kind8::Model => Stage8::Model(ModelStage::new(name)),
            Kind8::Usb => Stage8::Usb(UsbStage::new(name)),
            Kind8::Sensor => Stage8::Sensor(sensor::SensorStage::new(name)),
            Kind8::DeviceAllow => Stage8::DeviceAllow(DeviceAllowStage::new(name)),
            Kind8::IrqThread => Stage8::IrqThread(IrqThreadStage::new(name)),
        }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        match self {
            Stage8::Tsn(st) => st.kv(line),
            Stage8::Fieldbus(st) => st.kv(line),
            Stage8::Audio(st) => st.kv(line),
            Stage8::Display(st) => st.kv(line),
            Stage8::User(st) => st.kv(line),
            Stage8::Key(st) => st.kv(line),
            Stage8::Mission(st) => st.kv(line),
            Stage8::PressureService(st) => st.kv(line),
            Stage8::BootChain(st) => st.kv(line),
            Stage8::Island(st) => st.kv(line),
            Stage8::Activity(st) => st.kv(line),
            Stage8::Numa(st) => st.kv(line),
            Stage8::Envelope(st) => st.kv(line),
            Stage8::Rtc(st) => st.kv(line),
            Stage8::Geofence(st) => st.kv(line),
            Stage8::Nic(st) => st.kv(line),
            Stage8::Model(st) => st.kv(line),
            Stage8::Usb(st) => st.kv(line),
            Stage8::Sensor(st) => st.kv(line),
            Stage8::DeviceAllow(st) => st.kv(line),
            Stage8::IrqThread(st) => st.kv(line),
        }
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        match self {
            Stage8::Tsn(st) => st.commit(topology),
            Stage8::Fieldbus(st) => st.commit(topology),
            Stage8::Audio(st) => st.commit(topology),
            Stage8::Display(st) => st.commit(topology),
            Stage8::User(st) => st.commit(topology),
            Stage8::Key(st) => st.commit(topology),
            Stage8::Mission(st) => st.commit(topology),
            Stage8::PressureService(st) => st.commit(topology),
            Stage8::BootChain(st) => st.commit(topology),
            Stage8::Island(st) => st.commit(topology),
            Stage8::Activity(st) => st.commit(topology),
            Stage8::Numa(st) => st.commit(topology),
            Stage8::Envelope(st) => st.commit(topology),
            Stage8::Rtc(st) => st.commit(topology),
            Stage8::Geofence(st) => st.commit(topology),
            Stage8::Nic(st) => st.commit(topology),
            Stage8::Model(st) => st.commit(topology),
            Stage8::Usb(st) => st.commit(topology),
            Stage8::Sensor(st) => st.commit(topology),
            Stage8::DeviceAllow(st) => st.commit(topology),
            Stage8::IrqThread(st) => st.commit(topology),
        }
    }
}

// ── TOPO-ROWS-C rows ──────────────────────────────────

/// Take `bit` of `seen`: a key may appear once.
fn claim(seen: &mut u16, bit: u16) -> Result<(), ParseError> {
    if *seen & bit != 0 {
        return Err(ParseError::BadValue);
    }
    *seen |= bit;
    Ok(())
}

/// A quoted row or device name (checked for its alphabet by `Topology::push_*`).
fn name_value<'a>(after: &'a [u8]) -> Result<MaybeStr<'a>, ParseError> {
    Ok(MaybeStr::from_bytes(quoted_only(after, crate::types::MAX_TASK_NAME_LEN)?))
}

/// `"aa:bb:cc:dd:ee:ff"`.
fn mac_value(after: &[u8]) -> Result<[u8; 6], ParseError> {
    let s = quoted_only(after, 17)?;
    if s.len() != 17 {
        return Err(ParseError::BadValue);
    }
    let mut mac = [0u8; 6];
    for (i, out) in mac.iter_mut().enumerate() {
        if i != 0 && s[i * 3 - 1] != b':' {
            return Err(ParseError::BadValue);
        }
        *out = parse_hex::<1>(&s[i * 3..i * 3 + 2])?[0];
    }
    Ok(mac)
}

/// Four hex digits, a USB vendor or product id.
fn usb_id_value(after: &[u8]) -> Result<u16, ParseError> {
    Ok(u16::from_be_bytes(hex_only::<2>(after)?))
}

/// A `[tsn.NAME]` section: `dev`, `window_us` and `link_budget`, all required.
struct TsnStage<'a> {
    spec: TsnSpec<'a>,
    seen: u16,
}

impl<'a> TsnStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: TsnSpec { name, ..TsnSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"dev" => 1,
            b"window_us" => 2,
            b"link_budget" => 4,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.dev = name_value(after)?,
            2 => self.spec.window_us = uint_only(after, u32::MAX as u64)? as u32,
            _ => self.spec.link_budget = uint_only(after, u32::MAX as u64)? as u32,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen != 7 {
            return Err(ParseError::MissingField);
        }
        topology.push_tsn(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[fieldbus.NAME]` section: `kind` and `dev` (required), `cycle_us`.
struct FieldbusStage<'a> {
    spec: FieldbusSpec<'a>,
    seen: u16,
}

impl<'a> FieldbusStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: FieldbusSpec { name, ..FieldbusSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"kind" => 1,
            b"dev" => 2,
            b"cycle_us" => 4,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.kind = FieldbusKind::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            2 => self.spec.dev = name_value(after)?,
            _ => self.spec.cycle_us = uint_only(after, u32::MAX as u64)? as u32,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 3 != 3 {
            return Err(ParseError::MissingField);
        }
        topology.push_fieldbus(self.spec).map_err(ParseError::Admission)
    }
}

/// An `[audio.NAME]` section: `dev`, `rate_hz` and `channels` (required),
/// `dir` (default `playback`).
struct AudioStage<'a> {
    spec: AudioSpec<'a>,
    seen: u16,
}

impl<'a> AudioStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: AudioSpec { name, ..AudioSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"dev" => 1,
            b"rate_hz" => 2,
            b"channels" => 4,
            b"dir" => 8,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.dev = name_value(after)?,
            2 => self.spec.rate_hz = uint_only(after, u32::MAX as u64)? as u32,
            4 => self.spec.channels = uint_only(after, u8::MAX as u64)? as u8,
            _ => self.spec.dir = AudioDir::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 7 != 7 {
            return Err(ParseError::MissingField);
        }
        topology.push_audio(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[display.NAME]` section: `dev`, `width` and `height` (required),
/// `rotation`, `primary`.
struct DisplayStage<'a> {
    spec: DisplaySpec<'a>,
    seen: u16,
}

impl<'a> DisplayStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: DisplaySpec { name, ..DisplaySpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"dev" => 1,
            b"width" => 2,
            b"height" => 4,
            b"rotation" => 8,
            b"primary" => 16,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.dev = name_value(after)?,
            2 => self.spec.width = uint_only(after, u16::MAX as u64)? as u16,
            4 => self.spec.height = uint_only(after, u16::MAX as u64)? as u16,
            8 => self.spec.rotation = uint_only(after, u16::MAX as u64)? as u16,
            _ => self.spec.primary = bool_only(after)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 7 != 7 {
            return Err(ParseError::MissingField);
        }
        topology.push_display(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[user.NAME]` section: `root` and `keystore`, both required.
struct UserStage<'a> {
    spec: UserSpec<'a>,
    seen: u16,
}

impl<'a> UserStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: UserSpec { name, ..UserSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"root" => 1,
            b"keystore" => 2,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        let path = MaybeStr::from_bytes(quoted_only(after, crate::types::MAX_TARGET_LEN)?);
        if bit == 1 {
            self.spec.root = path;
        } else {
            self.spec.keystore = path;
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen != 3 {
            return Err(ParseError::MissingField);
        }
        topology.push_user(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[key.NAME]` section: `purpose` and `source` (required), `user`.
struct KeyStage<'a> {
    spec: KeySpec<'a>,
    seen: u16,
}

impl<'a> KeyStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: KeySpec { name, ..KeySpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"purpose" => 1,
            b"source" => 2,
            b"user" => 4,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.purpose = KeyPurpose::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            2 => self.spec.source = KeySource::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            _ => self.spec.user = Some(name_value(after)?),
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 3 != 3 {
            return Err(ParseError::MissingField);
        }
        topology.push_key(self.spec).map_err(ParseError::Admission)
    }
}

/// The `[mission]` section: `reserve_mj` (required), `task`.
struct MissionStage<'a> {
    spec: MissionSpec<'a>,
    seen: u16,
}

impl<'a> MissionStage<'a> {
    fn new() -> Self {
        Self { spec: MissionSpec { reserve_mj: 0, task: None }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"reserve_mj" => 1,
            b"task" => 2,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.reserve_mj = uint_only(after, u32::MAX as u64)? as u32,
            _ => self.spec.task = Some(name_value(after)?),
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 1 == 0 {
            return Err(ParseError::MissingField);
        }
        topology.set_mission(self.spec).map_err(ParseError::Admission)
    }
}

/// The `[geofence]` section: `position_sources` (required), a quoted
/// comma-separated list of `GEOFENCE_SOURCE_NAMES`, each at most once.
struct GeofenceStage {
    spec: crate::types::GeofenceSpec,
    seen: u16,
}

impl GeofenceStage {
    fn new() -> Self {
        Self { spec: crate::types::GeofenceSpec { position_sources: 0 }, seen: 0 }
    }

    fn kv(&mut self, line: &[u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        if key != b"position_sources" {
            return Err(ParseError::UnknownField);
        }
        claim(&mut self.seen, 1)?;
        let list = quoted_only(after, 64)?;
        for name in list.split(|&b| b == b',') {
            let name = trim_trailing_ws(name.trim_ascii_start());
            let bit = crate::types::GEOFENCE_SOURCE_NAMES.iter().position(|n| n.as_bytes() == name)
                .ok_or(ParseError::BadValue)?;
            if self.spec.position_sources & (1 << bit) != 0 {
                return Err(ParseError::BadValue);
            }
            self.spec.position_sources |= 1 << bit;
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'_>) -> Result<(), ParseError> {
        if self.seen & 1 == 0 {
            return Err(ParseError::MissingField);
        }
        topology.set_geofence(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[boot_chain.NAME]` section: `stage` and `digest`, both required.
struct BootChainStage<'a> {
    spec: BootChainSpec<'a>,
    seen: u16,
}

impl<'a> BootChainStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: BootChainSpec { name, ..BootChainSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"stage" => 1,
            b"digest" => 2,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.stage = uint_only(after, u8::MAX as u64)? as u8,
            _ => self.spec.digest = hex_only::<32>(after)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen != 3 {
            return Err(ParseError::MissingField);
        }
        topology.push_boot_stage(self.spec).map_err(ParseError::Admission)
    }
}

/// An `[island.NAME]` section: `image`, `sha256` and `mailbox` (required),
/// `wake` (default none).
struct IslandStage<'a> {
    spec: IslandSpec<'a>,
    seen: u16,
}

impl<'a> IslandStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: IslandSpec { name, ..IslandSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"image" => 1,
            b"sha256" => 2,
            b"mailbox" => 4,
            b"wake" => 8,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.image = name_value(after)?,
            2 => self.spec.sha256 = hex_only::<32>(after)?,
            4 => self.spec.mailbox = name_value(after)?,
            _ => {
                let n = parse_string_array(
                    after,
                    crate::types::MAX_TASK_NAME_LEN,
                    &mut self.spec.wake,
                    ParseError::Admission(AdmissionError::BadRow(crate::RowKind::Island)),
                )?;
                self.spec.wake_len = n as u8;
            }
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 7 != 7 {
            return Err(ParseError::MissingField);
        }
        topology.push_island(self.spec).map_err(ParseError::Admission)
    }
}

/// An `[activity.NAME]` section: `task` and `trigger` (required),
/// `period_ms`, and `wakes`: a timer row whose period wakes its task out of a
/// system suspend.
struct ActivityStage<'a> {
    spec: ActivitySpec<'a>,
    seen: u16,
    wakes: bool,
}

impl<'a> ActivityStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: ActivitySpec { name, ..ActivitySpec::empty() }, seen: 0, wakes: false }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"task" => 1,
            b"trigger" => 2,
            b"period_ms" => 4,
            b"wakes" => 8,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.task = name_value(after)?,
            2 => {
                self.spec.trigger =
                    ActivityTrigger::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?
            }
            4 => self.spec.period_ms = uint_only(after, u32::MAX as u64)? as u32,
            _ => self.wakes = bool_only(after)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 3 != 3 {
            return Err(ParseError::MissingField);
        }
        if self.wakes {
            if self.spec.trigger != ActivityTrigger::Timer {
                return Err(ParseError::BadValue);
            }
            if !azos_limits::SUSPEND_FREEZER {
                return Err(ParseError::Unsupported);
            }
        }
        topology.push_activity(self.spec).map_err(ParseError::Admission)?;
        if self.wakes {
            let wake = crate::types::WakeSpec {
                kind: crate::types::WakeKind::Timer,
                holder: self.spec.task,
                root: self.spec.task,
                target: MaybeStr::from_bytes(&[]),
                period_ms: self.spec.period_ms,
            };
            topology.push_wake(wake).map_err(ParseError::Admission)?;
        }
        Ok(())
    }
}

/// A `[numa.NAME]` section: `node` and `cpus`, both required.
struct NumaStage<'a> {
    spec: NumaSpec<'a>,
    seen: u16,
}

impl<'a> NumaStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: NumaSpec { name, ..NumaSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"node" => 1,
            b"cpus" => 2,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.node = uint_only(after, u8::MAX as u64)? as u8,
            _ => self.spec.cpus = uint_only(after, u64::MAX)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen != 3 {
            return Err(ParseError::MissingField);
        }
        topology.push_numa(self.spec).map_err(ParseError::Admission)
    }
}

/// An `[envelope.NAME]` section: `kind`, `class` and `level`, all required.
struct EnvelopeStage<'a> {
    spec: EnvelopeSpec<'a>,
    seen: u16,
}

impl<'a> EnvelopeStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: EnvelopeSpec { name, ..EnvelopeSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"kind" => 1,
            b"class" => 2,
            b"level" => 4,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.kind = EffectKind::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            2 => self.spec.class = name_value(after)?,
            _ => self.spec.level = Envelope::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen != 7 {
            return Err(ParseError::MissingField);
        }
        topology.push_envelope(self.spec).map_err(ParseError::Admission)
    }
}

/// The `[rtc]` section: `dev` (required), `utc` (default `true`).
struct RtcStage<'a> {
    spec: RtcSpec<'a>,
    seen: u16,
}

impl<'a> RtcStage<'a> {
    fn new() -> Self {
        Self { spec: RtcSpec { dev: MaybeStr::from_bytes(&[]), utc: true }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"dev" => 1,
            b"utc" => 2,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.dev = name_value(after)?,
            _ => self.spec.utc = bool_only(after)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 1 == 0 {
            return Err(ParseError::MissingField);
        }
        topology.set_rtc(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[nic.NAME]` section: `dev` (required), `mtu`, `mac`.
struct NicStage<'a> {
    spec: NicSpec<'a>,
    seen: u16,
}

impl<'a> NicStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: NicSpec { name, ..NicSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"dev" => 1,
            b"mtu" => 2,
            b"mac" => 4,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.dev = name_value(after)?,
            2 => self.spec.mtu = uint_only(after, u16::MAX as u64)? as u16,
            _ => self.spec.mac = Some(mac_value(after)?),
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 1 == 0 {
            return Err(ParseError::MissingField);
        }
        topology.push_nic(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[model.NAME]` section: `bundle` (required), `variant`.
struct ModelStage<'a> {
    spec: ModelSpec<'a>,
    seen: u16,
}

impl<'a> ModelStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: ModelSpec { name, ..ModelSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"bundle" => 1,
            b"variant" => 2,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.spec.bundle = hex_only::<32>(after)?,
            _ => self.spec.variant = name_value(after)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 1 == 0 {
            return Err(ParseError::MissingField);
        }
        topology.push_model(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[usb.NAME]` section: `authorize` (required), `vid`, `pid`, `class`, `port`, `hc`, `transport`.
struct UsbStage<'a> {
    spec: UsbSpec<'a>,
    seen: u16,
}

impl<'a> UsbStage<'a> {
    const HC: u16 = 32;
    const TRANSPORT: u16 = 64;

    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: UsbSpec { name, ..UsbSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"authorize" => 1,
            b"vid" => 2,
            b"pid" => 4,
            b"class" => 8,
            b"port" => 16,
            b"hc" => Self::HC,
            b"transport" => Self::TRANSPORT,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => {
                self.spec.authorize =
                    UsbAuthorize::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?
            }
            2 => self.spec.vid = Some(usb_id_value(after)?),
            4 => self.spec.pid = Some(usb_id_value(after)?),
            8 => self.spec.class = Some(uint_only(after, u8::MAX as u64)? as u8),
            Self::HC => {
                self.spec.hc = MaybeStr::from_bytes(quoted_only(after, crate::types::USB_CONTROLLER_MAX)?);
                // Empty would read as no controller named: every one.
                if self.spec.hc.is_empty() {
                    return Err(ParseError::BadValue);
                }
            }
            // Any other is what the device offers, and is not said.
            Self::TRANSPORT if quoted_only(after, 16)? == b"bulk-only" => self.spec.bulk_only = true,
            Self::TRANSPORT => return Err(ParseError::UnknownEnumValue),
            _ => self.spec.port = Some(uint_only(after, u8::MAX as u64)? as u8),
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 1 == 0 {
            return Err(ParseError::MissingField);
        }
        topology.push_usb(self.spec).map_err(ParseError::Admission)
    }
}


/// A `[device_allow.NAME]` section: `match` (`"pci-id:VVVV:DDDD@DD.F/DD.F"`: the ids, then the route from the root
/// complex, each hop a device and a function number in hex), `reason` and `mode = "passthrough"`, all required.
struct DeviceAllowStage<'a> {
    spec: DeviceAllowSpec<'a>,
    seen: u16,
}

impl<'a> DeviceAllowStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: DeviceAllowSpec { name, ..DeviceAllowSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"match" => 1,
            b"reason" => 2,
            b"mode" => 4,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => device_allow_match(quoted_only(after, 64)?, &mut self.spec)?,
            2 => self.spec.reason = MaybeStr::from_bytes(quoted_only(after, DEVICE_ALLOW_REASON_MAX)?),
            _ => {
                if quoted_only(after, 16)? != b"passthrough" {
                    return Err(ParseError::UnknownEnumValue);
                }
            }
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 7 != 7 {
            return Err(ParseError::MissingField);
        }
        topology.push_device_allow(self.spec).map_err(ParseError::Admission)
    }
}

/// `pci-id:VVVV:DDDD@DD.F/DD.F`: four hex digits each for the vendor and the device, then one to
/// [`DEVICE_ALLOW_ROUTE_MAX`] hops. A form with no route (an id alone, or a bus address) is refused: it names whatever
/// is plugged in there.
fn device_allow_match(m: &[u8], spec: &mut DeviceAllowSpec<'_>) -> Result<(), ParseError> {
    let rest = m.strip_prefix(b"pci-id:").ok_or(ParseError::BadValue)?;
    let (ids, route) = match rest.iter().position(|&b| b == b'@') {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => return Err(ParseError::BadValue),
    };
    let hex4 = |s: &[u8]| -> Result<u16, ParseError> {
        if s.len() != 4 || !s.iter().all(u8::is_ascii_hexdigit) {
            return Err(ParseError::BadValue);
        }
        Ok(s.iter().fold(0u16, |v, &d| v << 4 | (d as char).to_digit(16).unwrap_or(0) as u16))
    };
    let colon = ids.iter().position(|&b| b == b':').ok_or(ParseError::BadValue)?;
    spec.vendor = hex4(&ids[..colon])?;
    spec.device = hex4(&ids[colon + 1..])?;
    let mut n = 0;
    for hop in route.split(|&b| b == b'/') {
        let (d, f) = match hop {
            [d1, d0, b'.', f] if d1.is_ascii_hexdigit() && d0.is_ascii_hexdigit() && f.is_ascii_hexdigit() => {
                (((*d1 as char).to_digit(16).unwrap_or(0) << 4 | (*d0 as char).to_digit(16).unwrap_or(0)) as u8, (*f as char).to_digit(16).unwrap_or(0) as u8)
            }
            _ => return Err(ParseError::BadValue),
        };
        if n == DEVICE_ALLOW_ROUTE_MAX {
            return Err(ParseError::BadValue);
        }
        spec.route[n] = (d, f);
        n += 1;
    }
    spec.route_len = n as u8;
    Ok(())
}

/// A `[policy.NAME]` section: `domain = "<task row>"` (required),
/// `scope = "self" | "subtree"`, `create_endpoints = bool`,
/// `create_ports = bool`, `memobj_max_pages = N`, each at most once.
struct PolicyStage<'a> {
    spec: PolicySpec<'a>,
    seen: u8,
}

impl<'a> PolicyStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: PolicySpec { name, ..PolicySpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"domain" => 1,
            b"scope" => 2,
            b"create_endpoints" => 4,
            b"create_ports" => 8,
            b"memobj_max_pages" => 16,
            _ => return Err(ParseError::UnknownField),
        };
        if self.seen & bit != 0 {
            return Err(ParseError::BadValue);
        }
        self.seen |= bit;
        match bit {
            1 => self.spec.domain = MaybeStr::from_bytes(quoted_only(after, crate::types::MAX_TASK_NAME_LEN)?),
            2 => {
                self.spec.scope =
                    PolicyScope::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?
            }
            4 => self.spec.create_endpoints = bool_only(after)?,
            8 => self.spec.create_ports = bool_only(after)?,
            _ => self.spec.memobj_max_pages = uint_only(after, u32::MAX as u64)? as u32,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 1 == 0 {
            return Err(ParseError::MissingField);
        }
        topology.push_policy(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[livepatch.NAME]` section: `isa`, `build_id`, `sec_epoch` and `sha256`,
/// all required, each at most once.
struct LivepatchStage<'a> {
    spec: LivepatchSpec<'a>,
    seen: u8,
}

impl<'a> LivepatchStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: LivepatchSpec { name, ..LivepatchSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"isa" => 1,
            b"build_id" => 2,
            b"sec_epoch" => 4,
            b"sha256" => 8,
            _ => return Err(ParseError::UnknownField),
        };
        if self.seen & bit != 0 {
            return Err(ParseError::BadValue);
        }
        self.seen |= bit;
        match bit {
            1 => self.spec.isa = PatchIsa::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            2 => {
                let hex = quoted_only(after, 2 * 32)?;
                if hex.len() % 2 != 0 || hex.len() < 2 * BuildId::MIN_LEN {
                    return Err(ParseError::BadValue);
                }
                let mut buf = [0u8; 32];
                let n = hex.len() / 2;
                for (i, pair) in hex.chunks(2).enumerate() {
                    buf[i] = parse_hex::<1>(pair)?[0];
                }
                self.spec.build_id = BuildId::new(&buf[..n]).ok_or(ParseError::BadValue)?;
            }
            4 => self.spec.sec_epoch = uint_only(after, u32::MAX as u64)? as u32,
            _ => self.spec.sha256 = hex_only::<32>(after)?,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen != 15 {
            return Err(ParseError::MissingField);
        }
        topology.push_livepatch(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[degrade.NAME]` section: `level` and `battery_pct` (required),
/// `clear_pct` (default `battery_pct`), each at most once.
struct DegradeStage<'a> {
    spec: DegradeSpec<'a>,
    seen: u8,
}

impl<'a> DegradeStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: DegradeSpec { name, ..DegradeSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"level" => 1,
            b"battery_pct" => 2,
            b"clear_pct" => 4,
            _ => return Err(ParseError::UnknownField),
        };
        if self.seen & bit != 0 {
            return Err(ParseError::BadValue);
        }
        self.seen |= bit;
        match bit {
            1 => self.spec.level = Envelope::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            2 => self.spec.battery_pct = uint_only(after, 100)? as u8,
            _ => self.spec.clear_pct = uint_only(after, 100)? as u8,
        }
        Ok(())
    }

    fn commit(mut self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 3 != 3 {
            return Err(ParseError::MissingField);
        }
        if self.seen & 4 == 0 {
            self.spec.clear_pct = self.spec.battery_pct;
        }
        topology.push_degrade(self.spec).map_err(ParseError::Admission)
    }
}

/// The `[clock]` section: `ptp_domain = N`,
/// `leaps = ["<unix>:<offset>", ...]`, and the PTP master lists
/// `masters = ["<16 hex>", ...]` and `trusted = [...]` (one line each), each at most once.
struct ClockStage {
    ptp_domain: Option<u8>,
    leaps: [LeapEntry; crate::types::LEAP_ENTRIES],
    leaps_len: usize,
    leaps_seen: bool,
    masters: [crate::types::ClockIdentity; crate::types::CLOCK_IDENTITIES],
    masters_len: usize,
    masters_seen: bool,
    trusted: [crate::types::ClockIdentity; crate::types::CLOCK_IDENTITIES],
    trusted_len: usize,
    trusted_seen: bool,
}

/// One quoted line of 16-hex-digit identities, at most `CLOCK_IDENTITIES`.
fn parse_identities(
    after: &[u8],
    out: &mut [crate::types::ClockIdentity; crate::types::CLOCK_IDENTITIES],
) -> Result<usize, ParseError> {
    let mut entries = [MaybeStr::from_bytes(&[]); crate::types::CLOCK_IDENTITIES];
    let n = parse_string_array(after, 16, &mut entries, ParseError::Admission(AdmissionError::BadRow(crate::RowKind::Clock)))?;
    for (slot, e) in out.iter_mut().zip(&entries[..n]) {
        *slot = parse_hex::<8>(e.as_bytes())?;
    }
    Ok(n)
}

impl ClockStage {
    fn new() -> Self {
        Self {
            ptp_domain: None,
            leaps: [LeapEntry { utc_secs: 0, tai_offset: 0 }; crate::types::LEAP_ENTRIES],
            leaps_len: 0,
            leaps_seen: false,
            masters: [[0; 8]; crate::types::CLOCK_IDENTITIES],
            masters_len: 0,
            masters_seen: false,
            trusted: [[0; 8]; crate::types::CLOCK_IDENTITIES],
            trusted_len: 0,
            trusted_seen: false,
        }
    }

    fn kv(&mut self, line: &[u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        match key {
            b"masters" => {
                if core::mem::replace(&mut self.masters_seen, true) {
                    return Err(ParseError::BadValue);
                }
                self.masters_len = parse_identities(after, &mut self.masters)?;
            }
            b"trusted" => {
                if core::mem::replace(&mut self.trusted_seen, true) {
                    return Err(ParseError::BadValue);
                }
                self.trusted_len = parse_identities(after, &mut self.trusted)?;
            }
            b"ptp_domain" => {
                if self.ptp_domain.is_some() {
                    return Err(ParseError::BadValue);
                }
                self.ptp_domain = Some(uint_only(after, crate::types::PTP_DOMAIN_MAX as u64)? as u8);
            }
            b"leaps" => {
                if self.leaps_seen {
                    return Err(ParseError::BadValue);
                }
                self.leaps_seen = true;
                let mut entries = [MaybeStr::from_bytes(&[]); crate::types::LEAP_ENTRIES];
                let n = parse_string_array(
                    after,
                    32,
                    &mut entries,
                    ParseError::Admission(AdmissionError::DuplicateRow(crate::RowKind::Clock)),
                )?;
                for (i, e) in entries[..n].iter().enumerate() {
                    let b = e.as_bytes();
                    let colon = b.iter().position(|&c| c == b':').ok_or(ParseError::BadValue)?;
                    let secs = uint_only(&b[..colon], u64::MAX)?;
                    let off = uint_only(&b[colon + 1..], u16::MAX as u64)?;
                    self.leaps[i] = LeapEntry { utc_secs: secs, tai_offset: off as u16 };
                }
                self.leaps_len = n;
            }
            _ => return Err(ParseError::UnknownField),
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'_>) -> Result<(), ParseError> {
        topology.set_clock(self.ptp_domain, &self.leaps[..self.leaps_len]).map_err(ParseError::Admission)?;
        topology
            .set_clock_masters(&self.masters[..self.masters_len], &self.trusted[..self.trusted_len])
            .map_err(ParseError::Admission)
    }
}

/// A `[swap.NAME]` section: exactly one of `partition = "gpt:<GUID>"` and
/// `volume = "NAME"`, once.
struct SwapStage<'a> {
    spec: SwapSpec<'a>,
    seen: bool,
}

impl<'a> SwapStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: SwapSpec { name, ..SwapSpec::empty() }, seen: false }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        if key != b"partition" && key != b"volume" {
            return Err(ParseError::UnknownField);
        }
        if self.seen {
            return Err(ParseError::BadValue);
        }
        self.seen = true;
        if key == b"volume" {
            self.spec.volume = name_value(after)?;
        } else {
            self.spec.partition = partition_only(after)?;
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if !self.seen {
            return Err(ParseError::MissingField);
        }
        topology.push_swap(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[login.NAME]` section: `id = N` and either `ssh_key = ["<64 hex>", ...]` or `erased = true`, each once.
struct LoginStage<'a> {
    keys: [[u8; 32]; LOGIN_KEYS],
    keys_len: usize,
    name: MaybeStr<'a>,
    id: Option<u32>,
    seen: bool,
    erased: bool,
}

impl<'a> LoginStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { keys: [[0; 32]; LOGIN_KEYS], keys_len: 0, name, id: None, seen: false, erased: false }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        match key {
            b"ssh_key" if !self.seen => self.seen = true,
            b"id" if self.id.is_none() => {
                self.id = Some(uint_only(after, u64::from(u32::MAX))? as u32);
                return Ok(());
            }
            b"erased" if !self.erased && after == b"true" => {
                self.erased = true;
                return Ok(());
            }
            b"ssh_key" | b"id" | b"erased" => return Err(ParseError::BadValue),
            _ => return Err(ParseError::UnknownField),
        }
        let mut hex = [MaybeStr::from_bytes(&[]); LOGIN_KEYS];
        let n = parse_string_array(after, 64, &mut hex, ParseError::Admission(AdmissionError::BadRow(crate::RowKind::Login)))?;
        for (i, k) in hex[..n].iter().enumerate() {
            self.keys[i] = parse_hex::<32>(k.as_bytes())?;
        }
        self.keys_len = n;
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        let id = self.id.ok_or(ParseError::MissingField)?;
        match (self.seen, self.erased) {
            (true, false) => topology.push_login(self.name, id, &self.keys[..self.keys_len]).map_err(ParseError::Admission),
            (false, true) => topology.push_erased_login(self.name, id).map_err(ParseError::Admission),
            (true, true) => Err(ParseError::BadValue),
            (false, false) => Err(ParseError::MissingField),
        }
    }
}

/// A `[volume.NAME]` section: `partition` and `mount` (required),
/// `read_only`, `aead`, `verity_root`, `format`, each at most once.
struct VolumeStage<'a> {
    spec: VolumeSpec<'a>,
    seen: u8,
}

impl<'a> VolumeStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: VolumeSpec { name, ..VolumeSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"partition" => 1,
            b"mount" => 2,
            b"read_only" => 4,
            b"aead" => 8,
            b"verity_root" => 16,
            b"format" => 32,
            _ => return Err(ParseError::UnknownField),
        };
        if self.seen & bit != 0 {
            return Err(ParseError::BadValue);
        }
        self.seen |= bit;
        match bit {
            1 => self.spec.partition = partition_only(after)?,
            2 => self.spec.mount = MaybeStr::from_bytes(quoted_only(after, crate::types::MAX_TARGET_LEN)?),
            4 => self.spec.read_only = bool_only(after)?,
            8 => self.spec.aead = bool_only(after)?,
            16 => self.spec.verity_root = Some(hex_only::<32>(after)?),
            _ => {
                self.spec.format = match quoted_only(after, 8)? {
                    b"azvol" => crate::types::VolumeFormat::Azvol,
                    b"ext4" => crate::types::VolumeFormat::Ext4,
                    _ => return Err(ParseError::BadValue),
                }
            }
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 3 != 3 {
            return Err(ParseError::MissingField);
        }
        topology.push_volume(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[guest.NAME]` section: `cpus`, `mem_mib` and `envelope` (required),
/// `devices` (default none), each at most once; and
/// `passthrough`, `static`, `pcpus` and `mem_base`.
struct GuestStage<'a> {
    spec: GuestSpec<'a>,
    seen: u8,
}

impl<'a> GuestStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: GuestSpec { name, ..GuestSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"cpus" => 1,
            b"mem_mib" => 2,
            b"envelope" => 4,
            b"devices" => 8,
            b"passthrough" => 16,
            b"static" => 32,
            b"pcpus" => 64,
            b"mem_base" => 128,
            _ => return Err(ParseError::UnknownField),
        };
        if self.seen & bit != 0 {
            return Err(ParseError::BadValue);
        }
        self.seen |= bit;
        match bit {
            1 => self.spec.cpus = uint_only(after, u8::MAX as u64)? as u8,
            2 => self.spec.mem_mib = uint_only(after, u32::MAX as u64)? as u32,
            4 => self.spec.envelope = Envelope::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            16 => {
                let n = parse_string_array(
                    after,
                    crate::types::MAX_TASK_NAME_LEN,
                    &mut self.spec.passthrough,
                    ParseError::Admission(AdmissionError::BadRow(crate::RowKind::Guest)),
                )?;
                self.spec.passthrough_len = n as u8;
            }
            32 => self.spec.static_partition = bool_only(after)?,
            64 => self.spec.pcpus = uint_only(after, u64::MAX)?,
            128 => self.spec.mem_base = uint_only(after, u64::MAX)?,
            _ => {
                let n = parse_string_array(
                    after,
                    crate::types::MAX_TASK_NAME_LEN,
                    &mut self.spec.devices,
                    ParseError::Admission(AdmissionError::BadRow(crate::RowKind::Guest)),
                )?;
                self.spec.devices_len = n as u8;
            }
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 7 != 7 {
            return Err(ParseError::MissingField);
        }
        topology.push_guest(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[route.NAME]` section: `dest` and `dev` (required), `via`, `metric`,
/// each at most once.
struct RouteStage<'a> {
    spec: RouteSpec<'a>,
    seen: u8,
}

impl<'a> RouteStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: RouteSpec { name, ..RouteSpec::empty() }, seen: 0 }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"dest" => 1,
            b"dev" => 2,
            b"via" => 4,
            b"metric" => 8,
            _ => return Err(ParseError::UnknownField),
        };
        if self.seen & bit != 0 {
            return Err(ParseError::BadValue);
        }
        self.seen |= bit;
        match bit {
            1 => self.spec.dest = IpPrefix::parse(quoted_only(after, 64)?).ok_or(ParseError::BadValue)?,
            2 => self.spec.dev = MaybeStr::from_bytes(quoted_only(after, crate::types::MAX_TASK_NAME_LEN)?),
            4 => self.spec.via = Some(IpAddr::parse(quoted_only(after, 64)?).ok_or(ParseError::BadValue)?),
            _ => self.spec.metric = uint_only(after, u32::MAX as u64)? as u32,
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 3 != 3 {
            return Err(ParseError::MissingField);
        }
        topology.push_route(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[firewall.NAME]` section: `dir` and `action` (required), `proto`,
/// `port`, `port_end`, `addr`, each at most once.
struct FirewallStage<'a> {
    spec: FirewallSpec<'a>,
    seen: u8,
    port_end: Option<u16>,
}

impl<'a> FirewallStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self { spec: FirewallSpec { name, ..FirewallSpec::empty() }, seen: 0, port_end: None }
    }

    fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"dir" => 1,
            b"action" => 2,
            b"proto" => 4,
            b"port" => 8,
            b"port_end" => 16,
            b"addr" => 32,
            _ => return Err(ParseError::UnknownField),
        };
        if self.seen & bit != 0 {
            return Err(ParseError::BadValue);
        }
        self.seen |= bit;
        match bit {
            1 => self.spec.dir = FwDir::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            2 => self.spec.action = FwAction::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            4 => self.spec.proto = FwProto::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?,
            8 => {
                // Port 0 is "any port", which is said by leaving `port` out.
                let p = uint_only(after, u16::MAX as u64)? as u16;
                if p == 0 {
                    return Err(ParseError::BadValue);
                }
                self.spec.port_lo = p;
            }
            16 => {
                let p = uint_only(after, u16::MAX as u64)? as u16;
                if p == 0 {
                    return Err(ParseError::BadValue);
                }
                self.port_end = Some(p);
            }
            _ => self.spec.addr = Some(IpPrefix::parse(quoted_only(after, 64)?).ok_or(ParseError::BadValue)?),
        }
        Ok(())
    }

    fn commit(mut self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen & 3 != 3 {
            return Err(ParseError::MissingField);
        }
        // `port_end` completes a `port`; alone it has nothing to end.
        if self.port_end.is_some() && self.spec.port_lo == 0 {
            return Err(ParseError::MissingField);
        }
        self.spec.port_hi = self.port_end.unwrap_or(self.spec.port_lo);
        topology.push_firewall(self.spec).map_err(ParseError::Admission)
    }
}

/// A `[signer.NAME]` section while it is being read: committed to the
/// topology when the next section (or the end of the file) closes it.
struct SignerStage<'a> {
    name: MaybeStr<'a>,
    key_id: Option<[u8; 32]>,
    rt: bool,
    mem_pages_max: u32,
    auditor: Option<bool>,
    warrants: [MaybeStr<'a>; crate::types::SIGNER_WARRANTS_TOTAL],
    warrants_len: usize,
    classes: [MaybeStr<'a>; crate::types::MAX_CLASSES],
    classes_len: usize,
}

impl<'a> SignerStage<'a> {
    fn new(name: MaybeStr<'a>) -> Self {
        Self {
            name,
            key_id: None,
            rt: false,
            mem_pages_max: 0,
            auditor: None,
            warrants: [MaybeStr::from_bytes(&[]); crate::types::SIGNER_WARRANTS_TOTAL],
            warrants_len: 0,
            classes: [MaybeStr::from_bytes(&[]); crate::types::MAX_CLASSES],
            classes_len: 0,
        }
    }

    /// One kv line: `key_id = "<64 hex>"`, `rt = bool`, `mem_pages_max = N`,
    /// `warrants = ["kind:prefix", ...]`, `classes = ["CLASS", ...]`, `auditor = bool` (Kconfig
    /// `AUDIT`), each at most once.
    fn kv(&mut self, line: &'a [u8], minor: u16) -> Result<(), ParseError> {
        let (key, after) = take_ident(line)?;
        let after = skip_inline_ws(after);
        if !after.starts_with(b"=") {
            return Err(ParseError::MissingEquals);
        }
        let after = skip_inline_ws(&after[1..]);
        match key {
            b"key_id" => {
                let (v, tail) = parse_quoted_string(after, 64)?;
                if self.key_id.is_some() || !skip_inline_ws(tail).is_empty() {
                    return Err(ParseError::BadValue);
                }
                self.key_id = Some(parse_hex32(v)?);
            }
            b"rt" => {
                let (b, tail) = parse_bool(after)?;
                if !skip_inline_ws(tail).is_empty() {
                    return Err(ParseError::BadValue);
                }
                self.rt = b;
            }
            b"mem_pages_max" => {
                let (n, tail) = parse_unsigned_int(after)?;
                if !skip_inline_ws(tail).is_empty() {
                    return Err(ParseError::BadValue);
                }
                self.mem_pages_max = u32::try_from(n).map_err(|_| ParseError::BadValue)?;
            }
            b"auditor" => {
                if !azos_limits::AUDIT {
                    return Err(ParseError::Unsupported);
                }
                let (b, tail) = parse_bool(after)?;
                if self.auditor.is_some() || !skip_inline_ws(tail).is_empty() {
                    return Err(ParseError::BadValue);
                }
                self.auditor = Some(b);
            }
            b"warrants" => {
                if self.warrants_len != 0 {
                    return Err(ParseError::BadValue);
                }
                self.warrants_len = parse_string_array(
                    after,
                    crate::types::MAX_TARGET_LEN + 16,
                    &mut self.warrants,
                    ParseError::Admission(AdmissionError::TooManySigners),
                )?;
            }
            b"classes" if Minor::SignerClasses.read_by(minor) => {
                if self.classes_len != 0 {
                    return Err(ParseError::BadValue);
                }
                let full = ParseError::Admission(AdmissionError::TooManySigners);
                self.classes_len = parse_string_array(after, crate::types::MAX_TASK_NAME_LEN, &mut self.classes, full)?;
                // An empty list would refuse every package of the signer: leave the signer out instead.
                if self.classes_len == 0 {
                    return Err(ParseError::BadValue);
                }
            }
            _ => return Err(ParseError::UnknownField),
        }
        Ok(())
    }

    fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        let key_id = self.key_id.ok_or(ParseError::MissingField)?;
        topology
            .push_signer(self.name, key_id, self.rt, self.mem_pages_max, &self.warrants[..self.warrants_len])
            .map_err(ParseError::Admission)?;
        topology.set_last_signer_auditor(self.auditor.unwrap_or(false));
        topology.set_last_signer_classes(&self.classes[..self.classes_len]).map_err(ParseError::Admission)?;
        Ok(())
    }
}

/// One kv line inside a `[pipeline.NAME]` section. The only key is `dma_kb`,
/// the contiguous DMA memory the pipeline needs, in KiB (a `u32`; larger is
/// refused, never truncated).
fn handle_pipeline_kv(line: &[u8], dma_kb: &mut u32) -> Result<(), ParseError> {
    let (key, after) = take_ident(line)?;
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    let after = skip_inline_ws(&after[1..]);
    match key {
        b"dma_kb" => {
            let (n, _) = parse_unsigned_int(after)?;
            *dma_kb = u32::try_from(n).map_err(|_| ParseError::BadValue)?;
            Ok(())
        }
        _ => Err(ParseError::UnknownField),
    }
}

/// Close a `[device.NAME]` section: a row without `match` selects nothing and
/// is refused, never read as "everything".
fn commit_device<'a>(
    topology: &mut Topology<'a>,
    spec: DeviceSpec<'a>,
    has_match: bool,
) -> Result<(), ParseError> {
    if !has_match {
        return Err(ParseError::MissingField);
    }
    topology.push_device(spec).map_err(ParseError::Admission)
}

/// One kv line inside a `[device.NAME]` section: `match = "<selector>"`
/// (required), `driver = "<native driver>"`, `admit = true | false`
/// (default true) and `irq.vectors = N`. Nothing may follow a value.
fn handle_device_kv<'a>(
    line: &'a [u8],
    spec: &mut DeviceSpec<'a>,
    has_match: &mut bool,
    minor: u16,
) -> Result<(), ParseError> {
    if let Some(after) = line.strip_prefix(b"irq.vectors") {
        let value = skip_inline_ws(after).strip_prefix(b"=").ok_or(ParseError::MissingEquals)?;
        let n = uint_only(skip_inline_ws(value), u64::from(crate::types::DEVICE_VECTORS_MAX))?;
        if !Minor::IrqVectors.read_by(minor) {
            reserved()?;
        }
        spec.irq_vectors = u16::try_from(n).ok();
        return Ok(());
    }
    let (key, after) = take_ident(line)?;
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    let after = skip_inline_ws(&after[1..]);
    let quoted = |after: &'a [u8]| -> Result<&'a [u8], ParseError> {
        let (v, tail) = parse_quoted_string(after, crate::types::DEVICE_SELECT_MAX)?;
        if !skip_inline_ws(tail).is_empty() {
            return Err(ParseError::BadValue);
        }
        Ok(v)
    };
    match key {
        b"match" => {
            if *has_match {
                return Err(ParseError::BadValue);
            }
            spec.select = MaybeStr::from_bytes(quoted(after)?);
            *has_match = true;
            Ok(())
        }
        b"driver" => {
            spec.driver = MaybeStr::from_bytes(quoted(after)?);
            Ok(())
        }
        b"admit" => {
            let (b, tail) = parse_bool(after)?;
            if !skip_inline_ws(tail).is_empty() {
                return Err(ParseError::BadValue);
            }
            spec.admit = b;
            Ok(())
        }
        // The failure contract of the device (innovation B2). The
        // operation names are checked when the row is committed
        // (`Topology::push_device`); `commit_ns` is a `u64`.
        b"safe_state" | b"compensate" | b"commit_ns" => {
            if key == b"commit_ns" {
                spec.commit_ns = uint_only(after, u64::MAX)?;
                return Ok(());
            }
            // A key that is present names an operation: `""` is a typo, not
            // "none".
            let op = quoted_only(after, crate::types::MAX_TASK_NAME_LEN)?;
            if op.is_empty() {
                return Err(ParseError::BadValue);
            }
            if key == b"safe_state" {
                spec.safe_state = MaybeStr::from_bytes(op);
            } else {
                spec.compensate = MaybeStr::from_bytes(op);
            }
            Ok(())
        }
        // Effect leases (Kconfig `EFFECT_LEASES`).
        b"lease_period_us" | b"fallback" | b"axis" => {
            if !cfg!(feature = "effect-leases") {
                return Err(ParseError::LeaseKeysOff);
            }
            match key {
                b"lease_period_us" => {
                    spec.lease_period_us = match uint_only(after, u64::MAX)? {
                        0 => return Err(ParseError::BadValue),
                        us => us,
                    };
                }
                b"fallback" => {
                    spec.lease_fallback = Some(
                        LeaseFallback::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?);
                }
                _ => spec.axis = Some(Axis::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?),
            }
            Ok(())
        }
        // A build with Kconfig `EFFECT_FRESHNESS` only: without it
        // the effect gate checks no citation, and a row that declares a bound
        // would be one nothing holds, so the file is refused (`UnknownField`)
        // as for any key this build does not have.
        #[cfg(any(feature = "effect-freshness", feature = "freshness-off-accepts-canary"))]
        b"max_age_us" | b"cite" => {
            if key == b"max_age_us" {
                // A present bound is a bound: 0 would read as "none" and mean "always stale".
                let us = uint_only(after, u64::MAX)?;
                if us == 0 && cfg!(not(feature = "freshness-zero-canary")) {
                    return Err(ParseError::BadValue);
                }
                spec.max_age_us = us;
                return Ok(());
            }
            match quoted_only(after, 8)? {
                b"required" => spec.cite_required = true,
                b"optional" => spec.cite_required = false,
                _ => return Err(ParseError::UnknownEnumValue),
            }
            Ok(())
        }
        _ => Err(ParseError::UnknownField),
    }
}

/// Consume zero or more `{ ... },` blocks on a single line. Returns
/// the rest of the line after the last closing `}` (which may be
/// followed by `,` or `]` or whitespace + EOL).
fn consume_inline_tables_on_line<'a>(
    mut input: &'a [u8],
    caps: &mut [CapSpec<'a>],
    caps_len: &mut usize,
    ext: &mut TaskExt<'a>,
) -> Result<&'a [u8], ParseError> {
    loop {
        let r = skip_inline_ws(input);
        if r.is_empty() || r[0] != b'{' {
            return Ok(r);
        }
        let (fields, n_fields, after) = parse_inline_table(r)?;
        let (cap, wake) = cap_spec_from_inline(&fields[..n_fields])?;
        if *caps_len >= MAX_CAPS_PER_TASK_BUF {
            return Err(ParseError::TooManyCapsPerTask);
        }
        let Some(slot) = caps.get_mut(*caps_len) else {
            return Err(ParseError::Admission(AdmissionError::TooManyCaps));
        };
        if let Some((kind, root)) = wake {
            if ext.thaws_len >= THAWS_PER_ROW {
                return Err(ParseError::Admission(AdmissionError::DuplicateRow(crate::RowKind::Wake)));
            }
            ext.thaws[ext.thaws_len] = (kind, root, cap.target);
            ext.thaws_len += 1;
        }
        *slot = cap;
        *caps_len += 1;
        let after = skip_inline_ws(after);
        if after.starts_with(b",") {
            input = &after[1..];
            continue;
        }
        return Ok(after);
    }
}

/// Parse `SCHED.TOML` content into the topology.
pub fn parse_sched<'a>(
    input: &'a [u8],
    topology: &mut Topology<'a>,
) -> Result<(), ParseError> {
    let mut current_section: Option<Section<'_>> = None;
    let mut current_class_name: Option<MaybeStr<'a>> = None;
    let mut staged = ClassSpec::empty();
    let mut sched_cfg = SchedConfig::DEFAULT;

    let mut rest: &'a [u8] = input;
    while !rest.is_empty() {
        let (line, next) = take_line(rest);
        rest = next;
        let mut effective = line;
        if let Some(idx) = find_comment_start(effective) {
            effective = &effective[..idx];
        }
        let effective = trim_trailing_ws(skip_inline_ws(effective));
        if effective.is_empty() {
            continue;
        }
        if let Some(section) = parse_section_line(effective)? {
            // Commit previous class if applicable.
            if let Some(name) = current_class_name.take() {
                staged.name = name;
                topology
                    .push_class(staged)
                    .map_err(ParseError::Admission)?;
                staged = ClassSpec::empty();
            }
            match section {
                Section::Class(name) => {
                    current_class_name = Some(MaybeStr::from_bytes(name));
                }
                Section::Sched => {}
                Section::Task(_)
                | Section::Operator
                | Section::Storage
                | Section::Pipeline(_)
                | Section::Device(_)
                | Section::Signer(_)
                | Section::Peer(_)
                | Section::Policy(_)
                | Section::Livepatch(_)
                | Section::Degrade(_)
                | Section::Clock
                | Section::Swap(_)
                | Section::Login(_)
                | Section::Volume(_)
                | Section::Guest(_)
                | Section::Route(_)
                | Section::Firewall(_)
                | Section::V8(..) => return Err(ParseError::UnknownSection),
                Section::Energy | Section::EnergyDomain => {}
            }
            current_section = Some(section);
            continue;
        }
        match current_section {
            Some(Section::Class(_)) => {
                handle_class_kv(effective, &mut staged)?;
            }
            Some(Section::Sched) => {
                handle_sched_kv(effective, &mut sched_cfg)?;
            }
            Some(Section::Energy | Section::EnergyDomain) => {
                // The model is consumed in the second pass when enabled.
                // Otherwise validate its vocabulary before skipping it.
                #[cfg(not(feature = "energy"))]
                {
                    let (key, value) = split_kv(effective)?;
                    match (current_section, key) {
                        (Some(Section::Energy), b"mode") => { quoted_only(value, 16)?; }
                        (Some(Section::EnergyDomain), b"cpus" | b"wcet_ref_khz") => { uint_only(value, u64::MAX)?; }
                        (Some(Section::EnergyDomain), b"opps") => parse_table_array(&mut rest, value, |f| {
                            only_fields(f, &[b"freq_khz", b"capacity", b"power_mw"])
                        })?,
                        (Some(Section::EnergyDomain), b"idle") => parse_table_array(&mut rest, value, |f| {
                            only_fields(f, &[b"name", b"exit_latency_us", b"target_residency_us", b"power_mw"])
                        })?,
                        _ => return Err(ParseError::UnknownField),
                    }
                }
            }
            _ => return Err(ParseError::UnknownField),
        }
    }
    if let Some(name) = current_class_name {
        staged.name = name;
        topology
            .push_class(staged)
            .map_err(ParseError::Admission)?;
    }
    topology.set_sched_config(sched_cfg);
    // Without energy scheduling, the model vocabulary was validated above.
    #[cfg(feature = "energy")]
    topology.set_energy(parse_energy(input)?);
    Ok(())
}

// ──────────────────────────────────────────────────────────────────────────
// Energy model
// ──────────────────────────────────────────────────────────────────────────

/// Read the energy sections of a `SCHED.TOML`; every other section is
/// skipped. `parse_sched` calls it on the same text; the built-in topology's
/// fake model (`energy-fake-model`) goes through it too.
///
/// ```toml
/// [energy]
/// mode = "performance"            # | "balanced" | "endurance"; default performance
///
/// [energy.domain.little]          # NAME is for the reader; order is what counts
/// cpus = 1                        # bit n = CPU n, like a profile's cpu_mask
/// wcet_ref_khz = 600000           # optional (I6): clock the safety WCETs hold at
/// opps = [                        # slowest first
///   { freq_khz = 600000, capacity = 300, power_mw = 60 },
///   { freq_khz = 1200000, capacity = 600, power_mw = 200 },
/// ]
/// idle = [                        # shallowest first; power_mw optional
///   { name = "wfi", exit_latency_us = 1, target_residency_us = 1, power_mw = 20 },
/// ]
/// ```
///
/// Only the syntax and each value's range are checked here; whether the
/// model is consistent (and fits the machine) is
/// `azos_energy::EnergyModel::validate`'s question, asked at boot.
/// Domains are kept in declaration order.
#[cfg(feature = "energy")]
pub fn parse_energy(input: &[u8]) -> Result<azos_energy::EnergySpec, ParseError> {
    use azos_energy::{EnergyMode, EnergyModel, EnergySpec, ModelSource, PerfDomain};
    let mut spec = EnergySpec::DEFAULT;
    let mut model = EnergyModel::NONE;
    let mut section: Option<Section<'_>> = None;
    let mut rest: &[u8] = input;
    while !rest.is_empty() {
        let (line, next) = take_line(rest);
        rest = next;
        let mut effective = line;
        if let Some(idx) = find_comment_start(effective) {
            effective = &effective[..idx];
        }
        let effective = trim_trailing_ws(skip_inline_ws(effective));
        if effective.is_empty() {
            continue;
        }
        if let Some(sec) = parse_section_line(effective)? {
            if sec == Section::EnergyDomain {
                model.source = ModelSource::Topology;
                model.push_domain(PerfDomain::new(0)).map_err(|_| ParseError::TooManyEnergyEntries)?;
            }
            section = Some(sec);
            continue;
        }
        match section {
            Some(Section::Energy) => {
                let (key, value) = split_kv(effective)?;
                match key {
                    b"mode" => {
                        let (s, _) = parse_quoted_string(value, 16)?;
                        spec.mode = EnergyMode::from_str(s).ok_or(ParseError::UnknownEnumValue)?;
                    }
                    _ => return Err(ParseError::UnknownField),
                }
            }
            Some(Section::EnergyDomain) => {
                let (key, value) = split_kv(effective)?;
                let d = model.last_domain_mut().ok_or(ParseError::BadValue)?;
                match key {
                    b"cpus" => {
                        let (n, _) = parse_unsigned_int(value)?;
                        d.cpus = n;
                    }
                    b"wcet_ref_khz" => {
                        let (n, _) = parse_unsigned_int(value)?;
                        d.wcet_ref_khz = u32::try_from(n).map_err(|_| ParseError::BadValue)?;
                    }
                    b"opps" => parse_table_array(&mut rest, value, |f| {
                        let opp = azos_energy::Opp {
                            freq_khz: field_int(f, b"freq_khz", u32::MAX as u64)?.ok_or(ParseError::MissingField)? as u32,
                            capacity: field_int(f, b"capacity", u16::MAX as u64)?.ok_or(ParseError::MissingField)? as u16,
                            power_mw: field_int(f, b"power_mw", u32::MAX as u64)?.ok_or(ParseError::MissingField)? as u32,
                        };
                        only_fields(f, &[b"freq_khz", b"capacity", b"power_mw"])?;
                        d.push_opp(opp).map_err(|_| ParseError::TooManyEnergyEntries)
                    })?,
                    b"idle" => parse_table_array(&mut rest, value, |f| {
                        let name = f.iter().find(|(k, _)| k.as_bytes() == b"name").map(|(_, v)| *v);
                        let name = match name {
                            Some(InlineValue::Str(s)) if !s.is_empty() => s,
                            Some(_) => return Err(ParseError::TypeMismatch),
                            None => return Err(ParseError::MissingField),
                        };
                        let st = azos_energy::IdleState::new(
                            name,
                            field_int(f, b"exit_latency_us", u32::MAX as u64)?.ok_or(ParseError::MissingField)? as u32,
                            field_int(f, b"target_residency_us", u32::MAX as u64)?.ok_or(ParseError::MissingField)? as u32,
                            field_int(f, b"power_mw", u32::MAX as u64)?.unwrap_or(0) as u32,
                        );
                        only_fields(f, &[b"name", b"exit_latency_us", b"target_residency_us", b"power_mw"])?;
                        d.push_idle(st).map_err(|_| ParseError::TooManyEnergyEntries)
                    })?,
                    _ => return Err(ParseError::UnknownField),
                }
            }
            _ => {}
        }
    }
    spec.model = model;
    Ok(spec)
}

/// `key = value` → `(key, value)`, `value` starting at its first byte.
fn split_kv(line: &[u8]) -> Result<(&[u8], &[u8]), ParseError> {
    let (key, after) = take_ident(line)?;
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    Ok((key, skip_inline_ws(&after[1..])))
}

/// The integer field `key` of an inline table, at most `max`; `None` if absent.
#[cfg(feature = "energy")]
fn field_int(fields: &[(MaybeStr<'_>, InlineValue<'_>)], key: &[u8], max: u64) -> Result<Option<u64>, ParseError> {
    match fields.iter().find(|(k, _)| k.as_bytes() == key) {
        None => Ok(None),
        Some((_, InlineValue::Int(n))) if *n <= max => Ok(Some(*n)),
        Some((_, InlineValue::Int(_))) => Err(ParseError::BadValue),
        Some(_) => Err(ParseError::TypeMismatch),
    }
}

/// Every field of an inline table is one of `known`, and none repeats.
fn only_fields(fields: &[(MaybeStr<'_>, InlineValue<'_>)], known: &[&[u8]]) -> Result<(), ParseError> {
    for (i, (k, _)) in fields.iter().enumerate() {
        if !known.contains(&k.as_bytes()) {
            return Err(ParseError::UnknownField);
        }
        if fields[..i].iter().any(|(p, _)| p.as_bytes() == k.as_bytes()) {
            return Err(ParseError::BadValue);
        }
    }
    Ok(())
}

/// An array of inline tables, `[ {..}, {..} ]`, on one line or over several
/// (one or more tables per line, trailing comma allowed, comments and blank
/// lines skipped). `value` is the text after `=`; continuation lines are taken
/// from `rest`. `each` sees every table's fields. EOF before `]` is
/// `UnterminatedArray`, never a hang (see `handle_task_kv`'s `caps`).
fn parse_table_array<'a, F>(rest: &mut &'a [u8], value: &'a [u8], mut each: F) -> Result<(), ParseError>
where
    F: FnMut(&[(MaybeStr<'a>, InlineValue<'a>)]) -> Result<(), ParseError>,
{
    let v = skip_inline_ws(value);
    if !v.starts_with(b"[") {
        return Err(ParseError::BadValue);
    }
    let mut cur: &'a [u8] = &v[1..];
    loop {
        let mut r = skip_inline_ws(cur);
        // Tables on the current line.
        while r.starts_with(b"{") {
            let (fields, n, after) = parse_inline_table(r)?;
            each(&fields[..n])?;
            r = skip_inline_ws(after);
            if r.starts_with(b",") {
                r = skip_inline_ws(&r[1..]);
            }
        }
        if r.starts_with(b"]") {
            let tail = skip_inline_ws(&r[1..]);
            if tail.is_empty() || tail[0] == b'#' || is_eol(tail[0]) {
                return Ok(());
            }
            return Err(ParseError::BadValue);
        }
        if !(r.is_empty() || r[0] == b'#' || is_eol(r[0])) {
            return Err(ParseError::UnterminatedArray);
        }
        if rest.is_empty() {
            return Err(ParseError::UnterminatedArray);
        }
        let (next_line, next) = take_line(rest);
        *rest = next;
        let mut nl = next_line;
        if let Some(idx) = find_comment_start(nl) {
            nl = &nl[..idx];
        }
        cur = trim_trailing_ws(nl);
    }
}

fn handle_class_kv<'a>(line: &'a [u8], staged: &mut ClassSpec<'a>) -> Result<(), ParseError> {
    let (key, after) = take_ident(line)?;
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    let after = skip_inline_ws(&after[1..]);
    let key = core::str::from_utf8(key).map_err(|_| ParseError::Unsupported)?;
    match key {
        "cpu_budget_min_pct" => {
            let (n, _) = parse_unsigned_int(after)?;
            if n > 100 {
                return Err(ParseError::BadValue);
            }
            staged.cpu_budget_min_pct = n as u8;
        }
        "cpu_budget_max_pct" => {
            let (n, _) = parse_unsigned_int(after)?;
            if n > 100 {
                return Err(ParseError::BadValue);
            }
            staged.cpu_budget_max_pct = n as u8;
        }
        "policy" => {
            let (s, _) = parse_quoted_string(after, 16)?;
            let s = core::str::from_utf8(s).map_err(|_| ParseError::Unsupported)?;
            staged.policy = PolicyKind::from_str(s).ok_or(ParseError::UnknownEnumValue)?;
        }
        "priority_range" => {
            let (lo, hi, _) = parse_range(after)?;
            staged.priority_range = (lo, hi);
        }
        "preemption" => {
            let (s, _) = parse_quoted_string(after, 16)?;
            let s = core::str::from_utf8(s).map_err(|_| ParseError::Unsupported)?;
            staged.preemption = Preemption::from_str(s).ok_or(ParseError::UnknownEnumValue)?;
        }
        "time_slice_ms" => {
            let (n, _) = parse_unsigned_int(after)?;
            if n > u16::MAX as u64 {
                return Err(ParseError::BadValue);
            }
            staged.time_slice_ms = n as u16;
        }
        "admission_control" => {
            let (b, _) = parse_bool(after)?;
            staged.admission_control = b;
        }
        "envelope" => {
            staged.envelope = Envelope::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?;
        }
        "principal" => {
            staged.principal =
                PrincipalKind::from_bytes(quoted_only(after, 16)?).ok_or(ParseError::UnknownEnumValue)?;
        }
        _ => return Err(ParseError::UnknownField),
    }
    Ok(())
}

fn handle_sched_kv(line: &[u8], cfg: &mut SchedConfig) -> Result<(), ParseError> {
    let (key, after) = take_ident(line)?;
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    let after = skip_inline_ws(&after[1..]);
    let key = core::str::from_utf8(key).map_err(|_| ParseError::Unsupported)?;
    match key {
        "partition_window_us" => {
            let (n, _) = parse_unsigned_int(after)?;
            if n > u32::MAX as u64 {
                return Err(ParseError::BadValue);
            }
            cfg.partition_window_us = n as u32;
        }
        // The CPUs kept for isolated rows, a mask like `cpu_mask` (a `u64`).
        // Checked against the rows and the machine at admission.
        "isolcpus" => {
            cfg.isolcpus = uint_only(after, u64::MAX)?;
        }
        "irq_return" => cfg.irq_return = bool_only(after)?,
        _ => return Err(ParseError::UnknownField),
    }
    Ok(())
}

/// One line of `[storage]`: `root = "gpt:<GUID>"`, once. The other reserved
/// forms of a root (`nguid:`, `eui64:`, `wwn:`) stay refused.
fn handle_storage_kv(line: &[u8], topology: &mut Topology<'_>) -> Result<(), ParseError> {
    let (key, after) = take_ident(line)?;
    let after = skip_inline_ws(after);
    if !after.starts_with(b"=") {
        return Err(ParseError::MissingEquals);
    }
    if key != b"root" {
        return Err(ParseError::UnknownField);
    }
    if topology.storage_root().is_some() {
        return Err(ParseError::BadValue);
    }
    let value = quoted_only(skip_inline_ws(&after[1..]), 40)?;
    if [&b"nguid:"[..], b"eui64:", b"wwn:"].iter().any(|k| value.starts_with(k)) {
        return Err(ParseError::Reserved);
    }
    topology.set_storage_root(gpt_name(value)?);
    Ok(())
}

/// The value `"gpt:<GUID>"`, a partition.
fn partition_only(after: &[u8]) -> Result<[u8; 16], ParseError> {
    gpt_name(quoted_only(after, 40)?)
}

fn gpt_name(value: &[u8]) -> Result<[u8; 16], ParseError> {
    value.strip_prefix(b"gpt:").and_then(crate::guid_from_text).ok_or(ParseError::BadValue)
}

/// Decode exactly 64 hex characters into 32 raw bytes.
///
/// No allocation, no `u128` shortcuts (the value is a public key, not a
/// number) — two nibbles at a time, rejecting anything outside
/// `[0-9a-fA-F]` and any length other than exactly 64.
fn parse_hex32(s: &[u8]) -> Result<[u8; 32], ParseError> {
    parse_hex::<32>(s)
}

/// Decode exactly `2 * N` hex characters into `N` bytes.
fn parse_hex<const N: usize>(s: &[u8]) -> Result<[u8; N], ParseError> {
    if s.len() != 2 * N {
        return Err(ParseError::BadValue);
    }
    fn nibble(b: u8) -> Result<u8, ParseError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(ParseError::BadValue),
        }
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = nibble(s[i * 2])?;
        let lo = nibble(s[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}
