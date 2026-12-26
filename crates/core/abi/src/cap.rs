// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Capability handle wire format.
//!
//! Across the syscall boundary a capability is one [`HandleWord`]: 32 bits on
//! rv32 and 64 bits on the three other ISAs. The layout occupies the low 32 bits:
//!
//! ```text
//!   bits 31..26  → type tag      (CapType, 6 bits: kind 4 + class 2)
//!   bits 25..10  → generation    (16 bits, as the slot word stores it)
//!   bits 9..0    → slot index    (per-task cap-table slot, 10 bits)
//! ```
//!
//! Bits above the 32-bit layout must be zero. Every bit is checked: no value names a slot through a bit the check
//! ignores. The rights are not here, they are the slot's; a holder asks with
//! `CAP_INFO_QUERY`.
//!
//! Two typed forms are built on this word, both parameterised by the markers
//! of [`targets`]: [`Cap<T>`] here, the handle ring 3 holds (moved, closed on
//! drop), and the kernel's `azos_caps::cap::Cap<T>` (`Copy`, a table key). Both
//! encode identically.
//!
//! ## Persistence and transmission (checked before widening the kind field)
//!
//! A packed `CapHandle` is local to a boot. It travels in syscall registers
//! and shared ABI records (including IPC and IDL descriptors). With handle
//! masking enabled, the kernel seals the word for the receiving Domain.
//! It is not persisted to disk:
//!
//! - Topology / `CAPS.TOML` (`crates/core/topology/`) stores `kind` as a text
//!   name (`"gpio"`, `"motor"`, ...) and `perms`/`target` as parsed fields;
//!   `CapSpec` never holds a packed `u32`. The handle is minted fresh from
//!   those parsed fields at admission time.
//! - OTA images (`crates/core/ota/src/pure.rs`, `OtaHeader`/`BootMeta`) carry
//!   firmware version/CRC/slot metadata, no cap fields at all.
//! - The flight recorder's `LogRecord` (`crates/core/actuation/src/logger.rs`)
//!   and the cap-denial payload (`tests/host/syscall-tests/src/cap_denial_record.rs`)
//!   record `CapKind::denial_code()` (the kind's discriminant) plus a raw
//!   resource id. Neither field is a packed `CapHandle`.
//! - The robot extension's wire protocol
//!   (`crates/domains/robot/behavior/src/companion_protocol.rs`) reserves a
//!   `PKT_CAPS = 0x06` packet type for a future capability-declaration payload
//!   that is not sent or handled yet; nothing there encodes
//!   `kind|perms|gen|slot` today.
//!
//! Persistent formats are independent of the current handle bit widths.
//!
//! ## Why 6 bits of type?
//!
//! A capability's identity is a *kind* (an endpoint, a memory object, a
//! queue, a node of the name space, a device, a log ...) and a *class* within
//! it (a file or a socket of the node kind, an interrupt line or an MMIO
//! region of the device kind). Four bits hold the kind and two the class, which
//! is the width the field has had since it was widened from 4 bits. Hardware
//! and services are not kinds: a pin, a wheel, a sensor or a partition is the
//! badge of an `Endpoint` capability and its rights are the op classes of the
//! interface behind it (`azos_devif`).
//!
//! ## Why one word?
//!
//! 1. It fits in a single syscall arg register on every supported arch.
//! 2. A handle a call returns is never negative (`Status::to_syscall_ret` keeps
//!    the negative values for errors): bit 63 of a returned word is 0.
//! 3. A use after close is refused: the kernel rejects a handle whose
//!    generation doesn't match the cap table. A guess reaches only what the
//!    guesser's own table holds.
//! 4. A word past the layout's width names no handle: [`CapHandle::from_wire`]
//!    is the one place a register is read as a handle, and it refuses what a
//!    cast would cut down onto a handle the caller holds.
//!
//! Ring 3 treats the word as opaque: only the kernel knows slot and generation.
//!
//! ## Generation recurrence
//!
//! The generation is the only defence for the copies of a handle in user
//! memory, which nothing can sweep. Rights gave up their bits for it: 65,535
//! grants of one slot before a stale handle can name that slot's occupant again.
//! `crates/core/ipc` restarts a slot only after a sweep has cleared every
//! warrant reference to it, so what can recur is a domain's private name for
//! something it holds, never a reference between domains.

/// The layout of a handle on this machine: 64 bits, or 32 where a register has no more.
#[cfg(target_pointer_width = "64")]
use crate::registry::word64 as word;
#[cfg(not(target_pointer_width = "64"))]
use crate::registry::micro32 as word;
use core::marker::PhantomData;
use core::num::NonZeroUsize;

pub use crate::registry;
pub use crate::registry::caveat;

/// The word a handle travels in. Every parameter, field or local that carries a
/// handle is declared with this alias, so a change of width is one edit here.
pub type HandleWord = usize;

/// Capability handle in a native register word in the kernel table.
///
/// `0` is reserved for `CAP_NULL`. Any non-zero handle is a candidate; the
/// kernel verifies kind + generation on dereference.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct CapHandle(HandleWord);

/// Reserved null handle. Always invalid.
pub const CAP_NULL: CapHandle = CapHandle(0);

impl CapHandle {
    /// Returns `true` if this is the null handle.
    #[inline]
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }

    /// The handle a register word carries, sealed or not, or `None` when the word has the bit that is always 0
    /// or one past it, which no handle has. Of a sealed word only the kind says something: the kernel opens the rest
    /// ([`open`](Self::open)).
    #[inline]
    pub const fn from_wire(w: u64) -> Option<Self> {
        if cfg!(feature = "cap-open-truncates-canary") {
            return Some(Self((w & ((1u64 << word::ZERO_SHIFT) - 1)) as HandleWord));
        }
        if w >> word::ZERO_SHIFT != 0 {
            return None;
        }
        Some(Self(w as HandleWord))
    }

    /// Validate an internal native handle word.
    #[inline]
    pub const fn from_word(w: HandleWord) -> Option<Self> {
        Self::from_wire(w as u64)
    }

    /// The unsigned wire representation of this handle.
    #[inline]
    pub const fn to_wire(self) -> u64 {
        self.0 as u64
    }

    /// The handle in a native register.
    #[inline]
    pub const fn to_word(self) -> HandleWord {
        self.0
    }

    /// The value a syscall returns for this handle: never negative.
    #[inline]
    pub const fn to_ret(self) -> i64 {
        Self::ret_word(self.to_wire())
    }

    /// A word as a non-negative return value (bit 63 cleared).
    #[inline]
    pub const fn ret_word(w: u64) -> i64 {
        (w & i64::MAX as u64) as i64
    }

    /// The word ring 3 holds for this handle under `m`: everything below the kind
    /// masked, the kind in the clear, null still 0.
    #[inline]
    pub const fn seal(self, m: HandleMask) -> u64 {
        if self.is_null() {
            return 0;
        }
        (self.0 ^ m.0) as u64
    }

    /// The handle a held word names under `m`. `None` for 0, for a word no handle
    /// has, for one whose check does not vanish under `m` and for one that opens to null.
    #[inline]
    pub const fn open(w: u64, m: HandleMask) -> Option<Self> {
        if w == 0 {
            return None;
        }
        let plain = w ^ m.bits();
        match Self::from_wire(if cfg!(feature = "cap-open-truncates-canary") { plain & Self::FIELDS } else { plain }) {
            Some(h) if h.0 != 0 && h.0 as u64 & !Self::FIELDS == 0 => Some(h),
            _ => None,
        }
    }

    /// Pack a type, generation and slot, refusing values outside their fields.
    #[inline]
    pub const fn pack_checked(ty: CapType, generation: u32, slot: u32) -> Option<Self> {
        if generation > Self::GEN_MASK || slot > Self::SLOT_MASK {
            return None;
        }
        let v = (ty.raw() as u64 & Self::KIND_MASK as u64) << Self::KIND_SHIFT
            | (generation as u64) << Self::GEN_SHIFT
            | slot as u64;
        Some(Self(v as HandleWord))
    }

    /// The slot index, at the width the field has.
    #[inline]
    pub const fn slot(self) -> u32 {
        (self.0 & Self::SLOT_MASK as HandleWord) as u32
    }

    /// The generation, at the width the field has.
    #[inline]
    pub const fn generation(self) -> u32 {
        ((self.0 >> Self::GEN_SHIFT) & Self::GEN_MASK as HandleWord) as u32
    }

    // ── Bitfield helpers ────────────────────────────────────────────────
    //
    // Each field's width is a single named `*_BITS` const; shifts and
    // masks are derived from those so the layout can only be changed in
    // one place. See the module doc for why these particular widths.

    const KIND_BITS: u32 = word::TYPE_BITS;
    const GEN_BITS: u32 = word::GEN_BITS;
    /// The bits an opened handle can have. The rest, the check and what the slot field keeps for later, are 0.
    const FIELDS: u64 = (Self::KIND_MASK as u64) << Self::KIND_SHIFT | (Self::GEN_MASK as u64) << Self::GEN_SHIFT | Self::SLOT_MASK as u64;
    /// Public so `crates/core/ipc` can assert its own `MAX_CAPS_PER_TASK` fits.
    /// That crate cannot be imported here (this one is dependency-free by
    /// design), so the binding has to be made from the other side, and it
    /// cannot be made against a private constant.
    /// The field is wider on 64 bits; a warrant reference keeps 16 bits of slot, so no table goes past them.
    pub const SLOT_BITS: u32 = if word::SLOT_BITS > 16 { 16 } else { word::SLOT_BITS };

    const KIND_SHIFT: u32 = word::TYPE_SHIFT;
    const KIND_MASK: u32 = (1 << Self::KIND_BITS) - 1;
    const GEN_SHIFT: u32 = word::GEN_SHIFT;
    const GEN_MASK: u32 = (1 << Self::GEN_BITS) - 1;
    const SLOT_MASK: u32 = Self::MAX_CAPS_PER_TASK_MIRROR - 1;

    /// The most slots a table can have: what the slot field names. Kconfig
    /// `MAX_CAPS_PER_TASK` ends its range here, and `azos_caps` checks the
    /// configured value against [`SLOT_BITS`](Self::SLOT_BITS).
    pub(crate) const MAX_CAPS_PER_TASK_MIRROR: u32 = 1 << Self::SLOT_BITS;

    // REQ-001
    /// The largest generation a slot can reach. A slot freed at this value
    /// waits for a sweep before it restarts (`CapTable::unpark`).
    pub const MAX_GENERATION: u16 = Self::GEN_MASK as u16;

    /// Extract the encoded `CapType` tag (see [`CapType::raw`]).
    #[inline]
    pub const fn kind(self) -> u8 {
        ((self.0 >> Self::KIND_SHIFT) & Self::KIND_MASK as HandleWord) as u8
    }

}

/// The per-Domain key what lies below a handle's kind is masked with before ring
/// 3 holds it. `NONE` leaves the word as it is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HandleMask(HandleWord);

impl HandleMask {
    /// The bits of a handle a mask reaches: all below the kind.
    pub const SEAL_REGION: u64 = (1 << word::TYPE_SHIFT) - 1;
    /// The mask that changes nothing.
    pub const NONE: Self = Self(0);

    /// A mask from a key: the bits outside [`HandleMask::SEAL_REGION`] drop.
    #[inline]
    pub const fn from_key(key: u64) -> Self {
        Self((key & Self::SEAL_REGION) as HandleWord)
    }

    /// The mask bits.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0 as u64
    }
}

const _: () = assert!(HandleWord::BITS >= word::WIDTH, "the handle word must hold the registry's layout");

// A handle's generation is the whole of the slot word's: a wider one could not
// be checked in the one load a resolve makes.
const _: () = assert!(CapHandle::MAX_GENERATION == u16::MAX, "the slot word stores 16 bits of generation");

impl core::fmt::Debug for CapHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.is_null() {
            return f.write_str("Cap(null)");
        }
        write!(
            f,
            "Cap(kind={}, gen={}, slot={})",
            self.kind(),
            self.generation(),
            self.slot()
        )
    }
}

/// `SYS_CAP_INFO(ty::SHM, SHM_INSPECT_PUBLIC)`: the handle of this task's
/// `Cap<Shm>` to the kernel's public introspection region (Kconfig INSPECT),
/// when its topology row declares `MemObj inspect.public`. A `Shm` lookup
/// otherwise names a region by its pool INDEX, which is below the shm pool's
/// size, so keys above that range can never name a region; "ST" in the high
/// half makes them recognisable in a trace.
pub const SHM_INSPECT_PUBLIC: u32 = 0x5354_0002;
/// [`SHM_INSPECT_PUBLIC`] for the admin region (`inspect.admin`), granted
/// only to a task that holds the full task view.
pub const SHM_INSPECT_ADMIN: u32 = 0x5354_0003;
/// `SYS_CAP_INFO(ty::SHM, SHM_INPUT_EVENTS)`: the handle of this task's
/// `Cap<Shm>` to the kernel's input event ring (`MemObj input.events`), the
/// ring the input drivers publish into and the terminal server drains.
pub const SHM_INPUT_EVENTS: u32 = 0x5354_0004;
/// [`SHM_INPUT_EVENTS`] for the console screen region (`MemObj
/// console.screen`, Kconfig FB_CONSOLE): the text on the screen, the
/// scrollback and the overlay the terminal server asks the renderer to draw.
pub const SHM_CONSOLE_SCREEN: u32 = 0x5354_0005;
/// [`SHM_INPUT_EVENTS`] for the structured kernel log's ring (`MemObj
/// klog.ring`, Kconfig KLOG), granted `READ|MAP`: the records
/// `{ts, level, module, msg}` of every kernel log line, which `logd` drains
/// into its files. `logd` is the only task granted it.
pub const SHM_KLOG_RING: u32 = 0x5354_0006;
/// [`SHM_INPUT_EVENTS`] for the input focus word (`MemObj input.focus`, Kconfig
/// INPUTD), granted `READ|WRITE|MAP` to the input server alone: who the
/// keyboard and the pointer belong to, which the input drivers read for every
/// event. A page of its own, so no other holder of the input regions can write
/// it.
pub const SHM_INPUT_FOCUS: u32 = 0x5354_000D;
/// [`SHM_INPUT_EVENTS`] for the region the kernel shares with a ring-3 file
/// server (`MemObj fs.share`, Kconfig FS_EXT4_RING3), granted
/// `READ|WRITE|MAP` to that server's row alone: the names the kernel asks
/// about and the data the server answers with (`azos_devif::fs::Extent`).
pub const SHM_FS_SHARE: u32 = 0x5354_000E;
/// [`SHM_INPUT_EVENTS`] for the USB class window of this row (`MemObj
/// usb.<class>`): the rings of its claims and pipes, its events and its DMA
/// window (`azos_usb::ring3`). Granted `READ|WRITE|MAP` to the class driver's row.
pub const SHM_USB_CLASS: u32 = 0x5354_0012;
/// [`SHM_KLOG_RING`]'s sink page: where `logd` says which security records it
/// lost (`MemObj klog.ack`, Kconfig `SEC_LOG`, `logd`'s row alone).
pub const SHM_KLOG_ACK: u32 = 0x5354_000F;
/// [`SHM_KLOG_RING`]'s security ring alone (`MemObj klog.sec`, Kconfig
/// `DECISD_SEAL_MARK`), granted `READ|MAP`: the region's last pages, a region
/// of that one ring, for a reader that needs no other record (the decision
/// server's seal mark).
pub const SHM_KLOG_SEC: u32 = 0x5354_0011;
/// The key reserved for the security telemetry region (`MemObj klog.tel`):
/// no region answers it yet.
pub const SHM_KLOG_TEL: u32 = 0x5354_0013;
/// What the kernel asks the firmware through the ACPI service, and the answers (`MemObj acpi.answers`, Kconfig
/// `X86_ACPI_SERVICE`), granted `READ|WRITE|MAP` (`azos_devif::acpi_answers`).
pub const SHM_ACPI_ANSWERS: u32 = 0x5354_001D;
/// The machine's AML tables and what else the ACPI service needs to find (`MemObj acpi.tables`, Kconfig
/// `X86_ACPI_SERVICE`), granted `READ|MAP`: a copy the kernel makes once (`azos_devif::acpi_tables`).
pub const SHM_ACPI_TABLES: u32 = 0x5354_0019;

/// The sticky badge of a gateway's export-only right on `endpoint.decisions`:
/// answered from the records of Domains whose rows export them, and no other.
pub const DECISIONS_EXPORT_BADGE: u32 = 1 << 30;

/// `SYS_CAP_INFO(ty::SHM, SHM_INSPECT_NAMES)`: the handle of this task's
/// `Cap<Shm>` to the name server's view of the topology (`MemObj
/// inspect.names`), an introspection tree only a row that declares it holds.
pub const SHM_INSPECT_NAMES: u32 = 0x5354_0007;
/// [`SHM_INSPECT_NAMES`] for the RPC server's view (`inspect.rpc`).
pub const SHM_INSPECT_RPC: u32 = 0x5354_0008;
/// [`SHM_INSPECT_NAMES`] for the MCP bridge's view (`inspect.mcp`).
pub const SHM_INSPECT_MCP: u32 = 0x5354_0009;
/// [`SHM_INSPECT_NAMES`] for the component manager's plan (`inspect.components`).
pub const SHM_INSPECT_COMPONENTS: u32 = 0x5354_000A;
/// [`SHM_INSPECT_NAMES`] for the logins of the topology (`inspect.logins`).
pub const SHM_INSPECT_LOGINS: u32 = 0x5354_000B;
/// [`SHM_INSPECT_NAMES`] for the topology's clock row (`inspect.clock`).
pub const SHM_INSPECT_CLOCK: u32 = 0x5354_000C;
/// [`SHM_INSPECT_NAMES`] for this device's identity and counters (`inspect.device`): the device id,
/// the topology counter floor and the boot count.
pub const SHM_INSPECT_DEVICE: u32 = 0x5354_0010;
/// [`SHM_INSPECT_NAMES`] for what a person is asked about a USB device (`inspect.usb`): what it can do, where it is, and its
/// numbers and the names it gives itself, which the public tree leaves out.
pub const SHM_INSPECT_USB: u32 = 0x5354_001E;

/// Does `key` name an introspection region: one the kernel writes as aligned 64-bit words alone (`crates/core/inspect`)?
pub const fn is_inspect_key(key: u32) -> bool {
    matches!(
        key,
        SHM_INSPECT_PUBLIC | SHM_INSPECT_ADMIN | SHM_INSPECT_NAMES | SHM_INSPECT_RPC | SHM_INSPECT_MCP | SHM_INSPECT_COMPONENTS
            | SHM_INSPECT_LOGINS | SHM_INSPECT_CLOCK | SHM_INSPECT_DEVICE | SHM_INSPECT_USB
    )
}

// Every kernel-owned region key names one region: a key two regions share
// makes `SYS_CAP_INFO` answer for whichever the kernel translates first (the
// focus word once shared 0x5354_0007 with the name server's view, and the
// input server found no focus word).
const _: () = {
    let keys = [
        SHM_INSPECT_PUBLIC, SHM_INSPECT_ADMIN, SHM_INPUT_EVENTS, SHM_CONSOLE_SCREEN, SHM_KLOG_RING,
        SHM_INPUT_FOCUS, SHM_KLOG_ACK, SHM_KLOG_SEC, SHM_INSPECT_NAMES, SHM_INSPECT_RPC, SHM_INSPECT_MCP, SHM_INSPECT_COMPONENTS,
        SHM_INSPECT_LOGINS, SHM_INSPECT_CLOCK, SHM_INSPECT_DEVICE, SHM_FS_SHARE, SHM_USB_CLASS, SHM_KLOG_TEL,
        SHM_ACPI_TABLES, SHM_ACPI_ANSWERS, SHM_INSPECT_USB,
    ];
    let mut i = 0;
    while i < keys.len() {
        let mut j = i + 1;
        while j < keys.len() {
            assert!(keys[i] != keys[j], "two kernel-owned regions share a SYS_CAP_INFO key");
            j += 1;
        }
        i += 1;
    }
};

/// Capability kinds: the generic objects a task can hold a right to. A device, file or socket is a
/// *class* of one (`CapType`) or an interface served over an `Endpoint` (`azos_devif` badges).
///
/// The discriminant is the wire tag (4 bits of a handle's 6-bit kind field; the other 2 are the
/// class) and the code a capability denial is recorded under.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
#[non_exhaustive]
pub enum CapKind {
    /// Reserved for `CAP_NULL`. Should never appear on a valid handle.
    Null = 0,
    /// The right to send a request to a service: a task-hosted endpoint, or an
    /// interface the kernel hosts (`azos_devif`), whose badge names the
    /// resource and whose rights are the interface's op classes. One
    /// authority to call, nothing else.
    Endpoint = 1,
    /// A memory object: shared memory (class `SHM`, a region two tasks map).
    MemObj = 2,
    /// A queue: an io_ring (class `IORING`), or a queue of a NIC the kernel
    /// drives, taken to run from ring 3 (class `NIC_QUEUE`).
    Queue = 3,
    /// An event port.
    Port = 4,
    /// A Domain: the right to see every task (class `TASK`, resource 0, `READ`),
    /// or a child Domain the holder created (class `DOMAIN`, resource the
    /// Domain's key), whose rights are the authority over it.
    Domain = 5,
    /// A node of the name space: a file or a directory tree (`FILE`), a socket
    /// (`SOCKET`, provisional), the right to start one image (`LAUNCH`) or the
    /// right to swap on and off one `[swap.NAME]` row (`SWAP`).
    Node = 6,
    /// A piece of hardware: an interrupt line (`IRQ`), an MMIO region of the
    /// board's table (`MMIO`) or a range of I/O ports (`IOPORT`).
    Device = 7,
    /// A log: the kernel tracer (class `TRACE`) or the console (class `CONSOLE`).
    Log = 8,
    /// A thread of the holder's own process: the right to hand it work that
    /// is the holder's (a call's reply warrant, `SYS_IPC_REPLY_DELEGATE`).
    /// `SYS_THREAD_CREATE` mints it; a thread is never named by a number.
    Thread = 9,
    /// The network; its classes are [`net_class`]'s, one per role.
    Net = 11,
}

impl CapKind {
    /// Try to construct from the raw 4-bit kind value.
    #[inline]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Null),
            1 => Some(Self::Endpoint),
            2 => Some(Self::MemObj),
            3 => Some(Self::Queue),
            4 => Some(Self::Port),
            5 => Some(Self::Domain),
            6 => Some(Self::Node),
            7 => Some(Self::Device),
            8 => Some(Self::Log),
            9 => Some(Self::Thread),
            11 => Some(Self::Net),
            12 if cfg!(feature = "accel-kind-live-canary") => Some(Self::Thread),
            // No catch-all beyond the named arms: an unknown tag is not a
            // kind, and `None` is what makes an unpack of a corrupt or
            // future handle fail closed instead of aliasing onto a real one.
            _ => None,
        }
    }

    /// The code this kind is written under in the flight recorder: its
    /// discriminant. A record names the generic object that was refused; the
    /// detail word carries the resource.
    #[inline]
    pub const fn denial_code(self) -> u8 {
        self as u8
    }
}

/// Kind tags set aside. They are constants, not variants, so
/// [`CapKind::from_raw`] answers `None` for them and no dead variant exists. A new object takes a
/// free class of a kind whose ops it shares before it takes a kind: a
/// sealed object is class 2 of `MemObj` ([`reserved_class::SEALED`]). Kinds 10 and 14 are free: a virtual machine is a pair
/// of hosted endpoints, and injected input a call on the input server.
///
/// A kind names a protocol (its ops, rights and caveats), not who serves it: the kernel may forward
/// an op to the task that hosts the object, with the same op word, and the handle does not change.
/// (A proxy for a capability held by another node is not a kind: it is an
/// `Endpoint` the topology names `rpc-...`, which the RPC server serves.)
pub mod reserved_kind {
    /// A compute accelerator (GPU, NPU).
    pub const ACCEL: u8 = 12;
    /// A node of the cluster.
    pub const NODE: u8 = 13;
    /// The escape past sixteen kinds: the type of such a handle is read from its
    /// slot, never from the word. No kernel holds one.
    pub const ESCAPE: u8 = 15;
}

/// The classes of [`CapKind::Net`], one per role. The role and the address
/// family of an object are fixed when it is created: no op turns a listener into
/// a stream, and an accept creates a new object. The rights of the authority are
/// the op classes of `registry::op_class::net`, one per constructor.
pub mod net_class {
    /// The network authority a topology row grants. It creates the other three.
    pub const AUTHORITY: u8 = 0;
    /// A listening endpoint of a connection protocol.
    pub const LISTENER: u8 = 1;
    /// One connection.
    pub const STREAM: u8 = 2;
    /// A message socket.
    pub const DATAGRAM: u8 = 3;
}

/// Classes of a kind set aside like [`reserved_kind`]: [`CapType::is_reserved`]
/// is true for them and no table grants one.
pub mod reserved_class {
    /// Class 3 of `Domain` (class 1 is the caller's own Domain, 2 a child's).
    pub const DOMAIN_SPARE: u8 = 3;
    /// Class 2 of `MemObj`: a sealed data object.
    pub const SEALED: u8 = 2;
}

/// A kind and its class: the identity a capability slot stores and a typed
/// `Cap<T>` checks. Six bits, the width of the handle's kind field: the kind
/// in the low four, the class in the high two. A kind with one class (an
/// endpoint, a port) is class 0.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct CapType(u8);

impl CapType {
    /// The type of an empty slot.
    pub const NULL: Self = Self(0);
    /// The most classes a kind has.
    pub const CLASSES: u8 = 4;

    /// The class `class` (below [`Self::CLASSES`]) of `kind`.
    #[inline]
    pub const fn new(kind: CapKind, class: u8) -> Self {
        assert!(class < Self::CLASSES);
        Self(kind as u8 | (class << 4))
    }

    /// From the raw 6-bit value; `None` for a kind that does not exist, bits
    /// above the field, or a class on the Null kind (Null has class 0 only).
    #[inline]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        if raw >= 64 || (raw & 0x0F == 0 && raw != 0) {
            return None;
        }
        match CapKind::from_raw(raw & 0x0F) {
            Some(CapKind::Null) if raw != 0 => None,
            Some(_) => Some(Self(raw)),
            None => None,
        }
    }

    /// The raw 6-bit value.
    #[inline]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Is this a type set aside ([`reserved_class`])? No table grants one.
    /// Canary `reserved-domain-class-live-canary`: none is.
    #[inline]
    pub const fn is_reserved(self) -> bool {
        if cfg!(feature = "reserved-domain-class-live-canary") {
            return false;
        }
        let mut i = 0;
        while i < ty::RESERVED.len() {
            if self.0 == ty::RESERVED[i].0 {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Does a capability of this type name a socket ([`ty::SOCKETS`])?
    #[inline]
    pub const fn names_socket(self) -> bool {
        matches!(self, ty::SOCKET | ty::NET_LISTENER | ty::NET_STREAM | ty::NET_DATAGRAM)
    }

    /// The kind.
    #[inline]
    pub const fn kind(self) -> CapKind {
        match CapKind::from_raw(self.0 & 0x0F) {
            Some(k) => k,
            None => CapKind::Null,
        }
    }

    /// The class within the kind.
    #[inline]
    pub const fn class(self) -> u8 {
        self.0 >> 4
    }

    /// The code a denial of this type is recorded under: its kind's.
    #[inline]
    pub const fn denial_code(self) -> u8 {
        self.kind().denial_code()
    }
}

impl From<CapKind> for CapType {
    #[inline]
    fn from(k: CapKind) -> Self {
        Self::new(k, 0)
    }
}

/// Retired resource encodings, never assigned to another resource.
pub mod retired_resource {
    /// Former `Irq` resource for a message-signalled slot (`msi.<k>`).
    pub const IRQ_MSI_LINE: u32 = 1 << 31;
}

/// The named types: every class of every kind a kernel table can hold.
pub mod ty {
    use super::{CapKind, CapType};

    /// A task-hosted or kernel-hosted endpoint.
    pub const ENDPOINT: CapType = CapType::new(CapKind::Endpoint, 0);
    /// An event port.
    pub const PORT: CapType = CapType::new(CapKind::Port, 0);
    /// A shared-memory region.
    pub const SHM: CapType = CapType::new(CapKind::MemObj, 0);
    /// Kernel lease tying a file mapping group to its file capability; every op on it is refused.
    pub const FILE_MAP: CapType = CapType::new(CapKind::MemObj, 1);
    /// An io_ring.
    pub const IORING: CapType = CapType::new(CapKind::Queue, 0);
    /// The right to see every task: minted for one target only, `"tasks"`,
    /// `READ`, resource `0`: the warrant of the admin introspection
    /// region.
    pub const TASK: CapType = CapType::new(CapKind::Domain, 0);
    /// A child Domain, held by the Domain that created it (`SYS_SPAWN_EX`
    /// mints it, `SpawnReq::domain_cap`). The resource is the Domain's key
    /// (index and generation), so a handle outlives neither its Domain nor
    /// the reuse of its slot. `WRITE` is the authority to stop it
    /// (`SYS_STOP`) and to narrow its limits (`DOMAIN_NARROW`), `READ` to
    /// describe it (`DOMAIN_INFO`) and to watch it end (`PORT_SRC_DOMAIN`).
    /// Class 1 of the kind is the caller's own Domain (`DOMAIN_SELF`).
    pub const DOMAIN: CapType = CapType::new(CapKind::Domain, 2);
    /// A file descriptor (FAT32 / tmpfs / azvol) or a directory tree.
    pub const FILE: CapType = CapType::new(CapKind::Node, 0);
    /// The right to start one image with `SYS_SPAWN_EX`:
    /// the resource is an interned image name, `EXEC` the permission. Class 1
    /// so that its raw value stays below 32: the micro kernel (rv32) returns
    /// handles as positive results.
    pub const LAUNCH: CapType = CapType::new(CapKind::Node, 1);
    /// A socket descriptor. Provisional, with the ops that create and use one: the
    /// role classes of [`super::net_class`] replace it, and the number is then retired.
    pub const SOCKET: CapType = CapType::new(CapKind::Node, 2);
    /// The right to swap on and off the area of one `[swap.NAME]` row of the
    /// topology (`NODE_SWAP_ON`, `NODE_SWAP_OFF`, `WRITE`). The resource names
    /// the row; no op takes a name, so the holder cannot reach another row.
    pub const SWAP: CapType = CapType::new(CapKind::Node, 3);
    /// The network authority of a topology row: it makes the three role objects, each through its own op class.
    pub const NET: CapType = CapType::new(CapKind::Net, super::net_class::AUTHORITY);
    /// A bound TCP port that takes connections. The resource is a socket's, as of the other two roles.
    pub const NET_LISTENER: CapType = CapType::new(CapKind::Net, super::net_class::LISTENER);
    /// One TCP connection.
    pub const NET_STREAM: CapType = CapType::new(CapKind::Net, super::net_class::STREAM);
    /// A UDP port.
    pub const NET_DATAGRAM: CapType = CapType::new(CapKind::Net, super::net_class::DATAGRAM);
    /// The types whose resource is a socket.
    pub const SOCKETS: [CapType; 4] = [SOCKET, NET_LISTENER, NET_STREAM, NET_DATAGRAM];
    /// A hardware interrupt line.
    pub const IRQ: CapType = CapType::new(CapKind::Device, 0);
    /// A device of the hardware bus (`azos_drv_bus::hwbus`) and its register
    /// window. The resource is the device's bus handle (its slot index),
    /// which no op takes as an argument. The topology grants it by what the device is
    /// (`mmio.dt:google,goldfish-rtc`), not by where a machine listed it.
    pub const MMIO: CapType = CapType::new(CapKind::Device, 1);
    /// A range of I/O ports (x86_64's port space), opened to the calling
    /// thread by `DEVICE_IOPORT_ENABLE`. The resource is the range,
    /// [`super::ioport_range`] packs it. Granted by a topology row
    /// `ioport.<first>.<count>` (decimal), `READ|WRITE` only: the CPU's
    /// permission bitmap cannot open a port for `in` and not for `out`.
    pub const IOPORT: CapType = CapType::new(CapKind::Device, 3);
    /// Types of retired capabilities: never given to another type (`Device`
    /// class 2 was the driver-server registry right).
    pub const RETIRED: [CapType; 1] = [CapType::new(CapKind::Device, 2)];
    /// Types set aside ([`CapType::is_reserved`]): they decode, and no table holds one.
    pub const RESERVED: [CapType; 2] = [
        CapType::new(CapKind::Domain, super::reserved_class::DOMAIN_SPARE),
        CapType::new(CapKind::MemObj, super::reserved_class::SEALED),
    ];
    /// One receive/transmit queue of a NIC the kernel drives: the right to take
    /// it from the kernel's stack and run it from ring 3 over a pair of rings
    /// (the `QUEUE_NICQ_*` ops, [`crate::nic_queue`]). The resource is
    /// [`crate::nic_queue::resource`]; the topology grants it by interface
    /// name and queue (`nicq.pci@02.0.0`).
    pub const NIC_QUEUE: CapType = CapType::new(CapKind::Queue, 1);
    /// The kernel tracer (the `LOG_TRACE_*` ops): `READ` maps the
    /// per-CPU rings and reads the class mask, `WRITE` changes it.
    pub const TRACE: CapType = CapType::new(CapKind::Log, 0);
    /// The console: `WRITE` puts bytes on it, `READ` waits for input on it
    /// (`invoke` on a `Log` of this class). Seeded into every task at
    /// admission (`azos_ipc::cap_seed::seed_console`); the image's op-class
    /// mask is what withholds an op from a confined program. Class 1 so that
    /// its raw value stays below 32 (the micro kernel returns handles as
    /// positive results).
    pub const CONSOLE: CapType = CapType::new(CapKind::Log, 1);
    /// A thread of the holder's process, minted by `SYS_THREAD_CREATE` into
    /// the process's table (which every thread of it shares). The resource
    /// is the thread's task id, a number ring 3 never sees: the handle
    /// resolves only while that thread lives and belongs to the holder's
    /// process, so it is stale once the thread ends. `WRITE` is the right to
    /// hand the thread a reply warrant (`SYS_IPC_REPLY_DELEGATE`). Minted
    /// without `DUP` or `TRANSFER`: it never leaves the process.
    pub const THREAD: CapType = CapType::new(CapKind::Thread, 0);
}

/// The resource of a [`ty::IOPORT`] capability: the first port in bits 0..16,
/// the last (inclusive) in bits 16..32. `None` for an empty range or one
/// that runs past port 0xFFFF.
pub const fn ioport_range(first: u32, count: u32) -> Option<u32> {
    if count == 0 || first > 0xFFFF || count > 0x1_0000 - first {
        return None;
    }
    Some(first | ((first + count - 1) << 16))
}

/// The `(first, last)` ports (inclusive) of an [`ioport_range`] resource;
/// `None` for a word no range packs to (last below first).
pub const fn ioport_bounds(resource: u32) -> Option<(u16, u16)> {
    let (first, last) = ((resource & 0xFFFF) as u16, (resource >> 16) as u16);
    if last < first {
        return None;
    }
    Some((first, last))
}

/// Permission bits packed into a capability handle.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct CapPerms(u8);

impl CapPerms {
    /// Read access.
    pub const READ: Self = Self(0b0001);
    /// Write access.
    pub const WRITE: Self = Self(0b0010);
    /// Execute / map-as-X access (MMIO regions).
    pub const EXEC: Self = Self(0b0100);
    /// Permission to make a copy: derive an attenuated child capability, mint
    /// a badged one, or send a DUP entry. Copying inside the holder's own
    /// table needs this alone; handing the copy to another Domain also needs
    /// [`TRANSFER`](Self::TRANSFER).
    pub const DUP: Self = Self(0b1000);
    /// Permission to move the capability to another Domain over IPC (a MOVE
    /// entry of a message, a spawn's move list), or to send a copy of it
    /// there (a DUP entry also needs [`DUP`](Self::DUP)). Separate from `DUP`:
    /// a holder may derive for itself without being able to give authority
    /// away, and a capability meant to travel need not be copyable.
    pub const TRANSFER: Self = Self(0b01_0000);
    /// Permission to map a memory object into an address space
    /// (`SYS_MO_MAP`). Separate from `READ`: reading a region through the
    /// kernel (acquire, clone, release) does not give it a window in ring 3.
    pub const MAP: Self = Self(0b10_0000);

    /// No permissions (a stub / placeholder).
    pub const NONE: Self = Self(0);
    /// Read + Write.
    pub const RW: Self = Self(Self::READ.0 | Self::WRITE.0);
    /// `DUP` + `TRANSFER`: the holder may copy the capability and hand a copy,
    /// or the capability itself, to another Domain. What a task gets over an
    /// object it created itself, and what a topology grant with
    /// `transfer = true` carries.
    pub const DELEGATE: Self = Self(Self::DUP.0 | Self::TRANSFER.0);
    /// Read + Write + [`DELEGATE`](Self::DELEGATE).
    pub const RW_DELEGATE: Self = Self(Self::RW.0 | Self::DELEGATE.0);
    /// All permissions.
    pub const ALL: Self = Self(0b11_1111);

    /// Construct from raw bits, masking to the valid range.
    #[inline]
    pub const fn from_bits_truncate(raw: u8) -> Self {
        Self(raw & Self::ALL.0)
    }

    /// Extract raw bits.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff `self` contains all bits of `other`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Bitwise OR.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise AND.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl core::fmt::Debug for CapPerms {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut first = true;
        let mut emit = |s: &str| -> core::fmt::Result {
            if !first {
                f.write_str("|")?;
            }
            first = false;
            f.write_str(s)
        };
        if self.contains(Self::READ) {
            emit("R")?;
        }
        if self.contains(Self::WRITE) {
            emit("W")?;
        }
        if self.contains(Self::EXEC) {
            emit("X")?;
        }
        if self.contains(Self::DUP) {
            emit("D")?;
        }
        if self.contains(Self::TRANSFER) {
            emit("T")?;
        }
        if self.contains(Self::MAP) {
            emit("M")?;
        }
        if first {
            f.write_str("∅")?;
        }
        Ok(())
    }
}

/// What a directory capability allows, one class for each thing done to a
/// directory. A word of its own beside [`CapPerms`]: three classes are the
/// rights every kind has, four exist on a directory alone and sit above bit 8.
///
/// A name is no class: whoever holds any of them may use a name they know.
/// [`LIST`](Self::LIST) is what tells the names.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct DirRights(u16);

impl DirRights {
    /// Open a file to read it, map it, and ask what a known name is.
    pub const READ: Self = Self(CapPerms::READ.0 as u16);
    /// Change bytes that are there, set a size or a time. It covers [`APPEND`](Self::APPEND): whoever writes anywhere writes at the end.
    pub const MODIFY: Self = Self(CapPerms::WRITE.0 as u16);
    /// Hand on what is reached here: a narrower directory at a spawn, a file opened through it.
    pub const LEND: Self = Self(CapPerms::TRANSFER.0 as u16);
    /// Read the names, what each is, and the free space.
    pub const LIST: Self = Self(1 << 10);
    /// Open a file to add at its end, and nowhere else.
    pub const APPEND: Self = Self(1 << 11);
    /// Make a file or a directory, and write the file just made through the handle that made it.
    pub const CREATE: Self = Self(1 << 12);
    /// Take a name away: remove, the old name of a rename, a file a rename replaces.
    pub const DELETE: Self = Self(1 << 13);

    /// No class.
    pub const NONE: Self = Self(0);
    /// The classes that change the tree or a file in it.
    pub const CHANGES: Self = Self(Self::MODIFY.0 | Self::APPEND.0 | Self::CREATE.0 | Self::DELETE.0);
    /// Look and read: what a program that changes nothing works with.
    pub const VIEW: Self = Self(Self::LIST.0 | Self::READ.0);
    /// Everything but handing it on: what a program that changes files works with.
    pub const WORK: Self = Self(Self::VIEW.0 | Self::CHANGES.0);
    /// Every class.
    pub const ALL: Self = Self(Self::READ.0 | Self::LIST.0 | Self::LEND.0 | Self::CHANGES.0);
    /// The classes a [`CapPerms`] has no bit for.
    pub const ABOVE_PERMS: Self = Self(Self::LIST.0 | Self::APPEND.0 | Self::CREATE.0 | Self::DELETE.0);

    /// The word, `None` for a bit that names no class.
    #[inline]
    pub const fn from_bits(w: u64) -> Option<Self> {
        if w & !(Self::ALL.0 as u64) == 0 { Some(Self(w as u16)) } else { None }
    }

    /// The classes a slot stores in two places: `perms` in its hot word, `above` (bits 8 and up) in its extension word. Anything
    /// that is no class is dropped.
    #[inline]
    pub const fn from_parts(perms: CapPerms, above: u8) -> Self {
        Self((perms.0 as u16 | (above as u16) << 8) & Self::ALL.0)
    }

    /// The word.
    #[inline]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// The part a [`CapPerms`] holds.
    #[inline]
    pub const fn perms(self) -> CapPerms {
        CapPerms::from_bits_truncate(self.0 as u8)
    }

    /// The part above it, as the byte the extension word keeps.
    #[inline]
    pub const fn above(self) -> u8 {
        (self.0 >> 8) as u8
    }

    /// The classes of both.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The classes in both.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// The classes of `self` that are not in `other`.
    #[inline]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Does a holder of `self` have every class of `need`? What a use and a derive ask.
    #[inline]
    pub const fn allows(self, need: Self) -> bool {
        let held = if self.0 & Self::MODIFY.0 != 0 { self.0 | Self::APPEND.0 } else { self.0 };
        need.0 & !held == 0
    }

    /// Is one class of `any` held?
    #[inline]
    pub const fn meets(self, any: Self) -> bool {
        self.0 & any.0 != 0
    }

    /// Does it change anything?
    #[inline]
    pub const fn changes(self) -> bool {
        self.meets(Self::CHANGES)
    }
}

impl core::ops::BitOr for DirRights {
    type Output = Self;
    #[inline]
    fn bitor(self, o: Self) -> Self {
        self.union(o)
    }
}

impl core::fmt::Debug for DirRights {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use core::fmt::Write;
        if self.0 == 0 {
            return f.write_str("-");
        }
        DIR_LETTERS.iter().filter(|(_, r)| self.meets(*r)).try_for_each(|&(l, _)| f.write_char(l as char))
    }
}

/// The letter of each class, as a topology row spells it.
pub const DIR_LETTERS: [(u8, DirRights); 7] = [
    (b'l', DirRights::LIST),
    (b'r', DirRights::READ),
    (b'a', DirRights::APPEND),
    (b'c', DirRights::CREATE),
    (b'w', DirRights::MODIFY),
    (b'd', DirRights::DELETE),
    (b't', DirRights::LEND),
];

const _: () = {
    let (mut all, mut i) = (0, 0);
    while i < DIR_LETTERS.len() {
        assert!(all & DIR_LETTERS[i].1.0 == 0, "two letters for one class");
        all |= DIR_LETTERS[i].1.0;
        i += 1;
    }
    assert!(all == DirRights::ALL.0, "a class without a letter");
    assert!(DirRights::ABOVE_PERMS.0 as u8 == 0 && DirRights::ALL.0 & !DirRights::ABOVE_PERMS.0 <= CapPerms::ALL.0 as u16);
};

/// The hot word of a capability slot: what a task's table stores for one
/// grant, in 64 bits (the first half of the 128-bit slot; the second is the
/// extension word, `caps/src/cap.rs`). One definition, so the main kernel's
/// table and the micro kernel's decode the same word:
///
/// ```text
///   bits  0..8   type        (CapType raw; 0 = Null = the slot is free)
///   bits  8..16  permissions (CapPerms bits, 6 used: 8..14; 14 and 15 are the flags)
///   bits 16..32  generation  (survives a revoke, never wraps)
///   bits 32..64  resource    (the type's own id or packed pool index)
/// ```
///
/// Bit 14 (above the six permission bits) is [`EXPIRES`](slot_word::EXPIRES):
/// the slot's warrant carries a deadline. Bit 15 is [`WEAK`](slot_word::WEAK):
/// the slot's warrant is weak, and [`perms`](slot_word::perms) reads a weak
/// word as `READ` and `MAP` only (a read-only view, window included), whatever
/// bits are stored. Nothing here depends on the width of a machine word.
pub mod slot_word {
    use super::{CapPerms, CapType};

    /// Bit 14: the slot's warrant carries a deadline.
    pub const EXPIRES: u64 = 1 << 14;

    /// Bit 15: the slot's warrant is weak (transitively read-only). A weak
    /// slot resolves with its permissions masked to [`WEAK_KEEPS`]; the stored
    /// bits stay as granted so a refusal the mask caused can be told from one
    /// the holder would have had anyway ([`perms_raw`]).
    pub const WEAK: u64 = 1 << 15;

    /// The rights a weak word keeps: `READ`, and `MAP` because mapping is how a
    /// region is read (a weak holder's mapping is read-only, `WRITE` being
    /// masked). Everything that gives authority away or changes the object
    /// (`WRITE`, `EXEC`, `DUP`, `TRANSFER`) is masked.
    pub const WEAK_KEEPS: CapPerms = CapPerms::READ.union(CapPerms::MAP);

    /// The word of a grant.
    #[inline(always)]
    pub const fn encode(ty: CapType, perms: CapPerms, generation: u16, resource: u32) -> u64 {
        (ty.raw() as u64)
            | ((perms.bits() as u64) << 8)
            | ((generation as u64) << 16)
            | ((resource as u64) << 32)
    }

    /// The type of a word (`NULL` for a raw value that names no type).
    #[inline(always)]
    pub const fn ty(w: u64) -> CapType {
        match CapType::from_raw(w as u8) {
            Some(t) => t,
            None => CapType::NULL,
        }
    }

    /// The slot is not free.
    #[inline(always)]
    pub const fn occupied(w: u64) -> bool {
        w as u8 != CapType::NULL.raw()
    }

    /// The word's type is `t` (no decode).
    #[inline(always)]
    pub const fn ty_is(w: u64, t: CapType) -> bool {
        w as u8 == t.raw()
    }

    /// The permissions a word grants: the stored ones, only [`WEAK_KEEPS`] when
    /// the word is [`WEAK`]. The only reader of the permission byte that decides a
    /// use, so a weak slot cannot be resolved with more than `READ` by any
    /// path. One flag test, branch-free.
    #[inline(always)]
    pub const fn perms(w: u64) -> CapPerms {
        let keep = if w & WEAK != 0 { WEAK_KEEPS.bits() } else { CapPerms::ALL.bits() };
        CapPerms::from_bits_truncate(((w >> 8) as u8) & keep)
    }

    /// The permission byte as stored, before the weak mask.
    #[inline(always)]
    pub const fn perms_raw(w: u64) -> CapPerms {
        CapPerms::from_bits_truncate((w >> 8) as u8)
    }

    /// The word has [`WEAK`] set.
    #[inline(always)]
    pub const fn weak(w: u64) -> bool {
        w & WEAK != 0
    }

    /// The generation of a word.
    #[inline(always)]
    pub const fn generation(w: u64) -> u16 {
        (w >> 16) as u16
    }

    /// The resource of a word.
    #[inline(always)]
    pub const fn resource(w: u64) -> u32 {
        (w >> 32) as u32
    }

    /// The word has [`EXPIRES`] set.
    #[inline(always)]
    pub const fn expires(w: u64) -> bool {
        w & EXPIRES != 0
    }

    /// The word of a freed slot: the generation alone, so the next grant of
    /// the slot gets a fresh one.
    #[inline(always)]
    pub const fn cleared(w: u64) -> u64 {
        w & (0xffff << 16)
    }

    /// Why a slot's word refuses a handle.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Refusal {
        /// The slot is free, or holds another generation.
        Stale,
        /// The slot holds another kind.
        WrongKind,
        /// The slot lacks a right asked for.
        MissingPerms,
    }

    /// The checks every capability table makes of a handle of `generation`
    /// against its slot's word `w`, in this order: occupied and of that
    /// generation, of `kind` (`None`: any kind), with the rights `need`.
    #[inline(always)]
    pub const fn check(w: u64, generation: u16, kind: Option<CapType>, need: CapPerms) -> Result<(), Refusal> {
        if !occupied(w) || self::generation(w) != generation {
            return Err(Refusal::Stale);
        }
        if let Some(k) = kind {
            if !ty_is(w, k) {
                return Err(Refusal::WrongKind);
            }
        }
        if !perms(w).contains(need) {
            return Err(Refusal::MissingPerms);
        }
        Ok(())
    }

    /// The generation the next grant of the free slot `w` takes; `None` when
    /// the slot is parked at the last one, which restarts (at 0, so the next
    /// grant takes 1) only when nothing names its old generations.
    #[inline(always)]
    pub const fn next_generation(w: u64) -> Option<u16> {
        self::generation(w).checked_add(1)
    }

    /// May a grant take the slot whose word is `w`: free and not parked.
    #[inline(always)]
    pub const fn grantable(w: u64) -> bool {
        !occupied(w) && next_generation(w).is_some()
    }
}

/// What a launch capability targets (`ty::LAUNCH`): an image name, an 8.3 name
/// of upper-case letters, digits, `_` and `-`, ending in `.ELF`, or a signed
/// package ([`launch_name::parse`]). Every kernel that grants or spawns on a
/// launch capability checks it here.
pub mod launch_name {
    /// Longest image name.
    pub const MAX: usize = 12;

    /// Is `name` an image name a launch grant may target?
    pub fn is_valid(name: &[u8]) -> bool {
        if name.len() <= 4 || name.len() > MAX || !name.ends_with(b".ELF") {
            return false;
        }
        let base = &name[..name.len() - 4];
        base.len() <= 8 && base.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    }

    /// Spelling of a package grant's target: `pkg.` and the 64 lower-case hex
    /// digits of the package's id.
    pub const PACKAGE_PREFIX: &[u8] = b"pkg.";

    /// Longest target, a package's.
    pub const TARGET_MAX: usize = PACKAGE_PREFIX.len() + 64;

    /// What a launch grant's target names: one image, or every image of one
    /// signed package.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Target<'a> {
        /// An image, by its name ([`is_valid`]).
        Image(&'a [u8]),
        /// A package, by its id (`azos_pkg`'s `Verified::id`).
        Package([u8; 32]),
    }

    /// The grant `target` names, or `None` for a spelling that is neither.
    pub fn parse(target: &[u8]) -> Option<Target<'_>> {
        let Some(hex) = target.strip_prefix(PACKAGE_PREFIX) else {
            return is_valid(target).then_some(Target::Image(target));
        };
        if hex.len() != 64 {
            return None;
        }
        let mut id = [0u8; 32];
        for (i, pair) in hex.chunks_exact(2).enumerate() {
            let nibble = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            };
            id[i] = nibble(pair[0])? << 4 | nibble(pair[1])?;
        }
        Some(Target::Package(id))
    }
}

/// What a swap capability targets (`ty::SWAP`): the name of a `[swap.NAME]` row,
/// spelled `swap.NAME` in a topology grant and `NAME` in `CAP_INFO_SWAP`.
pub mod swap_name {
    /// Longest row name (the topology's name alphabet).
    pub const MAX: usize = 24;
    /// The grant's spelling before the row name.
    pub const PREFIX: &str = "swap.";

    /// Is `name` a row name: 1 to [`MAX`] bytes of letters, digits, `_` and `-`?
    pub fn is_valid(name: &[u8]) -> bool {
        !name.is_empty() && name.len() <= MAX && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
    }

    /// The row a grant target `swap.NAME` names, or `None` for any other spelling.
    pub fn of_target(target: &str) -> Option<&str> {
        target.strip_prefix(PREFIX).filter(|n| is_valid(n.as_bytes()))
    }

    /// Is a topology row `swap.NAME` with these rights a grant the kernel mints: `WRITE` alone, never lent?
    pub fn grant_ok(target: &str, perms: super::CapPerms, transfer: bool) -> bool {
        of_target(target).is_some() && perms == super::CapPerms::WRITE && !transfer
    }
}

/// Is a `node` grant that is not a directory tree one the kernel mints? EXEC on an image or a package (`launch_name`), or `WRITE` alone on `swap.NAME` that is never lent (`swap_name`).
pub fn node_grant_ok(target: &str, perms: CapPerms, transfer: bool) -> bool {
    (perms == CapPerms::EXEC && launch_name::parse(target.as_bytes()).is_some()) || swap_name::grant_ok(target, perms, transfer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_is_zero() {
        assert!(CAP_NULL.is_null());
        assert_eq!(CAP_NULL.to_wire(), 0);
    }

    #[test]
    fn pack_unpack_round_trip() {
        let h = CapHandle::pack_checked(ty::PORT, 0x42, 0xAB).expect("handle fields fit");
        assert_eq!(h.kind(), ty::PORT.raw());
        assert_eq!(h.generation(), 0x42);
        assert_eq!(h.slot(), 0xAB);
    }

    #[test]
    fn rejects_out_of_range_slot() {
        // The first value past the slot field must not round-trip.
        //
        // The boundary is derived, not written as a literal: this test used
        // to hardcode 256, and it was one of the things that would have gone
        // quietly stale when the field width changed. The fleet profile's
        // 512-slot tables were truncating against the OLD width for as long
        // as that profile existed, and no test noticed.
        let past_end = 1u32 << CapHandle::SLOT_BITS;
        assert!(CapHandle::pack_checked(ty::PORT, 0, past_end).is_none());
    }

    /// The largest legal slot must survive a round trip. Pairs with the test
    /// above: that one pins where truncation starts, this one pins that the
    /// last usable slot is genuinely usable — the half of the boundary that
    /// was never asserted, and the half that the fleet profile needed.
    #[test]
    fn the_last_legal_slot_round_trips() {
        let last = CapHandle::MAX_CAPS_PER_TASK_MIRROR - 1;
        let h = CapHandle::pack_checked(ty::PORT, 0x7, last).expect("handle fields fit");
        assert_eq!(h.slot(), last);
        assert_eq!(h.kind(), ty::PORT.raw());
        assert_eq!(h.generation(), 0x7);
    }

    /// The six rights, the two flags above them and the generation do not
    /// overlap in the hot word.
    #[test]
    fn six_rights_fit_the_hot_word() {
        assert_eq!(CapPerms::ALL.bits(), 0b11_1111);
        assert_eq!(CapPerms::from_bits_truncate(0xff), CapPerms::ALL, "bits past the sixth are not rights");
        assert_eq!(CapPerms::ALL.bits() as u64, 0x3f);
        assert_eq!(slot_word::EXPIRES & (0x3f << 8), 0, "the deadline flag is not a right");
        assert_eq!(slot_word::WEAK & (0x3f << 8), 0, "the weak flag is not a right");
        assert_eq!(slot_word::EXPIRES & slot_word::WEAK, 0);
        assert_eq!(slot_word::EXPIRES | slot_word::WEAK | (0x3f << 8), 0xff00, "the byte is full");
        let w = slot_word::encode(ty::PORT, CapPerms::ALL, 5, 7) | slot_word::EXPIRES;
        assert_eq!(slot_word::perms(w), CapPerms::ALL, "a flag leaks into no right");
        let h = CapHandle::pack_checked(ty::SHM, (CapHandle::MAX_GENERATION) as u32, 511).expect("handle fields fit");
        assert_eq!(h.generation(), u32::from(CapHandle::MAX_GENERATION));
        assert_eq!(h.slot(), 511);
        assert_eq!(h.kind(), ty::SHM.raw());
    }

    #[test]
    fn perms_contains() {
        assert!(CapPerms::ALL.contains(CapPerms::READ));
        assert!(CapPerms::ALL.contains(CapPerms::DUP));
        assert!(!CapPerms::READ.contains(CapPerms::WRITE));
        assert!(CapPerms::RW.contains(CapPerms::READ));
        assert!(CapPerms::RW.contains(CapPerms::WRITE));
        assert!(!CapPerms::RW.contains(CapPerms::DUP));
        assert!(CapPerms::ALL.contains(CapPerms::TRANSFER) && CapPerms::ALL.contains(CapPerms::MAP));
        assert!(!CapPerms::RW.union(CapPerms::DUP).contains(CapPerms::TRANSFER), "DUP does not imply TRANSFER");
        assert!(!CapPerms::READ.contains(CapPerms::MAP), "READ does not imply MAP");
        assert!(CapPerms::DELEGATE.contains(CapPerms::DUP) && CapPerms::DELEGATE.contains(CapPerms::TRANSFER));
        assert!(!CapPerms::DELEGATE.contains(CapPerms::MAP));
    }

    /// A weak word reads as `READ` and `MAP` alone, whatever it stores; the
    /// stored byte stays reachable for the refusal record; a strong word is
    /// untouched.
    /// Canary: drop the `keep` mask in `slot_word::perms` and the weak
    /// assertions go red.
    #[test]
    fn a_weak_word_reads_as_read_only() {
        let strong = slot_word::encode(ty::PORT, CapPerms::ALL, 3, 9);
        let weak = strong | slot_word::WEAK;
        assert_eq!(slot_word::perms(strong), CapPerms::ALL);
        assert!(!slot_word::weak(strong));
        assert_eq!(slot_word::perms(weak), CapPerms::READ.union(CapPerms::MAP));
        assert_eq!(slot_word::perms_raw(weak), CapPerms::ALL);
        assert!(slot_word::weak(weak));
        let no_read = slot_word::encode(ty::PORT, CapPerms::WRITE, 3, 9) | slot_word::WEAK;
        assert_eq!(slot_word::perms(no_read), CapPerms::NONE, "the mask never adds a right");
        assert_eq!(slot_word::cleared(weak), 3 << 16, "a freed slot keeps its generation and no flag");
    }

    #[test]
    fn kind_from_raw() {
        assert_eq!(CapKind::from_raw(1), Some(CapKind::Endpoint));
        assert_eq!(CapKind::from_raw(2), Some(CapKind::MemObj));
        assert_eq!(CapKind::from_raw(8), Some(CapKind::Log));
        assert_eq!(CapKind::from_raw(9), Some(CapKind::Thread));
        assert_eq!(CapKind::from_raw(10), None);
        assert_eq!(CapKind::from_raw(11), Some(CapKind::Net));
        assert_eq!(CapKind::from_raw(15), None);
        assert_eq!(CapKind::from_raw(0x12), None, "the class bits are not part of a kind");
    }

    /// A type is a kind and a class in six bits, and round-trips through the
    /// raw value; a raw value naming no kind or reaching past the field is not
    /// a type.
    #[test]
    fn type_round_trips_and_refuses_what_names_nothing() {
        for k in [CapKind::Endpoint, CapKind::MemObj, CapKind::Queue, CapKind::Node, CapKind::Device] {
            for c in 0..CapType::CLASSES {
                let t = CapType::new(k, c);
                assert_eq!((t.kind(), t.class()), (k, c));
                assert_eq!(CapType::from_raw(t.raw()), Some(t));
                assert!(t.raw() < 64, "a type fits the handle's kind field");
            }
        }
        assert_eq!(CapType::from(CapKind::Port), ty::PORT);
        assert_eq!(CapType::from_raw(10), None, "kind 10 does not exist");
        assert_eq!(CapType::from_raw(64), None, "past the field");
        assert_eq!(CapType::from_raw(0xFF), None);
    }

    #[test]
    fn debug_format() {
        let h = CapHandle::pack_checked(ty::SHM, 1, 7).expect("handle fields fit");
        let s = alloc_string_dbg(&h);
        assert!(s.contains("kind=2"), "{s}");
        assert!(s.contains("gen=1"));
        assert!(s.contains("slot=7"));
    }

    // Tiny helper to get a String only in tests; uses std for simplicity.
    fn alloc_string_dbg<T: core::fmt::Debug>(t: &T) -> String {
        format!("{:?}", t)
    }
}

/// Error returned by `CapTable::get`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CapError {
    /// The handle's generation is stale (slot empty or reused).
    Stale,
    /// The handle's kind does not match the expected `T`.
    WrongKind,
    /// The slot does not have the required permission bits.
    MissingPerms,
    /// Degraded mode is armed and this is a write/actuation: the
    /// capability is valid but its use is contained until degraded mode clears.
    Contained,
    /// The RECEIVING table of a capability move has no free slot.
    ///
    /// It is its own variant rather than being folded
    /// into `Stale` because the two say opposite things about the sender: on
    /// `NoSpace` the sender still holds the capability and nothing moved, and a
    /// caller that cannot tell those apart cannot know whether to retry or to
    /// give up.
    NoSpace,
    /// The capability's warrant ended: it expired, or the sweep revoked it
    /// because the warrant it descends from was revoked. Answered where
    /// `Stale` would be (a dead handle) once the holder has a notice pending,
    /// and for a use past the deadline.
    Revoked,
    /// A window quota of the capability has no use left in this window: the
    /// next window refills it.
    Spent,
    /// The RECEIVING Domain has its share of what the capability names, or no
    /// page budget for it. As on `NoSpace` the sender still holds the capability;
    /// a free slot in the receiver's table would not help.
    OverQuota,
    /// The capability is as many links from its root as a chain may have, so
    /// nothing hangs under it. Freeing a slot would not help.
    TooDeep,
}

impl CapError {
    /// The reason code written into a `SAFETY_CAP_DENIED_TYPED` record.
    ///
    /// Frozen like every other number that reaches the black box: append,
    /// never renumber. `Contained` is numbered even though it is never
    /// recorded (see `logger.rs`'s `SAFETY_CAP_DENIED_TYPED` doc) — closing
    /// the space is what stops a later "it needs a code" from taking one that
    /// already means something else.
    ///
    /// The four that ARE recorded are four different events, and collapsing
    /// them would waste the one thing this path knows that the untyped one
    /// does not: `Stale` is a handle to an object that is gone or was reused —
    /// the forgery shape; `WrongKind` is a handle to a real object of another
    /// family — the confusion shape; `MissingPerms` is the right object with
    /// insufficient rights — the escalation shape; `Revoked` is a handle that
    /// was real and whose warrant ended (revoked with an ancestor, or past its
    /// deadline) — a holder using authority it was told it lost.
    pub const fn code(self) -> u32 {
        match self {
            CapError::Stale => 1,
            CapError::WrongKind => 2,
            CapError::MissingPerms => 3,
            CapError::Contained => 4,
            // Appended, never renumbered — the rule stated above. Numbered
            // although it is not recorded either: a full receiving table is
            // the receiver's resource limit, not an attempt on authority, and
            // recording it would put the sender in the denial ring for
            // something the sender did not do.
            CapError::NoSpace => 5,
            // Appended, never renumbered. A revoked or expired warrant is the
            // forgery shape's honest twin: the handle was real.
            CapError::Revoked => 6,
            CapError::Spent => 7,
            // Not recorded: the receiver's limit, as `NoSpace` is.
            CapError::OverQuota => 8,
            CapError::TooDeep => 9,
        }
    }

    /// Is this refusal a capability DENIAL, or the safety system working?
    ///
    /// `Contained` is the second: degraded mode refusing a write from a task
    /// that holds the capability. Recording it as a denial would bury every
    /// real one under a containment episode. See `SAFETY_CAP_DENIED_TYPED`.
    /// `Spent` has its own `caveat` record, and `OverQuota` and `TooDeep` are limits.
    pub const fn is_denial(self) -> bool {
        !matches!(self, CapError::Contained | CapError::Spent | CapError::OverQuota | CapError::TooDeep)
    }
}

// ──────────────────────────────────────────────────────────────────────────
// Cap<T>: the typed handle ring 3 holds
// ──────────────────────────────────────────────────────────────────────────

mod sealed {
    pub trait Sealed {}
}

/// What a typed handle is a handle to: one of the zero-sized [`targets`].
/// Sealed, so ring 3 and the kernel (`azos_caps::cap` re-exports the markers)
/// name the same set.
pub trait CapTarget: sealed::Sealed + 'static {
    /// The wire type the kernel checks on every use. A marker may be stricter
    /// than the wire (`Dir` and `File` are both [`ty::FILE`]), never looser.
    const TYPE: CapType;
}

/// The zero-sized markers a [`Cap`] (and the kernel's `azos_caps::cap::Cap`)
/// is parameterised by. A marker is inert on its own: it names a type, it
/// grants nothing.
pub mod targets {
    use super::{sealed::Sealed, ty, CapTarget, CapType};

    macro_rules! target {
        ($name:ident, $ty:ident, $doc:literal) => {
            #[doc = $doc]
            pub struct $name;
            impl Sealed for $name {}
            impl CapTarget for $name {
                const TYPE: CapType = ty::$ty;
            }
        };
    }

    target!(Shm, SHM, "A shared-memory region.");
    target!(Port, PORT, "An event port.");
    target!(Irq, IRQ, "A hardware interrupt line.");
    target!(Mmio, MMIO, "A hardware-bus device's register window.");
    target!(IoPorts, IOPORT, "A range of I/O ports.");
    target!(IoRing, IORING, "An io_ring.");
    target!(File, FILE, "An open file.");
    target!(Dir, FILE, "A directory tree, the base of a `NODE_OPENAT` (the wire type of a file).");
    target!(Socket, SOCKET, "A socket.");
    target!(Net, NET, "The network authority: the right to make the role objects its row names.");
    target!(NetListener, NET_LISTENER, "A bound TCP port that takes connections.");
    target!(NetStream, NET_STREAM, "One TCP connection.");
    target!(NetDatagram, NET_DATAGRAM, "A UDP port.");
    target!(Task, TASK, "The task view: the right to see every task.");
    target!(Domain, DOMAIN, "A child Domain: the authority to describe, stop, narrow and watch it.");
    target!(NicQueue, NIC_QUEUE, "One queue of a NIC the kernel drives, to run from ring 3 on a pair of rings.");
    target!(Endpoint, ENDPOINT, "A fast-IPC endpoint: the right to send a request to the service listening on it.");
    target!(Launch, LAUNCH, "The right to start one image with `SYS_SPAWN_EX`.");
    target!(Swap, SWAP, "The right to swap on and off the area of one `[swap.NAME]` row.");
    target!(Trace, TRACE, "The kernel tracer: map its rings, read and set its class mask.");
    target!(Console, CONSOLE, "The console: `WRITE` puts bytes on it, `READ` waits for input on it.");
    target!(Thread, THREAD, "A thread of the holder's process: the right to hand it a reply warrant.");
}

/// What the type of a handle says of its rights. The slot's rights are the kernel's, checked on every use whatever the type
/// says; the type keeps a program from writing a call its handle was never for.
pub mod rights {
    use super::{sealed::Sealed, CapPerms};

    /// One of the markers below.
    pub trait Rights: Sealed + 'static {
        /// The rights the type states; `None` for [`Full`], which states no limit.
        const STATED: Option<CapPerms>;
    }

    /// Rights that include `N`'s.
    pub trait Has<N: Rights>: Rights {}

    /// Whatever the slot carries: the type states no limit.
    pub struct Full;
    /// The type states both read and write rights.
    pub struct ReadWrite;
    /// The type states read rights.
    pub struct Read;
    /// The type states write rights.
    pub struct Write;

    macro_rules! rights {
        ($($name:ident = $stated:expr, has [$($n:ident)*];)*) => {
            $(
                impl Sealed for $name {}
                impl Rights for $name {
                    const STATED: Option<CapPerms> = $stated;
                }
                $( impl Has<$n> for $name {} )*
            )*
        };
    }

    rights! {
        Full = None, has [];
        ReadWrite = Some(CapPerms::RW), has [ReadWrite Read Write];
        Read = Some(CapPerms::READ), has [Read];
        Write = Some(CapPerms::WRITE), has [Write];
    }
    impl<N: Rights> Has<N> for Full {}
}
use rights::{Full, Has, Rights};

/// A capability handle held by ring 3: moved, never copied, and closed
/// (`SYS_CAP_CLOSE`) when dropped.
///
/// The word is the wire [`CapHandle`], so `Option<Cap<T>>` is one word with
/// [`CAP_NULL`] as its `None`. Rights are the slot's: an op that needs one the
/// slot lacks answers `CapPerms`. `R` may state fewer of them
/// ([`limit`](Self::limit)), and then a call that needs more does not build.
/// A handle the kernel
/// consumes (a spawn's move list, a destroy that revokes) leaves through
/// [`into_raw`](Self::into_raw).
#[must_use = "a dropped handle is closed; pass it on or keep it"]
#[repr(transparent)]
pub struct Cap<T: CapTarget, R: Rights = Full>(NonZeroUsize, PhantomData<fn() -> (T, R)>);

/// A `Copy` view of a [`Cap`] for the data path (a ring entry, a port bind, a
/// fast call): it borrows the handle, so what names it cannot outlive it.
#[repr(transparent)]
pub struct CapRef<'a, T: CapTarget, R: Rights = Full>(NonZeroUsize, PhantomData<&'a Cap<T, R>>);

impl<T: CapTarget> Cap<T> {
    /// The handle a word names, without checking its type tag: for the word
    /// a call that mints a `T` has just returned.
    ///
    /// # Safety
    ///
    /// `w` is not zero. A word of another type is not unsound (the kernel
    /// checks type and generation on every use and answers `CapKind` or
    /// `CapStale`), but the `Cap` then closes a slot it does not stand for.
    #[inline(always)]
    #[allow(unsafe_code, reason = "the word was minted by the kernel; the caller's contract is in Safety")]
    pub const unsafe fn from_raw_unchecked(w: HandleWord) -> Self {
        // SAFETY: the caller guarantees `w != 0`.
        Self(unsafe { NonZeroUsize::new_unchecked(w) }, PhantomData)
    }

    /// The handle a word names, if its type tag is `T`'s; `None` for another
    /// type or [`CAP_NULL`]. It takes over the word: the drop closes it.
    #[inline(always)]
    pub const fn from_raw(w: HandleWord) -> Option<Self> {
        match NonZeroUsize::new(w) {
            Some(n) if matches!(CapHandle::from_wire(w as u64), Some(h) if h.kind() == T::TYPE.raw()) => Some(Self(n, PhantomData)),
            _ => None,
        }
    }

}

impl<T: CapTarget, R: Rights> Cap<T, R> {
    /// The native register word.
    #[inline(always)]
    pub const fn raw(&self) -> HandleWord {
        self.0.get()
    }

    /// The same handle, its type stating no more than `N`. The slot keeps the rights it has.
    #[inline(always)]
    pub fn limit<N: Rights>(self) -> Cap<T, N>
    where
        R: Has<N>,
    {
        Cap(core::mem::ManuallyDrop::new(self).0, PhantomData)
    }

    /// Gives the word up without closing it.
    #[inline(always)]
    pub fn into_raw(self) -> HandleWord {
        core::mem::ManuallyDrop::new(self).0.get()
    }

    /// The `Copy` view of this handle.
    #[inline(always)]
    pub const fn as_ref(&self) -> CapRef<'_, T, R> {
        CapRef(self.0, PhantomData)
    }

    /// Keeps the handle open for the rest of the task: a view that never
    /// closes it (the task's root directory, looked up once and named by
    /// every open beneath it).
    #[inline(always)]
    pub fn leak(self) -> CapRef<'static, T, R> {
        CapRef(core::mem::ManuallyDrop::new(self).0, PhantomData)
    }
}

impl<T: CapTarget, R: Rights> CapRef<'_, T, R> {
    /// The native register word.
    #[inline(always)]
    pub const fn raw(self) -> HandleWord {
        self.0.get()
    }
}

impl<T: CapTarget> CapRef<'static, T> {
    /// A view of a word that no [`Cap`] holds (a handle a layer not yet typed
    /// keeps as a word), if its type tag is `T`'s; `None` for another type or
    /// [`CAP_NULL`]. Nothing closes it, and nothing ties it to the slot's
    /// life: the kernel's generation check on every use catches a word that
    /// went stale.
    #[inline(always)]
    pub const fn from_raw(w: HandleWord) -> Option<Self> {
        match NonZeroUsize::new(w) {
            Some(n) if matches!(CapHandle::from_wire(w as u64), Some(h) if h.kind() == T::TYPE.raw()) => Some(Self(n, PhantomData)),
            _ => None,
        }
    }

    /// [`from_raw`](Self::from_raw) without the type check: for a word
    /// checked once, on a path that pays per use.
    ///
    /// # Safety
    ///
    /// `w` is not zero.
    #[inline(always)]
    #[allow(unsafe_code, reason = "the word was minted by the kernel; the caller's contract is in Safety")]
    pub const unsafe fn from_raw_unchecked(w: HandleWord) -> Self {
        // SAFETY: the caller guarantees `w != 0`.
        Self(unsafe { NonZeroUsize::new_unchecked(w) }, PhantomData)
    }
}

impl<T: CapTarget, R: Rights> Clone for CapRef<'_, T, R> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: CapTarget, R: Rights> Copy for CapRef<'_, T, R> {}

impl<T: CapTarget, R: Rights> core::fmt::Debug for Cap<T, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        CapHandle(self.raw()).fmt(f)
    }
}

impl<T: CapTarget, R: Rights> core::fmt::Debug for CapRef<'_, T, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        CapHandle(self.raw()).fmt(f)
    }
}

// The close is a system call, which this crate does not make: `libsys`
// defines the symbol. A program that drops a handle without it fails to link
// rather than leaking the slot, and a direct call is the whole cost.
#[cfg(not(feature = "cap-is-copy-canary"))]
extern "Rust" {
    fn azos_cap_close(raw: HandleWord);
}

#[cfg(not(feature = "cap-is-copy-canary"))]
impl<T: CapTarget, R: Rights> Drop for Cap<T, R> {
    #[inline(always)]
    #[allow(unsafe_code, reason = "the kernel entry point takes any word and checks it")]
    fn drop(&mut self) {
        // SAFETY: the definition takes any word; the kernel checks it.
        unsafe { azos_cap_close(self.0.get()) }
    }
}

// Canary only: a handle that copies, so two holders close one slot.
#[cfg(feature = "cap-is-copy-canary")]
impl<T: CapTarget, R: Rights> Clone for Cap<T, R> {
    fn clone(&self) -> Self {
        *self
    }
}
#[cfg(feature = "cap-is-copy-canary")]
impl<T: CapTarget, R: Rights> Copy for Cap<T, R> {}

const _: () = assert!(core::mem::size_of::<Option<Cap<targets::File>>>() == core::mem::size_of::<HandleWord>());
const _: () = assert!(core::mem::size_of::<Option<CapRef<'static, targets::File>>>() == core::mem::size_of::<HandleWord>());

// `Cap<T>` is not `Copy`: with a `Copy` impl the call below is ambiguous
// between the two impls and the crate does not build.
#[cfg(not(feature = "cap-is-copy-canary"))]
const _: () = {
    trait AmbiguousIfCopy<A> {
        fn probe() {}
    }
    impl<X: ?Sized> AmbiguousIfCopy<()> for X {}
    struct IsCopy;
    impl<X: ?Sized + Copy> AmbiguousIfCopy<IsCopy> for X {}
    let _ = <Cap<targets::File> as AmbiguousIfCopy<_>>::probe;
};
