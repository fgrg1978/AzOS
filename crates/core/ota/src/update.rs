// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A signed manifest binds the kernel and its companion files to one slot. Staging writes the manifest last.
//! On the wire, the manifest comes first, followed by each part's bytes in table order.
//! The switch records the slot's `sec_epoch`. Confirming the boot can raise the `min_sec_epoch` rollback floor.
//! Stage and switch refuse the set when `max(clock, min_issued) >= expires`. Boot skips the expiry check.
//!
//! ```text
//!   0   4  magic "AZUM"            32 + n*52  sig_len  signature
//!   4   2  format = 1
//!   6   2  signature algorithm id
//!   8   4  sec_epoch               part (52 bytes):
//!  12   4  kernel fw_version         0  1  kind  1 kernel, 2 kernel signature,
//!  16   1  platform                             3 topology, 4 config, 5 image
//!  17   3  zero                      1  3  zero
//!  20   2  n parts                   4  4  size
//!  22   2  sig_len                   8 12  name, NUL padded
//!  24   4  issued                   20 32  SHA-256
//!  28   4  expires
//!  32  .. parts
//! ```

#![allow(clippy::indexing_slicing, reason = "SC-1..SC-10: indexing is behind a length check, or into a buffer the caller passed")]

use azos_crypto::sha256::{Digest, Sha256};
use azos_crypto::sig::{Rsig, RsigKind, SigAlg, TrustedKeys, RSIG_FILE_MAX};

use crate::pure::{
    ota_update_allowed_pure, BootMeta, Crc32State, StagedSet, SwitchRefusal, SLOT_A, SLOT_B,
};

/// "AZUM": AzOS update manifest.
pub const MAGIC: [u8; 4] = *b"AZUM";
/// The format version this build reads.
pub const FORMAT: u16 = 1;
/// Bytes of the manifest head.
pub const HEAD_LEN: usize = 32;
/// Bytes of one part entry.
pub const ENTRY_LEN: usize = 52;
/// Bytes of the signature: the configured algorithm's.
pub const SIG_LEN: usize = azos_crypto::sig::SIG_LEN;
/// Parts one manifest holds at most.
pub const MAX_PARTS: usize = 64;
/// Bytes of a part name (8.3, NUL padded).
pub const NAME_LEN: usize = 12;
/// The longest manifest.
pub const MANIFEST_MAX: usize = HEAD_LEN + MAX_PARTS * ENTRY_LEN + SIG_LEN;
/// Staging completion marker. The switch verifies the files against this signed manifest.
pub const MARKER: &[u8] = b"UPDATE.MAN";
/// The stager's word that it is about to replace the set of a directory: no part has this name, so a directory with it holds no set.
pub const STAGING: &[u8] = b"STAGE.NOW";
/// Kernel image the set must carry.
pub const KERNEL_NAME: &[u8] = b"KERN.BIN";
/// The kernel signature part.
pub const KERNEL_SIG_NAME: &[u8] = b"KERN.SIG";
/// The signed topology: the three files `azos_topology::signed` reads.
pub const TOPOLOGY_NAMES: [&[u8]; 3] = [b"CAPS.TOM", b"CAPS.SIG", b"SCHED.TOM"];
/// Configuration the set must carry.
pub const CONFIG_NAME: &[u8] = b"CONFIG.INI";
/// The EFI application a set may carry.
pub const LOADER_NAME: &[u8] = b"BOOTX64.EFI";
/// The configuration's signature.
pub const CONFIG_SIG_NAME: &[u8] = b"CONFIG.SIG";
/// Bytes a path of this module needs.
pub const PATH_MAX: usize = 32;

/// Domain separation from a kernel manifest, a package, or a topology.
const DOMAIN: &[u8] = b"AZOS-SYSUPDATE-V1\0";

/// What a part is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    /// The kernel image, `KERN.BIN`.
    Kernel = 1,
    /// Its signature file, `KERN.SIG`, for the secure-boot gate.
    KernelSig = 2,
    /// `CAPS.TOM`, `CAPS.SIG`, `SCHED.TOM`.
    Topology = 3,
    /// `CONFIG.INI`, `CONFIG.SIG`.
    Config = 4,
    /// A userspace program, `NAME.ELF`.
    Image = 5,
    /// The EFI application that carries the kernel, `BOOTX64.EFI`, for a machine that starts from it ([`crate::repair`]).
    Loader = 6,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Kind::Kernel,
            2 => Kind::KernelSig,
            3 => Kind::Topology,
            4 => Kind::Config,
            5 => Kind::Image,
            6 => Kind::Loader,
            _ => return None,
        })
    }
}

/// One file of the set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Part {
    /// What it is.
    pub kind: Kind,
    /// Its length.
    pub size: u32,
    /// Its name, NUL padded.
    pub name: [u8; NAME_LEN],
    /// Its SHA-256.
    pub sha256: Digest,
}

impl Part {
    /// The entry `e` (exactly [`ENTRY_LEN`] bytes, kind already checked).
    fn decode(e: &[u8], kind: Kind) -> Part {
        let mut name = [0u8; NAME_LEN];
        name.copy_from_slice(&e[8..20]);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&e[20..52]);
        Part { kind, size: u32_at(e, 4), name, sha256 }
    }

    /// The name, without the padding.
    pub fn name(&self) -> &[u8] {
        let n = self.name.iter().position(|&b| b == 0).unwrap_or(NAME_LEN);
        &self.name[..n]
    }
}

/// A verified manifest. Parts stay in the source bytes and are decoded on demand.
#[derive(Clone, Copy, Debug)]
pub struct Manifest<'a> {
    /// The anti-rollback epoch.
    pub sec_epoch: u32,
    /// The kernel's firmware version (also bound by `KERN.SIG`).
    pub fw_version: u32,
    /// The platform the set is for (`pure::OTA_PLATFORM_*`).
    pub platform: u8,
    /// UTC seconds the signer issued the set at.
    pub issued: u32,
    /// UTC seconds from which the set is no longer installed.
    pub expires: u32,
    n: usize,
    /// The part table, [`ENTRY_LEN`] bytes per part.
    table: &'a [u8],
}

/// Scratch for the signed message: the domain tag and the manifest body.
pub const MSG_MAX: usize = DOMAIN.len() + MANIFEST_MAX;

/// Caller-owned scratch, so a small stack can keep it in a static. Zero-filled for `.bss`.
pub struct Work {
    msg: [u8; MSG_MAX],
    mb: [u8; MANIFEST_MAX + 1],
    id: u64,
}

impl Work {
    /// Empty buffers.
    pub const fn new() -> Self {
        Work { msg: [0; MSG_MAX], mb: [0; MANIFEST_MAX + 1], id: 0 }
    }

    /// Id of the last successfully parsed manifest. Staging resets this to zero on entry.
    pub fn last_id(&self) -> u64 {
        self.id
    }
}

impl Default for Work {
    fn default() -> Self {
        Self::new()
    }
}

/// Why an update was refused. The first check that failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Shorter than its own table says, or than the smallest manifest.
    Truncated,
    /// Not a manifest, or a format this build does not read.
    Format,
    /// The signature does not verify under the trusted key.
    Signature,
    /// A reserved field is not zero.
    Reserved,
    /// Part `i` has a kind, a name or a size that is not valid.
    Part(u16),
    /// The parts do not make a bootable set (the detail says which rule).
    Shape(Shape),
    /// The set is for another platform.
    Platform,
    /// An earlier switch is still on trial.
    TrialPending,
    /// `sec_epoch` is below the floor.
    EpochFloor,
    /// The kernel version is below the firmware floor.
    FwFloor,
    /// The slot to switch to is not the inactive one, or it is the one running.
    NotInactive,
    /// The bundle is not as long as the manifest says.
    Length,
    /// The kernel is larger than the device accepts.
    TooLarge,
    /// The volume or the bundle failed (the detail says where).
    Io(Io),
    /// Part `i` is not the signed one.
    PartHash(u16),
    /// The set directory holds no valid marker: nothing is staged.
    NotStaged,
    /// The set directory holds a file the manifest does not name.
    Extra,
    /// `KERN.SIG` does not describe the kernel the manifest names.
    KernelSig,
    /// The loader did not establish the recorded slot.
    LoaderSlot,
    /// The trusted time has reached the set's `expires`: a replayed or frozen update.
    Expired,
    /// The Domain's `ota` row holds the requester ([`Store::may_apply`]).
    Envelope,
}

/// Which access failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Io {
    /// Reading the bundle.
    Bundle,
    /// Making or clearing the set directory.
    Dir,
    /// Writing a part or the marker.
    Write,
    /// Reading a staged file back.
    Read,
}

/// The rule a set that is not bootable breaks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    /// Not exactly one kernel and one kernel signature.
    Kernel,
    /// A topology file is missing or not one of the three.
    Topology,
    /// `CONFIG.INI` is missing or a config part has another name.
    Config,
    /// An image is not named `*.ELF`.
    Image,
    /// The EFI application has another name.
    Loader,
}

impl Refusal {
    /// One number for a decision record: bits 24.. the step, bits 0..24 the detail.
    pub const fn code(&self) -> u64 {
        let (step, low) = match *self {
            Refusal::Truncated => (48u64, 0u64),
            Refusal::Format => (49, 0),
            Refusal::Signature => (50, 0),
            Refusal::Reserved => (51, 0),
            Refusal::Part(i) => (52, i as u64),
            Refusal::Shape(s) => (53, s as u64),
            Refusal::Platform => (54, 0),
            Refusal::TrialPending => (55, 0),
            Refusal::EpochFloor => (56, 0),
            Refusal::FwFloor => (57, 0),
            Refusal::NotInactive => (58, 0),
            Refusal::Length => (59, 0),
            Refusal::TooLarge => (60, 0),
            Refusal::Io(w) => (61, w as u64),
            Refusal::PartHash(i) => (62, i as u64),
            Refusal::NotStaged => (63, 0),
            Refusal::Extra => (64, 0),
            Refusal::KernelSig => (65, 0),
            Refusal::Envelope => (66, 0),
            Refusal::Expired => (67, 0),
            Refusal::LoaderSlot => (68, 0),
        };
        step << 24 | low
    }
}

/// First [`Refusal::code`] step. Lower steps belong to the package installer.
pub const STEP_FIRST: u64 = 48;
/// How many refusal steps there are, from [`STEP_FIRST`].
pub const STEPS: u64 = 21;

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Upper case only, so the name a FAT volume stores is the name the manifest signed.
fn valid_name(n: &[u8]) -> bool {
    let ok = |c: &u8| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_';
    let (base, ext) = match n.iter().position(|&c| c == b'.') {
        Some(d) => (&n[..d], Some(&n[d + 1..])),
        None => (n, None),
    };
    (1..=8).contains(&base.len())
        && base.iter().all(ok)
        && ext.map_or(true, |e| (1..=3).contains(&e.len()) && e.iter().all(ok))
}

impl<'a> Manifest<'a> {
    /// Manifest length from the head, or `None`. Reads only enough to find the signature.
    pub fn wire_len(head: &[u8]) -> Option<usize> {
        if head.len() < HEAD_LEN || head[..4] != MAGIC || u16_at(head, 4) != FORMAT {
            return None;
        }
        let alg = SigAlg::accepted(u16_at(head, 6))?;
        let n = u16_at(head, 20) as usize;
        (n <= MAX_PARTS && u16_at(head, 22) as usize == alg.sig_len())
            .then_some(HEAD_LEN + n * ENTRY_LEN + alg.sig_len())
    }

    /// Verify one manifest under `key`. The signature is checked before any field but the head.
    pub fn parse(bytes: &'a [u8], key: &impl TrustedKeys, msg: &mut [u8; MSG_MAX]) -> Result<Self, Refusal> {
        if bytes.len() < HEAD_LEN + SIG_LEN {
            return Err(Refusal::Truncated);
        }
        if bytes[..4] != MAGIC || u16_at(bytes, 4) != FORMAT {
            return Err(Refusal::Format);
        }
        // Head fields are read only to find the signature, and only the device's algorithm is accepted.
        let Some(alg) = SigAlg::accepted(u16_at(bytes, 6)) else {
            return Err(Refusal::Format);
        };
        let n = u16_at(bytes, 20) as usize;
        if n > MAX_PARTS || u16_at(bytes, 22) as usize != alg.sig_len() {
            return Err(Refusal::Format);
        }
        let body = HEAD_LEN + n * ENTRY_LEN;
        if bytes.len() != body + alg.sig_len() {
            return Err(Refusal::Truncated);
        }

        msg[..DOMAIN.len()].copy_from_slice(DOMAIN);
        msg[DOMAIN.len()..DOMAIN.len() + body].copy_from_slice(&bytes[..body]);
        if !cfg!(feature = "update-canary-sig") && !key.verify_any(alg, &msg[..DOMAIN.len() + body], &bytes[body..]) {
            return Err(Refusal::Signature);
        }

        if bytes[17..20] != [0, 0, 0] {
            return Err(Refusal::Reserved);
        }
        // Epoch 0 means BOOTMETA has no signed set, so the boot uses the volume's root files.
        if u32_at(bytes, 8) == 0 {
            return Err(Refusal::EpochFloor);
        }
        if u32_at(bytes, 24) >= u32_at(bytes, 28) {
            return Err(Refusal::Format);
        }
        let m = Manifest {
            sec_epoch: u32_at(bytes, 8),
            fw_version: u32_at(bytes, 12),
            platform: bytes[16],
            issued: u32_at(bytes, 24),
            expires: u32_at(bytes, 28),
            n,
            table: &bytes[HEAD_LEN..body],
        };
        for i in 0..n {
            let e = &m.table[i * ENTRY_LEN..(i + 1) * ENTRY_LEN];
            let bad = Refusal::Part(i as u16);
            let kind = Kind::from_u8(e[0]).ok_or(bad)?;
            if e[1..4] != [0, 0, 0] {
                return Err(Refusal::Reserved);
            }
            let part = Part::decode(e, kind);
            // The padding must be NULs only, so one name has one encoding.
            let len = part.name().len();
            if part.size == 0 || !valid_name(part.name()) || part.name[len..].iter().any(|&b| b != 0) {
                return Err(bad);
            }
            if part.name() == MARKER || m.parts().take(i).any(|p| p.name() == part.name()) {
                return Err(bad);
            }
        }
        m.check_shape()?;
        Ok(m)
    }

    /// The parts, in table (and bundle) order.
    pub fn parts(&self) -> impl Iterator<Item = Part> + '_ {
        self.table.chunks_exact(ENTRY_LEN).map(|e| {
            // `parse` checked every kind; the fallback is never taken.
            Part::decode(e, Kind::from_u8(e[0]).unwrap_or(Kind::Image))
        })
    }

    /// The kernel part ([`Manifest::parse`] guarantees there is exactly one).
    pub fn kernel(&self) -> Part {
        self.parts().find(|p| p.kind == Kind::Kernel).unwrap_or(Part::decode(&[0; ENTRY_LEN], Kind::Kernel))
    }

    /// The EFI application, when the set has one.
    pub fn loader(&self) -> Option<Part> {
        self.parts().find(|p| p.kind == Kind::Loader)
    }

    /// The parts' bytes together: what follows the manifest in the bundle.
    pub fn parts_len(&self) -> u64 {
        self.parts().map(|p| u64::from(p.size)).sum()
    }

    /// First eight signature bytes of a complete manifest, used as a short id in decision records.
    pub fn id(bytes: &[u8]) -> u64 {
        let s = &bytes[bytes.len().saturating_sub(SIG_LEN)..];
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }

    fn check_shape(&self) -> Result<(), Refusal> {
        let count = |k: Kind| self.parts().filter(|p| p.kind == k).count();
        let has = |name: &[u8]| self.parts().any(|p| p.name() == name);
        if count(Kind::Kernel) != 1 || count(Kind::KernelSig) != 1 || !has(KERNEL_NAME) || !has(KERNEL_SIG_NAME) {
            return Err(Refusal::Shape(Shape::Kernel));
        }
        for p in self.parts() {
            let ok = match p.kind {
                Kind::Kernel => p.name() == KERNEL_NAME,
                Kind::KernelSig => p.name() == KERNEL_SIG_NAME,
                Kind::Topology => TOPOLOGY_NAMES.contains(&p.name()),
                Kind::Config => p.name() == CONFIG_NAME || p.name() == CONFIG_SIG_NAME,
                Kind::Image => p.name().ends_with(b".ELF"),
                Kind::Loader => p.name() == LOADER_NAME,
            };
            if !ok {
                return Err(Refusal::Shape(match p.kind {
                    Kind::Kernel | Kind::KernelSig => Shape::Kernel,
                    Kind::Topology => Shape::Topology,
                    Kind::Config => Shape::Config,
                    Kind::Image => Shape::Image,
                    Kind::Loader => Shape::Loader,
                }));
            }
        }
        if !TOPOLOGY_NAMES.iter().all(|n| has(n)) {
            return Err(Refusal::Shape(Shape::Topology));
        }
        if !has(CONFIG_NAME) {
            return Err(Refusal::Shape(Shape::Config));
        }
        Ok(())
    }
}

/// What the device knows when an update arrives.
#[derive(Clone, Copy, Debug)]
pub struct Device {
    /// `pure::OTA_PLATFORM_*`, or `None` when the caller cannot tell the board.
    pub platform: Option<u8>,
    /// The boot record: the slots, the trial state and the floors.
    pub meta: BootMeta,
    /// The largest kernel the slot accepts.
    pub max_kernel_size: u32,
    /// UTC seconds, 0 if unset. Judged time is the later of this and `meta.min_issued`.
    pub clock: u32,
}

/// The inactive slot, when the manifest may be installed now.
pub fn admit(m: &Manifest<'_>, dev: &Device) -> Result<u8, Refusal> {
    admit_numbers(dev, m.platform, m.kernel().size, m.fw_version, m.sec_epoch, m.expires)
}

/// [`admit`] from manifest numbers, for a caller that holds [`Verified`] only.
fn admit_numbers(dev: &Device, platform: u8, kernel_size: u32, fw_version: u32, sec_epoch: u32, expires: u32) -> Result<u8, Refusal> {
    if dev.platform.is_some_and(|p| p != platform) {
        return Err(Refusal::Platform);
    }
    if !cfg!(feature = "update-canary-expiry-skip") && dev.clock.max(dev.meta.min_issued) >= expires {
        return Err(Refusal::Expired);
    }
    if kernel_size > dev.max_kernel_size {
        return Err(Refusal::TooLarge);
    }
    ota_update_allowed_pure(&dev.meta, fw_version, sec_epoch).map_err(refusal_of)
}

/// A switch refusal as an update refusal.
pub fn refusal_of(r: SwitchRefusal) -> Refusal {
    match r {
        SwitchRefusal::NotInactive => Refusal::NotInactive,
        SwitchRefusal::TrialPending => Refusal::TrialPending,
        SwitchRefusal::BelowEpochFloor { .. } => Refusal::EpochFloor,
        SwitchRefusal::BelowFwFloor { .. } => Refusal::FwFloor,
    }
}

/// The slot a set may be staged into, by the rule of every other writer of a slot ([`crate::pure::ota_free_slot_pure`]).
pub fn free_slot(active: u8, running: Option<u8>) -> Result<u8, Refusal> {
    if running.is_none() {
        return Err(Refusal::LoaderSlot);
    }
    crate::pure::ota_free_slot_pure(active, running).ok_or(Refusal::NotInactive)
}

/// Why an access failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IoErr {
    /// No such file.
    Missing,
    /// Anything else.
    Io,
}

/// Directory entry name buffer. Matches `READDIR_NAME_BYTES` without depending on `azos_abi`.
pub const NAME_BUF: usize = 256;

/// A step the Domain's `ota` row may hold back. Numbers match `azos_common::envelope::OtaOp`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Apply {
    /// The set is written into the inactive slot ([`stage`]).
    Stage = 1,
    /// The staged set is promoted for the boot ([`switch`]).
    Switch = 2,
}

/// An open file of a [`Store`]. Wide enough for a capability handle (`azos_abi::cap::HandleWord`, which this module does not
/// depend on): a store of the installer names its files by one, and its high bits carry the generation and the check.
pub type FileHandle = usize;

/// File-system streams, so a kernel of megabytes is never resident.
pub trait Store {
    /// Stage checks this after admitting the manifest, switch after verifying and admitting the set.
    /// A denial returns [`Refusal::Envelope`] before either operation writes.
    fn may_apply(&mut self, _step: Apply, _slot: u8) -> bool {
        true
    }
    /// May this set be judged by the floors the volume holds? Switch asks last, before it writes, about a set it verified.
    fn floor_admits(&mut self, _set: &Verified) -> bool {
        true
    }
    /// Is `slot` still the one a set may be staged into ([`free_slot`]), asked of the kernel now? Only a store that stages can say.
    fn slot_is_free(&mut self, _slot: u8) -> bool {
        false
    }
    /// Open `path` for reading.
    fn open_read(&mut self, path: &[u8]) -> Result<FileHandle, IoErr>;
    /// Read into `buf`; 0 at the end.
    fn read(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<usize, IoErr>;
    /// Create `path`, or empty it, and open it for writing.
    fn open_write(&mut self, path: &[u8]) -> Result<FileHandle, IoErr>;
    /// Append `data`.
    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<(), IoErr>;
    /// Close the file. On a write-back volume a successful write can still fail at close.
    fn close(&mut self, h: FileHandle) -> Result<(), IoErr>;
    /// Delete the file at `path`.
    fn remove(&mut self, path: &[u8]) -> Result<(), IoErr>;
    /// The directory `path`, made if it is not there.
    fn ensure_dir(&mut self, path: &[u8]) -> Result<(), IoErr>;
    /// The `index`-th name in `dir`, and its length. `None` past the last, never for a listing that failed.
    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, IoErr>;
}

/// The bundle, read in place. The stager copies each chunk before trusting it.
pub trait Source {
    /// Its length.
    fn len(&self) -> u64;
    /// Bytes at `off` into `buf`; fewer only at the end.
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr>;
}

/// Set directory for a slot. Recovery has none: it is factory-flashed and never written.
/// Boot resolves images, topology, and config through this directory.
pub const fn set_dir(slot: u8) -> Option<&'static [u8]> {
    match slot {
        SLOT_A => Some(b"/fat/PKG/SYS_A"),
        SLOT_B => Some(b"/fat/PKG/SYS_B"),
        _ => None,
    }
}

pub(crate) struct Path {
    b: [u8; PATH_MAX],
    n: usize,
}

impl Path {
    pub(crate) fn join(dir: &[u8], name: &[u8]) -> Path {
        let mut b = [0u8; PATH_MAX];
        b[..dir.len()].copy_from_slice(dir);
        b[dir.len()] = b'/';
        b[dir.len() + 1..dir.len() + 1 + name.len()].copy_from_slice(name);
        Path { b, n: dir.len() + 1 + name.len() }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

fn read_full<R: Source>(src: &mut R, off: u64, buf: &mut [u8]) -> Result<(), IoErr> {
    let mut done = 0;
    while done < buf.len() {
        match src.read(off + done as u64, &mut buf[done..])? {
            0 => return Err(IoErr::Io),
            n => done += n,
        }
    }
    Ok(())
}

/// Digest, length, and CRC-32 of `path`. The CRC is 0 unless `crc`.
pub(crate) fn digest_file<S: Store>(store: &mut S, path: &[u8], crc: bool, buf: &mut [u8]) -> Result<(Digest, u64, u32), IoErr> {
    let h = store.open_read(path)?;
    let mut sha = Sha256::new();
    let mut c = Crc32State::new();
    let mut total = 0u64;
    let r = loop {
        match store.read(h, buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                sha.update(&buf[..n]);
                if crc {
                    c.update(&buf[..n]);
                }
                total += n as u64;
            }
            Err(e) => break Err(e),
        }
    };
    let _ = store.close(h);
    r?;
    Ok((sha.finalize(), total, if crc { c.finalize() } else { 0 }))
}

/// Copy `from` to `to`. Nothing boots the destination yet, so a torn copy is not started.
pub(crate) fn promote<S: Store>(store: &mut S, from: &[u8], to: &[u8], buf: &mut [u8]) -> Result<(), IoErr> {
    let src = store.open_read(from)?;
    let dst = match store.open_write(to) {
        Ok(h) => h,
        Err(e) => {
            let _ = store.close(src);
            return Err(e);
        }
    };
    let r = loop {
        match store.read(src, buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Err(e) = store.write(dst, &buf[..n]) {
                    break Err(e);
                }
            }
            Err(e) => break Err(e),
        }
    };
    let _ = store.close(src);
    let closed = store.close(dst);
    r.and(closed)
}

/// A fully staged, verified set.
#[derive(Clone, Copy, Debug)]
pub struct Verified {
    /// The slot whose directory holds it.
    pub slot: u8,
    /// The manifest's epoch.
    pub sec_epoch: u32,
    /// The kernel's firmware version.
    pub fw_version: u32,
    /// The platform the set is for.
    pub platform: u8,
    /// When the signer issued the set (UTC seconds).
    pub issued: u32,
    /// When the set stops being installable (UTC seconds).
    pub expires: u32,
    /// The kernel part.
    pub kernel: Part,
    /// How many parts the set has.
    pub parts: u16,
    /// CRC-32 of the kernel as staged.
    pub kernel_crc: u32,
    /// The id of the manifest ([`Manifest::id`]).
    pub id: u64,
}

impl Verified {
    /// Numbers recorded for the slot.
    pub fn set(&self) -> StagedSet {
        StagedSet {
            fw_version: self.fw_version,
            sec_epoch: self.sec_epoch,
            issued: self.issued,
            kernel_size: self.kernel.size,
            kernel_crc: self.kernel_crc,
        }
    }
}

fn io(w: Io) -> impl Fn(IoErr) -> Refusal {
    move |_| Refusal::Io(w)
}

/// [`Store::entry`]. Canary `update-canary-listing`: a listing that fails has ended.
fn entry<S: Store>(store: &mut S, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, IoErr> {
    match store.entry(dir, index, name) {
        Err(_) if cfg!(feature = "update-canary-listing") => Ok(None),
        r => r,
    }
}

/// Remove every entry. Anything that will not unlink is an error: the directory holds only the set.
fn clear_dir<S: Store>(store: &mut S, dir: &[u8]) -> Result<(), IoErr> {
    let mut name = [0u8; NAME_BUF];
    // Bounded: a store that keeps listing what it removed must not hang us.
    for _ in 0..4 * MAX_PARTS {
        let Some(len) = entry(store, dir, 0, &mut name)? else { return Ok(()) };
        if len == 0 || len > NAME_LEN {
            return Err(IoErr::Io);
        }
        store.remove(Path::join(dir, &name[..len]).bytes())?;
    }
    Err(IoErr::Io)
}

/// Copy the manifest once: the client can change its mapping under us. Its length.
fn copy_manifest<R: Source>(src: &mut R, mb: &mut [u8; MANIFEST_MAX + 1]) -> Result<usize, Refusal> {
    let avail = src.len().min(MANIFEST_MAX as u64) as usize;
    read_full(src, 0, &mut mb[..avail]).map_err(io(Io::Bundle))?;
    let mlen = Manifest::wire_len(&mb[..avail]).ok_or(Refusal::Format)?;
    if avail < mlen { Err(Refusal::Truncated) } else { Ok(mlen) }
}

/// The kernel of `src` and its EFI application, once a trusted key signed them. Nothing is written.
pub fn carried<R: Source>(src: &mut R, key: &impl TrustedKeys, w: &mut Work) -> Result<(Part, Option<Part>), Refusal> {
    let mlen = copy_manifest(src, &mut w.mb)?;
    let m = Manifest::parse(&w.mb[..mlen], key, &mut w.msg)?;
    Ok((m.kernel(), m.loader()))
}

/// Stage `src` into the inactive slot. Refusal before the first write preserves any previously staged set.
/// Remove the old marker before replacing parts. If the marker write or set verification fails, attempt to remove the marker.
pub fn stage<S: Store, R: Source>(
    store: &mut S,
    src: &mut R,
    dev: &Device,
    key: &impl TrustedKeys,
    w: &mut Work,
    buf: &mut [u8],
) -> Result<Verified, Refusal> {
    w.id = 0;
    let mlen = copy_manifest(src, &mut w.mb)?;
    let Work { msg, mb, id } = w;
    let m = Manifest::parse(&mb[..mlen], key, msg)?;
    *id = Manifest::id(&mb[..mlen]);
    let slot = admit(&m, dev)?;
    if src.len() != mlen as u64 + m.parts_len() {
        return Err(Refusal::Length);
    }
    let dir = set_dir(slot).ok_or(Refusal::NotInactive)?;
    // The Domain's `ota` row, before the slot is written to.
    if !gate_open(store, Apply::Stage, slot) {
        return Err(Refusal::Envelope);
    }

    // Said first, then the slot asked again. A switch looks for this word before it writes the record ([`still_staged`]), and
    // the slot is told only after that record: one of the two always sees the other, and the set it chose stays whole.
    store.ensure_dir(dir).map_err(io(Io::Dir))?;
    let staging = Path::join(dir, STAGING);
    let said = match store.open_write(staging.bytes()) {
        Ok(h) => store.close(h),
        Err(e) => Err(e),
    };
    if said.is_err() || !store.slot_is_free(slot) {
        let _ = store.remove(staging.bytes());
        return Err(if said.is_err() { Refusal::Io(Io::Write) } else { Refusal::NotInactive });
    }

    // Marker before the rest, that word among it. Until it is written again, the slot holds no set.
    let cleared = match store.remove(Path::join(dir, MARKER).bytes()) {
        Ok(()) | Err(IoErr::Missing) => clear_dir(store, dir),
        Err(e) => Err(e),
    };
    if cleared.is_err() {
        let _ = store.remove(staging.bytes());
        return Err(Refusal::Io(Io::Dir));
    }

    let mut off = mlen as u64;
    for (i, p) in m.parts().enumerate() {
        copy_part(store, src, off, &p, dir, buf, i as u16)?;
        off += u64::from(p.size);
    }

    // Marker last, then the same read-back the switch will do.
    let marker = Path::join(dir, MARKER);
    let h = store.open_write(marker.bytes()).map_err(io(Io::Write))?;
    let wrote = store.write(h, &mb[..mlen]);
    let closed = store.close(h);
    if wrote.and(closed).is_err() {
        let _ = unstage(store, slot);
        return Err(Refusal::Io(Io::Write));
    }
    match verify_set(store, slot, key, w, buf) {
        Ok(v) => Ok(v),
        Err(e) => {
            let _ = unstage(store, slot);
            Err(e)
        }
    }
}

/// [`Store::may_apply`]. The canary `update-canary-apply-gate` (host suites only) goes ahead whatever the store says.
#[inline]
fn gate_open<S: Store>(store: &mut S, step: Apply, slot: u8) -> bool {
    cfg!(feature = "update-canary-apply-gate") || store.may_apply(step, slot)
}

/// Delete the marker. The files stay until the next stage; without the marker they are not a set.
pub fn unstage<S: Store>(store: &mut S, slot: u8) -> Result<(), IoErr> {
    let dir = set_dir(slot).ok_or(IoErr::Io)?;
    match store.remove(Path::join(dir, MARKER).bytes()) {
        Ok(()) | Err(IoErr::Missing) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Does the directory still hold the set `v` that [`switch`] verified? For the caller that owns the boot record, before it
/// writes it. The stager's word is looked for before the marker: it removes the marker first and its word after it.
pub fn still_staged<S: Store>(store: &mut S, v: &Verified, w: &mut Work) -> Result<(), Refusal> {
    let dir = set_dir(v.slot).ok_or(Refusal::NotInactive)?;
    match store.open_read(Path::join(dir, STAGING).bytes()) {
        Ok(h) => {
            let _ = store.close(h);
            return Err(Refusal::NotStaged);
        }
        Err(IoErr::Missing) => {}
        Err(IoErr::Io) => return Err(Refusal::Io(Io::Read)),
    }
    let n = read_marker(store, dir, &mut w.mb)?;
    if Manifest::id(&w.mb[..n]) == v.id { Ok(()) } else { Err(Refusal::NotStaged) }
}

fn copy_part<S: Store, R: Source>(
    store: &mut S,
    src: &mut R,
    at: u64,
    p: &Part,
    dir: &[u8],
    buf: &mut [u8],
    index: u16,
) -> Result<(), Refusal> {
    let path = Path::join(dir, p.name());
    let h = store.open_write(path.bytes()).map_err(io(Io::Write))?;
    let mut sha = Sha256::new();
    let mut done = 0u64;
    let r = loop {
        if done == u64::from(p.size) {
            break Ok(());
        }
        let n = buf.len().min((u64::from(p.size) - done) as usize);
        if let Err(e) = read_full(src, at + done, &mut buf[..n]) {
            break Err((e, Io::Bundle));
        }
        sha.update(&buf[..n]);
        if let Err(e) = store.write(h, &buf[..n]) {
            break Err((e, Io::Write));
        }
        done += n as u64;
    };
    let closed = store.close(h);
    if let Err((_, w)) = r {
        return Err(Refusal::Io(w));
    }
    closed.map_err(io(Io::Write))?;
    if !cfg!(feature = "update-canary-hash") && sha.finalize() != p.sha256 {
        return Err(Refusal::PartHash(index));
    }
    Ok(())
}

/// Read a marker of exactly the length declared by a supported head. A missing or incomplete marker yields [`Refusal::NotStaged`].
fn read_marker<S: Store>(store: &mut S, dir: &[u8], mb: &mut [u8; MANIFEST_MAX + 1]) -> Result<usize, Refusal> {
    let marker = Path::join(dir, MARKER);
    let h = match store.open_read(marker.bytes()) {
        Ok(h) => h,
        Err(IoErr::Missing) => return Err(Refusal::NotStaged),
        Err(_) => return Err(Refusal::Io(Io::Read)),
    };
    let mut n = 0;
    let r = loop {
        match store.read(h, &mut mb[n..]) {
            Ok(0) => break Ok(()),
            Ok(k) => n += k,
            Err(e) => break Err(e),
        }
        if n == mb.len() {
            break Ok(());
        }
    };
    let _ = store.close(h);
    r.map_err(io(Io::Read))?;
    let want = Manifest::wire_len(&mb[..n]).ok_or(Refusal::NotStaged)?;
    if n != want {
        return Err(Refusal::NotStaged);
    }
    Ok(n)
}

/// Re-verify the staged set. The volume is writable by others, so the stager's verdict is not enough.
pub fn verify_set<S: Store>(
    store: &mut S,
    slot: u8,
    key: &impl TrustedKeys,
    w: &mut Work,
    buf: &mut [u8],
) -> Result<Verified, Refusal> {
    let dir = set_dir(slot).ok_or(Refusal::NotInactive)?;
    let Work { msg, mb, id: last } = w;

    let n = read_marker(store, dir, mb)?;
    let id = Manifest::id(&mb[..n]);
    let m = Manifest::parse(&mb[..n], key, msg)?;
    *last = id;

    let mut kernel_crc = 0;
    for (i, p) in m.parts().enumerate() {
        let path = Path::join(dir, p.name());
        let is_kernel = p.kind == Kind::Kernel;
        let (digest, len, crc) = digest_file(store, path.bytes(), is_kernel, buf).map_err(|e| match e {
            IoErr::Missing => Refusal::PartHash(i as u16),
            IoErr::Io => Refusal::Io(Io::Read),
        })?;
        if !cfg!(feature = "update-canary-hash") && (len != u64::from(p.size) || digest != p.sha256) {
            return Err(Refusal::PartHash(i as u16));
        }
        if is_kernel {
            kernel_crc = crc;
        }
    }

    // The signature file describes the kernel the manifest signed.
    let sp = Path::join(dir, KERNEL_SIG_NAME);
    let h = store.open_read(sp.bytes()).map_err(io(Io::Read))?;
    let mut sb = [0u8; RSIG_FILE_MAX];
    let mut got = 0;
    let read = loop {
        if got == sb.len() {
            break Ok(());
        }
        match store.read(h, &mut sb[got..]) {
            Ok(0) => break Ok(()),
            Ok(k) => got += k,
            Err(e) => break Err(e),
        }
    };
    let _ = store.close(h);
    let sig = if read.is_ok() { Rsig::parse(&sb[..got]) } else { None };
    // Check the signature here: at boot, an enforced build would halt on the slot just switched to.
    match sig {
        Some(s)
            if s.fw_version == m.fw_version
                && s.payload_size == m.kernel().size
                && (cfg!(feature = "update-canary-kernel-sig") || s.verify(key, RsigKind::Kernel, &m.kernel().sha256)) => {}
        _ => return Err(Refusal::KernelSig),
    }

    // The directory is the manifest and nothing else. One that cannot be listed to its end may hold more: refused.
    let mut name = [0u8; NAME_BUF];
    let mut i = 0;
    while let Some(len) = entry(store, dir, i, &mut name).map_err(io(Io::Read))? {
        let nm = &name[..len.min(NAME_BUF)];
        if nm != MARKER && !m.parts().any(|p| p.name() == nm) {
            return Err(Refusal::Extra);
        }
        i += 1;
        if i > 4 * MAX_PARTS {
            return Err(Refusal::Extra);
        }
    }

    Ok(Verified {
        slot,
        sec_epoch: m.sec_epoch,
        fw_version: m.fw_version,
        platform: m.platform,
        issued: m.issued,
        expires: m.expires,
        kernel: m.kernel(),
        parts: m.n as u16,
        kernel_crc,
        id,
    })
}

/// Directory and manifest names the boot resolves. A root file whose name is in the set is the set's file.
#[derive(Clone, Copy, Debug)]
pub struct BootSet {
    /// The manifest entry matched against the live slot image.
    pub kernel: Part,
    /// The set directory ([`set_dir`]).
    pub dir: &'static [u8],
    /// The set's epoch: the one BOOTMETA records for the slot.
    pub sec_epoch: u32,
    n: usize,
    names: [[u8; NAME_LEN]; MAX_PARTS],
}

impl BootSet {
    /// The names the set carries, without padding.
    pub fn names(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.names[..self.n].iter().map(|n| {
            let len = n.iter().position(|&b| b == 0).unwrap_or(NAME_LEN);
            &n[..len]
        })
    }
}

/// The booting slot's set. A non-zero BOOTMETA `sec_epoch` means it must have one; a kernel-only install zeroes it.
/// Epoch and kernel image must match before any name reaches the overlay. `Err` must not count as a confirmed boot.
pub fn boot_set<S: Store>(
    store: &mut S, meta: &BootMeta, running: crate::pure::RunningSlot,
    key: &impl TrustedKeys, w: &mut Work,
    image: impl FnOnce(&mut S, u8) -> Option<(Digest, u32)>,
) -> Result<Option<BootSet>, Refusal> {
    // No slot holds the running kernel: only the volume's own files can go with it.
    if matches!(running, crate::pure::RunningSlot::Unnamed(s) if s == meta.active_slot && meta.slot_sec_epoch(s) == 0 && !meta.refused) {
        return Ok(None);
    }
    let slot = running.confirmable().filter(|&s| s == meta.active_slot).ok_or(Refusal::LoaderSlot)?;
    let epoch = meta.slot_sec_epoch(slot);
    let Some(dir) = set_dir(slot).filter(|_| epoch != 0 && !cfg!(feature = "update-canary-root-files")) else {
        return Ok(None);
    };
    let Work { msg, mb, id } = w;
    let n = read_marker(store, dir, mb)?;
    let m = Manifest::parse(&mb[..n], key, msg)?;
    *id = Manifest::id(&mb[..n]);
    // The directory must hold the set whose epoch the record names.
    if m.sec_epoch != epoch {
        return Err(Refusal::NotStaged);
    }
    let kernel = m.kernel();
    let measured = image(store, slot).ok_or(Refusal::Io(Io::Read))?;
    if measured != (kernel.sha256, kernel.size) {
        return Err(Refusal::NotStaged);
    }
    let mut set = BootSet { kernel, dir, sec_epoch: epoch, n: m.n, names: [[0; NAME_LEN]; MAX_PARTS] };
    for (slot_name, p) in set.names.iter_mut().zip(m.parts()) {
        *slot_name = p.name;
    }
    Ok(Some(set))
}

/// The kernel's two boot files, in the file system's own spelling.
pub struct BootPaths<'a> {
    /// `KERN_<slot>.BIN`.
    pub kernel: &'a [u8],
    /// `KERN_<slot>.SIG`.
    pub kernel_sig: &'a [u8],
}

/// Why [`switch`] did not switch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SwitchError {
    /// The staged set is not valid, or not admissible now.
    Refused(Refusal),
    /// The hardware floor is lost, and nobody allowed this set yet ([`Store::floor_admits`]).
    FloorUnknown,
    /// Copying the kernel into its boot path failed; BOOTMETA is untouched.
    Promote,
    /// The kernel as copied is not the signed one; BOOTMETA is untouched.
    PromotedHash,
}

/// Re-verify, admit, and promote. Does not write BOOTMETA: that record is what changes the boot.
/// Until the caller writes it, the active slot is unchanged and running this again is harmless.
pub fn switch<S: Store>(
    store: &mut S,
    dev: &Device,
    key: &impl TrustedKeys,
    boot: &BootPaths<'_>,
    w: &mut Work,
    buf: &mut [u8],
) -> Result<Verified, SwitchError> {
    let slot = crate::pure::ota_inactive_slot_pure(dev.meta.active_slot);
    let v = verify_set(store, slot, key, w, buf).map_err(SwitchError::Refused)?;
    // Admit again: the record's floors count, not what the stager saw.
    let allowed = admit_numbers(dev, v.platform, v.kernel.size, v.fw_version, v.sec_epoch, v.expires)
        .map_err(SwitchError::Refused)?;
    if allowed != slot {
        return Err(SwitchError::Refused(Refusal::NotInactive));
    }
    let dir = set_dir(slot).ok_or(SwitchError::Refused(Refusal::NotInactive))?;
    // The Domain's `ota` row, once the set is known good and before any byte is promoted.
    if !gate_open(store, Apply::Switch, slot) {
        return Err(SwitchError::Refused(Refusal::Envelope));
    }
    if !store.floor_admits(&v) {
        return Err(SwitchError::FloorUnknown);
    }
    promote(store, Path::join(dir, KERNEL_NAME).bytes(), boot.kernel, buf).map_err(|_| SwitchError::Promote)?;
    promote(store, Path::join(dir, KERNEL_SIG_NAME).bytes(), boot.kernel_sig, buf).map_err(|_| SwitchError::Promote)?;
    // What the boot will load is hashed where it will be loaded from.
    let (digest, len, _) = digest_file(store, boot.kernel, false, buf).map_err(|_| SwitchError::Promote)?;
    if len != u64::from(v.kernel.size) || digest != v.kernel.sha256 {
        return Err(SwitchError::PromotedHash);
    }
    Ok(v)
}
