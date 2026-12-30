// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Slot, floor, and BOOTMETA decisions with no filesystem and no driver.
#![allow(clippy::indexing_slicing, reason = "SC-1..SC-10: indexing is behind a length check, or into a buffer the caller passed")]

use azos_crypto::sha256::Sha256;
use azos_crypto::sig::RsigKind;

use crate::update::{
    set_dir, IoErr, Manifest, Refusal, Source, Store, MANIFEST_MAX, MARKER, MAX_PARTS, MSG_MAX, NAME_LEN,
    PATH_MAX,
};

/// Magic of an OTA transfer: "ROTA".
pub const OTA_MAGIC: [u8; 4] = *b"ROTA";

/// Header format major. A different major is not this header.
pub const OTA_HEADER_VERSION: u32 = 1;
/// Header format minor. Additions that an older reader can skip.
pub const OTA_HEADER_MINOR: u32 = 0;

/// On-wire header length. The payload starts after this.
pub const OTA_HEADER_SIZE: usize = 24;

pub const OTA_PLATFORM_QEMU:    u8 = 0;
pub const OTA_PLATFORM_VF2:     u8 = 1;
pub const OTA_PLATFORM_K1:      u8 = 2;

pub const OTA_FLAG_COMPRESSED: u8 = 0x01;
/// Signature file follows the image on the wire. Header size and CRC cover the image alone.
pub const OTA_FLAG_SIGNED: u8 = 0x02;
/// Inclusion proof follows the signature. This build verifies none, so a stream that carries one is refused.
pub const OTA_FLAG_PROOF: u8 = 0x04;
/// The payload is a signed system set, not a kernel, and goes the way of an update. No other flag goes with it.
pub const OTA_FLAG_SET: u8 = 0x08;
/// The flag bits this header version defines; a header with any other is malformed.
pub const OTA_FLAGS_DEFINED: u8 = OTA_FLAG_COMPRESSED | OTA_FLAG_SIGNED | OTA_FLAG_PROOF | OTA_FLAG_SET;

/// Proof trailer head, outside the header and the signature: magic, version, zeros, then length.
pub const OTA_PROOF_MAGIC: [u8; 4] = *b"OPRF";
/// The proof trailer's layout.
pub const OTA_PROOF_VERSION: u16 = 1;
/// Bytes of the proof trailer's head.
pub const OTA_PROOF_HEAD_LEN: usize = 12;
/// Device requires a proof. Off until a build verifies proofs. The header flag does not set this.
pub const OTA_PROOF_REQUIRED: bool = false;

/// The proof length a trailer head names, `None` when it is not one of [`OTA_PROOF_VERSION`].
/// **Canary:** `update-canary-proof-head` takes a head of any version.
#[must_use]
pub fn ota_parse_proof_head(b: &[u8]) -> Option<u32> {
    let version_ok = b.get(4..6) == Some(&OTA_PROOF_VERSION.to_le_bytes()[..]) || cfg!(feature = "update-canary-proof-head");
    if b.len() < OTA_PROOF_HEAD_LEN || b[..4] != OTA_PROOF_MAGIC || !version_ok || b[6..8] != [0, 0] {
        return None;
    }
    Some(get_u32(b, 8))
}

pub const SLOT_A: u8 = 0;
pub const SLOT_B: u8 = 1;
/// Recovery. OTA never writes it. Secure boot steers here by signature, so a forged `image_size_r` cannot deny it.
pub const SLOT_R: u8 = 2;

/// `'A'`, `'B'`, `'R'`, or `'?'`. Recovery is a real slot; printing it as B points at the wrong file.
#[must_use]
pub fn ota_slot_char(slot: u8) -> char {
    match slot {
        SLOT_A => 'A',
        SLOT_B => 'B',
        SLOT_R => 'R',
        _      => '?',
    }
}

/// Parsed 24-byte header. On the wire only. Disk stores the raw kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OtaHeader {
    pub header_version: u32,
    pub image_size:     u32,
    pub image_crc32:    u32,
    pub fw_version:     u32,
    pub platform_id:    u8,
    pub flags:          u8,
}

/// Header from 24 bytes, or `None` when the magic, version, flags, or reserved bytes are wrong.
/// **Canary:** `update-canary-header-malformed` takes a malformed header.
#[must_use]
pub fn ota_parse_header(buf: &[u8]) -> Option<OtaHeader> {
    if buf.len() < OTA_HEADER_SIZE { return None; }
    if buf[0..4] != OTA_MAGIC { return None; }

    let header_version = get_u32(buf, 4);
    if header_version != OTA_HEADER_VERSION { return None; }
    let flags = buf[21];
    let malformed = flags & !OTA_FLAGS_DEFINED != 0
        || (flags & OTA_FLAG_PROOF != 0 && flags & OTA_FLAG_SIGNED == 0)
        || (flags & OTA_FLAG_SET != 0 && flags != OTA_FLAG_SET)
        || buf[22..24] != [0, 0];
    if malformed && !cfg!(feature = "update-canary-header-malformed") { return None; }

    Some(OtaHeader {
        header_version,
        image_size:  get_u32(buf, 8),
        image_crc32: get_u32(buf, 12),
        fw_version:  get_u32(buf, 16),
        platform_id: buf[20],
        flags:       buf[21],
    })
}

/// Header matches `platform` and fits in `max_image_size`, a kernel's ceiling: a set says the size of its own in its manifest.
/// The ceiling is a parameter so this file skips `azos_limits`.
#[must_use]
pub fn ota_validate_header(h: &OtaHeader, platform: u8, max_image_size: usize) -> bool {
    if h.platform_id != platform { return false; }
    // A zero-length image CRCs as 0 and looks like success, or leaves a stale `.TMP`.
    if h.image_size == 0 { return false; }
    if h.flags & OTA_FLAG_SET == 0 && h.image_size as usize > max_image_size { return false; }
    if h.flags & OTA_FLAG_COMPRESSED != 0 { return false; } // no decompressor on this path
    // **Canary:** `update-canary-proof-accepted` takes a stream whose proof it cannot read.
    if h.flags & OTA_FLAG_PROOF != 0 && !cfg!(feature = "update-canary-proof-accepted") { return false; }
    if OTA_PROOF_REQUIRED && h.flags & OTA_FLAG_PROOF == 0 { return false; }
    true
}

/// The processor a kernel image says it is for, as an ELF machine number, from its first bytes: an ELF file, the Image header that
/// the arm64 and riscv64 loaders ask for, or a PE. `None`: it does not say.
#[must_use]
pub fn ota_image_machine(head: &[u8]) -> Option<u16> {
    let two = |at: usize| Some(u16::from_le_bytes([*head.get(at)?, *head.get(at + 1)?]));
    if head.starts_with(b"\x7fELF") {
        return two(18);
    }
    match head.get(0x38..0x3c) {
        Some(b"ARM\x64") => return Some(0xb7),
        Some(b"RSC\x05") => return Some(0xf3),
        _ => {}
    }
    if !head.starts_with(b"MZ") || two(0x3e)? != 0 {
        return None;
    }
    let pe = usize::from(two(0x3c)?);
    if head.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    match two(pe + 4)? {
        0x8664 => Some(0x3e),
        0xaa64 => Some(0xb7),
        0x5064 => Some(0xf3),
        _ => None,
    }
}

/// Require the signature in the stream before accepting payload bytes, so the rollback image keeps its sidecar.
/// **Canary:** `update-canary-recv-sidecar` takes every stream.
#[must_use]
pub const fn ota_stream_refused_pure(h: &OtaHeader, sig_required: bool) -> bool {
    if cfg!(feature = "update-canary-recv-sidecar") {
        return false;
    }
    sig_required && h.flags & OTA_FLAG_SIGNED == 0
}

/// Bytes after the header: the image, then `sidecar_len` of signature when the header says so.
#[must_use]
pub const fn ota_stream_len(h: &OtaHeader, sidecar_len: usize) -> usize {
    h.image_size as usize + if h.flags & OTA_FLAG_SIGNED != 0 { sidecar_len } else { 0 }
}

/// Split a fresh chunk into `(image bytes, signature bytes)` at the end of the image.
#[must_use]
pub const fn ota_split_stream(image_left: usize, got: usize) -> (usize, usize) {
    if cfg!(feature = "update-canary-split-stream") {
        return (got, 0);
    }
    let image = if got < image_left { got } else { image_left };
    (image, got - image)
}

/// What a signature file said of an image ([`ota_sidecar_verdict`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidecarVerdict {
    /// The trusted key signed this image; the signed version.
    Verified(u32),
    /// Not an `RSIG` of the device's algorithm.
    Malformed,
    /// It names another signer than the trusted key.
    KeyMismatch,
    /// The image could not be read.
    ImageUnreadable,
    /// The image's length is not the signed `payload_size`.
    SizeMismatch,
    /// Signed by the trusted key for the other role: ordinary for recovery, or recovery for an ordinary slot.
    OtherRole,
    /// The signature does not hold over the image.
    Invalid,
}

/// Judge `sig_bytes` over `slot`'s image, read only after shape and signer match. Length is checked before the signature.
/// The recovery slot is exempt from the floors: it takes no ordinary signature, and its own is good in no other slot.
pub fn ota_sidecar_verdict(
    slot: u8,
    sig_bytes: &[u8],
    key: &impl azos_crypto::sig::TrustedKeys,
    image: impl FnOnce() -> Option<(azos_crypto::sha256::Digest, u32)>,
) -> SidecarVerdict {
    let Some(sig) = azos_crypto::sig::Rsig::parse(sig_bytes) else { return SidecarVerdict::Malformed };
    if !sig.names_key(key) {
        return SidecarVerdict::KeyMismatch;
    }
    let Some((digest, len)) = image() else { return SidecarVerdict::ImageUnreadable };
    if sig.payload_size != len {
        return SidecarVerdict::SizeMismatch;
    }
    let (role, other) = if slot == SLOT_R { (RsigKind::Recovery, RsigKind::Kernel) } else { (RsigKind::Kernel, RsigKind::Recovery) };
    if cfg!(feature = "update-canary-sidecar-verify") || sig.verify(key, role, &digest) {
        SidecarVerdict::Verified(sig.fw_version)
    } else if sig.verify(key, other, &digest) {
        SidecarVerdict::OtherRole
    } else {
        SidecarVerdict::Invalid
    }
}

/// Write `h` into a 24-byte buffer. Short buffers are left alone.
pub fn ota_encode_header(h: &OtaHeader, out: &mut [u8]) {
    if out.len() < OTA_HEADER_SIZE { return; }
    out[0..4].copy_from_slice(&OTA_MAGIC);
    put_u32(out, 4,  h.header_version);
    put_u32(out, 8,  h.image_size);
    put_u32(out, 12, h.image_crc32);
    put_u32(out, 16, h.fw_version);
    out[20] = h.platform_id;
    out[21] = h.flags;
    out[22] = 0;
    out[23] = 0;
}

/// Module names BOOTMETA keeps a rollback floor for, one `azfloor` line each.
pub const MOD_FLOORS_MAX: usize = 8;
/// Longest module name a floor is kept for: an 8.3 stem.
pub const MOD_FLOOR_NAME_MAX: usize = 8;
/// Room for the lines of a record this build does not know: a rewrite keeps them, and a record with more is refused.
pub const META_KEPT_MAX: usize = 256;
/// Dual boot records: the reader keeps the newer `seq` whose CRC holds, and the writer targets the older or invalid
/// file so a torn write drops at most one generation.
pub const OTA_META_PATH_A: &[u8] = b"/fat/BOOTMETA.A";
pub const OTA_META_PATH_B: &[u8] = b"/fat/BOOTMETA.B";

/// The file U-Boot imports: a projection of `.A`/`.B`. On a new volume it is the recipe's and says `factory=1`.
pub const OTA_META_PATH: &[u8] = b"/fat/BOOTMETA";

/// The floors the TPM's anchor vouches for ([`crate::floor_anchor`]), the same in both.
pub const OTA_FLOOR_PATHS: [&[u8]; 2] = [b"/fat/FLOORS.A", b"/fat/FLOORS.B"];

/// Largest BOOTMETA record: 656 bytes of fields, one line per module floor and the kept lines.
pub const META_RECORD_MAX_BYTES: usize =
    656 + MOD_FLOORS_MAX * ("azfloor.=4294967295\n".len() + MOD_FLOOR_NAME_MAX) + META_KEPT_MAX;

/// Longest record [`serialize_boot_meta_record`] writes: every number at ten digits, every floor, the kept lines and the
/// `crc=` line.
pub const META_RECORD_WORST_LEN: usize = {
    const ONE_CHAR: [&str; 6] = ["format=", "active_slot=", "last_good=", "bad_slots=", "pkg_out=", "undone="];
    const NUMBERS: [&str; 23] = [
        "seq=", "boot_count=", "good=", "fw_version_a=", "fw_version_b=", "fw_version_r=", "image_size_a=", "image_size_b=",
        "image_size_r=", "image_crc_a=", "image_crc_b=", "image_crc_r=", "min_fw_version=", "auth_fw_version_a=",
        "auth_fw_version_b=", "sec_epoch_a=", "sec_epoch_b=", "min_sec_epoch=", "min_key_epoch=", "min_key_seq=",
        "min_issued=", "packages=", "pkg_log=",
    ];
    let mut n = "min_mod_key_epoch=".len() + 11 + "crc=0x00000000\n".len();
    let mut i = 0;
    while i < ONE_CHAR.len() {
        n += ONE_CHAR[i].len() + 2;
        i += 1;
    }
    i = 0;
    while i < NUMBERS.len() {
        n += NUMBERS[i].len() + 11;
        i += 1;
    }
    n + MOD_FLOORS_MAX * ("azfloor.=4294967295\n".len() + MOD_FLOOR_NAME_MAX) + META_KEPT_MAX
};
// Less than, so a file that fills a read buffer is longer than any record this build writes.
const _: () = assert!(META_RECORD_WORST_LEN < META_RECORD_MAX_BYTES);

/// Rollback floor of one native module: the highest epoch that ran under its name. An empty name is free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModFloor {
    name: [u8; MOD_FLOOR_NAME_MAX],
    pub epoch: u32,
}

impl ModFloor {
    pub const FREE: ModFloor = ModFloor { name: [0; MOD_FLOOR_NAME_MAX], epoch: 0 };

    /// The module's name; empty for a free entry.
    pub fn name(&self) -> &[u8] {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(MOD_FLOOR_NAME_MAX);
        &self.name[..len]
    }
}

/// Every [`BootMeta::mod_floors`] entry is named, so a new module has no floor that can be kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModFloorsFull;

/// What [`ModFloorGate::admit`] asks of the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModFloorStep {
    /// The floor is held for the boot-good mark; nothing to write now.
    Held,
    /// The boot was confirmed already: raise the floor now.
    RaiseNow,
    /// The name is unfit or every held entry is taken: the floor cannot be kept.
    Full,
}

/// The module floors whose entry returned success this boot. Like the topology and `CONFIG.SIG` floors they rise only when
/// the boot is confirmed, so the slot the device falls back to still loads the module it had.
/// **Canaries:** `mod-floor-early-canary` (a floor is raised at admission), `mod-floor-refused-commit-canary` (a
/// refused mark releases the held floors).
#[derive(Clone, Copy, Debug)]
pub struct ModFloorGate {
    held: [ModFloor; MOD_FLOORS_MAX],
    confirmed: bool,
}

impl ModFloorGate {
    /// Nothing held, no boot confirmed.
    pub const NEW: Self = Self { held: [ModFloor::FREE; MOD_FLOORS_MAX], confirmed: false };

    /// The floor of `name` was admitted at `epoch`.
    pub fn admit(&mut self, name: &[u8], epoch: u32) -> ModFloorStep {
        let Some(n) = mod_floor_name(name) else { return ModFloorStep::Full };
        if self.confirmed || cfg!(feature = "mod-floor-early-canary") {
            return ModFloorStep::RaiseNow;
        }
        if epoch == 0 {
            return ModFloorStep::Held;
        }
        if let Some(f) = self.held.iter_mut().find(|f| f.name == n) {
            f.epoch = f.epoch.max(epoch);
            return ModFloorStep::Held;
        }
        match self.held.iter_mut().find(|f| f.name().is_empty()) {
            Some(free) => {
                *free = ModFloor { name: n, epoch };
                ModFloorStep::Held
            }
            None => ModFloorStep::Full,
        }
    }

    /// The boot-good mark was asked; `granted` says whether it was. A granted mark returns the held floors, which
    /// the caller raises, and every later admission raises at once. A refused mark returns none and keeps them.
    pub fn on_boot_mark(&mut self, granted: bool) -> [ModFloor; MOD_FLOORS_MAX] {
        if !granted && !cfg!(feature = "mod-floor-refused-commit-canary") {
            return [ModFloor::FREE; MOD_FLOORS_MAX];
        }
        self.confirmed |= granted;
        core::mem::replace(&mut self.held, [ModFloor::FREE; MOD_FLOORS_MAX])
    }
}

/// Raise `meta` to the floors in `held`: how many rose, and whether one found no entry to be kept in.
pub fn raise_held_mod_floors(meta: &mut BootMeta, held: &[ModFloor]) -> (usize, bool) {
    let (mut rose, mut full) = (0, false);
    for f in held.iter().filter(|f| !f.name().is_empty()) {
        match meta.raise_mod_floor(f.name(), f.epoch) {
            Ok(true) => rose += 1,
            Ok(false) => {}
            Err(ModFloorsFull) => full = true,
        }
    }
    (rose, full)
}

fn mod_floor_name(name: &[u8]) -> Option<[u8; MOD_FLOOR_NAME_MAX]> {
    let mut n = [0u8; MOD_FLOOR_NAME_MAX];
    if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) || name.contains(&b'=') {
        return None;
    }
    n.get_mut(..name.len())?.copy_from_slice(name);
    Some(n)
}

/// What an update's start lacked, so that it was undone ([`Leave::Back`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Undone {
    Floor = 1,
    Seed,
}

impl Undone {
    const fn of(code: u32) -> Option<Undone> {
        match code {
            1 => Some(Undone::Floor),
            2 => Some(Undone::Seed),
            _ => None,
        }
    }
}

/// `/fat/BOOTMETA`. Slot choice plus the CRC, size, and version of each raw `.BIN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootMeta {
    pub active_slot:  u8,
    pub boot_count:   u32,
    /// Number of recorded boots confirmed by the watchdog.
    pub good: u32,
    /// Packages of the last confirmed boot that ran with all of them.
    pub packages: u32,
    /// Records the installer's journal held at that boot: a removal after them explains a smaller number.
    pub pkg_log: u32,
    /// The last confirmed boot ran with none of them.
    pub pkg_out: bool,
    pub last_good:    u8,
    pub fw_version_a: u32,
    pub fw_version_b: u32,
    /// Recovery version recorded by the flashing tool. OTA never writes it.
    pub fw_version_r: u32,
    pub image_size_a: u32,
    pub image_size_b: u32,
    /// Recovery size. `ota_verify_slot` is false while this is 0. Secure boot does not consult it.
    pub image_size_r: u32,
    pub image_crc_a:  u32,
    pub image_crc_b:  u32,
    /// CRC-32 recorded for `/fat/KERN_R.BIN`. Nothing in OTA writes it.
    pub image_crc_r:  u32,
    /// Anti-rollback floor. A confirmed boot raises it from the authenticated version, not the sender's.
    pub min_fw_version: u32,
    /// Last authenticated firmware version recorded for slot A, or zero if none was recorded.
    pub authenticated_fw_version_a: u32,
    pub authenticated_fw_version_b: u32,
    /// Epoch recorded by [`ota_switch_pure`] for a signed set and cleared by a kernel-only install.
    pub sec_epoch_a: u32,
    pub sec_epoch_b: u32,
    /// System epoch floor. Advances when a boot is confirmed, not at the switch, so a rolled-back set cannot pin it.
    pub min_sec_epoch: u32,
    /// Update-key epoch floor, raise-only with the record chain's, so a cut chain cannot restore a retired key.
    pub min_key_epoch: u32,
    /// Last accepted update-key record sequence, raise-only. A chain that replays below this was cut.
    pub min_key_seq: u32,
    /// Newest `issued` of a set switched to, raise-only, so a clock set back cannot revive an expired set.
    pub min_issued: u32,
    /// Module-key epoch floor, raise-only like `min_key_epoch`. Zero until a record raises it.
    pub min_mod_key_epoch: u32,
    /// Per-module rollback floors. Advisory: whoever can write the volume can lower them.
    pub mod_floors: [ModFloor; MOD_FLOORS_MAX],
    /// Slots that failed secure boot (`1 << SLOT_x`). Rollback will not select one. The card is writable; the signature
    /// stops a rewritten volume.
    pub bad_slots: u8,
    /// This slot took over from an update whose start had to end, and no person was told yet.
    pub undone: Option<Undone>,
    /// Read from a BOOTMETA this build may not trust: every floor reads as `u32::MAX` and nothing is written back.
    pub refused: bool,
}

impl BootMeta {
    #[must_use]
    pub const fn default() -> Self {
        BootMeta {
            active_slot:  SLOT_A,
            boot_count:   0,
            good: 0,
            packages: 0,
            pkg_log: 0,
            pkg_out: false,
            last_good:    SLOT_A,
            fw_version_a: 0,
            fw_version_b: 0,
            fw_version_r: 0,
            image_size_a: 0,
            image_size_b: 0,
            image_size_r: 0,
            image_crc_a:  0,
            image_crc_b:  0,
            image_crc_r:  0,
            min_fw_version: 0,
            authenticated_fw_version_a: 0,
            authenticated_fw_version_b: 0,
            sec_epoch_a: 0,
            sec_epoch_b: 0,
            min_sec_epoch: 0,
            min_key_epoch: 0,
            min_key_seq: 0,
            min_issued: 0,
            min_mod_key_epoch: 0,
            mod_floors:   [ModFloor::FREE; MOD_FLOORS_MAX],
            bad_slots:    0,
            undone:       None,
            refused:      false,
        }
    }

    /// No record to go by ([`MetaLoss`]): every floor is `u32::MAX` and the slot is recovery, so only the signed recovery image can
    /// repair it.
    /// `update-canary-refused-floors` leaves the floors at 0, `update-canary-refused-slot` the slot at A.
    #[must_use]
    pub const fn refused() -> Self {
        let mut m = Self::default();
        let top = if cfg!(feature = "update-canary-refused-floors") { 0 } else { u32::MAX };
        m.min_fw_version = top;
        m.min_sec_epoch = top;
        m.min_key_epoch = top;
        m.min_key_seq = top;
        m.min_issued = top;
        m.min_mod_key_epoch = top;
        if !cfg!(feature = "update-canary-refused-slot") {
            m.active_slot = SLOT_R;
            m.last_good = SLOT_R;
        }
        m.refused = true;
        m
    }

    /// Floor of module `name`: 0 if one could still be stored, `None` if the name is unfit or every entry is taken.
    #[must_use]
    pub fn mod_floor(&self, name: &[u8]) -> Option<u32> {
        let n = mod_floor_name(name)?;
        if self.refused {
            return Some(u32::MAX);
        }
        match self.mod_floors.iter().find(|f| f.name == n) {
            Some(f) => Some(f.epoch),
            None => self.mod_floors.iter().any(|f| f.name().is_empty()).then_some(0),
        }
    }

    /// Raise the floor of `name` to `epoch`: whether it rose. **Canary:**
    /// `update-canary-mod-floor` keeps it where it was.
    pub fn raise_mod_floor(&mut self, name: &[u8], epoch: u32) -> Result<bool, ModFloorsFull> {
        let n = mod_floor_name(name).ok_or(ModFloorsFull)?;
        if cfg!(feature = "update-canary-mod-floor") {
            return Ok(false);
        }
        if let Some(f) = self.mod_floors.iter_mut().find(|f| f.name == n) {
            let rose = epoch > f.epoch;
            f.epoch = f.epoch.max(epoch);
            return Ok(rose);
        }
        if epoch == 0 {
            return Ok(false);
        }
        let free = self.mod_floors.iter_mut().find(|f| f.name().is_empty()).ok_or(ModFloorsFull)?;
        *free = ModFloor { name: n, epoch };
        Ok(true)
    }

    /// Hold the floor of this name at least at `to`. A name this build has no floor for changes nothing, and a module past
    /// the table has no floor that can be stored ([`BootMeta::mod_floor`] is `None`), so it is refused.
    pub fn lift_floor(&mut self, name: &[u8], to: u32) {
        match name {
            b"min_fw_version" => self.min_fw_version = self.min_fw_version.max(to),
            b"min_issued" => self.min_issued = self.min_issued.max(to),
            _ => {
                if let Some(module) = name.strip_prefix(b"azfloor.") {
                    let _ = self.raise_mod_floor(module, to);
                }
            }
        }
    }

    /// Is any floor here above the one in `stored`?
    #[must_use]
    pub fn raises_a_floor_of(&self, stored: &BootMeta) -> bool {
        let floors = |m: &BootMeta| {
            [m.min_fw_version, m.min_sec_epoch, m.min_key_epoch, m.min_key_seq, m.min_issued, m.min_mod_key_epoch]
        };
        floors(self).iter().zip(floors(stored)).any(|(new, old)| *new > old)
            || self.mod_floors.iter().any(|f| f.epoch > stored.mod_floor(f.name()).unwrap_or(0))
    }

    /// Bit of `slot` in [`BootMeta::bad_slots`]. An unknown code is 0, so garbage cannot brand a real slot.
    #[must_use]
    const fn slot_bad_bit(slot: u8) -> u8 {
        match slot {
            SLOT_A => 1 << SLOT_A,
            SLOT_B => 1 << SLOT_B,
            SLOT_R => 1 << SLOT_R,
            _      => 0,
        }
    }

    /// Has `slot` been recorded as failing secure-boot verification?
    #[must_use]
    pub const fn slot_is_bad(&self, slot: u8) -> bool {
        let bit = Self::slot_bad_bit(slot);
        bit != 0 && (self.bad_slots & bit) != 0
    }

    /// Record `slot` as unfit for selection.
    pub const fn mark_slot_bad(&mut self, slot: u8) {
        self.bad_slots |= Self::slot_bad_bit(slot);
    }

    /// Clear `slot`'s bit. The old failure no longer describes a freshly verified image.
    pub const fn clear_slot_bad(&mut self, slot: u8) {
        self.bad_slots &= !Self::slot_bad_bit(slot);
    }

    /// CRC-32 recorded for `slot`. Unknown slots read as B.
    #[must_use]
    pub fn slot_crc(&self, slot: u8) -> u32 {
        match slot {
            SLOT_A => self.image_crc_a,
            SLOT_R => self.image_crc_r,
            _      => self.image_crc_b,
        }
    }

    /// Payload size recorded for `slot`. Zero means nothing was recorded.
    #[must_use]
    pub fn slot_size(&self, slot: u8) -> u32 {
        match slot {
            SLOT_A => self.image_size_a,
            SLOT_R => self.image_size_r,
            _      => self.image_size_b,
        }
    }

    /// Sender-reported version, for display. Decisions use [`BootMeta::slot_auth_version`].
    #[must_use]
    pub fn slot_version(&self, slot: u8) -> u32 {
        match slot {
            SLOT_A => self.fw_version_a,
            SLOT_R => self.fw_version_r,
            _      => self.fw_version_b,
        }
    }

    /// Version a signature bound, or 0. Recovery has no field. [`ota_mark_boot_good_pure`] moves the floor from this.
    #[must_use]
    pub fn slot_auth_version(&self, slot: u8) -> u32 {
        match slot {
            SLOT_A => self.authenticated_fw_version_a,
            SLOT_B => self.authenticated_fw_version_b,
            _      => 0,
        }
    }
}

impl BootMeta {
    /// Epoch of the system set in `slot`, or 0 for recovery and for a kernel not installed from a signed manifest.
    #[must_use]
    pub fn slot_sec_epoch(&self, slot: u8) -> u32 {
        match slot {
            SLOT_A => self.sec_epoch_a,
            SLOT_B => self.sec_epoch_b,
            _      => 0,
        }
    }
}

/// Refuse a staged image for its signature before it replaces anything. A bad signature always; a missing one when the
/// build requires it.
#[must_use]
pub const fn ota_install_refused_pure(verified: bool, failed: bool, sig_required: bool) -> bool {
    !verified && (failed || sig_required)
}

/// Compute which slot we'd write a new image to (the inactive one).
#[must_use]
pub fn ota_inactive_slot_pure(active: u8) -> u8 {
    if active == SLOT_A { SLOT_B } else { SLOT_A }
}

/// The slot an install may write: the inactive one, while the record names the slot that runs. Once it names the other, by
/// an install or by a rollback before the restart, the inactive slot is the one running, and there is none to write.
#[must_use]
pub fn ota_free_slot_pure(active: u8, running: Option<u8>) -> Option<u8> {
    (running == Some(active)).then(|| ota_inactive_slot_pure(active))
}

/// Unconfirmed boots of one slot before rollback, or safe mode when there is nothing to roll back to.
/// Shared with the recovery boot-loop threshold so the two agree on which boot is exhausted.
pub const OTA_DEFAULT_MAX_BOOT_ATTEMPTS: u32 = 3;

/// What one boot-validation step did to the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootValidateOutcome {
    /// `boot_count` incremented. The slot stays.
    Normal,
    /// Rolled back to `last_good`. That slot's count restarts at 1, this boot.
    RolledBack,
    /// `last_good` is already active. The count stays above `max_attempts` and the kernel enters safe mode.
    Exhausted,
    /// `last_good` failed secure boot. Staying put avoids booting an unsigned image. The count still climbs.
    RollbackRefused,
    /// The recorded fallback image is absent from the boot volume.
    FallbackMissing,
}

/// Increment `boot_count`. Past `max_attempts`, roll back unless there is nowhere to go or that slot failed secure
/// boot.
pub fn ota_boot_validate_pure(meta: &mut BootMeta, max_attempts: u32) -> BootValidateOutcome {
    validate_with_fallback(meta, max_attempts, |_| true)
}

fn validate_with_fallback(meta: &mut BootMeta, max_attempts: u32, available: impl FnOnce(u8) -> bool) -> BootValidateOutcome {
    // Saturating add: a wrapping add aborts before rollback, and `u32::MAX` on the card must stay above `max_attempts`.
    meta.boot_count = meta.boot_count.saturating_add(1);
    if meta.boot_count > max_attempts {
        // Do not select a slot that failed secure boot. The count still climbs so the refusal stays visible.
        if meta.slot_is_bad(meta.last_good) {
            return BootValidateOutcome::RollbackRefused;
        }
        // `last_good == active` is not a rollback. Resetting the count would crash-loop a single-image device.
        if meta.last_good == meta.active_slot {
            return BootValidateOutcome::Exhausted;
        }
        if !available(meta.last_good) {
            return BootValidateOutcome::FallbackMissing;
        }
        meta.active_slot = meta.last_good;
        meta.boot_count = 1;
        BootValidateOutcome::RolledBack
    } else {
        BootValidateOutcome::Normal
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoWayBack {
    Already(u8),
    Bad(u8),
    BelowFloor(u8),
}

/// The slot a rollback names, if its floors admit it: the last confirmed one. From a confirmed recovery system it is A or B,
/// where the signature holds (`verified`), and of two the older: a newer one was never confirmed. A slot of unknown epoch is
/// admitted where its start would be: only a build that enforces signatures (`enforced`) refuses it.
pub fn ota_way_back_pure(meta: &BootMeta, verified: [bool; 2], enforced: bool) -> Result<u8, NoWayBack> {
    let fit = |slot| {
        if meta.slot_is_bad(slot) {
            return Err(NoWayBack::Bad(slot));
        }
        let epoch = match meta.slot_sec_epoch(slot) {
            0 if !enforced => meta.min_sec_epoch,
            known => known,
        };
        ota_boot_floor_pure(slot, meta.slot_auth_version(slot), epoch, meta.min_fw_version, meta.min_sec_epoch)
            .map(|()| slot)
            .map_err(|_| NoWayBack::BelowFloor(slot))
    };
    if meta.last_good != meta.active_slot {
        return fit(meta.last_good);
    }
    let installed = [SLOT_A, SLOT_B].into_iter().zip(verified).filter(|&(slot, holds)| holds && fit(slot).is_ok());
    installed
        .map(|(slot, _)| slot)
        .filter(|_| meta.active_slot == SLOT_R)
        .min_by_key(|&slot| (meta.slot_sec_epoch(slot), meta.slot_auth_version(slot)))
        .ok_or(NoWayBack::Already(meta.active_slot))
}

/// Where a start goes that must end because its rollback floor is not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leave {
    /// Restart as the record says: the floor is read once more before anything is decided.
    Again,
    Back(u8),
    Recovery(u8),
    /// No restart would change anything, or it could be asked for ever.
    Stay,
}

/// `count`: the number of this start in the record, `None` where nothing counts the next one. `unseeded`: the floor is not
/// lost, but there is no seed to read it with, in recovery neither. `usable`: the last confirmed slot has an image.
pub fn ota_leave_pure(meta: &BootMeta, running: u8, count: Option<u32>, unseeded: bool, usable: bool, enforced: bool) -> Leave {
    let on_trial = meta.last_good != running;
    match ota_way_back_pure(meta, [false; 2], enforced) {
        _ if !meta.refused && (meta.active_slot != running || count == Some(1)) => Leave::Again,
        Ok(back) if !meta.refused && on_trial && usable && back != SLOT_R => Leave::Back(back),
        _ if unseeded && !(on_trial && meta.last_good == SLOT_R) => Leave::Stay,
        _ => Leave::Recovery(running),
    }
}

/// A startup component the boot still waits for: its name and why it does not count yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootHold<'a> {
    pub component: &'a str,
    pub why: &'a str,
}

/// What this boot knows of the packages it runs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackagesRun {
    /// Nobody asked the volume.
    Unasked,
    /// All there are, and the journal's length then.
    Whole { count: u32, log: u32 },
    /// Some are gone that nobody removed; `any` runs.
    Lacking { any: bool },
}

/// What a confirmation records of the packages. The number stays while some are lacking, so the next boot misses them too.
pub fn ota_record_packages_pure(meta: &mut BootMeta, run: PackagesRun) {
    match run {
        PackagesRun::Unasked => {}
        PackagesRun::Whole { count, log } => (meta.packages, meta.pkg_log, meta.pkg_out) = (count, log, false),
        PackagesRun::Lacking { any } => meta.pkg_out = !any && meta.packages != 0,
    }
}

/// A boot whose package volume gives nothing, against what the last confirmed one ran with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackagesGone {
    /// There were none to miss.
    No,
    /// No other slot has them either: the boot says it and is judged without them.
    Said,
    /// The slot is on trial and the last confirmed boot had them running: it is not confirmed, and the rollback returns to that one.
    Held,
}

/// `on_trial`: the slot that runs is not the record's `last_good`.
#[must_use]
pub const fn ota_packages_gone_pure(meta: &BootMeta, on_trial: bool) -> PackagesGone {
    if meta.packages == 0 {
        PackagesGone::No
    } else if on_trial && !meta.pkg_out {
        PackagesGone::Held
    } else {
        PackagesGone::Said
    }
}

/// Remembers the last [`BootHold`] announced, so a wait that lasts is said once and a changed reason again.
pub struct HoldNote(core::sync::atomic::AtomicU64);

impl HoldNote {
    pub const fn new() -> Self {
        Self(core::sync::atomic::AtomicU64::new(0))
    }

    /// `true` when `hold` differs from the one announced last.
    pub fn changed(&self, hold: &BootHold<'_>) -> bool {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in hold.component.bytes().chain([0xff]).chain(hold.why.bytes()) {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
        self.0.swap(h | 1, core::sync::atomic::Ordering::Relaxed) != h | 1
    }
}

impl Default for HoldNote {
    fn default() -> Self {
        Self::new()
    }
}

/// Which step of a file replacement failed. The earliest one: a flush cannot make durable what the write or close did
/// not take.
pub fn ota_replace_verdict_pure(written: isize, len: usize, closed: i32, synced: bool) -> Result<(), &'static str> {
    if written < 0 || written as usize != len {
        return Err("write");
    }
    if closed != 0 {
        return Err("close (the write to the volume)");
    }
    if !synced {
        return Err("sync (the flush to the medium)");
    }
    Ok(())
}

/// What validation did, and the slot running now: the one named before the FSM. After a rollback, `active_slot` is the
/// next boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootTick {
    pub outcome: BootValidateOutcome,
    pub running: u8,
}

/// [`ota_boot_validate_pure`], keeping the running slot (see [`BootTick`]).
pub fn ota_boot_tick_pure(meta: &mut BootMeta, max_attempts: u32) -> BootTick {
    ota_boot_tick_with_fallback(meta, max_attempts, |_| true)
}

/// Probe the last confirmed slot only when the trial counter would select it.
pub fn ota_boot_tick_with_fallback(meta: &mut BootMeta, max_attempts: u32, available: impl FnOnce(u8) -> bool) -> BootTick {
    let running = meta.active_slot;
    BootTick { outcome: validate_with_fallback(meta, max_attempts, available), running }
}

/// True when validation left the count above `max_attempts`. A rollback resets it to 1, so it never is.
#[must_use]
pub fn ota_boot_exhausted(meta: &BootMeta, max_attempts: u32) -> bool {
    meta.boot_count > max_attempts
}

/// Undo this boot's unconfirmed mark. A shutdown is not a crash and not a confirmation. Write only if the record still
/// matches.
pub fn ota_void_boot_pure(meta: &mut BootMeta, this_slot: u8, this_count: u32) -> bool {
    if this_count == 0 || meta.active_slot != this_slot || meta.boot_count != this_count {
        return false;
    }
    meta.boot_count = this_count - 1;
    true
}

/// A boot that failed after it was settled counts again as it did before: `count` is what it had written. `last_good`
/// and the floors stay. `false` when the record has moved on, as after an install.
pub fn ota_fail_boot_pure(meta: &mut BootMeta, this_slot: u8, this_count: u32) -> bool {
    if meta.active_slot != this_slot || meta.boot_count != 0 || cfg!(feature = "update-canary-failed-boot") {
        return false;
    }
    meta.boot_count = this_count;
    true
}

// REQ-014
/// `boot_count` to zero and `active_slot` into `last_good`. The floors move to the authenticated values and only go up.
pub fn ota_mark_boot_good_pure(meta: &mut BootMeta) {
    meta.boot_count = 0;
    if meta.last_good != meta.active_slot && meta.active_slot != SLOT_R {
        // This update stands, so the one before it is no news any more.
        meta.undone = None;
    }
    meta.last_good = meta.active_slot;
    // Confirmation uses the slot's recorded authenticated version.
    let active_ver = meta.slot_auth_version(meta.active_slot);
    if active_ver > meta.min_fw_version {
        meta.min_fw_version = active_ver;
    }
    // Only a set that booted and was confirmed moves the epoch floor.
    let active_epoch = ota_confirmed_epoch(meta);
    if active_epoch > meta.min_sec_epoch {
        meta.min_sec_epoch = active_epoch;
    }
}

/// Why a boot was not confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmRefusal {
    /// The record no longer matches what this boot wrote. Confirming would bless a slot that has not run.
    RecordMoved,
    /// The slot that ran is not the one the record names active.
    WrongSlot { running: u8, record: u8 },
    /// Nothing says which slot ran.
    UnknownRunning,
}

/// A boot that came up and whose slot nobody knows: it stops counting as a crash, and nothing else moves. `false`
/// when the record no longer holds this boot's mark.
pub fn ota_settle_unnamed_pure(meta: &mut BootMeta, recorded: Option<(u8, u32)>) -> bool {
    if recorded != Some((meta.active_slot, meta.boot_count)) {
        return false;
    }
    meta.boot_count = 0;
    true
}

// REQ-014
/// Confirm if BOOTMETA still matches the recorded slot and count. Without a recorded mark, match the running slot.
pub fn ota_confirm_boot_pure(
    meta: &mut BootMeta,
    recorded: Option<(u8, u32)>,
    running: Option<u8>,
) -> Result<(), ConfirmRefusal> {
    if !cfg!(feature = "update-canary-confirm-slot") {
        let running = running.ok_or(ConfirmRefusal::UnknownRunning)?;
        match recorded {
            Some(mark) if mark != (meta.active_slot, meta.boot_count) => return Err(ConfirmRefusal::RecordMoved),
            None if meta.active_slot != running => {
                return Err(ConfirmRefusal::WrongSlot { running, record: meta.active_slot });
            }
            _ => {}
        }
    }
    ota_mark_boot_good_pure(meta);
    if recorded.is_some() {
        meta.good = meta.good.saturating_add(1);
    }
    Ok(())
}

/// Why the kernel-only receive was refused before it touched the inactive slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecvRefusal {
    /// The active slot is on trial: the inactive one is what a rollback returns to.
    TrialPending,
    /// This boot is still unconfirmed. The install would move the record under a confirmation that has not happened.
    BootUnconfirmed,
    /// The slot that ran is not the record's active slot, so the inactive slot may be the image executing now.
    RecordNotRunning,
    /// The boot entry carries its own kernel and reads no slot: an installed image would never run.
    OwnKernel,
    /// The new boot selection could not be persisted.
    Storage,
    /// There is no boot record to go by ([`MetaLoss`]).
    NoRecord,
    /// The image was made ready for a slot that is not the one to write now: the record moved in between.
    NotInactive,
    /// Another install or a system update is writing the slot.
    Busy,
    /// The hardware floor is lost and this build then takes no update (`floor::OnLoss`), or none before a person's yes.
    FloorUnknown,
    /// A kernel alone has no epoch and this volume has an epoch floor: it takes a signed set.
    NoEpoch,
}

/// Would a kernel installed alone start? Its slot has no epoch, which [`ota_boot_floor_pure`] refuses over a floor where the
/// start is judged at all (`enforced`).
#[must_use]
pub const fn ota_kernel_alone_starts_pure(enforced: bool, min_sec_epoch: u32) -> bool {
    !enforced || min_sec_epoch == 0
}

/// The slot the kernel-only receive may replace ([`ota_free_slot_pure`]). Same guards as the system switch, except floors. Safe mode
/// never confirms, so that is not a reason to refuse. `fallback_present`: the inactive slot, `last_good`, still holds an
/// image; a trial with nothing to fall back to protects nothing, and the install is the way out.
pub fn ota_recv_allowed_pure(
    meta: &BootMeta,
    boot_unconfirmed: bool,
    max_attempts: u32,
    running: Option<u8>,
    fallback_present: bool,
) -> Result<u8, RecvRefusal> {
    if cfg!(feature = "update-canary-recv-guards") {
        return Ok(ota_inactive_slot_pure(meta.active_slot));
    }
    if meta.refused {
        return Err(RecvRefusal::NoRecord);
    }
    let free = ota_free_slot_pure(meta.active_slot, running).ok_or(RecvRefusal::RecordNotRunning)?;
    if meta.active_slot != meta.last_good && fallback_present {
        return Err(RecvRefusal::TrialPending);
    }
    if boot_unconfirmed && !ota_boot_exhausted(meta, max_attempts) {
        return Err(RecvRefusal::BootUnconfirmed);
    }
    Ok(free)
}

/// What a boot's slot attestation says about the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunningSlot {
    /// The loader named the slot and the record agrees.
    Attested(u8),
    /// The loader named a slot the record does not: the record is not what ran.
    Mismatch { loader: u8, record: u8 },
    /// The loader named nothing and this build says it always does. Treated as a mismatch.
    Missing(u8),
    /// The loader named nothing and the build does not require it. The record is all there is.
    Unattested(u8),
    /// Nothing says which slot ran: the boot entry carries its own kernel and no slot holds that image, or the loader
    /// named nothing outside a development build.
    Unnamed(u8),
}

impl RunningSlot {
    /// The record alone names the slot only where `silent_loader_trusted`.
    #[must_use]
    pub fn believed(self, silent_loader_trusted: bool) -> Self {
        match self {
            RunningSlot::Unattested(s) if !silent_loader_trusted && !cfg!(feature = "update-canary-silent-loader") => {
                RunningSlot::Unnamed(s)
            }
            r => r,
        }
    }

    /// The slot whose image the boot gate judges.
    #[must_use]
    pub fn slot(self) -> u8 {
        match self {
            RunningSlot::Attested(s) | RunningSlot::Unattested(s) | RunningSlot::Missing(s) | RunningSlot::Unnamed(s) => s,
            RunningSlot::Mismatch { loader, .. } => loader,
        }
    }

    /// Confirm the loader's slot when it matches the record, or the record's slot when attestation is optional and absent.
    #[must_use]
    pub fn confirmable(self) -> Option<u8> {
        match self {
            RunningSlot::Attested(s) | RunningSlot::Unattested(s) => Some(s),
            RunningSlot::Mismatch { .. } | RunningSlot::Missing(_) => None,
            RunningSlot::Unnamed(s) => cfg!(feature = "update-canary-own-kernel").then_some(s),
        }
    }
}

/// The slot of a kernel the boot entry carried itself, by content: the record's slot first, so identical images count as
/// the one the record names.
#[must_use]
pub fn ota_own_kernel_slot_pure(record_active: u8, mut holds_it: impl FnMut(u8) -> bool) -> Option<u8> {
    [record_active, SLOT_A, SLOT_B, SLOT_R].into_iter().find(|&s| holds_it(s))
}

/// The record and the slot a start's signed set is judged by. A kernel the boot entry carried, found in the slot the record
/// does not name, is one a repair was cut before it replaced: it runs with the set of its own slot. Recovery's is none of those.
#[must_use]
pub fn ota_own_set_pure(mut meta: BootMeta, running: RunningSlot, own_kernel: bool) -> (BootMeta, RunningSlot) {
    match running {
        RunningSlot::Mismatch { loader, .. } if own_kernel && !meta.refused && loader != SLOT_R => {
            meta.active_slot = loader;
            (meta, RunningSlot::Attested(loader))
        }
        _ => (meta, running),
    }
}

/// Compare the loader's slot with `active_slot`. `require` means this build's loader always names it.
#[must_use]
pub fn ota_running_slot_pure(record_active: u8, loader: Option<u8>, require: bool) -> RunningSlot {
    match loader {
        None if require => RunningSlot::Missing(record_active),
        None => RunningSlot::Unattested(record_active),
        Some(l) if l == record_active || cfg!(feature = "update-canary-running-slot") => RunningSlot::Attested(record_active),
        Some(l) => RunningSlot::Mismatch { loader: l, record: record_active },
    }
}

/// With no record to go by, does this boot send the next one to recovery? Only where a loader that reads the plain file
/// ran another slot, and only once: when that file (`plain`) already named recovery, the loader could not start it.
/// **Canary:** `update-canary-lost-steer` asks again on every boot.
#[must_use]
pub fn ota_lost_record_steers_pure(refused: bool, attested: RunningSlot, plain: Option<u8>) -> bool {
    refused
        && matches!(attested, RunningSlot::Mismatch { loader, .. } if loader != SLOT_R)
        && (plain != Some(SLOT_R) || cfg!(feature = "update-canary-lost-steer"))
}

/// `azos.slot=a|b|r` on the command line. The last occurrence wins.
#[must_use]
pub fn ota_loader_slot_pure(cmdline: &[u8]) -> Option<u8> {
    let mut found = None;
    for w in cmdline.split(|&b| b == b' ' || b == 0) {
        if let Some(v) = w.strip_prefix(b"azos.slot=") {
            found = match v {
                b"a" => Some(SLOT_A),
                b"b" => Some(SLOT_B),
                b"r" => Some(SLOT_R),
                _ => None,
            };
        }
    }
    found
}

/// Why a verified slot is refused at boot although its signature holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootFloorRefusal {
    /// The kernel's signed `fw_version` is below `min_fw_version`.
    FwBelowFloor { fw_version: u32, floor: u32 },
    /// The slot's signed set has an epoch below `min_sec_epoch`, or it has none (0).
    EpochBelowFloor { epoch: u32, floor: u32 },
}

/// Floors a recovery boot can still read while BOOTMETA is refused: key chain, hardware epoch, recovery image version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct KnownFloors {
    pub fw_version: u32,
    pub sec_epoch: u32,
    pub key_epoch: u32,
    pub key_seq: u32,
    pub mod_key_epoch: u32,
}

/// Why a repair was not made. The first four and `Medium` are of this volume's BOOTMETA and write nothing; the others, and
/// `Storage`, are of the system of another disk ([`crate::repair`]), whose records add 16.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairRefusal {
    /// BOOTMETA is not refused: an ordinary write keeps it.
    NotRefused = 1,
    /// Not running the recovery slot: only the signed recovery image repairs.
    NotRecovery = 2,
    /// The record would hold a floor below one the boot can still read.
    FloorLowered = 3,
    /// A floor could not be read, or what was written did not read back.
    Storage = 4,
    /// No slot of that disk is signed by a key this start trusts: another owner's, or no system of this kind.
    OtherKey = 5,
    /// Its boot record is lost, and no TPM vouches for its floors.
    RecordLost = 6,
    /// Its boot record is of another version.
    OtherFormat = 7,
    /// Its floors are not the ones the TPM vouches for, an old copy was put back, and the TPM takes no others: its owner has a
    /// password, or it vouches for another volume of this machine.
    NotVouched = 8,
    /// The TPM does not say its floors in this start.
    FloorUnknown = 9,
    /// Its update keys were changed by records the medium does not have.
    KeyRecords = 10,
    /// The set to repair with is older than that disk's floors.
    Older = 11,
    /// The set to repair with cannot be used: [`crate::update::Refusal`] says why.
    Set = 12,
    /// The set to repair with is not of the kernel that runs, or carries no application that starts it.
    OtherSystem = 13,
    /// The disk has no FAT32 partition that can be written, or another volume has its place.
    Volume = 14,
    /// The disk is not the one the person was asked about any more, or the yes was too old.
    Changed = 15,
    /// This start is a recovery medium's: the TPM would vouch for the medium's floors, and the machine's own disk would count as
    /// an old copy.
    Medium = 32,
}

/// The record a recovery boot writes over a refused BOOTMETA: this format, recovery active and last good, floors at
/// what the boot can still read.
#[must_use]
pub const fn ota_repair_meta_pure(known: &KnownFloors) -> BootMeta {
    let mut m = BootMeta::default();
    m.active_slot = SLOT_R;
    m.last_good = SLOT_R;
    m.min_fw_version = known.fw_version;
    m.min_sec_epoch = known.sec_epoch;
    m.min_key_epoch = known.key_epoch;
    m.min_key_seq = known.key_seq;
    m.min_mod_key_epoch = known.mod_key_epoch;
    m
}

/// May `meta` replace a refused BOOTMETA? Only on the recovery slot, with no floor below what the boot can still read.
/// **Canary:** `update-canary-repair-floor` skips the floor rule.
pub fn ota_repair_allowed_pure(refused: bool, running: Option<u8>, meta: &BootMeta, known: &KnownFloors) -> Result<(), RepairRefusal> {
    if !refused {
        return Err(RepairRefusal::NotRefused);
    }
    if running != Some(SLOT_R) {
        return Err(RepairRefusal::NotRecovery);
    }
    let kept = meta.min_fw_version >= known.fw_version
        && meta.min_sec_epoch >= known.sec_epoch
        && meta.min_key_epoch >= known.key_epoch
        && meta.min_key_seq >= known.key_seq
        && meta.min_mod_key_epoch >= known.mod_key_epoch;
    if !kept && !cfg!(feature = "update-canary-repair-floor") {
        return Err(RepairRefusal::FloorLowered);
    }
    Ok(())
}

/// Anti-rollback floors at boot of a verified slot. A volume writer can put an older signed image back without
/// installing it. A slot of unknown epoch (0) clears no epoch floor but 0. Recovery is exempt.
pub fn ota_boot_floor_pure(
    slot: u8,
    fw_version: u32,
    slot_epoch: u32,
    min_fw_version: u32,
    min_sec_epoch: u32,
) -> Result<(), BootFloorRefusal> {
    if slot == SLOT_R || cfg!(feature = "update-canary-boot-floor") {
        return Ok(());
    }
    if !ota_check_rollback_pure(fw_version, min_fw_version) {
        return Err(BootFloorRefusal::FwBelowFloor { fw_version, floor: min_fw_version });
    }
    if !ota_check_rollback_pure(slot_epoch, min_sec_epoch) {
        return Err(BootFloorRefusal::EpochBelowFloor { epoch: slot_epoch, floor: min_sec_epoch });
    }
    Ok(())
}

// REQ-014
/// The active slot's own epoch, never `min_sec_epoch`: that field is CRC-only. `ota_mark_boot_good_pure` raises the
/// volume floor to it. The hardware floor takes the epoch the boot verified (`crate::slots::ota_retain_verified_epoch`).
#[must_use]
pub fn ota_confirmed_epoch(meta: &BootMeta) -> u32 {
    meta.slot_sec_epoch(meta.active_slot)
}

// REQ-006
/// `incoming_version` is installable at or above `min_fw_version`, which [`ota_mark_boot_good_pure`] advances.
#[must_use]
pub fn ota_check_rollback_pure(incoming_version: u32, min_fw_version: u32) -> bool {
    incoming_version >= min_fw_version
}

/// Numbers a verified staged set records. Every field comes from the signed manifest or bytes hashed against it, never
/// from the sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedSet {
    /// The kernel's firmware version, bound into the signed manifest.
    pub fw_version: u32,
    /// The manifest's `sec_epoch`.
    pub sec_epoch: u32,
    /// The manifest's `issued`.
    pub issued: u32,
    /// Length of the kernel image in bytes.
    pub kernel_size: u32,
    /// CRC-32 of the kernel image.
    pub kernel_crc: u32,
}

/// Why the switch was refused. BOOTMETA is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchRefusal {
    /// Staged into a slot that is not the inactive one. It would replace the running system.
    NotInactive,
    /// An earlier switch is still on trial. The inactive slot is the way back.
    TrialPending,
    /// `sec_epoch` is below the floor.
    BelowEpochFloor { epoch: u32, floor: u32 },
    /// The kernel's version is below `min_fw_version`.
    BelowFwFloor { fw_version: u32, floor: u32 },
}

/// May an update target the inactive slot? Shared by the early refusal and the switch.
pub fn ota_update_allowed_pure(
    meta: &BootMeta,
    fw_version: u32,
    sec_epoch: u32,
) -> Result<u8, SwitchRefusal> {
    if meta.active_slot != meta.last_good {
        return Err(SwitchRefusal::TrialPending);
    }
    if !cfg!(feature = "update-canary-epoch") && !ota_check_rollback_pure(sec_epoch, meta.min_sec_epoch) {
        return Err(SwitchRefusal::BelowEpochFloor { epoch: sec_epoch, floor: meta.min_sec_epoch });
    }
    if !ota_check_rollback_pure(fw_version, meta.min_fw_version) {
        return Err(SwitchRefusal::BelowFwFloor { fw_version, floor: meta.min_fw_version });
    }
    Ok(ota_inactive_slot_pure(meta.active_slot))
}

/// Select the staged set and advance `min_issued` in one BOOTMETA record. Confirmation updates the firmware and
/// system epoch floors and `last_good`.
pub fn ota_switch_pure(meta: &mut BootMeta, target: u8, set: &StagedSet) -> Result<(), SwitchRefusal> {
    let inactive = ota_update_allowed_pure(meta, set.fw_version, set.sec_epoch)?;
    if target != inactive {
        return Err(SwitchRefusal::NotInactive);
    }
    meta.active_slot = target;
    meta.boot_count = 0;
    meta.min_issued = meta.min_issued.max(set.issued);
    // The verdict about the slot's previous occupant no longer describes it.
    meta.clear_slot_bad(target);
    if target == SLOT_A {
        meta.fw_version_a = set.fw_version;
        meta.authenticated_fw_version_a = set.fw_version;
        meta.sec_epoch_a = set.sec_epoch;
        meta.image_size_a = set.kernel_size;
        meta.image_crc_a = set.kernel_crc;
    } else {
        meta.fw_version_b = set.fw_version;
        meta.authenticated_fw_version_b = set.fw_version;
        meta.sec_epoch_b = set.sec_epoch;
        meta.image_size_b = set.kernel_size;
        meta.image_crc_b = set.kernel_crc;
    }
    Ok(())
}

/// Record a kernel-only install and make `target` active. An unverified install keeps the slot's last authenticated version.
/// The slot's `sec_epoch` is cleared: the old set is no longer this kernel's, and a stale epoch would raise the floor.
pub fn ota_kernel_install_pure(
    meta: &mut BootMeta,
    target: u8,
    fw_version: u32,
    authenticated: Option<u32>,
    image_size: u32,
    image_crc: u32,
) {
    meta.active_slot = target;
    meta.boot_count = 0;
    // The verdict about the slot's previous occupant no longer describes it.
    meta.clear_slot_bad(target);
    // The canary keeps the old epoch. `kernel_install_resets_the_epoch` goes red with it.
    let epoch = if cfg!(feature = "update-canary-stale-epoch") { None } else { Some(0) };
    if target == SLOT_A {
        meta.fw_version_a = fw_version;
        if let Some(v) = authenticated {
            meta.authenticated_fw_version_a = v;
        }
        if let Some(e) = epoch {
            meta.sec_epoch_a = e;
        }
        meta.image_size_a = image_size;
        meta.image_crc_a = image_crc;
    } else {
        meta.fw_version_b = fw_version;
        if let Some(v) = authenticated {
            meta.authenticated_fw_version_b = v;
        }
        if let Some(e) = epoch {
            meta.sec_epoch_b = e;
        }
        meta.image_size_b = image_size;
        meta.image_crc_b = image_crc;
    }
}

/// One BOOTMETA record: fields, `seq`, and a CRC over every byte before `crc=`.
/// Two files; a write hits the older one. Power loss leaves the other intact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootMetaRecord {
    pub meta: BootMeta,
    pub seq:  u32,
}

impl BootMetaRecord {
    /// Empty record. The stand-in when neither file is valid.
    #[must_use]
    pub const fn default() -> Self {
        BootMetaRecord { meta: BootMeta::default(), seq: 0 }
    }
}

fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// The newer serial number wins. A tie keeps `a`. `None` is missing or a bad CRC.
#[must_use]
pub fn ota_pick_boot_meta_record(
    a: Option<BootMetaRecord>,
    b: Option<BootMetaRecord>,
) -> Option<BootMetaRecord> {
    match (a, b) {
        (Some(ra), Some(rb)) => {
            if seq_after(rb.seq, ra.seq) { Some(rb) } else { Some(ra) }
        }
        (Some(r), None) | (None, Some(r)) => Some(r),
        (None, None) => None,
    }
}

/// Where the next write goes: the older file, or the invalid one, so a torn write leaves the newer record.
#[must_use]
pub fn ota_pick_meta_write_slot(
    a: Option<BootMetaRecord>,
    b: Option<BootMetaRecord>,
) -> u8 {
    match (a, b) {
        (None, _) => SLOT_A,
        (_, None) => SLOT_B,
        (Some(ra), Some(rb)) => {
            if ra.seq == rb.seq || seq_after(rb.seq, ra.seq) { SLOT_A } else { SLOT_B }
        },
    }
}

/// Next `seq`. No record yet starts at 1. Wraps in the same space as record selection.
#[must_use]
pub fn ota_next_seq(current: Option<BootMetaRecord>) -> u32 {
    current.map_or(1, |r| r.seq.wrapping_add(1))
}

/// What reading a file of the boot volume gave. A failed read is never told as a shorter file or a missing one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileRead {
    /// The directory was read and does not name it.
    Absent,
    /// This many bytes, up to the buffer's length.
    Read(usize),
    /// The volume, the directory or the file could not be read.
    Unreadable,
}

/// Fill `out` from `next`, which gives 0 at the end of the file. **Canary:** `update-canary-prefix-read` keeps what came
/// before an error.
pub fn read_whole<E>(out: &mut [u8], mut next: impl FnMut(&mut [u8]) -> Result<usize, E>) -> FileRead {
    let mut n = 0;
    while n < out.len() {
        match next(&mut out[n..]) {
            Ok(0) => break,
            Ok(k) => n = (n + k).min(out.len()),
            Err(_) if cfg!(feature = "update-canary-prefix-read") => break,
            Err(_) => return FileRead::Unreadable,
        }
    }
    FileRead::Read(n)
}

/// A slot's signature sidecar as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidecarFile {
    /// No sidecar, or an empty one: the slot is not signed.
    Absent,
    /// Whether the slot is signed is not known.
    Unreadable,
    Bytes(usize),
}

/// **Canary:** `update-canary-sidecar-unread` takes an unreadable sidecar for none.
pub fn ota_sidecar_read(read: FileRead) -> SidecarFile {
    match read {
        FileRead::Absent | FileRead::Read(0) => SidecarFile::Absent,
        FileRead::Read(n) => SidecarFile::Bytes(n),
        FileRead::Unreadable if cfg!(feature = "update-canary-sidecar-unread") => SidecarFile::Absent,
        FileRead::Unreadable => SidecarFile::Unreadable,
    }
}

/// One of `BOOTMETA.A`/`.B` as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaFile {
    /// No such file.
    Absent,
    /// It could not be read: what it holds, floors included, is unknown.
    Unreadable,
    /// Cut or torn (no `crc=` line, or the CRC does not hold): the next write may replace it.
    Unusable,
    /// A record of this build's format.
    Record(BootMetaRecord),
    /// A record this build cannot rewrite whole: another `format=` than [`BOOTMETA_FORMAT`], more unknown lines than
    /// [`META_KEPT_MAX`], or a longer file than it reads. Never overwritten and never read for floors.
    Refused,
}

impl MetaFile {
    /// The record, when it is one.
    #[must_use]
    pub const fn record(self) -> Option<BootMetaRecord> {
        match self {
            MetaFile::Record(r) => Some(r),
            _ => None,
        }
    }
}

/// [`read_boot_meta_file`] of a file read into `buf`.
#[must_use]
pub fn boot_meta_file(read: FileRead, buf: &[u8]) -> MetaFile {
    match read {
        FileRead::Absent => MetaFile::Absent,
        FileRead::Read(n) => read_boot_meta_file(buf.get(..n).unwrap_or_default()),
        FileRead::Unreadable => MetaFile::Unreadable,
    }
}

/// Read one BOOTMETA record file. **Canary:** `update-canary-kept-overflow` takes a record with too many unknown lines.
#[must_use]
pub fn read_boot_meta_file(data: &[u8]) -> MetaFile {
    let Some(prefix) = crc_checked_prefix(data) else {
        return if data.len() >= META_RECORD_MAX_BYTES { MetaFile::Refused } else { MetaFile::Unusable };
    };
    let mut kept = 0;
    let meta = read_meta_lines(prefix, |key, val| kept += key.len() + val.len() + "=\n".len());
    let fits = kept <= META_KEPT_MAX || cfg!(feature = "update-canary-kept-overflow");
    if !boot_meta_format_ok(prefix, false) || !fits {
        return MetaFile::Refused;
    }
    MetaFile::Record(BootMetaRecord { meta, seq: parse_seq_line(prefix) })
}

/// What the two record files hold together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaState {
    /// The newer record, whatever became of the other file: a raised floor is in both.
    Record(BootMetaRecord),
    /// Neither file holds one.
    Nothing,
    /// Neither gave one and one could not be read.
    Unreadable,
    /// A refused file: floors it may hold are unknown, so the state is refused whatever the other file holds.
    /// **Canary:** `update-canary-meta-refused-open` reads a refused file as an unusable one.
    Refused,
}

/// [`MetaState`] of `a` and `b`.
#[must_use]
pub fn ota_boot_meta_state(a: MetaFile, b: MetaFile) -> MetaState {
    let open = |f: MetaFile| if cfg!(feature = "update-canary-meta-refused-open") && f == MetaFile::Refused { MetaFile::Unusable } else { f };
    let (a, b) = (open(a), open(b));
    if a == MetaFile::Refused || b == MetaFile::Refused {
        return MetaState::Refused;
    }
    match ota_pick_boot_meta_record(a.record(), b.record()) {
        Some(r) => MetaState::Record(r),
        None if a == MetaFile::Unreadable || b == MetaFile::Unreadable => MetaState::Unreadable,
        None => MetaState::Nothing,
    }
}

/// Why the volume gives no boot record to go by. The state is then [`BootMeta::refused`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaLoss {
    /// A file of another format.
    Format = 1,
    /// No record, and a file that could not be read.
    Unreadable = 2,
    /// No record on a volume that is not a new one: deleted, or damaged past its CRC.
    Gone = 3,
    /// The TPM's anchor vouches for floors no file on the volume holds: replaced, deleted or damaged.
    Floors = 4,
}

/// The boot record to go by. `new_volume` is asked only when neither file holds a record or failed to read.
/// **Canary:** `update-canary-meta-lost-open` reads a lost record as a new volume's.
pub fn ota_stored_meta_pure(a: MetaFile, b: MetaFile, new_volume: impl FnOnce() -> Option<BootMeta>) -> Result<BootMeta, MetaLoss> {
    let loss = match ota_boot_meta_state(a, b) {
        MetaState::Record(r) => return Ok(r.meta),
        MetaState::Refused => return Err(MetaLoss::Format),
        MetaState::Unreadable => MetaLoss::Unreadable,
        MetaState::Nothing => match new_volume() {
            Some(m) => return Ok(m),
            None => MetaLoss::Gone,
        },
    };
    if cfg!(feature = "update-canary-meta-lost-open") { Ok(BootMeta::default()) } else { Err(loss) }
}

/// The record a volume starts with when no boot has written one: the plain BOOTMETA of its recipe, which says
/// `factory=1`. The first record write replaces that file with a projection, which never says it, so neither damage nor
/// a deleted record looks like a new volume. `blank_is_new` (Kconfig `OTA_BLANK_BOOT_RECORD`) also takes a volume with no BOOTMETA at all.
/// **Canary:** `update-canary-factory-mark` asks for no mark.
#[must_use]
pub fn ota_new_volume_pure(plain: FileRead, buf: &[u8], blank_is_new: bool) -> Option<BootMeta> {
    let text = match plain {
        FileRead::Absent => return blank_is_new.then(BootMeta::default),
        FileRead::Read(n) => buf.get(..n)?,
        FileRead::Unreadable => return None,
    };
    let factory = line_value(text, b"factory=") == Some(b"1") || cfg!(feature = "update-canary-factory-mark");
    (factory && boot_meta_format_ok(text, false)).then(|| parse_boot_meta(text))
}

/// Which file the next record goes to, or `None` while a file is refused: a refused file is never overwritten.
#[must_use]
pub fn ota_meta_write_target(a: MetaFile, b: MetaFile) -> Option<u8> {
    match ota_boot_meta_state(a, b) {
        MetaState::Refused => None,
        _ => Some(ota_pick_meta_write_slot(a.record(), b.record())),
    }
}

/// Parse a record, or `None` when the file is unusable or refused.
#[must_use]
pub fn parse_boot_meta_record(data: &[u8]) -> Option<BootMetaRecord> {
    read_boot_meta_file(data).record()
}

/// The bytes above the `crc=` line when the CRC there holds over them.
fn crc_checked_prefix(data: &[u8]) -> Option<&[u8]> {
    // The CRC covers every byte before `crc=`, including the newline on the line above.
    let crc_start = find_crc_line_start(data)?;
    let prefix = &data[..crc_start];

    let val_start = crc_start + b"crc=".len();
    let mut val_end = val_start;
    while val_end < data.len() && data[val_end] != b'\n' && data[val_end] != b'\r' {
        val_end += 1;
    }
    let crc_field = &data[val_start..val_end];
    let stored_crc = parse_u32_hex_or_dec(crc_field);

    (crc32(prefix) == stored_crc).then_some(prefix)
}

/// Serialize a record with its CRC line. The `crc=` covers every preceding byte, so a torn write fails the check.
/// `current` is the file of the record it replaces, empty when there is none: the lines there that this build does not
/// know go into the new one, so an older slot erases no floor a newer one added.
pub fn serialize_boot_meta_record(rec: &BootMetaRecord, current: &[u8], buf: &mut [u8]) -> usize {
    let mut pos = 0;
    pos += write_kv_u32(buf, pos, b"format=", BOOTMETA_FORMAT);
    pos += write_kv_u32(buf, pos, b"seq=", rec.seq);
    pos += serialize_boot_meta_fields(&rec.meta, &mut buf[pos..]);
    pos += write_kept_lines(current, &mut buf[pos..]);

    let prefix_crc = crc32(&buf[..pos]);

    pos += write_kv_u32_hex(buf, pos, b"crc=", prefix_crc);
    pos
}

/// Offset of a line that starts with `crc=`. A `crc=` mid-line is not one.
fn find_crc_line_start(data: &[u8]) -> Option<usize> {
    let needle = b"crc=";
    let mut i = 0;
    while i < data.len() {
        let at_line_start = i == 0 || data[i - 1] == b'\n';
        if at_line_start && i + needle.len() <= data.len() && &data[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Pull the integer following `seq=` from the prefix. 0 if absent.
fn parse_seq_line(data: &[u8]) -> u32 {
    line_value(data, b"seq=").map_or(0, parse_u32_simple)
}

/// The value of the first line that starts with `key` (`key` ends in `=`).
fn line_value<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0;
    while i < data.len() {
        let at_line_start = i == 0 || data[i - 1] == b'\n';
        if at_line_start && data[i..].starts_with(key) {
            let start = i + key.len();
            let mut end = start;
            while end < data.len() && data[end] != b'\n' && data[end] != b'\r' {
                end += 1;
            }
            return Some(&data[start..end]);
        }
        i += 1;
    }
    None
}

/// The BOOTMETA layout this build reads. An unknown key is skipped; another `format` is not this layout.
pub const BOOTMETA_FORMAT: u32 = 1;

/// [`BOOTMETA_FORMAT`], with `format=` in canonical decimal (`01` is not `1`). A missing line is ok only when
/// `absent_ok`. **Canary:** `update-canary-bootmeta-format` reads every format.
#[must_use]
pub fn boot_meta_format_ok(data: &[u8], absent_ok: bool) -> bool {
    let canonical = |v: &[u8]| !v.is_empty() && v.len() <= 10 && v.iter().all(u8::is_ascii_digit) && (v[0] != b'0' || v.len() == 1);
    let known = |v: &[u8]| canonical(v) && parse_u32_simple(v) == BOOTMETA_FORMAT;
    cfg!(feature = "update-canary-bootmeta-format") || line_value(data, b"format=").map_or(absent_ok, known)
}

/// Parse a u32 from text that may be hex (`0x1234`) or decimal.
fn parse_u32_hex_or_dec(s: &[u8]) -> u32 {
    let mut s = s;
    while !s.is_empty() && (s[0] == b' ' || s[0] == b'\t') { s = &s[1..]; }
    if s.len() >= 2 && s[0] == b'0' && (s[1] == b'x' || s[1] == b'X') {
        let mut v = 0u32;
        let hex = &s[2..];
        for &b in hex {
            let d = match b {
                b'0'..=b'9' => u32::from(b - b'0'),
                b'a'..=b'f' => u32::from(b - b'a' + 10),
                b'A'..=b'F' => u32::from(b - b'A' + 10),
                _ => break,
            };
            v = v.wrapping_mul(16).wrapping_add(d);
        }
        v
    } else {
        parse_u32_simple(s)
    }
}

fn write_kv_u32_hex(buf: &mut [u8], pos: usize, key: &[u8], val: u32) -> usize {
    // "0x" plus 8 hex digits.
    let mut hex_buf = [0u8; 10];
    hex_buf[0] = b'0';
    hex_buf[1] = b'x';
    for i in 0..8 {
        let nibble = ((val >> ((7 - i) * 4)) & 0xF) as u8;
        hex_buf[2 + i] = if nibble < 10 { b'0' + nibble } else { b'a' + nibble - 10 };
    }
    write_kv(buf, pos, key, &hex_buf)
}

/// CRC-32 (IEEE 802.3), bit at a time, no table.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// CRC-32 fed a chunk at a time. Same polynomial as [`crc32`].
pub struct Crc32State {
    crc: u32,
}

impl Default for Crc32State {
    fn default() -> Self { Self::new() }
}

impl Crc32State {
    /// Accumulator before any bytes.
    #[must_use]
    pub const fn new() -> Self {
        Crc32State { crc: 0xFFFF_FFFF }
    }

    /// Fold `data` into the accumulator.
    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.crc ^= u32::from(byte);
            for _ in 0..8 {
                if self.crc & 1 != 0 {
                    self.crc = (self.crc >> 1) ^ 0xEDB8_8320;
                } else {
                    self.crc >>= 1;
                }
            }
        }
    }

    /// The CRC so far. Does not consume the accumulator.
    #[must_use]
    pub fn finalize(&self) -> u32 {
        !self.crc
    }
}

/// Boot metadata from INI text. Unknown keys are skipped. Missing keys stay 0.
#[must_use]
pub fn parse_boot_meta(data: &[u8]) -> BootMeta {
    read_meta_lines(data, |_, _| {})
}

/// [`parse_boot_meta`], handing `unknown` the key and value of every line this build has no field for.
fn read_meta_lines(data: &[u8], mut unknown: impl FnMut(&[u8], &[u8])) -> BootMeta {
    let mut meta = BootMeta::default();

    let mut i = 0;
    while i < data.len() {
        while i < data.len() && (data[i] == b'\n' || data[i] == b'\r'
                                  || data[i] == b' ' || data[i] == b'\t') {
            i += 1;
        }
        if i >= data.len() { break; }
        if data[i] == b'#' {
            while i < data.len() && data[i] != b'\n' { i += 1; }
            continue;
        }

        let key_start = i;
        while i < data.len() && data[i] != b'=' && data[i] != b'\n' { i += 1; }
        if i >= data.len() || data[i] != b'=' { continue; }
        let key = &data[key_start..i];
        i += 1;

        let val_start = i;
        while i < data.len() && data[i] != b'\n' && data[i] != b'\r' { i += 1; }
        let val = &data[val_start..i];

        if !take_meta_line(&mut meta, key, val) {
            unknown(key, val);
        }
    }

    meta
}

/// Store one line in `meta`. `false` when this build keeps nothing of it: an unknown key, or a module floor past
/// [`MOD_FLOORS_MAX`].
fn take_meta_line(meta: &mut BootMeta, key: &[u8], val: &[u8]) -> bool {
    match key {
        b"active_slot" => meta.active_slot = parse_slot_char(val),
        b"good" => meta.good = parse_u32_simple(val),
        b"packages" => meta.packages = parse_u32_simple(val),
        b"pkg_log" => meta.pkg_log = parse_u32_simple(val),
        b"pkg_out" => meta.pkg_out = parse_u32_simple(val) != 0,
        b"boot_count" => meta.boot_count = parse_u32_simple(val),
        b"last_good" => meta.last_good = parse_slot_char(val),
        b"fw_version_a" => meta.fw_version_a = parse_u32_simple(val),
        b"fw_version_b" => meta.fw_version_b = parse_u32_simple(val),
        b"fw_version_r" => meta.fw_version_r = parse_u32_simple(val),
        b"image_size_a" => meta.image_size_a = parse_u32_simple(val),
        b"image_size_b" => meta.image_size_b = parse_u32_simple(val),
        b"image_size_r" => meta.image_size_r = parse_u32_simple(val),
        b"image_crc_a" => meta.image_crc_a = parse_u32_simple(val),
        b"image_crc_b" => meta.image_crc_b = parse_u32_simple(val),
        b"image_crc_r" => meta.image_crc_r = parse_u32_simple(val),
        b"min_fw_version" => meta.min_fw_version = parse_u32_simple(val),
        b"auth_fw_version_a" => meta.authenticated_fw_version_a = parse_u32_simple(val),
        b"auth_fw_version_b" => meta.authenticated_fw_version_b = parse_u32_simple(val),
        b"sec_epoch_a" => meta.sec_epoch_a = parse_u32_simple(val),
        b"sec_epoch_b" => meta.sec_epoch_b = parse_u32_simple(val),
        b"min_sec_epoch" => meta.min_sec_epoch = parse_u32_simple(val),
        b"min_key_epoch" => meta.min_key_epoch = parse_u32_simple(val),
        b"min_key_seq" => meta.min_key_seq = parse_u32_simple(val),
        b"min_issued" => meta.min_issued = parse_u32_simple(val),
        b"min_mod_key_epoch" => meta.min_mod_key_epoch = parse_u32_simple(val),
        b"bad_slots" => {
            // Mask to the three slot bits. Saturating parse plus `as u8` would keep 255, which nothing clears.
            const ALL_SLOT_BITS: u32 = (1 << SLOT_A) | (1 << SLOT_B) | (1 << SLOT_R);
            meta.bad_slots = (parse_u32_simple(val) & ALL_SLOT_BITS) as u8;
        }
        b"undone" => meta.undone = Undone::of(parse_u32_simple(val)),
        // Read elsewhere, and never copied: a second `crc=` breaks the record, and `factory=1` in a projection makes a
        // used volume look new.
        b"format" | b"seq" | b"crc" | b"factory" => {}
        _ => {
            if let Some(name) = key.strip_prefix(b"azfloor.") {
                return meta.raise_mod_floor(name, parse_u32_simple(val)).is_ok();
            }
            if cfg!(feature = "update-canary-bootmeta-unknown-key") {
                meta.boot_count = u32::MAX;
            }
            return false;
        }
    }
    true
}

/// Copy into `buf` the lines of the record file `current` that this build does not know. Only what its CRC covers.
/// **Canary:** `update-canary-kept-dropped` copies none.
fn write_kept_lines(current: &[u8], buf: &mut [u8]) -> usize {
    let mut pos = 0;
    let covered = crc_checked_prefix(current).filter(|_| !cfg!(feature = "update-canary-kept-dropped"));
    read_meta_lines(covered.unwrap_or_default(), |key, val| {
        let len = key.len() + "=".len() + val.len() + "\n".len();
        if let Some(line) = buf.get_mut(pos..pos + len) {
            line[..key.len()].copy_from_slice(key);
            line[key.len()] = b'=';
            line[key.len() + 1..len - 1].copy_from_slice(val);
            line[len - 1] = b'\n';
            pos += len;
        }
    });
    pos
}

/// The plain projection: INI text, `format=` first, with the unknown lines of `current` as
/// [`serialize_boot_meta_record`] keeps them. Bytes written. A short buffer writes nothing for the field that did not fit.
pub fn serialize_boot_meta(meta: &BootMeta, current: &[u8], buf: &mut [u8]) -> usize {
    let mut pos = write_kv_u32(buf, 0, b"format=", BOOTMETA_FORMAT);
    pos += serialize_boot_meta_fields(meta, &mut buf[pos..]);
    pos + write_kept_lines(current, &mut buf[pos..])
}

fn serialize_boot_meta_fields(meta: &BootMeta, buf: &mut [u8]) -> usize {
    let mut pos = 0;

    pos += write_kv(buf, pos, b"active_slot=", slot_char(meta.active_slot));
    pos += write_kv_u32(buf, pos, b"boot_count=", meta.boot_count);
    pos += write_kv_u32(buf, pos, b"good=", meta.good);
    if meta.packages != 0 {
        pos += write_kv_u32(buf, pos, b"packages=", meta.packages);
        pos += write_kv_u32(buf, pos, b"pkg_out=", u32::from(meta.pkg_out));
    }
    // Without packages too: the last removal leaves the journal its length, and a record that does not read back is refused.
    if meta.pkg_log != 0 {
        pos += write_kv_u32(buf, pos, b"pkg_log=", meta.pkg_log);
    }
    pos += write_kv(buf, pos, b"last_good=", slot_char(meta.last_good));
    pos += write_kv_u32(buf, pos, b"fw_version_a=", meta.fw_version_a);
    pos += write_kv_u32(buf, pos, b"fw_version_b=", meta.fw_version_b);
    pos += write_kv_u32(buf, pos, b"fw_version_r=", meta.fw_version_r);
    pos += write_kv_u32(buf, pos, b"image_size_a=", meta.image_size_a);
    pos += write_kv_u32(buf, pos, b"image_size_b=", meta.image_size_b);
    pos += write_kv_u32(buf, pos, b"image_size_r=", meta.image_size_r);
    pos += write_kv_u32(buf, pos, b"image_crc_a=", meta.image_crc_a);
    pos += write_kv_u32(buf, pos, b"image_crc_b=", meta.image_crc_b);
    pos += write_kv_u32(buf, pos, b"image_crc_r=", meta.image_crc_r);
    pos += write_kv_u32(buf, pos, b"min_fw_version=", meta.min_fw_version);
    pos += write_kv_u32(buf, pos, b"auth_fw_version_a=", meta.authenticated_fw_version_a);
    pos += write_kv_u32(buf, pos, b"auth_fw_version_b=", meta.authenticated_fw_version_b);
    pos += write_kv_u32(buf, pos, b"sec_epoch_a=", meta.sec_epoch_a);
    pos += write_kv_u32(buf, pos, b"sec_epoch_b=", meta.sec_epoch_b);
    pos += write_kv_u32(buf, pos, b"min_sec_epoch=", meta.min_sec_epoch);
    if meta.min_key_epoch != 0 {
        pos += write_kv_u32(buf, pos, b"min_key_epoch=", meta.min_key_epoch);
    }
    if meta.min_key_seq != 0 {
        pos += write_kv_u32(buf, pos, b"min_key_seq=", meta.min_key_seq);
    }
    if meta.min_issued != 0 {
        pos += write_kv_u32(buf, pos, b"min_issued=", meta.min_issued);
    }
    if meta.min_mod_key_epoch != 0 {
        pos += write_kv_u32(buf, pos, b"min_mod_key_epoch=", meta.min_mod_key_epoch);
    }
    for f in meta.mod_floors.iter().filter(|f| !f.name().is_empty()) {
        let mut key = [0u8; 8 + MOD_FLOOR_NAME_MAX + 1];
        let n = f.name().len();
        key[..8].copy_from_slice(b"azfloor.");
        key[8..8 + n].copy_from_slice(f.name());
        key[8 + n] = b'=';
        pos += write_kv_u32(buf, pos, &key[..9 + n], f.epoch);
    }
    pos += write_kv_u32(buf, pos, b"bad_slots=", u32::from(meta.bad_slots));
    if let Some(why) = meta.undone {
        pos += write_kv_u32(buf, pos, b"undone=", why as u32);
    }

    pos
}

/// `a`, `r`, or `b` for every other code, so a corrupt slot is not written as recovery.
fn slot_char(slot: u8) -> &'static [u8] {
    match slot {
        SLOT_A => b"a",
        SLOT_R => b"r",
        _      => b"b",
    }
}

/// `a`/`b`/`r`, either case. Missing or unknown is [`SLOT_A`], which is also what a pre-recovery file parses as.
fn parse_slot_char(val: &[u8]) -> u8 {
    if val == b"b" || val == b"B" {
        SLOT_B
    } else if val == b"r" || val == b"R" {
        SLOT_R
    } else {
        SLOT_A
    }
}

#[inline]
pub(crate) fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub(crate) fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    let b = v.to_le_bytes();
    buf[off]     = b[0];
    buf[off + 1] = b[1];
    buf[off + 2] = b[2];
    buf[off + 3] = b[3];
}

fn write_kv(buf: &mut [u8], pos: usize, key: &[u8], val: &[u8]) -> usize {
    let needed = key.len() + val.len() + 1;
    if pos + needed > buf.len() { return 0; }
    buf[pos..pos + key.len()].copy_from_slice(key);
    let p = pos + key.len();
    buf[p..p + val.len()].copy_from_slice(val);
    buf[p + val.len()] = b'\n';
    needed
}

pub(crate) fn write_kv_u32(buf: &mut [u8], pos: usize, key: &[u8], val: u32) -> usize {
    let mut num_buf = [0u8; 10];
    let num_len = fmt_u32_to_buf(val, &mut num_buf);
    write_kv(buf, pos, key, &num_buf[..num_len])
}

fn fmt_u32_to_buf(mut val: u32, buf: &mut [u8; 10]) -> usize {
    if val == 0 {
        buf[0] = b'0';
        return 1;
    }
    let mut i = 10;
    while val > 0 {
        i -= 1;
        #[allow(clippy::cast_possible_truncation, reason = "val % 10 fits in u8")]
        let digit = (val % 10) as u8;
        buf[i] = b'0' + digit;
        val /= 10;
    }
    let len = 10 - i;
    buf.copy_within(i..10, 0);
    len
}

pub(crate) fn parse_u32_simple(s: &[u8]) -> u32 {
    let mut v = 0u32;
    for &b in s {
        if !b.is_ascii_digit() { break; }
        v = v.saturating_mul(10).saturating_add(u32::from(b - b'0'));
    }
    v
}

// A delta patches the running slot's bundle. The patch is not signed; the manifest inside the result is.
// Checks run before anything is written. They save flash writes and are not the trust decision.
// Little-endian head: magic, format, flags, length and SHA-256 of the base, the same of the result, COPY or INSERT ops.

/// "AZDL": AzOS delta.
pub const DELTA_MAGIC: [u8; 4] = *b"AZDL";
/// The delta format this build reads: its major.
pub const DELTA_FORMAT: u16 = 1;
/// The delta format's minor: the additions since its major.
pub const DELTA_FORMAT_MINOR: u16 = 0;
/// Bytes of the delta head.
pub const DELTA_HEAD_LEN: usize = 80;
/// Bytes of a COPY op: tag, source offset, length.
pub const DELTA_COPY_LEN: usize = 9;
/// Bytes of an INSERT op before its data: tag, length.
pub const DELTA_INSERT_LEN: usize = 5;
pub const DELTA_OP_COPY: u8 = 1;
pub const DELTA_OP_INSERT: u8 = 2;

/// Why a delta was refused. The first check that failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeltaError {
    /// Shorter than its own head.
    Truncated,
    /// Not a delta, or one of a format this build does not read.
    Format,
    /// The result is larger than the device accepts, or empty.
    TooLarge,
    /// The base is not as long as the delta was made against.
    BaseLength,
    /// The base is not the bytes the delta was made against.
    BaseHash,
    /// An op is malformed or reaches outside the base, or the ops do not end
    /// exactly at the result's length and the delta's end.
    Op,
    /// The ops produce something other than the result the head names.
    ResultHash,
    /// Reading the base or the delta failed.
    Io,
}

impl DeltaError {
    /// Refusal as a number, 1 for the first variant, in declaration order.
    pub const fn code(self) -> u64 {
        match self {
            DeltaError::Truncated => 1,
            DeltaError::Format => 2,
            DeltaError::TooLarge => 3,
            DeltaError::BaseLength => 4,
            DeltaError::BaseHash => 5,
            DeltaError::Op => 6,
            DeltaError::ResultHash => 7,
            DeltaError::Io => 8,
        }
    }
}

fn delta_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Read exactly `buf.len()` bytes at `off`.
fn read_exact<R: Source>(src: &mut R, off: u64, buf: &mut [u8]) -> Result<(), DeltaError> {
    let mut done = 0;
    while done < buf.len() {
        match src.read(off + done as u64, &mut buf[done..]) {
            Ok(0) | Err(_) => return Err(DeltaError::Io),
            Ok(n) => done += n,
        }
    }
    Ok(())
}

/// Where the reader is in the result and in the op it is inside.
#[derive(Clone, Copy)]
struct DeltaCursor {
    /// Result offset of the next byte.
    pos: u64,
    /// Offset in the delta of the next op's tag.
    dpos: u64,
    /// The current op reads from the delta (INSERT) rather than the base.
    insert: bool,
    /// Offset the current op's next byte is read from (base or delta).
    src: u64,
    /// Bytes the current op still yields.
    left: u32,
}

impl DeltaCursor {
    const START: DeltaCursor = DeltaCursor { pos: 0, dpos: DELTA_HEAD_LEN as u64, insert: false, src: 0, left: 0 };
}

/// `base` with `delta` applied. Reads are streamed. A read behind the cursor starts over, which the in-order stager
/// never does.
pub struct DeltaSource<B: Source, D: Source> {
    base: B,
    delta: D,
    base_len: u64,
    result_len: u32,
    cur: DeltaCursor,
}

impl<B: Source, D: Source> DeltaSource<B, D> {
    /// Check `delta` against `base`. `max_len` is the largest result accepted. Nothing is written.
    pub fn open(mut base: B, mut delta: D, max_len: u32, buf: &mut [u8]) -> Result<Self, DeltaError> {
        if buf.is_empty() {
            return Err(DeltaError::Io);
        }
        if delta.len() < DELTA_HEAD_LEN as u64 {
            return Err(DeltaError::Truncated);
        }
        let mut head = [0u8; DELTA_HEAD_LEN];
        read_exact(&mut delta, 0, &mut head)?;
        if head[..4] != DELTA_MAGIC || u16::from_le_bytes([head[4], head[5]]) != DELTA_FORMAT || head[6..8] != [0, 0] {
            return Err(DeltaError::Format);
        }
        let base_len = delta_u32(&head, 8);
        let result_len = delta_u32(&head, 44);
        if result_len == 0 || result_len > max_len {
            return Err(DeltaError::TooLarge);
        }
        if base.len() != u64::from(base_len) {
            return Err(DeltaError::BaseLength);
        }

        let mut sha = Sha256::new();
        let mut off = 0u64;
        while off < u64::from(base_len) {
            let want = buf.len().min((u64::from(base_len) - off) as usize);
            read_exact(&mut base, off, &mut buf[..want])?;
            sha.update(&buf[..want]);
            off += want as u64;
        }
        if !cfg!(feature = "update-canary-hash") && sha.finalize()[..] != head[12..44] {
            return Err(DeltaError::BaseHash);
        }

        let mut s = DeltaSource { base, delta, base_len: u64::from(base_len), result_len, cur: DeltaCursor::START };
        let mut sha = Sha256::new();
        let mut off = 0u64;
        while off < u64::from(result_len) {
            let n = s.read_at(off, buf)?;
            if n == 0 {
                return Err(DeltaError::Op);
            }
            sha.update(&buf[..n]);
            off += n as u64;
        }
        if s.cur.dpos != s.delta.len() || s.cur.left != 0 {
            return Err(DeltaError::Op);
        }
        if !cfg!(feature = "update-canary-hash") && sha.finalize()[..] != head[48..80] {
            return Err(DeltaError::ResultHash);
        }
        s.cur = DeltaCursor::START;
        Ok(s)
    }

    /// Load the next op into the cursor.
    fn fetch(&mut self) -> Result<(), DeltaError> {
        if self.cur.dpos >= self.delta.len() {
            return Err(DeltaError::Op);
        }
        let mut tag = [0u8; 1];
        read_exact(&mut self.delta, self.cur.dpos, &mut tag)?;
        let (insert, src, len, used) = match tag[0] {
            DELTA_OP_COPY => {
                let mut b = [0u8; DELTA_COPY_LEN - 1];
                read_exact(&mut self.delta, self.cur.dpos + 1, &mut b)?;
                let (src, len) = (u64::from(delta_u32(&b, 0)), delta_u32(&b, 4));
                if src + u64::from(len) > self.base_len {
                    return Err(DeltaError::Op);
                }
                (false, src, len, DELTA_COPY_LEN as u64)
            }
            DELTA_OP_INSERT => {
                let mut b = [0u8; DELTA_INSERT_LEN - 1];
                read_exact(&mut self.delta, self.cur.dpos + 1, &mut b)?;
                let len = delta_u32(&b, 0);
                let at = self.cur.dpos + DELTA_INSERT_LEN as u64;
                if at + u64::from(len) > self.delta.len() {
                    return Err(DeltaError::Op);
                }
                (true, at, len, DELTA_INSERT_LEN as u64 + u64::from(len))
            }
            _ => return Err(DeltaError::Op),
        };
        if len == 0 || self.cur.pos + u64::from(len) > u64::from(self.result_len) {
            return Err(DeltaError::Op);
        }
        self.cur.insert = insert;
        self.cur.src = src;
        self.cur.left = len;
        self.cur.dpos += used;
        Ok(())
    }

    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, DeltaError> {
        if off >= u64::from(self.result_len) {
            return Ok(0);
        }
        if off < self.cur.pos {
            self.cur = DeltaCursor::START;
        }
        // Skip to `off` without reading what is skipped.
        while self.cur.pos < off {
            if self.cur.left == 0 {
                self.fetch()?;
            }
            let take = u64::from(self.cur.left).min(off - self.cur.pos) as u32;
            self.cur.src += u64::from(take);
            self.cur.left -= take;
            self.cur.pos += u64::from(take);
        }
        let mut n = 0;
        while n < buf.len() && self.cur.pos < u64::from(self.result_len) {
            if self.cur.left == 0 {
                self.fetch()?;
            }
            let take = (self.cur.left as usize).min(buf.len() - n);
            if self.cur.insert {
                read_exact(&mut self.delta, self.cur.src, &mut buf[n..n + take])?;
            } else {
                read_exact(&mut self.base, self.cur.src, &mut buf[n..n + take])?;
            }
            self.cur.src += take as u64;
            self.cur.left -= take as u32;
            self.cur.pos += take as u64;
            n += take;
        }
        Ok(n)
    }
}

impl<B: Source, D: Source> Source for DeltaSource<B, D> {
    fn len(&self) -> u64 {
        u64::from(self.result_len)
    }

    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr> {
        if off > u64::from(self.result_len) {
            return Err(IoErr::Io);
        }
        // A patch that changed under us fails as a short read. One that still decodes is caught by the stager's hash
        // against the manifest.
        self.read_at(off, buf).map_err(|_| IoErr::Io)
    }
}

/// The running slot's set, marker then parts, as a delta base. Reads are sequential, so a backward read reopens.
/// The manifest is verified on open. A base that is not the one the delta names fails [`DeltaError::BaseHash`].
pub struct SetBase<S: Store> {
    store: S,
    dir: &'static [u8],
    /// The marker's name, then the parts', NUL padded.
    names: [[u8; NAME_LEN]; MAX_PARTS + 1],
    sizes: [u32; MAX_PARTS + 1],
    files: usize,
    total: u64,
    /// The open stream: handle, index of its file, bytes consumed from it.
    open: Option<(crate::update::FileHandle, usize, u64)>,
}

impl<S: Store> SetBase<S> {
    /// The set directory of `slot` as a base. A kernel-only slot has no set, so the update must come whole.
    pub fn open(
        mut store: S,
        slot: u8,
        key: &impl azos_crypto::sig::TrustedKeys,
        mb: &mut [u8; MANIFEST_MAX],
        msg: &mut [u8; MSG_MAX],
    ) -> Result<Self, Refusal> {
        let dir = set_dir(slot).ok_or(Refusal::NotInactive)?;
        let mut path = [0u8; PATH_MAX];
        let h = store.open_read(join(&mut path, dir, MARKER)).map_err(|_| Refusal::NotStaged)?;
        let mut n = 0;
        let read = loop {
            if n == mb.len() {
                break match store.read(h, &mut [0u8; 1]) {
                    Ok(0) => Ok(()),
                    Ok(_) => Err(Refusal::Format),
                    Err(_) => Err(Refusal::NotStaged),
                };
            }
            match store.read(h, &mut mb[n..]) {
                Ok(0) => break Ok(()),
                Ok(k) => n += k,
                Err(_) => break Err(Refusal::NotStaged),
            }
        };
        let _ = store.close(h);
        read?;
        if Manifest::wire_len(&mb[..n]).ok_or(Refusal::Format)? != n {
            return Err(Refusal::Truncated);
        }
        let m = Manifest::parse(&mb[..n], key, msg)?;

        let mut b = SetBase {
            store,
            dir,
            names: [[0; NAME_LEN]; MAX_PARTS + 1],
            sizes: [0; MAX_PARTS + 1],
            files: 1,
            total: n as u64,
            open: None,
        };
        b.names[0][..MARKER.len()].copy_from_slice(MARKER);
        b.sizes[0] = n as u32;
        for p in m.parts() {
            b.names[b.files] = p.name;
            b.sizes[b.files] = p.size;
            b.total += u64::from(p.size);
            b.files += 1;
        }
        Ok(b)
    }

    fn close(&mut self) {
        if let Some((h, _, _)) = self.open.take() {
            let _ = self.store.close(h);
        }
    }

    /// Bytes from `off` out of the one file `off` is in.
    fn read_one(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr> {
        let mut start = 0u64;
        let mut i = 0;
        while i < self.files && off >= start + u64::from(self.sizes[i]) {
            start += u64::from(self.sizes[i]);
            i += 1;
        }
        if i == self.files {
            return Ok(0);
        }
        let at = off - start;

        if self.open.is_some_and(|(_, f, pos)| f != i || pos > at) {
            self.close();
        }
        if self.open.is_none() {
            let mut path = [0u8; PATH_MAX];
            let n = self.names[i].iter().position(|&c| c == 0).unwrap_or(NAME_LEN);
            let h = self.store.open_read(join(&mut path, self.dir, &self.names[i][..n]))?;
            self.open = Some((h, i, 0));
        }
        let Some((h, _, mut pos)) = self.open else { return Err(IoErr::Io) };
        let mut skip = [0u8; 64];
        let r = (|| {
            while pos < at {
                let want = skip.len().min((at - pos) as usize);
                match self.store.read(h, &mut skip[..want])? {
                    0 => return Err(IoErr::Io),
                    k => pos += k as u64,
                }
            }
            let want = buf.len().min((u64::from(self.sizes[i]) - at) as usize);
            let k = self.store.read(h, &mut buf[..want])?;
            pos += k as u64;
            // A file shorter than the manifest says is not the base.
            if k == 0 { Err(IoErr::Io) } else { Ok(k) }
        })();
        match r {
            Ok(k) => {
                self.open = Some((h, i, pos));
                Ok(k)
            }
            Err(e) => {
                self.close();
                Err(e)
            }
        }
    }
}

impl<S: Store> Drop for SetBase<S> {
    fn drop(&mut self) {
        self.close();
    }
}

impl<S: Store> Source for SetBase<S> {
    fn len(&self) -> u64 {
        self.total
    }

    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr> {
        if off > self.total {
            return Err(IoErr::Io);
        }
        let mut n = 0;
        while n < buf.len() {
            match self.read_one(off + n as u64, &mut buf[n..])? {
                0 => break,
                k => n += k,
            }
        }
        Ok(n)
    }
}

fn join<'a>(out: &'a mut [u8; PATH_MAX], dir: &[u8], name: &[u8]) -> &'a [u8] {
    out[..dir.len()].copy_from_slice(dir);
    out[dir.len()] = b'/';
    out[dir.len() + 1..dir.len() + 1 + name.len()].copy_from_slice(name);
    &out[..dir.len() + 1 + name.len()]
}
