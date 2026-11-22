// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! OTA decisions with no filesystem and no driver.
//!
//! Deterministic, so `tests/host/ota-tests` and the installer `#[path]`-include
//! this file beside `update.rs`. The kernel re-exports it and adds the FAT32
//! side effects. The delta section at the end reads through `crate::update`'s
//! `Source` and `Store`. Keep drivers and filesystems out.
//!
// SC-1..SC-10: indexing is behind a length check, or into a buffer the caller passed.
// `.get()` would hide the layout more than it would catch a bug.
#![allow(clippy::indexing_slicing)]

use azos_crypto::sha256::Sha256;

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

// The acceptance ceiling is Kconfig (`OTA_MAX_IMAGE_SIZE` in `lib.rs`),
// passed into `ota_validate_header`. This file stays free of `azos_limits`.



pub const OTA_PLATFORM_QEMU:    u8 = 0;
pub const OTA_PLATFORM_VF2:     u8 = 1;
pub const OTA_PLATFORM_K1:      u8 = 2;

pub const OTA_FLAG_COMPRESSED: u8 = 0x01;
/// The image is followed on the wire by its own signature file (an `RSIG`,
/// `azos_crypto::sig::RSIG_FILE_MAX` bytes), which is verified against the
/// staged image and written as `KERN_<slot>.SIG` once the image is promoted.
/// The header's size, CRC and CRC-covered bytes are the image's alone.
pub const OTA_FLAG_SIGNED: u8 = 0x02;
/// An inclusion proof of the image in a transparency log follows the signature file on the wire:
/// the header's room for one. Only with [`OTA_FLAG_SIGNED`] (a proof is of a signed image); this
/// build verifies no proof, so it refuses a stream that carries one before it takes a byte.
pub const OTA_FLAG_PROOF: u8 = 0x04;
/// The flag bits this header version defines; a header with any other is malformed.
pub const OTA_FLAGS_DEFINED: u8 = OTA_FLAG_COMPRESSED | OTA_FLAG_SIGNED | OTA_FLAG_PROOF;

/// The proof trailer's own head, outside the unsigned header and the signature it follows:
/// `magic "OPRF" | version u16 | zero u16 | length u32`, then `length` bytes of proof.
pub const OTA_PROOF_MAGIC: [u8; 4] = *b"OPRF";
/// The proof trailer's layout.
pub const OTA_PROOF_VERSION: u16 = 1;
/// Bytes of the proof trailer's head.
pub const OTA_PROOF_HEAD_LEN: usize = 12;
/// Device policy "a stream must carry a proof", as `sig_required` is for the signature: off until a
/// build verifies proofs. The header's flag never sets it: a stream says what it carries, the
/// device what it requires.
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
/// Recovery slot. OTA never writes it. U-Boot loads it when A and B both fail.
///
/// `ota_inactive_slot_pure` never returns this. `active_slot` and `last_good`
/// can still be `SLOT_R`. Secure boot steers there by signature
/// (`secure_boot_steer_to_recovery`), not by the CRC fields, which nothing
/// fills in. A forged `image_size_r` therefore cannot deny recovery. Label a
/// running slot with [`ota_slot_char`]. A write target stays A or B.
pub const SLOT_R: u8 = 2;

/// `'A'`, `'B'`, `'R'`, or `'?'`.
///
/// Recovery is a real active slot. Printing it as B would send someone to
/// the wrong file. An unknown code is `'?'` for the same reason. A write
/// target comes from `ota_inactive_slot_pure` and is never `SLOT_R`.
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

/// Header from 24 bytes, or `None` when the magic, version, flags, or reserved
/// bytes are wrong. A proof without a signature is wrong. A flag outside
/// [`OTA_FLAGS_DEFINED`] is wrong.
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

/// Header is for `platform` and no larger than `max_image_size`.
/// The ceiling is a parameter so this file does not depend on `azos_limits`.
#[must_use]
pub fn ota_validate_header(h: &OtaHeader, platform: u8, max_image_size: usize) -> bool {
    if h.platform_id != platform { return false; }
    // A zero-length image CRCs as 0 and looks like success, or leaves a stale `.TMP`.
    if h.image_size == 0 { return false; }
    if h.image_size as usize > max_image_size { return false; }
    if h.flags & OTA_FLAG_COMPRESSED != 0 { return false; } // no decompressor on this path
    // **Canary:** `update-canary-proof-accepted` takes a stream whose proof it cannot read.
    if h.flags & OTA_FLAG_PROOF != 0 && !cfg!(feature = "update-canary-proof-accepted") { return false; }
    if OTA_PROOF_REQUIRED && h.flags & OTA_FLAG_PROOF == 0 { return false; }
    true
}

/// Is a stream that does not carry its signature refused before any byte of it
/// is taken? Where a signature is required (`sig_required`: the enforced
/// build, Kconfig `OTA_SIG_MANDATORY`) the image's signature has to arrive with
/// it: the only other place it could be is a sidecar already written over the
/// inactive slot's live one, which leaves that slot mismatched (and branded
/// failed at the next boot) whenever the push does not complete.
/// **Canary:** `update-canary-recv-sidecar` takes every stream.
#[must_use]
pub const fn ota_stream_refused_pure(h: &OtaHeader, sig_required: bool) -> bool {
    if cfg!(feature = "update-canary-recv-sidecar") {
        return false;
    }
    sig_required && h.flags & OTA_FLAG_SIGNED == 0
}

/// Bytes the stream carries after the header: the image, then its signature
/// file (`sidecar_len` bytes) when the header says so.
#[must_use]
pub const fn ota_stream_len(h: &OtaHeader, sidecar_len: usize) -> usize {
    h.image_size as usize + if h.flags & OTA_FLAG_SIGNED != 0 { sidecar_len } else { 0 }
}

/// Split `got` freshly received bytes at the end of the image: `(for the
/// file, for the signature)`, given how many bytes of the image are still to
/// come. The CRC and the staged file see the first, the signature buffer the
/// second.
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
    /// The signature does not hold over the image.
    Invalid,
}

/// Judge `sig_bytes` against the kernel image `image` yields (its SHA-256 and
/// length, `None` when unreadable), under the trusted `key`. The image is read
/// only once the signature file has the right shape and names the key, and its
/// length is checked before the signature so a cut file is reported as one.
pub fn ota_sidecar_verdict(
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
    if cfg!(feature = "update-canary-sidecar-verify") || sig.verify(key, azos_crypto::sig::RsigKind::Kernel, &digest) {
        SidecarVerdict::Verified(sig.fw_version)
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

/// Module names BOOTMETA keeps a rollback floor for: the format's capacity,
/// one `azfloor.<NAME>=<epoch>` line each.
pub const MOD_FLOORS_MAX: usize = 8;
/// Longest module name a floor is kept for: an 8.3 stem.
pub const MOD_FLOOR_NAME_MAX: usize = 8;
/// Bytes of the largest BOOTMETA record: the fields' 640 and a line per
/// module floor.
pub const META_RECORD_MAX_BYTES: usize = 640 + MOD_FLOORS_MAX * ("azfloor.=4294967295\n".len() + MOD_FLOOR_NAME_MAX);

/// Bytes of the longest record [`serialize_boot_meta_record`] writes: every number at ten digits,
/// every module floor taken, the `crc=` line.
pub const META_RECORD_WORST_LEN: usize = {
    const ONE_CHAR: [&str; 4] = ["format=", "active_slot=", "last_good=", "bad_slots="];
    const NUMBERS: [&str; 19] = [
        "seq=", "boot_count=", "fw_version_a=", "fw_version_b=", "fw_version_r=", "image_size_a=", "image_size_b=",
        "image_size_r=", "image_crc_a=", "image_crc_b=", "image_crc_r=", "min_fw_version=", "auth_fw_version_a=",
        "auth_fw_version_b=", "sec_epoch_a=", "sec_epoch_b=", "min_sec_epoch=", "min_key_epoch=", "min_key_seq=",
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
    n + MOD_FLOORS_MAX * ("azfloor.=4294967295\n".len() + MOD_FLOOR_NAME_MAX)
};
const _: () = assert!(META_RECORD_WORST_LEN <= META_RECORD_MAX_BYTES);

/// The rollback floor of one native driver module (`.az`, Kconfig
/// `AZ_MODULES`): the highest epoch that ran under its name. A free entry
/// has an empty name.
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

/// Every entry of [`BootMeta::mod_floors`] holds a name: a module never seen
/// before has no floor that can be kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModFloorsFull;

fn mod_floor_name(name: &[u8]) -> Option<[u8; MOD_FLOOR_NAME_MAX]> {
    let mut n = [0u8; MOD_FLOOR_NAME_MAX];
    if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) || name.contains(&b'=') {
        return None;
    }
    n.get_mut(..name.len())?.copy_from_slice(name);
    Some(n)
}

/// `/fat/BOOTMETA`. Slot choice plus the CRC, size, and version of each raw `.BIN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootMeta {
    pub active_slot:  u8,    // 0=A, 1=B, 2=R
    pub boot_count:   u32,
    pub last_good:    u8,    // 0=A, 1=B, 2=R
    pub fw_version_a: u32,
    pub fw_version_b: u32,
    /// Recovery slot's recorded version. OTA never writes it. Stays 0 until a
    /// flashing tool fills it in, and 0 keeps R out of size-gated CRC checks.
    pub fw_version_r: u32,
    pub image_size_a: u32,   // payload size in bytes
    pub image_size_b: u32,
    /// Recovery payload size. `ota_verify_slot` is false while this is 0,
    /// which is every record OTA itself writes. Secure boot does not consult it.
    pub image_size_r: u32,
    pub image_crc_a:  u32,   // CRC-32 of raw binary
    pub image_crc_b:  u32,
    /// CRC-32 recorded for `/fat/KERN_R.BIN`. Nothing in OTA writes it.
    pub image_crc_r:  u32,
    /// Anti-rollback floor. A `fw_version` strictly below this is rejected.
    /// A confirmed boot raises it to [`BootMeta::slot_auth_version`] of the
    /// active slot, not the sender-reported version. Same key, older image, refused.
    pub min_fw_version: u32,
    /// Version bound into the signed manifest for this slot, or 0 if the image
    /// was installed without a signature check.
    ///
    /// `fw_version_a` and `fw_version_b` are whatever the sender put in the
    /// wire header. [`ota_mark_boot_good_pure`] moves the floor from this pair
    /// only. A claimed `0xFFFFFFFF` on an unverified install must not pin
    /// `min_fw_version` and lock out every later update. The sender-reported
    /// fields stay for `ota status`.
    pub authenticated_fw_version_a: u32,
    pub authenticated_fw_version_b: u32,
    /// Whole-system update: the `sec_epoch` of the signed manifest
    /// (`crate::update`) whose system set occupies slot A / B, or 0 when the
    /// slot holds a kernel that was installed on its own (the ROTA path) and
    /// so carries no authenticated epoch. Written only by
    /// [`ota_switch_pure`], from a manifest whose signature verified.
    pub sec_epoch_a: u32,
    pub sec_epoch_b: u32,
    /// The anti-rollback floor of the whole system, in epochs: a manifest
    /// whose `sec_epoch` is below it is refused. Advances to the active
    /// slot's [`BootMeta::slot_sec_epoch`] when a boot is confirmed
    /// ([`ota_mark_boot_good_pure`]), never at the switch: a set that has not
    /// booted well must not pin the floor, or one bad update that was rolled
    /// back would also forbid the good one that follows it.
    pub min_sec_epoch: u32,
    /// The key epoch floor of the update key set (Kconfig `KEY_ROTATION`),
    /// raise-only: the floor in force is the higher of this and the record
    /// chain's, so a chain that was cut cannot bring a retired key back. Zero,
    /// and not written, until a record raises the floor.
    pub min_key_epoch: u32,
    /// The sequence number of the last record of the update key set the device accepted, raise-only: a
    /// record chain that replays to less than this was cut (a revoke lost), and no record is applied to it.
    pub min_key_seq: u32,
    /// The key epoch floor of the set's module keys (Kconfig `KEY_ROTATION`), raise-only like
    /// `min_key_epoch`, of which it is the module role's twin. Zero, and not written, until a
    /// record raises it.
    pub min_mod_key_epoch: u32,
    /// The rollback floors of native driver modules, by name (`azfloor.<NAME>=`
    /// lines, written only when set): a module whose epoch is below its
    /// name's floor is refused, and one that runs raises it. Advisory like
    /// the rest of BOOTMETA: whoever can write the volume can lower it.
    pub mod_floors: [ModFloor; MOD_FLOORS_MAX],
    /// Slots that failed secure-boot verification and must not be selected.
    /// One bit per slot, `1 << SLOT_x`.
    ///
    /// The boot gate sets a bit after it verifies every slot on the volume.
    /// An install clears the bit for the slot it just promoted.
    /// [`ota_boot_validate_pure`] will not roll back onto a bit that is set,
    /// so writing the inactive slot and forcing a boot loop does not select
    /// that image. U-Boot still chooses the slot from a file this kernel does
    /// not authenticate. That choice belongs to the loader.
    ///
    /// The file is on the card. Clearing a bit is easy for anyone holding it.
    /// This stops a remote update and a bad rollback. The signature check is
    /// what stops a rewritten volume.
    pub bad_slots: u8,
    /// Read from a BOOTMETA this build may not trust ([`BootMeta::refused`]): every floor reads as
    /// `u32::MAX` and nothing is written back.
    pub refused: bool,
}

impl BootMeta {
    #[must_use]
    pub const fn default() -> Self {
        BootMeta {
            active_slot:  SLOT_A,
            boot_count:   0,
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
            min_mod_key_epoch: 0,
            mod_floors:   [ModFloor::FREE; MOD_FLOORS_MAX],
            bad_slots:    0,
            refused:      false,
        }
    }

    /// What a device reads from a BOOTMETA of a format it cannot read: fail closed. Every floor is
    /// `u32::MAX`, so no A/B slot clears the boot floor, no update or package is admitted, and the
    /// key set's floor and `min_key_seq` retire every key and call the chain cut. The slot is the
    /// recovery slot, which the boot floor exempts: the signed recovery image still boots, and from
    /// it alone the record may be repaired ([`ota_repair_allowed_pure`]). **Canaries:**
    /// `update-canary-refused-floors` leaves the floors at 0, `update-canary-refused-slot` the slot at A.
    #[must_use]
    pub const fn refused() -> Self {
        let mut m = Self::default();
        let top = if cfg!(feature = "update-canary-refused-floors") { 0 } else { u32::MAX };
        m.min_fw_version = top;
        m.min_sec_epoch = top;
        m.min_key_epoch = top;
        m.min_key_seq = top;
        m.min_mod_key_epoch = top;
        if !cfg!(feature = "update-canary-refused-slot") {
            m.active_slot = SLOT_R;
            m.last_good = SLOT_R;
        }
        m.refused = true;
        m
    }

    /// The rollback floor of the module `name`: 0 when none is kept and one
    /// could be, `None` when none could (a name that is not one, or every
    /// entry taken by another).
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

    /// Bit position of `slot` in [`BootMeta::bad_slots`].
    ///
    /// An unrecognised slot code maps to no bit (`0`). A corrupt BOOTMETA
    /// cannot brand a real slot that way, and `mark_slot_bad` on garbage
    /// does not shift past the mask.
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

    /// Clear `slot`'s bit. An install has put a freshly verified image there,
    /// so the old failure no longer describes it.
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

    /// Sender-reported version, for display. Security decisions use
    /// [`BootMeta::slot_auth_version`].
    #[must_use]
    pub fn slot_version(&self, slot: u8) -> u32 {
        match slot {
            SLOT_A => self.fw_version_a,
            SLOT_R => self.fw_version_r,
            _      => self.fw_version_b,
        }
    }

    /// Version a signature actually bound for `slot`, or 0.
    /// [`ota_mark_boot_good_pure`] advances `min_fw_version` from this.
    /// Recovery has no field and reads as 0, same as an unverified A or B.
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
    /// The epoch of the system set in `slot` (0 for R, and for a slot whose
    /// occupant was never installed from a signed manifest).
    #[must_use]
    pub fn slot_sec_epoch(&self, slot: u8) -> u32 {
        match slot {
            SLOT_A => self.sec_epoch_a,
            SLOT_B => self.sec_epoch_b,
            _      => 0,
        }
    }
}

/// Is a staged kernel image refused for its signature before it replaces
/// anything? A signature that is present and does not verify (`failed`)
/// always is. An image with no usable signature (not `verified`, not
/// `failed`) is when the build requires one (`sig_required`: the
/// `secure-boot-enforced` feature, or Kconfig `OTA_SIG_MANDATORY`).
#[must_use]
pub const fn ota_install_refused_pure(verified: bool, failed: bool, sig_required: bool) -> bool {
    !verified && (failed || sig_required)
}

/// Compute which slot we'd write a new image to (the inactive one).
#[must_use]
pub fn ota_inactive_slot_pure(active: u8) -> u8 {
    if active == SLOT_A { SLOT_B } else { SLOT_A }
}

// `boot_count` is consecutive unconfirmed boots of the running slot. Each
// boot writes +1 before anything can crash. Default `max_attempts` is 3.
//
// New image in B, last_good A: boots 1-3 stay on B. Boot 4 rolls back to A
// with count 1 (a fresh budget, not safe mode). Boots 5-6 stay on A. Boot 7
// finds last_good == active and is Exhausted. Count kept.
// One image from the start: boot 4 is Exhausted.
// last_good marked bad: boot 4 is RollbackRefused.
//
// Safe mode (`kernel/src/boot/ota.rs`) holds actuators, starts no ring-3
// program, and does not confirm, so the count keeps climbing until an
// install writes `boot_count = 0`. An orderly reboot voids its own +1
// ([`ota_void_boot_pure`]) instead of counting as a crash. Resetting the
// count when last_good is already active would crash-loop forever, with
// recovery armed one boot in four and nothing acting on it.

/// Maximum consecutive unconfirmed boots of one slot before the rollback or,
/// with nothing to roll back to, safe mode. Also the recovery decision's
/// boot-loop threshold (`recovery::RECOVERY_BOOT_LOOP_THRESHOLD`), so the two
/// cannot disagree on which boot is the exhausted one.
pub const OTA_DEFAULT_MAX_BOOT_ATTEMPTS: u32 = 3;

/// What one boot-validation step did to the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootValidateOutcome {
    /// `boot_count` incremented. The slot stays.
    Normal,
    /// Slot rolled back to `last_good`. That slot's count restarts at 1
    /// (this boot).
    RolledBack,
    /// Nowhere to roll back: `last_good` is already the active slot. The count
    /// stays above `max_attempts` and keeps climbing, and the kernel enters
    /// safe mode.
    Exhausted,
    /// `last_good` is in [`BootMeta::bad_slots`] (secure boot failed it). The
    /// active slot stays put. Falling back into an unsigned image is the
    /// attack a rollback would finish. The count still increments so the
    /// refusal stays visible.
    RollbackRefused,
}

/// Increment `boot_count`. Past `max_attempts`, roll back to `last_good`
/// and set the count to 1 (this attempt), unless there is nowhere to go
/// ([`BootValidateOutcome::Exhausted`]) or that slot failed secure boot
/// ([`BootValidateOutcome::RollbackRefused`]). Those two keep the count.
/// [`ota_boot_exhausted`] is true after exactly them.
pub fn ota_boot_validate_pure(meta: &mut BootMeta, max_attempts: u32) -> BootValidateOutcome {
    // `parse_u32_simple` saturates, so `boot_count=4294967295` on the card
    // arrives here intact. The card is removable, and this runs every boot.
    // With overflow checks and `panic = "abort"`, a wrapping add resets the
    // board before rollback runs. Saturating stays above `max_attempts` and
    // takes the rollback path.
    meta.boot_count = meta.boot_count.saturating_add(1);
    if meta.boot_count > max_attempts {
        // Do not select a slot recorded as failing secure boot. The image in
        // RAM is the one that verified. The count still climbs, so the refusal
        // stays visible instead of being reset. Writing the inactive slot and
        // forcing `max_attempts` failures must not get that image selected.
        if meta.slot_is_bad(meta.last_good) {
            return BootValidateOutcome::RollbackRefused;
        }
        // last_good == active is not a rollback. Resetting the count would
        // crash-loop a single-image device forever.
        if meta.last_good == meta.active_slot {
            return BootValidateOutcome::Exhausted;
        }
        meta.active_slot = meta.last_good;
        meta.boot_count = 1;
        BootValidateOutcome::RolledBack
    } else {
        BootValidateOutcome::Normal
    }
}

/// The step a file replacement (open, write, close, flush) failed at, from
/// what the last three answered: `written` the bytes the write took (negative:
/// refused) of the `len` asked, `closed` the close's code (the FAT32 proxy
/// writes the entry and the data there), `synced` whether the volume's flush
/// succeeded. The earliest step that failed is the one named: a flush cannot
/// make durable what the write or the close did not take.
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

/// One boot's validation: what [`ota_boot_validate_pure`] did, and the slot
/// whose image is running (`running`). That is the slot `meta` named BEFORE
/// the FSM ran: the bootloader loaded it. After a
/// [`BootValidateOutcome::RolledBack`] `meta.active_slot` names the slot the
/// NEXT boot loads, so a check of the image in RAM (its CRC, its signature)
/// must ask about `running`, never about `meta.active_slot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootTick {
    pub outcome: BootValidateOutcome,
    pub running: u8,
}

/// [`ota_boot_validate_pure`], keeping the running slot (see [`BootTick`]).
pub fn ota_boot_tick_pure(meta: &mut BootMeta, max_attempts: u32) -> BootTick {
    let running = meta.active_slot;
    BootTick { outcome: ota_boot_validate_pure(meta, max_attempts), running }
}

/// Are the running slot's boot attempts exhausted after validation, i.e.
/// did [`ota_boot_validate_pure`] answer `Exhausted` or `RollbackRefused`?
/// A rollback resets the count to 1, so it never is.
#[must_use]
pub fn ota_boot_exhausted(meta: &BootMeta, max_attempts: u32) -> bool {
    meta.boot_count > max_attempts
}

/// Take back one boot's unconfirmed mark. An orderly shutdown is not a crash,
/// and it is not a confirmation either. Confirming would move `last_good`
/// and the floor for an image that has not run its 30 s.
///
/// `this_slot` and `this_count` are what this boot wrote. The count goes to
/// `this_count - 1` only when the record still says exactly that. An install
/// or a confirmation that moved it is left alone. Returns whether it wrote.
pub fn ota_void_boot_pure(meta: &mut BootMeta, this_slot: u8, this_count: u32) -> bool {
    if this_count == 0 || meta.active_slot != this_slot || meta.boot_count != this_count {
        return false;
    }
    meta.boot_count = this_count - 1;
    true
}

// REQ-014
/// `boot_count` to zero, `active_slot` copied into `last_good`.
///
/// `min_fw_version` moves to the authenticated version of the slot just
/// confirmed, so an older image can no longer replace it. The floor only
/// goes up.
pub fn ota_mark_boot_good_pure(meta: &mut BootMeta) {
    meta.boot_count = 0;
    meta.last_good = meta.active_slot;
    // Authenticated version, not the wire header. An unverified slot reads
    // as 0 and cannot advance the floor, whatever it claimed.
    let active_ver = meta.slot_auth_version(meta.active_slot);
    if active_ver > meta.min_fw_version {
        meta.min_fw_version = active_ver;
    }
    // The same for the system epoch: only the epoch of a set that booted and
    // was confirmed moves the floor.
    let active_epoch = ota_confirmed_epoch(meta);
    if active_epoch > meta.min_sec_epoch {
        meta.min_sec_epoch = active_epoch;
    }
}

/// Why a boot was not confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmRefusal {
    /// The record no longer says what this boot wrote (an install switched the
    /// slot or reset the count): confirming would bless a slot that has not run.
    RecordMoved,
    /// The slot that ran is not the one the record names active.
    WrongSlot { running: u8, record: u8 },
    /// Nothing says which slot ran.
    UnknownRunning,
}

// REQ-014
/// Compare-and-confirm this boot, the counterpart of [`ota_void_boot_pure`].
/// `recorded` is the `(slot, count)` this boot wrote when it counted itself.
/// `running` is the slot that ran, used when no mark could be written. Only a
/// record that still names that slot and count is confirmed. Anything else
/// leaves `meta` untouched.
pub fn ota_confirm_boot_pure(
    meta: &mut BootMeta,
    recorded: Option<(u8, u32)>,
    running: Option<u8>,
) -> Result<(), ConfirmRefusal> {
    if !cfg!(feature = "update-canary-confirm-slot") {
        match (recorded, running) {
            (Some((slot, count)), _) => {
                if meta.active_slot != slot || meta.boot_count != count {
                    return Err(ConfirmRefusal::RecordMoved);
                }
            }
            (None, Some(r)) => {
                if meta.active_slot != r {
                    return Err(ConfirmRefusal::WrongSlot { running: r, record: meta.active_slot });
                }
            }
            (None, None) => return Err(ConfirmRefusal::UnknownRunning),
        }
    }
    ota_mark_boot_good_pure(meta);
    Ok(())
}

/// Why the kernel-only receive was refused before it touched the inactive slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecvRefusal {
    /// The active slot is on trial: the inactive one is what a rollback returns to.
    TrialPending,
    /// This boot has not been confirmed and still may be: the install would
    /// move the record under the confirmation that is yet to come.
    BootUnconfirmed,
    /// The slot that ran is not the one the record names active (or is not
    /// known): the record's inactive slot may be the image executing now.
    RecordNotRunning,
}

/// May the kernel-only receive replace the inactive slot now? The guards of the
/// whole-system switch ([`ota_update_allowed_pure`] and `BootUnconfirmed`),
/// minus the floors the receive judges from the signed image. A boot whose
/// attempts are exhausted (safe mode) never confirms, so its unconfirmed mark is
/// no reason to refuse: the install is what takes the device out of it.
/// `running` is the slot whose image ran this boot, `None` when the boot could
/// not say (a loader that disagreed with the record).
pub fn ota_recv_allowed_pure(
    meta: &BootMeta,
    boot_unconfirmed: bool,
    max_attempts: u32,
    running: Option<u8>,
) -> Result<(), RecvRefusal> {
    if cfg!(feature = "update-canary-recv-guards") {
        return Ok(());
    }
    if running != Some(meta.active_slot) {
        return Err(RecvRefusal::RecordNotRunning);
    }
    if meta.active_slot != meta.last_good {
        return Err(RecvRefusal::TrialPending);
    }
    if boot_unconfirmed && !ota_boot_exhausted(meta, max_attempts) {
        return Err(RecvRefusal::BootUnconfirmed);
    }
    Ok(())
}

/// What a boot's slot attestation says about the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunningSlot {
    /// The loader named the slot and the record agrees.
    Attested(u8),
    /// The loader named a slot the record does not: the record is not what ran.
    Mismatch { loader: u8, record: u8 },
    /// The loader named nothing and the build says its loader always does
    /// (Kconfig `OTA_LOADER_ATTESTS_SLOT`): treated as a mismatch, the slot that
    /// ran is unknown.
    Missing(u8),
    /// The loader named nothing (a direct kernel boot, a loader that predates
    /// the argument) and the build does not require it: the record is all there is.
    Unattested(u8),
}

impl RunningSlot {
    /// The slot whose image the boot gate judges.
    #[must_use]
    pub fn slot(self) -> u8 {
        match self {
            RunningSlot::Attested(s) | RunningSlot::Unattested(s) | RunningSlot::Missing(s) => s,
            RunningSlot::Mismatch { loader, .. } => loader,
        }
    }

    /// The slot the boot may confirm: only one the record and the loader (or a
    /// build that does not ask for the loader) agree ran.
    #[must_use]
    pub fn confirmable(self) -> Option<u8> {
        match self {
            RunningSlot::Attested(s) | RunningSlot::Unattested(s) => Some(s),
            RunningSlot::Mismatch { .. } | RunningSlot::Missing(_) => None,
        }
    }
}

/// Compare the slot the loader says it loaded with the record's `active_slot`.
/// `require`: the loader of this build always names it.
#[must_use]
pub fn ota_running_slot_pure(record_active: u8, loader: Option<u8>, require: bool) -> RunningSlot {
    match loader {
        None if require => RunningSlot::Missing(record_active),
        None => RunningSlot::Unattested(record_active),
        Some(l) if l == record_active || cfg!(feature = "update-canary-running-slot") => RunningSlot::Attested(record_active),
        Some(l) => RunningSlot::Mismatch { loader: l, record: record_active },
    }
}

/// `azos.slot=a|b|r` on the kernel command line, the slot the loader says it
/// loaded. The last occurrence wins; anything else is no answer.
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
    /// The slot's signed set has an epoch below `min_sec_epoch`.
    EpochBelowFloor { epoch: u32, floor: u32 },
}

/// The floors a recovery boot can still read while BOOTMETA is refused: the key chain's own (its
/// epoch floors and sequence number), the hardware epoch floor, the recovery image's signed version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct KnownFloors {
    pub fw_version: u32,
    pub sec_epoch: u32,
    pub key_epoch: u32,
    pub key_seq: u32,
    pub mod_key_epoch: u32,
}

/// Why a repair of BOOTMETA was not made. Nothing is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairRefusal {
    /// BOOTMETA is not refused: an ordinary write keeps it.
    NotRefused = 1,
    /// Not running the recovery slot: only the signed recovery image repairs.
    NotRecovery = 2,
    /// The record would hold a floor below one the boot can still read.
    FloorLowered = 3,
    /// A floor could not be read, or the record did not read back.
    Storage = 4,
}

/// The record a recovery boot writes over a refused BOOTMETA: this build's format, the recovery
/// slot active and last good, every floor at what the boot can still read.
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

/// May `meta` replace a refused BOOTMETA? Only from the refused state, only on the recovery slot, and
/// with no floor below what the boot can still read. **Canary:** `update-canary-repair-floor` skips
/// the floor rule.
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

/// The anti-rollback floors, asked at boot of the slot that verified. The
/// install paths ask them too, but a volume writer can put an older signed slot
/// back without installing it. `slot_epoch` is 0 for a slot with no signed set;
/// the recovery slot is exempt (it is immutable and may be older than any floor).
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
    if slot_epoch != 0 && !ota_check_rollback_pure(slot_epoch, min_sec_epoch) {
        return Err(BootFloorRefusal::EpochBelowFloor { epoch: slot_epoch, floor: min_sec_epoch });
    }
    Ok(())
}

// REQ-014
/// The epoch of the set that is being confirmed: the one value
/// `ota_mark_boot_good` hands to the hardware floor (`crate::floor::commit`).
/// It is the active slot's own epoch, recorded when that set was installed
/// from a signed manifest, and never BOOTMETA's `min_sec_epoch`: that field is
/// whatever the FAT volume holds (CRC only, no secret), and the hardware floor
/// only ever goes up, so a forged value there would lock updates out for good.
#[must_use]
pub fn ota_confirmed_epoch(meta: &BootMeta) -> u32 {
    meta.slot_sec_epoch(meta.active_slot)
}

// REQ-006
/// `incoming_version` may be installed when it is at least `min_fw_version`.
/// Equal is allowed, so the same version can be put back. Only an older one
/// is rejected. [`ota_mark_boot_good_pure`] is what advances the floor.
#[must_use]
pub fn ota_check_rollback_pure(incoming_version: u32, min_fw_version: u32) -> bool {
    incoming_version >= min_fw_version
}

/// What a verified, fully staged system set says about itself: the numbers
/// [`ota_switch_pure`] records. Every field comes from the signed manifest or
/// from bytes hashed against it (`crate::update::Verified`), never from the
/// sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedSet {
    /// The kernel's firmware version, bound into the signed manifest.
    pub fw_version: u32,
    /// The manifest's `sec_epoch`.
    pub sec_epoch: u32,
    /// Length of the kernel image in bytes.
    pub kernel_size: u32,
    /// CRC-32 of the kernel image (what `ota_verify_slot` checks at boot).
    pub kernel_crc: u32,
}

/// Why the switch was refused. Each is a refusal to touch BOOTMETA: the
/// record is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchRefusal {
    /// The set was staged into a slot that is not the inactive one: it would
    /// replace the system that is running.
    NotInactive,
    /// The active slot is not the last confirmed one: an earlier switch is
    /// still on trial, and the inactive slot is the system a rollback returns
    /// to. Staging over it, or switching to it, would destroy the way back.
    TrialPending,
    /// `sec_epoch` is below the floor.
    BelowEpochFloor { epoch: u32, floor: u32 },
    /// The kernel's version is below `min_fw_version`.
    BelowFwFloor { fw_version: u32, floor: u32 },
}

/// Is a system update allowed to target the inactive slot now? The checks that
/// need only BOOTMETA and the manifest's numbers, shared by the stager
/// (`crate::update::admit`, early refusal) and the switch (authoritative).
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

/// The one step that makes a staged system set the one to boot: a single
/// BOOTMETA record. `target` must be the inactive slot; the record then names
/// it active with a fresh boot count, and carries the slot's kernel numbers
/// and its epoch. Nothing else moves: the userspace images, topology and
/// config of the set are in the slot's own directory, so they switch with it,
/// and a rollback to `last_good` returns all of them.
///
/// `min_fw_version`, `min_sec_epoch` and `last_good` are NOT touched: they move
/// only when the boot is confirmed ([`ota_mark_boot_good_pure`]).
pub fn ota_switch_pure(meta: &mut BootMeta, target: u8, set: &StagedSet) -> Result<(), SwitchRefusal> {
    let inactive = ota_update_allowed_pure(meta, set.fw_version, set.sec_epoch)?;
    if target != inactive {
        return Err(SwitchRefusal::NotInactive);
    }
    meta.active_slot = target;
    meta.boot_count = 0;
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

/// The record a kernel-only install (the OTA receiver: one image, no set) leaves
/// behind in `target`'s slot, and the slot becomes the active one with a fresh
/// boot count. `authenticated` is the version a signature verified (`None` for
/// an install that did not verify: the slot's authenticated version stays what
/// it last verified to, so such an install can never move the floor).
///
/// The slot's `sec_epoch` is ZEROED. The epoch says "this slot holds a signed
/// whole-system set of that epoch"; the install has just put a different kernel
/// beside whatever set the slot had, and the set no longer belongs to it. The
/// boot resolves a slot's userspace images, topology and configuration through
/// its set only when its epoch is non-zero, and the confirmation raises
/// `min_sec_epoch` from the active slot's epoch, so a stale epoch would both
/// load the old set under the new kernel and advance the floor to a number no
/// confirmed system ever had.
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

/// One on-disk BOOTMETA record: the fields, a `seq`, and a CRC.
///
/// `/fat/BOOTMETA.A` and `/fat/BOOTMETA.B` each hold one. A write goes to
/// the older file with `seq` incremented. A read keeps the higher `seq`
/// whose CRC holds. Power loss during one write leaves the other intact.
///
/// The CRC covers every byte before the `crc=` line. A mismatch is a torn write.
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

/// Higher `seq` wins. A tie keeps `a`. `None` is missing or a bad CRC.
#[must_use]
pub fn ota_pick_boot_meta_record(
    a: Option<BootMetaRecord>,
    b: Option<BootMetaRecord>,
) -> Option<BootMetaRecord> {
    match (a, b) {
        (Some(ra), Some(rb)) => {
            if rb.seq > ra.seq { Some(rb) } else { Some(ra) }
        }
        (Some(r), None) | (None, Some(r)) => Some(r),
        (None, None) => None,
    }
}

/// Where the next write goes: the older file, or the invalid one.
/// A torn write then leaves the newer record for the next boot.
#[must_use]
pub fn ota_pick_meta_write_slot(
    a: Option<BootMetaRecord>,
    b: Option<BootMetaRecord>,
) -> u8 {
    match (a, b) {
        (None, _) => SLOT_A,
        (_, None) => SLOT_B,
        (Some(ra), Some(rb)) => if ra.seq <= rb.seq { SLOT_A } else { SLOT_B },
    }
}

/// Next `seq`. No record yet starts at 1. Otherwise one past the current,
/// saturating at `u32::MAX` so a full counter does not wrap to zero.
#[must_use]
pub fn ota_next_seq(current: Option<BootMetaRecord>) -> u32 {
    current.map_or(1, |r| r.seq.saturating_add(1))
}

/// One of `BOOTMETA.A`/`.B` as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaFile {
    /// Missing, cut or torn (no `crc=` line, or the CRC does not hold): the next write may replace it.
    Unusable,
    /// A record of this build's format.
    Record(BootMetaRecord),
    /// Whole (its CRC holds) but not of [`BOOTMETA_FORMAT`], or without the `format=` line: a newer
    /// build's, or not one. Never overwritten, never read for its floors.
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

/// Read one BOOTMETA record file.
#[must_use]
pub fn read_boot_meta_file(data: &[u8]) -> MetaFile {
    match crc_checked_prefix(data) {
        None => MetaFile::Unusable,
        Some(prefix) if !boot_meta_format_ok(prefix, false) => MetaFile::Refused,
        Some(prefix) => MetaFile::Record(BootMetaRecord { meta: parse_boot_meta(prefix), seq: parse_seq_line(prefix) }),
    }
}

/// What the two record files hold together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaState {
    /// The newer record.
    Record(BootMetaRecord),
    /// Neither file holds one.
    Nothing,
    /// One of them is refused ([`MetaFile::Refused`]): the floors it may hold are unknown, so the
    /// state is [`BootMeta::refused`] whatever the other holds. **Canary:**
    /// `update-canary-meta-refused-open` reads a refused file as an unusable one.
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
    ota_pick_boot_meta_record(a.record(), b.record()).map_or(MetaState::Nothing, MetaState::Record)
}

/// Which file the next record goes to ([`ota_pick_meta_write_slot`]), `None` in the refused state:
/// a refused file is never overwritten, and nothing is written while one stands.
#[must_use]
pub fn ota_meta_write_target(a: MetaFile, b: MetaFile) -> Option<u8> {
    match ota_boot_meta_state(a, b) {
        MetaState::Refused => None,
        _ => Some(ota_pick_meta_write_slot(a.record(), b.record())),
    }
}

/// Parse a BOOTMETA record (with embedded CRC) from INI-style text: the record of
/// [`read_boot_meta_file`], `None` for an unusable or a refused file.
#[must_use]
pub fn parse_boot_meta_record(data: &[u8]) -> Option<BootMetaRecord> {
    read_boot_meta_file(data).record()
}

/// The bytes above the `crc=` line when the CRC there holds over them.
fn crc_checked_prefix(data: &[u8]) -> Option<&[u8]> {
    // CRC covers every byte before `crc=`, including the newline serialize
    // writes on the line above.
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

/// Serialize a BOOTMETA record (with embedded CRC line). Returns bytes written.
///
/// Layout:
/// ```text
/// format=1
/// seq=<N>
/// active_slot=...
/// boot_count=...
/// ...
/// crc=0x<8 hex>
/// ```
/// The `crc=` field covers every byte from the start of the buffer up to
/// (but not including) `crc=` itself. On read, recomputing this CRC and
/// comparing against the stored value detects torn writes.
pub fn serialize_boot_meta_record(rec: &BootMetaRecord, buf: &mut [u8]) -> usize {
    let mut pos = 0;
    pos += write_kv_u32(buf, pos, b"format=", BOOTMETA_FORMAT);
    pos += write_kv_u32(buf, pos, b"seq=", rec.seq);
    pos += serialize_boot_meta_fields(&rec.meta, &mut buf[pos..]);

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

/// The BOOTMETA layout this build writes and reads: its `format=` line. A key this build does not
/// know is skipped (a later minor adds keys); another `format` is a layout it cannot read.
pub const BOOTMETA_FORMAT: u32 = 1;

/// Is `data` a BOOTMETA of [`BOOTMETA_FORMAT`], its `format=` line in canonical decimal (`01` is
/// not `1`)? A file without the line is one only where `absent_ok`. **Canary:**
/// `update-canary-bootmeta-format` reads every format.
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
    // 2 ("0x") + 8 hex digits + nul/newline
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

        if key == b"active_slot" {
            meta.active_slot = parse_slot_char(val);
        } else if key == b"boot_count" {
            meta.boot_count = parse_u32_simple(val);
        } else if key == b"last_good" {
            meta.last_good = parse_slot_char(val);
        } else if key == b"fw_version_a" {
            meta.fw_version_a = parse_u32_simple(val);
        } else if key == b"fw_version_b" {
            meta.fw_version_b = parse_u32_simple(val);
        } else if key == b"fw_version_r" {
            meta.fw_version_r = parse_u32_simple(val);
        } else if key == b"image_size_a" {
            meta.image_size_a = parse_u32_simple(val);
        } else if key == b"image_size_b" {
            meta.image_size_b = parse_u32_simple(val);
        } else if key == b"image_size_r" {
            meta.image_size_r = parse_u32_simple(val);
        } else if key == b"image_crc_a" {
            meta.image_crc_a = parse_u32_simple(val);
        } else if key == b"image_crc_b" {
            meta.image_crc_b = parse_u32_simple(val);
        } else if key == b"image_crc_r" {
            meta.image_crc_r = parse_u32_simple(val);
        } else if key == b"min_fw_version" {
            meta.min_fw_version = parse_u32_simple(val);
        } else if key == b"auth_fw_version_a" {
            meta.authenticated_fw_version_a = parse_u32_simple(val);
        } else if key == b"auth_fw_version_b" {
            meta.authenticated_fw_version_b = parse_u32_simple(val);
        } else if key == b"sec_epoch_a" {
            meta.sec_epoch_a = parse_u32_simple(val);
        } else if key == b"sec_epoch_b" {
            meta.sec_epoch_b = parse_u32_simple(val);
        } else if key == b"min_sec_epoch" {
            meta.min_sec_epoch = parse_u32_simple(val);
        } else if key == b"min_key_epoch" {
            meta.min_key_epoch = parse_u32_simple(val);
        } else if key == b"min_key_seq" {
            meta.min_key_seq = parse_u32_simple(val);
        } else if key == b"min_mod_key_epoch" {
            meta.min_mod_key_epoch = parse_u32_simple(val);
        } else if let Some(name) = key.strip_prefix(b"azfloor.") {
            let _ = meta.raise_mod_floor(name, parse_u32_simple(val));
        } else if cfg!(feature = "update-canary-bootmeta-unknown-key") && !matches!(key, b"format" | b"seq" | b"bad_slots") {
            meta.boot_count = u32::MAX;
        } else if key == b"bad_slots" {
            // Saturating parse plus `as u8` would keep 255. Mask to the three
            // slot bits so a hand-edited `bad_slots=255` cannot set a bit
            // nothing ever clears.
            const ALL_SLOT_BITS: u32 = (1 << SLOT_A) | (1 << SLOT_B) | (1 << SLOT_R);
            meta.bad_slots = (parse_u32_simple(val) & ALL_SLOT_BITS) as u8;
        }
    }

    meta
}

/// INI text, `format=` first. Bytes written. A short buffer writes nothing for the field that did not fit.
pub fn serialize_boot_meta(meta: &BootMeta, buf: &mut [u8]) -> usize {
    let pos = write_kv_u32(buf, 0, b"format=", BOOTMETA_FORMAT);
    pos + serialize_boot_meta_fields(meta, &mut buf[pos..])
}

fn serialize_boot_meta_fields(meta: &BootMeta, buf: &mut [u8]) -> usize {
    let mut pos = 0;

    pos += write_kv(buf, pos, b"active_slot=", slot_char(meta.active_slot));
    pos += write_kv_u32(buf, pos, b"boot_count=", meta.boot_count);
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

    pos
}

/// `a`, `r`, or `b` for every other code. An unknown value is written as B
/// so a corrupt slot does not become recovery.
fn slot_char(slot: u8) -> &'static [u8] {
    match slot {
        SLOT_A => b"a",
        SLOT_R => b"r",
        _      => b"b",
    }
}

/// `a`/`b`/`r`, either case. A missing or unknown field is [`SLOT_A`],
/// which is also what a file written before recovery existed parses as.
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

fn write_kv_u32(buf: &mut [u8], pos: usize, key: &[u8], val: u32) -> usize {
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
        // val % 10 always fits in u8 (0..=9).
        #[allow(clippy::cast_possible_truncation)]
        let digit = (val % 10) as u8;
        buf[i] = b'0' + digit;
        val /= 10;
    }
    let len = 10 - i;
    buf.copy_within(i..10, 0);
    len
}

fn parse_u32_simple(s: &[u8]) -> u32 {
    let mut v = 0u32;
    for &b in s {
        if !b.is_ascii_digit() { break; }
        v = v.saturating_mul(10).saturating_add(u32::from(b - b'0'));
    }
    v
}

// A delta is a patch of the running slot's bundle. [`DeltaSource`] presents
// the result as a [`Source`], so staging, hashing, and the switch stay as
// they are for a whole bundle. The patch is not signed. The manifest inside
// the result is. [`DeltaSource::open`] checks the base and the result before
// anything is written, so a bad patch never touches the inactive slot.
// Those checks save flash writes. They are not the trust decision.
//
// Little-endian:
//
//    0   4  magic "AZDL"
//    4   2  format = 1
//    6   2  flags = 0
//    8   4  base length
//   12  32  SHA-256 of the base
//   44   4  result length
//   48  32  SHA-256 of the result
//   80  ..  ops: COPY (01, src_off u32, len u32) or INSERT (02, len u32, bytes)
//
// Ops produce the result in order. COPY reads `len` bytes of the base at
// `src_off`. INSERT takes its own bytes. No op is empty.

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
/// The COPY op tag.
pub const DELTA_OP_COPY: u8 = 1;
/// The INSERT op tag.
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
    /// The refusal as a number for a status word or a decision record: 1 for
    /// the first, in the order of the variants.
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

/// The new bundle: `base` with `delta` applied, read through [`Source`].
///
/// Reads are streamed, nothing of the result is held. A read at an offset below
/// the last one starts over from the head, so the stager (which reads the
/// bundle once, in order) never pays for it.
pub struct DeltaSource<B: Source, D: Source> {
    base: B,
    delta: D,
    base_len: u64,
    result_len: u32,
    cur: DeltaCursor,
}

impl<B: Source, D: Source> DeltaSource<B, D> {
    /// Check `delta` against `base` and return the result as a [`Source`].
    ///
    /// `max_len` is the largest result the device accepts; `buf` is the scratch
    /// the two checks that read everything use (any size; larger is faster).
    /// Nothing is written anywhere.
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

        // The base is the one the delta was made against.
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

        // The ops make exactly the result the head names.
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
        // A patch that changed under us fails here, as a short or malformed
        // read; one that changed but still decodes is caught by the stager's
        // hash of every part against the signed manifest.
        self.read_at(off, buf).map_err(|_| IoErr::Io)
    }
}

/// The bundle the running slot was staged from, read back from its set
/// directory: the marker (the manifest) and then the part files, in the order
/// the manifest lists them. This is the base of a [`DeltaSource`].
///
/// `Store` reads are sequential, so the stream stays open between reads; a read
/// ahead skips forward by reading and a read behind (or in another file)
/// reopens. The generator of the delta keeps its copies in ascending order where
/// it can for that reason.
///
/// The base is only read. Its manifest is verified under the trusted key when it
/// is opened, so a set directory somebody else wrote is not a base. A base that
/// is not the one a delta was made against is no danger either: the delta
/// refuses it ([`DeltaError::BaseHash`]), and a delta that produced a wrong
/// bundle would still fail the stager's checks against the signed manifest.
pub struct SetBase<S: Store> {
    store: S,
    dir: &'static [u8],
    /// The marker's name, then the parts', NUL padded.
    names: [[u8; NAME_LEN]; MAX_PARTS + 1],
    sizes: [u32; MAX_PARTS + 1],
    files: usize,
    total: u64,
    /// The open stream: handle, index of its file, bytes consumed from it.
    open: Option<(u32, usize, u64)>,
}

impl<S: Store> SetBase<S> {
    /// The set directory of `slot` as a base. `mb` and `msg` are the manifest
    /// buffers (`Work` keeps its own private to the module, so the caller lends
    /// these). Fails with the refusal the manifest earns, or `NotStaged` if the
    /// slot holds no set: a slot a kernel-only install wrote has none, and the
    /// update to it must come whole.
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
                break Err(Refusal::Format);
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
