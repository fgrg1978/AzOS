// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! HMAC_DRBG over SHA-256 (NIST SP 800-90A §10.1.2) seeds the generators in [`crate::rng`].
//! Each generate updates the state to protect past output. After compromise,
//! future output remains predictable until a reseed with fresh entropy.

use crate::ct::secure_zero;
use crate::hkdf::hmac_sha256;
use crate::sha256::Sha256;

/// Initial seed credit covers 256 bits of entropy and a 128-bit nonce (§8.6.7).
pub const SEED_BYTES: usize = 48;

pub const RESEED_BYTES: usize = 32;

/// Generate requests allowed between reseeds (SP 800-90A Table 2, HMAC_DRBG).
pub const RESEED_INTERVAL: u64 = 1 << 48;

/// [`Pool::fill`] counts each chunk of up to this size as one generate request.
pub const MAX_REQUEST_BYTES: usize = 4096;

const OUT_BYTES: usize = 32;

pub struct Pool {
    k: [u8; OUT_BYTES],
    v: [u8; OUT_BYTES],
    credited: usize,
    ever_seeded: bool,
    /// Nothing counts toward the first seed any more.
    closed: bool,
    /// Generate requests since the last (re)seed, starting at 1 (§10.1.2.3).
    reseed_counter: u64,
}

impl Pool {
    pub const fn new() -> Self {
        Pool {
            k: [0x00; OUT_BYTES],
            v: [0x01; OUT_BYTES],
            credited: 0,
            ever_seeded: false,
            closed: false,
            reseed_counter: 1,
        }
    }

    fn update(&mut self, provided: &[u8]) {
        self.k = hmac_sha256(&self.k, &[&self.v, &[0x00], provided]);
        self.v = hmac_sha256(&self.k, &[&self.v]);
        if provided.is_empty() {
            return;
        }
        self.k = hmac_sha256(&self.k, &[&self.v, &[0x01], provided]);
        self.v = hmac_sha256(&self.k, &[&self.v]);
    }

    /// Credit is the number of input bytes the source vouches for, capped at the
    /// input length and accumulated across calls. RDSEED and RNDRRS receive full
    /// credit, Zkr ES16 receives half (2:1 conditioning), and RDRAND receives none.
    /// Even empty input updates the state.
    pub fn mix(&mut self, input: &[u8], credit: usize) {
        self.update(input);
        self.credit(credit.min(input.len()));
    }

    pub(crate) fn credit(&mut self, credit: usize) {
        if credit == 0 || self.closed {
            return;
        }
        self.credited = self.credited.saturating_add(credit);
        let need = if self.ever_seeded { RESEED_BYTES } else { SEED_BYTES };
        if self.credited >= need {
            self.ever_seeded = true;
            self.reseed_counter = 1;
            self.credited = 0;
        }
    }

    pub fn seeded(&self) -> bool {
        self.ever_seeded && self.reseed_counter <= RESEED_INTERVAL
    }

    /// From here on no input counts, so a pool without a seed never gets one. `false`: it has one, and nothing changes.
    pub(crate) fn stay_unseeded(&mut self) -> bool {
        self.closed = !self.ever_seeded;
        self.closed
    }

    /// Bytes credited toward the next seed; zero once a seed completed.
    pub fn credited(&self) -> usize {
        self.credited
    }

    /// If unseeded on entry, returns `false` and leaves `out` untouched. If the
    /// reseed interval expires between chunks, returns `false` with a valid prefix.
    pub fn fill(&mut self, out: &mut [u8]) -> bool {
        if !self.seeded() {
            return false;
        }
        for chunk in out.chunks_mut(MAX_REQUEST_BYTES) {
            if !self.seeded() {
                return false;
            }
            self.generate(chunk);
        }
        true
    }

    pub(crate) fn generate(&mut self, chunk: &mut [u8]) {
        let mut done = 0;
        while done < chunk.len() {
            self.v = hmac_sha256(&self.k, &[&self.v]);
            let n = (chunk.len() - done).min(OUT_BYTES);
            chunk[done..done + n].copy_from_slice(&self.v[..n]);
            done += n;
        }
        self.update(&[]);
        self.reseed_counter = self.reseed_counter.saturating_add(1);
    }
}

/// Ring-3 feeds default to mix-only so a compromised driver cannot seed the
/// pool with known bytes (`ENTROPY_RING3_FEED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedCredit {
    MixOnly,
    Credit,
}

impl FeedCredit {
    pub const fn credit(self, len: usize) -> usize {
        if cfg!(feature = "ring3-feed-credit-canary") {
            return len;
        }
        match self {
            FeedCredit::MixOnly => 0,
            FeedCredit::Credit => len,
        }
    }
}

pub use crate::rng::{
    apply_persisted_seed, credited, fill, fill_any, generation, mix, next_seed_record, seeded, vm_generation_changed,
};

pub const SEED_FILE_MAGIC: [u8; 4] = *b"SEED";
pub const SEED_FILE_VERSION: u8 = 1;
/// A persisted seed must cover the full initial seed credit on hardware without a TRNG.
pub const SEED_FILE_SEED_BYTES: usize = 64;
pub const SEED_FILE_BYTES: usize = 4 + 1 + SEED_FILE_SEED_BYTES + 4;

/// Writes magic, version, seed and the first four bytes of their SHA-256 digest, in order.
/// Returns the record length, or zero if the buffer is too short.
pub fn seed_file_encode(seed: &[u8; SEED_FILE_SEED_BYTES], out: &mut [u8]) -> usize {
    if out.len() < SEED_FILE_BYTES {
        return 0;
    }
    out[0..4].copy_from_slice(&SEED_FILE_MAGIC);
    out[4] = SEED_FILE_VERSION;
    out[5..5 + SEED_FILE_SEED_BYTES].copy_from_slice(seed);
    let tag = seed_file_tag(seed);
    out[5 + SEED_FILE_SEED_BYTES..SEED_FILE_BYTES].copy_from_slice(&tag);
    SEED_FILE_BYTES
}

/// Returns `None` for an incomplete, unrecognized or corrupt record. The
/// checksum detects torn writes. Anyone with raw disk write access can forge it.
#[must_use]
pub fn seed_file_decode(data: &[u8]) -> Option<[u8; SEED_FILE_SEED_BYTES]> {
    if data.len() < SEED_FILE_BYTES {
        return None;
    }
    if data[0..4] != SEED_FILE_MAGIC || data[4] != SEED_FILE_VERSION {
        return None;
    }
    let mut seed = [0u8; SEED_FILE_SEED_BYTES];
    seed.copy_from_slice(&data[5..5 + SEED_FILE_SEED_BYTES]);
    let tag = seed_file_tag(&seed);
    if data[5 + SEED_FILE_SEED_BYTES..SEED_FILE_BYTES] != tag {
        secure_zero(&mut seed);
        return None;
    }
    Some(seed)
}

fn seed_file_tag(seed: &[u8; SEED_FILE_SEED_BYTES]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(&SEED_FILE_MAGIC);
    h.update(&[SEED_FILE_VERSION]);
    h.update(seed);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum SeedLoad {
    Absent,
    /// Credit was granted after the replacement record was durably stored.
    Credited,
    /// Mixed without credit.
    Stirred,
}

pub struct SeedRotation {
    pub load: SeedLoad,
    /// Device write/flush result, or `None` if no replacement was attempted.
    pub stored: Option<Result<bool, ()>>,
}

pub(crate) struct SeedApply {
    load: SeedLoad,
    pending_credit: bool,
    fresh: Option<[u8; SEED_FILE_BYTES]>,
}

impl SeedApply {
    pub(crate) fn store(mut self, write: impl FnOnce(&[u8]) -> Result<bool, ()>, credit: impl FnOnce()) -> SeedRotation {
        let stored = self.fresh.as_mut().map(|record| {
            let result = write(record);
            secure_zero(record);
            result
        });
        if self.pending_credit && stored == Some(Ok(true)) {
            credit();
            self.load = SeedLoad::Credited;
        }
        SeedRotation { load: self.load, stored }
    }
}

impl Pool {
    pub(crate) fn stir_record(&mut self, sector: &[u8]) -> SeedLoad {
        match seed_file_decode(sector) {
            None => SeedLoad::Absent,
            Some(mut seed) => {
                self.mix(&seed, 0);
                secure_zero(&mut seed);
                SeedLoad::Stirred
            }
        }
    }

    pub(crate) fn replace_record(&mut self, load: SeedLoad, allow_credit: bool) -> SeedApply {
        let pending_credit = allow_credit && load == SeedLoad::Stirred && !self.seeded();
        let fresh = (self.seeded() || pending_credit).then(|| self.seed_record());
        SeedApply { load, pending_credit, fresh }
    }

    pub fn apply_persisted_seed(
        &mut self, sector: &[u8], allow_credit: bool, write: impl FnOnce(&[u8]) -> Result<bool, ()>,
    ) -> SeedRotation {
        let load = self.stir_record(sector);
        self.replace_record(load, allow_credit).store(write, || self.credit(SEED_FILE_SEED_BYTES))
    }

    fn seed_record(&mut self) -> [u8; SEED_FILE_BYTES] {
        let mut seed = [0u8; SEED_FILE_SEED_BYTES];
        self.generate(&mut seed);
        let mut rec = [0u8; SEED_FILE_BYTES];
        seed_file_encode(&seed, &mut rec);
        secure_zero(&mut seed);
        rec
    }

    pub fn next_seed_record(&mut self) -> Option<[u8; SEED_FILE_BYTES]> {
        self.seeded().then(|| self.seed_record())
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum SeedTail {
    /// The reserved tail is clear, or the AzOS records partition is usable.
    Clear,
    /// A partition or bare FAT32 volume overlaps the tail.
    FilesystemReaches,
    UnknownLayout,
    /// Writing the tail would corrupt the backup GPT.
    GptBackupReaches,
    TooSmall,
    /// The records partition is too small or GPT backup verification failed.
    RecordsRefused,
}

/// Checks the reserved tail against published `(start, sector_count)` extents.
/// On GPT the backup table occupies space outside those extents.
///
/// Capacity, tail and extents count 512-byte sectors on every disk. `block_sectors` is the disk's logical block in them (8 on one of
/// 4 KiB): a GPT header names blocks, a FAT32 volume counts in 512 bytes or in blocks, as its boot sector says.
#[must_use]
pub fn seed_tail_check(
    capacity_sectors: u64,
    tail_sectors: u64,
    block_sectors: u64,
    partitions: &[(u64, u64)],
    sector0: &[u8],
    sector1: &[u8],
) -> SeedTail {
    if capacity_sectors <= tail_sectors {
        return SeedTail::TooSmall;
    }
    let tail_start = capacity_sectors - tail_sectors;
    if !partitions.is_empty() {
        for &(start, len) in partitions {
            if start.saturating_add(len) > tail_start {
                return SeedTail::FilesystemReaches;
            }
        }
        if is_protective_mbr(sector0) {
            // The backup array sits below its header, so a header below the
            // tail keeps both out of it.
            return match gpt_alternate_lba(sector1) {
                None => SeedTail::UnknownLayout,
                Some(alt) if alt.saturating_mul(block_sectors) >= tail_start => SeedTail::GptBackupReaches,
                Some(_) => SeedTail::Clear,
            };
        }
        return SeedTail::Clear;
    }
    // Without partitions, only a FAT32 boot sector gives us a known volume extent.
    if sector0.len() < 512 || sector0[510] != 0x55 || sector0[511] != 0xAA {
        return SeedTail::UnknownLayout;
    }
    let volume_unit = u64::from(u16::from_le_bytes([sector0[11], sector0[12]])) / 512;
    let tot16 = u16::from_le_bytes([sector0[19], sector0[20]]);
    let tot32 = u32::from_le_bytes([sector0[32], sector0[33], sector0[34], sector0[35]]);
    let known = sector0[11] == 0 && (volume_unit == 1 || volume_unit == block_sectors);
    if !known || volume_unit == 0 || tot16 != 0 || tot32 == 0 {
        return SeedTail::UnknownLayout;
    }
    if u64::from(tot32).saturating_mul(volume_unit) > tail_start {
        return SeedTail::FilesystemReaches;
    }
    SeedTail::Clear
}

fn is_protective_mbr(sector0: &[u8]) -> bool {
    sector0.len() >= 512
        && sector0[510] == 0x55
        && sector0[511] == 0xAA
        && (0..4).any(|i| sector0[446 + 16 * i + 4] == 0xEE)
}

// The partition parser validates the primary GPT header before publishing its extents.
fn gpt_alternate_lba(sector1: &[u8]) -> Option<u64> {
    if sector1.len() < 40 || &sector1[0..8] != b"EFI PART" {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&sector1[32..40]);
    Some(u64::from_le_bytes(b))
}
