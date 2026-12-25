// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The firmware's log of what it measured before the kernel ran, in the TCG PC Client crypto-agile format: replayed, it
//! gives the PCRs the TPM must hold, and with them every digest that went into the boot code's PCR.
//! The log is memory anybody before the kernel could write: nothing in it counts until its PCRs are the TPM's. The TPM
//! hashes only the digests, so an event's type and data are the writer's word even then, and code that already ran can
//! extend what it likes after its own measurement. What it cannot do is take its own digest out of the list.

use crate::policy::{self, Digest};
use crate::tpm::{MAX_BANKS, PCR_COUNT};
use crate::wire::{Reader, ALG_SHA256};
use crate::Error;

/// PCRs 0 to 7 are the firmware's; it leaves the rest at reset.
pub const FIRMWARE_PCRS: usize = 8;
/// Where the firmware measures the boot code it starts.
const BOOT_CODE_PCR: usize = 4;

/// The most measurements of boot code a log may hold: a longer list could not be shown whole, and is refused.
pub const BOOT_CODE_MAX: usize = 32;

const EV_NO_ACTION: u32 = 3;

/// What the PC Client firmware profile extends into PCR 4 that names no code: the EV_EFI_ACTION strings around a boot
/// option, and the separator (four zero bytes; SeaBIOS writes four 0xFF bytes).
pub fn boot_code_markers() -> [Digest; 4] {
    use azos_crypto::sha256::sha256;
    [sha256(b"Calling EFI Application from Boot Option"), sha256(b"Returning from EFI Application from Boot Option"),
     sha256(&[0; 4]), sha256(&[0xff; 4])]
}

const SPEC_ID: &[u8] = b"Spec ID Event03\0";
const STARTUP_LOCALITY: &[u8] = b"StartupLocality\0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    values: [Digest; FIRMWARE_PCRS],
    /// PCR 0 was extended: a locality said later is not where it started.
    started: bool,
    /// Measurements in PCRs 0 to 7.
    pub events: u32,
    boot_code: [Digest; BOOT_CODE_MAX],
    n_boot_code: usize,
}

fn le16(r: &mut Reader) -> Result<u16, Error> {
    let b = r.bytes(2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn le32(r: &mut Reader) -> Result<u32, Error> {
    let b = r.bytes(4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The digest sizes the log's first event declares, by bank.
struct Banks([(u16, u16); MAX_BANKS]);

impl Banks {
    fn read(r: &mut Reader) -> Result<Banks, Error> {
        let (_pcr, kind, _sha1) = (le32(r)?, le32(r)?, r.bytes(20)?);
        let len = le32(r)? as usize;
        let mut data = Reader::new(r.bytes(len)?);
        if kind != EV_NO_ACTION || data.bytes(SPEC_ID.len())? != SPEC_ID {
            return Err(Error::Malformed);
        }
        let _class_and_version = data.bytes(8)?;
        let n = le32(&mut data)? as usize;
        let mut banks = Banks([(0, 0); MAX_BANKS]);
        if n > MAX_BANKS {
            return Err(Error::Malformed);
        }
        for b in &mut banks.0[..n] {
            *b = (le16(&mut data)?, le16(&mut data)?);
        }
        if banks.size(ALG_SHA256)? != 32 {
            return Err(Error::Malformed);
        }
        Ok(banks)
    }

    fn size(&self, alg: u16) -> Result<usize, Error> {
        self.0.iter().find(|b| b.0 == alg && alg != 0).map(|b| usize::from(b.1)).ok_or(Error::Malformed)
    }
}

impl Replay {
    /// `log` from its first event on; it ends where the next event would be all zeros or all ones, or with the memory.
    pub fn of(log: &[u8]) -> Result<Replay, Error> {
        let mut r = Reader::new(log);
        let banks = Banks::read(&mut r)?;
        let mut out = Replay {
            values: [policy::ZERO; FIRMWARE_PCRS],
            started: false,
            events: 0,
            boot_code: [policy::ZERO; BOOT_CODE_MAX],
            n_boot_code: 0,
        };
        while r.remaining() >= 8 {
            let (pcr, kind) = (le32(&mut r)?, le32(&mut r)?);
            if matches!((pcr, kind), (0, 0) | (u32::MAX, u32::MAX)) {
                break;
            }
            let count = le32(&mut r)? as usize;
            if pcr >= u32::from(PCR_COUNT) || count > MAX_BANKS {
                return Err(Error::Malformed);
            }
            let mut sha256 = None;
            for _ in 0..count {
                let alg = le16(&mut r)?;
                let digest = r.bytes(banks.size(alg)?)?;
                if alg == ALG_SHA256 {
                    sha256 = <&Digest>::try_from(digest).ok();
                }
            }
            let len = le32(&mut r)? as usize;
            out.event(pcr as usize, kind, sha256, r.bytes(len)?)?;
        }
        Ok(out)
    }

    fn event(&mut self, pcr: usize, kind: u32, digest: Option<&Digest>, data: &[u8]) -> Result<(), Error> {
        if kind == EV_NO_ACTION {
            // PCR 0 starts at the locality that started the TPM.
            if let (0, false, Some(&[locality])) = (pcr, self.started, data.strip_prefix(STARTUP_LOCALITY)) {
                self.values[0][31] = locality;
            }
            return Ok(());
        }
        let digest = digest.ok_or(Error::Malformed)?;
        let Some(value) = self.values.get_mut(pcr) else { return Ok(()) };
        *value = policy::hash(&[&*value, digest]);
        self.events += 1;
        self.started |= pcr == 0;
        if pcr == BOOT_CODE_PCR {
            *self.boot_code.get_mut(self.n_boot_code).ok_or(Error::Malformed)? = *digest;
            self.n_boot_code += 1;
        }
        Ok(())
    }

    /// Every digest extended into PCR 4, in order: the boot manager, the loaders, and what they or the firmware marked.
    pub fn boot_code(&self) -> &[Digest] {
        &self.boot_code[..self.n_boot_code]
    }

    /// PCR 4 as the log says it is.
    pub fn boot_code_pcr(&self) -> &Digest {
        &self.values[BOOT_CODE_PCR]
    }

    /// The first of PCRs 0 to 7 whose logged history is not the one in the TPM. One the log leaves out must be at reset.
    pub fn mismatch(&self, mut read: impl FnMut(u8) -> Result<Digest, Error>) -> Result<Option<u8>, Error> {
        for (i, value) in (0u8..).zip(&self.values) {
            if read(i)? != *value {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
}
