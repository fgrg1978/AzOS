// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PCR commands over [`Sealed`]: the response HMAC proves the TPM ran the command it was sent.

use super::{Sealed, Shape};
use crate::policy::Digest;
use crate::tpm::{Auth, DIGEST_BYTES, MAX_BANKS, PCR_COUNT};
use crate::wire::{self, Reader};
use crate::{Error, Transport};
use azos_crypto::sha256::sha256;

const EVENT_MAX: usize = 1024;
const DIGESTS_MAX: usize = 4 + MAX_BANKS * (2 + 64);

impl<T: Transport> Sealed<'_, T> {
    fn pcr_command(&mut self, cc: u32, handle: u32, params: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        self.command(cc, Shape::Report, &[handle], &handle.to_be_bytes(), Auth::Session(&[]), &[], params, out)
    }

    fn event(&mut self, handle: u32, event: &[u8], out: &mut [u8; DIGESTS_MAX]) -> Result<usize, Error> {
        let mut params = [0; 2 + EVENT_MAX];
        params[..2].copy_from_slice(&(event.len() as u16).to_be_bytes());
        params[2..2 + event.len()].copy_from_slice(event);
        self.pcr_command(wire::CC_PCR_EVENT, handle, &params[..2 + event.len()], out)
    }

    /// Hash the event in every allocated bank and extend them. Return the SHA-256 measurement for the boot log.
    pub fn pcr_event(&mut self, pcr: u8, event: &[u8]) -> Result<Digest, Error> {
        if pcr >= PCR_COUNT || event.len() > EVENT_MAX {
            return Err(Error::BadArgument);
        }
        let mut out = [0; DIGESTS_MAX];
        let n = self.event(u32::from(pcr), event, &mut out)?;
        let mut r = Reader::new(&out[..n]);
        let count = r.u32()? as usize;
        if count > MAX_BANKS {
            return Err(Error::Malformed);
        }
        let digest = sha256(event);
        let mut verified = false;
        for _ in 0..count {
            let alg = r.u16()?;
            let value = r.bytes(wire::digest_bytes(alg).ok_or(Error::Malformed)?)?;
            if alg == wire::ALG_SHA256 {
                if verified || value != digest {
                    return Err(Error::Malformed);
                }
                verified = true;
            }
        }
        if !verified || r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        Ok(digest)
    }

    /// The image ID is already a SHA-256 measurement. Have the TPM hash it for the other banks without touching
    /// any PCR, then extend them all at once with the ID as the SHA-256 value.
    pub fn pcr_image_id(&mut self, pcr: u8, id: &Digest) -> Result<Digest, Error> {
        if pcr >= PCR_COUNT {
            return Err(Error::BadArgument);
        }
        let mut digests = [0; DIGESTS_MAX];
        let n = self.event(wire::RH_NULL, id, &mut digests)?;
        let mut r = Reader::new(&digests[..n]);
        let count = r.u32()? as usize;
        if count > MAX_BANKS {
            return Err(Error::Malformed);
        }
        let (mut seen, mut at, mut sha256_at) = ([0; MAX_BANKS], 4, None);
        for i in 0..count {
            let alg = r.u16()?;
            let len = wire::digest_bytes(alg).ok_or(Error::Malformed)?;
            r.bytes(len)?;
            if seen[..i].contains(&alg) {
                return Err(Error::Malformed);
            }
            seen[i] = alg;
            if alg == wire::ALG_SHA256 {
                sha256_at = Some(at + 2);
            }
            at += 2 + len;
        }
        let at = sha256_at.filter(|_| r.remaining() == 0).ok_or(Error::Malformed)?;
        digests[at..at + DIGEST_BYTES].copy_from_slice(id);
        self.pcr_command(wire::CC_PCR_EXTEND, u32::from(pcr), &digests[..n], &mut [])?;
        Ok(*id)
    }

    pub fn pcr_extend(&mut self, pcr: u8, digest: &Digest) -> Result<(), Error> {
        if pcr >= PCR_COUNT {
            return Err(Error::BadArgument);
        }
        let mut params = [0; 4 + 2 + DIGEST_BYTES];
        params[..4].copy_from_slice(&1u32.to_be_bytes());
        params[4..6].copy_from_slice(&wire::ALG_SHA256.to_be_bytes());
        params[6..].copy_from_slice(digest);
        self.pcr_command(wire::CC_PCR_EXTEND, u32::from(pcr), &params, &mut []).map(drop)
    }
}
