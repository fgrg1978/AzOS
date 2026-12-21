// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot-time policy for the keystore NV index.
use crate::approval::Approval;
use crate::measurement::KernelSource;
use crate::policy::{self, Digest, Name};
use crate::session::Ticket;
use crate::tpm::{Adopted, Auth, NvPublic, Tpm, PCR_COUNT, SECRET_ATTRS, SECRET_BYTES, SECRET_INDEX,
                 NV_WRITTEN, UNDELETABLE_ATTRS};
use crate::{wire, Error, Transport};

pub struct Release {
    stage: u8,
    approved: Digest,
    signer: Name,
    ticket: Ticket,
}

/// The PCR the firmware extends with the boot code it starts (boot manager, loaded images). PCR 7 (Secure Boot
/// policy) reads the same for any OS under one authority; PCRs 8 to 10 are the kernel's own stages by default.
pub const LOADER_PCRS: u32 = 1 << 4;

pub struct Binding {
    mask: u32,
    values: Digest,
    pub measured: bool,
    loader: bool,
}

impl Binding {
    /// Strict: only an extended bound PCR in `LOADER_PCRS` counts; otherwise any external PCR does.
    #[must_use]
    pub fn admits(&self, strict: bool) -> bool {
        self.measured && (self.loader || !strict)
    }

    pub fn read<T: Transport>(t: &mut Tpm<T>, mask: u32, own: u32) -> Result<Self, Error> {
        policy::selection(mask)?;
        let mut hash = azos_crypto::sha256::Sha256::new();
        let (mut measured, mut loader) = (false, false);
        for p in (0..PCR_COUNT).filter(|p| mask & (1 << p) != 0) {
            let v = t.pcr_read(p)?;
            hash.update(&v);
            let reset = match p {
                0 => v[..31] == [0; 31] && v[31] <= 4,
                17..=22 => v == [0xff; 32],
                _ => v == policy::ZERO,
            };
            let external = own & (1 << p) == 0 && !matches!(p, 16 | 23) && !reset;
            measured |= external;
            loader |= external && LOADER_PCRS & (1 << p) != 0;
        }
        Ok(Self { mask, values: hash.finalize(), measured, loader })
    }

    fn command<T: Transport>(&self, t: &mut Tpm<T>, release: Option<&Release>,
        run: impl FnOnce(&mut Tpm<T>, Auth) -> Result<(), Error>) -> Result<(), Error> {
        let session = t.policy_session()?;
        let result = (|| {
            if let Some(r) = release {
                t.policy_pcr(session, 1 << r.stage)?;
                t.policy_authorize(session, &r.approved, &r.signer, &r.ticket)?;
            }
            t.policy_pcr(session, self.mask)?;
            run(t, Auth::Policy(session))
        })();
        if result.is_err() {
            let _ = t.flush(session);
        }
        result
    }

    pub fn load<T: Transport>(&self, t: &mut Tpm<T>, release: Option<&Release>,
        rng: &mut dyn FnMut(&mut [u8]) -> bool, out: &mut Digest) -> Result<(), Error> {
        let prefix = release.map_or(policy::ZERO, |r| policy::authorize(&r.signer));
        let policy = policy::pcr(&prefix, self.mask, &self.values)?;
        let kind = t.nv_adopt(&[], SECRET_INDEX, SECRET_ATTRS, SECRET_BYTES, &[], &policy)?;
        let written = t.nv_read_public(SECRET_INDEX)?.attrs & NV_WRITTEN != 0;
        // Only the dynamic WRITTEN bit comes from the second ReadPublic. The HMAC binds
        // the expected Name even if the device or bus reports stale state.
        let mut public = NvPublic { index: SECRET_INDEX, name_alg: wire::ALG_SHA256,
            attrs: SECRET_ATTRS | if kind == Adopted::Undeletable { UNDELETABLE_ATTRS } else { 0 },
            policy_len: 32, policy, size: SECRET_BYTES };
        let transfer = (|| {
            if !written {
                if !rng(out) { return Err(Error::NoEntropy); }
                self.command(t, release, |t, auth| t.with_salted(rng, |s| s.nv_write(public, auth, 0, out)))?;
            }
            public.attrs |= NV_WRITTEN;
            self.command(t, release, |t, auth| t.with_salted(rng, |s| s.nv_read(&public, auth, 0, out)))
        })();
        let mut result = transfer;
        for cc in [wire::CC_NV_WRITE_LOCK, wire::CC_NV_READ_LOCK] {
            result = result.and(self.command(t, release, |t, auth| t.nv_lock(cc, SECRET_INDEX, auth)));
        }
        if result.is_err() { azos_crypto::ct::secure_zero(out); }
        result
    }
}

impl Release {
    pub fn verify<T: Transport>(t: &mut Tpm<T>, key: &[u8; 64], stage: u8, ap: &Approval,
        source: KernelSource) -> Result<Self, Error> {
        let digest = match source {
            KernelSource::ImageId => ap.image_id,
            KernelSource::BuildId | KernelSource::LiveText => azos_crypto::sha256::sha256(&ap.image_id),
        };
        if ap.floor_epoch().is_some() || t.pcr_read(stage)? != policy::stage_value(&digest) {
            return Err(Error::BadApproval);
        }
        let approved = policy::stage(stage, &digest)?;
        let handle = t.load_external(key)?;
        let ticket = t.verify_signature(handle, &policy::approval_hash(&approved), &ap.signature);
        t.flush(handle)?;
        Ok(Self { stage, approved, signer: policy::key_name(key), ticket: ticket? })
    }
}
