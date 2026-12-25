// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot-time policy for the keystore NV index.
use crate::approval::Approval;
use crate::measurement::KernelSource;
use crate::policy::{self, Digest, Name};
use crate::session::Ticket;
use crate::tpm::{Adopted, Auth, Bound, NvPublic, Tpm, DIGEST_BYTES, PCR_COUNT, SECRET_ATTRS, SECRET_BYTES,
                 SECRET_INDEX, NV_WRITTEN, UNDELETABLE_ATTRS};
use crate::{wire, Error, Transport};

pub struct Release {
    stage: u8,
    approved: Digest,
    signer: Name,
    ticket: Ticket,
}

/// The PCR the firmware extends with the boot code it starts (boot manager, loaded images). PCR 7 (Secure Boot
/// policy) reads the same for any OS under one authority; PCRs 8 to 11 are the kernel's own stages by default.
pub const LOADER_PCRS: u32 = 1 << 4;

#[derive(Clone, Copy)]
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

    pub fn mask(&self) -> u32 {
        self.mask
    }

    /// The policy of an index of `kind` at today's PCR values.
    pub fn nv_policy(&self, kind: Bound) -> Result<Digest, Error> {
        policy::bound(kind.command(), self.mask, &self.values)
    }

    /// Define the owner-hierarchy index of `kind` (empty auth value, policy from [`Self::nv_policy`]), or adopt what is
    /// there when that is exactly this definition. Any other index, such as an earlier password one, is `NvMismatch`:
    /// it is neither trusted nor undefined here.
    pub fn provision<T: Transport>(&self, t: &mut Tpm<T>, index: u32, kind: Bound) -> Result<Adopted, Error> {
        t.nv_adopt(&[], index, kind.attrs(), kind.size(), &[], &self.nv_policy(kind)?)
    }

    /// The index has the shape [`Self::provision`] defines and another binding's policy: the PCRs it was bound to have changed.
    pub fn rebound<T: Transport>(&self, t: &mut Tpm<T>, index: u32, kind: Bound) -> bool {
        t.nv_read_public(index).is_ok_and(|p| self.of_other_pcrs(&p, kind))
    }

    /// As [`Self::provision`], after deleting an index of ours that is bound to other PCR values: what it held is gone.
    pub fn renew<T: Transport>(&self, t: &mut Tpm<T>, index: u32, kind: Bound) -> Result<Adopted, Error> {
        if self.rebound(t, index, kind) {
            t.nv_undefine(&[], index)?;
        }
        self.provision(t, index, kind)
    }

    pub(crate) fn of_other_pcrs(&self, p: &NvPublic, kind: Bound) -> bool {
        let ours = self.nv_policy(kind).is_ok_and(|d| p.policy == d);
        p.size == kind.size() && p.name_alg == wire::ALG_SHA256 && usize::from(p.policy_len) == DIGEST_BYTES && !ours
            && p.attrs & !crate::tpm::nv_state(kind.attrs()) & !UNDELETABLE_ATTRS == kind.attrs()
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

/// What the kernel knows of the code that started it, for [`Release::verify`].
#[derive(Clone, Copy)]
pub enum BootCode<'a> {
    /// The firmware's log replayed to the TPM's PCRs: every digest of PCR 4, in order.
    Logged(&'a [Digest]),
    /// No log, or one that does not replay.
    Unknown,
}

impl Release {
    /// Both signatures of `ap` must hold. With `strict` (Kconfig `KEYSTORE_TPM_BOOT_CODE`), `boot_code` must be a
    /// replayed log that [`Approval::admits_boot_code`]; the TPM verifies the list's signature, the check of the list
    /// against the log is the kernel's.
    pub fn verify<T: Transport>(t: &mut Tpm<T>, key: &[u8; 64], stage: u8, ap: &Approval,
        source: KernelSource, boot_code: BootCode, strict: bool) -> Result<Self, Error> {
        let digest = match source {
            KernelSource::ImageId => ap.image_id,
            KernelSource::BuildId | KernelSource::LiveText => azos_crypto::sha256::sha256(&ap.image_id),
        };
        if ap.floor_epoch().is_some() || t.pcr_read(stage)? != policy::stage_value(&digest) {
            return Err(Error::BadApproval);
        }
        let admitted = matches!(boot_code, BootCode::Logged(logged) if ap.admits_boot_code(logged));
        if strict && !admitted {
            return Err(Error::BadApproval);
        }
        let approved = policy::stage(stage, &digest)?;
        let handle = t.load_external(key)?;
        let ticket = t.verify_signature(handle, &policy::approval_hash(&approved), &ap.signature)
            .and_then(|ticket| t.verify_signature(handle, &ap.boot_code_digest(), &ap.boot_code_signature).map(|_| ticket));
        t.flush(handle)?;
        Ok(Self { stage, approved, signer: policy::key_name(key), ticket: ticket? })
    }
}
