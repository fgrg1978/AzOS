// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Salted TPM2 HMAC sessions with AES-128-CFB parameter protection.

use crate::policy::{self, Digest};
use crate::tis::{Duration, RESP_MAX};
use crate::root::Binding;
use crate::tpm::{bank_base, floor_bank, floor_level, floor_spare, nv_definition, Adopted, Auth, Bound, NvPublic, Tpm, AUTH_MAX, CHAIN_BYTES, BANK_OPENED, COUNTER_BYTES, FLOOR_BANKS, FLOOR_BITS,
    FLOOR_BYTES, FLOOR_MAX, NV_WRITTEN, UNDELETABLE_ATTRS};
use crate::wire::{self, Cmd, Reader};
use crate::{Error, Transport};
use azos_crypto::{aes::Aes128, ct::{ct_eq, scrub_stack, secure_zero}, hkdf::hmac_sha256, sha256::{chained, sha256}};
use azos_ecdh::{agree, Agreement, Refused, Zeroizing};

mod pcr;

type Rng<'a> = dyn FnMut(&mut [u8]) -> bool + 'a;

// Restricted decrypt primary of the null hierarchy, NIST P-256, AES-128-CFB.
const PRIMARY: [u8; 22] = [
    0, 0x23, 0, 0x0b, 0, 3, 4, 0x72, 0, 0, 0, 6, 0, 128, 0, 0x43, 0, 0x10, 0, 3, 0, 0x10,
];

// The TCG EK Credential Profile's low-range ECC P-256 template (restricted decrypt key of the endorsement
// hierarchy, policy PolicySecret(RH_ENDORSEMENT)) up to its unique field.
const EK: [u8; 54] = [
    0, 0x23, 0, 0x0b, 0, 3, 0, 0xb2, 0, 0x20, 0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46,
    0xa5, 0xd7, 0x24, 0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
    0, 6, 0, 128, 0, 0x43, 0, 0x10, 0, 3, 0, 0x10,
];

// Its unique field: two zero coordinates of 32 bytes, the point the TPM derives from its endorsement seed.
const EK_UNIQUE: [u8; 68] = {
    let mut u = [0; 68];
    u[1] = 32;
    u[35] = 32;
    u
};

fn primary_agreement(body: &[u8], template: &[u8], pinned: &mut Option<policy::Name>, scalar: &[u8; 32], agreement: &mut Agreement)
    -> Result<(), Error>
{
    let mut r = Reader::new(wire::session_params(body)?);
    let public = r.tpm2b()?;
    let _creation = (r.tpm2b()?, r.tpm2b()?, r.u16()?, r.u32()?, r.tpm2b()?);
    let name = policy::name(sha256(public));
    if r.tpm2b()? != name || r.remaining() != 0 {
        return Err(Error::Malformed);
    }
    let mut r = Reader::new(public);
    if r.bytes(template.len())? != template {
        return Err(Error::Malformed);
    }
    let mut point = [4; 65];
    for coordinate in point[1..].chunks_exact_mut(32) {
        let v = r.tpm2b()?;
        let pad = 32usize.checked_sub(v.len()).ok_or(Error::Malformed)?;
        coordinate[..pad].fill(0);
        coordinate[pad..].copy_from_slice(v);
    }
    agree(scalar, &point, agreement).map_err(|e| match e {
        Refused::Scalar => Error::NoEntropy,
        Refused::Peer => Error::Malformed,
    })?;
    if r.remaining() != 0 || *pinned.get_or_insert(name) != name {
        return Err(Error::Integrity);
    }
    Ok(())
}

fn report(params: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    out.get_mut(..params.len()).ok_or(Error::Malformed)?.copy_from_slice(params);
    Ok(params.len())
}

fn kdfa(key: &[u8], label: &[u8], newer: &Digest, older: &Digest) -> Digest {
    hmac_sha256(key, &[&1u32.to_be_bytes(), label, newer, older, &256u32.to_be_bytes()])
}

// Out of line, so what the hash leaves of the shared secret lies where `scrub_stack` zeroes.
#[inline(never)]
fn salt_of(agreement: &Agreement) -> Digest {
    policy::hash(&[&1u32.to_be_bytes(), agreement.shared_x(), b"SECRET\0", &agreement.public_x, &agreement.peer_x])
}

fn cfb(key: &[u8], newer: &Digest, older: &Digest, data: &mut [u8], encrypt: bool) {
    let material = Zeroizing::new(kdfa(key, b"CFB\0", newer, older));
    let aes = Aes128::new(material[..16].try_into().unwrap());
    let mut feedback: [u8; 16] = material[16..].try_into().unwrap();
    for block in data.chunks_mut(16) {
        aes.encrypt_block(&mut feedback);
        for (byte, f) in block.iter_mut().zip(&mut feedback) {
            let input = *byte;
            *byte ^= *f;
            *f = if encrypt { *byte } else { input };
        }
    }
    secure_zero(&mut feedback);
}

/// Which first parameter the session encrypts: neither, the command's, or the response's.
#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Plain,
    Seal,
    Unseal,
    /// As `Unseal`, with more parameters after the encrypted one.
    Describe,
    /// Response parameters handed back as they came, authenticated.
    Report,
}

/// What [`Sealed::floor_carry`] found of a floor index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carried {
    pub bits: u64,
    /// It was bound to other PCR values, or a cut had left it aside.
    pub moved: bool,
    /// It could not be taken over (the TPM's platform made it undeletable, or the owner has a password): its level still
    /// reads and holds, and nothing raises it.
    pub frozen: bool,
}

impl Carried {
    pub fn level(&self) -> u32 {
        floor_level(self.bits.to_be_bytes())
    }
}

/// Whose an index of ours is.
#[derive(Clone, Copy)]
struct Place {
    /// Bound to the PCR values of this boot.
    current: bool,
    /// The owner hierarchy cannot delete it.
    fixed: bool,
    written: bool,
}

impl Place {
    /// It holds a value or a binding that nothing here replaces.
    fn stuck(&self) -> bool {
        self.fixed && (self.written || !self.current)
    }
}

#[derive(Clone, Copy)]
struct Slot {
    bits: u64,
    current: bool,
    fixed: bool,
}

/// What [`Sealed::chain_carried`] found of an extend index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarriedChain {
    pub value: Digest,
    /// The value is still bound to the PCR values of an earlier loader or kernel, or a move from them was cut:
    /// [`Sealed::chain_rebind`] ends it.
    pub moved: bool,
    /// Its index cannot be deleted: while it is bound to other PCR values it says what it holds and takes no more.
    pub fixed: bool,
}

/// What [`Sealed::floor_carry_banks`] found of a floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarriedFloor {
    pub level: u32,
    pub whole: bool,
    pub moved: bool,
    /// Some bank of it was: the level holds and nothing raises it.
    pub frozen: bool,
}

/// The floor the raw bits of the banks prove, and whether none contradicts another. The banks fill in order, each after the
/// one above it is marked: those above the first that is not full hold a mark at most.
fn floor_of_banks(banks: &[Option<u64>; FLOOR_BANKS as usize]) -> (u32, bool) {
    let (mut level, mut whole, mut open) = (0, true, false);
    for (bank, held) in (0..).zip(banks) {
        let mark = if bank == 0 { 0 } else { BANK_OPENED };
        let bits = held.unwrap_or(0);
        let opened = held.is_some() && bits & u64::from(mark) == u64::from(mark);
        let inside = if opened { floor_level(bits.to_be_bytes()) - mark } else { 0 };
        if opened && (inside != 0 || !open) {
            level = level.max(bank_base(bank) + inside);
        }
        whole &= if open { inside == 0 } else { opened };
        open |= inside + mark < FLOOR_BITS;
    }
    (level, whole)
}

/// What the banks of a floor hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloorState {
    /// The floor is at least this.
    pub level: u32,
    /// Undeletable only if every bank read is.
    pub kind: Adopted,
    /// No bank contradicts another, so the floor is `level`.
    pub whole: bool,
}

pub struct Sealed<'a, T: Transport> {
    tpm: &'a mut Tpm<T>,
    rng: &'a mut Rng<'a>,
    handle: u32,
    key: Zeroizing<Digest>,
    nonce: Digest,
}

impl<T: Transport> Tpm<T> {
    pub fn with_salted<R>(&mut self, rng: &mut Rng, op: impl FnOnce(&mut Sealed<T>) -> Result<R, Error>) -> Result<R, Error> {
        let mut scalar = Zeroizing::new([0; 32]);
        let mut caller = [0; 32];
        if !rng(&mut *scalar) || !rng(&mut caller) {
            return Err(Error::NoEntropy);
        }
        let mut buf = [0; RESP_MAX];
        let (primary, body) = self.create_salt_key(&mut buf)?;
        // The block's end wipes the agreement where it lies. `drop` would wipe a copy.
        let session = {
            let mut agreement = Agreement::new();
            match self.salt_ek {
                Some(pin) => primary_agreement(body, &EK, &mut Some(pin), &scalar, &mut agreement),
                None => primary_agreement(body, &PRIMARY, &mut self.salt_primary, &scalar, &mut agreement),
            }.and_then(|()| self.start_hmac(primary, &agreement, &caller))
        };
        let flushed = self.flush(primary);
        let (handle, key, nonce) = session?;
        let result = flushed.and_then(|()| op(&mut Sealed { tpm: self, rng, handle, key, nonce }));
        let flushed = self.flush(handle);
        result.and_then(|v| flushed.map(|()| v))
    }

    /// Salt the sessions to the endorsement key whose name is `name` (see [`Self::ek_name`]) instead of a fresh
    /// null-hierarchy key: a bus interposer cannot answer for a key it does not hold, so only that TPM shares the salt.
    /// A TPM whose endorsement key differs, or whose endorsement hierarchy refuses the empty auth, gets no session.
    pub fn pin_salt_ek(&mut self, name: policy::Name) {
        self.salt_ek = Some(name);
    }

    /// The name of this TPM's endorsement key: the value to pin at provisioning, taken from a TPM trusted at that moment.
    pub fn ek_name(&mut self) -> Result<policy::Name, Error> {
        let mut buf = [0; RESP_MAX];
        let (key, body) = self.create_primary(wire::RH_ENDORSEMENT, &EK, &EK_UNIQUE, &mut buf)?;
        let mut name = None;
        let checked = primary_agreement(body, &EK, &mut name, &[1; 32], &mut Agreement::new());
        let flushed = self.flush(key);
        checked?;
        flushed?;
        name.ok_or(Error::Malformed)
    }

    fn create_salt_key<'b>(&mut self, buf: &'b mut [u8; RESP_MAX]) -> Result<(u32, &'b [u8]), Error> {
        match self.salt_ek {
            Some(_) => self.create_primary(wire::RH_ENDORSEMENT, &EK, &EK_UNIQUE, buf),
            None => self.create_primary(wire::RH_NULL, &PRIMARY, &[0; 4], buf),
        }
    }

    fn create_primary<'b>(&mut self, hierarchy: u32, template: &[u8], unique: &[u8], buf: &'b mut [u8; RESP_MAX])
        -> Result<(u32, &'b [u8]), Error>
    {
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_CREATE_PRIMARY);
        c.u32(hierarchy);
        c.pw_auth(&[]);
        c.tpm2b(&[0; 4]);
        c.u16((template.len() + unique.len()) as u16);
        c.bytes(template);
        c.bytes(unique);
        c.tpm2b(&[]);
        c.u32(0);
        let body = self.run(c.finish()?, Duration::Long, wire::ST_SESSIONS, buf)?;
        let handle = Reader::new(body).u32()?;
        if handle >> 24 != 0x80 {
            return Err(Error::Malformed);
        }
        Ok((handle, &body[4..]))
    }

    /// As [`Self::with_salted`], but an `rng` that is not seeded runs `op` without a session, over
    /// the password transcript that authenticates nothing: the flag says which one ran. With a pinned
    /// endorsement key that fallback is refused: the pin promises every command is authenticated.
    pub fn with_nv<R>(&mut self, rng: &mut Rng, op: impl FnOnce(&mut Sealed<T>) -> Result<R, Error>) -> Result<(R, bool), Error> {
        if rng(&mut [0; 1]) {
            return self.with_salted(rng, op).map(|v| (v, true));
        }
        if self.salt_ek.is_some() {
            return Err(Error::NoEntropy);
        }
        op(&mut Sealed::bare(self, rng)).map(|v| (v, false))
    }

    /// `op` over the password transcript only, for tests.
    #[cfg(feature = "test-support")]
    pub fn unsealed<R>(&mut self, op: impl FnOnce(&mut Sealed<T>) -> Result<R, Error>) -> Result<R, Error> {
        op(&mut Sealed::bare(self, &mut |_| false))
    }

    fn start_hmac(&mut self, primary: u32, agreement: &Agreement, caller: &Digest)
        -> Result<(u32, Zeroizing<Digest>, Digest), Error>
    {
        let salt = Zeroizing::new(salt_of(agreement));
        scrub_stack();
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_START_AUTH_SESSION);
        c.u32(primary);
        c.u32(wire::RH_NULL);
        c.tpm2b(caller);
        c.u16(68);
        c.tpm2b(&agreement.public_x);
        c.tpm2b(&agreement.public_y);
        c.u8(wire::SE_HMAC);
        c.u16(wire::ALG_AES);
        c.u16(128);
        c.u16(wire::ALG_CFB);
        c.u16(wire::ALG_SHA256);
        let mut out = [0; RESP_MAX];
        let mut r = Reader::new(self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut out)?);
        let handle = r.u32()?;
        if handle >> 24 != 2 {
            return Err(Error::Malformed);
        }
        if let Ok(nonce) = r.tpm2b().and_then(|n| <&Digest>::try_from(n).map_err(|_| Error::Malformed)) {
            if r.remaining() == 0 {
                return Ok((handle, Zeroizing::new(kdfa(&*salt, b"ATH\0", nonce, caller)), *nonce));
            }
        }
        let _ = self.flush(handle);
        Err(Error::Malformed)
    }
}

impl<'a, T: Transport> Sealed<'a, T> {
    fn bare(tpm: &'a mut Tpm<T>, rng: &'a mut Rng<'a>) -> Self {
        Sealed { tpm, rng, handle: 0, key: Zeroizing::new([0; 32]), nonce: [0; 32] }
    }
}

impl<T: Transport> Sealed<'_, T> {
    /// True when commands use the salted HMAC session.
    pub fn is_salted(&self) -> bool {
        self.handle != 0
    }

    #[expect(clippy::too_many_arguments, reason = "one transcript routine keeps command, handles, names and parameters together")]
    fn command(&mut self, cc: u32, shape: Shape, handles: &[u32], name: &[u8], auth: Auth, input: &[u8], suffix: &[u8],
        output: &mut [u8]) -> Result<usize, Error>
    {
        let extra = !matches!(auth, Auth::Session(_));
        // Nothing to encrypt: a second session that only authenticates needs the audit attribute (swtpm takes it, hardware TPMs are not assumed to),
        // so the caller proves the state by reading it back under the session.
        if !self.is_salted() || extra && matches!(shape, Shape::Plain | Shape::Report) {
            return self.plain(cc, shape, handles, auth, [input, suffix], output);
        }
        let mut key = Zeroizing::new([0; 32 + AUTH_MAX]);
        key[..32].copy_from_slice(&*self.key);
        let value = match auth {
            Auth::Session(v) if v.len() <= AUTH_MAX => &v[..v.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1)],
            Auth::Policy(_) | Auth::Password([]) => &[],
            _ => return Err(Error::BadArgument),
        };
        key[32..32 + value.len()].copy_from_slice(value);
        let key = &key[..32 + value.len()];
        let mut caller = [0; 32];
        if !(self.rng)(&mut caller) {
            return Err(Error::NoEntropy);
        }
        let attrs = wire::SA_CONTINUE | match shape {
            Shape::Plain | Shape::Report => 0,
            Shape::Seal => wire::SA_DECRYPT,
            Shape::Unseal | Shape::Describe => wire::SA_ENCRYPT,
        };
        let mut c = Cmd::new(wire::ST_SESSIONS, cc);
        for &h in handles {
            c.u32(h);
        }
        let area = c.pos();
        c.u32(0);
        if extra {
            auth.entry(&mut c)?;
        }
        c.u32(self.handle);
        c.tpm2b(&caller);
        c.u8(attrs);
        c.tpm2b(&[0; 32]);
        c.put_u32_at(area, (c.pos() - area - 4) as u32);
        let at = c.pos();
        if shape == Shape::Seal {
            c.tpm2b(input);
            cfb(key, &caller, &self.nonce, c.from_mut(at + 2), true);
        }
        c.bytes(suffix);
        let second_name = if handles.len() == 2 { name } else { &[] };
        let cp = policy::hash(&[&cc.to_be_bytes(), name, second_name, c.from(at)]);
        c.from_mut(at - 32)[..32].copy_from_slice(&hmac_sha256(key, &[&cp, &caller, &self.nonce, &[attrs]]));
        let mut buf = [0; RESP_MAX];
        let body = self.tpm.run(c.finish()?, Duration::Medium, wire::ST_SESSIONS, &mut buf)?;
        let (params, sessions) = wire::split_sessions(body)?;
        let mut r = Reader::new(sessions);
        if extra {
            let (nonce, flags, mac) = (r.tpm2b()?, r.u8()?, r.tpm2b()?);
            let password = matches!(auth, Auth::Password(_));
            if (password && !nonce.is_empty()) || flags != u8::from(password) || !mac.is_empty() {
                return Err(Error::Malformed);
            }
        }
        let newer: &Digest = r.tpm2b()?.try_into().map_err(|_| Error::Malformed)?;
        let flags = r.u8()?;
        let rp = policy::hash(&[&0u32.to_be_bytes(), &cc.to_be_bytes(), params]);
        let expected = hmac_sha256(key, &[&rp, newer, &caller, &[flags]]);
        if !ct_eq(&expected, r.tpm2b()?) || r.remaining() != 0 {
            return Err(Error::Integrity);
        }
        self.nonce = *newer;
        if shape == Shape::Report {
            return report(params, output);
        }
        let mut r = Reader::new(params);
        if matches!(shape, Shape::Unseal | Shape::Describe) {
            let ciphertext = r.tpm2b()?;
            if ciphertext.len() != output.len() || shape == Shape::Unseal && r.remaining() != 0 {
                return Err(Error::Malformed);
            }
            output.copy_from_slice(ciphertext);
            cfb(key, newer, &caller, output, false);
        } else if r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        Ok(output.len())
    }

    /// No session: the password transcript of [`Tpm`]'s own NV commands. Nothing is authenticated.
    fn plain(&mut self, cc: u32, shape: Shape, handles: &[u32], auth: Auth, [input, suffix]: [&[u8]; 2], output: &mut [u8])
        -> Result<usize, Error>
    {
        let mut c = Cmd::new(wire::ST_SESSIONS, cc);
        for &h in handles {
            c.u32(h);
        }
        match auth {
            Auth::Session(v) => Auth::Password(v),
            other => other,
        }.put(&mut c)?;
        if shape == Shape::Seal {
            c.tpm2b(input);
        }
        c.bytes(suffix);
        let mut buf = [0; RESP_MAX];
        let body = self.tpm.run(c.finish()?, Duration::Medium, wire::ST_SESSIONS, &mut buf)?;
        let params = wire::session_params(body)?;
        if shape == Shape::Report {
            return report(params, output);
        }
        let mut r = Reader::new(params);
        if shape == Shape::Unseal {
            let data = r.tpm2b()?;
            if data.len() != output.len() {
                return Err(Error::Malformed);
            }
            output.copy_from_slice(data);
        }
        if r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        Ok(output.len())
    }

    fn nv_chunk(&mut self, public: &NvPublic, offset: u16, len: usize, auth: Auth, read: bool) -> Result<usize, Error> {
        if len > usize::from(public.size.saturating_sub(offset)) {
            return Err(Error::BadArgument);
        }
        self.room(public, len, auth, read)
    }

    /// The most bytes one command or response carries: the command header, handles, authorization
    /// size, sessions and NV parameters come off the TPM's limits.
    fn room(&mut self, public: &NvPublic, len: usize, auth: Auth, read: bool) -> Result<usize, Error> {
        if !public.nameable() || len == 0 {
            return Err(Error::BadArgument);
        }
        let limits = self.tpm.limits()?;
        let extra = !matches!(auth, Auth::Session(_));
        let cmd_overhead = 10 + 8 + 4 + 73 + 9 * usize::from(extra) + 4;
        let rsp_extra = match auth { Auth::Policy(_) => 5 + 16, Auth::Password(_) => 5, _ => 0 };
        let rsp_overhead = 10 + 4 + 69 + rsp_extra;
        if limits.command < cmd_overhead || limits.response < rsp_overhead {
            return Err(Error::BadArgument);
        }
        let room = if read { limits.response.saturating_sub(rsp_overhead + 2) } else { limits.command - cmd_overhead };
        let chunk = limits.nv.min(room);
        if chunk == 0 || matches!(auth, Auth::Policy(_)) && len > chunk {
            return Err(Error::BadArgument);
        }
        Ok(chunk)
    }

    pub fn nv_read(&mut self, public: &NvPublic, auth: Auth, mut offset: u16, out: &mut [u8]) -> Result<(), Error> {
        let chunk = self.nv_chunk(public, offset, out.len(), auth, true)?;
        for part in out.chunks_mut(chunk) {
            let mut params = [0; 4];
            params[..2].copy_from_slice(&(part.len() as u16).to_be_bytes());
            params[2..].copy_from_slice(&offset.to_be_bytes());
            let name = public.name();
            if let Err(e) = self.command(wire::CC_NV_READ, Shape::Unseal, &[public.index; 2], &name, auth, &[], &params, part) {
                secure_zero(out);
                return Err(e);
            }
            offset += part.len() as u16;
        }
        Ok(())
    }

    pub fn nv_write(&mut self, public: NvPublic, auth: Auth, mut offset: u16, data: &[u8]) -> Result<(), Error> {
        let chunk = self.nv_chunk(&public, offset, data.len(), auth, false)?;
        // The first successful write sets WRITTEN, even if a later chunk fails.
        if public.attrs & NV_WRITTEN == 0 && data.len() > chunk {
            return Err(Error::BadArgument);
        }
        for part in data.chunks(chunk) {
            let name = public.name();
            self.command(wire::CC_NV_WRITE, Shape::Seal, &[public.index; 2], &name, auth, part, &offset.to_be_bytes(), &mut [])?;
            offset += part.len() as u16;
        }
        Ok(())
    }

    /// One command: the TPM hashes `data` into the index, so it cannot be split.
    pub fn nv_extend(&mut self, public: &NvPublic, auth: Auth, data: &[u8]) -> Result<(), Error> {
        if data.len() > self.room(public, data.len(), auth, false)? {
            return Err(Error::BadArgument);
        }
        self.command(wire::CC_NV_EXTEND, Shape::Seal, &[public.index; 2], &public.name(), auth, data, &[], &mut []).map(drop)
    }

    pub fn nv_increment(&mut self, public: &NvPublic, auth: Auth) -> Result<(), Error> {
        if !public.nameable() {
            return Err(Error::BadArgument);
        }
        self.command(wire::CC_NV_INCREMENT, Shape::Plain, &[public.index; 2], &public.name(), auth, &[], &[], &mut []).map(drop)
    }

    pub fn nv_set_bits(&mut self, public: &NvPublic, auth: Auth, bits: u64) -> Result<(), Error> {
        if !public.nameable() {
            return Err(Error::BadArgument);
        }
        self.command(wire::CC_NV_SET_BITS, Shape::Plain, &[public.index; 2], &public.name(), auth, &[], &bits.to_be_bytes(), &mut []).map(drop)
    }

    /// The index as the TPM holds it. Its `NV_ReadPublic` reply is not authenticated, so the claim is
    /// proved: an encrypted `NV_ReadPublic` whose HMAC covers the Name that claim implies is accepted
    /// by the TPM only if the Name is its own. A claim that fails is retried with the other value of
    /// `NV_WRITTEN`; a lie costs a command and never turns a written index into an unwritten one.
    fn state(&mut self, index: u32) -> Result<NvPublic, Error> {
        let claimed = self.tpm.nv_read_public(index)?;
        if !self.is_salted() {
            return Ok(claimed);
        }
        let mut other = claimed;
        other.attrs ^= NV_WRITTEN;
        match self.prove(&claimed) {
            Err(Error::Tpm(_)) => self.prove(&other).map(|()| other),
            proved => proved.map(|()| claimed),
        }
    }

    fn prove(&mut self, public: &NvPublic) -> Result<(), Error> {
        if !public.nameable() {
            return Err(Error::BadArgument);
        }
        let mut area = [0; 14 + 32];
        let n = public.area(&mut area);
        let mut got = [0; 14 + 32];
        self.command(wire::CC_NV_READ_PUBLIC, Shape::Describe, &[public.index], &public.name(), Auth::Session(&[]), &[], &[],
            &mut got[..n])?;
        if got[..n] != area[..n] {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    /// `out` holds the index's value, or zeros while the TPM proved it was never written.
    fn load(&mut self, index: u32, out: &mut [u8]) -> Result<NvPublic, Error> {
        let public = self.state(index)?;
        if public.attrs & NV_WRITTEN != 0 {
            self.nv_read(&public, Auth::Session(&[]), 0, out)?;
        } else {
            out.fill(0);
        }
        Ok(public)
    }

    /// As `load`, for an index that must be `kind` under `binding`: the definition the TPM proved is the one classified
    /// and the one read, so the hierarchy reported is that of the index whose value comes back.
    fn load_adopted(&mut self, index: u32, binding: &Binding, kind: Bound, out: &mut [u8]) -> Result<Adopted, Error> {
        let public = self.state(index)?;
        let adopted = nv_definition(&public, kind.attrs(), kind.size(), &binding.nv_policy(kind)?)?;
        if public.attrs & NV_WRITTEN != 0 {
            self.nv_read(&public, Auth::Session(&[]), 0, out)?;
        } else {
            out.fill(0);
        }
        Ok(adopted)
    }

    /// `op` with a policy session that allows `cc` once the PCRs of `mask` hold the values the index's policy was made at.
    fn bound<R>(&mut self, mask: u32, cc: u32, op: impl FnOnce(&mut Self, Auth) -> Result<R, Error>) -> Result<R, Error> {
        let session = self.tpm.policy_session()?;
        let result = self.tpm.policy_command_code(session, cc)
            .and_then(|()| self.tpm.policy_pcr(session, mask))
            .and_then(|()| op(self, Auth::Policy(session)));
        if result.is_err() {
            let _ = self.tpm.flush(session);
        }
        result
    }

    /// The floor over the banks of `index`. A bank somebody undefined, or undefined and defined again empty, leaves the
    /// others contradicting it: `Integrity`, instead of the lower level it would read as.
    pub fn floor_read_adopted(&mut self, index: u32, binding: &Binding) -> Result<(u32, Adopted), Error> {
        let f = self.floor_state(index, binding)?;
        if f.whole { Ok((f.level, f.kind)) } else { Err(Error::Integrity) }
    }

    /// As [`Self::floor_read_adopted`], with what the banks still prove when they contradict each other.
    pub fn floor_state(&mut self, index: u32, binding: &Binding) -> Result<FloorState, Error> {
        let mut banks = [None; FLOOR_BANKS as usize];
        let mut kind = Adopted::Undeletable;
        for (bank, held) in (0..).zip(&mut banks) {
            let mut b = [0; FLOOR_BYTES as usize];
            match self.load_adopted(floor_bank(index, bank), binding, Bound::Floor, &mut b) {
                Err(Error::Tpm(wire::RC_HANDLE_1)) if bank != 0 => continue,
                r => if r? == Adopted::Owner { kind = Adopted::Owner },
            }
            *held = Some(u64::from_be_bytes(b));
        }
        let (level, whole) = floor_of_banks(&banks);
        Ok(FloorState { level, kind, whole })
    }

    /// Put the banks back in order at the level they still prove: fill those below it, and define and mark the one it
    /// is in. For a caller about to raise the floor to a value it verified by other means; a floor that is whole stays as it is.
    pub fn floor_reopen(&mut self, index: u32, binding: &Binding) -> Result<u32, Error> {
        let level = self.floor_state(index, binding)?.level;
        for bank in (0..FLOOR_BANKS).filter(|&b| level >= bank_base(b)) {
            let at = floor_bank(index, bank);
            binding.provision(self.tpm, at, Bound::Floor)?;
            if bank != 0 {
                self.bank_raise(at, binding.mask(), BANK_OPENED)?;
            }
            let mark = if bank == 0 { 0 } else { BANK_OPENED };
            self.bank_raise(at, binding.mask(), (level - bank_base(bank) + mark).min(FLOOR_BITS))?;
        }
        self.floor_read_adopted(index, binding).map(|(now, _)| now)
    }

    pub fn counter_read_adopted(&mut self, index: u32, binding: &Binding) -> Result<(u64, Adopted), Error> {
        let mut b = [0; COUNTER_BYTES as usize];
        let kind = self.load_adopted(index, binding, Bound::Counter, &mut b)?;
        Ok((u64::from_be_bytes(b), kind))
    }

    pub fn chain_read_adopted(&mut self, index: u32, binding: &Binding) -> Result<(Digest, Adopted), Error> {
        let mut b = [0; CHAIN_BYTES as usize];
        let kind = self.load_adopted(index, binding, Bound::Chain, &mut b)?;
        Ok((b, kind))
    }

    /// The level of one floor index. The bound indexes are `AUTHREAD` with an empty auth value: the session's HMAC proves the read.
    pub fn floor_read(&mut self, index: u32) -> Result<u32, Error> {
        let mut b = [0; FLOOR_BYTES as usize];
        self.load(index, &mut b)?;
        Ok(floor_level(b))
    }

    /// Raise the floor over the banks of `index` to `to` if higher. Banks fill from the first, each after the next one is
    /// defined and opened, so whatever stops this leaves a floor between the old one and `to`.
    pub fn floor_raise(&mut self, index: u32, binding: &Binding, to: u32) -> Result<u32, Error> {
        if to > FLOOR_MAX {
            return Err(Error::BadArgument);
        }
        let (cur, _) = self.floor_read_adopted(index, binding)?;
        if to <= cur {
            return Ok(cur);
        }
        for bank in (0..FLOOR_BANKS).filter(|&b| cur < bank_base(b + 1) && to > bank_base(b)) {
            let full = to >= bank_base(bank + 1);
            if full && bank + 1 < FLOOR_BANKS {
                let next = floor_bank(index, bank + 1);
                binding.provision(self.tpm, next, Bound::Floor)?;
                self.load_adopted(next, binding, Bound::Floor, &mut [0; FLOOR_BYTES as usize])?;
                self.bank_raise(next, binding.mask(), BANK_OPENED)?;
            }
            let mark = if bank == 0 { 0 } else { BANK_OPENED };
            let level = if full { FLOOR_BITS } else { to - bank_base(bank) + mark };
            self.bank_raise(floor_bank(index, bank), binding.mask(), level)?;
        }
        Ok(to)
    }

    /// Raise one [`Bound::Floor`] index to `to` if higher, and read it back: `NV_SetBits` runs under a policy
    /// session, so its answer is not authenticated: a level other than `to` afterwards (dropped, or saturated higher) is `Integrity`.
    fn bank_raise(&mut self, index: u32, mask: u32, to: u32) -> Result<u32, Error> {
        let mut b = [0; FLOOR_BYTES as usize];
        let public = self.load(index, &mut b)?;
        let cur = floor_level(b);
        if to <= cur {
            return Ok(cur);
        }
        self.bound(mask, wire::CC_NV_SET_BITS, |s, auth| s.nv_set_bits(&public, auth, policy::floor_bits(to)))?;
        if self.floor_read(index)? != to {
            return Err(Error::Integrity);
        }
        Ok(to)
    }

    /// One index of `kind` and what it holds, `None` when there is none. One that is not ours under any PCR values is
    /// `NvMismatch`.
    fn place(&mut self, index: u32, binding: &Binding, kind: Bound, out: &mut [u8]) -> Result<Option<Place>, Error> {
        let public = match self.load(index, out) {
            Err(Error::Tpm(wire::RC_HANDLE_1)) => return Ok(None),
            r => r?,
        };
        let current = nv_definition(&public, kind.attrs(), kind.size(), &binding.nv_policy(kind)?).is_ok();
        if !current && !binding.of_other_pcrs(&public, kind) {
            return Err(Error::NvMismatch);
        }
        Ok(Some(Place { current, fixed: public.attrs & UNDELETABLE_ATTRS != 0, written: public.attrs & NV_WRITTEN != 0 }))
    }

    /// One index of a floor, as [`Self::place`].
    fn floor_slot(&mut self, index: u32, binding: &Binding) -> Result<Option<Slot>, Error> {
        let mut b = [0; FLOOR_BYTES as usize];
        let at = self.place(index, binding, Bound::Floor, &mut b)?;
        Ok(at.map(|p| Slot { bits: u64::from_be_bytes(b), current: p.current, fixed: p.fixed }))
    }

    /// Have `index`, missing or already of `binding`, hold `bits` and read them back.
    fn floor_put(&mut self, index: u32, binding: &Binding, bits: u64) -> Result<(), Error> {
        binding.provision(self.tpm, index, Bound::Floor)?;
        let mut b = [0; FLOOR_BYTES as usize];
        let public = self.load(index, &mut b)?;
        if u64::from_be_bytes(b) & bits != bits {
            self.bound(binding.mask(), wire::CC_NV_SET_BITS, |s, auth| s.nv_set_bits(&public, auth, bits))?;
            self.load(index, &mut b)?;
        }
        if u64::from_be_bytes(b) & bits == bits { Ok(()) } else { Err(Error::Integrity) }
    }

    /// Take a floor index over when the bound PCRs have changed: the same bits, defined again under `binding`. They are in
    /// the spare index ([`floor_spare`]) before the old one goes, so a cut anywhere leaves one that holds the level, and the
    /// following boot ends the move. `None` when there is neither. Whoever could make an index of a level of their own for
    /// this to carry could already undefine ours, and a level only rises here. Without a session nothing is moved, and a move
    /// that was cut is `NoEntropy`: the index may hold less than the spare one.
    pub fn floor_carry(&mut self, index: u32, binding: &Binding) -> Result<Option<Carried>, Error> {
        let at = self.floor_slot(index, binding)?;
        let spare = match self.floor_slot(floor_spare(index), binding) {
            Err(Error::NvMismatch) => None,
            r => r?,
        };
        if !self.is_salted() {
            return match (at, spare) {
                (Some(a), None) if a.current => Ok(Some(Carried { bits: a.bits, moved: false, frozen: false })),
                (None, None) => Ok(None),
                _ => Err(Error::NoEntropy),
            };
        }
        if at.is_none() && spare.is_none() {
            return Ok(None);
        }
        let bits = at.map_or(0, |a| a.bits) | spare.map_or(0, |s| s.bits);
        let moved = !at.is_some_and(|a| a.current);
        let done = self.floor_move(index, binding, bits, at, spare);
        Ok(Some(Carried { bits, moved, frozen: moved && done.is_err() }))
    }

    fn floor_move(&mut self, index: u32, binding: &Binding, bits: u64, at: Option<Slot>, spare: Option<Slot>) -> Result<(), Error> {
        let aside = floor_spare(index);
        let level = |s: Slot| floor_level(s.bits.to_be_bytes());
        match (at, spare) {
            (Some(a), _) if a.current => {}
            (Some(a), _) if a.fixed => return Err(Error::NvMismatch),
            (None, _) => {}
            // Both were left behind: the lower one goes first.
            (Some(a), Some(s)) if !s.current && level(a) < level(s) => self.tpm.nv_undefine(&[], index)?,
            (Some(_), s) => {
                if s.is_some_and(|s| !s.current) {
                    self.tpm.nv_undefine(&[], aside)?;
                }
                self.floor_put(aside, binding, bits)?;
                self.tpm.nv_undefine(&[], index)?;
                self.floor_put(index, binding, bits)?;
                return self.tpm.nv_undefine(&[], aside);
            }
        }
        self.floor_put(index, binding, bits)?;
        if spare.is_some() { self.tpm.nv_undefine(&[], aside) } else { Ok(()) }
    }

    /// [`Self::floor_carry`] for every bank of `index` there is, the highest first: with its raw bits, so the mark that says a
    /// bank was opened goes along. `None` when there is none.
    pub fn floor_carry_banks(&mut self, index: u32, binding: &Binding) -> Result<Option<CarriedFloor>, Error> {
        let mut banks = [None; FLOOR_BANKS as usize];
        let (mut moved, mut frozen) = (false, false);
        for (bank, held) in (0..FLOOR_BANKS).zip(&mut banks).rev() {
            if let Some(c) = self.floor_carry(floor_bank(index, bank), binding)? {
                *held = Some(c.bits);
                moved |= c.moved;
                frozen |= c.frozen;
            }
        }
        let (level, whole) = floor_of_banks(&banks);
        Ok(banks.iter().any(Option::is_some).then_some(CarriedFloor { level, whole, moved, frozen }))
    }

    pub fn counter_read(&mut self, index: u32) -> Result<u64, Error> {
        let mut b = [0; COUNTER_BYTES as usize];
        self.load(index, &mut b)?;
        Ok(u64::from_be_bytes(b))
    }

    /// The counter after the increment, as the TPM proved it: a value not above the one read before is `Integrity`.
    pub fn counter_increment(&mut self, index: u32, mask: u32) -> Result<u64, Error> {
        self.count(index, |s, public| s.bound(mask, wire::CC_NV_INCREMENT, |s, auth| s.nv_increment(public, auth)))
    }

    /// [`Self::counter_increment`] for a counter of [`Tpm::counter_provision`] with an empty password.
    pub fn open_counter_increment(&mut self, index: u32) -> Result<u64, Error> {
        self.count(index, |s, public| s.nv_increment(public, Auth::Session(&[])))
    }

    fn count(&mut self, index: u32, raise: impl FnOnce(&mut Self, &NvPublic) -> Result<(), Error>) -> Result<u64, Error> {
        let before = self.counter_read(index)?;
        let mut public = self.state(index)?;
        raise(self, &public)?;
        public.attrs |= NV_WRITTEN;
        let mut b = [0; COUNTER_BYTES as usize];
        self.nv_read(&public, Auth::Session(&[]), 0, &mut b)?;
        match u64::from_be_bytes(b) {
            after if after > before => Ok(after),
            _ => Err(Error::Integrity),
        }
    }

    pub fn chain_read(&mut self, index: u32) -> Result<Digest, Error> {
        let mut b = [0; CHAIN_BYTES as usize];
        self.load(index, &mut b)?;
        Ok(b)
    }

    /// The value of an extend index, whatever PCR values it is bound to: from the index, or from the spare one
    /// ([`floor_spare`]) while a move that was cut left it there alone. `None` when there is no index of ours.
    pub fn chain_carried(&mut self, index: u32, binding: &Binding) -> Result<Option<CarriedChain>, Error> {
        let mut value = [0; CHAIN_BYTES as usize];
        let at = self.place(index, binding, Bound::Chain, &mut value)?;
        if let Some(Place { current: true, fixed, written: true }) = at {
            return Ok(Some(CarriedChain { value, moved: false, fixed }));
        }
        let mut aside = [0; CHAIN_BYTES as usize];
        let spare = match self.place(floor_spare(index), binding, Bound::Chain, &mut aside) {
            Err(Error::NvMismatch) => None,
            r => r?.filter(|s| s.written),
        };
        let found = match (at, spare) {
            (Some(a), _) if a.written => CarriedChain { value, moved: true, fixed: a.fixed },
            (_, Some(_)) => CarriedChain { value: aside, moved: true, fixed: false },
            (Some(a), None) => CarriedChain { value, moved: !a.current, fixed: a.fixed },
            (None, None) => return Ok(None),
        };
        if found.moved && !self.is_salted() { Err(Error::NoEntropy) } else { Ok(Some(found)) }
    }

    /// The refusal [`Self::chain_rebind`] is sure to meet, asked without changing anything: an index that cannot be deleted,
    /// or an owner with a password.
    pub fn chain_rebindable(&mut self, index: u32, binding: &Binding) -> Result<(), Error> {
        if !self.is_salted() {
            return Err(Error::NoEntropy);
        }
        let mut held = [0; CHAIN_BYTES as usize];
        if self.place(index, binding, Bound::Chain, &mut held)?.is_some_and(|a| a.stuck()) {
            return Err(Error::NvMismatch);
        }
        if self.tpm.owner_has_password()? { Err(Error::Tpm(wire::RC_BAD_AUTH_1)) } else { Ok(()) }
    }

    /// Bind an extend index to the PCR values of this boot, extended once, by `data`. An index that holds a value goes only
    /// after the spare one holds the new value, so a cut anywhere leaves the old value or the new one for
    /// [`Self::chain_carried`]. What the old value vouched for is the caller's to check first.
    pub fn chain_rebind(&mut self, index: u32, binding: &Binding, data: &Digest) -> Result<(), Error> {
        if !self.is_salted() {
            return Err(Error::NoEntropy);
        }
        let aside = floor_spare(index);
        let mut held = [0; CHAIN_BYTES as usize];
        let at = self.place(index, binding, Bound::Chain, &mut held)?;
        let mut spare = self.place(aside, binding, Bound::Chain, &mut held)?.is_some();
        match at {
            Some(a) if a.stuck() => return Err(Error::NvMismatch),
            Some(a) if a.written => {
                if spare {
                    self.tpm.nv_undefine(&[], aside)?;
                }
                self.chain_put(aside, binding, data)?;
                spare = true;
                self.tpm.nv_undefine(&[], index)?;
            }
            Some(a) if !a.current => self.tpm.nv_undefine(&[], index)?,
            _ => {}
        }
        self.chain_put(index, binding, data)?;
        // The index holds the value now. A spare one that stays is not read while it does.
        if spare {
            let _ = self.tpm.nv_undefine(&[], aside);
        }
        Ok(())
    }

    /// Have `index`, missing or never extended, hold zeros extended by `data`, and read it back.
    fn chain_put(&mut self, index: u32, binding: &Binding, data: &Digest) -> Result<(), Error> {
        binding.provision(self.tpm, index, Bound::Chain)?;
        self.chain_extend(index, binding.mask(), data)?;
        if self.chain_read(index)? == chained(&[0; CHAIN_BYTES as usize], data) { Ok(()) } else { Err(Error::Integrity) }
    }

    pub fn chain_extend(&mut self, index: u32, mask: u32, data: &[u8]) -> Result<(), Error> {
        let public = self.state(index)?;
        self.bound(mask, wire::CC_NV_EXTEND, |s, auth| s.nv_extend(&public, auth, data))
    }

    /// The TPM uses the new owner auth for the response. A first installation uses the empty
    /// password plus the encryption session. An HMAC authorization proves the installed value.
    pub fn owner_change_auth(&mut self, auth: Auth, new: &[u8]) -> Result<(), Error> {
        if !self.is_salted() {
            return Err(Error::NoEntropy);
        }
        if new.len() > AUTH_MAX || matches!(auth, Auth::Session(v) if v != new) {
            return Err(Error::BadArgument);
        }
        let owner = wire::RH_OWNER;
        self.command(wire::CC_HIERARCHY_CHANGE_AUTH, Shape::Seal, &[owner], &owner.to_be_bytes(), auth, new, &[], &mut []).map(drop)
    }
}

impl NvPublic {
    /// `TPMS_NV_PUBLIC`, as the TPM returns it.
    fn area(&self, out: &mut [u8; 14 + 32]) -> usize {
        let policy = &self.policy[..usize::from(self.policy_len)];
        out[..4].copy_from_slice(&self.index.to_be_bytes());
        out[4..6].copy_from_slice(&self.name_alg.to_be_bytes());
        out[6..10].copy_from_slice(&self.attrs.to_be_bytes());
        out[10..12].copy_from_slice(&self.policy_len.to_be_bytes());
        out[12..12 + policy.len()].copy_from_slice(policy);
        out[12 + policy.len()..14 + policy.len()].copy_from_slice(&self.size.to_be_bytes());
        14 + policy.len()
    }

    /// A name needs SHA-256 and a policy that fits the digest field.
    fn nameable(&self) -> bool {
        self.name_alg == wire::ALG_SHA256 && usize::from(self.policy_len) <= self.policy.len()
    }

    fn name(&self) -> policy::Name {
        policy::nv_name(self.index, self.attrs, &self.policy[..usize::from(self.policy_len)], self.size)
    }
}
