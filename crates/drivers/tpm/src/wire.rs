// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TPM 2.0 wire structures, big-endian throughout. A length from the wire is checked against what is left before it is sliced.

use crate::tis::{CMD_MAX, HEADER_BYTES};
use crate::Error;

pub const ST_NO_SESSIONS: u16 = 0x8001;
pub const ST_SESSIONS: u16 = 0x8002;

pub const CC_HIERARCHY_CHANGE_AUTH: u32 = 0x0000_0129;
pub const CC_NV_UNDEFINE_SPACE: u32 = 0x0000_0122;
pub const CC_NV_DEFINE_SPACE: u32 = 0x0000_012A;
pub const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub const CC_PCR_EVENT: u32 = 0x0000_013C;
pub const CC_NV_INCREMENT: u32 = 0x0000_0134;
pub const CC_NV_SET_BITS: u32 = 0x0000_0135;
pub const CC_NV_EXTEND: u32 = 0x0000_0136;
pub const CC_NV_WRITE: u32 = 0x0000_0137;
pub const CC_NV_WRITE_LOCK: u32 = 0x0000_0138;
pub const CC_STARTUP: u32 = 0x0000_0144;
pub const CC_SHUTDOWN: u32 = 0x0000_0145;
pub const CC_NV_READ: u32 = 0x0000_014E;
pub const CC_NV_READ_LOCK: u32 = 0x0000_014F;
pub const CC_POLICY_NV: u32 = 0x0000_0149;
pub const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub const CC_LOAD_EXTERNAL: u32 = 0x0000_0167;
pub const CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
pub const CC_POLICY_AUTHORIZE: u32 = 0x0000_016A;
pub const CC_POLICY_COMMAND_CODE: u32 = 0x0000_016C;
pub const CC_POLICY_CP_HASH: u32 = 0x0000_016E;
pub const CC_POLICY_OR: u32 = 0x0000_0171;
pub const CC_START_AUTH_SESSION: u32 = 0x0000_0176;
pub const CC_VERIFY_SIGNATURE: u32 = 0x0000_0177;
pub const CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub const CC_GET_RANDOM: u32 = 0x0000_017B;
pub const CC_PCR_READ: u32 = 0x0000_017E;
pub const CC_PCR_EXTEND: u32 = 0x0000_0182;
pub const CC_POLICY_PCR: u32 = 0x0000_017F;

pub const RC_SUCCESS: u32 = 0;
/// `TPM_RC_INITIALIZE`: Startup was already done since reset.
pub const RC_INITIALIZE: u32 = 0x0000_0100;
/// `TPM_RC_HANDLE` on the first handle: `NV_ReadPublic` of an index nobody defined.
pub const RC_HANDLE_1: u32 = 0x0000_018B;
/// `TPM_RC_NV_LOCKED`: the index is read- or write-locked (until the next TPM Reset or Restart for an `_STCLEAR` lock).
pub const RC_NV_LOCKED: u32 = 0x0000_0148;
/// `TPM_RC_NV_UNINITIALIZED`: the index is defined, never written.
pub const RC_NV_UNINITIALIZED: u32 = 0x0000_014A;
/// `TPM_RC_NV_DEFINED`: the index already exists.
pub const RC_NV_DEFINED: u32 = 0x0000_014C;
/// A warning: the command did not run now. Set in no code of format one, which says [`RC_FORMAT_1`].
pub const RC_WARN: u32 = 0x0000_0900;
pub const RC_FORMAT_1: u32 = 0x0000_0080;
/// `TPM_RC_TESTING` (`RC_WARN` + 0x00A): the self-test is still running.
pub const RC_TESTING: u32 = 0x0000_090A;
/// `TPM_RC_BAD_AUTH` of session 1: a wrong password.
pub const RC_BAD_AUTH_1: u32 = 0x0000_09A2;
/// `TPM_RC_RETRY` (`RC_WARN` + 0x022): the TPM could not run the command now.
pub const RC_RETRY: u32 = 0x0000_0922;

/// `TPM_CAP_PCRS`: the allocated PCR banks.
pub const CAP_PCRS: u32 = 0x0000_0005;
pub const CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
/// `TPM_PT_FIXED` + 30, + 31 and + 44: the largest command, response and NV buffer the TPM takes.
pub const PT_MAX_COMMAND_SIZE: u32 = 0x0000_011E;
pub const PT_MAX_RESPONSE_SIZE: u32 = 0x0000_011F;
pub const PT_NV_BUFFER_MAX: u32 = 0x0000_012C;
/// `TPM_PT_PERMANENT`, and its `ownerAuthSet`.
pub const PT_PERMANENT: u32 = 0x0000_0200;
pub const OWNER_AUTH_SET: u32 = 1;

pub const ALG_SHA1: u16 = 0x0004;
pub const ALG_SHA256: u16 = 0x000B;
pub const ALG_SHA384: u16 = 0x000C;
pub const ALG_SHA512: u16 = 0x000D;
pub const ALG_SM3_256: u16 = 0x0012;
pub const ALG_SHA3_256: u16 = 0x0027;
pub const ALG_SHA3_384: u16 = 0x0028;
pub const ALG_SHA3_512: u16 = 0x0029;

/// The name of a PCR bank's hash algorithm, for the boot line.
pub const fn alg_name(alg: u16) -> &'static str {
    match alg {
        ALG_SHA1 => "sha1",
        ALG_SHA256 => "sha256",
        ALG_SHA384 => "sha384",
        ALG_SHA512 => "sha512",
        ALG_SM3_256 => "sm3_256",
        ALG_SHA3_256 => "sha3_256",
        ALG_SHA3_384 => "sha3_384",
        ALG_SHA3_512 => "sha3_512",
        _ => "unknown",
    }
}
/// The digest size of a hash algorithm a PCR bank may use.
pub const fn digest_bytes(alg: u16) -> Option<usize> {
    match alg {
        ALG_SHA1 => Some(20),
        ALG_SHA256 | ALG_SM3_256 | ALG_SHA3_256 => Some(32),
        ALG_SHA384 | ALG_SHA3_384 => Some(48),
        ALG_SHA512 | ALG_SHA3_512 => Some(64),
        _ => None,
    }
}
pub const RH_OWNER: u32 = 0x4000_0001;
pub const RH_ENDORSEMENT: u32 = 0x4000_000B;
pub const RH_NULL: u32 = 0x4000_0007;
pub const RH_PLATFORM: u32 = 0x4000_000C;
pub const RS_PW: u32 = 0x4000_0009;

pub const ALG_AES: u16 = 0x0006;
pub const ALG_NULL: u16 = 0x0010;
pub const ALG_ECDSA: u16 = 0x0018;
pub const ALG_ECC: u16 = 0x0023;
pub const ALG_CFB: u16 = 0x0043;
pub const ECC_NIST_P256: u16 = 0x0003;
pub const SE_HMAC: u8 = 0x00;
pub const SE_POLICY: u8 = 0x01;
pub const SA_CONTINUE: u8 = 0x01;
pub const SA_DECRYPT: u8 = 0x20;
pub const SA_ENCRYPT: u8 = 0x40;
/// `TPM_EO_UNSIGNED_LE`: PolicyNV passes while the index's bytes, unsigned, are at most operandB.
pub const EO_UNSIGNED_LE: u16 = 0x0009;
pub const ST_VERIFIED: u16 = 0x8022;

/// Command under construction. Overflow is remembered and reported by [`Cmd::finish`], so the builders stay straight-line.
pub struct Cmd {
    buf: [u8; CMD_MAX],
    len: usize,
    over: bool,
}

impl Cmd {
    pub fn new(tag: u16, cc: u32) -> Cmd {
        let mut c = Cmd { buf: [0; CMD_MAX], len: 0, over: false };
        c.u16(tag);
        c.u32(0);
        c.u32(cc);
        c
    }

    pub fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }

    pub fn u16(&mut self, v: u16) {
        self.bytes(&v.to_be_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.bytes(&v.to_be_bytes());
    }

    pub fn bytes(&mut self, b: &[u8]) {
        if self.len + b.len() > CMD_MAX {
            self.over = true;
            return;
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }

    /// A `TPM2B_*`: u16 length, then the bytes.
    pub fn tpm2b(&mut self, b: &[u8]) {
        if b.len() > u16::MAX as usize {
            self.over = true;
            return;
        }
        self.u16(b.len() as u16);
        self.bytes(b);
    }

    /// Authorization area of one password session: `TPM_RS_PW`, empty nonce, `continueSession`, `auth` as the HMAC field.
    pub fn pw_auth(&mut self, auth: &[u8]) {
        self.u32((4 + 2 + 1 + 2 + auth.len()) as u32);
        self.pw_entry(auth);
    }

    pub fn pw_entry(&mut self, auth: &[u8]) {
        self.u32(RS_PW);
        self.u16(0);
        self.u8(1);
        self.tpm2b(auth);
    }

    /// One policy session's entry: no nonce, `continueSession` clear (the TPM ends the session
    /// once the command succeeds), no HMAC (the policy asks for no auth value).
    pub fn policy_entry(&mut self, session: u32) {
        self.u32(session);
        self.u16(0);
        self.u8(0);
        self.u16(0);
    }

    pub fn pos(&self) -> usize {
        self.len
    }

    pub fn put_u32_at(&mut self, at: usize, v: u32) {
        if let Some(field) = self.buf[..self.len].get_mut(at..at.saturating_add(4)) {
            field.copy_from_slice(&v.to_be_bytes());
        } else {
            self.over = true;
        }
    }

    pub fn from(&self, at: usize) -> &[u8] {
        &self.buf[at.min(self.len)..self.len]
    }

    pub fn from_mut(&mut self, at: usize) -> &mut [u8] {
        &mut self.buf[at.min(self.len)..self.len]
    }

    pub fn wipe(&mut self) {
        azos_crypto::ct::secure_zero(&mut self.buf);
    }

    pub fn finish(mut self) -> Result<Cmd, Error> {
        if self.over || self.len < HEADER_BYTES {
            return Err(Error::BadCommand);
        }
        let n = self.len as u32;
        self.buf[2..6].copy_from_slice(&n.to_be_bytes());
        Ok(self)
    }

    pub fn bytes_out(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Bounds-checked big-endian reader.
pub struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }

    pub fn remaining(&self) -> usize {
        self.b.len()
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.b.len() {
            return Err(Error::Malformed);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A `TPM2B_*`: its bytes, the length checked against what is left.
    pub fn tpm2b(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u16()? as usize;
        self.bytes(n)
    }
}

/// Bytes after the header. A non-zero response code is `Err(Tpm(rc))` whatever the tag.
/// A success must carry `want_tag`.
pub fn parse_response(rsp: &[u8], want_tag: u16) -> Result<&[u8], Error> {
    let mut r = Reader::new(rsp);
    let tag = r.u16().map_err(|_| Error::BadResponseSize)?;
    let size = r.u32().map_err(|_| Error::BadResponseSize)? as usize;
    let rc = r.u32().map_err(|_| Error::BadResponseSize)?;
    if size != rsp.len() {
        return Err(Error::Malformed);
    }
    if rc != RC_SUCCESS {
        return Err(Error::Tpm(rc));
    }
    if tag != want_tag {
        return Err(Error::Malformed);
    }
    Ok(&rsp[HEADER_BYTES..])
}

/// A successful session response: `parameterSize`, the parameters, then the auth area.
/// The auth area is bounded and otherwise ignored (password sessions carry nothing to verify).
pub fn session_params(body: &[u8]) -> Result<&[u8], Error> {
    split_sessions(body).map(|(params, _)| params)
}

/// The parameters and the auth area after them.
pub fn split_sessions(body: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let mut r = Reader::new(body);
    let n = r.u32()? as usize;
    let params = r.bytes(n)?;
    Ok((params, r.b))
}
