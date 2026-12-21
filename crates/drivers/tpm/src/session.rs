// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Unbound policy sessions for signed release approvals and NV authorization.

use crate::policy::{self, Digest, Name};
use crate::tis::{Duration, RESP_MAX};
use crate::tpm::Tpm;
use crate::wire::{self, Cmd, Reader};
use crate::{Error, Transport};

/// A validation ticket (`TPMT_TK_VERIFIED`): the HMAC is the TPM's, sized by its proof hash.
#[derive(Clone, Copy, Debug)]
pub struct Ticket {
    hierarchy: u32,
    len: usize,
    hmac: [u8; 64],
}

impl<T: Transport> Tpm<T> {
    pub fn flush(&mut self, handle: u32) -> Result<(), Error> {
        self.on_session(wire::CC_FLUSH_CONTEXT, handle, |_| {})
    }

    /// A command on `handle` alone with no authorization and nothing in the response.
    fn on_session(&mut self, cc: u32, handle: u32, params: impl FnOnce(&mut Cmd)) -> Result<(), Error> {
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, cc);
        c.u32(handle);
        params(&mut c);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut out)?;
        if !body.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// A policy session. Its `nonceCaller` (at least 16 bytes) is never secret: nothing is salted
    /// or bound, and no policy here signs over it.
    pub fn policy_session(&mut self) -> Result<u32, Error> {
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_START_AUTH_SESSION);
        c.u32(wire::RH_NULL);
        c.u32(wire::RH_NULL);
        let nonce_caller = [0; 16];
        c.tpm2b(&nonce_caller);
        c.tpm2b(&[]);
        c.u8(wire::SE_POLICY);
        c.u16(wire::ALG_NULL);
        c.u16(wire::ALG_SHA256);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut out)?;
        self.created_handle(body, 0x03, |nonce| nonce.len() == nonce_caller.len())
    }

    fn created_handle(&mut self, body: &[u8], kind: u8, valid: impl FnOnce(&[u8]) -> bool) -> Result<u32, Error> {
        let mut r = Reader::new(body);
        let handle = r.u32()?;
        if handle >> 24 != u32::from(kind) {
            return Err(Error::Malformed);
        }
        if r.tpm2b().is_ok_and(valid) && r.remaining() == 0 {
            return Ok(handle);
        }
        let _ = self.flush(handle);
        Err(Error::Malformed)
    }

    /// `PolicyPCR` over the SHA-256 bank's `pcrs` at their current values.
    pub fn policy_pcr(&mut self, session: u32, pcrs: u32) -> Result<(), Error> {
        let selection = policy::selection(pcrs)?;
        self.on_session(wire::CC_POLICY_PCR, session, |c| {
            c.tpm2b(&[]);
            c.bytes(&selection);
        })
    }

    pub fn policy_or(&mut self, session: u32, branches: &[Digest]) -> Result<(), Error> {
        if !(2..=8).contains(&branches.len()) {
            return Err(Error::BadArgument);
        }
        self.on_session(wire::CC_POLICY_OR, session, |c| {
            c.u32(branches.len() as u32);
            for digest in branches {
                c.tpm2b(digest);
            }
        })
    }

    pub fn policy_command_code(&mut self, session: u32, cc: u32) -> Result<(), Error> {
        self.on_session(wire::CC_POLICY_COMMAND_CODE, session, |c| c.u32(cc))
    }

    pub fn policy_cp_hash(&mut self, session: u32, cp_hash: &Digest) -> Result<(), Error> {
        self.on_session(wire::CC_POLICY_CP_HASH, session, |c| c.tpm2b(cp_hash))
    }

    pub fn policy_authorize(&mut self, session: u32, approved: &Digest, key: &Name, ticket: &Ticket) -> Result<(), Error> {
        self.on_session(wire::CC_POLICY_AUTHORIZE, session, |c| {
            c.tpm2b(approved);
            c.tpm2b(policy::POLICY_REF);
            c.tpm2b(key);
            c.u16(wire::ST_VERIFIED);
            c.u32(ticket.hierarchy);
            c.tpm2b(&ticket.hmac[..ticket.len]);
        })
    }

    /// `PolicyNV` on `index` read with its password `auth`.
    pub fn policy_nv(
        &mut self, session: u32, index: u32, auth: &[u8], operand_b: &[u8], offset: u16, op: u16,
    ) -> Result<(), Error> {
        if auth.len() > crate::tpm::AUTH_MAX {
            return Err(Error::BadArgument);
        }
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_POLICY_NV);
        c.u32(index);
        c.u32(index);
        c.u32(session);
        c.pw_auth(auth);
        c.tpm2b(operand_b);
        c.u16(offset);
        c.u16(op);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Short, wire::ST_SESSIONS, &mut out)?;
        wire::session_params(body).map(|_| ())
    }

    /// A release key's public half, loaded in the owner hierarchy: one in the null hierarchy
    /// gets NULL tickets, which PolicyAuthorize refuses.
    pub fn load_external(&mut self, key: &[u8; 64]) -> Result<u32, Error> {
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_LOAD_EXTERNAL);
        c.tpm2b(&[]);
        c.tpm2b(&policy::key_public(key));
        c.u32(wire::RH_OWNER);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Medium, wire::ST_NO_SESSIONS, &mut out)?;
        self.created_handle(body, 0x80, |name| name == policy::key_name(key))
    }

    /// The TPM's check of an ECDSA P-256 signature `r || s` over `digest`.
    pub fn verify_signature(&mut self, key: u32, digest: &Digest, signature: &[u8; 64]) -> Result<Ticket, Error> {
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_VERIFY_SIGNATURE);
        c.u32(key);
        c.tpm2b(digest);
        c.u16(wire::ALG_ECDSA);
        c.u16(wire::ALG_SHA256);
        c.tpm2b(&signature[..32]);
        c.tpm2b(&signature[32..]);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Medium, wire::ST_NO_SESSIONS, &mut out)?;
        let mut r = Reader::new(body);
        let (tag, hierarchy, hmac) = (r.u16()?, r.u32()?, r.tpm2b()?);
        if tag != wire::ST_VERIFIED || hierarchy != wire::RH_OWNER || hmac.is_empty() || hmac.len() > 64 || r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        let mut t = Ticket { hierarchy, len: hmac.len(), hmac: [0; 64] };
        t.hmac[..t.len].copy_from_slice(hmac);
        Ok(t)
    }
}
