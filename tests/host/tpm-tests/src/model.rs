// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Independent wire encoding and TPM state for keystore policy tests.

mod cipher;
mod commands;
pub use cipher::{cfb, kdfa};
use ring::digest;
use std::collections::BTreeMap;

pub const SHA1: u16 = 0x0004;
pub const SHA256: u16 = 0x000b;
pub const SHA384: u16 = 0x000c;
const RC_INSUFFICIENT: u32 = 0x09a;
const RC_SIZE: u32 = 0x095;
const RC_VALUE: u32 = 0x084;

fn algorithm(alg: u16) -> &'static digest::Algorithm {
    match alg {
        SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        SHA256 => &digest::SHA256,
        SHA384 => &digest::SHA384,
        _ => panic!("unmodeled hash algorithm {alg:#06x}"),
    }
}

pub fn hash(alg: u16, data: &[u8]) -> Vec<u8> {
    digest::digest(algorithm(alg), data).as_ref().to_vec()
}

pub fn h256(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for part in parts {
        ctx.update(part);
    }
    ctx.finish().as_ref().try_into().unwrap()
}

fn b2(data: &[u8]) -> Vec<u8> {
    let size = u16::try_from(data.len()).unwrap().to_be_bytes();
    [&size[..], data].concat()
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], u32> {
        let (field, rest) = self.0.split_at_checked(n).ok_or(RC_INSUFFICIENT)?;
        self.0 = rest;
        Ok(field)
    }

    fn u16(&mut self) -> Result<u16, u32> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn b2(&mut self) -> Result<&'a [u8], u32> {
        let size = self.u16()?;
        self.take(usize::from(size))
    }

    fn end(&self) -> Result<(), u32> {
        if self.0.is_empty() { Ok(()) } else { Err(RC_SIZE) }
    }
}

pub struct NvIdx {
    pub attrs: u32,
    pub policy: Vec<u8>,
    pub size: u16,
    pub data: Vec<u8>,
}

impl NvIdx {
    fn public(&self, index: u32) -> Vec<u8> {
        [&index.to_be_bytes()[..], &SHA256.to_be_bytes(), &self.attrs.to_be_bytes(),
         &b2(&self.policy), &self.size.to_be_bytes()].concat()
    }

    pub fn name(&self, index: u32) -> Vec<u8> {
        [&SHA256.to_be_bytes()[..], &h256(&[&self.public(index)])].concat()
    }
}

struct PolicySession {
    digest: [u8; 32],
    generation: Option<u64>,
}

pub struct Sim {
    sessions: BTreeMap<u32, PolicySession>,
    next_session: u32,
    generation: u64,
    banks: BTreeMap<u16, Vec<Vec<u8>>>,
    pub owner_auth: Vec<u8>,
    pub nv: BTreeMap<u32, NvIdx>,
}

impl Sim {
    pub fn new() -> Self {
        let banks = [SHA1, SHA256, SHA384].into_iter().map(|alg| {
            let bank = (0..24).map(|pcr| {
                let reset = if (17..=22).contains(&pcr) { 0xff } else { 0 };
                vec![reset; algorithm(alg).output_len()]
            }).collect();
            (alg, bank)
        }).collect();
        Self { banks, owner_auth: Vec::new(), nv: BTreeMap::new(), sessions: BTreeMap::new(), next_session: 0x0300_0000, generation: 0 }
    }

    pub fn pcr(&self, alg: u16, index: usize) -> &[u8] {
        &self.banks[&alg][index]
    }

    fn pcr_password(cmd: &mut Reader<'_>) -> Result<(), u32> {
        let auth_size = cmd.u32()? as usize;
        let mut auth = Reader(cmd.take(auth_size)?);
        if auth.u32()? != 0x4000_0009 || !auth.b2()?.is_empty() {
            return Err(RC_VALUE);
        }
        let attributes = auth.take(1)?[0];
        if attributes & !1 != 0 || !auth.b2()?.is_empty() {
            return Err(RC_VALUE);
        }
        auth.end()
    }

    fn pcr_event(&mut self, cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        let handle = cmd.u32()?;
        let extend = handle != 0x4000_0007;
        if extend && handle >= 24 {
            return Err(RC_VALUE);
        }
        Self::pcr_password(cmd)?;
        let event = cmd.b2()?;
        cmd.end()?;
        if event.len() > 1024 {
            return Err(RC_SIZE);
        }
        let mut digests = (self.banks.len() as u32).to_be_bytes().to_vec();
        for (&alg, bank) in &mut self.banks {
            let measurement = hash(alg, event);
            if extend {
                let pcr = &mut bank[handle as usize];
                *pcr = hash(alg, &[&pcr[..], &measurement].concat());
            }
            digests.extend_from_slice(&alg.to_be_bytes());
            digests.extend_from_slice(&measurement);
        }
        self.generation += u64::from(extend);
        Ok([&(digests.len() as u32).to_be_bytes()[..], &digests, &[0, 0, 1, 0, 0]].concat())
    }

    fn pcr_extend(&mut self, cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        let index = cmd.u32()? as usize;
        if index >= 24 {
            return Err(RC_VALUE);
        }
        Self::pcr_password(cmd)?;
        let mut updates = BTreeMap::new();
        for _ in 0..cmd.u32()? {
            let alg = cmd.u16()?;
            let old = &self.banks.get(&alg).ok_or(RC_VALUE)?[index];
            let digest = cmd.take(old.len())?;
            if updates.insert(alg, hash(alg, &[&old[..], digest].concat())).is_some() {
                return Err(RC_VALUE);
            }
        }
        cmd.end()?;
        for (alg, value) in updates {
            self.banks.get_mut(&alg).unwrap()[index] = value;
        }
        self.generation += 1;
        Ok(vec![0, 0, 0, 0, 0, 0, 1, 0, 0])
    }

    fn policy_session(&mut self, cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        if cmd.u32()? != 0x4000_0007 || cmd.u32()? != 0x4000_0007 {
            return Err(RC_VALUE);
        }
        let caller = cmd.b2()?;
        if !(16..=32).contains(&caller.len()) || !cmd.b2()?.is_empty()
            || cmd.take(1)? != [1] || cmd.u16()? != 0x10 || cmd.u16()? != SHA256 {
            return Err(RC_VALUE);
        }
        cmd.end()?;
        let handle = self.next_session;
        self.next_session += 1;
        self.sessions.insert(handle, PolicySession { digest: [0; 32], generation: None });
        let nonce = h256(&[&handle.to_be_bytes(), caller]);
        Ok([&handle.to_be_bytes()[..], &b2(&nonce[..caller.len()])].concat())
    }

    fn policy_pcr(&mut self, cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        let handle = cmd.u32()?;
        let expected = cmd.b2()?;
        let select = cmd.take(10)?;
        cmd.end()?;
        if select[..7] != [0, 0, 0, 1, 0, 11, 3] {
            return Err(RC_VALUE);
        }
        let selected: Vec<_> = (0..24).filter(|i| select[7 + i / 8] & (1 << (i % 8)) != 0)
            .map(|i| self.pcr(SHA256, i)).collect();
        let value = h256(&selected);
        if !expected.is_empty() && expected != value {
            return Err(0x1c4);
        }
        let session = self.sessions.get_mut(&handle).ok_or(0x18bu32)?;
        if session.generation.is_some_and(|g| g != self.generation) {
            return Err(0x128);
        }
        session.digest = h256(&[&session.digest, &0x17fu32.to_be_bytes(), select, &value]);
        session.generation = Some(self.generation);
        Ok(Vec::new())
    }

    fn command(&mut self, bytes: &[u8]) -> Result<(u16, Vec<u8>), u32> {
        let mut cmd = Reader(bytes);
        let tag = cmd.u16()?;
        if cmd.u32()? as usize != bytes.len() {
            return Err(RC_SIZE);
        }
        let cc = cmd.u32()?;
        let body = match (tag, cc) {
            (0x8001, 0x176) => self.policy_session(&mut cmd)?,
            (0x8001, 0x17f) => self.policy_pcr(&mut cmd)?,
            (0x8001, 0x17a) => Self::properties(&mut cmd)?,
            (0x8001, 0x17e) => self.read_pcr(&mut cmd)?,
            (0x8002, 0x149) => self.policy_nv(&mut cmd)?,
            (0x8002, 0x12a) => self.define(&mut cmd)?,
            (0x8002, 0x137 | 0x138 | 0x14e | 0x14f) => self.access(cc, &mut cmd)?,
            (0x8001, 0x165) => {
                let handle = cmd.u32()?;
                cmd.end()?;
                self.sessions.remove(&handle).ok_or(0x18bu32)?;
                Vec::new()
            }
            (0x8002, 0x182) => self.pcr_extend(&mut cmd)?,
            (0x8002, 0x13c) => self.pcr_event(&mut cmd)?,
            (0x8001, 0x169) => {
                let handle = cmd.u32()?;
                cmd.end()?;
                let nv = self.nv.get(&handle).ok_or(0x18bu32)?;
                [b2(&nv.public(handle)), b2(&nv.name(handle))].concat()
            }
            _ => return Err(0x143),
        };
        Ok((tag, body))
    }

    pub fn respond(&mut self, bytes: &[u8]) -> Vec<u8> {
        let (tag, rc, body) = match self.command(bytes) {
            Ok((tag, body)) => (tag, 0, body),
            Err(rc) => (0x8001, rc, Vec::new()),
        };
        [&tag.to_be_bytes()[..], &((10 + body.len()) as u32).to_be_bytes(), &rc.to_be_bytes(), &body].concat()
    }
}
