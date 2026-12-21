// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::{b2, h256, NvIdx, Reader, Sim, RC_SIZE, RC_VALUE, SHA256};
use std::collections::btree_map::Entry;

const PASSWORD: u32 = 0x4000_0009;
const READ_LOCKED: u32 = 1 << 28;
const WRITE_LOCKED: u32 = 1 << 11;
const WRITTEN: u32 = 1 << 29;

struct Authorization<'a> {
    handle: u32,
    value: &'a [u8],
}

impl<'a> Authorization<'a> {
    fn parse(cmd: &mut Reader<'a>) -> Result<Self, u32> {
        let size = cmd.u32()? as usize;
        let mut entry = Reader(cmd.take(size)?);
        let handle = entry.u32()?;
        if !entry.b2()?.is_empty() {
            return Err(RC_VALUE);
        }
        let attrs = entry.take(1)?[0];
        let value = entry.b2()?;
        entry.end()?;
        if (handle == PASSWORD && attrs & !1 != 0) || (handle != PASSWORD && (attrs != 0 || !value.is_empty())) {
            return Err(RC_VALUE);
        }
        Ok(Self { handle, value })
    }
}

fn response(params: &[u8], password: bool) -> Vec<u8> {
    [&(params.len() as u32).to_be_bytes()[..], params, &[0, 0, u8::from(password), 0, 0]].concat()
}

impl Sim {
    pub fn reset(&mut self) {
        let mut nv = std::mem::take(&mut self.nv);
        for index in nv.values_mut() {
            if index.attrs & (1 << 14) != 0 { index.attrs &= !WRITE_LOCKED; }
            if index.attrs & (1 << 31) != 0 { index.attrs &= !READ_LOCKED; }
        }
        let owner_auth = std::mem::take(&mut self.owner_auth);
        *self = Self { nv, owner_auth, ..Self::new() };
    }

    pub(super) fn properties(cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        let (cap, start, count) = (cmd.u32()?, cmd.u32()?, cmd.u32()? as usize);
        cmd.end()?;
        if cap != 6 { return Err(RC_VALUE); }
        let mut props = [(0x11e_u32, 1024u32), (0x11f, 1024), (0x12c, 128)].into_iter().filter(|(p, _)| *p >= start);
        let entries: Vec<_> = props.by_ref().take(count).collect();
        let mut out = vec![u8::from(props.next().is_some())];
        out.extend_from_slice(&cap.to_be_bytes());
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (id, value) in entries {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&value.to_be_bytes());
        }
        Ok(out)
    }

    pub(super) fn read_pcr(&self, cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        let select = cmd.take(10)?;
        cmd.end()?;
        if select[..7] != [0, 0, 0, 1, 0, 11, 3] { return Err(RC_VALUE); }
        let pcrs: Vec<_> = (0..24).filter(|i| select[7 + i / 8] & (1 << (i % 8)) != 0).collect();
        let mut out = [&(self.generation as u32).to_be_bytes()[..], select, &(pcrs.len() as u32).to_be_bytes()].concat();
        for pcr in pcrs {
            out.extend_from_slice(&b2(self.pcr(SHA256, pcr)));
        }
        Ok(out)
    }

    pub(super) fn define(&mut self, cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        if cmd.u32()? != 0x4000_0001 { return Err(RC_VALUE); }
        let auth = Authorization::parse(cmd)?;
        if auth.handle != PASSWORD || !cmd.b2()?.is_empty() { return Err(RC_VALUE); }
        if auth.value != self.owner_auth { return Err(0x9a2); }
        let mut public = Reader(cmd.b2()?);
        cmd.end()?;
        let (index, alg, attrs) = (public.u32()?, public.u16()?, public.u32()?);
        let policy = public.b2()?.to_vec();
        let size = public.u16()?;
        public.end()?;
        if alg != SHA256 || attrs & (WRITTEN | READ_LOCKED | WRITE_LOCKED | 1 << 30) != 0 { return Err(RC_VALUE); }
        let Entry::Vacant(slot) = self.nv.entry(index) else { return Err(0x14c) };
        slot.insert(NvIdx { attrs, policy, size, data: vec![0; usize::from(size)] });
        Ok(response(&[], true))
    }

    pub(super) fn policy_nv(&mut self, cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        let index = cmd.u32()?;
        if cmd.u32()? != index { return Err(RC_VALUE); }
        let handle = cmd.u32()?;
        let auth = Authorization::parse(cmd)?;
        let (operand, offset, op) = (cmd.b2()?, cmd.u16()?, cmd.u16()?);
        cmd.end()?;
        let nv = self.nv.get(&index).ok_or(0x28bu32)?;
        if auth.handle != PASSWORD || nv.attrs & (1 << 18) == 0 { return Err(0x12f); }
        if !auth.value.is_empty() { return Err(0x98e); }
        if nv.attrs & READ_LOCKED != 0 { return Err(0x148); }
        if nv.attrs & WRITTEN == 0 { return Err(0x14a); }
        if op != 0x0009 { return Err(RC_VALUE); } // TPM_EO_UNSIGNED_LE
        let start = usize::from(offset);
        let value = nv.data.get(start..start + operand.len()).ok_or(RC_SIZE)?;
        if value > operand { return Err(0x126); }

        let args = h256(&[operand, &offset.to_be_bytes(), &op.to_be_bytes()]);
        let session = self.sessions.get_mut(&handle).ok_or(0x18bu32)?;
        session.digest = h256(&[&session.digest, &0x149u32.to_be_bytes(), &args, &nv.name(index)]);
        Ok(response(&[], true))
    }

    pub(super) fn access(&mut self, cc: u32, cmd: &mut Reader<'_>) -> Result<Vec<u8>, u32> {
        let index = cmd.u32()?;
        if cmd.u32()? != index { return Err(RC_VALUE); }
        let auth = Authorization::parse(cmd)?;
        let nv = self.nv.get_mut(&index).ok_or(0x28bu32)?;
        let read = matches!(cc, 0x14e | 0x14f);
        let password = auth.handle == PASSWORD;
        let right = match (password, read) {
            (true, true) => 18, (true, false) => 2, (false, true) => 19, (false, false) => 3,
        };
        if nv.attrs & (1 << right) == 0 { return Err(0x12f); }
        if password {
            if !auth.value.is_empty() { return Err(0x98e); }
        } else {
            let session = self.sessions.get(&auth.handle).ok_or(0x18bu32)?;
            if session.digest.as_slice() != nv.policy { return Err(0x99d); }
            if session.generation.is_some_and(|g| g != self.generation) { return Err(0x128); }
        }
        let mut params = Vec::new();
        match cc {
            0x14e => {
                let (size, offset) = (usize::from(cmd.u16()?), usize::from(cmd.u16()?));
                cmd.end()?;
                if nv.attrs & READ_LOCKED != 0 { return Err(0x148); }
                if nv.attrs & WRITTEN == 0 { return Err(0x14a); }
                params = b2(nv.data.get(offset..offset + size).ok_or(RC_SIZE)?);
            }
            0x137 => {
                let (data, offset) = (cmd.b2()?, usize::from(cmd.u16()?));
                cmd.end()?;
                if nv.attrs & WRITE_LOCKED != 0 { return Err(0x148); }
                nv.data.get_mut(offset..offset + data.len()).ok_or(RC_SIZE)?.copy_from_slice(data);
                nv.attrs |= WRITTEN;
            }
            0x138 | 0x14f => {
                cmd.end()?;
                let (enable, locked) = if read { (31, READ_LOCKED) } else { (14, WRITE_LOCKED) };
                if nv.attrs & (1 << enable) == 0 { return Err(0x282); }
                nv.attrs |= locked;
            }
            _ => unreachable!(),
        }
        if !password { self.sessions.remove(&auth.handle); }
        Ok(response(&params, password))
    }
}
