// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Just enough of an assembler: opcodes stay visible in the tests.

pub fn join(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `op`, the length of what follows it, and `body`.
pub fn pkg(op: &[u8], body: &[u8]) -> Vec<u8> {
    let mut v = op.to_vec();
    if body.len() + 1 < 0x40 {
        v.push(body.len() as u8 + 1);
    } else {
        let n = body.len() + 3;
        assert!(n < 1 << 20);
        v.extend([0x80 | (n & 0xF) as u8, (n >> 4) as u8, (n >> 12) as u8]);
    }
    v.extend(body);
    v
}

pub fn named(name: &[u8; 4], value: &[u8]) -> Vec<u8> {
    join(&[&[0x08], name, value])
}

pub fn method(name: &[u8; 4], args: u8, body: &[u8]) -> Vec<u8> {
    pkg(&[0x14], &join(&[name, &[args], body]))
}

pub fn device(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
    pkg(&[0x5B, 0x82], &join(&[name, body]))
}

pub fn dword(n: u32) -> Vec<u8> {
    join(&[&[0x0C], &n.to_le_bytes()])
}

/// OperationRegion.
pub fn region(name: &[u8; 4], space: u8, base: u32, len: u32) -> Vec<u8> {
    join(&[&[0x5B, 0x80], name, &[space], &dword(base), &dword(len)])
}

/// Field over `of`. A unit is a name and its bits; no name is a gap.
pub fn field(of: &[u8; 4], flags: u8, units: &[(Option<&[u8; 4]>, u8)]) -> Vec<u8> {
    let mut body = join(&[of, &[flags]]);
    for (name, bits) in units {
        assert!(*bits < 0x40);
        match name {
            Some(n) => body.extend(*n),
            None => body.push(0),
        }
        body.push(*bits);
    }
    pkg(&[0x5B, 0x81], &body)
}

/// A table with its header, length and checksum.
pub fn table(signature: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 36];
    t[..4].copy_from_slice(signature);
    t[8] = revision;
    t.extend(body);
    seal(&mut t);
    t
}

pub fn seal(t: &mut [u8]) {
    let len = t.len() as u32;
    t[4..8].copy_from_slice(&len.to_le_bytes());
    t[9] = 0;
    t[9] = t.iter().fold(0u8, |s, b| s.wrapping_sub(*b));
}
