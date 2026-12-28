// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device tree with what the application adds: reservations for what the UEFI memory map keeps, and in `/chosen` the
//! kernel image's digest, the disk it came from and random seeds, and the firmware's framebuffer.

use core::ops::Range;

use crate::disk::BootPath;
use crate::screen::GopInfo;

pub const GUID: [u8; 16] = [
    0xd5, 0x21, 0xb6, 0xb1, 0x9c, 0xf1, 0xa5, 0x41, 0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0,
];
const MAGIC: u32 = 0xd00d_feed;
pub const HEADER: usize = 40;
const ENTRY: usize = 16;
/// The largest tree the kernel parses.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Room [`with_reservations`] may need past the tree's own size.
pub const fn room(extra: usize) -> usize {
    HEADER + (extra + 1) * ENTRY + 8
}

fn be32(b: &[u8], o: usize) -> Option<usize> {
    let v = b.get(o..o.checked_add(4)?)?;
    Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as usize)
}

/// `totalsize` of the tree whose header is `header`.
pub fn total_size(header: &[u8]) -> Option<usize> {
    if be32(header, 0)? != MAGIC as usize {
        return None;
    }
    be32(header, 4).filter(|n| (HEADER..=MAX_BYTES).contains(n))
}

struct Parts<'a> {
    structs: &'a [u8],
    strings: &'a [u8],
    reservations: &'a [u8],
    boot_cpu: usize,
}

fn parts(dt: &[u8]) -> Option<Parts<'_>> {
    let dt = dt.get(..total_size(dt)?)?;
    let block = |off: usize, len: usize| dt.get(be32(dt, off)?..)?.get(..be32(dt, len)?);
    if be32(dt, 20)? < 17 {
        return None;
    }
    let (structs, strings) = (block(8, 36)?, block(12, 32)?);
    let kept = dt.get(be32(dt, 16)?..)?;
    let entries = kept.chunks_exact(ENTRY).position(|e| e.iter().all(|&b| b == 0))?;
    let reservations = &kept[..ENTRY * (entries + 1)];
    Some(Parts { structs, strings, reservations, boot_cpu: be32(dt, 28)? })
}

/// `dt` with `extra` `(address, size)` pairs reserved, written to `out`. The length, or `None` for a tree that is not whole, older than version 17, or too large for `out`.
pub fn with_reservations(dt: &[u8], extra: &[(u64, u64)], out: &mut [u8]) -> Option<usize> {
    let Parts { structs, strings, reservations, boot_cpu } = parts(dt)?;
    let kept = &reservations[..reservations.len() - ENTRY];

    let struct_at = HEADER + kept.len() + (extra.len() + 1) * ENTRY;
    let strings_at = struct_at.checked_add(structs.len())?;
    let end = strings_at.checked_add(strings.len())?;
    let out = out.get_mut(..end)?;
    for (word, v) in [MAGIC as usize, end, struct_at, strings_at, HEADER, 17, 16, boot_cpu, strings.len(), structs.len()]
        .into_iter()
        .enumerate()
    {
        out[word * 4..word * 4 + 4].copy_from_slice(&u32::try_from(v).ok()?.to_be_bytes());
    }
    let (old, new) = out[HEADER..struct_at].split_at_mut(kept.len());
    old.copy_from_slice(kept);
    new.fill(0);
    for (slot, &(base, size)) in new.chunks_exact_mut(ENTRY).zip(extra) {
        slot[..8].copy_from_slice(&base.to_be_bytes());
        slot[8..].copy_from_slice(&size.to_be_bytes());
    }
    out[struct_at..strings_at].copy_from_slice(structs);
    out[strings_at..].copy_from_slice(strings);
    Some(end)
}

const BEGIN: usize = 1;
const END: usize = 2;
const PROP: usize = 3;
const NOP: usize = 4;
const LAST: usize = 9;

/// Bytes [`with_handoff`] may add.
pub const HANDOFF_ROOM: usize = 1024;

/// The property names it adds, in one piece at the end of the strings block.
const NAMES: &[u8] = b"azos,image-sha256\0azos,boot-disk\0kaslr-seed\0rng-seed\0#address-cells\0#size-cells\0ranges\0compatible\0reg\0width\0height\0stride\0format\0";
pub const KASLR_SEED: usize = 8;
pub const RNG_SEED: usize = 32;
/// The bytes of a `kaslr-seed`, then those of an `rng-seed`. All zero: none.
pub type Seed = [u8; KASLR_SEED + RNG_SEED];

fn name_offset(name: &[u8]) -> Option<usize> {
    let mut at = 0;
    for n in NAMES.split(|&b| b == 0) {
        if n == name {
            return Some(at);
        }
        at += n.len() + 1;
    }
    None
}

/// Where things go in a structure block, by offset.
#[derive(Default)]
struct Places {
    /// After the first `/chosen`'s name.
    chosen: Option<usize>,
    /// The root's own end token.
    root_end: usize,
    kaslr: Option<Range<usize>>,
    rng: Option<Range<usize>>,
}

/// Reads a structure block to its end token; `None` for one that is damaged.
fn places(s: &[u8], strings: &[u8]) -> Option<Places> {
    let mut out = Places::default();
    let (mut at, mut depth, mut inside) = (0usize, 0usize, false);
    loop {
        let here = at;
        at += 4;
        match be32(s, here)? {
            BEGIN => {
                let name = s.get(at..)?;
                let len = name.iter().position(|&b| b == 0)?;
                at = (at + len + 1).next_multiple_of(4);
                depth += 1;
                if depth == 2 && &name[..len] == b"chosen" && out.chosen.is_none() {
                    (out.chosen, inside) = (Some(at), true);
                }
            }
            END => {
                match depth {
                    0 => return None,
                    1 => out.root_end = here,
                    2 => inside = false,
                    _ => {}
                }
                depth -= 1;
            }
            PROP => {
                let (len, name) = (be32(s, at)?, strings.get(be32(s, at + 4)?..)?);
                let value = at + 8..(at + 8).checked_add(len)?;
                s.get(value.clone())?;
                at = value.end.next_multiple_of(4);
                if inside && depth == 2 {
                    match name.split(|&b| b == 0).next()? {
                        // The first of each, which is the one the kernel takes.
                        b"kaslr-seed" if len == KASLR_SEED => out.kaslr = out.kaslr.take().or(Some(value)),
                        b"rng-seed" => out.rng = out.rng.take().or(Some(value)),
                        _ => {}
                    }
                }
            }
            NOP => {}
            LAST if depth == 0 && out.root_end != 0 => return Some(out),
            _ => return None,
        }
    }
}

/// Appends to a buffer; `None` once something did not fit.
struct Out<'a> {
    b: &'a mut [u8],
    at: usize,
}

impl Out<'_> {
    fn put(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.at.checked_add(bytes.len())?;
        self.b.get_mut(self.at..end)?.copy_from_slice(bytes);
        self.at = end;
        Some(())
    }

    fn words(&mut self, words: &[usize]) -> Option<()> {
        words.iter().try_for_each(|&w| self.put(&u32::try_from(w).ok()?.to_be_bytes()))
    }

    fn padded(&mut self, bytes: &[u8]) -> Option<()> {
        self.put(bytes)?;
        self.put(&[0; 3][..bytes.len().next_multiple_of(4) - bytes.len()])
    }

    fn begin(&mut self, name: &[u8]) -> Option<()> {
        self.words(&[BEGIN])?;
        self.put(name)?;
        self.padded_from(name.len())
    }

    /// The NUL of a name `len` long, and its padding.
    fn padded_from(&mut self, len: usize) -> Option<()> {
        self.put(&[0; 4][..(len + 1).next_multiple_of(4) - len])
    }

    fn prop(&mut self, strings: usize, name: &[u8], value: &[u8]) -> Option<()> {
        self.words(&[PROP, value.len(), strings + name_offset(name)?])?;
        self.padded(value)
    }
}

/// `dt` with the image's digest and its disk, empty if it came from none, in `/chosen`, zeros for the seeds a firmware tree lacks when `seeds` (filled by
/// [`fill_seeds`], so that no copy of the tree but the kernel's holds them), and the framebuffer as a node.
pub fn with_handoff(dt: &[u8], digest: &[u8; 32], disk: Option<&BootPath>, seeds: bool, screen: Option<&GopInfo>, out: &mut [u8]) -> Option<usize> {
    let Parts { structs, strings, reservations, boot_cpu } = parts(dt)?;
    let at = places(structs, strings)?;

    let struct_at = HEADER + reservations.len();
    let mut o = Out { b: out, at: HEADER };
    o.put(reservations)?;
    let chosen = |o: &mut Out<'_>| {
        o.prop(strings.len(), b"azos,image-sha256", digest)?;
        // Empty: it came from no disk. Always there, so one that the firmware's tree has is never the first.
        let disk = disk.map(BootPath::handed);
        o.prop(strings.len(), b"azos,boot-disk", disk.as_ref().map_or(&[][..], |d| &d[..]))?;
        if seeds && at.kaslr.is_none() {
            o.prop(strings.len(), b"kaslr-seed", &[0; KASLR_SEED])?;
        }
        if seeds && at.rng.is_none() {
            o.prop(strings.len(), b"rng-seed", &[0; RNG_SEED])?;
        }
        Some(())
    };
    let split = at.chosen.unwrap_or(at.root_end);
    o.put(&structs[..split])?;
    if at.chosen.is_some() {
        chosen(&mut o)?;
        o.put(&structs[split..at.root_end])?;
    } else {
        o.begin(b"chosen")?;
        chosen(&mut o)?;
        o.words(&[END])?;
    }
    if let Some((s, format)) = screen.and_then(|s| Some((s, s.dt_format()?))) {
        let p = |o: &mut Out<'_>, name: &[u8], value: &[u8]| o.prop(strings.len(), name, value);
        // Cells of its own: the root's are the firmware's choice. The empty `ranges` makes its addresses the CPU's.
        o.begin(b"uefi")?;
        p(&mut o, b"#address-cells", &2u32.to_be_bytes())?;
        p(&mut o, b"#size-cells", &2u32.to_be_bytes())?;
        p(&mut o, b"ranges", &[])?;
        o.begin(b"framebuffer")?;
        p(&mut o, b"compatible", b"simple-framebuffer\0")?;
        let mut reg = [0u8; 16];
        reg[..8].copy_from_slice(&s.base.to_be_bytes());
        reg[8..].copy_from_slice(&(u64::from(s.pitch) * u64::from(s.height)).to_be_bytes());
        p(&mut o, b"reg", &reg)?;
        for (name, v) in [(&b"width"[..], s.width), (&b"height"[..], s.height), (&b"stride"[..], s.pitch)] {
            p(&mut o, name, &v.to_be_bytes())?;
        }
        let mut text = [0u8; 9];
        text[..format.len()].copy_from_slice(format);
        p(&mut o, b"format", &text)?;
        o.words(&[END, END])?;
    }
    o.put(&structs[at.root_end..])?;
    let strings_at = o.at;
    o.put(strings)?;
    o.put(NAMES)?;
    let end = o.at;
    Out { b: out, at: 0 }.words(&[
        MAGIC as usize, end, struct_at, strings_at, HEADER, 17, 16, boot_cpu, strings.len() + NAMES.len(), strings_at - struct_at,
    ])?;
    Some(end)
}

/// The `/chosen/kaslr-seed` of a tree, `None` for none, zero or a tree that is not whole.
pub fn kaslr_seed(dt: &[u8]) -> Option<u64> {
    let dt = dt.get(..total_size(dt)?)?;
    let block = |off: usize, len: usize| dt.get(be32(dt, off)?..)?.get(..be32(dt, len)?);
    let (structs, strings) = (block(8, 36)?, block(12, 32)?);
    let value = structs.get(places(structs, strings)?.kaslr?)?;
    Some(u64::from_be_bytes(value.try_into().ok()?)).filter(|&s| s != 0)
}

/// Puts `seed` in the seeds of `/chosen`: its first eight bytes in `kaslr-seed`, over the firmware's, which `seed` was mixed with, and the
/// rest, others, in an `rng-seed` still zero. Bytes that are all zero are no seed, and write nothing.
pub fn fill_seeds(dt: &mut [u8], seed: &Seed) -> Option<()> {
    let total = total_size(dt)?;
    let dt = dt.get_mut(..total)?;
    let (s, len) = (be32(dt, 8)?, be32(dt, 36)?);
    let at = places(dt.get(s..)?.get(..len)?, dt.get(be32(dt, 12)?..)?.get(..be32(dt, 32)?)?)?;
    for (range, value, replaces) in [(at.kaslr, &seed[..KASLR_SEED], true), (at.rng, &seed[KASLR_SEED..], false)] {
        let Some(room) = range.and_then(|r| dt.get_mut(s + r.start..s + r.end)) else { continue };
        if value.iter().any(|&b| b != 0) && (replaces || room.iter().all(|&b| b == 0)) {
            let n = room.len().min(value.len());
            room[..n].copy_from_slice(&value[..n]);
        }
    }
    Some(())
}
