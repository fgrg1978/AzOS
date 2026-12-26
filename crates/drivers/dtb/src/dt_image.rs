// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device tree the signed image carries, with the few facts only the firmware knows: which RAM the machine has and what of it
//! is kept, which CPUs are there, the MAC of a device the image names, a seed, that its ACPI tables name a TPM, and the disk the
//! loader was read from ([`boot_disk`], which the kernel takes beside the joined tree). Nothing else of the firmware's tree is read,
//! so it can add no device, line, voltage or command line. A fact out of its bound refuses the tree; it is never trimmed to fit.

use super::*;

/// Why the firmware's facts do not go with the image's tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MergeFault {
    /// The image's own tree does not read.
    Image = 1,
    /// The firmware handed a tree that does not read, or whose memory or reservations do not.
    Firmware = 2,
    /// The firmware names RAM outside the `/memory` of the image's tree, or none.
    Ram = 3,
    /// No CPU of the image's tree is in the firmware's, or one of the firmware's is there twice.
    Cpus = 4,
    /// It does not fit the buffer, or an address does not fit the cells of the image's root.
    Room = 5,
}

/// What the merge left out and took.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Merged {
    /// Bytes of the tree written.
    pub len: usize,
    /// CPUs of the image's tree the firmware does not have: disabled.
    pub absent_cpus: u32,
    /// CPUs of the firmware's tree the image's does not have: not used.
    pub unknown_cpus: u32,
    /// MAC addresses taken.
    pub macs: u32,
}

/// The names this file writes, one after another: their offsets follow the image's own strings.
const NAMES: &[u8] = b"reg\0device_type\0status\0rng-seed\0no-map\0ranges\0#address-cells\0#size-cells\0azos,missing\0";
const SEED_BYTES: usize = 64;
/// What `/chosen/azos,missing` says here: a TPM only AML describes.
const NO_TPM_NODE: &[u8] = b"tpm\0";
/// A node of one `reg` written here: begin, a name of up to 24 bytes, up to three properties of at most 16 bytes, end.
const NODE_BYTES: usize = 4 + 24 + 3 * (12 + 16) + 4;

/// Room [`merge`] needs past the image's tree.
pub const MERGE_ROOM: usize =
    FDT_HEADER_SIZE + 16 + NAMES.len() + 8 + 12 + SEED_BYTES + 12 + NO_TPM_NODE.len() + 2 * NODE_BYTES + (MAX_RAM_BANKS + 2 * MAX_RESERVED) * NODE_BYTES + MAX_CPU_REG * 24;

struct Out<'a> {
    b: &'a mut [u8],
    at: usize,
    /// Where [`NAMES`] starts in the strings block.
    names: u32,
}

impl Out<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), MergeFault> {
        let end = self.at.checked_add(bytes.len()).ok_or(MergeFault::Room)?;
        self.b.get_mut(self.at..end).ok_or(MergeFault::Room)?.copy_from_slice(bytes);
        self.at = end;
        Ok(())
    }

    fn word(&mut self, v: u32) -> Result<(), MergeFault> {
        self.put(&v.to_be_bytes())
    }

    fn pad(&mut self) -> Result<(), MergeFault> {
        while self.at % 4 != 0 {
            self.put(&[0])?;
        }
        Ok(())
    }

    fn begin(&mut self, name: &[u8]) -> Result<(), MergeFault> {
        self.word(FDT_BEGIN_NODE)?;
        self.put(name)?;
        self.put(&[0])?;
        self.pad()
    }

    /// `prefix@<address in hex>`.
    fn begin_at(&mut self, prefix: &[u8], addr: u64) -> Result<(), MergeFault> {
        let mut name = [0u8; 24];
        let digits = (16 - addr.leading_zeros() as usize / 4).max(1);
        let n = prefix.len() + 1 + digits;
        name.get_mut(..prefix.len()).ok_or(MergeFault::Room)?.copy_from_slice(prefix);
        *name.get_mut(prefix.len()).ok_or(MergeFault::Room)? = b'@';
        for (i, slot) in name.get_mut(prefix.len() + 1..n).ok_or(MergeFault::Room)?.iter_mut().rev().enumerate() {
            *slot = b"0123456789abcdef"[(addr >> (4 * i)) as usize & 15];
        }
        self.begin(&name[..n])
    }

    fn end(&mut self) -> Result<(), MergeFault> {
        self.word(FDT_END_NODE)
    }

    fn prop(&mut self, name: &[u8], value: &[u8]) -> Result<(), MergeFault> {
        let mut at = 0;
        for n in NAMES.split_inclusive(|&b| b == 0) {
            if &n[..n.len() - 1] == name {
                break;
            }
            at += n.len();
        }
        self.word(FDT_PROP)?;
        self.word(value.len() as u32)?;
        self.word(self.names + at as u32)?;
        self.put(value)?;
        self.pad()
    }

    fn reg(&mut self, base: u64, size: u64, cells: (u32, u32)) -> Result<(), MergeFault> {
        let mut v = [0u8; 16];
        let mut n = 0;
        for (value, cells) in [(base, cells.0), (size, cells.1)] {
            match cells {
                1 => v[n..n + 4].copy_from_slice(&u32::try_from(value).map_err(|_| MergeFault::Room)?.to_be_bytes()),
                2 => v[n..n + 8].copy_from_slice(&value.to_be_bytes()),
                _ => return Err(MergeFault::Room),
            }
            n += 4 * cells as usize;
        }
        self.prop(b"reg", &v[..n])
    }
}

/// What the loader wrote of the disk it was read from, as it stands in the firmware's tree: the reader bounds it.
pub fn boot_disk(firmware: &[u8]) -> Option<&[u8]> {
    root_child_prop(firmware, b"chosen", b"azos,boot-disk")
}

/// `reg` of every enabled CPU of `blob`.
fn cpus_of(blob: &[u8]) -> Option<([u64; MAX_CPU_REG], usize)> {
    let mut w = Walker::new(TokCursor::open(blob)?);
    w.walk();
    Some((w.cpu_reg, w.cpu_reg_count))
}

/// The six bytes of a device's own address: not all zero, and not a group's.
fn unicast(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|&b| b != 0)
}

/// Write to `out` the tree of the image, `image`, with the facts of the firmware's, `firmware`, whose seed is erased there.
/// `page` is the kernel's page size. `out` needs `image.len() + `[`MERGE_ROOM`].
///
/// * RAM: the firmware's banks replace the `/memory` nodes of the image, each inside one of them.
/// * Kept memory: every reservation of the firmware is added, `no-map` as it says.
/// * CPUs: one the firmware does not have is disabled; one only the firmware has is not used.
/// * MAC: `local-mac-address` of a node, taken from the firmware's node at the same path when the image's node has the property
///   and the value is a unicast address.
/// * Seed: up to 64 bytes of `/chosen/rng-seed`.
/// * TPM: the name `tpm` of `/chosen/azos,missing`, and no other name there.
pub fn merge(image: &[u8], firmware: &mut [u8], page: u64, out: &mut [u8]) -> Result<Merged, MergeFault> {
    let mut c = TokCursor::open(image).ok_or(MergeFault::Image)?;
    let mut window = BootMemMap::EMPTY;
    dt_memory::mem_map(image, page, &mut window).map_err(|_| MergeFault::Image)?;
    let mut ram = BootMemMap::EMPTY;
    dt_memory::mem_map(firmware, page, &mut ram).map_err(|_| MergeFault::Firmware)?;
    if ram.ram().is_empty() || ram.dropped_ram() != 0 || !ram.ram().iter().all(|b| window.bank_of(b.0, b.1).is_some()) {
        return Err(MergeFault::Ram);
    }
    let (there, n_there) = cpus_of(firmware).ok_or(MergeFault::Firmware)?;
    let (named, n_named) = cpus_of(image).ok_or(MergeFault::Image)?;
    let (there, named) = (&there[..n_there], &named[..n_named]);
    let twice = there.iter().enumerate().any(|(i, r)| there[..i].contains(r));
    if twice || !named.iter().any(|r| there.contains(r)) {
        return Err(MergeFault::Cpus);
    }
    let mut seed = [0u8; SEED_BYTES];
    let seed_len = dtb_take_rng_seed(&mut *firmware, &mut seed);
    let firmware = &*firmware;
    let tpm_named = root_child_prop(firmware, b"chosen", b"azos,missing").is_some_and(|names| cursor::lists(names, b"tpm"));

    let mut done = Merged { unknown_cpus: there.iter().filter(|r| !named.contains(r)).count() as u32, ..Merged::default() };
    let mut o = Out { b: out, at: FDT_HEADER_SIZE, names: c.strings().len() as u32 };
    // The image's own reservation block, its zero entry included.
    let mut entry = be32_at(image, 16).ok_or(MergeFault::Image)? as usize;
    loop {
        let e = image.get(entry..entry + 16).ok_or(MergeFault::Image)?;
        o.put(e)?;
        entry += 16;
        if e.iter().all(|&b| b == 0) {
            break;
        }
    }
    let struct_off = o.at;

    const DEPTH: usize = 16;
    let mut cells = (2u32, 1u32);
    let (mut depth, mut skip, mut names) = (0usize, 0usize, [&[][..]; DEPTH]);
    let (mut in_cpus, mut chosen_seen) = (false, false);
    let (mut cpus_ac, mut cpu_off) = (1u32, false);
    loop {
        let from = c.cursor;
        let Some(tok) = c.next() else {
            return Err(MergeFault::Image);
        };
        if skip != 0 {
            match tok {
                Tok::Begin => skip += 1,
                Tok::End => skip -= 1,
                Tok::Prop(..) | Tok::Nop => {}
            }
            continue;
        }
        match tok {
            Tok::Nop => {}
            Tok::Begin => {
                let name = c.node_name();
                if depth == 1 && (name == b"memory" || name.starts_with(b"memory@")) {
                    skip = 1;
                    continue;
                }
                depth += 1;
                *names.get_mut(depth).ok_or(MergeFault::Image)? = name;
                o.put(c.raw(from))?;
                if depth == 2 {
                    in_cpus = name == b"cpus";
                }
                if depth == 2 && name == b"chosen" && !chosen_seen {
                    chosen_seen = true;
                    if seed_len != 0 {
                        o.prop(b"rng-seed", &seed[..seed_len])?;
                    }
                    if tpm_named {
                        o.prop(b"azos,missing", NO_TPM_NODE)?;
                    }
                }
                if depth == 3 {
                    cpu_off = in_cpus && name.starts_with(b"cpu@") && absent(&c, cpus_ac, there);
                    if cpu_off {
                        done.absent_cpus += 1;
                        o.prop(b"status", b"disabled\0")?;
                    }
                }
            }
            Tok::Prop(name, off, len) => {
                let is = |n: &[u8]| c.name_is(name, n);
                if depth == 1 && len == 4 && is(b"#address-cells") {
                    cells.0 = c.be32(off, 0);
                } else if depth == 1 && len == 4 && is(b"#size-cells") {
                    cells.1 = c.be32(off, 0);
                } else if depth == 2 && in_cpus && len == 4 && is(b"#address-cells") {
                    cpus_ac = c.be32(off, 0);
                }
                let replaced = is(b"rng-seed") || is(b"kaslr-seed") || (tpm_named && is(b"azos,missing"));
                if (depth == 2 && names[2] == b"chosen" && replaced) || (depth == 3 && cpu_off && is(b"status")) {
                    continue;
                }
                let at = o.at;
                o.put(c.raw(from))?;
                if len == 6 && is(b"local-mac-address") {
                    if let Some(mac) = same_node(firmware, &names[2..=depth]).filter(|m| unicast(m)) {
                        o.b[at + 12..at + 18].copy_from_slice(mac);
                        done.macs += 1;
                    }
                }
            }
            Tok::End => {
                if depth == 1 {
                    break;
                }
                o.put(c.raw(from))?;
                depth = depth.checked_sub(1).ok_or(MergeFault::Image)?;
            }
        }
    }
    if !chosen_seen && (seed_len != 0 || tpm_named) {
        o.begin(b"chosen")?;
        if seed_len != 0 {
            o.prop(b"rng-seed", &seed[..seed_len])?;
        }
        if tpm_named {
            o.prop(b"azos,missing", NO_TPM_NODE)?;
        }
        o.end()?;
    }
    for &(start, end) in ram.ram() {
        o.begin_at(b"memory", start)?;
        o.prop(b"device_type", b"memory\0")?;
        o.reg(start, end - start, cells)?;
        o.end()?;
    }
    if !ram.reserved().is_empty() {
        o.begin(b"reserved-memory")?;
        o.prop(b"#address-cells", &2u32.to_be_bytes())?;
        o.prop(b"#size-cells", &2u32.to_be_bytes())?;
        o.prop(b"ranges", &[])?;
        for (list, no_map) in [(ram.reserved(), false), (ram.no_map(), true)] {
            let prefix: &[u8] = if no_map { b"nomap" } else { b"kept" };
            for &(start, end) in list {
                o.begin_at(prefix, start)?;
                o.reg(start, end - start, (2, 2))?;
                if no_map {
                    o.prop(b"no-map", &[])?;
                }
                o.end()?;
            }
        }
        o.end()?;
    }
    o.end()?;
    o.word(FDT_END)?;
    let strings_off = o.at;
    o.put(c.strings())?;
    o.put(NAMES)?;
    let total = o.at;
    let header = [
        FDT_MAGIC, total as u32, struct_off as u32, strings_off as u32, FDT_HEADER_SIZE as u32, 17, 16, 0,
        (total - strings_off) as u32, (strings_off - struct_off) as u32,
    ];
    o.at = 0;
    for w in header {
        o.word(w)?;
    }
    done.len = total;
    Ok(done)
}

/// The CPU whose node `c` has just opened is not one of `there`.
fn absent(c: &TokCursor<'_>, address_cells: u32, there: &[u64]) -> bool {
    let mut c = *c;
    while let Some(Tok::Prop(name, off, len)) = c.next() {
        if c.name_is(name, b"reg") {
            return !cells_at(c.bytes(off, len), 0, address_cells).is_some_and(|r| there.contains(&r));
        }
    }
    true
}

/// `local-mac-address` of the node of `blob` at the path `names`.
fn same_node<'a>(blob: &'a [u8], names: &[&[u8]]) -> Option<&'a [u8]> {
    let mut c = TokCursor::open(blob)?;
    let (mut depth, mut matched) = (0usize, 0usize);
    loop {
        match c.next()? {
            Tok::Begin => {
                depth += 1;
                if depth >= 2 && matched == depth - 2 && names.get(matched) == Some(&c.node_name()) {
                    matched += 1;
                }
            }
            Tok::End => {
                matched = matched.min(depth.saturating_sub(2));
                depth = depth.checked_sub(1)?;
            }
            Tok::Prop(name, off, len) if matched == names.len() && depth == names.len() + 1 && c.name_is(name, b"local-mac-address") => {
                return Some(c.bytes(off, len));
            }
            Tok::Prop(..) | Tok::Nop => {}
        }
    }
}

/// Hand `f`, piece by piece, what a tree says of the machine and not of this boot or this unit: every node and property but
/// `/chosen`, the `/memory` nodes, `/reserved-memory`, and the properties `local-mac-address`, `mac-address` and `serial-number`.
/// A digest over the pieces names the hardware description. `None`: the tree does not read to its end.
pub fn identity(blob: &[u8], f: &mut dyn FnMut(&[u8])) -> Option<()> {
    let mut c = TokCursor::open(blob)?;
    let (mut depth, mut skip) = (0usize, 0usize);
    while let Some(tok) = c.next() {
        match tok {
            Tok::Begin => {
                let name = c.node_name();
                let of_the_boot = name == b"chosen" || name == b"memory" || name.starts_with(b"memory@") || name == b"reserved-memory";
                depth += 1;
                if skip != 0 || (depth == 2 && of_the_boot) {
                    skip += 1;
                    continue;
                }
                f(b"{");
                f(name);
                f(&[0]);
            }
            Tok::End => {
                depth = depth.checked_sub(1)?;
                if skip != 0 {
                    skip -= 1;
                } else {
                    f(b"}");
                }
            }
            Tok::Prop(name, off, len) if skip == 0 => {
                let name = c.prop_name(name)?;
                if !matches!(name, b"local-mac-address" | b"mac-address" | b"serial-number") {
                    f(b"=");
                    f(name);
                    f(&[0]);
                    f(&(len as u32).to_be_bytes());
                    f(c.bytes(off, len));
                }
            }
            Tok::Prop(..) | Tok::Nop => {}
        }
    }
    (c.whole && depth == 0).then_some(())
}
