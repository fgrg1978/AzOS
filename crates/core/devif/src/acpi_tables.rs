// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `MemObj acpi.tables`: the AML tables of the machine, copied once by the kernel, and where the service finds what its row grants. Little-endian words of 64
//! bits: a header of [`HEAD_WORDS`], [`TABLES_MAX`] pairs `(offset, bytes)`, [`WINDOWS_MAX`] pairs `(physical address, bytes)`, [`CONFIGS_MAX`] words of
//! [`Config`], then the tables.
//! The service maps it read-only and treats a table as untrusted; the header is the kernel's.

/// "AzACPI", version 2.
pub const MAGIC: u64 = u64::from_le_bytes(*b"AzACPI\x02\x00");

pub const TABLES_MAX: usize = 32;
/// Windows of the device `acpi:nvs`.
pub const WINDOWS_MAX: usize = 8;

/// PCI functions of the chipset whose configuration page a row may be granted, to be read.
pub const CONFIGS_MAX: usize = 4;

const HEAD_WORDS: usize = 5;
const FIRST_CONFIG: usize = HEAD_WORDS + 2 * TABLES_MAX + 2 * WINDOWS_MAX;
const FIRST_TABLE: usize = (FIRST_CONFIG + CONFIGS_MAX) * 8;

/// A device whose window 0 is the configuration page of the function `devfn` (device in bits 3 to 7, function below) of bus 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub handle: u32,
    pub devfn: u8,
}

/// The general-purpose event block, `ioport.acpi:gpe0` and `irq.acpi:gpe0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Events {
    /// The first status port. 0 is no block.
    pub first: u16,
    /// Status ports, then as many enable ports.
    pub half: u16,
    /// The line the kernel raises when it turned events off. 0 is none.
    pub line: u32,
}

/// Bytes [`write`] needs for tables of these sizes.
pub fn bytes(sizes: impl Iterator<Item = usize>) -> usize {
    sizes.fold(FIRST_TABLE, |at, n| at.saturating_add(n.saturating_add(7) & !7))
}

fn put(out: &mut [u8], word: usize, v: u64) -> Option<()> {
    out.get_mut(word * 8..word * 8 + 8)?.copy_from_slice(&v.to_le_bytes());
    Some(())
}

/// What the kernel offers of the machine beside the tables.
#[derive(Clone, Copy, Default)]
pub struct Offer<'a> {
    pub events: Events,
    /// The bus handle of `acpi:nvs` and its windows in their order.
    pub nvs: (u32, &'a [(u64, u64)]),
    pub configs: &'a [Config],
}

/// Fill `out`, of zeros. `fill(i, to)` copies table `i`, of `sizes[i]` bytes; `false` leaves
/// it out. `missing` counts tables that exist and `sizes` does not have. `None` when it does not fit; `out` is then no region.
pub fn write(
    out: &mut [u8],
    offer: Offer<'_>,
    sizes: &[usize],
    missing: u32,
    mut fill: impl FnMut(usize, &mut [u8]) -> bool,
) -> Option<()> {
    let Offer { events, nvs: (handle, windows), configs } = offer;
    if windows.len() > WINDOWS_MAX || configs.len() > CONFIGS_MAX || sizes.len() > TABLES_MAX
        || out.len() < bytes(sizes.iter().copied())
    {
        return None;
    }
    let (mut at, mut tables, mut missing) = (FIRST_TABLE, 0, missing);
    for (i, &size) in sizes.iter().enumerate() {
        if !fill(i, out.get_mut(at..at + size)?) {
            missing += 1;
            continue;
        }
        put(out, HEAD_WORDS + 2 * tables, at as u64)?;
        put(out, HEAD_WORDS + 2 * tables + 1, size as u64)?;
        tables += 1;
        at += (size + 7) & !7;
    }
    for (i, &(base, size)) in windows.iter().enumerate() {
        put(out, HEAD_WORDS + 2 * (TABLES_MAX + i), base)?;
        put(out, HEAD_WORDS + 2 * (TABLES_MAX + i) + 1, size)?;
    }
    for (i, c) in configs.iter().enumerate() {
        put(out, FIRST_CONFIG + i, u64::from(c.handle) | u64::from(c.devfn) << 32)?;
    }
    put(out, 1, tables as u64 | (windows.len() as u64) << 32)?;
    put(out, 2, u64::from(events.first) | u64::from(events.half) << 16 | u64::from(events.line) << 32)?;
    put(out, 3, u64::from(handle))?;
    put(out, 4, u64::from(missing) | (configs.len() as u64) << 32)?;
    put(out, 0, MAGIC)
}

#[derive(Clone, Copy)]
pub struct Tables<'a>(&'a [u8]);

impl<'a> Tables<'a> {
    pub fn open(region: &'a [u8]) -> Option<Self> {
        let t = Tables(region);
        (region.len() >= FIRST_TABLE && t.word(0) == MAGIC).then_some(t)
    }

    fn word(&self, i: usize) -> u64 {
        self.0.get(i * 8..i * 8 + 8).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes)
    }

    /// The DSDT, then the SSDTs in the firmware's order.
    pub fn tables(self) -> impl Iterator<Item = &'a [u8]> {
        let n = (self.word(1) as u32 as usize).min(TABLES_MAX);
        (0..n).filter_map(move |i| {
            let (at, len) = (self.word(HEAD_WORDS + 2 * i) as usize, self.word(HEAD_WORDS + 2 * i + 1) as usize);
            self.0.get(at..at.checked_add(len)?)
        })
    }

    /// `(physical address, bytes)` of window `n` of `acpi:nvs`.
    pub fn windows(self) -> impl Iterator<Item = (u64, u64)> + 'a {
        let n = ((self.word(1) >> 32) as usize).min(WINDOWS_MAX);
        (0..n).map(move |i| {
            let w = HEAD_WORDS + 2 * (TABLES_MAX + i);
            (self.word(w), self.word(w + 1))
        })
    }

    pub fn configs(self) -> impl Iterator<Item = Config> + 'a {
        let n = ((self.word(4) >> 32) as usize).min(CONFIGS_MAX);
        (0..n).map(move |i| {
            let w = self.word(FIRST_CONFIG + i);
            Config { handle: w as u32, devfn: (w >> 32) as u8 }
        })
    }

    pub fn events(&self) -> Events {
        let w = self.word(2);
        Events { first: w as u16, half: (w >> 16) as u16, line: (w >> 32) as u32 }
    }

    pub fn nvs_handle(&self) -> u32 {
        self.word(3) as u32
    }

    pub fn missing(&self) -> u32 {
        self.word(4) as u32
    }
}
