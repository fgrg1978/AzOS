// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admit a verified module object, then relocate it.

use azos_drvkit::az::{self, grant, Note};
use azos_relobj::{Isa, Layout, Loaded, Module, Window};

use crate::binding::Slot;
use crate::stubs::{self, STUB_LEN, WORD_LEN};
use crate::Refusal;

/// Kit import table, as this host serves it.
#[cfg(not(feature = "kit-grown-fixture"))]
pub(crate) const TABLE: &[az::Symbol] = az::SYMBOLS;
#[cfg(feature = "kit-grown-fixture")]
pub(crate) const TABLE: &[az::Symbol] = &{
    let mut t = [az::Symbol { name: "azk_fixture_next", since: az::ABI_MINOR + 1, needs: 0 }; az::SYMBOLS.len() + 1];
    let mut i = 0;
    while i < az::SYMBOLS.len() {
        t[i] = az::SYMBOLS[i];
        i += 1;
    }
    t
};

const fn sorted_by_minor(t: &[az::Symbol]) -> bool {
    let mut i = 1;
    while i < t.len() {
        if t[i].since < t[i - 1].since {
            return false;
        }
        i += 1;
    }
    true
}
const _: () = assert!(sorted_by_minor(TABLE));

/// Stubs stop at the note's minor. A kit symbol added later must not change text that was already signed.
fn stub_symbols(note: &Note) -> &'static [az::Symbol] {
    if cfg!(feature = "kit-stubs-all-canary") {
        return TABLE;
    }
    &TABLE[..TABLE.iter().take_while(|s| s.since <= note.kit_minor).count()]
}

/// An object the host may load, plus its note and the offsets where stubs and the kit table start.
#[derive(Clone, Copy, Debug)]
pub struct Admitted<'a> {
    pub module: Module<'a>,
    pub note: Note,
    pub layout: Layout,
    stubs: &'static [az::Symbol],
    stubs_at: u64,
    table_at: u64,
}

impl Admitted<'_> {
    /// Kit symbols this module has stubs for, in the order the stubs sit in the text.
    pub fn stubs(&self) -> &'static [az::Symbol] {
        self.stubs
    }

    pub fn stub_offset(&self, i: usize) -> Option<u64> {
        (i < self.stubs.len()).then(|| self.stubs_at + i as u64 * STUB_LEN)
    }
}

/// Text and data `(address, page-rounded bytes)` for `slot` of window `(base, size, page)`.
/// The window is split into [`crate::SLOTS`] equal slots.
pub fn place(adm: &Admitted<'_>, window: (u64, u64, u64), slot: usize) -> Result<((u64, u64), (u64, u64)), Refusal> {
    let (base, size, page) = window;
    let part = size / crate::SLOTS as u64 / page * page;
    let p = Window::new(base + slot as u64 * part, part, page)
        .and_then(|mut w| w.place(&adm.layout))
        .map_err(|_| Refusal::Window)?;
    Ok(((p.text_base, p.text_len), (p.data_base, p.data_len)))
}

/// Binding for `slot` of `window`: where text and data sit, and the SHA-256 of the relocated text.
/// The signing tool and the host both use this placement and relocation. The host checks it before asking the kernel. `text` and `data` are scratch for those regions.
pub fn bind_slot(obj: &[u8], isa: Isa, window: (u64, u64, u64), slot: usize, text: &mut [u8], data: &mut [u8]) -> Result<Slot, Refusal> {
    // Ring 3 and the kernel relocate to the same text, so either admission can bind the slot.
    let adm = admit(obj, isa, az::place::RING3, u32::MAX).or_else(|_| admit(obj, isa, az::place::KERNEL, u32::MAX))?;
    let (t, d) = place(&adm, window, slot)?;
    let (tb, db) = (text.get_mut(..t.1 as usize).ok_or(Refusal::Window)?, data.get_mut(..d.1 as usize).ok_or(Refusal::Window)?);
    load(&adm, tb, t.0, db, d.0, &mut |_| Some(0))?;
    Ok(Slot { text: t.0, text_len: t.1, data: d.0, digest: azos_crypto::sha256::sha256(tb) })
}

fn rd32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// Exactly one module note: owner [`az::NOTE_OWNER`], type [`az::NOTE_TYPE`], and nothing after it.
fn note_of(m: &Module<'_>) -> Result<Note, Refusal> {
    let mut found = None;
    for i in 0..m.section_count() {
        if m.section_name(i).map_err(|_| Refusal::Object)? == az::NOTE_SECTION.as_bytes() {
            if found.is_some() {
                return Err(Refusal::Note);
            }
            found = Some(m.section_bytes(i).map_err(|_| Refusal::Object)?);
        }
    }
    let b = found.ok_or(Refusal::Note)?;
    let (namesz, descsz, ty) = (rd32(b, 0), rd32(b, 4), rd32(b, 8));
    let (Some(namesz), Some(descsz), Some(ty)) = (namesz, descsz, ty) else { return Err(Refusal::Note) };
    let name_end = 12 + namesz as usize;
    let desc_at = (name_end + 3) & !3;
    let desc_end = desc_at.checked_add(descsz as usize).ok_or(Refusal::Note)?;
    if ty != az::NOTE_TYPE || b.get(12..name_end) != Some(az::NOTE_OWNER) || (desc_end + 3) & !3 != b.len() {
        return Err(Refusal::Note);
    }
    Note::decode(&b[desc_at..desc_end]).ok_or(Refusal::Note)
}

/// Admit a verified payload for `isa` at `placement` ([`az::place`]) holding grants `held`. Nothing is copied or relocated.
/// The note has to allow that placement, so a class that must be linked in is refused. Kit major must match, minor must not be newer than this host, and every import's grant must be declared.
pub fn admit(payload: &[u8], isa: Isa, placement: u8, held: u32) -> Result<Admitted<'_>, Refusal> {
    let module = Module::parse(payload, Some(isa)).map_err(|_| Refusal::Object)?;
    let note = note_of(&module)?;
    if !note.allows(placement) && !cfg!(feature = "placement-ignored-canary") {
        return Err(Refusal::Placement(note.class, note.placements));
    }
    if note.kit_major != az::ABI_MAJOR && !cfg!(feature = "kit-major-ignored-canary") {
        return Err(Refusal::KitMajor(note.kit_major, az::ABI_MAJOR));
    }
    if note.kit_minor > az::ABI_MINOR {
        return Err(Refusal::KitMinor(note.kit_minor, az::ABI_MINOR));
    }
    let missing = note.caps & !(held & grant::SERVED);
    if missing != 0 {
        return Err(Refusal::NotGranted(missing));
    }
    let mut bad = None;
    module
        .for_each_import(|name| {
            if bad.is_some() {
                return;
            }
            bad = match az::lookup(name) {
                Some(s) if s.since > note.kit_minor && !cfg!(feature = "import-since-ignored-canary") => Some(Refusal::UnknownImport),
                Some(s) if s.needs & !note.caps != 0 => Some(Refusal::UndeclaredGrant(s.needs)),
                Some(_) => None,
                None if cfg!(feature = "import-any-canary") => None,
                None => Some(Refusal::UnknownImport),
            };
        })
        .map_err(|_| Refusal::Object)?;
    if let Some(r) = bad {
        return Err(r);
    }
    let own = module.layout().map_err(|_| Refusal::Object)?;
    let stubs = stub_symbols(&note);
    let n = stubs.len() as u64;
    let stubs_at = own.text_size.next_multiple_of(STUB_LEN);
    let table_at = own.data_size.next_multiple_of(WORD_LEN);
    let layout = Layout {
        text_size: stubs_at + n * STUB_LEN,
        text_align: own.text_align.max(STUB_LEN),
        data_size: table_at + n * WORD_LEN,
        data_align: own.data_align.max(WORD_LEN),
    };
    Ok(Admitted { module, note, layout, stubs, stubs_at, table_at })
}

/// Copy and relocate into `text` at `text_base` and `data` at `data_base`. Each import lands on its kit stub.
/// That stub's table word receives `kit(name)`. An import this host does not serve is refused. Returns the loaded module and [`az::ENTRY`].
pub fn load<'a>(
    adm: &Admitted<'a>,
    text: &mut [u8],
    text_base: u64,
    data: &mut [u8],
    data_base: u64,
    kit: &mut dyn FnMut(&[u8]) -> Option<u64>,
) -> Result<(Loaded<'a>, u64), Refusal> {
    if (text.len() as u64) < adm.layout.text_size || (data.len() as u64) < adm.layout.data_size {
        return Err(Refusal::Window);
    }
    let stub = |i: usize| text_base + adm.stubs_at + i as u64 * STUB_LEN;
    let mut resolve = |name: &[u8]| -> Option<u64> {
        match adm.stubs.iter().position(|s| s.name.as_bytes() == name) {
            Some(i) => Some(stub(i)),
            None if cfg!(feature = "import-any-canary") => Some(stub(0)),
            None => None,
        }
    };
    let loaded = adm.module.load(text, text_base, data, data_base, &mut resolve).map_err(|_| Refusal::Object)?;
    let mut served = true;
    adm.module.for_each_import(|name| served &= az::lookup(name).is_none() || kit(name).is_some()).map_err(|_| Refusal::Object)?;
    if !served {
        return Err(Refusal::UnknownImport);
    }
    for (i, s) in adm.stubs.iter().enumerate() {
        let (at, word) = (adm.stubs_at + i as u64 * STUB_LEN, adm.table_at + i as u64 * WORD_LEN);
        let code = stubs::stub(adm.module.isa(), stub(i), data_base + word).ok_or(Refusal::Window)?;
        text[at as usize..(at + STUB_LEN) as usize].copy_from_slice(&code);
        data[word as usize..(word + WORD_LEN) as usize].copy_from_slice(&kit(s.name.as_bytes()).unwrap_or(0).to_le_bytes());
    }
    let entry = loaded.symbol(az::ENTRY.as_bytes()).ok_or(Refusal::Entry)?;
    Ok((loaded, entry))
}
