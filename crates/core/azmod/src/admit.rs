// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admission and relocation of a verified module's payload.

use azos_drvkit::az::{self, grant, Note};
use azos_lx_loader::{Isa, Layout, Loaded, Module};

use crate::Refusal;

/// A payload the host may load: the parsed object, what its note says and
/// the regions it needs.
#[derive(Clone, Copy, Debug)]
pub struct Admitted<'a> {
    pub module: Module<'a>,
    pub note: Note,
    pub layout: Layout,
}

fn rd32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// The one note of the module section: owner [`az::NOTE_OWNER`], type
/// [`az::NOTE_TYPE`], and nothing after it.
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

/// Admit a verified payload built for `isa` into a host of `placement`
/// ([`az::place`]) holding the grants `held`: the note allows that placement
/// (never a load for a class that must be linked in), its kit ABI is this kit's major and at most its minor,
/// every grant it asks for is one the host holds and serves, and every
/// undefined symbol is a kit function of the declared minor whose grant the
/// note declares. Nothing is copied or relocated.
pub fn admit(payload: &[u8], isa: Isa, placement: u8, held: u32) -> Result<Admitted<'_>, Refusal> {
    let module = Module::parse(payload, Some(isa)).map_err(|_| Refusal::Object)?;
    let note = note_of(&module)?;
    if !note.allows(placement) {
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
                Some(s) if s.since > note.kit_minor => Some(Refusal::UnknownImport),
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
    let layout = module.layout().map_err(|_| Refusal::Object)?;
    Ok(Admitted { module, note, layout })
}

/// Copy and relocate an admitted module into `text` (at `text_base`) and
/// `data` (at `data_base`). `kit(name)` is the host's address of a kit
/// function; it is asked only for names in the kit's table. Returns the
/// loaded module and the address of its entry ([`az::ENTRY`]).
pub fn load<'a>(
    adm: &Admitted<'a>,
    text: &mut [u8],
    text_base: u64,
    data: &mut [u8],
    data_base: u64,
    kit: &mut dyn FnMut(&[u8]) -> Option<u64>,
) -> Result<(Loaded<'a>, u64), Refusal> {
    let mut resolve = |name: &[u8]| -> Option<u64> {
        if az::lookup(name).is_none() && !cfg!(feature = "import-any-canary") {
            return None;
        }
        kit(name)
    };
    let loaded = adm.module.load_native(text, text_base, data, data_base, &mut resolve).map_err(|_| Refusal::Object)?;
    let entry = loaded.symbol(az::ENTRY.as_bytes()).ok_or(Refusal::Entry)?;
    Ok((loaded, entry))
}
