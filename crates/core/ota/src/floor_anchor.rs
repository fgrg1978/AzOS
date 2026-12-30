// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rollback floors no TPM number holds (`min_fw_version`, `min_issued`, the module floors), kept in `FLOORS.A`/`.B`
//! and vouched for by an NV extend index, the anchor (Kconfig `OTA_FLOOR_TPM_NV`).
//! Each file is `AZF1`, the anchor before the file was made, and `name=value` lines. It counts only while the anchor is
//! `SHA-256(that value || SHA-256(lines))`, so an older pair of files written back counts no more. The floors in force are
//! the higher of BOOTMETA's and these.
//! The index is bound to the loader and the kernel that defined it. The first boot of another one still reads its value,
//! checks the files against it, and has the index bound again to the same floors ([`Home::moved`]).
//! No I/O of its own; `tests/host/ota-tests` includes this file.

use crate::pure::{parse_u32_simple, write_kv_u32, BootMeta};
pub use azos_crypto::sha256::chained as extended;
use azos_crypto::sha256::{sha256, Digest};

const MAGIC: [u8; 4] = *b"AZF1";
const HEAD: usize = MAGIC.len() + 32;
/// Room for the lines: this build's own at their longest, and 256 bytes for a later version's.
pub const LINES_MAX: usize = "min_fw_version=4294967295\nmin_issued=4294967295\n".len()
    + crate::pure::MOD_FLOORS_MAX * ("azfloor.=4294967295\n".len() + crate::pure::MOD_FLOOR_NAME_MAX)
    + 256;
pub const FILE_MAX: usize = HEAD + LINES_MAX;

/// The TPM side.
pub struct Backend {
    /// The anchor now, zeros while it was never extended. `None` when it cannot be read.
    pub read: fn() -> Option<Digest>,
    /// Extend it. `false` when the TPM did not say it did.
    pub extend: fn(&Digest) -> bool,
    /// It is bound to an earlier loader or kernel: it reads, and only `renew` changes it.
    pub moved: fn() -> bool,
    /// While `moved`: `false` when `renew` is sure to be refused. It changes nothing.
    pub renewable: fn() -> bool,
    /// Bind it to this boot and extend it once from zeros. `false` leaves the value it had or the new one, never neither.
    pub renew: fn(&Digest) -> bool,
}

azos_common::ro_hook! {
    static ANCHOR: &'static Backend;
}

/// Once, at boot, for an index that was provisioned and read.
pub fn install(backend: &'static Backend) {
    ANCHOR.set(backend);
}

/// The anchor as the TPM holds it, `None` with no backend.
pub fn anchor() -> Option<Digest> {
    ANCHOR.get().and_then(|b| (b.read)())
}

/// The TPM's side as this start has it, for [`crate::repair`].
#[cfg(feature = "repair-target")]
pub fn backend() -> Option<&'static Backend> {
    ANCHOR.get()
}

pub fn extend(data: &Digest) -> bool {
    ANCHOR.get().is_some_and(|b| (b.extend)(data))
}

pub fn moved() -> bool {
    ANCHOR.get().is_some_and(|b| (b.moved)())
}

pub fn renewable() -> bool {
    ANCHOR.get().is_some_and(|b| (b.renewable)())
}

pub fn renew(data: &Digest) -> bool {
    ANCHOR.get().is_some_and(|b| (b.renew)(data))
}

/// Raise-only numbers by name, as the files hold them. A name this build does not know is kept.
#[derive(Clone, Copy)]
pub struct FloorSet {
    text: [u8; LINES_MAX],
    len: usize,
}

impl FloorSet {
    pub const EMPTY: FloorSet = FloorSet { text: [0; LINES_MAX], len: 0 };

    /// The floors of `meta` that go by a name here. `None` when they do not fit.
    #[must_use]
    pub fn of_record(meta: &BootMeta) -> Option<Self> {
        let mut set = Self::EMPTY;
        set.raise(b"min_fw_version", meta.min_fw_version)?;
        set.raise(b"min_issued", meta.min_issued)?;
        for f in meta.mod_floors.iter().filter(|f| !f.name().is_empty()) {
            module_key(f.name(), |key| set.raise(key, f.epoch))?;
        }
        Some(set)
    }

    fn of(lines: &[u8]) -> Option<Self> {
        let mut set = Self::EMPTY;
        set.text.get_mut(..lines.len())?.copy_from_slice(lines);
        set.len = lines.len();
        Some(set)
    }

    #[must_use]
    pub fn lines(&self) -> &[u8] {
        &self.text[..self.len]
    }

    /// Every floor's name and value.
    pub fn each(&self, mut f: impl FnMut(&[u8], u32)) {
        for line in self.lines().split(|&b| b == b'\n') {
            if let Some(eq) = line.iter().position(|&b| b == b'=') {
                f(&line[..eq], parse_u32_simple(&line[eq + 1..]));
            }
        }
    }

    /// The floor of `name`, 0 when there is none.
    #[must_use]
    pub fn get(&self, name: &[u8]) -> u32 {
        let mut floor = 0;
        self.each(|n, v| if n == name { floor = floor.max(v) });
        floor
    }

    /// Raise `name` to `to`: whether it rose, `None` when there is no room for it.
    pub fn raise(&mut self, name: &[u8], to: u32) -> Option<bool> {
        if to <= self.get(name) {
            return Some(false);
        }
        let mut new = Self::EMPTY;
        for line in self.lines().split_inclusive(|&b| b == b'\n') {
            if line.strip_prefix(name).is_some_and(|rest| rest.starts_with(b"=")) {
                continue;
            }
            new.text[new.len..new.len + line.len()].copy_from_slice(line);
            new.len += line.len();
        }
        let mut key = [0u8; 32];
        key.get_mut(..name.len())?.copy_from_slice(name);
        *key.get_mut(name.len())? = b'=';
        let n = write_kv_u32(&mut new.text, new.len, &key[..=name.len()], to);
        if n == 0 {
            return None;
        }
        new.len += n;
        *self = new;
        Some(true)
    }
}

/// `f` of the name module `name`'s floor goes by, at most [`crate::pure::MOD_FLOOR_NAME_MAX`] bytes.
pub fn module_key<R>(name: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    const PREFIX: &[u8] = b"azfloor.";
    let mut key = [0u8; PREFIX.len() + crate::pure::MOD_FLOOR_NAME_MAX];
    let len = PREFIX.len() + name.len();
    key[..PREFIX.len()].copy_from_slice(PREFIX);
    key[PREFIX.len()..len].copy_from_slice(name);
    f(&key[..len])
}

/// The floors `file` holds, with the anchor value it was made over, when `anchor` vouches for them.
#[must_use]
pub fn vouched(file: &[u8], anchor: &Digest) -> Option<(Digest, FloorSet)> {
    let body = file.strip_prefix(&MAGIC)?;
    let (prev, lines) = body.split_first_chunk::<32>()?;
    if extended(prev, &sha256(lines)) != *anchor {
        return None;
    }
    Some((*prev, FloorSet::of(lines)?))
}

/// The two files and the anchor.
pub trait Home {
    /// Read file `i` (0 or 1) into `out`; its length, `None` when it is missing or cannot be read.
    fn read(&mut self, i: usize, out: &mut [u8]) -> Option<usize>;
    /// Replace file `i` durably.
    fn write(&mut self, i: usize, bytes: &[u8]) -> bool;
    fn anchor(&mut self) -> Option<Digest>;
    fn extend(&mut self, data: &Digest) -> bool;
    /// As [`Backend::moved`].
    fn moved(&mut self) -> bool;
    /// As [`Backend::renewable`].
    fn renewable(&mut self) -> bool;
    /// As [`Backend::renew`].
    fn renew(&mut self, data: &Digest) -> bool;

    fn vouched(&mut self, i: usize, anchor: &Digest) -> Option<(Digest, FloorSet)> {
        let mut buf = [0; FILE_MAX];
        let n = self.read(i, &mut buf)?;
        vouched(buf.get(..n)?, anchor)
    }

    /// The TPM's step of [`commit`].
    fn take(&mut self, moved: bool, data: &Digest) -> bool {
        if moved { self.renew(data) } else { self.extend(data) }
    }

    /// Write file `i` and read it back.
    fn store(&mut self, i: usize, prev: &Digest, set: &FloorSet) -> bool {
        let mut buf = [0; FILE_MAX];
        let n = HEAD + set.len;
        buf[..MAGIC.len()].copy_from_slice(&MAGIC);
        buf[MAGIC.len()..HEAD].copy_from_slice(prev);
        buf[HEAD..n].copy_from_slice(set.lines());
        let mut back = [0; FILE_MAX];
        self.write(i, &buf[..n]) && self.read(i, &mut back) == Some(n) && back[..n] == buf[..n]
    }
}

/// The anchor was extended and neither file is the one it vouches for: the floors are unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lost;

/// What the boot goes by. `Ok(None)`: no anchor, or one that cannot be read, and BOOTMETA's floors hold alone.
pub type Held = Result<Option<FloorSet>, Lost>;

/// Read the floors at boot, and write again a file that is not the one the anchor vouches for. Floors the anchor of an
/// earlier loader or kernel vouches for are the ones in force, and it is bound to this one; when that fails they still hold,
/// and the next raise or boot tries again. An anchor at zeros vouches for no file, so only a raise binds it: a start of a
/// recovery medium would bind it to the medium's files, and the machine's own disk would count as an old copy.
/// **Canaries:** `update-canary-anchor-lost-open` takes lost floors for none; `update-canary-anchor-zero-bound` binds zeros.
pub fn load(home: &mut impl Home) -> Held {
    let Some(anchor) = home.anchor() else { return Ok(None) };
    if anchor == [0; 32] && !cfg!(feature = "update-canary-anchor-zero-bound") {
        return Ok(Some(FloorSet::EMPTY));
    }
    let set = if anchor == [0; 32] { FloorSet::EMPTY } else { in_force(home, &anchor)? };
    if home.moved() {
        commit(home, &set);
    }
    Ok(Some(set))
}

fn in_force(home: &mut impl Home, anchor: &Digest) -> Result<FloorSet, Lost> {
    match [0, 1].map(|i| home.vouched(i, anchor)) {
        [Some((_, set)), Some(_)] => Ok(set),
        [Some((prev, set)), None] => {
            home.store(1, &prev, &set);
            Ok(set)
        }
        [None, Some((prev, set))] => {
            home.store(0, &prev, &set);
            Ok(set)
        }
        [None, None] if cfg!(feature = "update-canary-anchor-lost-open") => Ok(FloorSet::EMPTY),
        [None, None] => Err(Lost),
    }
}

/// Make `set` the floors the anchor vouches for. The file that is not in force is written first, then the anchor is
/// extended, or bound to this boot over `set` ([`Home::moved`]), then the other file: a cut before the anchor's step
/// leaves the old floors in force, one after it the new.
/// `Some(false)` when one file only holds them; `None` when the anchor did not take them, and the next raise tries again
/// over whatever the anchor then holds. An anchor that still holds the old value keeps both files of it: nothing is written
/// for one that says it takes nothing, and the file written for a refused step is put back.
/// **Canary:** `update-canary-anchor-first` extends before it writes.
pub fn commit(home: &mut impl Home, set: &FloorSet) -> Option<bool> {
    let held = home.anchor()?;
    let moved = home.moved();
    if moved && !home.renewable() {
        return None;
    }
    let prev = if moved { [0; 32] } else { held };
    let digest = sha256(set.lines());
    let kept = [0, 1].into_iter().find_map(|i| Some((i, home.vouched(i, &held)?)));
    let first = kept.as_ref().map_or(0, |(i, _)| 1 - i);
    let early = cfg!(feature = "update-canary-anchor-first");
    let done = if early {
        home.take(moved, &digest) && home.store(first, &prev, set)
    } else {
        home.store(first, &prev, set) && home.take(moved, &digest)
    };
    let now = home.anchor();
    if !done || now != Some(extended(&prev, &digest)) {
        if let Some((_, (prev, set))) = kept.filter(|_| now == Some(held)) {
            home.store(first, &prev, &set);
        }
        return None;
    }
    Some(home.store(1 - first, &prev, set))
}
