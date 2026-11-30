// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stream and verify signed `.MBL` bundles into the fixed blob arena.

use azos_ml::bundle::{self, backend_bit, Manifest, Variant, BACKEND_GGUF, HEADER_BYTES, MAX_VARIANTS, SIG_BYTES};

/// The backends this service runs in process: the CPU's GGUF kernels.
pub const BACKENDS: u32 = 1 << BACKEND_GGUF;

/// Bytes of the bounce buffer a bundle streams through.
pub const CHUNK: usize = 512;

/// Alignment of a blob in the arena (GGUF tensor data is read as words).
const ARENA_ALIGN: usize = 8;

/// A place in the arena: `off .. off + len`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub off: u32,
    pub len: u32,
}

/// Arena for loaded bundle blobs.
pub struct Arena<'a> {
    buf: &'a mut [u8],
    used: usize,
}

impl<'a> Arena<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Arena { buf, used: 0 }
    }

    /// Reset the arena to new storage; existing spans become invalid.
    pub fn reset(&mut self, buf: &'a mut [u8]) {
        self.buf = buf;
        self.used = 0;
    }

    /// Bytes not yet reserved (before alignment).
    pub fn free(&self) -> usize {
        self.buf.len() - self.used
    }

    fn alloc(&mut self, len: usize) -> Option<Span> {
        let off = self.used.checked_add(ARENA_ALIGN - 1)? / ARENA_ALIGN * ARENA_ALIGN;
        let end = off.checked_add(len)?;
        if end > self.buf.len() || u32::try_from(end).is_err() {
            return None;
        }
        self.used = end;
        Some(Span { off: off as u32, len: len as u32 })
    }

    /// The bytes of `s`.
    pub fn bytes(&self, s: Span) -> &[u8] {
        &self.buf[s.off as usize..(s.off + s.len) as usize]
    }

    fn bytes_mut(&mut self, s: Span) -> &mut [u8] {
        &mut self.buf[s.off as usize..(s.off + s.len) as usize]
    }
}

/// One variant of a [`Model`], in fallback order.
#[derive(Clone, Copy, Debug)]
pub struct Slot {
    /// Signed cost row and file location.
    pub v: Variant,
    /// Arena location, or `None` if unavailable.
    pub span: Option<Span>,
}

/// A loaded, verified bundle.
#[derive(Clone, Copy, Debug)]
pub struct Model {
    /// Model reference derived from the manifest digest.
    pub model_ref: u64,
    pub name: [u8; bundle::NAME_BYTES],
    pub in_bytes: u32,
    pub out_bytes: u32,
    pub n: usize,
    /// Variants in publisher preference order.
    pub slots: [Slot; MAX_VARIANTS],
}

impl Model {
    /// The model's name.
    pub fn name(&self) -> &str {
        let used = self.name.iter().position(|&c| c == 0).unwrap_or(self.name.len());
        core::str::from_utf8(&self.name[..used]).unwrap_or("")
    }

    /// The variants in fallback order.
    pub fn variants(&self) -> &[Slot] {
        &self.slots[..self.n]
    }
}

/// Why a bundle was not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// The manifest or its signature is not a bundle's, or does not verify.
    Bundle(bundle::Error),
    /// The file ended inside the manifest.
    Truncated,
}

/// What became of one variant's blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// Loaded and verified against the manifest.
    Loaded,
    /// Backend is unavailable on this machine.
    OtherBackend,
    /// The arena had no room.
    NoRoom,
    /// The file ended before the blob did.
    Short,
    /// Blob digest does not match the manifest.
    BadDigest,
    /// Blob does not match the manifest's tensor sizes.
    BadModel,
}

/// Loaded model and outcome for each manifest variant.
pub struct Report {
    pub model: Model,
    pub fates: [(u32, Fate); MAX_VARIANTS],
}

/// Fill `dst` until full or `read` returns 0; return bytes received.
fn fill(read: &mut dyn FnMut(&mut [u8]) -> usize, dst: &mut [u8]) -> usize {
    let mut got = 0;
    while got < dst.len() {
        let n = read(&mut dst[got..]);
        if n == 0 {
            break;
        }
        got += n;
    }
    got
}

/// Load a streamed bundle using the supplied signature, digest, and model checks.
pub fn load(
    read: &mut dyn FnMut(&mut [u8]) -> usize,
    arena: &mut Arena<'_>,
    verify: impl FnOnce(&[u8], &[u8; SIG_BYTES]) -> bool,
    sha256: fn(&[u8]) -> [u8; 32],
    fits: fn(&[u8], u32, u32) -> bool,
) -> Result<Report, LoadError> {
    let mut mf = [0u8; bundle::manifest_len(MAX_VARIANTS) + SIG_BYTES];
    if fill(read, &mut mf[..HEADER_BYTES]) < HEADER_BYTES {
        return Err(LoadError::Truncated);
    }
    let total = bundle::signed_len(&mf[..HEADER_BYTES]).map_err(LoadError::Bundle)?;
    if fill(read, &mut mf[HEADER_BYTES..total]) < total - HEADER_BYTES {
        return Err(LoadError::Truncated);
    }
    let m = Manifest::open(&mf[..total], verify).map_err(LoadError::Bundle)?;

    let mut model = Model {
        model_ref: azos_devif::infer::model_ref(&m.digest(sha256)),
        name: [0; bundle::NAME_BYTES],
        in_bytes: m.in_bytes(),
        out_bytes: m.out_bytes(),
        n: m.n_variants(),
        slots: [Slot { v: m.variant(0), span: None }; MAX_VARIANTS],
    };
    model.name[..m.name().len()].copy_from_slice(m.name().as_bytes());
    for (i, v) in m.fallback().enumerate() {
        model.slots[i].v = v;
    }

    let mut fates = [(0u32, Fate::OtherBackend); MAX_VARIANTS];
    for (i, f) in fates.iter_mut().enumerate().take(model.n) {
        let v = model.slots[i].v;
        f.0 = v.id;
        if BACKENDS & backend_bit(v.backend) == 0 {
            continue;
        }
        match usize::try_from(v.blob_len).ok().and_then(|len| arena.alloc(len)) {
            Some(s) => {
                model.slots[i].span = Some(s);
                f.1 = Fate::Loaded;
            }
            None => f.1 = Fate::NoRoom,
        }
    }

    let want_end = model.slots[..model.n]
        .iter()
        .filter(|s| s.span.is_some())
        .map(|s| s.v.blob_off + s.v.blob_len)
        .max()
        .unwrap_or(0);
    let mut copied = [0u64; MAX_VARIANTS];
    let mut pos = total as u64;
    let mut chunk = [0u8; CHUNK];
    while pos < want_end {
        let want = (want_end - pos).min(CHUNK as u64) as usize;
        let n = read(&mut chunk[..want]);
        if n == 0 {
            break;
        }
        for (i, s) in model.slots[..model.n].iter().enumerate() {
            let Some(span) = s.span else { continue };
            let (lo, hi) = (s.v.blob_off, s.v.blob_off + s.v.blob_len);
            let (from, to) = (pos.max(lo), (pos + n as u64).min(hi));
            if from < to {
                let dst = &mut arena.bytes_mut(span)[(from - lo) as usize..(to - lo) as usize];
                dst.copy_from_slice(&chunk[(from - pos) as usize..(to - pos) as usize]);
                copied[i] += to - from;
            }
        }
        pos += n as u64;
    }

    for i in 0..model.n {
        let Some(span) = model.slots[i].span else { continue };
        let v = model.slots[i].v;
        let fate = if copied[i] != v.blob_len {
            Fate::Short
        } else if v.check_blob(arena.bytes(span), sha256).is_err() {
            Fate::BadDigest
        } else if !fits(arena.bytes(span), model.in_bytes, model.out_bytes) {
            Fate::BadModel
        } else {
            Fate::Loaded
        };
        if fate != Fate::Loaded {
            model.slots[i].span = None;
        }
        fates[i].1 = fate;
    }
    Ok(Report { model, fates })
}
