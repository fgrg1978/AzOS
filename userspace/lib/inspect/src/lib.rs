// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 reader: public and admin as one namespace. Mappings may be read-only, and a read does no system call.
//! A read makes up to [`RETRIES`] attempts per region across rebuilds or writer contention.
#![no_std]

use core::fmt::{self, Write};

pub use azos_inspect::{Class, Error, Hist, Kind, Name, NodeId, NodeInfo, Region, Str, Value, FORMAT_VERSION};
pub use azos_inspect::Reader;

/// Maximum number of attempts on one region, including the first.
pub const RETRIES: usize = 8;

/// Which region a node came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Public,
    Admin,
}

/// The public tree, and the admin tree when it was granted.
pub struct Inspector<'a> {
    public: Reader<'a>,
    admin: Option<Reader<'a>>,
}

/// A failed [`Inspector::render`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderError {
    Tree(Error),
    Write,
}

impl<'a> Inspector<'a> {
    /// `public` is class public and `admin` is class admin, or [`Error::WrongClass`].
    pub fn new(public: Region<'a>, admin: Option<Region<'a>>) -> Result<Inspector<'a>, Error> {
        let public = Reader::open(public, Class::Public)?;
        let admin = admin.map(|r| Reader::open(r, Class::Admin)).transpose()?;
        Ok(Inspector { public, admin })
    }

    /// Mappings the caller already made, as `(address, bytes)`.
    /// # Safety
    /// As [`Region::from_raw`], for both.
    pub unsafe fn from_mapped(public: (*const u8, usize), admin: Option<(*const u8, usize)>) -> Result<Inspector<'a>, Error> {
        // SAFETY: the caller's contract.
        let public = unsafe { Region::from_raw(public.0, public.1)? };
        let admin = match admin {
            // SAFETY: as above.
            Some((p, n)) => Some(unsafe { Region::from_raw(p, n)? }),
            None => None,
        };
        Inspector::new(public, admin)
    }

    /// Whether the admin region is open.
    pub fn has_admin(&self) -> bool {
        self.admin.is_some()
    }

    /// The reader of one region, if open.
    pub fn reader(&mut self, src: Source) -> Option<&mut Reader<'a>> {
        match src {
            Source::Public => Some(&mut self.public),
            Source::Admin => self.admin.as_mut(),
        }
    }

    /// Run `f` on `src` up to [`RETRIES`] times. Each attempt must collect its result from scratch.
    pub fn with<T>(&mut self, src: Source, f: impl FnMut(&Reader<'a>) -> Result<T, Error>) -> Result<T, Error> {
        match self.reader(src) {
            Some(r) => retry(r, f),
            None => Err(Error::BadRegion),
        }
    }

    /// The value at `path`, from the public region, else from the admin one.
    pub fn read(&mut self, path: &str) -> Result<Option<(Source, Value)>, Error> {
        for src in [Source::Public, Source::Admin] {
            let Some(r) = self.reader(src) else { continue };
            if let Some(v) = retry(r, |r| match r.lookup(path)? {
                Some(id) => r.read(id).map(Some),
                None => Ok(None),
            })? {
                return Ok(Some((src, v)));
            }
        }
        Ok(None)
    }

    /// The `u64` at `path`, or `None` when the node is missing or another kind.
    pub fn read_u64(&mut self, path: &str) -> Result<Option<u64>, Error> {
        Ok(match self.read(path)? {
            Some((_, Value::U64(v))) => Some(v),
            _ => None,
        })
    }

    /// Handle and irq of the first public `devices/` node with this identity (`virtio:4`, `dt:arm,pl031`).
    pub fn device(&mut self, identity: &[u8]) -> Option<(u32, u32)> {
        self.with(Source::Public, |r| {
            let mut found = None;
            let Some(dir) = r.lookup("devices")? else { return Ok(None) };
            r.children(dir, &mut |info, _| {
                if found.is_some() {
                    return;
                }
                let Ok(Some(id)) = str_in(r, info.id, "identity") else { return };
                if id.as_bytes() != identity {
                    return;
                }
                let (Ok(handle), Ok(Some(line))) = (info.name.as_str().parse::<u32>(), u64_in(r, info.id, "irq")) else { return };
                found = Some((handle, line as u32));
            })?;
            Ok(found)
        })
        .ok()
        .flatten()
    }

    /// Public nodes, then admin. A rebuild restarts at the root, so the callback can see the old tree first.
    pub fn walk(&mut self, f: &mut dyn FnMut(Source, &NodeInfo, &Value)) -> Result<(), Error> {
        for src in [Source::Public, Source::Admin] {
            if let Some(r) = self.reader(src) {
                retry(r, |r| r.walk(&mut |i, v| f(src, i, v)))?;
            }
        }
        Ok(())
    }

    /// One node a line, indented: `name/` or `name = value`. Admin nodes follow under a `# admin` line.
    pub fn render(&mut self, out: &mut dyn Write) -> Result<(), RenderError> {
        let mut failed = false;
        let mut last = None;
        let r = self.walk(&mut |src, info, v| {
            if failed {
                return;
            }
            if last != Some(src) {
                last = Some(src);
                if src == Source::Admin {
                    failed = writeln!(out, "# admin").is_err();
                }
            }
            if info.depth > 0 {
                failed = failed || line(out, info, v).is_err();
            }
        });
        r.map_err(RenderError::Tree)?;
        if failed { Err(RenderError::Write) } else { Ok(()) }
    }
}

/// The `u64` at `path` under `dir`, or `None` when it is missing or another kind.
pub fn u64_in(r: &Reader<'_>, dir: NodeId, path: &str) -> Result<Option<u64>, Error> {
    Ok(match r.lookup_in(dir, path)? {
        Some(id) => match r.read(id)? {
            Value::U64(v) => Some(v),
            _ => None,
        },
        None => None,
    })
}

/// String or bytes at `path` under `dir`.
pub fn str_in(r: &Reader<'_>, dir: NodeId, path: &str) -> Result<Option<Str>, Error> {
    Ok(match r.lookup_in(dir, path)? {
        Some(id) => match r.read(id)? {
            Value::Str(s) | Value::Bytes(s) => Some(s),
            _ => None,
        },
        None => None,
    })
}

/// Refresh and repeat `f` while the tree moves.
fn retry<'a, T>(r: &mut Reader<'a>, mut f: impl FnMut(&Reader<'a>) -> Result<T, Error>) -> Result<T, Error> {
    let mut last = Error::Contended;
    for _ in 0..RETRIES {
        match f(r) {
            Err(e @ (Error::Restructured | Error::Contended)) => {
                last = e;
                // A rebuild can contend the refresh itself; the next pass tries again.
                if let Err(e) = r.refresh() {
                    last = e;
                }
            }
            other => return other,
        }
    }
    Err(last)
}

fn line(out: &mut dyn Write, info: &NodeInfo, v: &Value) -> fmt::Result {
    for _ in 1..info.depth {
        out.write_str("  ")?;
    }
    let name = info.name.as_str();
    match v {
        Value::Dir => writeln!(out, "{name}/"),
        Value::U64(x) => writeln!(out, "{name} = {x}"),
        Value::I64(x) => writeln!(out, "{name} = {x}"),
        Value::Str(s) => writeln!(out, "{name} = \"{}\"", s.as_str()),
        Value::Bytes(b) => {
            write!(out, "{name} = 0x")?;
            for x in b.as_bytes() {
                write!(out, "{x:02x}")?;
            }
            writeln!(out)
        }
        Value::Hist(h) => {
            write!(out, "{name} = [")?;
            for (i, b) in h.buckets().iter().enumerate() {
                if i > 0 {
                    out.write_str(", ")?;
                }
                write!(out, "{b}")?;
            }
            writeln!(out, "]")
        }
    }
}
