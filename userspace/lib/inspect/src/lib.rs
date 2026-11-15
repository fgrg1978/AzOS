// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The introspection tree, read from ring 3.
//!
//! [`Inspector`] holds the public region and, for a task that was handed the
//! admin one against an admin warrant, the admin region too, and answers
//! paths over both as one namespace. It only loads from the regions, so they
//! may be read-only mappings of the kernel's MemObjs, and a read costs no
//! system call. How a task obtains the MemObjs (the handle, the warrant) is
//! the kernel's grant, not this library's: it takes memory already mapped.
//!
//! A tree can be rebuilt while a task reads it: the library refreshes its
//! view and repeats the read ([`RETRIES`] times) before it reports
//! [`Error::Restructured`] or [`Error::Contended`].
#![no_std]

use core::fmt::{self, Write};

pub use azos_inspect::{Class, Error, Hist, Kind, Name, NodeId, NodeInfo, Region, Str, Value, FORMAT_VERSION};
pub use azos_inspect::Reader;

/// How many times a read that met a rebuild or a writer is repeated.
pub const RETRIES: usize = 8;

/// Which region a node came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Public,
    Admin,
}

/// The tree a task may read.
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
    /// Open the regions. `public` must be of class public and `admin` of class
    /// admin: handing one as the other is [`Error::WrongClass`].
    pub fn new(public: Region<'a>, admin: Option<Region<'a>>) -> Result<Inspector<'a>, Error> {
        let public = Reader::open(public, Class::Public)?;
        let admin = admin.map(|r| Reader::open(r, Class::Admin)).transpose()?;
        Ok(Inspector { public, admin })
    }

    /// Open the regions at `(address, bytes)` of mappings the caller made.
    ///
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

    /// Run `f` on the reader of `src`, refreshing it and running `f` again
    /// while the tree moves under it ([`RETRIES`] times). `f` may run more
    /// than once, so it starts what it collects afresh each time.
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

    /// The `u64` at `path`; `None` when there is no such node or it holds
    /// another kind.
    pub fn read_u64(&mut self, path: &str) -> Result<Option<u64>, Error> {
        Ok(match self.read(path)? {
            Some((_, Value::U64(v))) => Some(v),
            _ => None,
        })
    }

    /// The bus handle and interrupt line of the first device in the public
    /// region's `devices/` whose `identity` is `identity` (`virtio:4`,
    /// `dt:arm,pl031`): how a ring-3 driver finds the device its row grants.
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

    /// Visit every node of the public region, then every node of the admin
    /// one. A region rebuilt meanwhile is walked again from its root, so the
    /// callback can see the nodes of the old tree first.
    pub fn walk(&mut self, f: &mut dyn FnMut(Source, &NodeInfo, &Value)) -> Result<(), Error> {
        for src in [Source::Public, Source::Admin] {
            if let Some(r) = self.reader(src) {
                retry(r, |r| r.walk(&mut |i, v| f(src, i, v)))?;
            }
        }
        Ok(())
    }

    /// Write the tree as text, one node a line, indented by depth: `name/`
    /// for a directory, `name = value` otherwise. Admin nodes follow the
    /// public ones under a `# admin` line.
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

/// The `u64` at `path` below `dir`; `None` when there is none, or it is of
/// another kind.
pub fn u64_in(r: &Reader<'_>, dir: NodeId, path: &str) -> Result<Option<u64>, Error> {
    Ok(match r.lookup_in(dir, path)? {
        Some(id) => match r.read(id)? {
            Value::U64(v) => Some(v),
            _ => None,
        },
        None => None,
    })
}

/// The string (or bytes) at `path` below `dir`, as [`u64_in`].
pub fn str_in(r: &Reader<'_>, dir: NodeId, path: &str) -> Result<Option<Str>, Error> {
    Ok(match r.lookup_in(dir, path)? {
        Some(id) => match r.read(id)? {
            Value::Str(s) | Value::Bytes(s) => Some(s),
            _ => None,
        },
        None => None,
    })
}

/// Run `f` on `r`, refreshing it and repeating while the tree moves.
fn retry<'a, T>(r: &mut Reader<'a>, mut f: impl FnMut(&Reader<'a>) -> Result<T, Error>) -> Result<T, Error> {
    let mut last = Error::Contended;
    for _ in 0..RETRIES {
        match f(r) {
            Err(e @ (Error::Restructured | Error::Contended)) => {
                last = e;
                // A rebuild in progress makes the refresh itself contended:
                // the next pass tries again.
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
