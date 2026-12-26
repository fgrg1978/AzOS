// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 reader: public and admin as one namespace. Mappings may be read-only, and a read does no system call.
//! A read makes up to [`RETRIES`] attempts per region across rebuilds or writer contention.
#![no_std]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};
use core::sync::atomic::AtomicU64;

pub use azos_inspect::{Class, Error, Hist, Kind, Name, NodeId, NodeInfo, Region, Str, Value, FORMAT_VERSION};
pub use azos_inspect::components::RowStart;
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

    /// [`Inspector::new`] over the words of mappings the caller already made (libsys `inspect_map`).
    pub fn from_words(public: &'a [AtomicU64], admin: Option<&'a [AtomicU64]>) -> Result<Inspector<'a>, Error> {
        Inspector::new(Region::from_atomics(public), admin.map(Region::from_atomics))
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

    /// The first USB device that waits for an administrator (`usb/hcN/devN` of the view `inspect.usb`), but none that `past` names. One on a port in
    /// `ports` ([`WaitingUsb::port`]) comes after all the others: a device can take a new claim as often as it likes, not a new
    /// port. `Err`: the tree could not be read, so nobody knows whether one waits.
    pub fn waiting_usb(&mut self, past: &[u64], ports: &[(u32, u64)]) -> Result<Option<WaitingUsb>, Error> {
        self.with(Source::Public, |r| {
            let Some(usb) = r.lookup("usb")? else { return Ok(None) };
            let (mut first, mut later, mut read) = (None, None, Ok(()));
            r.children(usb, &mut |hc, _| {
                let Some(controller) = hc.name.as_str().strip_prefix("hc").and_then(|n| n.parse().ok()) else { return };
                let listed = r.children(hc.id, &mut |dev, _| {
                    if first.is_some() || read.is_err() {
                        return;
                    }
                    match WaitingUsb::at(r, dev.id, controller, past) {
                        Ok(Some(d)) if ports.contains(&d.port()) => later = later.or(Some(d)),
                        Ok(d) => first = d,
                        Err(e) => read = Err(e),
                    }
                });
                if let Err(e) = listed {
                    read = Err(e);
                }
            })?;
            read.map(|()| first.or(later))
        })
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

/// A USB device no signed row names, which waits for an administrator.
#[derive(Clone, Copy)]
pub struct WaitingUsb {
    /// What an answer names it by: this device in this plug, and no other.
    pub claim: u64,
    pub controller: u32,
    pub root_port: u64,
    pub vendor: u64,
    pub product: u64,
    /// What it can do, in the kernel's words.
    pub functions: Str,
    /// The device's own words.
    pub maker: Str,
    pub name: Str,
}

impl WaitingUsb {
    /// `standing` of a device nobody has answered for (`azos_usb::usbcore::approval::Standing`).
    pub const STANDING: u64 = 1;

    /// The controller and its root port. The devices behind a hub share one.
    pub fn port(&self) -> (u32, u64) {
        (self.controller, self.root_port)
    }

    /// What it can do, for a person to read.
    pub fn can_do(&self) -> &str {
        if self.functions.as_bytes().is_empty() { "not known" } else { self.functions.as_str() }
    }

    /// Its maker and name to show in double quotes: printable ASCII, and nothing that could end the quotes.
    pub fn own_words(&self) -> impl Iterator<Item = char> + '_ {
        let words = [self.maker.as_bytes(), b" ", self.name.as_bytes()];
        words.into_iter().flatten().map(|&b| if (b == b' ' || b.is_ascii_graphic()) && b != b'"' { b as char } else { '?' })
    }

    /// The claim is read first and the kernel writes it last, so the rest is this device's or that of a later one, and then
    /// an answer finds it gone.
    fn at(r: &Reader<'_>, dev: NodeId, controller: u32, past: &[u64]) -> Result<Option<Self>, Error> {
        let claim = u64_in(r, dev, "claim")?.unwrap_or(0);
        if claim == 0 || past.contains(&claim) || u64_in(r, dev, "standing")? != Some(Self::STANDING) {
            return Ok(None);
        }
        let number = |path: &str| u64_in(r, dev, path).map(|v| v.unwrap_or(0));
        let text = |path: &str| str_in(r, dev, path).map(|v| v.unwrap_or(Str::EMPTY));
        Ok(Some(Self {
            claim,
            controller,
            root_port: number("root_port")?,
            vendor: number("vendor")?,
            product: number("product")?,
            functions: text("functions")?,
            maker: text("maker")?,
            name: text("name")?,
        }))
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
