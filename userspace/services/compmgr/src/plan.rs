// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Plan the kernel publishes for this manager (`components/` and `scratch/`
//! of the view its row grants, `MemObj inspect.components`), read into tables.

use azos_inspect_lib::{str_in, u64_in, Error, NodeId, Reader, Str, Value};

use azos_abi::call_error::FsError;

use crate::scratch::{self, List, Scratch};
use crate::tree::{ARGS_MAX, MAX_COMPONENTS, MODULES_MAX};

/// One row of the plan, copied out of the tree.
#[derive(Clone, Copy)]
pub struct PlanRow {
    pub image: Str,
    pub restart: Str,
    pub serves: Str,
    pub needs: Str,
    pub dir: Str,
    pub path: Str,
    pub modules: Args,
    /// Row number in the topology. A wake event names the row by this.
    pub row: u32,
    pub lazy: bool,
    /// `install = deferred`: its image may arrive later.
    pub deferred: bool,
    /// The kernel can start it, and the module list fits.
    pub start: bool,
}

/// Arguments as the manager passes them: the `modules/<n>` strings of the
/// component, separated by spaces.
#[derive(Clone, Copy)]
pub struct Args {
    b: [u8; ARGS_MAX],
    n: usize,
}

impl Args {
    const EMPTY: Args = Args { b: [0; ARGS_MAX], n: 0 };

    pub fn as_bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

/// The plan as read: every listed row, and whether that read was whole.
pub struct Plan {
    pub rows: [Option<PlanRow>; MAX_COMPONENTS],
    pub n: usize,
    pub whole: bool,
}

impl Plan {
    pub const EMPTY: Plan = Plan { rows: [None; MAX_COMPONENTS], n: 0, whole: false };

    pub fn any_lazy(&self) -> bool {
        self.rows[..self.n].iter().flatten().any(|r| r.lazy)
    }
}

/// Read the plan and the scratch of every row this manager starts. `whole`
/// when every listed row was kept and every listed scratch was whole. `note`
/// hears of a row kept but not started, or a scratch not kept, and why.
pub fn read(r: &Reader<'_>, plan: &mut Plan, scratch: &mut List, note: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    (plan.n, plan.whole) = (0, false);
    *scratch = List::EMPTY;
    let rows_whole = read_components(r, plan, note)?;
    plan.whole = read_scratch(r, plan, scratch, note)? && rows_whole;
    Ok(())
}

/// Read `components/` into `plan`. Whether every listed row was kept.
fn read_components(r: &Reader<'_>, plan: &mut Plan, note: &mut dyn FnMut(&[u8], &[u8])) -> Result<bool, Error> {
    let Some(dir) = r.lookup("components")? else { return Ok(false) };
    let (mut listed, mut over, mut err) = (0u64, false, None);
    r.children(dir, &mut |info, v| {
        if !matches!(v, Value::Dir) || err.is_some() {
            return;
        }
        listed += 1;
        match read_row(r, info.id, note) {
            Ok(row) if plan.n < MAX_COMPONENTS => {
                plan.rows[plan.n] = Some(row);
                plan.n += 1;
            }
            Ok(_) => over = true,
            Err(e) => err = Some(e),
        }
    })?;
    if let Some(e) = err {
        return Err(e);
    }
    Ok(!over && u64_in(r, dir, "rows")? == Some(listed))
}

fn read_row(r: &Reader<'_>, id: NodeId, note: &mut dyn FnMut(&[u8], &[u8])) -> Result<PlanRow, Error> {
    let s = |p| str_in(r, id, p).map(|v| v.unwrap_or(Str::EMPTY));
    let image = s("image")?;
    let row = u64_in(r, id, "row")?.and_then(|v| u32::try_from(v).ok()).ok_or(Error::Corrupt)?;
    let mut start = u64_in(r, id, "start")? == Some(1);
    let modules = read_modules(r, id)?.unwrap_or_else(|| {
        if start {
            note(image.as_bytes(), b"module list longer than a server is handed: not started");
        }
        start = false;
        Args::EMPTY
    });
    let lazy = u64_in(r, id, "lazy")? == Some(1);
    let deferred = s("install")?.as_bytes() == b"deferred";
    Ok(PlanRow { image, restart: s("restart")?, serves: s("serves")?, needs: s("needs")?, dir: s("dir")?, path: s("path")?, modules, row, lazy, deferred, start })
}

/// Module list of the component at `row`, or `None` when it is longer than a
/// server is handed ([`MODULES_MAX`]). That row is not started.
/// Starting it with part of the list would be the wrong server.
fn read_modules(r: &Reader<'_>, row: NodeId) -> Result<Option<Args>, Error> {
    let mut a = Args::EMPTY;
    let Some(dir) = r.lookup_in(row, "modules")? else { return Ok(Some(a)) };
    let (mut count, mut fits) = (0usize, true);
    r.children(dir, &mut |_, v| {
        let (Value::Str(m) | Value::Bytes(m)) = v else { return };
        let m = m.as_bytes();
        let sep = usize::from(a.n != 0);
        count += 1;
        fits &= (1..=MODULES_MAX).contains(&count);
        let end = a.n + sep + m.len();
        match a.b.get_mut(a.n..end) {
            Some(at) if fits => {
                at[..sep].fill(b' ');
                at[sep..].copy_from_slice(m);
                a.n = end;
            }
            _ => fits = false,
        }
    })?;
    Ok(fits.then_some(a))
}

/// Each listed scratch: the first of every row of `plan` that the kernel
/// starts is kept, one that cannot be kept stays as a row to refuse. Returns
/// whether every entry was whole.
fn read_scratch(r: &Reader<'_>, plan: &Plan, scratch: &mut List, note: &mut dyn FnMut(&[u8], &[u8])) -> Result<bool, Error> {
    let Some(sd) = r.lookup("scratch")? else { return Ok(true) };
    let (mut listed, mut whole, mut err) = (0u64, true, None);
    let started = |image: &[u8]| plan.rows[..plan.n].iter().flatten().any(|p| p.start && p.image.as_bytes() == image);
    r.children(sd, &mut |info, v| {
        if !matches!(v, Value::Dir) || err.is_some() {
            return;
        }
        listed += 1;
        let (image, path) = match (str_in(r, info.id, "image"), str_in(r, info.id, "path")) {
            (Ok(i), Ok(p)) => (i.unwrap_or(Str::EMPTY), p),
            (Err(e), _) | (_, Err(e)) => {
                err = Some(e);
                return;
            }
        };
        let image = image.as_bytes();
        let kept = path.and_then(|p| Scratch::new(image, p.as_bytes()));
        whole &= kept.is_some();
        if kept.is_none() {
            note(image, b"scratch not kept: it is never emptied");
        }
        if let Some(s) = kept.or_else(|| Scratch::unusable(image)).filter(|_| started(image)) {
            scratch.keep(s);
        }
    })?;
    if let Some(e) = err {
        return Err(e);
    }
    Ok(whole && u64_in(r, sd, "rows")? == Some(listed))
}

/// Create the directory of every listed scratch, as the view lists them, and
/// keep none. `done` counts the entries already handled: a read that is
/// repeated skips them. `refused` hears of each that could not be made.
pub fn make_scratch(r: &Reader<'_>, done: &mut usize, refused: &mut dyn FnMut(&[u8], FsError)) -> Result<(), Error> {
    let Some(sd) = r.lookup("scratch")? else { return Ok(()) };
    let (mut at, mut err) = (0usize, None);
    r.children(sd, &mut |info, v| {
        if !matches!(v, Value::Dir) || err.is_some() {
            return;
        }
        at += 1;
        if at <= *done {
            return;
        }
        match (str_in(r, info.id, "image"), str_in(r, info.id, "path")) {
            (Ok(i), Ok(Some(p))) => {
                let image = i.unwrap_or(Str::EMPTY);
                if let Some(s) = Scratch::new(image.as_bytes(), p.as_bytes()) {
                    if let Err(e) = scratch::create(&s) {
                        refused(image.as_bytes(), e);
                    }
                }
            }
            (Err(e), _) | (_, Err(e)) => {
                err = Some(e);
                return;
            }
            _ => {}
        }
        *done = at;
    })?;
    err.map_or(Ok(()), Err)
}
