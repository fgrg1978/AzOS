// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Plan the kernel publishes for this manager (`components/` and `scratch/`
//! of the view its row grants, `MemObj inspect.components`), read into tables.

use azos_inspect_lib::{str_in, u64_in, Error, NodeId, Reader, RowStart, Str, Value};

use azos_abi::call_error::FsError;

use crate::scratch::{self, List, Scratch};
use crate::tree::MAX_COMPONENTS;

/// One row of the plan, copied out of the tree.
#[derive(Clone, Copy)]
pub struct PlanRow {
    pub image: Str,
    pub restart: Str,
    pub serves: Str,
    pub needs: Str,
    pub dir: Str,
    pub path: Str,
    /// Row number in the topology. A wake event names the row by this.
    pub row: u32,
    pub lazy: bool,
    /// `install = deferred`: its image may arrive later.
    pub deferred: bool,
    /// The kernel can start it.
    pub start: bool,
    /// It has nothing to do on this boot.
    pub unneeded: bool,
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
/// hears of a scratch not kept, and why.
pub fn read(r: &Reader<'_>, plan: &mut Plan, scratch: &mut List, note: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    (plan.n, plan.whole) = (0, false);
    *scratch = List::EMPTY;
    let rows_whole = read_components(r, plan)?;
    plan.whole = read_scratch(r, plan, scratch, note)? && rows_whole;
    Ok(())
}

/// Read `components/` into `plan`. Whether every listed row was kept.
fn read_components(r: &Reader<'_>, plan: &mut Plan) -> Result<bool, Error> {
    let Some(dir) = r.lookup("components")? else { return Ok(false) };
    let (mut listed, mut over, mut err) = (0u64, false, None);
    r.children(dir, &mut |info, v| {
        if !matches!(v, Value::Dir) || err.is_some() {
            return;
        }
        listed += 1;
        match read_row(r, info.id) {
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

fn read_row(r: &Reader<'_>, id: NodeId) -> Result<PlanRow, Error> {
    let s = |p| str_in(r, id, p).map(|v| v.unwrap_or(Str::EMPTY));
    let image = s("image")?;
    let row = u64_in(r, id, "row")?.and_then(|v| u32::try_from(v).ok()).ok_or(Error::Corrupt)?;
    let start = RowStart::from_word(u64_in(r, id, "start")?);
    let (start, unneeded) = (start == RowStart::Yes, start == RowStart::Unneeded);
    let lazy = u64_in(r, id, "lazy")? == Some(1);
    let deferred = s("install")?.as_bytes() == b"deferred";
    Ok(PlanRow { image, restart: s("restart")?, serves: s("serves")?, needs: s("needs")?, dir: s("dir")?, path: s("path")?, row, lazy, deferred, start, unneeded })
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
