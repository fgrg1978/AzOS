// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Plan the kernel publishes for this manager (`components/` and `scratch/`
//! of the view its row grants, `MemObj inspect.components`), read into tables.

use azos_inspect_lib::{str_in, u64_in, Error, NodeId, Reader, Str, Value};

use crate::scratch::{List, Scratch};
use crate::tree::{ARGS_MAX, MAX_COMPONENTS, MODULES_MAX};

/// One row of the plan, copied out of the tree.
#[derive(Clone, Copy)]
pub struct PlanRow {
    pub image: Str,
    pub restart: Str,
    pub serves: Str,
    pub needs: Str,
    pub dir: Str,
    pub modules: Args,
    /// Row number in the topology. A wake event names the row by this.
    pub row: u32,
    pub lazy: bool,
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

/// Read the plan and every row's private scratch. `whole` when every listed
/// row and scratch was kept. `note` hears of a row kept but not started, or
/// a scratch not kept, and why.
pub fn read(r: &Reader<'_>, plan: &mut Plan, scratch: &mut List, note: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    (plan.n, plan.whole) = (0, false);
    scratch.rows.fill(None);
    let scratch_whole = read_scratch(r, scratch, note)?;
    let Some(dir) = r.lookup("components")? else { return Ok(()) };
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
    plan.whole = scratch_whole && !over && u64_in(r, dir, "rows")? == Some(listed);
    Ok(())
}

fn read_row(r: &Reader<'_>, id: NodeId, note: &mut dyn FnMut(&[u8], &[u8])) -> Result<PlanRow, Error> {
    let s = |p| str_in(r, id, p).map(|v| v.unwrap_or(Str::EMPTY));
    let image = s("image")?;
    let row = u64_in(r, id, "row")?.and_then(|v| u32::try_from(v).ok()).ok_or(Error::Corrupt)?;
    let mut start = u64_in(r, id, "start")? == Some(1);
    let modules = read_modules(r, id)?.unwrap_or_else(|| {
        if start {
            note(image.as_bytes(), b"module list longer than LX_MODULES_PER_SERVER: not started");
        }
        start = false;
        Args::EMPTY
    });
    let lazy = u64_in(r, id, "lazy")? == Some(1);
    Ok(PlanRow { image, restart: s("restart")?, serves: s("serves")?, needs: s("needs")?, dir: s("dir")?, modules, row, lazy, start })
}

/// Module list of the component at `row`, or `None` when it is longer than a
/// server is handed (Kconfig `LX_MODULES_PER_SERVER`). That row is not started.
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
        fits &= count <= MODULES_MAX && a.n + sep + m.len() <= ARGS_MAX;
        if fits {
            if sep == 1 {
                a.b[a.n] = b' ';
            }
            a.b[a.n + sep..a.n + sep + m.len()].copy_from_slice(m);
            a.n += sep + m.len();
        }
    })?;
    Ok(fits.then_some(a))
}

/// Keep every listed scratch. Returns whether all of them fit.
fn read_scratch(r: &Reader<'_>, scratch: &mut List, note: &mut dyn FnMut(&[u8], &[u8])) -> Result<bool, Error> {
    let Some(sd) = r.lookup("scratch")? else { return Ok(true) };
    let (mut k, mut listed, mut kept_all, mut err) = (0usize, 0u64, true, None);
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
        match path.and_then(|p| Scratch::new(image.as_bytes(), p.as_bytes())).filter(|_| k < scratch.rows.len()) {
            Some(s) => {
                scratch.rows[k] = Some(s);
                k += 1;
            }
            None => {
                kept_all = false;
                note(image.as_bytes(), b"scratch not kept: it is never emptied");
            }
        }
    })?;
    if let Some(e) = err {
        return Err(e);
    }
    Ok(kept_all && u64_in(r, sd, "rows")? == Some(listed))
}
