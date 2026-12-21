// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No snapshot syscall: `APPLY.TBL` in, `SNAPDEL.REQ` out, deleted next boot while the kernel alone holds the volume.
//! Never the trial. A full table (`SNAP_MAX`) stops applies. No native staging volume means nothing to prune.

use azos_packages::{Read, VolErr};
use azos_pkg::apply::{self, SnapState, Table, DELETE_REQUESTS_MAX as REQUESTS_MAX, SNAP_MAX, TABLE_MAX};

use super::stage::{Files, Paths};

/// Restore points kept (Kconfig `PKG_SNAPSHOTS_KEPT`).
pub const KEPT: usize = azos_limits::PKG_SNAPSHOTS_KEPT as usize;
/// Table plus `SNAPDEL.REQ`, shared by [`prune`] and [`list`].
pub const BUF: usize = TABLE_MAX + REQUESTS_MAX;
const REQUEST_LEN: usize = apply::request(0).len();

const TABLE_PATH: &[u8] = b"/fat/PKG/APPLY.TBL";
const REQUESTS_PATH: &[u8] = b"/fat/PKG/SNAPDEL.REQ";

/// The restore points, as the kernel last wrote them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Points {
    /// Snapshots kept as restore points.
    pub kept: usize,
    /// A trial is on probation.
    pub trial: bool,
}

/// Table length, or `None` when there is no volume or nothing applied yet.
fn read_table<F: Files + Clone>(paths: &mut Paths<F>, buf: &mut [u8]) -> Result<Option<usize>, VolErr> {
    if !paths.on_volume() {
        return Ok(None);
    }
    match paths.read_file(TABLE_PATH, &mut buf[..TABLE_MAX]) {
        Ok(Read { n, more: false }) => Ok(Some(n)),
        Ok(_) => Err(VolErr::TooLarge),
        Err(VolErr::Missing) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The restore points of the volume.
pub fn list<F: Files + Clone>(paths: &mut Paths<F>, buf: &mut [u8; BUF]) -> Result<Points, VolErr> {
    let Some(n) = read_table(paths, buf)? else { return Ok(Points::default()) };
    // The kernel reconstructs the restore points from the volume if the table cannot be parsed.
    let Ok(t) = Table::parse(&buf[..n]) else { return Ok(Points::default()) };
    Ok(Points {
        kept: t.snaps().filter(|s| s.state == SnapState::Kept).count(),
        trial: t.trial().is_some(),
    })
}

/// Append ids of the oldest beyond `kept`, skipping ids already requested and the trial. Returns how many were added.
pub fn prune<F: Files + Clone>(paths: &mut Paths<F>, kept: usize, buf: &mut [u8; BUF]) -> Result<usize, VolErr> {
    let Some(n) = read_table(paths, buf)? else { return Ok(0) };
    let (tbl, asked) = buf.split_at_mut(TABLE_MAX);
    let a = match paths.read_file(REQUESTS_PATH, &mut asked[..REQUESTS_MAX]) {
        Ok(r) if r.more => return Err(VolErr::TooLarge),
        Ok(r) if r.n % REQUEST_LEN != 0 => return Err(VolErr::Io),
        Ok(r) => r.n,
        Err(VolErr::Missing) => 0,
        Err(e) => return Err(e),
    };
    let Ok(t) = Table::parse(&tbl[..n]) else { return Ok(0) };
    let mut out = [0u8; REQUEST_LEN * SNAP_MAX];
    let mut count = 0;
    for id in apply::excess(&t, kept, &asked[..a]).take(SNAP_MAX) {
        out[count * REQUEST_LEN..(count + 1) * REQUEST_LEN].copy_from_slice(&apply::request(id));
        count += 1;
    }
    if count != 0 {
        let appended = &out[..count * REQUEST_LEN];
        if a + appended.len() > REQUESTS_MAX {
            return Err(VolErr::TooLarge);
        }
        // One append, so the requests commit together.
        paths.append(REQUESTS_PATH, appended)?;
    }
    Ok(count)
}
