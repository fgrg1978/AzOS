// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Included by `abitest` with `#[path]`. Clock-bounded waits, the admin task list, and reaping by the spawn's Domain handle. An adopted orphan has no handle, so that path reaps any child.

use azos_inspect_lib::{str_in, u64_in, Inspector, Source, Value};
use azos_libsys as sys;

#[path = "notes.rs"]
mod notes;
use notes::Notes;

/// A poll bounded by the guest's clock.
///
/// `vdso_uptime_ms()` reads 0 when no vDSO page is published, and the wait falls back to a pass ceiling. A gap longer than `STALL_MS` is time the loop was not running, so the deadline moves by that much.
pub struct Deadline {
    end_ms: u64,
    last_ms: u64,
    passes: u32,
}

impl Deadline {
    const NO_CLOCK_PASSES: u32 = 200_000;
    /// A gap between two passes longer than this is a stall, not a pass.
    const STALL_MS: u64 = 1_000;

    pub fn in_ms(ms: u64) -> Self {
        let now = sys::vdso_uptime_ms();
        Deadline { end_ms: if now == 0 { 0 } else { now + ms }, last_ms: now, passes: 0 }
    }

    pub fn expired(&mut self) -> bool {
        self.passes += 1;
        if self.end_ms == 0 {
            return self.passes > Self::NO_CLOCK_PASSES;
        }
        let now = sys::vdso_uptime_ms();
        let gap = now.saturating_sub(self.last_ms);
        if gap > Self::STALL_MS {
            self.end_ms += gap;
        }
        self.last_ms = now;
        now >= self.end_ms
    }
}

static TREE: TreeCell = TreeCell(core::cell::UnsafeCell::new(None));

struct TreeCell(core::cell::UnsafeCell<Option<Option<Inspector<'static>>>>);
// SAFETY: these programs read the tree from their main thread only.
unsafe impl Sync for TreeCell {}

/// Public region and admin region, mapped on the first call. A region maps once per task.
pub fn tree() -> Option<&'static mut Inspector<'static>> {
    // SAFETY: the main thread's alone (see `TreeCell`).
    let t = unsafe { &mut *TREE.0.get() };
    if t.is_none() {
        let public = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).ok();
        let admin = sys::inspect_map(azos_abi::cap::SHM_INSPECT_ADMIN).ok();
        *t = Some(public.and_then(|p| Inspector::from_words(p, admin).ok()).filter(|v| v.has_admin()));
    }
    t.as_mut().and_then(|v| v.as_mut())
}

/// How many `(tid, parent, state)` rows, or `None` if the tree cannot be read. The kernel rewrites a row when that task changes, so the list is current.
pub fn task_rows(rows: &mut [(u32, u32, u8); 64]) -> Option<usize> {
    let t = tree()?;
    t.with(Source::Admin, |r| {
        let mut count = 0;
        let Some(dir) = r.lookup("sched/tasks")? else { return Ok(0) };
        r.children(dir, &mut |info, v| {
            if !matches!(v, Value::Dir) {
                return;
            }
            // A free row shows TID 0.
            let tid = u64_in(r, info.id, "tid").ok().flatten().unwrap_or(0) as u32;
            if tid == 0 {
                return;
            }
            let parent = u64_in(r, info.id, "parent").ok().flatten().unwrap_or(0) as u32;
            let state = str_in(r, info.id, "state").ok().flatten().and_then(|s| s.as_bytes().first().copied()).unwrap_or(b'?');
            if count < rows.len() {
                rows[count] = (tid, parent, state);
            }
            count += 1;
        })?;
        Ok(count)
    })
    .ok()
}

/// Gone means no list row, or a brief `Z`. The slot is reaped at once. An uncollected exit is a NOTICE, not a task slot.
pub fn task_exited(tid: u32) -> bool {
    let mut rows = [(0u32, 0u32, 0u8); 64];
    let Some(n) = task_rows(&mut rows) else { return false }; // unreadable, so not an exit
    rows[..n.min(rows.len())].iter().find(|r| r.0 == tid).is_none_or(|r| r.2 == b'Z')
}

/// Parent the task list shows for `tid`, or 0 when it has no row.
pub fn parent_of(tid: u32) -> u32 {
    let mut rows = [(0u32, 0u32, 0u8); 64];
    let n = task_rows(&mut rows).unwrap_or(0).min(rows.len());
    rows[..n].iter().find(|r| r.0 == tid).map(|r| r.1).unwrap_or(0)
}

/// Poll until exactly one live child is listed. An adoption may still be in flight. `(count, last tid)`.
pub fn children_of(parent: u32) -> (usize, u32) {
    let mut rows = [(0u32, 0u32, 0u8); 64];
    let mut deadline = Deadline::in_ms(5_000);
    let mut last = (0, 0);
    while !deadline.expired() {
        let n = task_rows(&mut rows).unwrap_or(0).min(rows.len());
        last = (0, 0);
        for r in &rows[..n] {
            if r.1 == parent && r.0 != parent {
                last = (last.0 + 1, r.0);
            }
        }
        if last.0 == 1 {
            break;
        }
        sys::sleep(5);
    }
    last
}

pub fn child_count(parent: u32) -> usize {
    let mut rows = [(0u32, 0u32, 0u8); 64];
    let n = task_rows(&mut rows).unwrap_or(0).min(rows.len());
    rows[..n].iter().filter(|r| r.1 == parent && r.0 != parent).count()
}

/// Spawn the sentinel the orphan waits for. Tid, or the spawn's negative errno.
pub fn release_orphan(orphan: u32) -> isize {
    let mut dec_buf = [0u8; 20];
    spawn_child(&[b"orphan-sentinel", dec(orphan as u64, &mut dec_buf)])
}

/// Reap `pid` within 20 s of clock. `(reaped, exit status)`.
pub fn reap_by_tid(pid: isize) -> (isize, i32) {
    reap_within(pid, 20_000)
}

pub fn reap_within(pid: isize, timeout_ms: u64) -> (isize, i32) {
    let mut st: i32 = -12345;
    let mut got = -1isize;
    let mut deadline = Deadline::in_ms(timeout_ms);
    while !deadline.expired() {
        got = wait_child(pid as u32, &mut st);
        if got > 0 {
            break;
        }
        sys::sleep(1);
    }
    (got, st)
}

/// Unreaped `(tid, Domain handle)` pairs, and notes from a wait-any that reaped some other child.
static KIDS: sys::Lock<([(u32, azos_abi::cap::HandleWord); 32], Notes)> = sys::Lock::new(([(0, 0); 32], Notes::new()));

pub fn handle_of(tid: u32) -> azos_abi::cap::HandleWord {
    KIDS.lock().0.iter().find(|k| k.0 == tid && tid != 0).map_or(0, |k| k.1)
}

pub fn forget(tid: u32) {
    if let Some(k) = KIDS.lock().0.iter_mut().find(|k| k.0 == tid && tid != 0) {
        let _ = sys::caps::close(k.1);
        *k = (0, 0);
    }
}

/// One try, no sleep. Child id, with its note in `note`, or a negative status.
pub fn wait_handle(h: azos_abi::cap::HandleWord, note: &mut i32) -> isize {
    let (r, rep) = sys::invoke_values::<{ sys::invoke_abi::DOMAIN_WAIT }>(h, [0; 4]);
    if r > 0 {
        *note = rep[0] as u32 as i32;
    }
    r
}

/// One look by the kernel for any ended child: its id and note, or a negative status.
fn reap_first() -> Result<(u32, i32), isize> {
    let (r, rep) = sys::invoke_values::<{ sys::invoke_abi::DOMAIN_WAIT }>(sys::invoke_abi::DOMAIN_SELF.to_word(), [0; 4]);
    if r > 0 { Ok((r as u32, rep[0] as u32 as i32)) } else { Err(r) }
}

/// Does not block. A note saved for another child comes out first. `TimedOut` when nothing has exited.
pub fn wait_any(note: &mut i32) -> isize {
    if let Some((tid, n)) = KIDS.lock().1.take_first() {
        *note = n;
        return tid as isize;
    }
    match reap_first() {
        Ok((tid, n)) => {
            *note = n;
            forget(tid);
            tid as isize
        }
        Err(e) => e,
    }
}

/// Wait on the spawn's handle. With none, reap any child and keep the other notes. `TimedOut` while it is still running.
pub fn wait_child(tid: u32, note: &mut i32) -> isize {
    let h = handle_of(tid);
    if h != 0 {
        let r = wait_handle(h, note);
        if r > 0 || r == -(sys::Status::NotChild as isize) {
            forget(tid);
        }
        return r;
    }
    let mut reaped = 0;
    let r = KIDS.lock().1.wait_for(tid, || reap_first().inspect(|&(child, _)| reaped = child));
    forget(reaped);
    match r {
        Ok(n) => {
            *note = n;
            tid as isize
        }
        Err(e) => e,
    }
}

/// `receipt` mode. Two refusals land in the vDSO page as receipts 1 then 2. The other codes are no page, pledge refused, no receipt, or some other number.
pub const RECEIPT_OK: i32 = 0x60;
pub const RECEIPT_NO_PAGE: i32 = 0x61;
pub const RECEIPT_NO_PLEDGE: i32 = 0x62;
pub const RECEIPT_NONE: i32 = 0x63;
pub const RECEIPT_WRONG: i32 = 0x64;

#[path = "linux_fork_notes.rs"]
mod linux_fork_notes;
pub use linux_fork_notes::*;

/// One throwaway sample. Each descendant compares it with its own first draw.
pub fn stream_print() -> Option<u64> {
    let mut draw = [0; 8];
    sys::rand::fill_any(&mut draw).ok()?;
    Some(u64::from_le_bytes(draw))
}

pub const STREAMS_DISTINCT: i32 = 0x72;

pub const CHILD_IMAGE: &[u8] = b"/fat/ABICHILD.ELF\0";

/// Child tid, or the kernel's negative code. The Domain handle is kept for [`wait_child`].
pub fn spawn_child(args: &[&[u8]]) -> isize {
    spawn_with(args, &[], sys::SPAWN_F_DOMAIN_CAP)
}

/// [`spawn_child`], whose handle may be copied. The launch row of the caller has to say `transfer`.
pub fn spawn_child_to_lend(args: &[&[u8]]) -> isize {
    spawn_with(args, &[], sys::SPAWN_F_DOMAIN_CAP | sys::SPAWN_F_DOMAIN_LEND)
}

/// [`spawn_child`], with one thing lent to it.
pub fn spawn_child_lent(args: &[&[u8]], lent: azos_abi::ushell::Move) -> isize {
    spawn_with(args, &[lent], sys::SPAWN_F_DOMAIN_CAP)
}

/// Where `from-offset` starts in the file lent to it.
pub const LENT_FROM: u64 = 8;

/// The file `file-back` opens and moves to its parent, and the first word of its call.
pub const FILE_BACK_PATH: &[u8] = b"/fat/CONFIG.INI\0";
pub const FILE_BACK_MAGIC: u64 = 0x00F1_1EBA;

/// No Domain handle: only a wait for any child can reap it. Held handles would fill the task table first.
pub fn spawn_child_unheld(args: &[&[u8]]) -> isize {
    spawn_with(args, &[], 0)
}

fn spawn_with(args: &[&[u8]], moves: &[azos_abi::ushell::Move], flags: u32) -> isize {
    let mut argv = [0u8; 256];
    let mut len = 0usize;
    let mut put = |s: &[u8]| -> bool {
        if len + s.len() + 1 > argv.len() { return false; }
        argv[len..len + s.len()].copy_from_slice(s);
        argv[len + s.len()] = 0;
        len += s.len() + 1;
        true
    };
    if !put(b"abichild") { return sys::E_INVAL; }
    for a in args {
        if !put(a) { return sys::E_INVAL; }
    }
    let mut storage = [0u8; azos_abi::ushell::SPAWN_REQ_SIZE + core::mem::size_of::<azos_abi::ushell::Move>() + 256];
    let Some(req) = sys::spawn::encode(&mut storage, flags, moves, &argv[..len], &[]) else { return sys::E_INVAL };
    let launch = match sys::domain::launch_for(CHILD_IMAGE) {
        Ok(launch) => launch,
        Err(e) => return e.word(),
    };
    if flags & sys::SPAWN_F_DOMAIN_CAP == 0 {
        return sys::domain::spawn_unheld(launch, CHILD_IMAGE, Some(req)).map_or_else(|e| e.word(), |t| t.raw() as isize);
    }
    match sys::domain::spawn(launch, CHILD_IMAGE, Some(req)) {
        Ok(child) => {
            // With no room to keep it, the handle closes here.
            if let Some(k) = KIDS.lock().0.iter_mut().find(|k| k.0 == 0) {
                *k = (child.id, child.task.map_or(0, sys::Cap::into_raw));
            }
            child.id as isize
        }
        Err(e) => e.word(),
    }
}

pub fn dec(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    }
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[i..]
}

pub fn parse_dec(s: &[u8]) -> Option<u64> {
    if s.is_empty() { return None; }
    let mut v: u64 = 0;
    for &c in s {
        if !c.is_ascii_digit() { return None; }
        v = v.checked_mul(10)?.checked_add((c - b'0') as u64)?;
    }
    Some(v)
}

/// `stack` mode: the child came back from as deep as it was told to go.
pub const STACK_HELD: i32 = 0x6B;

/// `vzero` mode: every vector register and `vl`, `vtype`, `vcsr` read zero; some did not; the hart has no V.
pub const VZERO_OK: i32 = 0x68;
pub const VZERO_DIRTY: i32 = 0x69;
pub const VZERO_NO_V: i32 = 0x6A;

#[path = "riscv64_vregs.rs"]
pub mod vregs;
