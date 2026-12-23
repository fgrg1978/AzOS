// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a parent lends of its child's Domain, and what the lent copy cannot do. abitest runs it in ring 3, `syscall-tests` over the
//! kernel's own handlers.
//!
//! The wait is an authority of its own: a copy with every other class is refused it, whether the child ended or not, and leaves
//! the note to the parent's handle. A spawn moves no Domain handle, so the copy is tried here and not in a sibling.

use azos_abi::cap::HandleWord;
use azos_abi::error::Status;
use azos_abi::invoke::{CLASS_PER_KIND, CLASS_WAIT};

/// A refusal is the negative status.
pub trait Env {
    /// A child that ends with `code`: its id and the parent's handle, which may be lent if `lend` asked for it.
    fn spawn(&mut self, code: i32, lend: bool) -> Result<(isize, HandleWord), isize>;
    /// A `READ` copy with the op classes of `classes`.
    fn masked(&mut self, held: HandleWord, classes: u16) -> Result<HandleWord, isize>;
    fn read_only(&mut self, held: HandleWord) -> Result<HandleWord, isize>;
    fn label(&mut self, held: HandleWord) -> Result<u64, isize>;
    fn own_label(&mut self) -> Result<u64, isize>;
    /// One try: the child's id and its note, or the refusal.
    fn wait(&mut self, held: HandleWord) -> (isize, i32);
    /// [`wait`](Self::wait) until the child ends. The handle stays open.
    fn reap(&mut self, held: HandleWord) -> (isize, i32);
    fn stop(&mut self, held: HandleWord) -> isize;
    fn close(&mut self, held: HandleWord);
    fn report(&mut self, name: &[u8], ok: bool, rc: isize);
}

const CODE: i32 = 23;

pub fn run(env: &mut impl Env) {
    let refused = -(Status::CapPerms as isize);
    let (id, held) = match env.spawn(CODE, true) {
        Ok(child) => child,
        Err(e) => return env.report(b"spawn: the parent holds its child's Domain", false, e),
    };
    env.report(b"spawn: the parent holds its child's Domain", id > 0 && held != 0, 0);
    let label = env.label(held).unwrap_or(0);
    match env.masked(held, ((1 << CLASS_PER_KIND) - 1) & !(1 << CLASS_WAIT)) {
        Ok(copy) => {
            let rc = env.wait(copy).0;
            env.report(b"wait through a copy without the wait class -> CapPerms", rc == refused, rc);
            env.close(copy);
        }
        Err(e) => env.report(b"derive a child's handle without the wait class", false, e),
    }
    match env.read_only(held) {
        Ok(watch) => {
            let same = env.label(watch) == Ok(label);
            env.report(b"a copy restricted to READ names the same Domain", same, 0);
            let rc = env.stop(watch);
            env.report(b"a stop through the restricted copy's word -> CapPerms", rc == refused, rc);
            env.close(watch);
        }
        Err(e) => env.report(b"restrict a child's handle to READ", false, e),
    }
    let (got, note) = env.reap(held);
    env.report(b"the parent's own handle still reaps the child", got == id, got);
    env.report(b"the child's note is whole", note == CODE, note as isize);
    // The label is told for as long as the handle is held.
    let after = env.label(held);
    let own = env.own_label();
    env.report(b"the child's label outlives it", label != 0 && after == Ok(label) && own != Ok(label), after.err().unwrap_or(0));
    env.close(held);
}
