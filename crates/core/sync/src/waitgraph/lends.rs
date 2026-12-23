// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Asynchronous lends of the wait graph: an edge with no blocked waiter, from a source to a server.
//! It counts in the server's effective attribute and in no cycle check. See the module header of `waitgraph`.

use super::*;

/// Kconfig `ASYNC_LEND_EDGES`: lends alive at once. A full table refuses the next one, and its publisher lends nothing.
pub const ASYNC_EDGES: usize = azos_limits::ASYNC_LEND_EDGES;
const _: () = assert!(ASYNC_EDGES <= u8::MAX as usize, "`lent_to` counts in a byte");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AsyncError {
    /// No such server, or it is exiting.
    NoServer,
    Full,
}

/// One lend: `src` is a word the publisher side owns (a port, a ring or a request), `until` the instant it ends by itself.
#[derive(Clone, Copy)]
pub(super) struct AsyncEdge {
    pub(super) src: usize,
    pub(super) server: u32,
    pub(super) attr: PiAttr,
    pub(super) until: u64,
}

impl AsyncEdge {
    pub(super) const FREE: AsyncEdge = AsyncEdge { src: 0, server: u32::MAX, attr: PiAttr::Idle, until: 0 };
}

/// Runtime canary `async-lend-unbounded`: the bound never ends a lend.
static CANARY_ASYNC_UNBOUNDED: AtomicBool = AtomicBool::new(false);

/// Arm (`false` disarms) the unbounded-lend canary.
pub fn canary_async_unbounded(on: bool) {
    CANARY_ASYNC_UNBOUNDED.store(on, Ordering::Relaxed);
}

impl<const N: usize> Graph<N> {
    /// `src` lends `server` an urgency until [`async_unlend`](Self::async_unlend) or `until`. A source has one server: lending to another moves it.
    /// A lend the source already holds on `server` keeps its bound and takes the more urgent of the two attributes.
    pub fn async_lend(&self, server: TaskId, src: usize, attr: PiAttr, until: u64) -> Result<(), AsyncError> {
        if server as usize >= N || src == 0 {
            return Err(AsyncError::NoServer);
        }
        let left = {
            let mut st = self.st.lock_irqsave();
            if self.exited[server as usize].load(Ordering::Acquire) {
                return Err(AsyncError::NoServer);
            }
            let (added, left) = st.lend_put(src, server, attr, until)?;
            if added {
                self.lends_live.fetch_add(1, Ordering::Relaxed);
            }
            left
        };
        self.attr_changed(server);
        if let Some(o) = left {
            self.attr_changed(o);
        }
        Ok(())
    }

    /// [`async_lend`](Self::async_lend) to the task a lookup found in slot `server`. `holds` says the slot is still its: asked after
    /// the lend, for a task that ended in between leaves the lend on the slot's next one until its bound.
    pub fn async_lend_to(&self, server: TaskId, src: usize, attr: PiAttr, until: u64, holds: impl Fn() -> bool) -> Result<(), AsyncError> {
        self.async_lend(server, src, attr, until)?;
        if !holds() && self.async_unlend(server, src) {
            return Err(AsyncError::NoServer);
        }
        Ok(())
    }

    /// The server is back on `src`. True if the source held a lend on it.
    pub fn async_unlend(&self, server: TaskId, src: usize) -> bool {
        if server as usize >= N {
            return false;
        }
        let gone = self.st.lock_irqsave().lend_take(|e| e.src == src && e.server == server);
        if gone.is_some() {
            self.lends_live.fetch_sub(1, Ordering::Relaxed);
            self.attr_changed(server);
        }
        gone.is_some()
    }

    /// Ends every lend whose bound has passed at `now`. The tick calls it, so the common case is one load.
    pub fn async_expire(&self, now: u64) -> usize {
        if self.lends_live.load(Ordering::Relaxed) == 0 || CANARY_ASYNC_UNBOUNDED.load(Ordering::Relaxed) {
            return 0;
        }
        let mut ended = 0;
        loop {
            let due = self.st.lock_irqsave().lend_take(|e| e.until <= now);
            let Some(server) = due else { return ended };
            self.lends_live.fetch_sub(1, Ordering::Relaxed);
            self.attr_changed(server);
            ended += 1;
        }
    }
}

impl<const N: usize> State<N> {
    /// The most urgent asynchronous lend `t` holds.
    pub(super) fn lent_top(&self, t: TaskId) -> Option<PiAttr> {
        if self.lent_to[t as usize] == 0 {
            return None;
        }
        self.lends.iter().filter(|e| e.server == t).map(|e| e.attr).reduce(PiAttr::max_urgent)
    }

    /// `(a new entry was used, the server `src` left)`.
    fn lend_put(&mut self, src: usize, server: TaskId, attr: PiAttr, until: u64) -> Result<(bool, Option<TaskId>), AsyncError> {
        if let Some(e) = self.lends.iter_mut().find(|e| e.src == src && e.server != NONE) {
            if e.server == server {
                e.attr = e.attr.max_urgent(attr);
                return Ok((false, None));
            }
            let from = e.server;
            *e = AsyncEdge { src, server, attr, until };
            self.lent_to[from as usize] -= 1;
            self.lent_to[server as usize] += 1;
            return Ok((false, Some(from)));
        }
        let free = self.lends.iter_mut().find(|e| e.server == NONE).ok_or(AsyncError::Full)?;
        *free = AsyncEdge { src, server, attr, until };
        self.lent_to[server as usize] += 1;
        Ok((true, None))
    }

    /// Frees the first lend `hit` selects and names its server.
    pub(super) fn lend_take(&mut self, hit: impl Fn(&AsyncEdge) -> bool) -> Option<TaskId> {
        let e = self.lends.iter_mut().find(|e| e.server != NONE && hit(&**e))?;
        let server = e.server;
        *e = AsyncEdge::FREE;
        self.lent_to[server as usize] -= 1;
        Some(server)
    }
}

pub fn async_lend_to(server: TaskId, src: usize, attr: PiAttr, until: u64, holds: impl Fn() -> bool) -> Result<(), AsyncError> {
    GRAPH.async_lend_to(server, src, attr, until, holds)
}

pub fn async_unlend(server: TaskId, src: usize) -> bool {
    GRAPH.async_unlend(server, src)
}

pub fn async_expire(now: u64) -> usize {
    GRAPH.async_expire(now)
}

