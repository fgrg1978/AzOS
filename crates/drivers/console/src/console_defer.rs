// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring 3 owns the UART with interrupts on. Kernel lines written then sit in
//! a bounded buffer, and the owner drains them.
//!
//! Every field is touched only under the caller's lock. In the kernel that
//! is the UART spinlock (`uart::acquire` / `try_acquire`, interrupts masked).
//! Host tests use a `Mutex`. The lock is what makes each step atomic.
//!
//! With nobody owning the console and nothing waiting, a kernel line goes
//! straight to the wire. Otherwise it is appended, so order holds. The
//! caller waits only for one of the owner's lock holds, a copy of at most
//! [`DRAIN_CHUNK`] bytes, never for wire time. The owner never holds the
//! lock with interrupts on, so an interrupt on that hart cannot deadlock
//! against it.
//!
//! [`owner_write`] takes the console under the lock, drops it, and writes
//! with interrupts on, then drains what arrived. Each chunk is copied under
//! the lock and written with the lock released. The console comes back in
//! the same hold that sees the buffer empty. A kernel byte cannot land after
//! the check and sit behind a released console.
//!
//! A kernel printer faster than the wire would pin the owner inside `write`.
//! Each drain stops after [`DRAIN_BUDGET`] bytes and releases with a residual.
//! The next kernel line, or the next owner, drains that residual first.
//! Nothing is lost or reordered.
//!
//! [`kernel_print`] does not flush a residual inside its own lock hold. That
//! would be up to one buffer of wire time with interrupts masked, about 30 ms
//! under QEMU and about 0.7 s at 115200 baud. In task context ([`may_own`]:
//! interrupts on at entry, no spinlock held) it takes the same ownership
//! ring 3 takes, drains with interrupts on, writes its own line, and releases
//! in the hold that sees the buffer empty. An interrupt handler, a caller
//! with interrupts already masked, or a caller under a spinlock may not own.
//! It puts at most one [`DRAIN_CHUNK`] on the wire and defers its own line
//! behind the rest. The masked window of a kernel line is one chunk, or its
//! own direct line, never the residual. A quiet system's leftover is drained
//! from the idle loop ([`idle_drain`]).
//!
//! In the kernel the wire is a TX ring the UART interrupt drains. A writer
//! holding the lock may not wait for room. [`Wire::put`] takes what fits and
//! defers the rest; later bytes defer behind that. A line starts on the ring
//! only when [`LINE_RESERVE`] bytes are free. Otherwise the whole line waits,
//! so its head cannot hit the wire while a full buffer drops its tail. A
//! line longer than that can still be cut when both are full. That prints
//! `[CONSOLE] dropped`.
//!
//! The kernel buffer is [`crate::uart::DEFER_BYTES`] long. An append that
//! does not fit cuts the partial line at the tail back to the last newline
//! and drops through the next newline. The wire never carries half a kernel
//! line. The count goes out as one [`drop_marker`] the next time the buffer
//! empties. An interrupt handler never waits on the owner's wire time.
//! Dropping is its only failure mode.
//!
//! No ISA types and no kernel dependencies. `tests/host/drivers-tests`
//! includes this file with `#[path]` and runs the protocol on threads.

/// Largest number of bytes one drain step copies out under the lock. The
/// interrupt-masked window of a step is this memcpy, not wire time.
pub const DRAIN_CHUNK: usize = 128;

/// Bytes one [`owner_drain`] puts on the wire before it stops. This, not the
/// buffer size, bounds how long a ring-3 `write` spends on other contexts'
/// lines: about 30 ms under QEMU, about 0.7 s at 115200 baud. Same charge as
/// Linux `console_unlock()`.
pub const DRAIN_BUDGET: usize = 8192;

/// Room [`drop_marker`] needs.
pub const DROP_MARKER_MAX: usize = 112;

/// Where output goes in a step that holds the lock. In the kernel that is
/// the UART spinlock, interrupts masked, so nothing here waits.
///
/// [`put`](Wire::put) takes the longest prefix of `b` that fits and returns
/// that length. The caller defers the rest ([`ConsoleDefer::kernel_write`],
/// [`ConsoleDefer::help`]), so order holds. [`fits`](Wire::fits) is whether
/// `put` would take all of `b`. The drop report goes out whole or waits.
/// [`room`](Wire::room) is how many wire bytes `put` would take.
///
/// Any `FnMut(&[u8])` is a `Wire` that always takes everything.
pub trait Wire {
    fn put(&mut self, b: &[u8]) -> usize;
    fn fits(&self, b: &[u8]) -> bool;
    fn room(&self) -> usize;
}

/// A writer's way out, with the lock held and with it released. `Q` is what
/// the lock guards besides the deferred state ([`DeferLock::Queue`]): the
/// kernel's TX ring. Only a hold can lend it, so a step without the lock has
/// no way to reach the queue.
pub trait Outlet<Q> {
    /// Run `f` once, on the wire that puts into `q`.
    fn held(&mut self, q: &mut Q, f: &mut dyn FnMut(&mut dyn Wire));
    /// All of `b`, from an owner with the lock released. It may wait for room.
    fn put_all(&mut self, b: &[u8]);
}

/// A kernel line starts on the wire only when the wire has this much room.
/// Otherwise [`ConsoleDefer::kernel_line`] defers the whole line. A full
/// buffer must not put the head on the wire and drop the tail. Holds for
/// every line up to this long.
pub const LINE_RESERVE: usize = 256;

impl<F: FnMut(&[u8]) + ?Sized> Wire for F {
    #[inline]
    fn fits(&self, _b: &[u8]) -> bool {
        true
    }
    #[inline]
    fn room(&self) -> usize {
        usize::MAX
    }
    #[inline]
    fn put(&mut self, b: &[u8]) -> usize {
        self(b);
        b.len()
    }
}

impl<F: FnMut(&[u8])> Outlet<()> for F {
    fn held(&mut self, _: &mut (), f: &mut dyn FnMut(&mut dyn Wire)) {
        f(self)
    }
    fn put_all(&mut self, b: &[u8]) {
        self(b)
    }
}

/// The deferred-output state. Only ever touched under the caller's lock.
pub struct ConsoleDefer<const N: usize> {
    buf: [u8; N],
    /// Index of the oldest deferred byte.
    head: usize,
    len: usize,
    owned: bool,
    /// The rest of the current line is being dropped.
    dropping: bool,
    /// Not yet reported on the wire.
    dropped_bytes: u32,
    dropped_lines: u32,
    high_water: usize,
    total_dropped_lines: u32,
    total_deferred: u64,
}

/// What the owner should put on the wire next.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// This many deferred bytes were copied out. Put them on the wire.
    Bytes(usize),
    /// The buffer is empty. This much was dropped since the last report.
    /// Put [`drop_marker`] on the wire.
    Dropped { bytes: u32, lines: u32 },
    /// Nothing deferred, and nothing to report.
    Empty,
}

impl<const N: usize> ConsoleDefer<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            head: 0,
            len: 0,
            owned: false,
            dropping: false,
            dropped_bytes: 0,
            dropped_lines: 0,
            high_water: 0,
            total_dropped_lines: 0,
            total_deferred: 0,
        }
    }

    pub fn is_owned(&self) -> bool { self.owned }
    pub fn len(&self) -> usize { self.len }
    /// Bytes an append can still take before it drops.
    pub fn free(&self) -> usize { N - self.len }
    pub fn high_water(&self) -> usize { self.high_water }
    pub fn total_dropped_lines(&self) -> u32 { self.total_dropped_lines }
    pub fn total_deferred(&self) -> u64 { self.total_deferred }

    /// Something is waiting for the wire: bytes, or a drop report.
    pub fn has_residual(&self) -> bool { self.len > 0 || self.dropped_bytes > 0 }

    /// Unowned, and something is still deferred. Nobody is draining it. The
    /// kernel publishes this to a flag the idle loop reads without the lock
    /// ([`idle_drain`]).
    pub fn stranded(&self) -> bool { !self.owned && self.has_residual() }

    #[inline]
    fn at(&self, i: usize) -> u8 { self.buf[(self.head + i) % N] }

    /// Kernel output. The caller holds its lock across the whole line.
    /// `direct` runs only while nobody owns the console and nothing is
    /// deferred, so that hold excludes every other writer. Otherwise the
    /// bytes are appended, behind the owner's line or behind a residual.
    /// [`kernel_print`] drains a residual. This hold does not.
    pub fn kernel_write<F: Wire + ?Sized>(&mut self, bytes: &[u8], direct: &mut F) {
        if self.owned || self.has_residual() {
            self.append(bytes);
            return;
        }
        // A line whose tail was already being dropped stays dropped. The wire
        // gets whole kernel lines or none.
        let rest = self.skip_dropped_tail(bytes);
        // Nothing was deferred, so this is at most the report of the tail
        // just skipped. One short line, ahead of the rest. If the wire has
        // no room, the report stays owed and `rest` waits behind it. The
        // next drain puts both out.
        if self.dropped_bytes > 0 {
            let mut m = [0u8; DROP_MARKER_MAX];
            let k = drop_marker(self.dropped_bytes, self.dropped_lines, &mut m);
            if direct.fits(&m[..k]) {
                self.dropped_bytes = 0;
                self.dropped_lines = 0;
                direct.put(&m[..k]);
            }
        }
        if !rest.is_empty() {
            self.put_or_defer(rest, direct);
        }
    }

    /// With nothing waiting, put what the wire takes and defer the rest.
    /// The caller holds the lock. The wire may be a full TX ring, so this
    /// does not wait. A residual already queued goes out first.
    fn put_or_defer<F: Wire + ?Sized>(&mut self, bytes: &[u8], direct: &mut F) {
        let n = if self.has_residual() { 0 } else { direct.put(bytes) };
        if n < bytes.len() {
            self.append(&bytes[n..]);
        }
    }

    /// Unowned, with a residual: put at most one [`DRAIN_CHUNK`] on the wire
    /// inside the caller's lock hold, or the drop report once the bytes are
    /// gone. One share of the flush per line, for a writer that may not own
    /// the console ([`kernel_print`]). A wire that takes only part of the
    /// chunk leaves the rest deferred, in place.
    pub fn help<F: Wire + ?Sized>(&mut self, direct: &mut F) {
        if self.owned {
            return;
        }
        if self.len > 0 {
            let start = self.head;
            let n = self.len.min(N - start).min(DRAIN_CHUNK);
            let took = direct.put(&self.buf[start..start + n]);
            self.consume(took.min(n));
        } else if self.dropped_bytes > 0 {
            let mut m = [0u8; DROP_MARKER_MAX];
            let k = drop_marker(self.dropped_bytes, self.dropped_lines, &mut m);
            if direct.fits(&m[..k]) {
                self.dropped_bytes = 0;
                self.dropped_lines = 0;
                direct.put(&m[..k]);
            }
        }
    }

    /// One kernel line inside the caller's lock hold: [`help`](Self::help)
    /// once, then every piece `emit` produces through
    /// [`kernel_write`](Self::kernel_write).
    pub fn kernel_line<F: Wire + ?Sized, E: FnMut(&mut dyn FnMut(&[u8])) + ?Sized>(
        &mut self,
        direct: &mut F,
        emit: &mut E,
    ) {
        self.help(direct);
        if !self.owned && !self.has_residual() && direct.room() < LINE_RESERVE {
            // Too little room to start the line. All of it waits, same as when
            // the console is owned (`LINE_RESERVE`).
            emit(&mut |b: &[u8]| self.append(b));
        } else {
            emit(&mut |b: &[u8]| self.kernel_write(b, direct));
        }
    }

    /// Take ownership to drain a residual ([`kernel_print`]). Only when
    /// nobody owns the console and something is still deferred. True when
    /// this call took it.
    pub fn take_residual(&mut self) -> bool {
        if self.owned || !self.has_residual() {
            return false;
        }
        self.owned = true;
        true
    }

    /// Everything deferred, then the drop report. Halt, panic, and reboot call
    /// this. The masked window does not matter there. The caller holds the
    /// lock, so `direct` writes synchronously and does not take it.
    pub fn flush_residual(&mut self, direct: &mut dyn FnMut(&[u8])) {
        while self.len > 0 {
            let start = self.head;
            let n = self.len.min(N - start);
            direct(&self.buf[start..start + n]);
            self.consume(n);
        }
        if self.dropped_bytes > 0 {
            let mut m = [0u8; DROP_MARKER_MAX];
            let k = drop_marker(self.dropped_bytes, self.dropped_lines, &mut m);
            self.dropped_bytes = 0;
            self.dropped_lines = 0;
            direct(&m[..k]);
        }
    }

    /// Take ownership. Ring-3 writers are serialized by their own lock before
    /// they get here, and a kernel writer owns the console only while holding
    /// that same lock ([`kernel_print`]), so it is not already owned.
    /// True when a residual should be drained first.
    pub fn take(&mut self) -> bool {
        // A kernel writer that owns the console already holds this line lock.
        debug_assert!(!self.owned, "console taken twice");
        self.owned = true;
        self.has_residual()
    }

    /// Next chunk for the owner to put on the wire. At most `out.len()` bytes.
    pub fn owner_step(&mut self, out: &mut [u8]) -> Step {
        if self.len > 0 {
            let mut n = 0;
            while n < out.len() && n < self.len {
                out[n] = self.at(n);
                n += 1;
            }
            self.consume(n);
            return Step::Bytes(n);
        }
        if self.dropped_bytes > 0 {
            let s = Step::Dropped { bytes: self.dropped_bytes, lines: self.dropped_lines };
            self.dropped_bytes = 0;
            self.dropped_lines = 0;
            return s;
        }
        Step::Empty
    }

    /// Give the console back. Do it in the same lock hold as the
    /// [`owner_step`](Self::owner_step) that returned [`Step::Empty`]. After
    /// a spent budget the residual stays, and the next kernel write flushes
    /// it first.
    pub fn release(&mut self) {
        self.owned = false;
    }

    fn consume(&mut self, n: usize) {
        self.head = (self.head + n) % N;
        self.len -= n;
        if self.len == 0 {
            self.head = 0;
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        self.total_deferred = self.total_deferred.wrapping_add(bytes.len() as u64);
        for &b in bytes {
            if !self.dropping && self.len == N {
                // Full. Cut the partial line at the tail back to the last newline
                // and drop through the end of the line being written.
                self.truncate_partial_line();
                self.dropping = true;
            }
            if self.dropping {
                self.count_dropped(b);
                continue;
            }
            let tail = (self.head + self.len) % N;
            self.buf[tail] = b;
            self.len += 1;
            if self.len > self.high_water {
                self.high_water = self.len;
            }
        }
    }

    fn truncate_partial_line(&mut self) {
        let mut k = self.len;
        while k > 0 && self.at(k - 1) != b'\n' {
            k -= 1;
        }
        self.dropped_bytes = self.dropped_bytes.saturating_add((self.len - k) as u32);
        self.len = k;
        if self.len == 0 {
            self.head = 0;
        }
    }

    fn count_dropped(&mut self, b: u8) {
        self.dropped_bytes = self.dropped_bytes.saturating_add(1);
        if b == b'\n' {
            self.dropping = false;
            self.dropped_lines = self.dropped_lines.saturating_add(1);
            self.total_dropped_lines = self.total_dropped_lines.saturating_add(1);
        }
    }

    fn skip_dropped_tail<'a>(&mut self, bytes: &'a [u8]) -> &'a [u8] {
        let mut i = 0;
        while self.dropping && i < bytes.len() {
            self.count_dropped(bytes[i]);
            i += 1;
        }
        &bytes[i..]
    }
}

/// `[CONSOLE] dropped B kernel bytes (L lines) while ring 3 held the console\n`
/// into `out`. Length written. Gate rows match this text as a failure, so
/// the wording stays fixed.
pub fn drop_marker(bytes: u32, lines: u32, out: &mut [u8; DROP_MARKER_MAX]) -> usize {
    let mut n = 0;
    let mut put = |s: &[u8], n: &mut usize| {
        for &b in s {
            if *n < DROP_MARKER_MAX {
                out[*n] = b;
                *n += 1;
            }
        }
    };
    let mut digits = [0u8; 10];
    put(b"[CONSOLE] dropped ", &mut n);
    put(fmt_u32(bytes, &mut digits), &mut n);
    put(b" kernel bytes (", &mut n);
    put(fmt_u32(lines, &mut digits), &mut n);
    put(b" lines) while ring 3 held the console\n", &mut n);
    n
}

fn fmt_u32(mut v: u32, buf: &mut [u8; 10]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &buf[i..]
}

/// Lock around a [`ConsoleDefer`]. The UART spinlock in the kernel, a
/// `Mutex` in the host tests.
pub trait DeferLock<const N: usize> {
    /// The queue in front of the wire, under the same lock. `()`: none.
    type Queue;
    fn with<R>(&self, f: impl FnOnce(&mut ConsoleDefer<N>, &mut Self::Queue) -> R) -> R;
}

/// Drain what the kernel deferred, up to [`DRAIN_BUDGET`] bytes and then
/// through the kernel line in progress. Each chunk is copied under the lock
/// and written (`kernel_wire`) with the lock released. With `release`, give
/// the console back in the hold that saw the buffer empty, or leave the
/// residual when the budget runs out. True when the budget ran out: a kernel
/// printer outran the wire.
pub fn owner_drain<const N: usize, L: DeferLock<N>, K: FnMut(&[u8])>(
    lock: &L,
    kernel_wire: &mut K,
    release: bool,
) -> bool {
    drain(lock, kernel_wire, release, &mut 0)
}

/// [`owner_drain`] with a budget shared across calls. `drained` is what this
/// owner has already drained.
fn drain<const N: usize, L: DeferLock<N>, K: FnMut(&[u8])>(
    lock: &L,
    kernel_wire: &mut K,
    release: bool,
    drained: &mut usize,
) -> bool {
    let mut chunk = [0u8; DRAIN_CHUNK];
    // The budget may end a drain only between kernel lines. Stopping inside
    // one would let the owner's next ring-3 line splice into it.
    let mut mid_line = false;
    loop {
        let spent = *drained >= DRAIN_BUDGET && !mid_line;
        let step = lock.with(|st, _| {
            let step = if spent { Step::Empty } else { st.owner_step(&mut chunk) };
            if step == Step::Empty && release {
                st.release();
            }
            step
        });
        match step {
            Step::Bytes(n) => {
                kernel_wire(&chunk[..n]);
                *drained += n;
                mid_line = chunk[n - 1] != b'\n';
            }
            Step::Dropped { bytes, lines } => {
                let mut m = [0u8; DROP_MARKER_MAX];
                let k = drop_marker(bytes, lines, &mut m);
                kernel_wire(&m[..k]);
            }
            Step::Empty => return spent,
        }
    }
}

/// A ring-3 write. Take the console, put `bytes` on the wire line by line
/// through `ring3_wire` with no lock held, drain kernel lines after each of
/// those lines, and give the console back. True when the final release hit
/// the drain budget and left a residual.
pub fn owner_write<const N: usize, L: DeferLock<N>, R: FnMut(&[u8]), K: FnMut(&[u8])>(
    lock: &L,
    bytes: &[u8],
    ring3_wire: &mut R,
    kernel_wire: &mut K,
) -> bool {
    if bytes.is_empty() {
        return false;
    }
    // Older kernel output goes out first.
    if lock.with(|st, _| st.take()) {
        owner_drain(lock, kernel_wire, false);
    }
    let mut start = 0;
    while start < bytes.len() {
        let end = match bytes[start..].iter().position(|&b| b == b'\n') {
            Some(i) => start + i + 1,
            None => bytes.len(),
        };
        ring3_wire(&bytes[start..end]);
        start = end;
        if start < bytes.len() {
            owner_drain(lock, kernel_wire, false);
        }
    }
    owner_drain(lock, kernel_wire, true)
}

/// `bytes` on `wire`, in one piece, by a caller that holds the line lock: what the kernel deferred before goes first, what
/// it defers meanwhile after. They pass no buffer of this module and no other output: `wire` is all they are given to.
/// `f` instead of plain bytes, so a caller may hold the console while it does something else.
pub fn owner_alone<const N: usize, L: DeferLock<N>, K: FnMut(&[u8]), R>(lock: &L, wire: &mut K, f: impl FnOnce(&mut K) -> R) -> R {
    if lock.with(|st, _| st.take()) {
        owner_drain(lock, wire, false);
    }
    let r = f(wire);
    owner_drain(lock, wire, true);
    r
}

/// [`ConsoleDefer::kernel_line`] on the wire `wire` makes of this hold's queue.
fn line_held<const N: usize, Q, K, E>(st: &mut ConsoleDefer<N>, queue: &mut Q, wire: &mut K, emit: &mut E)
where
    K: Outlet<Q> + ?Sized,
    E: FnMut(&mut dyn FnMut(&[u8])) + ?Sized,
{
    wire.held(queue, &mut |w: &mut dyn Wire| st.kernel_line(w, emit));
}

/// One kernel line: `kprint!`, `kprintln!`, `puts_locked`, a shell write.
/// `emit` produces the bytes, in as many pieces as it likes, exactly once.
/// `wire` puts them on the UART.
///
/// Usual path: one lock hold. Nobody owns the console and nothing is
/// deferred, so the line goes to the wire. Or the console is owned and the
/// line is appended.
///
/// A residual from a budget-limited release is not flushed inside that hold.
/// `may_own` (interrupts were on at entry, no spinlock held) and `try_line`
/// (the lock every ring-3 owner holds across its write, tried, never waited
/// for) decide who drains it. When both say yes, this writer becomes the
/// owner, drains with the lock released between [`DRAIN_CHUNK`]s, writes its
/// own line unlocked, drains what arrived, and releases in the hold that
/// sees the buffer empty. One [`DRAIN_BUDGET`] covers the call. If it runs
/// out first, this line is appended behind the residual and the console is
/// released with it. Otherwise (an interrupt handler, interrupts already
/// masked, a spinlock held, or the line lock busy) the writer calls
/// [`ConsoleDefer::help`] for one chunk and defers the line.
///
/// Near a full buffer, a caller that may own, was given `wait_line`, and
/// holds no sleeping lock ([`may_wait`]) will not append into less than
/// [`LINE_RESERVE`] free while someone else owns the console or holds the
/// line lock. It waits and writes as that lock's holder, after everything
/// deferred. A line up to [`LINE_RESERVE`] is queued or waited for, never
/// dropped. Callers that may not sleep drop, and [`drop_marker`] counts that.
///
/// `try_line` runs without `lock` held. In the kernel it takes its own
/// spinlock, and nothing may nest inside the UART lock.
pub fn kernel_print<const N: usize, L, G, T, W, K, E>(
    lock: &L,
    may_own: bool,
    try_line: T,
    wait_line: Option<W>,
    wire: &mut K,
    emit: &mut E,
) where
    L: DeferLock<N>,
    T: FnOnce() -> Option<G>,
    W: FnOnce() -> Option<G>,
    K: Outlet<L::Queue> + ?Sized,
    E: FnMut(&mut dyn FnMut(&[u8])) + ?Sized,
{
    // `wait_line` (the line lock, waited for) is only for a writer that may
    // own. It runs on the slow path, a nearly full buffer, and answers `None`
    // when the writer may not sleep ([`may_wait`]: it holds a sleeping lock).
    // That writer never drops its own line. With less than [`LINE_RESERVE`]
    // free while someone else owns the console, it waits for the owner's
    // release instead of appending into an overflow. Interrupt handlers,
    // spinlock holders, RT callers, and the idle drain keep the append path.
    let may_wait = may_own && wait_line.is_some();
    enum Next { Done, Take, Wait }
    let next = lock.with(|st, queue| {
        if may_own && !st.is_owned() && st.has_residual() {
            return Next::Take;
        }
        if may_wait && st.is_owned() && st.free() < LINE_RESERVE {
            return Next::Wait;
        }
        line_held(st, queue, wire, emit);
        Next::Done
    });
    let line = match next {
        Next::Done => return,
        Next::Take => match try_line() {
            Some(line) => line,
            None => {
                // The line lock is busy. Append behind its holder when the line
                // fits. A writer that may sleep waits instead.
                let done = lock.with(|st, queue| {
                    if may_wait && st.free() < LINE_RESERVE {
                        return false;
                    }
                    line_held(st, queue, wire, emit);
                    true
                });
                if done {
                    return;
                }
                match wait_line.and_then(|w| w()) {
                    Some(line) => line,
                    None => {
                        lock.with(|st, queue| line_held(st, queue, wire, emit));
                        return;
                    }
                }
            }
        },
        Next::Wait => match wait_line.and_then(|w| w()) {
            Some(line) => line,
            None => {
                // The writer holds a sleeping lock and will not wait. Append, and
                // count a drop if the buffer is full.
                lock.with(|st, queue| line_held(st, queue, wire, emit));
                return;
            }
        },
    };
    // Re-check under the lock. A helper may have emptied the residual.
    // Nobody else can own the console: ring-3 owners hold `line`.
    let took = lock.with(|st, queue| {
        if st.take_residual() {
            return true;
        }
        line_held(st, queue, wire, emit);
        false
    });
    if took {
        let mut drained = 0usize;
        loop {
            if !drain(lock, &mut |b: &[u8]| wire.put_all(b), false, &mut drained) {
                emit(&mut |b: &[u8]| wire.put_all(b));
                drain(lock, &mut |b: &[u8]| wire.put_all(b), true, &mut drained);
                break;
            }
            // Budget spent, bytes still deferred. This line goes behind them
            // and the next writer carries on. If it would not fit and this
            // writer may wait, drain another budget instead of dropping it.
            let appended = lock.with(|st, _| {
                if may_wait && st.free() < LINE_RESERVE {
                    return false;
                }
                emit(&mut |b: &[u8]| st.kernel_write(b, &mut |_: &[u8]| {}));
                st.release();
                true
            });
            if appended {
                break;
            }
            drained = 0;
        }
    }
    drop(line);
}

/// Can a writer that passes [`may_own`] also block on the line lock, instead
/// of dropping its line into a full buffer? Only when it holds no sleeping
/// lock (`holds_mutex`). The console owner may need one to finish, and a
/// ring-3 owner's own kernel line, printed while it holds the line lock,
/// would wait on itself. The idle task never waits.
pub fn may_wait(may_own: bool, holds_mutex: bool) -> bool {
    may_own && !holds_mutex
}

/// Can a kernel writer become the console's owner and drain with interrupts
/// on? Only in task context (`irqs_on` at entry) and holding no spinlock
/// (`preempt_depth` 0, because every `azos_sync::SpinLock` guard holds a
/// preemption guard). A writer under a spinlock would otherwise keep that
/// lock across a drain that can be preempted. It helps with one chunk and
/// defers instead.
///
/// A real-time caller (`rt`, priority in the RT band) never owns. Owning
/// means putting other contexts' lines on the wire in the caller's time, an
/// unbounded wait on the RT path. It appends, like an interrupt handler,
/// through a [`BandWire`].
pub fn may_own(irqs_on: bool, preempt_depth: u32, rt: bool) -> bool {
    !rt && irqs_on && preempt_depth == 0
}

/// A real-time caller's way out. Append only.
///
/// In a hold the wire takes a prefix only while it is a queue
/// (`queued` is the TX ring its interrupt drains, in the kernel). That is a
/// copy and no wait. On a synchronous wire, no TX interrupt yet or an ISA
/// without one, it takes nothing. The whole line sits in the defer buffer
/// until a non-RT context carries it: the next kernel line from task
/// context, the TX interrupt, or [`idle_drain`].
///
/// [`put_all`](Outlet::put_all) is the call that waits for the wire. An RT
/// caller never reaches it. [`kernel_print`] with `may_own` false does not
/// call it. It runs `on_wait` first, and the kernel's dev check (Kconfig
/// `RT_CONSOLE_WIRE_CHECK`) panics there.
pub struct BandWire<'a, K: ?Sized> {
    pub inner: &'a mut K,
    pub queued: bool,
    pub on_wait: fn(),
}

impl<Q, K: Outlet<Q> + ?Sized> Outlet<Q> for BandWire<'_, K> {
    fn held(&mut self, q: &mut Q, f: &mut dyn FnMut(&mut dyn Wire)) {
        let queued = self.queued;
        self.inner.held(q, &mut |wire: &mut dyn Wire| f(&mut IfQueued { wire, queued }));
    }
    fn put_all(&mut self, b: &[u8]) {
        (self.on_wait)();
        self.inner.put_all(b);
    }
}

/// The wire of a [`BandWire`]'s hold: nothing goes on it unless it is a queue.
struct IfQueued<'a> {
    wire: &'a mut dyn Wire,
    queued: bool,
}

impl Wire for IfQueued<'_> {
    fn put(&mut self, b: &[u8]) -> usize {
        if self.queued { self.wire.put(b) } else { 0 }
    }
    fn fits(&self, b: &[u8]) -> bool {
        self.queued && self.wire.fits(b)
    }
    fn room(&self) -> usize {
        if self.queued { self.wire.room() } else { 0 }
    }
}

/// Idle-loop drain of a stranded residual, one a budget-limited release left
/// with nobody to carry it. `stranded` is the caller's lock-free read of
/// [`ConsoleDefer::stranded`]. The common case is that one load. Otherwise
/// this is an empty kernel line from task context. [`kernel_print`] takes
/// the console and drains, or helps with one chunk if the line lock is busy.
pub fn idle_drain<const N: usize, L, G, T, K>(lock: &L, stranded: bool, try_line: T, wire: &mut K)
where
    L: DeferLock<N>,
    T: FnOnce() -> Option<G>,
    K: Outlet<L::Queue> + ?Sized,
{
    if !stranded {
        return;
    }
    kernel_print(lock, true, try_line, None::<fn() -> Option<G>>, wire, &mut |_: &mut dyn FnMut(&[u8])| {});
}
