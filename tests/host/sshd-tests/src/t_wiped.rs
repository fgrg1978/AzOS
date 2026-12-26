// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Nothing the client typed is in the memory the server gives back, whoever made the copy: the allocator of these tests looks at each block as it is freed.

use crate::harness::*;
use crate::server::{Event, Server};
use crate::session::*;
use crate::wire::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::rc::Rc;

const SECRET: &[u8] = b"correct-horse-battery";

std::thread_local! {
    static WATCHED: Cell<bool> = const { Cell::new(false) };
    static FOUND: Cell<usize> = const { Cell::new(0) };
}

struct Watching;

#[global_allocator]
static ALLOCATOR: Watching = Watching;

// SAFETY: every call is `System`'s; what is kept is in thread-local `Cell`s. `realloc` is the default one, made of these two.
unsafe impl GlobalAlloc for Watching {
    /// Zeroed, so that every byte of a block may be read when it is freed.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHED.try_with(Cell::get) == Ok(true) {
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if has_secret(block) {
                let _ = FOUND.try_with(|f| f.set(f.get() + 1));
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn has_secret(b: &[u8]) -> bool {
    b.windows(SECRET.len()).any(|w| w == SECRET)
}

/// How many blocks `f` frees with [`SECRET`] in them.
fn freed_with_secret(f: impl FnOnce()) -> usize {
    FOUND.set(0);
    WATCHED.set(true);
    f();
    WATCHED.set(false);
    FOUND.get()
}

#[test]
fn freed_copy_is_seen() {
    assert_eq!(freed_with_secret(|| drop(black_box(SECRET.to_vec()))), 1);
    assert_eq!(freed_with_secret(|| drop(black_box(Typed::from(SECRET.to_vec())))), 0);
}

/// Commands that keep nothing of what they are given.
#[derive(Clone, Default)]
struct Mute {
    /// How many were started with the secret among their words.
    told: Rc<Cell<usize>>,
    /// Bytes given to them.
    taken: Rc<Cell<usize>>,
    exit: Rc<Cell<Option<Exit>>>,
}

impl Runner for Mute {
    fn spawn(&mut self, argv: &[Typed], _user: &[u8], passphrase: Option<&[u8]>) -> Result<(), &'static str> {
        let words = argv.iter().map(|a| &a[..]).chain(passphrase);
        self.told.set(self.told.get() + words.filter(|a| has_secret(a)).count());
        self.exit.set(None);
        Ok(())
    }
    fn asks_passphrase(&self, argv: &[Typed]) -> bool {
        argv[0][..] == *b"update"
    }
    fn write_stdin(&mut self, data: &[u8]) -> usize {
        self.taken.set(self.taken.get() + data.len());
        data.len()
    }
    fn close_stdin(&mut self) {}
    fn read_output(&mut self, _buf: &mut [u8]) -> Read {
        Read::Empty
    }
    fn exit_status(&mut self) -> Option<Exit> {
        self.exit.get()
    }
    fn stdin_capacity(&self) -> usize {
        100 * (SECRET.len() + 1)
    }
    /// It read nothing.
    fn unread(&mut self) -> usize {
        self.taken.get()
    }
    fn stop(&mut self, _force: bool) {}
    fn waiting_usb(&mut self) -> Option<Result<Vec<Waiting>, Unread>> {
        Some(Ok(vec![Waiting { claim: 1, text: "storage".into() }]))
    }
    fn answer_usb(&mut self, _user: &[u8], passphrase: &[u8], _claim: u64, _yes: bool) -> &'static str {
        self.told.set(self.told.get() + usize::from(has_secret(passphrase)));
        "taken"
    }
}

/// The passphrase that answers for a USB device, given and then given up halfway.
///
/// Mutant `ssh-usb-passphrase-kept`.
#[test]
fn passphrase_for_a_device_is_wiped() {
    let run = Mute::default();
    let mut s = Session::new(run.clone(), b"root".to_vec());
    let typed = [[SECRET, b"\r"].concat(), [SECRET, b"\x03"].concat()];
    let found = freed_with_secret(|| {
        s.on_pty(80, 24);
        s.on_shell();
        for bytes in &typed {
            s.on_data(b"usb\rusb allow 1\r", 0);
            assert!(s.on_quiet());
            s.on_data(bytes, 0);
            assert!(s.on_quiet());
            assert!(!has_secret(&s.secret.buf) && !has_secret(&s.typed.buf) && !has_secret(s.output()));
        }
        assert_eq!(run.told.get(), 1);
        s.on_data(b"usb allow 1\r", 0);
        assert!(s.on_quiet());
        s.on_data(SECRET, 0);
        drop(s);
    });
    assert_eq!(found, 0);
}

/// The passphrase an order asks for: it starts with it, or its user gives up halfway.
///
/// Mutant `ssh-order-passphrase-kept`.
#[test]
fn order_passphrase_is_wiped() {
    let run = Mute::default();
    let mut s = Session::new(run.clone(), b"root".to_vec());
    let found = freed_with_secret(|| {
        s.on_pty(80, 24);
        s.on_shell();
        for end in [&b"\x03"[..], b"\r"] {
            s.on_data(b"update A.AZP\r", 0);
            assert!(s.on_quiet());
            s.on_data(SECRET, 0);
            s.on_data(end, 0);
            assert!(s.on_quiet());
            assert!(!has_secret(&s.secret.buf) && !has_secret(&s.typed.buf) && !has_secret(s.output()));
        }
        assert_eq!(run.told.get(), 1);
        drop(s);
    });
    assert_eq!(found, 0);
}

/// A password in the words of a command, in its input, in the line after it, in the echo of each, and in a command line that is no command.
#[test]
fn session_frees_nothing_typed() {
    for pty in [true, false] {
        let run = Mute::default();
        let mut s = Session::new(run.clone(), b"root".to_vec());
        let line = |word: &[u8]| [word, SECRET, b"\r"].concat();
        let (login, input, bad) = (line(b"login "), line(b""), line(b"a | "));
        let found = freed_with_secret(|| {
            if pty {
                s.on_pty(80, 24);
            }
            s.on_shell();
            s.on_data(&bad, 0);
            s.on_data(&login, 0);
            assert_eq!(run.told.get(), 1);
            for _ in 0..200 {
                s.on_data(&input, 0);
            }
            s.pump(0);
            assert_eq!((run.taken.get(), has_secret(s.output())), (200 * input.len(), pty));
            s.consumed(s.output().len());
            // Of what the command left unread, the prompt runs the first line and that command is given the rest.
            run.exit.set(Some(Exit::Code(0)));
            s.pump(0);
            assert_eq!(run.told.get(), 2);
            s.on_data(&input, 0);
            drop(s);
        });
        assert_eq!(found, 0, "pty: {pty}");
    }
}

/// Give the server `bytes`, and take its answers for a client that reads.
fn feed_all(srv: &mut Server, env: &mut TestEnv, bytes: &[u8]) {
    srv.feed(env, bytes);
    while srv.backlog() != 0 || srv.has_input() {
        let n = srv.backlog();
        srv.advance(n);
        srv.feed(env, &[]);
    }
}

/// The same for the connection: a command line, data the session took, data it never took, and the packets they came in.
#[test]
fn server_frees_nothing_typed() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    srv.pop_event();
    cl.exec(0, &[b"login ", SECRET].concat());
    for _ in 0..3 {
        cl.data(0, SECRET);
    }
    let taken = std::mem::take(&mut cl.out);
    cl.data(0, SECRET);
    let mut close = Writer::new(MSG_CHANNEL_CLOSE);
    close.u32(0);
    cl.send(&close.buf);
    let left = std::mem::take(&mut cl.out);
    let found = freed_with_secret(|| {
        feed_all(&mut srv, &mut env, &taken);
        assert!(matches!(srv.pop_event(), Some(Event::Exec(c)) if has_secret(&c)));
        assert!(matches!(srv.pop_event(), Some(Event::Data(d)) if d.len() == 3 * SECRET.len() && has_secret(&d)));
        feed_all(&mut srv, &mut env, &left);
        assert_eq!(srv.pop_event(), Some(Event::Closed));
        drop(srv);
    });
    assert_eq!(found, 0);
}
