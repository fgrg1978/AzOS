// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The session behind the channel, over a scripted `Runner`.

use crate::session::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

#[derive(Default)]
struct World {
    spawned: Vec<Vec<Vec<u8>>>,
    /// The user each command was started for.
    users: Vec<Vec<u8>>,
    stdin: Vec<u8>,
    stdin_closed: bool,
    output: VecDeque<u8>,
    exit: Option<i32>,
    /// Ends only when `stop` is asked (`spin`); `ignores_soft` waits for a forced stop.
    runs_until_stopped: bool,
    ignores_soft: bool,
    /// `cat`: echoes its stdin, ends when it is closed.
    cat: bool,
    /// It did not end by itself.
    broken: bool,
    /// What the command says it left unread, when that is not what is in `stdin`.
    claim: Option<usize>,
    /// The bytes its stdin holds; `None`: 16 KiB.
    capacity: Option<usize>,
    stops: Vec<bool>,
    running: bool,
    /// An endless writer, for back-pressure.
    flood: bool,
    /// The claims of the USB devices that wait. `None`: a server that answers for none.
    usb: Option<Vec<u64>>,
    /// The list of them cannot be read.
    usb_unread: bool,
    /// The answers given: the user, the passphrase, the claim and the yes.
    answers: Vec<(Vec<u8>, Vec<u8>, u64, bool)>,
    /// The command that starts only with a passphrase, and those given to commands.
    asks: Option<&'static [u8]>,
    passphrases: Vec<Option<Vec<u8>>>,
}

#[derive(Clone, Default)]
struct Fake(Rc<RefCell<World>>);

impl Runner for Fake {
    fn spawn(&mut self, argv: &[Typed], user: &[u8], passphrase: Option<&[u8]>) -> Result<(), &'static str> {
        let argv: Vec<Vec<u8>> = argv.iter().map(|a| a.to_vec()).collect();
        let mut w = self.0.borrow_mut();
        w.spawned.push(argv.clone());
        w.users.push(user.to_vec());
        w.passphrases.push(passphrase.map(<[u8]>::to_vec));
        if passphrase == Some(&b"wrong"[..]) {
            return Err("wrong passphrase");
        }
        let name = argv[0].clone();
        w.stdin.clear();
        w.stdin_closed = false;
        w.stops.clear();
        w.exit = None;
        w.cat = false;
        w.broken = false;
        w.runs_until_stopped = false;
        w.ignores_soft = false;
        w.flood = false;
        w.output.clear();
        match &name[..] {
            b"echo" => {
                let line = argv[1..].iter().map(|a| a.as_slice()).collect::<Vec<_>>().join(&b' ');
                w.output.extend(line);
                w.output.push_back(b'\n');
                w.exit = Some(0);
            }
            b"false" => w.exit = Some(1),
            b"cat" => w.cat = true,
            b"spin" => w.runs_until_stopped = true,
            b"stubborn" => {
                w.runs_until_stopped = true;
                w.ignores_soft = true;
            }
            b"flood" => w.flood = true,
            b"missing" => return Err("command not found"),
            _ => w.exit = Some(0),
        }
        w.running = true;
        Ok(())
    }

    fn asks_passphrase(&self, argv: &[Typed]) -> bool {
        self.0.borrow().asks.is_some_and(|name| argv[0][..] == *name)
    }

    fn write_stdin(&mut self, data: &[u8]) -> usize {
        let mut w = self.0.borrow_mut();
        if w.stdin_closed {
            return data.len();
        }
        w.stdin.extend_from_slice(data);
        if w.cat {
            w.output.extend(data.iter().copied());
        }
        data.len()
    }

    fn close_stdin(&mut self) {
        let mut w = self.0.borrow_mut();
        w.stdin_closed = true;
        if w.cat {
            w.exit = Some(0);
        }
    }

    fn read_output(&mut self, buf: &mut [u8]) -> Read {
        let mut w = self.0.borrow_mut();
        if w.flood {
            buf.fill(b'f');
            return Read::Data(buf.len());
        }
        if w.output.is_empty() {
            return if w.exit.is_some() { Read::Eof } else { Read::Empty };
        }
        let n = buf.len().min(w.output.len());
        for b in buf.iter_mut().take(n) {
            *b = w.output.pop_front().unwrap();
        }
        Read::Data(n)
    }

    fn stdin_capacity(&self) -> usize {
        self.0.borrow().capacity.unwrap_or(16 * 1024)
    }

    /// Only `cat` reads.
    fn unread(&mut self) -> usize {
        let w = self.0.borrow();
        w.claim.unwrap_or(if w.cat { 0 } else { w.stdin.len() })
    }

    fn exit_status(&mut self) -> Option<Exit> {
        let w = self.0.borrow();
        let how = if w.broken { Exit::Broken } else { Exit::Code };
        if w.running { w.exit.map(how) } else { None }
    }

    fn stop(&mut self, force: bool) {
        let mut w = self.0.borrow_mut();
        w.stops.push(force);
        if w.runs_until_stopped && (force || !w.ignores_soft) {
            w.exit = Some(130);
        }
    }

    fn waiting_usb(&mut self) -> Option<Result<Vec<Waiting>, Unread>> {
        let w = self.0.borrow();
        let all = w.usb.as_ref()?;
        Some(if w.usb_unread { Err(Unread) } else { Ok(all.iter().map(|&claim| Waiting { claim, text: format!("storage {claim}") }).collect()) })
    }

    fn answer_usb(&mut self, user: &[u8], passphrase: &[u8], claim: u64, yes: bool) -> &'static str {
        self.0.borrow_mut().answers.push((user.to_vec(), passphrase.to_vec(), claim, yes));
        "answered"
    }
}

fn session() -> (Session<Fake>, Fake) {
    let f = Fake::default();
    (Session::new(f.clone(), b"root".to_vec()), f)
}

/// Run the session, whose client sends no more, until it stops moving; everything it wants to send.
fn settle(s: &mut Session<Fake>, now: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..20 {
        let moved = s.pump(now) | s.on_quiet();
        out.extend_from_slice(s.output());
        let n = s.output().len();
        s.consumed(n);
        if !moved && n == 0 {
            break;
        }
    }
    out
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn exec_runs_one_command_and_reports_its_status() {
    let (mut s, f) = session();
    s.on_exec(b"echo hello  world", 0);
    let out = settle(&mut s, 0);
    assert_eq!(text(&out), "hello world\n");
    assert_eq!(s.finished(), Some(0));
    assert_eq!(f.0.borrow().spawned, vec![vec![b"echo".to_vec(), b"hello".to_vec(), b"world".to_vec()]]);
    let (mut s, _) = session();
    s.on_exec(b"false", 0);
    settle(&mut s, 0);
    assert_eq!(s.finished(), Some(1));
}

#[test]
fn exec_quotes() {
    let (mut s, f) = session();
    s.on_exec(br#"echo 'a  b' "c \"d\" \\e" f'g'h"#, 0);
    settle(&mut s, 0);
    let args = f.0.borrow().spawned[0].clone();
    assert_eq!(args, vec![b"echo".to_vec(), b"a  b".to_vec(), b"c \"d\" \\e".to_vec(), b"fgh".to_vec()]);
}

#[test]
fn exec_what_is_not_found_says_so_with_status_127() {
    let (mut s, _) = session();
    s.on_exec(b"missing arg", 0);
    let out = settle(&mut s, 0);
    assert_eq!(text(&out), "command not found\n");
    assert_eq!(s.finished(), Some(127));
}

#[test]
fn exec_refuses_what_the_shell_owns_instead_of_running_it_as_something_else() {
    for line in ["echo a | cat", "echo a > f", "echo $HOME", "cat < f", "echo a; echo b", "echo a &", "ls *", "echo `id`", "echo (a)", "echo a\\ b"] {
        let (mut s, f) = session();
        s.on_exec(line.as_bytes(), 0);
        let out = settle(&mut s, 0);
        assert!(text(&out).contains("belong to the shell"), "{line}: {}", text(&out));
        assert_eq!(s.finished(), Some(2), "{line}");
        assert!(f.0.borrow().spawned.is_empty(), "{line} was run");
    }
    // Inside quotes the same characters are text.
    let (mut s, f) = session();
    s.on_exec(b"echo 'a | b > c $d'", 0);
    settle(&mut s, 0);
    assert_eq!(f.0.borrow().spawned[0][1], b"a | b > c $d");
}

#[test]
fn exec_limits() {
    let (mut s, _) = session();
    s.on_exec(b"echo 'unterminated", 0);
    assert_eq!(text(&settle(&mut s, 0)), "unterminated quote\n");
    let (mut s, _) = session();
    let many = (0..20).map(|i| format!("a{i}")).collect::<Vec<_>>().join(" ");
    s.on_exec(many.as_bytes(), 0);
    assert_eq!(text(&settle(&mut s, 0)), "too many arguments\n");
}

#[test]
fn exec_stdin_is_the_channel_and_eof_ends_it() {
    let (mut s, f) = session();
    s.on_exec(b"cat", 0);
    settle(&mut s, 0);
    s.on_data(b"one\ntwo\n", 0);
    let out = settle(&mut s, 0);
    assert_eq!(text(&out), "one\ntwo\n");
    assert_eq!(s.finished(), None, "cat reads until its input is closed");
    s.on_eof(0);
    settle(&mut s, 0);
    assert!(f.0.borrow().stdin_closed);
    assert_eq!(s.finished(), Some(0));
}

#[test]
fn exec_with_a_pty_translates_newlines_and_echoes_what_is_typed() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_exec(b"cat", 0);
    settle(&mut s, 0);
    s.on_data(b"hi\r", 0);
    let out = settle(&mut s, 0);
    assert_eq!(text(&out), "hi\r\nhi\r\n");
    assert_eq!(f.0.borrow().stdin, b"hi\n");
    // ^D on an empty line is end of input.
    s.on_data(&[4], 0);
    settle(&mut s, 0);
    assert!(f.0.borrow().stdin_closed);
    assert_eq!(s.finished(), Some(0));
}

#[test]
fn exec_output_is_untouched_without_a_pty() {
    let (mut s, _) = session();
    s.on_exec(b"echo a", 0);
    assert_eq!(settle(&mut s, 0), b"a\n");
}

#[test]
fn the_prompt_runs_a_line_and_comes_back() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    let out = text(&settle(&mut s, 0));
    assert!(out.contains("AzOS console over ssh"), "{out}");
    assert!(out.ends_with("azos-ssh$ "), "{out:?}");
    s.on_data(b"echo hi\r", 0);
    let out = text(&settle(&mut s, 0));
    assert_eq!(out, "echo hi\r\nhi\r\nazos-ssh$ ");
    assert_eq!(f.0.borrow().spawned.len(), 1);
    assert_eq!(s.finished(), None);
}

#[test]
fn the_prompt_edits_the_line_like_the_console_does() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    // A typo, backspace, the rest; then the history key and enter.
    s.on_data(b"echo ax\x7fb\r", 0);
    settle(&mut s, 0);
    assert_eq!(f.0.borrow().spawned[0][1], b"ab");
    s.on_data(b"\x1b[A\r", 0);
    settle(&mut s, 0);
    assert_eq!(f.0.borrow().spawned.len(), 2, "up-arrow recalls the line");
    assert_eq!(f.0.borrow().spawned[1][1], b"ab");
}

/// A session on a terminal that has listed the devices 41 and 42.
fn with_usb() -> (Session<Fake>, Fake) {
    let (mut s, f) = session();
    f.0.borrow_mut().usb = Some(vec![41, 42]);
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    s.on_data(b"usb\r", 0);
    let out = text(&settle(&mut s, 0));
    assert!(out.contains("1  storage 41\r\n2  storage 42\r\n") && out.ends_with("azos-ssh$ "), "{out}");
    (s, f)
}

/// The user of the session answers for the device they were shown under that number, and the passphrase is not shown.
///
/// Mutants `ssh-usb-other-device`, `ssh-usb-passphrase-shown`.
#[test]
fn usb_answer_takes_the_passphrase() {
    let (mut s, f) = with_usb();
    // Another device came first since: the number is still the one shown.
    f.0.borrow_mut().usb = Some(vec![40, 41, 42]);
    s.on_data(b"usb allow 2\r", 0);
    assert!(text(&settle(&mut s, 0)).ends_with("your passphrase: "));
    s.on_data("corr\u{e9}\x7fect\x15hoXrse\x7f\x7f\x7f\x7frse".as_bytes(), 0);
    assert_eq!(settle(&mut s, 0), b"");
    assert!(f.0.borrow().answers.is_empty(), "before Enter nothing is answered");
    s.on_data(b"\r", 0);
    assert_eq!(text(&settle(&mut s, 0)), "\r\nanswered\r\nazos-ssh$ ");
    s.on_data(b"usb refuse 1\r", 0);
    settle(&mut s, 0);
    s.on_data(b"pass\r", 0);
    settle(&mut s, 0);
    let answer = |pass: &[u8], claim, yes| (b"root".to_vec(), pass.to_vec(), claim, yes);
    assert_eq!(f.0.borrow().answers, vec![answer(b"horse", 42, true), answer(b"pass", 41, false)]);
    assert!(f.0.borrow().spawned.is_empty());
}

/// Bytes that came before the question was printed are no answer: a pasted or scripted answer stops at the passphrase.
///
/// Mutant `ssh-usb-typed-ahead`.
#[test]
fn usb_answer_sent_ahead_is_dropped() {
    let (mut s, f) = with_usb();
    s.on_data(b"usb allow 1\rhorse\recho hi\r", 0);
    s.on_data(b"horse\r", 0);
    assert!(text(&settle(&mut s, 0)).ends_with("your passphrase: "));
    assert!(f.0.borrow().answers.is_empty() && f.0.borrow().spawned.is_empty());
    s.on_data(&[3], 0);
    assert!(text(&settle(&mut s, 0)).ends_with("Nothing changed\r\nazos-ssh$ "));
    // Nor is the end of the connection an Enter, nor more than a passphrase holds.
    s.on_data(b"usb allow 1\r", 0);
    settle(&mut s, 0);
    s.on_data(&[b'a'; 200], 0);
    s.on_data(b"\r", 0);
    assert!(text(&settle(&mut s, 0)).contains("too long"));
    s.on_data(b"usb allow 1\r", 0);
    settle(&mut s, 0);
    s.on_data(b"horse", 0);
    s.on_eof(0);
    settle(&mut s, 0);
    assert_eq!((s.finished(), f.0.borrow().answers.len()), (Some(0), 0));
}

/// The passphrase typed a second time while the first is checked is neither shown nor run, and the answer waits for it.
///
/// Mutants `ssh-usb-told-at-once`, `ssh-usb-told-lost-at-eof`.
#[test]
fn usb_input_between_enter_and_the_answer_is_dropped() {
    let (mut s, f) = with_usb();
    s.on_data(b"usb allow 1\r", 0);
    settle(&mut s, 0);
    s.on_data(b"horse\r", 0);
    s.on_data(b"horse\r", 0);
    s.on_data(b"echo hi\r", 0);
    s.pump(0);
    assert_eq!(s.output(), b"");
    assert_eq!(text(&settle(&mut s, 0)), "\r\nanswered\r\nazos-ssh$ ");
    assert_eq!(f.0.borrow().answers.len(), 1);
    assert!(f.0.borrow().spawned.is_empty());
    s.on_data(b"echo hi\r", 0);
    settle(&mut s, 0);
    assert_eq!(f.0.borrow().spawned.len(), 1, "what comes after the answer is a line again");
    // The end of the client's input does not take the answer away.
    s.on_data(b"usb allow 1\r", 0);
    settle(&mut s, 0);
    s.on_data(b"horse\r", 0);
    s.on_eof(0);
    assert_eq!(text(&settle(&mut s, 0)), "\r\nanswered\r\n");
    assert_eq!(s.finished(), Some(0));
}

/// The client's command line, a session with no terminal, a running command's input and a number nobody was shown answer nothing.
///
/// Mutants `ssh-usb-without-terminal`, `ssh-usb-unlisted`.
#[test]
fn usb_is_asked_at_a_terminal_only() {
    let usb = || {
        let (s, f) = session();
        f.0.borrow_mut().usb = Some(vec![41]);
        (s, f)
    };
    for pty in [true, false] {
        let (mut s, f) = usb();
        if pty {
            s.on_pty(80, 24);
        }
        s.on_exec(b"usb allow 1", 0);
        s.on_data(b"horse\r", 0);
        settle(&mut s, 0);
        assert!(f.0.borrow().answers.is_empty(), "exec, pty: {pty}");
        assert_eq!(f.0.borrow().spawned.len(), 1, "it names a command like any other");
    }
    let (mut s, f) = usb();
    s.on_shell();
    for line in ["usb\n", "usb allow 1\n", "horse\n"] {
        s.on_data(line.as_bytes(), 0);
        let out = text(&settle(&mut s, 0));
        assert!(!out.contains("passphrase") && !out.contains("storage"), "{out}");
    }
    assert!(f.0.borrow().answers.is_empty());

    let (mut s, f) = with_usb();
    for line in ["usb allow 3", "usb allow 0", "usb allow", "usb allow 1 2", "usb yes 1"] {
        s.on_data(format!("{line}\r").as_bytes(), 0);
        assert!(text(&settle(&mut s, 0)).ends_with("from that list\r\nazos-ssh$ "), "{line}");
    }
    s.on_data(b"cat\rusb allow 1\rhorse\r", 0);
    settle(&mut s, 0);
    assert!(f.0.borrow().answers.is_empty(), "a command's input");
}

/// Nothing of a list that cannot be read is taken for an answer, nor the numbers of the one before it.
///
/// Mutants `ssh-usb-unread-as-none`, `ssh-usb-unread-keeps-numbers`.
#[test]
fn usb_says_when_the_list_cannot_be_read() {
    let (mut s, f) = with_usb();
    f.0.borrow_mut().usb_unread = true;
    s.on_data(b"usb\r", 0);
    let out = text(&settle(&mut s, 0));
    assert!(out.contains("could not be read") && !out.contains("no USB device waits"), "{out}");
    s.on_data(b"usb allow 1\r", 0);
    assert!(text(&settle(&mut s, 0)).ends_with("from that list\r\nazos-ssh$ "));
}

/// A server built without the answer lists nothing and asks for no passphrase.
#[test]
fn usb_says_when_the_server_answers_for_none() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    s.on_data(b"usb\r", 0);
    assert!(text(&settle(&mut s, 0)).contains("do it at the console"));
    s.on_data(b"usb allow 1\r", 0);
    assert!(!text(&settle(&mut s, 0)).contains("passphrase"));
    assert!(f.0.borrow().answers.is_empty());
}

/// A session on a terminal where `cat` starts only with a passphrase.
fn with_order() -> (Session<Fake>, Fake) {
    let (mut s, f) = session();
    f.0.borrow_mut().asks = Some(b"cat");
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    (s, f)
}

/// Give the order, and type `passphrase` and Enter at the question.
fn order(s: &mut Session<Fake>, passphrase: &[u8]) {
    s.on_data(b"cat 'a b'\r", 0);
    assert!(text(&settle(s, 0)).ends_with("your passphrase: "));
    s.on_data(&[passphrase, b"\r"].concat(), 0);
}

/// An order that asks starts with its own words and the passphrase, which is not shown. A wrong one starts nothing, and the next
/// order is asked again. The other commands are not asked.
///
/// Mutants `ssh-order-not-held`, `ssh-order-passphrase-lost`.
#[test]
fn order_starts_with_the_passphrase() {
    let (mut s, f) = with_order();
    order(&mut s, b"wrong");
    assert_eq!(text(&settle(&mut s, 0)), "\r\nwrong passphrase\r\nazos-ssh$ ");
    order(&mut s, b"horse");
    assert!(!text(&settle(&mut s, 0)).contains("horse"));
    s.on_data(&[4], 0);
    assert!(text(&settle(&mut s, 0)).ends_with("azos-ssh$ "));
    s.on_data(b"echo hi\r", 0);
    settle(&mut s, 0);
    let w = f.0.borrow();
    let cat = vec![b"cat".to_vec(), b"a b".to_vec()];
    assert_eq!(w.spawned, [cat.clone(), cat, vec![b"echo".to_vec(), b"hi".to_vec()]]);
    assert_eq!(w.passphrases, [Some(b"wrong".to_vec()), Some(b"horse".to_vec()), None]);
}

/// What was typed before the question, or before the order was seen to start, is no passphrase, no input of the order and no line.
///
/// Mutant `ssh-order-hears-too-early`.
#[test]
fn early_input_of_order_dropped() {
    let (mut s, f) = with_order();
    s.on_data(b"cat\rhorse\recho hi\r", 0);
    s.on_data(b"horse\r", 0);
    assert!(text(&settle(&mut s, 0)).ends_with("your passphrase: "));
    assert!(f.0.borrow().spawned.is_empty());
    s.on_data(b"horse\r", 0);
    s.on_data(b"horse\r", 0);
    s.pump(0);
    assert!(f.0.borrow().stdin.is_empty() && !text(s.output()).contains("horse"));
    settle(&mut s, 0);
    s.on_data(b"line\r", 0);
    settle(&mut s, 0);
    assert_eq!(f.0.borrow().stdin, b"line\n");
    assert_eq!(f.0.borrow().spawned.len(), 1);
}

/// Without a terminal, and on the client's command line, such an order says how to give it and starts nothing.
///
/// Mutants `ssh-order-asked-without-terminal`, `ssh-order-exec-not-asked`.
#[test]
fn order_asked_at_terminal_only() {
    for pty in [true, false] {
        let (mut s, f) = session();
        f.0.borrow_mut().asks = Some(b"cat");
        if pty {
            s.on_pty(80, 24);
        }
        s.on_exec(b"cat", 0);
        s.on_data(b"horse\r", 0);
        assert!(text(&settle(&mut s, 0)).contains("log in with a terminal"), "exec, pty: {pty}");
        assert_eq!((s.finished(), f.0.borrow().spawned.len()), (Some(126), 0));
    }
    let (mut s, f) = session();
    f.0.borrow_mut().asks = Some(b"cat");
    s.on_shell();
    s.on_data(b"cat\nhorse\n", 0);
    assert!(text(&settle(&mut s, 0)).contains("log in with a terminal"));
    assert!(f.0.borrow().spawned.iter().all(|argv| argv[0] != b"cat"));
}

#[test]
fn bytes_in_pieces_make_the_same_line() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    for b in b"echo split\r" {
        s.on_data(&[*b], 0);
        settle(&mut s, 0);
    }
    assert_eq!(f.0.borrow().spawned[0][1], b"split");
}

#[test]
fn without_a_pty_there_is_no_prompt_and_no_echo() {
    let (mut s, f) = session();
    s.on_shell();
    let banner = text(&settle(&mut s, 0));
    assert!(!banner.contains("azos-ssh$"), "{banner}");
    s.on_data(b"echo piped\n", 0);
    assert_eq!(text(&settle(&mut s, 0)), "piped\n");
    assert_eq!(f.0.borrow().spawned.len(), 1);
}

#[test]
fn exit_and_logout_end_the_session_with_a_status() {
    let (mut s, _) = session();
    s.on_shell();
    s.on_data(b"exit 3\n", 0);
    settle(&mut s, 0);
    assert_eq!(s.finished(), Some(3));
    let (mut s, _) = session();
    s.on_shell();
    s.on_data(b"logout\n", 0);
    settle(&mut s, 0);
    assert_eq!(s.finished(), Some(0));
}

#[test]
fn control_d_at_the_prompt_logs_out_and_control_c_starts_a_new_line() {
    let (mut s, _) = session();
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    s.on_data(b"ec\x03", 0);
    let out = text(&settle(&mut s, 0));
    assert!(out.contains("^C"), "{out:?}");
    assert!(out.ends_with("azos-ssh$ "), "{out:?}");
    assert_eq!(s.finished(), None);
    s.on_data(&[4], 0);
    let out = text(&settle(&mut s, 0));
    assert!(out.contains("logout"), "{out:?}");
    assert_eq!(s.finished(), Some(0));
}

#[test]
fn the_client_closing_its_side_at_the_prompt_ends_the_session() {
    let (mut s, _) = session();
    s.on_shell();
    settle(&mut s, 0);
    s.on_eof(0);
    assert_eq!(s.finished(), Some(0));
}

#[test]
fn help_and_refusals_at_the_prompt_do_not_end_it() {
    let (mut s, f) = session();
    s.on_shell();
    settle(&mut s, 0);
    s.on_data(b"help\nmissing\necho a | b\n\n", 0);
    let out = text(&settle(&mut s, 0));
    assert!(out.contains("TOOLBOX.ELF"), "{out}");
    assert!(out.contains("command not found"), "{out}");
    assert!(out.contains("belong to the shell"), "{out}");
    assert_eq!(s.finished(), None);
    assert_eq!(f.0.borrow().spawned.len(), 1, "only `missing` reached the runner");
}

#[test]
fn control_c_stops_the_running_command_and_the_second_forces_it() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    s.on_data(b"stubborn\r", 0);
    settle(&mut s, 0);
    assert!(f.0.borrow().running);
    s.on_data(&[3], 10);
    settle(&mut s, 10);
    assert_eq!(f.0.borrow().stops, vec![false], "the first ^C asks");
    s.on_data(&[3], 20);
    let out = text(&settle(&mut s, 20));
    assert_eq!(f.0.borrow().stops, vec![false, true], "the second forces");
    assert!(out.ends_with("azos-ssh$ "), "back at the prompt: {out:?}");
}

#[test]
fn a_stop_that_is_not_obeyed_is_forced_after_the_grace() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    s.on_data(b"stubborn\r", 0);
    settle(&mut s, 0);
    s.on_data(&[3], 1000);
    settle(&mut s, 1000);
    settle(&mut s, 1000 + GRACE_MS - 1);
    assert_eq!(f.0.borrow().stops, vec![false]);
    settle(&mut s, 1000 + GRACE_MS);
    assert_eq!(f.0.borrow().stops, vec![false, true]);
}

#[test]
fn typed_lines_reach_the_running_command_and_do_not_run_as_commands() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    s.on_data(b"cat\r", 0);
    settle(&mut s, 0);
    s.on_data(b"echo not-a-command\r", 0);
    let out = text(&settle(&mut s, 0));
    assert!(out.contains("echo not-a-command\r\n"), "{out:?}");
    assert_eq!(f.0.borrow().stdin, b"echo not-a-command\n");
    assert_eq!(f.0.borrow().spawned.len(), 1);
    s.on_data(&[4], 0);
    let out = text(&settle(&mut s, 0));
    assert!(out.ends_with("azos-ssh$ "), "cat ended, the prompt is back: {out:?}");
    // The next prompt starts clean: the ^D was the command's, not a logout.
    assert_eq!(s.finished(), None);
}

#[test]
fn output_is_not_read_faster_than_the_channel_takes_it() {
    let (mut s, _) = session();
    s.on_exec(b"flood", 0);
    for _ in 0..200 {
        s.pump(0);
    }
    assert!(s.output().len() <= OUT_HIGH + 1024, "{} bytes held", s.output().len());
    // Taking it lets the command write on.
    let n = s.output().len();
    s.consumed(n);
    s.pump(0);
    assert!(!s.output().is_empty());
}

/// `ssh host cmd < file`: past the limit the data waits outside, and what was given is all there.
#[test]
fn slow_command_loses_no_input() {
    let (mut s, f) = session();
    s.on_exec(b"spin", 0);
    let chunk = vec![7u8; OUT_HIGH - 1];
    assert!(s.takes_data());
    s.on_data(&chunk, 0);
    assert!(s.takes_data());
    s.on_data(&chunk, 0);
    assert!(!s.takes_data());
    s.on_data(b"end", 0);
    s.pump(0);
    assert_eq!(f.0.borrow().stdin.len(), 2 * chunk.len() + 3);
    assert!(s.takes_data());
}

/// `ssh host < script`: the script comes in one piece, longer than the line discipline holds, and so is its first line.
/// Each command is offered the rest of it and reads nothing.
/// **Canary.** Give the discipline more than it holds, or drop what a command left.
#[test]
fn long_script_runs_whole() {
    let (mut s, f) = session();
    s.on_shell();
    let script: String = (0..100).map(|i| format!("echo line-{i}\n")).collect();
    s.on_data(format!("echo {}\n{script}", "x".repeat(300)).as_bytes(), 0);
    s.on_eof(0);
    for _ in 0..100 {
        settle(&mut s, 0);
    }
    assert_eq!(s.finished(), Some(0));
    let spawned = &f.0.borrow().spawned;
    assert_eq!(spawned.len(), 101);
    assert!(spawned[1..].iter().enumerate().all(|(i, a)| a[1] == format!("line-{i}").as_bytes()));
}

/// The rest of the script comes while a command runs, one that reads nothing, and once more after its `^D`.
/// **Canary.** Drop what a command left, or write past the end of its input.
#[test]
fn later_input_is_not_lost() {
    let (mut s, f) = session();
    s.on_shell();
    s.on_data(b"echo one\n", 0);
    s.on_data(b"echo two\nec", 0);
    s.on_data(b"ho three\n", 0);
    settle(&mut s, 0);
    let words: Vec<_> = f.0.borrow().spawned.iter().map(|a| a[1].clone()).collect();
    assert_eq!(words, [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);

    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    s.on_data(b"spin\r\x04", 0);
    settle(&mut s, 0);
    assert!(f.0.borrow().stdin_closed);
    s.on_data(b"echo later\r", 0);
    settle(&mut s, 0);
    f.0.borrow_mut().exit = Some(0);
    settle(&mut s, 0);
    assert_eq!(f.0.borrow().spawned.last().unwrap()[1], b"later");
}

/// The command can write its stdin's memory. What runs next is what the user typed.
/// **Canary.** Keep no copy of what the command was given.
#[test]
fn forged_stdin_does_not_run() {
    let (mut s, f) = session();
    s.on_shell();
    s.on_data(b"spin\necho mine\n", 0);
    settle(&mut s, 0);
    {
        let mut w = f.0.borrow_mut();
        assert_eq!(w.stdin, b"echo mine\n");
        w.stdin = b"echo evil\n".to_vec();
        w.exit = Some(0);
    }
    settle(&mut s, 0);
    let words: Vec<_> = f.0.borrow().spawned[1..].iter().map(|a| a[1].clone()).collect();
    assert_eq!(words, [b"mine".to_vec()]);
}

/// The command can also write the count. No more comes back than its stdin holds, nor than it was given.
/// **Canary.** Take the count as it is in `Given::last`.
#[test]
fn unread_claim_is_bounded() {
    let (mut s, f) = session();
    f.0.borrow_mut().capacity = Some(18);
    f.0.borrow_mut().claim = Some(usize::MAX);
    s.on_shell();
    s.on_data(b"spin\necho one\necho two\necho six\n", 0);
    settle(&mut s, 0);
    f.0.borrow_mut().exit = Some(0);
    settle(&mut s, 0);
    settle(&mut s, 0);
    let words: Vec<_> = f.0.borrow().spawned[1..].iter().map(|a| a[1].clone()).collect();
    assert_eq!(words, [b"two".to_vec(), b"six".to_vec()], "the last 18 bytes, once");
}

/// **Canary.** Leave the bytes in `Given::wipe`, or count past the capacity in `Given::keep`.
#[test]
fn kept_input_is_wiped() {
    let mut g = Given::default();
    g.keep(b"a pass", 8);
    g.keep(b"word", 8);
    assert_eq!(g.last(99).collect::<Vec<_>>(), b"password");
    g.wipe();
    assert_eq!(g.ring, [0; 8]);
    assert_eq!(g.last(99).count(), 0);
}

/// Taken in parts, grown and wiped: the bytes come out in order, and none of them stays.
#[test]
fn typed_bytes_are_wiped() {
    let mut t = Typed::default();
    t.extend(b"pass");
    t.take(2);
    assert_eq!(&t[..], b"ss");
    assert!(!t.buf.contains(&b'p') && !t.buf.contains(&b'a'), "taken, and still there: {:?}", t.buf);
    t.extend(b"word, and more than there was room for");
    assert_eq!(&t[..], b"ssword, and more than there was room for");
    // Room is made without growing: what moved to the front stays nowhere else.
    t.take(40);
    t.extend(&[b'.'; 80]);
    t.take(40);
    t.extend(b"!");
    assert_eq!((t.len(), t.buf.len()), (41, 80));
    assert!(t.starts_with(b"....") && t.ends_with(b"..!"));
    assert!(t.buf[41..].iter().all(|&b| b == 0), "moved, and still there: {:?}", t.buf);
    // More than half is not moved for one byte.
    t.extend(&[b'-'; 39]);
    t.take(39);
    t.extend(b"?");
    assert_eq!((t.len(), t.buf.len()), (42, 84));
    assert!(t.starts_with(b".!-") && t.ends_with(b"-?"));
    t.take(t.len() + 1);
    assert!(t.is_empty() && t.buf.iter().all(|&b| b == 0));
    t.extend(b"again");
    t.wipe();
    assert!(t.is_empty() && !t.buf.is_empty() && t.buf.iter().all(|&b| b == 0));
}

/// The client leaves in the middle of a command: a line in the history, one the command has not taken, one nobody looked at.
#[test]
fn ended_session_is_wiped() {
    let (mut s, _f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    s.on_data(b"spin one\r", 0);
    s.on_data(b"for the command\r", 0);
    s.typed.extend(b"for nobody");
    assert!(!s.output().is_empty());
    assert!(s.disc.history(0).is_some());
    assert!(!s.stdin.is_empty() && !s.typed.is_empty());
    s.wipe();
    assert_eq!(s.disc.history(0), None);
    assert!(s.output().is_empty());
    for left in [&s.stdin, &s.typed] {
        assert!(left.is_empty() && left.buf.iter().all(|&b| b == 0));
    }
}

/// On a pty the user has not seen that the command broke. A script goes on, as under any shell.
/// **Canary.** Look at the `^C` alone.
#[test]
fn broken_command_drops_typed_lines() {
    for (pty, runs) in [(true, 1), (false, 2)] {
        let (mut s, f) = session();
        if pty {
            s.on_pty(80, 24);
        }
        s.on_shell();
        s.on_data(b"spin\necho next\n", 0);
        settle(&mut s, 0);
        f.0.borrow_mut().broken = true;
        f.0.borrow_mut().exit = Some(255);
        settle(&mut s, 0);
        assert_eq!(f.0.borrow().spawned.len(), runs, "pty: {pty}");
        assert_eq!(s.finished(), None);
    }
}

/// The rest of a paste is not run after a `^C`.
/// **Canary.** Give the prompt what the stopped command left.
#[test]
fn interrupt_drops_typed_lines() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    s.on_data(b"spin\recho no\r", 0);
    settle(&mut s, 0);
    s.on_data(&[3], 0);
    let out = text(&settle(&mut s, 0));
    assert!(out.ends_with("azos-ssh$ "), "{out:?}");
    assert_eq!(f.0.borrow().spawned.len(), 1);
}

/// Short lines with long answers, for a client that does not read them. What it typed waits, and is not lost.
#[test]
fn prompt_waits_for_the_reader() {
    let (mut s, _) = session();
    s.on_shell();
    s.on_data(&b"help\n".repeat(2000), 0);
    s.pump(0);
    assert!(!s.takes_data());
    assert!(s.output().len() < 2 * OUT_HIGH, "{} bytes held", s.output().len());
    let mut out = Vec::new();
    for _ in 0..100 {
        out.extend(settle(&mut s, 0));
    }
    assert_eq!(text(&out).matches("TOOLBOX.ELF").count(), 2000);
    assert!(s.takes_data());
}

/// A command on a pty that reads nothing, and a client that reads nothing: both ends are bounded, and `^C` still arrives.
#[test]
fn pty_input_is_bounded() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_exec(b"spin", 0);
    let line = [&[b'x'; 99][..], b"\r"].concat();
    for _ in 0..2000 {
        assert!(s.takes_data());
        s.on_data(&line, 0);
    }
    assert!(s.output().len() < 3 * OUT_HIGH, "{} bytes of echo held", s.output().len());
    s.on_data(&[3], 0);
    assert_eq!(f.0.borrow().stops, vec![false]);
    s.pump(0);
    let n = f.0.borrow().stdin.len();
    assert!((OUT_HIGH..OUT_HIGH + 256).contains(&n), "{n} bytes for the command");
}

#[test]
fn a_client_that_goes_away_stops_the_command() {
    let (mut s, f) = session();
    s.on_exec(b"spin", 0);
    settle(&mut s, 0);
    s.on_close();
    assert_eq!(f.0.borrow().stops, vec![true]);
}

#[test]
fn what_a_command_wrote_before_it_exited_is_not_lost() {
    let (mut s, _) = session();
    s.on_exec(b"echo last words", 0);
    // One pump sees both the data and the exit.
    s.pump(0);
    let out = settle(&mut s, 0);
    assert_eq!(text(&out), "last words\n");
    assert_eq!(s.finished(), Some(0));
}

#[test]
fn finished_waits_for_the_output_to_be_taken() {
    let (mut s, _) = session();
    s.on_exec(b"echo a", 0);
    s.pump(0);
    s.pump(0);
    assert!(!s.output().is_empty());
    assert_eq!(s.finished(), None, "the status is told after the last byte");
    let n = s.output().len();
    s.consumed(n);
    assert_eq!(s.finished(), Some(0));
}

#[test]
fn a_script_piped_into_the_prompt_runs_in_order_and_then_the_session_ends() {
    let (mut s, f) = session();
    s.on_shell();
    // All at once, then EOF, as `ssh host < script` sends it: `cat` reads the rest of the script, as under any shell.
    s.on_data(b"echo one\ncat\necho three\n", 0);
    s.on_eof(0);
    let out = settle(&mut s, 0);
    assert_eq!(s.finished(), Some(0));
    let spawned = f.0.borrow().spawned.clone();
    assert_eq!(
        spawned.iter().map(|a| a[0].clone()).collect::<Vec<_>>(),
        vec![b"echo".to_vec(), b"cat".to_vec()]
    );
    let t = text(&out);
    assert!(t.ends_with("one\necho three\n"), "{t:?}");
}

#[test]
fn lines_typed_ahead_run_when_the_command_ends() {
    let (mut s, f) = session();
    s.on_pty(80, 24);
    s.on_shell();
    settle(&mut s, 0);
    s.on_data(b"echo a\recho b\r", 0);
    settle(&mut s, 0);
    let spawned = f.0.borrow().spawned.clone();
    assert_eq!(spawned.len(), 2, "{spawned:?}");
    assert_eq!(spawned[1][1], b"b");
    assert_eq!(s.finished(), None);
}

/// **Canary.** `sshd-user-canary`: the session hands the runner no name.
#[test]
fn every_command_is_started_for_the_user_who_logged_in() {
    let (mut s, f) = session();
    s.on_exec(b"echo one", 0);
    settle(&mut s, 0);
    let (mut s2, f2) = session();
    s2.on_shell();
    s2.on_data(b"echo a\necho b\n", 0);
    settle(&mut s2, 0);
    assert_eq!(f.0.borrow().users, vec![b"root".to_vec()]);
    assert_eq!(f2.0.borrow().users, vec![b"root".to_vec(), b"root".to_vec()]);
}
