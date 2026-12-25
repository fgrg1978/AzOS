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
}

#[derive(Clone, Default)]
struct Fake(Rc<RefCell<World>>);

impl Runner for Fake {
    fn spawn(&mut self, argv: &[Vec<u8>], user: &[u8]) -> Result<(), &'static str> {
        let mut w = self.0.borrow_mut();
        w.spawned.push(argv.to_vec());
        w.users.push(user.to_vec());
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
}

fn session() -> (Session<Fake>, Fake) {
    let f = Fake::default();
    (Session::new(f.clone(), b"root".to_vec()), f)
}

/// Run the session until it stops moving; everything it wants to send.
fn settle(s: &mut Session<Fake>, now: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..20 {
        let moved = s.pump(now);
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
