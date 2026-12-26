// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Login gate: the secure-attention key, the prompt that owns the input, and the credential handed to login.
//! After the key, typed bytes reach the prompt alone. The passphrase is never shown, and leaves only as a credential.

use crate::input::Input;
use crate::input_tests::event_ring;
use crate::secure::{Echo, Prompt, Stage, Step};
use crate::service::{Console, Gate, Mode, Service};
use azos_input_wire::event::*;
use azos_inspect::{Class, NodeId, Region, Writer};
use azos_inspect_lib::{Error as TreeError, Inspector, WaitingUsb};
use azos_login::{credential, key_act, pack_credential, pack_key, pack_name, state, status, CodePlace, CREDENTIAL_WORDS, KEY_REPLY_WORDS, KEY_WORDS, NAME_WORDS};
use azos_rings::region::{RingStep, SharedMap, SpscRing};
use azos_term::{unpack_event, Kind, Terminal, WAIT_FOREVER};
use std::collections::VecDeque;

const SAK: u8 = 0x1d;

mod prompt {
    use super::*;

    /// Steps other than `More`, and what was echoed.
    fn feed(p: &mut Prompt, bytes: &[u8]) -> (Vec<Step>, Vec<u8>) {
        let (mut steps, mut shown) = (vec![], vec![]);
        let mut e = Echo::new();
        for &b in bytes {
            let s = p.feed(b, &mut e);
            shown.extend_from_slice(e.take());
            if s != Step::More {
                steps.push(s);
            }
        }
        (steps, shown)
    }

    /// **Canary.** Echo the passphrase's bytes: `shown` has them.
    #[test]
    fn the_name_is_echoed_and_the_passphrase_is_not() {
        let mut p = Prompt::new();
        let (steps, shown) = feed(&mut p, b"alice\rhunter2\r");
        assert_eq!(steps, [Step::Passphrase, Step::Submit]);
        assert_eq!(shown, b"alice\r\n\r\n", "the name and the two Enters, nothing of the passphrase");
        assert_eq!((p.user(), p.passphrase()), (&b"alice"[..], &b"hunter2"[..]));
    }

    #[test]
    fn editing_keys_work_on_both_fields_and_cr_lf_is_one_enter() {
        let mut p = Prompt::new();
        let (steps, shown) = feed(&mut p, b"alicf\x7fe\r\nhunteX\x08r2\x15secret\r\n");
        assert_eq!(steps, [Step::Passphrase, Step::Submit], "the LF after a CR is the same Enter");
        assert_eq!(p.user(), b"alice");
        assert_eq!(p.passphrase(), b"secret", "^U clears the passphrase");
        assert!(shown.starts_with(b"alicf\x08 \x08e"));
    }

    #[test]
    fn a_name_is_the_rows_alphabet_and_the_fields_are_bounded() {
        let mut p = Prompt::new();
        feed(&mut p, b"a b/c.d\x01\x07\x1b[A_e-f9");
        assert_eq!(p.user(), b"abcd_e-f9", "blanks, slashes, dots, controls and an arrow key are not in a name");
        let mut p = Prompt::new();
        feed(&mut p, b"0123456789abcdefXYZ");
        assert_eq!(p.user().len(), azos_login::NAME_MAX, "past the kernel's name field nothing is taken");
        let mut p = Prompt::new();
        feed(&mut p, b"u\r");
        feed(&mut p, &vec![b'p'; azos_login::PASSPHRASE_MAX + 40]);
        assert_eq!(p.passphrase().len(), azos_login::PASSPHRASE_MAX);
    }

    #[test]
    fn an_empty_name_is_not_submitted_and_escape_sequences_are_skipped() {
        let mut p = Prompt::new();
        let (steps, _) = feed(&mut p, b"\r\n\r");
        assert!(steps.is_empty(), "Enter on an empty name asks again");
        assert_eq!(p.stage(), Stage::User);
        let (steps, _) = feed(&mut p, b"a\x1b[1;5Cb\x1bOP\rpw\r");
        assert_eq!(steps, [Step::Passphrase, Step::Submit]);
        assert_eq!((p.user(), p.passphrase()), (&b"ab"[..], &b"pw"[..]));
    }

    #[test]
    fn control_c_gives_up_and_control_d_does_on_an_empty_field_only() {
        let mut p = Prompt::new();
        assert_eq!(feed(&mut p, b"al\x04").0, [], "^D in the middle of a name is nothing");
        assert_eq!(feed(&mut p, b"\x03").0, [Step::Cancel]);
        let mut p = Prompt::new();
        assert_eq!(feed(&mut p, b"\x04").0, [Step::Cancel], "^D on an empty name");
        let mut p = Prompt::new();
        assert_eq!(feed(&mut p, b"a\r\x04").0, [Step::Passphrase, Step::Cancel], "and on an empty passphrase");
    }

    /// **Canary.** Reset the lengths and leave the bytes: the buffers read
    /// back non-zero after `reset`.
    #[test]
    fn a_reset_wipes_the_passphrase_from_memory() {
        let mut p = Prompt::new();
        feed(&mut p, b"alice\rhunter2");
        p.reset();
        assert_eq!((p.user(), p.passphrase(), p.stage()), (&b""[..], &b""[..], Stage::User));
        // The bytes are gone, not just the lengths: type one character and look past it.
        feed(&mut p, b"a\r");
        let raw = unsafe { core::slice::from_raw_parts((&p as *const Prompt) as *const u8, core::mem::size_of::<Prompt>()) };
        assert!(!raw.windows(7).any(|w| w == b"hunter2"), "the old passphrase is still in the struct");
    }
}

enum Beat {
    Typed(Vec<u8>),
    /// Input-ring event. It cuts the wait short, as the kernel's nudge does.
    Key(u64),
}

/// One scripted beat per read. Out of script it fails, where the real console would wait forever.
#[derive(Default)]
struct Con {
    script: VecDeque<Beat>,
    shown: Vec<u8>,
    ring: Option<SpscRing<'static>>,
    revoked: Vec<azos_abi::cap::HandleWord>,
}

impl Console for Con {
    fn read(&mut self, buf: &mut [u8], _: Option<u64>) -> isize {
        match self.script.pop_front() {
            Some(Beat::Typed(c)) => {
                buf[..c.len()].copy_from_slice(&c);
                c.len() as isize
            }
            Some(Beat::Key(w)) => {
                let _ = self.ring.as_ref().expect("a ring").try_push(w);
                0
            }
            None => -1,
        }
    }
    fn write(&mut self, b: &[u8]) {
        self.shown.extend_from_slice(b);
    }
    fn now_ns(&self) -> u64 {
        0
    }
    fn refresh(&mut self) {}
    fn mint_job(&mut self, job: u32) -> Option<azos_abi::cap::HandleWord> {
        Some(1000 + job as azos_abi::cap::HandleWord)
    }
    fn revoke_job(&mut self, handle: azos_abi::cap::HandleWord) {
        self.revoked.push(handle);
    }
}

#[derive(Default)]
struct Stand {
    state: u32,
    replies: VecDeque<u32>,
    logins: Vec<([u64; NAME_WORDS], [u64; CREDENTIAL_WORDS])>,
    firsts: Vec<([u64; NAME_WORDS], [u64; CREDENTIAL_WORDS], u64)>,
    ended: usize,
    /// The next this many `end` calls report a shell that did not stop.
    stuck: usize,
    /// The devices the inspect tree lists as waiting. An answer does not take one off at once.
    usb: Vec<WaitingUsb>,
    /// The first of them leaves and comes back, with a new claim, each time it was asked about.
    restless: bool,
    /// The tree cannot be read.
    unread: bool,
    answers: Vec<(([u64; NAME_WORDS], [u64; CREDENTIAL_WORDS]), u64, bool)>,
    acts: Vec<(([u64; NAME_WORDS], [u64; CREDENTIAL_WORDS]), u32, [u64; KEY_WORDS])>,
    held: [u64; KEY_WORDS],
    code: CodePlace,
}

impl Gate for Stand {
    fn code_place(&self) -> CodePlace {
        self.code
    }
    fn state(&mut self) -> u32 {
        self.state
    }
    fn login(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS]) -> u32 {
        self.logins.push((user, credential));
        self.replies.pop_front().unwrap_or(status::REFUSED)
    }
    fn first(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS], code: u64) -> u32 {
        self.firsts.push((user, credential, code));
        self.replies.pop_front().unwrap_or(status::REFUSED)
    }
    fn end(&mut self) -> bool {
        self.ended += 1;
        if self.stuck > 0 {
            self.stuck -= 1;
            return false;
        }
        true
    }
    fn waiting_usb(&mut self, past: &[u64], ports: &[(u32, u64)]) -> Result<Option<WaitingUsb>, TreeError> {
        if self.unread {
            return Err(TreeError::Contended);
        }
        if self.restless && past.contains(&self.usb[0].claim) {
            self.usb[0].claim += 100;
        }
        let mut left = self.usb.iter().filter(|d| !past.contains(&d.claim));
        Ok(left.clone().find(|d| !ports.contains(&d.port())).or_else(|| left.next()).copied())
    }
    fn answer_usb(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS], claim: u64, yes: bool) -> u32 {
        self.answers.push(((user, credential), claim, yes));
        self.replies.pop_front().unwrap_or(status::REFUSED)
    }
    fn ssh_key(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS], act: u32, key: [u64; KEY_WORDS]) -> [u64; KEY_REPLY_WORDS] {
        self.acts.push(((user, credential), act, key));
        let mut reply = [0; KEY_REPLY_WORDS];
        reply[0] = self.replies.pop_front().unwrap_or(status::REFUSED).into();
        reply[1..].copy_from_slice(&self.held);
        reply
    }
}

/// A waiting device as the kernel's tree lists it.
fn waiting(claim: u64, functions: &str, name: &str) -> WaitingUsb {
    let words: Vec<_> = (0..1024).map(|_| std::sync::atomic::AtomicU64::new(0)).collect();
    let w = Writer::init(Region::from_atomics(&words), Class::Public).unwrap();
    w.rebuild(|b| {
        let usb = b.dir(NodeId::ROOT, "usb")?;
        let hc = b.dir(usb, "hc0")?;
        let d = b.dir(hc, "dev0")?;
        for (path, v) in [("claim", claim), ("standing", WaitingUsb::STANDING), ("vendor", 0x0781), ("product", 0x5567), ("root_port", 2)] {
            b.u64(d, path, v)?;
        }
        for (path, room, text) in [("functions", 88, functions), ("maker", 24, "SanDisk"), ("name", 24, name)] {
            b.string(d, path, room, text)?;
        }
        Ok(())
    })
    .unwrap();
    Inspector::new(Region::from_atomics(&words), None).unwrap().waiting_usb(&[], &[]).unwrap().unwrap()
}

/// `n` devices, each on its own port from 1, with its port for a claim.
fn on_ports(n: u64) -> Vec<WaitingUsb> {
    (1..=n).map(|port| WaitingUsb { root_port: port, ..waiting(port, "storage", "a") }).collect()
}

fn with_usb(chunks: &[&[u8]], usb: Vec<WaitingUsb>, replies: &[u32]) -> Service<Con, Stand> {
    let mut s = gated(typed(chunks), state::LOCKED, replies);
    s.gate.usb = usb;
    s.locked_loop();
    s
}

/// What the person reads is the kernel's words, then the device's own in quotes.
///
/// Mutants `termd-usb-name-unquoted`, `termd-usb-asked-again`.
#[test]
fn waiting_device_is_asked_about_before_the_login() {
    let usb = vec![waiting(7, "keyboard, storage", "A\"\nlogin: x")];
    let s = with_usb(&[&[SAK], b"yes\r", b"root\rthe words\r", b"bob\rpw\r"], usb, &[status::DONE, status::STARTED]);
    assert_eq!(s.gate.answers, [(asked(b"root", b"the words"), 7, true)]);
    assert_eq!(s.gate.logins, [asked(b"bob", b"pw")], "then the login, though the tree still lists the device");
    assert_eq!(s.mode, Mode::Session);
    let out = shown(&s);
    assert!(out.contains("what it can do: keyboard, storage\n"), "{out}");
    assert!(out.contains("USB 0, port 2\n"), "{out}");
    assert!(out.contains("what it says it is: \"SanDisk A??login: x\" (0781:5567)\n"), "it cannot leave its quotes or its line: {out}");
    assert!(out.contains("administrator: root\r\npassphrase: \r\n"), "{out}");
    assert!(out.contains("Your yes is taken. The device is read once more"), "{out}");
    assert!(!out.contains("the words"));
}

/// Mutants `termd-usb-anything-is-yes`, `termd-usb-later-is-all`.
#[test]
fn only_yes_allows_and_enter_is_later() {
    let two = || vec![waiting(7, "storage", "a"), waiting(8, "storage", "b")];
    let s = with_usb(&[&[SAK], b"no\rroot\rpw\r", b"yes\rroot\rpw\r"], two(), &[status::DONE, status::DONE]);
    let answers: Vec<_> = s.gate.answers.iter().map(|a| (a.1, a.2)).collect();
    assert_eq!(answers, [(7, false), (8, true)]);
    assert!(shown(&s).contains("Refused until it is unplugged"));

    let s = with_usb(&[&[SAK], b"y\r", b"si\r", b"\r", b"\r", b"bob\rpw\r"], two(), &[status::STARTED]);
    assert!(s.gate.answers.is_empty(), "nothing but yes is a yes");
    assert_eq!(s.gate.logins, [asked(b"bob", b"pw")], "after every device was left for later");
    assert_eq!(shown(&s).matches("yes, no, or Enter to decide later").count(), 4);

    let s = with_usb(&[&[SAK], b"\r", b"yes\rroot\rpw\r"], two(), &[status::DONE]);
    assert_eq!((s.gate.answers[0].1, s.gate.answers.len()), (8, 1), "Enter goes to the next one");
    assert_eq!(shown(&s).matches("A USB device waits").count(), 2, "and none is asked about twice");

    let s = with_usb(&[&[SAK], b"\r", b"\r", &[SAK]], two(), &[]);
    assert_eq!(shown(&s).matches("A USB device waits").count(), 3, "the key again asks again");

    let s = with_usb(&[&[SAK], b"yes\r\x03"], two(), &[]);
    assert!(s.gate.answers.is_empty(), "^C answers nothing");
    assert_eq!(s.mode, Mode::Locked);
}

/// **A device that leaves and comes back all the time does not keep the person from the others.**
///
/// Mutant `termd-usb-port-not-kept`.
#[test]
fn restless_device_takes_one_turn() {
    let mut s = gated(typed(&[&[SAK], b"\r", b"yes\rroot\rpw\r"]), state::LOCKED, &[status::DONE]);
    (s.gate.usb, s.gate.restless) = (on_ports(2), true);
    s.locked_loop();
    let answers: Vec<_> = s.gate.answers.iter().map(|a| (a.1, a.2)).collect();
    assert_eq!(answers, [(2, true)], "after Enter comes the one on the other port: {}", shown(&s));
}

/// **A prompt that goes on to the login while devices still wait says so.**
///
/// Mutant `termd-usb-rest-not-told`.
#[test]
fn devices_past_the_limit_are_told() {
    let mut typed: Vec<&[u8]> = vec![&[SAK]];
    typed.extend([&b"\r"[..]; 15]);
    typed.push(b"bob\rpw\r");
    for (n, more) in [(15, 0), (16, 1)] {
        let s = with_usb(&typed, on_ports(n), &[status::STARTED]);
        assert_eq!(shown(&s).matches("A USB device waits").count(), 15, "{n}");
        assert_eq!(shown(&s).matches("More USB devices wait").count(), more, "{n}");
        assert_eq!(s.gate.logins, [asked(b"bob", b"pw")], "{n}: the login comes all the same");
    }
}

/// Mutant `termd-usb-unread-not-told`.
#[test]
fn unread_usb_list_is_told_and_the_login_comes() {
    let mut s = gated(typed(&[&[SAK], b"bob\rpw\r"]), state::LOCKED, &[status::STARTED]);
    (s.gate.usb, s.gate.unread) = (vec![waiting(7, "storage", "a")], true);
    s.locked_loop();
    assert_eq!(shown(&s).matches("The list of USB devices could not be read").count(), 1);
    assert_eq!(s.gate.logins, [asked(b"bob", b"pw")]);
}

/// **Who types a name and a passphrase from habit, not reading the question, does not see them.**
///
/// Mutants `termd-usb-echoes-anything`, `termd-usb-stray-is-later`, `termd-usb-echoes-after-stray`, `termd-usb-erases-after-stray`.
#[test]
fn login_typed_at_the_usb_question_is_not_shown() {
    for chunks in [&[&[SAK][..], b"bob\rpw\r"][..], &[&[SAK][..], b"bob\r", b"pw\r"][..], &[&[SAK][..], b"b", b"ob\r", b"p", b"w\r"][..]] {
        let s = with_usb(chunks, vec![waiting(7, "storage", "a")], &[]);
        let out = shown(&s);
        assert!(!out.contains("pw") && !out.contains("bob"), "{out}");
        assert_eq!(out.matches("yes, no, or Enter to decide later").count(), 3, "asked again, not left for later: {out}");
        assert!(s.gate.answers.is_empty() && s.gate.logins.is_empty());
    }
    let s = with_usb(&[&[SAK], b"yesterday\r"], vec![waiting(7, "storage", "a")], &[]);
    assert!(!shown(&s).contains("yest") && !shown(&s).contains("administrator: "), "yes and more is no yes");
    // What follows the first stray byte is not shown, not even the letters of an answer.
    for (typed, seen) in [("xyes\r", ""), ("nxo\r", "n"), ("yoes\r", "y"), ("yx\x7f\x7fno\r", "y")] {
        let s = with_usb(&[&[SAK], typed.as_bytes()], vec![waiting(7, "storage", "a")], &[]);
        assert!(shown(&s).contains(&format!("decide later: {seen}\r\nyes, no, or Enter to decide later: ")), "{typed:?}: {:?}", shown(&s));
    }
}

/// The size a session's program left says nothing about the screen.
///
/// Mutants `termd-prompt-keeps-the-screen`, `termd-prompt-trusts-the-size`.
#[test]
fn prompt_starts_on_a_clean_screen() {
    let mut s = gated(typed(&[&[SAK], &[SAK]]), state::LOCKED, &[]);
    s.gate.usb = vec![waiting(7, "storage", "a")];
    s.set_size(80, 1);
    s.locked_loop();
    let (out, clean) = (shown(&s), format!("\x1bc{}", "\n".repeat(200)));
    assert_eq!(out.matches(&format!("{clean}\nA USB device waits")).count(), 2, "{out:?}");
}

/// Mutants `termd-usb-refusal-forgets`, `termd-usb-containment-not-said`.
#[test]
fn unanswered_device_is_asked_about_again() {
    for (rc, text) in [(status::REFUSED, "Wrong name or passphrase"), (status::NOT_ALLOWED, "not an administrator"), (status::CONTAINED, "no yes counts"), (status::NOT_NOW, "Not possible now")] {
        let s = with_usb(&[&[SAK], b"yes\rroot\rbad\r"], vec![waiting(7, "storage", "a")], &[rc]);
        let out = shown(&s);
        assert!(out.contains(text), "{rc}: {out}");
        assert!(!out.contains("Your yes is taken"), "{rc}: {out}");
        assert_eq!(out.matches("A USB device waits").count(), 2, "{rc}: {out}");
    }
    let s = with_usb(&[&[SAK], b"yes\rroot\rpw\r"], vec![waiting(7, "storage", "a")], &[status::GONE]);
    assert!(shown(&s).contains("That device left"));
    assert_eq!(shown(&s).matches("A USB device waits").count(), 1);
}

/// The terminal says where the code is on this board, in the words the SSH server uses.
///
/// Mutants `termd-usb-contained-place-fixed`, `termd-usb-allowed-place-fixed`.
#[test]
fn terminal_tells_code_place() {
    for (screen, wired) in [(false, false), (false, true), (true, false), (true, true)] {
        let code = CodePlace { screen, wired };
        for (rc, text) in [(status::CONTAINED, code.contained_usb()), (status::DONE, code.allowed_usb())] {
            let mut s = gated(typed(&[&[SAK], b"yes\rroot\rpw\r"]), state::LOCKED, &[rc]);
            (s.gate.usb, s.gate.code) = (vec![waiting(7, "keyboard", "a")], code);
            s.locked_loop();
            assert!(shown(&s).contains(&format!("\n{text}.\n")), "{code:?} {rc}: {}", shown(&s));
        }
    }
}

const KEY_LINE: &[u8] = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f alice@laptop";
const KEY_PRINT: &str = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA";

fn with_keys(line: &[u8], held: [u8; 32], replies: &[u32]) -> Service<Con, Stand> {
    let (a, b) = line.split_at(line.len().min(50));
    let mut s = gated(typed(&[&[SAK], b"?\r", a, b, b"\ralice\rpw\r"]), state::LOCKED, replies);
    s.ssh_keys = true;
    s.gate.held = pack_key(&held);
    s.locked_loop();
    s
}

#[test]
fn key_is_set_shown_and_removed_with_passphrase() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let s = with_keys(KEY_LINE, key, &[status::DONE]);
    assert_eq!(s.gate.acts, [(asked(b"alice", b"pw"), key_act::SET, pack_key(&key))]);
    assert_eq!(shown(&s).matches(KEY_PRINT).count(), 2, "before the passphrase and when it is kept: {}", shown(&s));
    let s = with_keys(b"show", key, &[status::DONE]);
    assert_eq!(s.gate.acts, [(asked(b"alice", b"pw"), key_act::SHOW, [0; KEY_WORDS])]);
    assert!(shown(&s).contains(KEY_PRINT));
    assert!(!shown(&with_keys(b"show", key, &[status::REFUSED])).contains(KEY_PRINT), "not without the passphrase");
    assert!(shown(&with_keys(b"show", [0; 32], &[status::DONE])).contains("no key set"));
    let s = with_keys(b"remove", [0; 32], &[status::DONE]);
    assert_eq!(s.gate.acts, [(asked(b"alice", b"pw"), key_act::REMOVE, [0; KEY_WORDS])]);
    assert!(shown(&s).contains("Removed."));
    assert!(s.gate.logins.is_empty());
}

/// Mutant `termd-key-removal-assumed`.
#[test]
fn removal_is_told_only_when_done() {
    for (rc, text) in [(status::NOT_KEPT, "NOT DONE: the disk or the TPM failed"), (status::CONTAINED, "takes no new key"), (status::UNCONFIRMED, "NOT DONE: the disk did not confirm"), (status::NOT_NOW, "Not possible now"),
                       (status::NOT_ALLOWED, "Only the user this device made"), (status::REFUSED, "Wrong name or passphrase")] {
        let out = shown(&with_keys(b"remove", [0; 32], &[rc]));
        assert!(out.contains(text), "{rc}: {out}");
        assert!(!out.contains("Removed."), "{rc}: {out}");
    }
}

/// **A disk that never confirms a write takes no new key beside an old one, and the person hears the way out.**
///
/// Mutant `termd-key-set-only-again`.
#[test]
fn unkept_key_says_remove_first() {
    let way = "remove the key first and then set the new one";
    assert!(shown(&with_keys(KEY_LINE, [0; 32], &[status::NOT_KEPT])).contains(way));
    assert!(!shown(&with_keys(b"remove", [0; 32], &[status::NOT_KEPT])).contains(way));
}

#[test]
fn what_is_no_key_is_not_sent() {
    let s = with_keys(b"ssh-rsa AAAAB3NzaC1yc2E alice@laptop", [0; 32], &[]);
    assert!(s.gate.acts.is_empty());
    assert!(shown(&s).contains("not an ssh-ed25519 public key"));
    let mut s = gated(typed(&[&[SAK], b"?bob\rpw\r"]), state::LOCKED, &[status::STARTED]);
    s.locked_loop();
    assert_eq!(s.gate.logins, [asked(b"bob", b"pw")], "a build with no such key does not offer it");
    assert!(!shown(&s).contains('?'));
}

fn typed(chunks: &[&[u8]]) -> Con {
    Con { script: chunks.iter().map(|c| Beat::Typed(c.to_vec())).collect(), ..Con::default() }
}

fn gated(con: Con, st: u32, replies: &[u32]) -> Service<Con, Stand> {
    let mut s = Service::with_gate(con, Stand { state: st, replies: replies.iter().copied().collect(), ..Stand::default() });
    s.sak_serial = SAK;
    s.gate_up();
    s
}

fn asked(name: &[u8], pass: &[u8]) -> ([u64; NAME_WORDS], [u64; CREDENTIAL_WORDS]) {
    (pack_name(name).unwrap(), pack_credential(&credential(name, pass)))
}

fn shown(s: &Service<Con, Stand>) -> String {
    String::from_utf8_lossy(&s.con.shown).into_owned()
}

#[test]
fn the_mode_follows_the_login_services_state() {
    assert_eq!(gated(Con::default(), state::OPEN, &[]).mode, Mode::Open);
    assert_eq!(gated(Con::default(), state::LOCKED, &[]).mode, Mode::Locked);
    assert_eq!(gated(Con::default(), state::SESSION, &[]).mode, Mode::Session);
    assert!(!gated(Con::default(), state::OPEN, &[]).guarded());
}

/// `login_call_withheld`: the call right is held only on a gated console. `NoGate` never locks or ends the console the component manager started the shell on.
/// On a gated console an unreachable service is `LOCKED` (`LoginGate`): the wait reads nothing, the server ends, and the component manager restarts it.
///
/// **Canary.** Let `NoGate` answer `LOCKED`: the first assertion is red; let the
/// gated console open when the service is silent: the second is.
#[test]
fn a_console_with_no_login_right_is_never_locked_and_a_silent_service_locks_a_gated_one() {
    let mut open = Service::new(Con::default());
    open.gate_up();
    open.locked_loop();
    assert!(!open.guarded() && !open.locked(), "no right to ask, no gate");
    assert!(open.con.shown.is_empty(), "nothing drawn over the shell's console");

    let mut shut = gated(Con::default(), state::LOCKED, &[]);
    shut.locked_loop();
    assert!(shut.locked(), "gated and unanswered: the console stays shut and the server ends");
}

/// **Canary.** Feed the line discipline from the locked wait: the junk typed
/// before the key is the first line the new session reads.
#[test]
fn a_locked_console_drops_what_is_typed_until_the_key_and_logs_a_user_in() {
    let mut s = gated(typed(&[b"junk\r", &[b'x', SAK, b'a', b'l', b'i', b'c', b'e', b'\r'], b"pw\r"]), state::LOCKED, &[status::STARTED]);
    s.locked_loop();
    assert_eq!(s.mode, Mode::Session);
    assert_eq!(s.gate.logins, vec![asked(b"alice", b"pw")], "what came after the key, and only that, is the login");
    let out = shown(&s);
    assert!(out.contains("press Ctrl+Alt+Del (or ^]"), "{out}");
    assert!(out.contains("login: alice\r\npassphrase: \r\n"), "{out}");
    assert!(!out.contains("pw") && !out.contains("junk"), "neither the passphrase nor the junk is ever shown: {out}");
    assert_eq!(s.d.line(), b"", "the discipline saw none of it");
}

/// A device with no user: the prompt asks for its code, a name and the passphrase twice, and offers no login.
///
/// **Canary.** Mutant `termd-first-user-no-code`: the code asked of the service is 0.
#[test]
fn no_user_asks_for_code() {
    let code = azos_login::parse_code(b"NKQ4-088T-KD0B").unwrap();
    let mut s = gated(typed(&[&[SAK], b"nkq4-088t-kd0b\ralice\rlong enough\rlong enough\r"]), state::FIRST_USER, &[status::STARTED]);
    assert!(s.locked());
    s.locked_loop();
    assert_eq!(s.mode, Mode::Session);
    let (name, cred) = asked(b"alice", b"long enough");
    assert_eq!(s.gate.firsts, vec![(name, cred, code)]);
    assert!(s.gate.logins.is_empty());
    let out = shown(&s);
    assert!(out.contains("device code: nkq4-088t-kd0b\r\nnew user: alice\r\npassphrase: \r\npassphrase again: \r\n"), "{out}");
    assert!(!out.contains("long enough"));
}

#[test]
fn short_code_makes_no_user() {
    for (line, text) in [
        (&b"NKQ4\ralice\rlong enough\rlong enough\r"[..], "12 letters"),
        (b"NKQ4-088T-KD0B\ralice\rshort\rshort\r", "8 characters"),
        (b"NKQ4-088T-KD0B\ralice\rlong enough\rlong enoughh\r", "differ"),
    ] {
        let mut s = gated(typed(&[&[SAK], line]), state::FIRST_USER, &[]);
        s.locked_loop();
        assert!(s.gate.firsts.is_empty(), "{text}");
        assert!(shown(&s).contains(text), "{}", shown(&s));
        assert_eq!(s.mode, Mode::Locked);
    }
    let mut s = gated(typed(&[&[SAK], b"NKQ4-088T-KD0B\ralice\rlong enough\rlong enough\r"]), state::FIRST_USER, &[status::REFUSED]);
    s.locked_loop();
    assert!(shown(&s).contains("Wrong device code"));
    assert_eq!(s.mode, Mode::Locked);
}

/// A first user the disk did not confirm is not told as one that was not written.
///
/// Mutant `termd-unconfirmed-user-not-told`.
#[test]
fn unconfirmed_first_user_is_told() {
    let asked = || typed(&[&[SAK], b"NKQ4-088T-KD0B\ralice\rlong enough\rlong enough\r"]);
    for (rc, text, not) in [(status::UNCONFIRMED, "did not confirm it", "could not write the user"), (status::NOT_READY, "could not write the user", "did not confirm it")] {
        let mut s = gated(asked(), state::FIRST_USER, &[rc]);
        s.locked_loop();
        assert!(shown(&s).contains(text) && !shown(&s).contains(not), "{rc}: {}", shown(&s));
        assert_eq!(s.mode, Mode::Locked);
    }
}

/// **Canary.** Treat any reply as success: the first attempt starts a session.
#[test]
fn a_refusal_asks_again_and_giving_up_locks_the_console() {
    let mut s = gated(typed(&[&[SAK], b"alice\rbad\r", b"bob\rgood\r"]), state::LOCKED, &[status::REFUSED, status::STARTED]);
    s.locked_loop();
    assert_eq!(s.gate.logins, vec![asked(b"alice", b"bad"), asked(b"bob", b"good")]);
    assert!(shown(&s).contains("Login incorrect"));
    assert_eq!(s.mode, Mode::Session);

    let mut s = gated(typed(&[&[SAK], b"alice\x03"]), state::LOCKED, &[]);
    s.locked_loop();
    assert!(s.gate.logins.is_empty());
    assert_eq!(s.mode, Mode::Locked);
    assert_eq!(shown(&s).matches("press Ctrl+Alt+Del").count(), 2, "the banner again, then the console is unreadable");
}

#[test]
fn every_status_has_its_message_and_only_started_logs_in() {
    for (rc, text) in [(status::NOT_NOW, "not available now"), (status::NOT_READY, "cannot verify"), (status::NO_SESSION, "did not start")] {
        let mut s = gated(typed(&[&[SAK], b"alice\rpw\r"]), state::LOCKED, &[rc]);
        s.locked_loop();
        assert!(shown(&s).contains(text), "{rc}: {}", shown(&s));
        assert_eq!(s.mode, Mode::Locked);
    }
}

/// **Canary.** Push the chunk into the discipline before looking for the key:
/// `d.held()` is non-zero afterwards.
#[test]
fn the_serial_key_ends_the_session_and_takes_the_input() {
    let mut s = gated(typed(&[&[b'l', b's', SAK, b'b', b'o', b'b', b'\r', b'p', b'w', b'\r']]), state::SESSION, &[status::STARTED]);
    assert_eq!(s.mode, Mode::Session);
    let e = unpack_event(&s.read_event(WAIT_FOREVER)).unwrap();
    assert_eq!(e.kind, Kind::Timeout, "the reader is told nothing: it is gone");
    assert_eq!(s.gate.ended, 1, "the session ended first");
    assert_eq!(s.gate.logins, vec![asked(b"bob", b"pw")]);
    assert_eq!(s.mode, Mode::Session);
    assert_eq!(s.d.held(), 0);
    assert_eq!(s.d.line(), b"", "the new terminal is a fresh one");
}

/// ^C is the raw job's own byte. The key still ends the session, takes the input before the discipline, and revokes the job's terminal.
///
/// **Canary.** Push the chunk into the discipline before looking for the key:
/// the job's read returns the bytes, including the key, and the session stays.
#[test]
fn the_serial_key_ends_a_session_whose_job_holds_the_terminal_raw() {
    use azos_term::Terminal;
    let mut s = gated(typed(&[&[b'a', 0x03, SAK, b'b', b'o', b'b', b'\r', b'p', b'w', b'\r']]), state::SESSION, &[status::STARTED]);
    assert!(s.lend_job(9).get().is_some());
    s.set_foreground(9);
    s.caller = 9;
    s.set_mode(true);
    let e = unpack_event(&s.read_event(WAIT_FOREVER)).unwrap();
    assert_eq!(e.kind, Kind::Timeout, "the key took the input from the raw job");
    assert_eq!(s.gate.ended, 1);
    assert_eq!(s.gate.logins, vec![asked(b"bob", b"pw")]);
    assert_eq!(s.con.revoked, [1009], "the raw job's terminal outlived the session");
}

/// No prompt while that shell is still there: it could draw over the prompt or read it. The next key asks the service to end the session again.
///
/// **Canary.** Ignore the result of `Gate::end` in `take_over`: the first
/// read draws the prompt and the stuck session's user is logged out of the
/// screen while the shell runs on.
#[test]
fn a_shell_that_does_not_stop_keeps_the_session_and_gets_no_prompt() {
    let mut s = gated(typed(&[&[SAK, b'b', b'o', b'b', b'\r', b'p', b'w', b'\r'], &[SAK, b'b', b'o', b'b', b'\r', b'p', b'w', b'\r']]), state::SESSION, &[status::STARTED]);
    s.gate.stuck = 1;
    let e = unpack_event(&s.read_event(WAIT_FOREVER)).unwrap();
    assert_eq!(e.kind, Kind::Timeout);
    assert_eq!(s.gate.ended, 1);
    assert_eq!(s.mode, Mode::Session, "the session is still the last user's");
    assert!(!shown(&s).contains("login:"), "no prompt was drawn");
    assert!(shown(&s).contains("did not stop"), "the person is told");
    assert!(s.gate.logins.is_empty(), "nothing typed was taken for a login");
    // The next key tries again and, the shell gone, the prompt takes the input.
    let e = unpack_event(&s.read_event(WAIT_FOREVER)).unwrap();
    assert_eq!(e.kind, Kind::Timeout);
    assert_eq!(s.gate.ended, 2);
    assert_eq!(s.gate.logins, vec![asked(b"bob", b"pw")]);
}

/// **Canary.** Set the mode to `Locked` without looking at the result: the
/// first key draws the prompt with the session recorded and `ended` is 1.
#[test]
fn a_hung_up_session_that_does_not_stop_waits_for_the_key_before_the_prompt() {
    let mut s = gated(typed(&[b"typing that is dropped", &[SAK]]), state::SESSION, &[]);
    s.gate.stuck = 1;
    assert!(s.session_ended());
    assert_eq!(s.gate.ended, 2, "asked again at the key");
    assert_eq!(s.mode, Mode::Locked);
    assert!(!shown(&s).contains("login:"), "the prompt is the caller's, after the end");
    // A console that cannot be read while the shell is stuck: the caller ends.
    let mut s = gated(typed(&[]), state::SESSION, &[]);
    s.gate.stuck = 5;
    assert!(!s.session_ended());
    assert_eq!(s.mode, Mode::Session);
}

/// **Canary.** Look for the key in `Open` mode: the byte never reaches the line.
#[test]
fn without_a_gate_the_serial_byte_is_ordinary_input() {
    let mut s = Service::new(typed(&[&[b'a', SAK, b'b']]));
    s.sak_serial = SAK;
    s.set_mode(true);
    let e = unpack_event(&s.read_event(WAIT_FOREVER)).unwrap();
    assert_eq!(e.kind, Kind::Bytes);
    assert_eq!(e.inline(), &[b'a', SAK, b'b'], "the byte reaches a raw client like any other");
}

#[repr(align(64))]
struct RingMem([u8; REGION_BYTES]);

/// The caller keeps the box for as long as the ring.
fn ring_in(mem: &mut RingMem) -> SpscRing<'static> {
    // SAFETY: the caller's box, which only the ring touches.
    let map = unsafe { SharedMap::from_mapping(mem.0.as_mut_ptr() as usize, REGION_BYTES) }.unwrap();
    SpscRing::new(map, RING_CAP).unwrap()
}

struct Keys {
    ring: SpscRing<'static>,
    _mem: Box<RingMem>,
}

impl Keys {
    fn new() -> Keys {
        let mut mem = Box::new(RingMem([0; REGION_BYTES]));
        let ring = ring_in(&mut mem);
        ring.init();
        Keys { ring, _mem: mem }
    }

    fn word(code: u16, value: u32) -> u64 {
        pack(EV_KEY, code, value)
    }

    fn send(&self, code: u16, value: u32) {
        assert!(!matches!(self.ring.try_push(Self::word(code, value)), RingStep::Blocked));
    }

    fn chord(&self) {
        for (c, v) in [(KEY_LEFTCTRL, 1), (KEY_LEFTALT, 1), (KEY_DELETE, 1), (KEY_DELETE, 0), (KEY_LEFTALT, 0), (KEY_LEFTCTRL, 0)] {
            self.send(c, v);
        }
    }
}

/// **Canary.** Encode the chord as the Delete sequence and let it through: the
/// line discipline holds `ESC [ 3 ; 7 ~` and the gate is not asked to end.
#[test]
fn the_keyboard_chord_ends_the_session_and_takes_the_input() {
    let k = Keys::new();
    let mut s = gated(typed(&[b"carol\rpw\r"]), state::SESSION, &[status::STARTED]);
    s.inp = Some(Input::new(event_ring(k.ring.base()), None));
    k.chord();
    let e = unpack_event(&s.read_event(WAIT_FOREVER)).unwrap();
    assert_eq!(e.kind, Kind::Timeout);
    assert_eq!(s.gate.ended, 1);
    assert_eq!(s.gate.logins, vec![asked(b"carol", b"pw")]);
    assert_eq!(s.d.held(), 0);
}

/// **Canary.** Drop the Alt test: Ctrl+Del takes the console.
#[test]
fn only_the_whole_chord_is_the_key() {
    let k = Keys::new();
    let mut s = gated(typed(&[b"x\r"]), state::SESSION, &[]);
    s.set_mode(true);
    s.inp = Some(Input::new(event_ring(k.ring.base()), None));
    k.send(KEY_DELETE, 1);
    k.send(KEY_DELETE, 0);
    k.send(KEY_LEFTCTRL, 1);
    k.send(KEY_DELETE, 1);
    k.send(KEY_DELETE, 0);
    k.send(KEY_LEFTCTRL, 0);
    k.send(KEY_LEFTALT, 1);
    k.send(KEY_DELETE, 1);
    k.send(KEY_DELETE, 0);
    k.send(KEY_LEFTALT, 0);
    let e = unpack_event(&s.read_event(0)).unwrap();
    assert_eq!(e.kind, Kind::Bytes, "the Delete sequences reach a raw client");
    assert_eq!(s.gate.ended, 0);
    assert_eq!(s.mode, Mode::Session);
}

#[test]
fn the_chord_restarts_the_prompt_and_other_keys_are_ignored() {
    let k = Keys::new();
    let mut con = Con { ring: Some(k.ring), ..Con::default() };
    // "al", an arrow key, the chord (one event per wait), then the whole login.
    con.script.push_back(Beat::Typed(b"al".to_vec()));
    con.script.push_back(Beat::Key(Keys::word(KEY_UP, 1)));
    for (c, v) in [(KEY_LEFTCTRL, 1), (KEY_LEFTALT, 1), (KEY_DELETE, 1)] {
        con.script.push_back(Beat::Key(Keys::word(c, v)));
    }
    con.script.push_back(Beat::Typed(b"bob\rpw\r".to_vec()));
    let mut s = gated(con, state::LOCKED, &[status::STARTED]);
    s.inp = Some(Input::new(event_ring(k.ring.base()), None));
    s.secure_prompt();
    assert_eq!(s.gate.logins, vec![asked(b"bob", b"pw")], "the \"al\" typed before the chord is forgotten, the arrow key typed nothing");
    assert_eq!(shown(&s).matches("login: ").count(), 2, "the prompt was drawn again");
}

/// **Canary.** Drop the `end_lend` of `end_session`: the revoked assertion is
/// red.
#[test]
fn the_end_of_a_session_revokes_the_terminal_lent_to_its_job() {
    use azos_term::Terminal;
    let mut s = gated(Con::default(), state::SESSION, &[]);
    assert!(s.lend_job(9).get().is_some());
    s.set_foreground(9);
    assert!(s.session_ended());
    assert_eq!(s.con.revoked, [1009], "the job's terminal outlived the session");
    assert_eq!(s.lent, None);
}

/// Lookup by name (`CAP_INFO_ENDPOINT`): a right the row grants but the server does not hold locks the console. Only a right the row does not grant at all opens it.
/// A held right asks the service, and a service that does not answer keeps it locked.
///
/// **Canary.** Make `gate_state` answer `OPEN` for `Missing`: the first
/// assertion is red.
#[test]
fn a_login_right_granted_and_not_held_locks_the_console() {
    use crate::service::{gate_state, LoginRight};
    use azos_abi::error::Status;
    assert_eq!(gate_state(LoginRight::Missing, |_| panic!("asked a service it cannot reach")), state::LOCKED);
    assert_eq!(gate_state(LoginRight::NotGranted, |_| panic!("asked with no right")), state::OPEN);
    assert_eq!(gate_state(LoginRight::Held(7), |ep| (ep == 7).then_some(state::SESSION)), state::SESSION);
    assert_eq!(gate_state(LoginRight::Held(7), |_| None), state::LOCKED, "a silent service");
    assert_eq!(LoginRight::of(7), LoginRight::Held(7));
    assert_eq!(LoginRight::of(Status::NotFound.to_syscall_ret() as isize), LoginRight::NotGranted);
    assert_eq!(LoginRight::of(Status::CapStale.to_syscall_ret() as isize), LoginRight::Missing);
    assert_eq!(LoginRight::of(Status::Invalid.to_syscall_ret() as isize), LoginRight::Missing, "a failed lookup is not \"no gate\"");
}
