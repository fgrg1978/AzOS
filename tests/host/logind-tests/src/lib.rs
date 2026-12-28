// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[path = "../../../../userspace/services/logind/src/daemon.rs"]
pub mod daemon;
pub mod enroll;

#[cfg(test)]
mod credential {
    use azos_login::*;

    /// RFC 7914 section 11: the stretch is PBKDF2-HMAC-SHA256, not a look-alike.
    /// **Canary.** Start the loop at 2 rounds: the second vector is red.
    #[test]
    fn pbkdf2_matches_the_published_vectors() {
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(pbkdf2_sha256(b"password", b"salt", 1)), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
        assert_eq!(hex(pbkdf2_sha256(b"password", b"salt", 2)), "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
        assert_eq!(hex(pbkdf2_sha256(b"password", b"salt", 4096)), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    }

    /// **Canary.** Leave the user out of the salt: "another user" finds the same credential.
    #[test]
    fn the_credential_follows_user_and_passphrase() {
        let base = credential(b"alice", b"correct horse");
        assert_eq!(base, credential(b"alice", b"correct horse"));
        assert_ne!(base, credential(b"bob", b"correct horse"), "another user");
        assert_ne!(base, credential(b"alice", b"correct horsf"), "another passphrase");
        assert_ne!(base, credential(b"alice", b"correct horse "), "a trailing blank counts");
        assert_ne!(base, [0u8; 32]);
    }

    #[test]
    fn names_and_credentials_round_trip_through_the_words() {
        let w = pack_name(b"alice").unwrap();
        let mut b = [0u8; NAME_MAX];
        let n = unpack_name(&w, &mut b);
        assert_eq!(&b[..n], b"alice");
        assert_eq!(pack_name(b"sixteen-bytes-ok").map(|w| { let mut b = [0u8; NAME_MAX]; let n = unpack_name(&w, &mut b); b[..n].to_vec() }),
                   Some(b"sixteen-bytes-ok".to_vec()));
        assert!(pack_name(b"seventeen-bytes-x").is_none(), "wider than the kernel's name field");
        assert!(pack_name(b"a\0b").is_none(), "a NUL ends a name");
        let c = credential(b"alice", b"pw");
        assert_eq!(unpack_credential(&pack_credential(&c)), c);
    }
}

#[cfg(test)]
mod code_place {
    use azos_login::CodePlace;

    fn contained(screen: bool, wired: bool) -> &'static str {
        CodePlace { screen, wired }.contained_usb()
    }

    /// Mutants `code-place-serial-forgotten`, `code-place-screen-promised`.
    #[test]
    fn contained_text_names_code_place() {
        assert!(contained(true, false).contains("the code that the screen or the serial line shows"));
        assert!(contained(false, false).contains("the code that the serial line shows") && !contained(false, false).contains("screen"));
        for screen in [false, true] {
            assert!(contained(screen, false).contains("plug the keyboard in again"));
        }
    }

    /// Mutants `code-place-wired-screen-unread`, `code-place-wired-none-unread`.
    #[test]
    fn wired_line_shows_no_code() {
        for screen in [false, true] {
            let text = contained(screen, true);
            assert!(text.contains("serial line leads to another device") && !text.contains("serial line shows"), "{text}");
            assert!(text.contains("the operator"), "what to do without a code: {text}");
        }
        assert!(contained(true, true).contains("the code that the screen shows"));
        let none = contained(false, true);
        assert!(none.contains("takes no new keyboard") && !none.contains("types"), "nobody is sent to look for a code: {none}");
    }

    /// Mutants `code-place-disk-serial-forgotten`, `code-place-disk-screen-promised`, `code-place-disk-wired-screen-unread`,
    /// `code-place-disk-wired-none-unread`.
    #[test]
    fn installer_names_code_place() {
        let told = |screen, wired| CodePlace { screen, wired }.disk_code();
        assert!(told(true, false).contains("a code on the screen or the serial line of this machine."));
        assert!(told(false, false).contains("a code on the serial line of this machine."));
        assert!(told(true, true).contains("a code on the screen of this machine, never on its serial line"));
        let none = told(false, true);
        assert!(none.contains("cannot take a yes") && none.contains("Install from a medium") && !none.contains("type that code"), "{none}");
    }

    /// Mutant `code-place-allowed-without-screen`.
    #[test]
    fn yes_code_needs_a_screen() {
        for (screen, told) in [(false, false), (true, true)] {
            assert_eq!(CodePlace { screen, wired: false }.allowed_usb().contains("the code shown there"), told);
        }
    }

    /// Mutants `termd-code-place-unread`, `sshd-code-place-unread`, `install-code-place-unread`,
    /// `sshd-usb-contained-own-words`.
    // covers: CONFIG_HMI_TRUSTED_PLANE test
    #[test]
    fn programs_read_the_board() {
        let place = "CodePlace { screen: azos_limits::HMI_TRUSTED_PLANE, wired: azos_limits::UART_CONSOLE_WIRED }";
        let sshd = include_str!("../../../../userspace/services/sshd/src/main.rs");
        let install = include_str!("../../../../userspace/services/install/src/main.rs");
        for source in [include_str!("../../../../userspace/services/termd/src/main.rs"), sshd, install] {
            assert!(source.contains(place));
        }
        assert!(install.contains(&format!("const CODE: &str = {place}.disk_code();")));
        assert!(sshd.contains("Ok(()) if yes => CODE_PLACE.allowed_usb(),"));
        assert!(sshd.contains("Err(outcome::NOT_READY) => CODE_PLACE.contained_usb(),"));
    }
}

#[cfg(test)]
mod enrolment {
    use crate::enroll::*;

    const SEED: [u8; 32] = [0x42; 32];

    fn name(s: &[u8]) -> [u8; 16] {
        let mut n = [0u8; 16];
        n[..s.len()].copy_from_slice(s);
        n
    }

    /// Pinned answer: a derivation change would lock out volumes already enrolled.
    /// **Canary.** Change a label of `login_public`: this is red.
    #[test]
    fn the_derivation_keeps_its_known_answer() {
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let v = verifier(&SEED, 1, &name(b"alice"), b"alice", b"correct horse").unwrap();
        assert_eq!(hex(v), "11e8d134d4040a60c94add237482696872b585d6a282220adb1a42d6c4b37a98");
    }

    /// The code the provisioning tool prints for this seed
    /// (`tests/host/gate-tools-tests/test_companion_pin_provision.py` pins the same) is the one the kernel asks for.
    #[test]
    fn label_code_is_the_kernels() {
        let want = azos_crypto::keystore::first_user_code(&boot_root(&SEED).unwrap());
        assert!(want.is_some());
        assert_eq!(azos_login::parse_code(b"NKQ4-088T-KD0B"), want);
        assert_eq!(azos_login::parse_code(b"nkq4 o88t kdob"), want, "case, blanks and O for 0");
        for bad in [&b"NKQ4-088T-KD0"[..], b"NKQ4-088T-KD0BB", b"NKQ4-088T-KD0U", b""] {
            assert_eq!(azos_login::parse_code(bad), None, "{bad:?}");
        }
        assert_eq!(azos_crypto::keystore::first_user_code(&[0u8; 32]), None, "no root, no code");
        // And what seals the record: the provisioning tool writes this one.
        let seal = azos_crypto::keystore::first_user_key(&boot_root(&SEED).unwrap(), azos_crypto::keystore::FIRST_USER_SEAL).unwrap();
        assert_eq!(seal.iter().map(|x| format!("{x:02x}")).collect::<String>(), "a8c72277878cf22958b142ef3ecb2ca023901fff3d3befc3708a5fbdf550f9b4");
    }

    /// The root is the keys module's label and the credential the login library's: what `login` computes.
    /// **Canary.** Use a different label for the root: the pinned root below is red.
    #[test]
    fn the_verifier_is_the_kernels_derivation_of_the_terminal_servers_credential() {
        let root = boot_root(&SEED).unwrap();
        let mut want = [0u8; 32];
        assert!(azos_crypto::hkdf::hkdf(b"azos board seed v1", &SEED, b"keystore", &mut want));
        assert_eq!(root, want);
        let cred = azos_login::credential(b"alice", b"pw");
        let v = verifier(&SEED, 1, &name(b"alice"), b"alice", b"pw").unwrap();
        assert_eq!(Some(v), azos_crypto::keystore::login_public(&root, 1, &name(b"alice"), &cred));
        assert_ne!(Some(v), verifier(&SEED, 2, &name(b"alice"), b"alice", b"pw"), "another account id");
        assert_ne!(Some(v), verifier(&[0x43; 32], 1, &name(b"alice"), b"alice", b"pw"), "another board");
        assert_eq!(verifier(&[0; 32], 1, &name(b"alice"), b"alice", b"pw"), None, "a board without a seed derives nothing");
    }
}

#[cfg(test)]
mod key_line {
    use azos_login::{fingerprint, parse_key_line};

    const LINE: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f alice@laptop";

    /// The answers are `ssh-keygen -lf`'s for the same line.
    ///
    /// Mutant `ssh-key-line-other-kind`.
    #[test]
    fn key_line_is_openssh_format() {
        let key = parse_key_line(LINE.as_bytes()).unwrap();
        assert_eq!(key, core::array::from_fn(|i| i as u8));
        assert_eq!(&fingerprint(&key), b"SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA");
        assert_eq!(parse_key_line(LINE.strip_suffix(" alice@laptop").unwrap().as_bytes()), Some(key), "the comment may be missing");
        let ecdsa_inside = LINE.replace("AAAAC3Nz", "AAAAC3Nx");
        for bad in [&LINE[..60], &LINE[12..], &LINE.replace("ssh-ed25519", "ssh-rsa"), &LINE.replace("AAAA", "AAA*"), &ecdsa_inside, "ssh-ed25519", ""] {
            assert_eq!(parse_key_line(bad.as_bytes()), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod reap_wait {
    use crate::daemon::{now_ns, ReapWait};
    use std::cell::Cell;

    /// Mutant `logind-reap-wait-page-clock`.
    #[test]
    fn stop_wait_ends_without_a_page_clock() {
        for page_has_clock in [true, false] {
            let t = Cell::new(1_000);
            let clock = || now_ns(if page_has_clock { t.get() } else { 0 }, || t.get());
            let wait = ReapWait::from(clock());
            t.set(5_000_000_999);
            assert!(!wait.is_over(clock()), "a shell has five seconds to stop");
            t.set(5_000_001_000);
            assert!(wait.is_over(clock()), "page clock: {page_has_clock}");
        }
        assert_eq!(now_ns(7, || unreachable!("a page with a clock costs no call")), 7);
    }

    /// Mutant `logind-reap-wait-no-call`.
    #[test]
    fn stop_wait_has_the_call_behind_the_page() {
        let main: String = include_str!("../../../../userspace/services/logind/src/main.rs").split_whitespace().collect();
        assert!(main.contains("letclock=||now_ns(sys::vdso_now_ns(),sys::uptime_ecall);"));
        assert_eq!(main.matches("vdso_now_ns").count(), 1);
        assert!(main.contains("ReapWait::from(clock())") && main.contains("wait.is_over(clock())"));
    }
}

#[cfg(test)]
mod service {
    use crate::daemon::{outcome, Daemon, Kernel};
    use azos_idl::{MsgDesc, Transport};
    use azos_login::*;
    use std::cell::RefCell;

    struct Stand {
        enrolled: bool,
        verdict: Result<u64, u32>,
        /// The answer to the question whether a first user can be made.
        may_make: Result<u64, u32>,
        made: Vec<([u64; NAME_WORDS], [u64; CREDENTIAL_WORDS], u64)>,
        spawn: Result<u32, isize>,
        verified: Vec<([u64; NAME_WORDS], [u64; CREDENTIAL_WORDS])>,
        started: Vec<Vec<u8>>,
        stopped: Vec<u32>,
        dropped: u32,
        /// What the kernel answers to an answer or a key.
        act: Result<(), u32>,
        answers: Vec<(u64, bool)>,
        keys: Vec<[u64; KEY_WORDS]>,
        gone: bool,
        stuck: bool,
        /// Locked account: verify fails for any credential.
        locked: Option<[u64; NAME_WORDS]>,
        said: Vec<String>,
    }

    impl Stand {
        fn new(enrolled: bool) -> Self {
            Stand {
                enrolled,
                verdict: Ok(1),
                may_make: Err(outcome::UNSUPPORTED),
                made: vec![],
                spawn: Ok(77),
                verified: vec![],
                started: vec![],
                stopped: vec![],
                dropped: 0,
                act: Ok(()),
                answers: vec![],
                keys: vec![],
                gone: false,
                stuck: false,
                locked: None,
                said: vec![],
            }
        }
    }

    impl Kernel for Stand {
        fn enrolled(&mut self) -> bool {
            self.enrolled
        }
        fn verify(&mut self, user: [u64; NAME_WORDS], credential: &[u64; CREDENTIAL_WORDS]) -> Result<u64, u32> {
            self.verified.push((user, *credential));
            if self.locked == Some(user) {
                return Err(1);
            }
            self.verdict
        }
        fn make_first(&mut self, user: [u64; NAME_WORDS], credential: &[u64; CREDENTIAL_WORDS], code: u64) -> Result<u64, u32> {
            if user == [0; NAME_WORDS] {
                return self.may_make;
            }
            self.made.push((user, *credential, code));
            self.verdict
        }
        fn start_session(&mut self, name: &[u8]) -> Result<u32, isize> {
            self.started.push(name.to_vec());
            self.spawn
        }
        fn drop_grant(&mut self) {
            self.dropped += 1;
        }
        fn answer_usb(&mut self, claim: u64, yes: bool) -> Result<(), u32> {
            self.answers.push((claim, yes));
            self.act
        }
        fn set_key(&mut self, key: [u64; KEY_WORDS]) -> Result<(), u32> {
            self.keys.push(key);
            self.act
        }
        fn key_of(&mut self, name: &[u8]) -> Option<[u64; KEY_WORDS]> {
            (name == b"alice").then(|| self.keys.last().copied().unwrap_or(HELD))
        }
        fn stop_session(&mut self, tid: u32) -> bool {
            self.stopped.push(tid);
            !self.stuck
        }
        fn session_gone(&mut self, _tid: u32) -> bool {
            self.gone
        }
        fn say(&mut self, line: &str) {
            self.said.push(line.to_string());
        }
    }

    struct Loop<'a>(&'a RefCell<Daemon<Stand>>);

    impl Transport for Loop<'_> {
        fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
            let req = *msg;
            let _ = LoginIdl::dispatch(&mut *self.0.borrow_mut(), &req, msg);
            Ok(())
        }
    }

    const HELD: [u64; KEY_WORDS] = [9; KEY_WORDS];

    fn reply(said: u32, key: [u64; KEY_WORDS]) -> [u64; KEY_REPLY_WORDS] {
        [said.into(), key[0], key[1], key[2], key[3]]
    }

    fn cred() -> [u64; CREDENTIAL_WORDS] {
        pack_credential(&credential(b"alice", b"pw"))
    }

    fn alice() -> [u64; NAME_WORDS] {
        pack_name(b"alice").unwrap()
    }

    /// **Canary.** Skip the `enrolled` check in `login`: the second assertion starts a session.
    #[test]
    fn with_nobody_enrolled_the_console_is_open_and_recorded() {
        let d = RefCell::new(Daemon::new(Stand::new(false)));
        assert_eq!(d.borrow().k.verified, vec![([0; NAME_WORDS], [0; CREDENTIAL_WORDS])], "one call with no name, the record");
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.state().unwrap(), state::OPEN);
        assert_eq!(c.login(alice(), cred()).unwrap(), status::NOT_NOW);
        assert!(d.borrow().k.started.is_empty());
        assert_eq!(d.borrow().k.verified.len(), 1, "a login against no gate is not even asked");
    }

    fn first(verdict: Result<u64, u32>) -> RefCell<Daemon<Stand>> {
        let mut s = Stand::new(false);
        (s.may_make, s.verdict) = (Ok(0), verdict);
        RefCell::new(Daemon::new(s))
    }

    /// No session but the first user's: the system's own is not even asked for.
    /// **Canary.** Mutant `logind-first-user-is-open`: the state is `OPEN`.
    #[test]
    fn no_user_takes_the_first() {
        let d = first(Ok(1));
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.state().unwrap(), state::FIRST_USER);
        assert!(d.borrow().k.verified.is_empty(), "no session is the system's");
        assert_eq!(c.login(alice(), cred()).unwrap(), status::NOT_NOW);
        assert_eq!(c.first([0; NAME_WORDS], cred(), 7).unwrap(), status::NOT_NOW, "no name");
        assert_eq!(c.first(alice(), cred(), 7).unwrap(), status::STARTED);
        assert_eq!(d.borrow().k.made, vec![(alice(), cred(), 7)]);
        assert_eq!(d.borrow().k.started, vec![b"alice".to_vec()]);
        assert_eq!(c.state().unwrap(), state::SESSION);
        assert_eq!(c.first(alice(), cred(), 7).unwrap(), status::NOT_NOW, "one first user");
        assert_eq!(c.end().unwrap(), ended::OK);
        assert_eq!(c.state().unwrap(), state::LOCKED, "from here on people log in");
        assert_eq!(c.login(alice(), cred()).unwrap(), status::STARTED);
    }

    /// A busy record store is "not now", never a wrong code. A user the disk did not confirm is told as such, and no other is made.
    ///
    /// Mutants `logind-busy-is-refused`, `logind-unconfirmed-is-refused`, `logind-unconfirmed-asks-again`.
    #[test]
    fn refused_first_user_asks_again() {
        let answers = [(1, status::REFUSED, state::FIRST_USER), (3, status::NOT_READY, state::FIRST_USER), (6, status::NOT_NOW, state::FIRST_USER),
                       (7, status::REFUSED, state::LOCKED), (4, status::UNCONFIRMED, state::LOCKED)];
        for (code, want, then) in answers {
            let d = first(Err(code));
            let mut c = LoginClient::new(Loop(&d));
            assert_eq!(c.first(alice(), cred(), 7).unwrap(), want, "outcome {code}");
            assert!(d.borrow().k.started.is_empty());
            assert_eq!(c.state().unwrap(), then, "outcome {code}");
        }
        // The kernel does not say what the console is for: nobody is let in, and people may log in.
        let mut s = Stand::new(false);
        s.may_make = Err(outcome::NOT_READY);
        let d = RefCell::new(Daemon::new(s));
        assert_eq!(LoginClient::new(Loop(&d)).state().unwrap(), state::LOCKED);
        assert!(d.borrow().k.verified.is_empty());
        assert!(d.borrow().k.said.iter().any(|l| l.contains("stays shut")));
    }

    /// **Canary.** `logind-keep-credential-canary`: the words stay.
    #[test]
    fn first_users_credential_is_wiped() {
        for d in [first(Ok(1)), first(Err(1)), first(Err(outcome::FAULT))] {
            let mut c = cred();
            d.borrow_mut().first_from(alice(), &mut c, 7);
            assert_eq!(c, [0; CREDENTIAL_WORDS]);
        }
        let mut c = cred();
        assert_eq!(Daemon::new(Stand::new(true)).first_from(alice(), &mut c, 7), status::NOT_NOW);
        assert_eq!(c, [0; CREDENTIAL_WORDS]);
    }

    /// The answer reaches the kernel only after the passphrase, starts no session and leaves no grant.
    ///
    /// Mutants `logind-usb-answer-unverified`, `logind-act-keeps-grant`, `logind-act-in-session`, `logind-usb-containment-not-said`.
    #[test]
    fn usb_answer_needs_the_passphrase() {
        let d = RefCell::new(Daemon::new(Stand::new(true)));
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.allow_usb(alice(), cred(), 7).unwrap(), status::DONE);
        assert_eq!(c.refuse_usb(alice(), cred(), 8).unwrap(), status::DONE);
        assert_eq!(d.borrow().k.answers, [(7, true), (8, false)]);
        assert_eq!(d.borrow().k.verified, [(alice(), cred()), (alice(), cred())]);
        assert_eq!(c.state().unwrap(), state::LOCKED);
        assert_eq!(d.borrow().k.dropped, 2);
        assert!(d.borrow().k.started.is_empty());
        for (code, want) in [(1, status::NOT_ALLOWED), (11, status::GONE), (7, status::GONE), (3, status::CONTAINED), (5, status::NOT_NOW), (9, status::NOT_NOW)] {
            d.borrow_mut().k.act = Err(code);
            assert_eq!(c.allow_usb(alice(), cred(), 7).unwrap(), want, "outcome {code}");
        }
        d.borrow_mut().k.answers.clear();
        for (code, want) in [(1, status::REFUSED), (3, status::NOT_READY), (6, status::NOT_NOW)] {
            d.borrow_mut().k.verdict = Err(code);
            assert_eq!(c.allow_usb(alice(), cred(), 7).unwrap(), want, "outcome {code}");
        }
        assert!(d.borrow().k.answers.is_empty(), "a wrong passphrase answers nothing");
        d.borrow_mut().k.verdict = Ok(1);
        assert_eq!(c.allow_usb([0; NAME_WORDS], cred(), 7).unwrap(), status::NOT_NOW, "nobody");
        assert_eq!(c.login(alice(), cred()).unwrap(), status::STARTED);
        assert_eq!(c.allow_usb(alice(), cred(), 7).unwrap(), status::NOT_NOW, "a session is open");
        assert!(d.borrow().k.answers.is_empty());
        let d = first(Ok(1));
        assert_eq!(LoginClient::new(Loop(&d)).allow_usb(alice(), cred(), 7).unwrap(), status::NOT_NOW, "no user yet");
        assert!(d.borrow().k.answers.is_empty());
    }

    /// Mutants `logind-offered-key-kept`, `logind-key-removal-assumed`, `logind-containment-not-said`.
    #[test]
    fn ssh_key_needs_the_passphrase() {
        let d = RefCell::new(Daemon::new(Stand::new(true)));
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.ssh_key(alice(), cred(), key_act::SHOW).unwrap(), reply(status::DONE, HELD));
        let bob = pack_name(b"bob").unwrap();
        assert_eq!(c.ssh_key(bob, cred(), key_act::SHOW).unwrap(), reply(status::DONE, [0; 4]), "the key of another user is not bob's");
        assert!(d.borrow().k.keys.is_empty());
        c.offer_key([5; 4]).unwrap();
        assert_eq!(c.ssh_key(alice(), cred(), key_act::SET).unwrap(), reply(status::DONE, [5; 4]));
        assert_eq!(c.ssh_key(alice(), cred(), key_act::SET).unwrap()[0], u64::from(status::BAD_KEY), "one offer, one change");
        c.offer_key([0; 4]).unwrap();
        assert_eq!(c.ssh_key(alice(), cred(), key_act::SET).unwrap()[0], u64::from(status::BAD_KEY), "zeros would remove it");
        assert_eq!(c.ssh_key(alice(), cred(), key_act::REMOVE).unwrap(), reply(status::DONE, [0; 4]));
        assert_eq!(d.borrow().k.keys, [[5; 4], [0; 4]]);
        let refusals = [(1, status::NOT_ALLOWED), (2, status::BAD_KEY), (3, status::UNCONFIRMED), (4, status::NOT_KEPT), (5, status::NOT_ALLOWED),
                        (6, status::NOT_NOW), (7, status::NOT_ALLOWED), (8, status::CONTAINED), (9, status::NOT_KEPT)];
        for (code, want) in refusals {
            d.borrow_mut().k.act = Err(code);
            assert_eq!(c.ssh_key(alice(), cred(), key_act::REMOVE).unwrap()[0], u64::from(want), "outcome {code}");
        }
        let tried = d.borrow().k.keys.len();
        d.borrow_mut().k.verdict = Err(1);
        c.offer_key([6; 4]).unwrap();
        assert_eq!(c.ssh_key(alice(), cred(), key_act::SET).unwrap(), reply(status::REFUSED, [0; 4]), "not even the key is shown");
        d.borrow_mut().k.verdict = Ok(1);
        assert_eq!(c.ssh_key(alice(), cred(), key_act::SET).unwrap()[0], u64::from(status::BAD_KEY), "a refused offer is not kept for later");
        assert_eq!(d.borrow().k.keys.len(), tried);
        assert!(d.borrow().k.started.is_empty());
    }

    /// **Canary.** Start the shell before asking the kernel: the refused case below starts one.
    #[test]
    fn an_admitted_credential_starts_the_users_shell() {
        let d = RefCell::new(Daemon::new(Stand::new(true)));
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.state().unwrap(), state::LOCKED);
        assert_eq!(c.login(alice(), cred()).unwrap(), status::STARTED);
        assert_eq!(d.borrow().k.verified, vec![(alice(), cred())]);
        assert_eq!(d.borrow().k.started, vec![b"alice".to_vec()]);
        assert_eq!(c.state().unwrap(), state::SESSION);
        // One session: a second login is not asked of the kernel.
        assert_eq!(c.login(alice(), cred()).unwrap(), status::NOT_NOW);
        assert_eq!(d.borrow().k.verified.len(), 1);
    }

    #[test]
    fn a_refused_credential_starts_nothing_and_says_the_same_for_every_reason() {
        for code in [0u32, 1, 2, 5, 7] {
            let mut s = Stand::new(true);
            s.verdict = Err(code);
            let d = RefCell::new(Daemon::new(s));
            let mut c = LoginClient::new(Loop(&d));
            assert_eq!(c.login(alice(), cred()).unwrap(), status::REFUSED, "outcome {code}");
            assert!(d.borrow().k.started.is_empty());
            assert_eq!(c.state().unwrap(), state::LOCKED);
        }
        let mut s = Stand::new(true);
        s.verdict = Err(outcome::NOT_READY);
        let d = RefCell::new(Daemon::new(s));
        assert_eq!(LoginClient::new(Loop(&d)).login(alice(), cred()).unwrap(), status::NOT_READY);
    }

    /// The service asks the kernel every time and decides nothing from the credential.
    /// **Canary.** Make the `Err(_)` arm of `login` start the session: every refusal here starts a shell.
    #[test]
    fn a_locked_account_is_refused_for_every_credential() {
        let mut s = Stand::new(true);
        s.locked = Some(alice());
        let d = RefCell::new(Daemon::new(s));
        let mut c = LoginClient::new(Loop(&d));
        let mut creds = vec![cred(), [0; CREDENTIAL_WORDS], [u64::MAX; CREDENTIAL_WORDS], pack_credential(&credential(b"bob", b"pw"))];
        for bit in 0..(CREDENTIAL_WORDS * 64) {
            let mut x = cred();
            x[bit / 64] ^= 1 << (bit % 64);
            creds.push(x);
        }
        for (i, cr) in creds.iter().enumerate() {
            assert_eq!(c.login(alice(), *cr).unwrap(), status::REFUSED, "credential {i}");
        }
        assert_eq!(d.borrow().k.verified.len(), creds.len(), "the kernel was asked each time");
        assert!(d.borrow().k.started.is_empty(), "no shell for a locked account");
        assert_eq!(c.state().unwrap(), state::LOCKED);
        assert_eq!(c.login(pack_name(b"bob").unwrap(), cred()).unwrap(), status::STARTED, "another account is not locked");
    }

    #[test]
    fn a_shell_that_does_not_start_is_no_session() {
        let mut s = Stand::new(true);
        s.spawn = Err(-13);
        let d = RefCell::new(Daemon::new(s));
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.login(alice(), cred()).unwrap(), status::NO_SESSION);
        assert_eq!(c.state().unwrap(), state::LOCKED);
        assert!(d.borrow().k.said.iter().any(|l| l.contains("did not start")));
    }

    /// A failed start must not leave a grant armed. A start that ran leaves none to drop.
    /// **Canary.** `logind-keep-grant-canary`: the grant is left armed.
    #[test]
    fn a_shell_that_does_not_start_leaves_no_grant_armed() {
        let mut s = Stand::new(true);
        s.spawn = Err(-13);
        let d = RefCell::new(Daemon::new(s));
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.login(alice(), cred()).unwrap(), status::NO_SESSION);
        assert_eq!(d.borrow().k.dropped, 1);
        let d = RefCell::new(Daemon::new(Stand::new(true)));
        assert_eq!(LoginClient::new(Loop(&d)).login(alice(), cred()).unwrap(), status::STARTED);
        assert_eq!(d.borrow().k.dropped, 0);
    }

    /// Overwritten after the verdict, and when the service never asks the kernel.
    /// **Canary.** `logind-keep-credential-canary`: the words stay.
    #[test]
    fn the_credential_is_overwritten_whatever_the_verdict() {
        for (verdict, spawn) in [(Ok(1), Ok(77)), (Err(1), Ok(77)), (Err(outcome::NOT_READY), Ok(77)), (Ok(1), Err(-13))] {
            let mut s = Stand::new(true);
            s.verdict = verdict;
            s.spawn = spawn;
            let mut d = Daemon::new(s);
            let mut c = cred();
            d.login_from(alice(), &mut c);
            assert_eq!(c, [0; CREDENTIAL_WORDS], "{verdict:?}");
        }
        for verdict in [Ok(1), Err(1)] {
            let mut s = Stand::new(true);
            s.verdict = verdict;
            let mut c = cred();
            Daemon::new(s).act_from(alice(), &mut c, |_| status::DONE);
            assert_eq!(c, [0; CREDENTIAL_WORDS], "an administrator's, {verdict:?}");
        }
        // Nobody enrolled: turned away without asking the kernel.
        let mut d = Daemon::new(Stand::new(false));
        let mut c = cred();
        assert_eq!(d.login_from(alice(), &mut c), status::NOT_NOW);
        assert_eq!(c, [0; CREDENTIAL_WORDS]);
    }

    /// **Canary.** Keep the TID after `end`: the second `end` stops it again.
    #[test]
    fn end_stops_the_session_once_and_a_dead_shell_is_forgotten() {
        let d = RefCell::new(Daemon::new(Stand::new(true)));
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.login(alice(), cred()).unwrap(), status::STARTED);
        assert_eq!(c.end().unwrap(), ended::OK);
        assert_eq!(c.end().unwrap(), ended::OK);
        assert_eq!(d.borrow().k.stopped, vec![77], "once");
        assert_eq!(c.state().unwrap(), state::LOCKED);
        assert_eq!(c.login(alice(), cred()).unwrap(), status::STARTED);
        d.borrow_mut().k.gone = true;
        assert_eq!(c.login(alice(), cred()).unwrap(), status::STARTED, "the first shell exited by itself");
        assert_eq!(d.borrow().k.started.len(), 3);
    }

    /// **Canary.** Take the session before stopping it (`session.take()`): the state is `LOCKED` and the second user's login starts a shell beside the survivor.
    #[test]
    fn a_shell_that_does_not_stop_stays_the_session_and_blocks_every_login() {
        let mut s = Stand::new(true);
        s.stuck = true;
        let d = RefCell::new(Daemon::new(s));
        let mut c = LoginClient::new(Loop(&d));
        assert_eq!(c.login(alice(), cred()).unwrap(), status::STARTED);
        assert_eq!(c.end().unwrap(), ended::RUNNING);
        assert_eq!(c.state().unwrap(), state::SESSION, "still recorded");
        let bob = pack_name(b"bob").unwrap();
        assert_eq!(c.login(bob, cred()).unwrap(), status::NOT_NOW);
        assert_eq!(d.borrow().k.verified.len(), 1, "no credential was checked for the second user");
        assert_eq!(d.borrow().k.started.len(), 1, "no second shell");
        assert_eq!(c.end().unwrap(), ended::RUNNING);
        assert_eq!(d.borrow().k.stopped, vec![77, 77], "asked to stop again");
        d.borrow_mut().k.stuck = false;
        assert_eq!(c.end().unwrap(), ended::OK);
        assert_eq!(c.state().unwrap(), state::LOCKED);
        assert_eq!(c.login(bob, cred()).unwrap(), status::STARTED);
    }
}
