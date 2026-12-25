// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! User name and passphrase, and for a device's first user its code before them and the passphrase twice. A question about a USB device or the SSH key is one line before the name. All but the passphrase is echoed.

use azos_login::{NAME_MAX, PASSPHRASE_MAX};

/// Longest code taken as typed, dashes and blanks included.
const CODE_TYPED_MAX: usize = 20;
/// Longest answer: an `ssh-ed25519` line, 80 characters, with some of its comment.
const LINE_MAX: usize = 160;

/// Bytes of echo one input byte can make.
pub const ECHO_MAX: usize = 64;

pub struct Echo {
    buf: [u8; ECHO_MAX],
    len: usize,
}

impl Echo {
    pub const fn new() -> Self {
        Echo { buf: [0; ECHO_MAX], len: 0 }
    }

    fn put(&mut self, b: &[u8]) {
        let n = b.len().min(ECHO_MAX - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
    }

    pub fn take(&mut self) -> &[u8] {
        let n = core::mem::take(&mut self.len);
        &self.buf[..n]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The device's code, asked of its first user only.
    Code,
    /// `yes`, `no` or nothing. Who types a name and a passphrase here from habit must not see them.
    Answer,
    /// A line of any text, which may be empty.
    Line,
    User,
    Passphrase,
    /// The passphrase once more: nobody saw what the first user typed.
    Again,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    More,
    /// The code is in: ask for the name.
    User,
    /// The answer is in.
    Line,
    /// `?` in place of a name, whose alphabet does not have it.
    Key,
    Passphrase,
    Again,
    Submit,
    /// The two passphrases differ.
    Differ,
    /// Gave up: ^C, or ^D on an empty field.
    Cancel,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Esc {
    None,
    Seen,
    Csi,
    Ss3,
}

pub struct Prompt {
    stage: Stage,
    user: [u8; NAME_MAX],
    ulen: usize,
    pass: [u8; PASSPHRASE_MAX],
    plen: usize,
    first: bool,
    /// The code or the answer.
    code: [u8; LINE_MAX],
    clen: usize,
    /// Bytes that no answer has were typed, and dropped.
    strayed: bool,
    again: [u8; PASSPHRASE_MAX],
    alen: usize,
    esc: Esc,
    /// The previous byte was CR, so a following LF is the same Enter.
    after_cr: bool,
}

/// `b` may appear in a user name when it is in the `[login.NAME]` alphabet.
pub const fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

pub use azos_crng::wipe;

impl Prompt {
    pub const fn new() -> Self {
        Prompt {
            stage: Stage::User,
            user: [0; NAME_MAX],
            ulen: 0,
            pass: [0; PASSPHRASE_MAX],
            plen: 0,
            first: false,
            code: [0; LINE_MAX],
            clen: 0,
            strayed: false,
            again: [0; PASSPHRASE_MAX],
            alen: 0,
            esc: Esc::None,
            after_cr: false,
        }
    }

    /// Ask for the device's first user: its code comes first.
    pub fn ask_first(&mut self) {
        self.first = true;
        self.stage = Stage::Code;
    }

    pub fn ask_line(&mut self) {
        self.stage = Stage::Line;
        self.clen = 0;
    }

    pub fn ask_answer(&mut self) {
        self.stage = Stage::Answer;
        (self.clen, self.strayed) = (0, false);
    }

    pub fn strayed(&self) -> bool {
        self.strayed
    }

    pub fn ask_user(&mut self) {
        self.stage = Stage::User;
    }

    /// The device's code, or the answer, as typed.
    pub fn code(&self) -> &[u8] {
        &self.code[..self.clen]
    }

    #[cfg(test)]
    pub fn stage(&self) -> Stage {
        self.stage
    }

    pub fn user(&self) -> &[u8] {
        &self.user[..self.ulen]
    }

    pub fn passphrase(&self) -> &[u8] {
        &self.pass[..self.plen]
    }

    pub fn reset(&mut self) {
        wipe(&mut self.user);
        wipe(&mut self.pass);
        wipe(&mut self.code);
        wipe(&mut self.again);
        *self = Prompt::new();
    }

    pub fn feed(&mut self, b: u8, echo: &mut Echo) -> Step {
        // Arrows and function keys arrive as escape sequences and are not text.
        match self.esc {
            Esc::Seen => {
                self.esc = match b {
                    b'[' => Esc::Csi,
                    b'O' => Esc::Ss3,
                    _ => Esc::None,
                };
                return Step::More;
            }
            Esc::Csi => {
                if (0x40..=0x7e).contains(&b) {
                    self.esc = Esc::None;
                }
                return Step::More;
            }
            Esc::Ss3 => {
                self.esc = Esc::None;
                return Step::More;
            }
            Esc::None => {}
        }
        let cr_before = core::mem::replace(&mut self.after_cr, b == b'\r');
        match b {
            0x1b => {
                self.esc = Esc::Seen;
                Step::More
            }
            0x03 => Step::Cancel,
            0x04 => {
                if self.field_len() == 0 {
                    Step::Cancel
                } else {
                    Step::More
                }
            }
            b'\n' if cr_before => Step::More,
            b'\r' | b'\n' => match self.stage {
                Stage::Answer | Stage::Line => {
                    echo.put(b"\r\n");
                    Step::Line
                }
                Stage::Code if self.clen == 0 => Step::More,
                Stage::Code => {
                    self.stage = Stage::User;
                    echo.put(b"\r\n");
                    Step::User
                }
                Stage::User if self.ulen == 0 => Step::More,
                Stage::User => {
                    self.stage = Stage::Passphrase;
                    echo.put(b"\r\n");
                    Step::Passphrase
                }
                Stage::Passphrase if self.first => {
                    self.stage = Stage::Again;
                    echo.put(b"\r\n");
                    Step::Again
                }
                Stage::Passphrase => {
                    echo.put(b"\r\n");
                    Step::Submit
                }
                Stage::Again => {
                    echo.put(b"\r\n");
                    if self.again[..self.alen] == self.pass[..self.plen] { Step::Submit } else { Step::Differ }
                }
            },
            0x7f | 0x08 => {
                match self.stage {
                    Stage::User if self.ulen > 0 => {
                        self.ulen -= 1;
                        self.user[self.ulen] = 0;
                        echo.put(b"\x08 \x08");
                    }
                    Stage::Answer if self.strayed => {}
                    Stage::Code | Stage::Answer | Stage::Line if self.clen > 0 => {
                        self.clen -= 1;
                        self.code[self.clen] = 0;
                        echo.put(b"\x08 \x08");
                    }
                    Stage::Passphrase if self.plen > 0 => {
                        self.plen -= 1;
                        self.pass[self.plen] = 0;
                    }
                    Stage::Again if self.alen > 0 => {
                        self.alen -= 1;
                        self.again[self.alen] = 0;
                    }
                    _ => {}
                }
                Step::More
            }
            0x15 => {
                match self.stage {
                    Stage::User => {
                        while self.ulen > 0 {
                            self.ulen -= 1;
                            self.user[self.ulen] = 0;
                            if echo.len + 3 <= ECHO_MAX {
                                echo.put(b"\x08 \x08");
                            }
                        }
                    }
                    Stage::Code => {
                        while self.clen > 0 {
                            self.clen -= 1;
                            self.code[self.clen] = 0;
                            if echo.len + 3 <= ECHO_MAX {
                                echo.put(b"\x08 \x08");
                            }
                        }
                    }
                    // An answer may be longer than what one key can take off the screen: a new line begins.
                    Stage::Answer | Stage::Line => {
                        (self.clen, self.strayed) = (0, false);
                        echo.put(b"\r\n");
                    }
                    Stage::Passphrase => {
                        wipe(&mut self.pass);
                        self.plen = 0;
                    }
                    Stage::Again => {
                        wipe(&mut self.again);
                        self.alen = 0;
                    }
                }
                Step::More
            }
            b'?' if self.stage == Stage::User && self.ulen == 0 && !self.first => Step::Key,
            _ => {
                match self.stage {
                    Stage::Answer => {
                        let at = self.clen;
                        if !self.strayed && [&b"yes"[..], b"no"].iter().any(|w| w.starts_with(&self.code[..at]) && w.get(at) == Some(&b)) {
                            self.code[at] = b;
                            self.clen += 1;
                            echo.put(&[b]);
                        } else {
                            self.strayed = true;
                        }
                    }
                    Stage::Line if (b == b' ' || b.is_ascii_graphic()) && self.clen < LINE_MAX => {
                        self.code[self.clen] = b;
                        self.clen += 1;
                        echo.put(&[b]);
                    }
                    Stage::User if name_byte(b) && self.ulen < NAME_MAX => {
                        self.user[self.ulen] = b;
                        self.ulen += 1;
                        echo.put(&[b]);
                    }
                    Stage::Code if (b.is_ascii_alphanumeric() || matches!(b, b'-' | b' ')) && self.clen < CODE_TYPED_MAX => {
                        self.code[self.clen] = b;
                        self.clen += 1;
                        echo.put(&[b]);
                    }
                    Stage::Passphrase if b >= 0x20 && b != 0x7f && self.plen < PASSPHRASE_MAX => {
                        self.pass[self.plen] = b;
                        self.plen += 1;
                    }
                    Stage::Again if b >= 0x20 && b != 0x7f && self.alen < PASSPHRASE_MAX => {
                        self.again[self.alen] = b;
                        self.alen += 1;
                    }
                    _ => {}
                }
                Step::More
            }
        }
    }

    fn field_len(&self) -> usize {
        match self.stage {
            Stage::Code | Stage::Answer | Stage::Line => self.clen,
            Stage::User => self.ulen,
            Stage::Passphrase => self.plen,
            Stage::Again => self.alen,
        }
    }
}
