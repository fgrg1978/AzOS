// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The personalities a topology row may name (`abi = "<name>"`), and the byte
//! a task of each carries. Which of them a kernel answers is its build's
//! (Kconfig `PERSONALITY_*`, the list `azos_personality::personalities!`
//! expands, which checks each listed personality's name and id against
//! [`PersonalityId::KNOWN`]). A row naming one the build left out parses and
//! is refused at spawn; a name that is no personality at all does not parse.

/// A personality's id: the byte a task carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersonalityId(pub u8);

impl PersonalityId {
    /// The native system: typed results and handles.
    pub const NATIVE: PersonalityId = PersonalityId(0);
    /// Linux's system-call ABI.
    pub const LINUX: PersonalityId = PersonalityId(1);

    /// Every personality a row may name: its row value and its id.
    pub const KNOWN: &'static [(&'static str, PersonalityId)] =
        &[("native", PersonalityId::NATIVE), ("linux", PersonalityId::LINUX)];

    /// The personality the row value `v` names.
    pub fn by_name(v: &[u8]) -> Option<PersonalityId> {
        Self::KNOWN.iter().find(|(n, _)| n.as_bytes() == v).map(|&(_, id)| id)
    }

    /// The row value that names this personality; `"?"` for an id none has.
    pub const fn name(self) -> &'static str {
        let mut i = 0;
        while i < Self::KNOWN.len() {
            if Self::KNOWN[i].1 .0 == self.0 {
                return Self::KNOWN[i].0;
            }
            i += 1;
        }
        "?"
    }

    /// Is `(name, id)` a row of [`PersonalityId::KNOWN`]?
    pub const fn is_known(name: &str, id: PersonalityId) -> bool {
        let mut i = 0;
        while i < Self::KNOWN.len() {
            let (n, k) = Self::KNOWN[i];
            if k.0 == id.0 && n.len() == name.len() {
                let (a, b) = (n.as_bytes(), name.as_bytes());
                let mut j = 0;
                while j < a.len() && a[j] == b[j] {
                    j += 1;
                }
                if j == a.len() {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// The native personality?
    pub const fn is_native(self) -> bool {
        self.0 == Self::NATIVE.0
    }
}
