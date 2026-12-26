// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the console says of a volume that takes no writes: why, and for one that a person can carry to another computer, what to do.

use super::*;

/// The way out for a record that no mount can finish. Only a new format takes it off the disk.
pub(super) const SAVE_AND_FORMAT: &str =
    "copy everything to another disk, let a disk check on another computer save the lost data as files, copy those too, then format this one";

/// Why a mount refuses writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadOnlyWhy {
    /// [`MountReport::replay_limited`].
    RecordStays,
    /// Two names lead to the same data.
    Shared,
    /// A chain breaks off.
    Broken,
    /// The check met a read error or a damaged directory.
    Unread,
    /// [`MountReport::replay_unfinished`], and the next mount may do better.
    RecordWaits,
    /// The check came to its own limit.
    Limit,
    /// The volume refused the mark of a volume in use.
    Unmarked,
}

impl ReadOnlyWhy {
    /// Of a mount that [`check_verdict`] made read-only. A record goes first: its way out is good for the damage too, and a repair without it may
    /// free data that only the record names.
    pub fn of(rep: &MountReport) -> Self {
        if rep.replay_limited {
            Self::RecordStays
        } else if rep.replay_unfinished {
            Self::RecordWaits
        } else if rep.failed() {
            if rep.cross_linked != 0 {
                Self::Shared
            } else if rep.broken_chains != 0 {
                Self::Broken
            } else {
                Self::Unread
            }
        } else {
            Self::Limit
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::RecordStays => "a journal record takes more requests than a mount may make, and stays",
            Self::Shared => "its check found files that share their data",
            Self::Broken => "its check found files or directories that break off",
            Self::Unread => "its check could not read all of it",
            Self::RecordWaits => "a journal record could not be finished",
            Self::Limit => "it needs more memory or time than one check may take",
            Self::Unmarked => "it could not be marked in use",
        }
    }

    /// What the person does with a removable volume. A step that may cost data comes after the copy.
    fn remedy(self) -> &'static str {
        match self {
            Self::RecordStays | Self::RecordWaits => SAVE_AND_FORMAT,
            Self::Shared | Self::Broken => "copy your files to another disk, then let a disk check on another computer save the lost data as files and \
                repair this one",
            Self::Unread => "copy what can be read to another disk, then let a disk check on another computer save the lost data as files and \
                repair this one. If parts of it still cannot be read, do not use it again",
            Self::Limit => "copy your files to another disk, then let a disk check on another computer save the lost data as files and \
                finish the work, and eject the disk there",
            Self::Unmarked => "look for a write-protect switch on the disk. If it has none, copy your files to another disk and do not use this one again",
        }
    }
}

/// The console's line on a volume that refuses writes, or is not mounted at all, from after its name.
pub(super) struct Unwritable {
    pub(super) why: ReadOnlyWhy,
    pub(super) removable: bool,
    /// [`CheckVerdict::Refuse`].
    pub(super) refused: bool,
}

impl core::fmt::Display for Unwritable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (state, wish, out) = if self.refused {
            ("not mounted", "Another computer may still read it. To use it again", "unplug")
        } else {
            ("read-only", "To write to it again", "eject")
        };
        write!(f, "volume is {state}: {}", self.why.reason())?;
        if !self.removable { return Ok(()); }
        write!(f, ". {wish}: ")?;
        if self.why == ReadOnlyWhy::RecordWaits { write!(f, "{out} it and plug it in again. If it is still {state}, ")?; }
        f.write_str(self.why.remedy())
    }
}

/// What becomes of a record that recovery left, before the check has judged the volume.
pub(super) fn record_left(limited: bool) -> &'static str {
    if limited { "the record stays, and the volume is read-only until it is formatted" } else { "the volume is read-only, and the next mount tries again" }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(set: fn(&mut MountReport), removable: bool) -> alloc::string::String {
        let mut rep = MountReport::new();
        (rep.checked, rep.complete) = (true, true);
        set(&mut rep);
        assert_eq!(check_verdict(&rep, false, true), CheckVerdict::ReadOnly);
        alloc::format!("{}", Unwritable { why: ReadOnlyWhy::of(&rep), removable, refused: false })
    }

    /// Each verdict on a removable volume has its reason and ends with a way out that works for it. The boot volume gets the reason alone.
    ///
    /// **Mutants** `fat-read-only-says-no-remedy`, `fat-read-only-shared-is-unread`, `fat-read-only-damage-hides-the-record`,
    /// `fat-read-only-damage-hides-a-waiting-record`.
    #[test]
    fn read_only_names_remedy() {
        let cases: [(fn(&mut MountReport), &str, &str); 8] = [
            (|r| r.cross_linked = 1, "share their data", "save the lost data as files and repair this one"),
            (|r| r.broken_chains = 1, "break off", "save the lost data as files and repair this one"),
            (|r| r.complete = false, "could not read all", "do not use it again"),
            (|r| (r.complete, r.limited) = (false, true), "more memory or time", "eject the disk there"),
            (|r| r.replay_unfinished = true, "could not be finished", "then format this one"),
            (|r| (r.replay_unfinished, r.broken_chains) = (true, 1), "could not be finished", "then format this one"),
            (|r| (r.replay_unfinished, r.replay_limited) = (true, true), "more requests", "then format this one"),
            (|r| (r.replay_unfinished, r.replay_limited, r.cross_linked) = (true, true, 1), "more requests", "then format this one"),
        ];
        for (set, why, end) in cases {
            let said = told(set, true);
            assert!(said.contains(why) && said.ends_with(end), "{why}: {said}");
            assert!(said.find("copy ") < said.find("disk check") && said.contains("save the lost data as files"), "{why}: {said}");
            let boot = told(set, false);
            assert!(boot.contains(why) && !boot.contains("another"), "{why}: {boot}");
        }
        let said = alloc::format!("{}", Unwritable { why: ReadOnlyWhy::Unmarked, removable: true, refused: false });
        assert!(said.contains("marked in use") && said.contains("copy your files to another disk"), "{said}");
    }

    /// A removable volume that is not mounted: the copy comes first. While a record waits or stays, no repair is named, which might free the
    /// data that only the record names.
    ///
    /// **Mutant** `fat-refused-says-read-only`.
    #[test]
    fn refused_volume_names_remedy() {
        let cases: [(fn(&mut MountReport), &str, bool); 5] = [
            (|r| r.cross_linked = 1, "share their data", true),
            (|r| r.broken_chains = 1, "break off", true),
            (|r| r.complete = false, "could not read all", true),
            (|r| (r.replay_unfinished, r.broken_chains) = (true, 1), "could not be finished", false),
            (|r| (r.replay_unfinished, r.replay_limited, r.cross_linked) = (true, true, 1), "more requests", false),
        ];
        for (set, why, repair) in cases {
            let mut rep = MountReport::new();
            (rep.checked, rep.complete) = (true, true);
            set(&mut rep);
            assert_eq!(check_verdict(&rep, true, true), CheckVerdict::Refuse, "{why}");
            let say = |removable| alloc::format!("{}", Unwritable { why: ReadOnlyWhy::of(&rep), removable, refused: true });
            let said = say(true);
            assert!(said.starts_with("volume is not mounted: ") && said.contains(why) && !said.contains("read-only"), "{why}: {said}");
            assert!(said.contains(ReadOnlyWhy::of(&rep).remedy()) && said.contains("copy "), "{why}: {said}");
            assert!(said.find("copy ") < said.find("disk check"), "{why}: {said}");
            assert_eq!(said.contains("repair"), repair, "{why}: {said}");
            assert!(!say(false).contains("computer"), "{why}: {}", say(false));
        }
    }

    /// A record past the limit is not said to end with this mount, and one that is tried again is not said to stay.
    ///
    /// **Mutant** `fat-record-that-stays-is-tried-again`.
    #[test]
    fn record_left_agrees_with_verdict() {
        assert!(record_left(true).contains("until it is formatted") && !record_left(true).contains("mount"));
        assert!(record_left(false).contains("next mount tries again") && !record_left(false).contains("formatted"));
    }
}
