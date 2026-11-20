// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! W^X ranges for the kernel image. [`plan`] is the only copy of the boundary
//! arithmetic: `vmm::enforce_wx` and `vmm::verify_wx` both consume it, so they
//! cannot drift on a page two sections share.
//!
//! [`PagePerms`] has no software COW bit, so [`judge`] treats a COW-marked
//! leaf like a plain one. The kernel image is never COW-shared.

use azos_arch_api::{PagePerms, PAGE_SIZE};

/// One contiguous span of the kernel image and the permissions it must carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WxRange {
    pub start: usize,
    pub end:   usize,
    pub flags: PagePerms,
    /// Which section this span came from.
    pub name:  &'static str,
}

impl WxRange {
    #[inline]
    pub fn is_empty(&self) -> bool { self.start >= self.end }

    /// Number of 4 KiB pages the range covers.
    #[inline]
    pub fn pages(&self) -> usize {
        if self.is_empty() { 0 } else { (self.end - self.start).div_ceil(PAGE_SIZE) }
    }
}

/// The three ranges `enforce_wx` applies, in apply order.
///
/// `.text` rounds its end up, so a page shared with `.rodata` stays RX
/// (dropping X would fault the code in its first half). `.rodata` and
/// `.data`/`.bss` start after the previous section's last page. A later
/// range overwriting an earlier one on a shared page is that tie-break;
/// `verify_wx` walks the same array in the same order.
pub fn plan(
    text_start: usize, text_end: usize,
    rodata_start: usize, rodata_end: usize,
    data_start: usize, kernel_end: usize,
) -> [WxRange; 3] {
    let text_page_end     = (text_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let rodata_page_start = rodata_start & !(PAGE_SIZE - 1);
    let rodata_page_end   = (rodata_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let data_page_start   = data_start & !(PAGE_SIZE - 1);

    let ro_start = if rodata_page_start < text_page_end {
        text_page_end // boundary page stays RX (text wins)
    } else {
        rodata_page_start
    };

    let data_start_safe = if data_page_start < rodata_page_end {
        rodata_page_end
    } else {
        data_page_start
    };

    [
        WxRange { start: text_start & !(PAGE_SIZE - 1), end: text_page_end,
                  flags: PagePerms::KERNEL_RX, name: ".text" },
        WxRange { start: ro_start, end: rodata_page_end,
                  flags: PagePerms::KERNEL_RO, name: ".rodata" },
        WxRange { start: data_start_safe, end: kernel_end,
                  flags: PagePerms::KERNEL_RW, name: ".data/.bss" },
    ]
}

/// The `.data.ro_after_init` span (set-once hooks, the x86 IDT) and whether
/// the boot has sealed it. Inside the data range: RW until the seal, RO after.
/// Page-aligned by the linker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoAfterInit {
    pub start:  usize,
    pub end:    usize,
    pub sealed: bool,
}

/// [`plan`] with `.data.ro_after_init` carved out of the data range, in apply
/// order. The span is `KERNEL_RO` once `ro.sealed`, else `KERNEL_RW`. An empty
/// or disjoint span leaves the data range whole.
pub fn plan_with_ro(
    text_start: usize, text_end: usize,
    rodata_start: usize, rodata_end: usize,
    data_start: usize, kernel_end: usize,
    ro: RoAfterInit,
) -> [WxRange; 5] {
    let [text, rodata, data] = plan(text_start, text_end, rodata_start, rodata_end,
                                    data_start, kernel_end);
    let none = WxRange { start: 0, end: 0, flags: PagePerms::KERNEL_RW,
                         name: ".data.ro_after_init" };
    let s = (ro.start & !(PAGE_SIZE - 1)).max(data.start);
    let e = ((ro.end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)).min(data.end);
    if ro.end <= ro.start || s >= e {
        return [text, rodata, data, none, none];
    }
    [
        text,
        rodata,
        WxRange { start: data.start, end: s, flags: data.flags, name: ".data" },
        WxRange {
            start: s, end: e,
            flags: if ro.sealed { PagePerms::KERNEL_RO } else { PagePerms::KERNEL_RW },
            name: ".data.ro_after_init",
        },
        WxRange { start: e, end: data.end, flags: data.flags, name: ".data/.bss" },
    ]
}

/// Writable and executable at once: the property W^X denies.
#[inline]
pub fn is_write_exec(flags: PagePerms) -> bool {
    flags.write && flags.exec
}

/// What one page turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageVerdict {
    /// Flags are exactly what `plan` asked for.
    Ok,
    /// Writable and executable at once — the violation W^X denies.
    WriteExec,
    /// Neither W+X nor the flags asked for: the enforcer and the table disagree.
    WrongFlags,
    /// No valid leaf. Not a W^X failure (`remap_range` skips it); inside the
    /// image it is still a surprise.
    Unmapped,
    /// A 2 MiB leaf still covers this address (`split_mega_range` skipped it).
    /// Writing 4 KiB flags here would retag the whole 2 MiB.
    UnsplitMegapage,
}

/// Judge one page against the range it belongs to.
#[inline]
pub fn judge(want: PagePerms, got: PagePerms) -> PageVerdict {
    if is_write_exec(got) {
        PageVerdict::WriteExec
    } else if got == want {
        PageVerdict::Ok
    } else {
        PageVerdict::WrongFlags
    }
}

/// Outcome of a whole `verify_wx` sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WxReport {
    pub checked:          usize,
    pub write_exec:       usize,
    pub wrong_flags:      usize,
    pub unmapped:         usize,
    pub unsplit_megapage: usize,
    /// First address that was not `Ok`, for a log line worth reading.
    pub first_bad:        usize,
}

impl WxReport {
    /// Every image page carried exactly the planned flags. Stricter than "no
    /// W+X": an `.rodata` page that came out RW is still a failed enforce.
    #[inline]
    pub fn is_clean(&self) -> bool {
        self.write_exec == 0
            && self.wrong_flags == 0
            && self.unmapped == 0
            && self.unsplit_megapage == 0
    }

    /// The subset that is a security failure rather than a surprise.
    #[inline]
    pub fn has_wx_violation(&self) -> bool {
        self.write_exec > 0 || self.unsplit_megapage > 0
    }

    pub fn record(&mut self, vaddr: usize, verdict: PageVerdict) {
        self.checked += 1;
        let bad = match verdict {
            PageVerdict::Ok              => false,
            PageVerdict::WriteExec       => { self.write_exec += 1; true }
            PageVerdict::WrongFlags      => { self.wrong_flags += 1; true }
            PageVerdict::Unmapped        => { self.unmapped += 1; true }
            PageVerdict::UnsplitMegapage => { self.unsplit_megapage += 1; true }
        };
        if bad && self.first_bad == 0 {
            self.first_bad = vaddr;
        }
    }
}

/// Executable. Outside the image the question is "any X at all": heap, frames,
/// stacks, and the vDSO page (atomics, not code) are data.
#[inline]
pub fn is_exec(flags: PagePerms) -> bool {
    flags.exec
}

/// `flags` with EXEC cleared, or `None` when it was already clear.
#[inline]
pub fn without_exec(flags: PagePerms) -> Option<PagePerms> {
    if is_exec(flags) { Some(PagePerms { exec: false, ..flags }) } else { None }
}

/// Executable leaves outside the kernel image. Megapages and pages stay
/// apart: one megapage covers 512 times one 4 KiB leaf.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RamExecReport {
    /// Level-1 leaves (2 MiB at a 4 KiB page) that are or were executable.
    pub megapages: usize,
    /// Page leaves that are or were executable.
    pub pages: usize,
    /// First executable address seen.
    pub first: usize,
}

impl RamExecReport {
    /// Bytes covered. A megapage is one table of pages.
    #[inline]
    pub fn bytes(&self) -> usize {
        self.megapages * (PAGE_SIZE / 8) * PAGE_SIZE + self.pages * PAGE_SIZE
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.megapages == 0 && self.pages == 0
    }

    pub fn record_mega(&mut self, vaddr: usize) {
        self.megapages += 1;
        if self.first == 0 { self.first = vaddr; }
    }

    pub fn record_page(&mut self, vaddr: usize) {
        self.pages += 1;
        if self.first == 0 { self.first = vaddr; }
    }
}
