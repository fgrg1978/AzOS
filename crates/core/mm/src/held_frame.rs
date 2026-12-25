// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::addr::PhysAddr;
use crate::cow::{page_addref, page_addref_shared, page_decref};
use crate::pmm;

/// A reference of a copy-on-write break's own on the frame it copies. Without it the other holder can go, a sibling take the
/// frame back in place, write it and share it again: the word or the mark is then the one the break saw, over new bytes, and it
/// would install the old ones.
/// Mutants `cow-copy-unheld`, `memobj-copy-unheld`: none is held.
pub struct HeldFrame(usize);

impl HeldFrame {
    /// `None`: at most one holder is left, so a break needs no copy.
    pub fn shared(phys: usize) -> Option<Self> {
        page_addref_shared(phys).then(|| HeldFrame(phys))
    }

    pub fn any(phys: usize) -> Option<Self> {
        page_addref(phys).ok().map(|()| HeldFrame(phys))
    }
}

/// One reference less of a frame that another holder keeps: the call says which. A debug build and the host suites stop if this was
/// the last one; a release kernel leaks the frame, which nobody else would free, rather than hand out one somebody may map.
/// Mutant `decref-kept-unchecked`: nothing looks.
pub fn page_decref_kept(phys: usize) {
    let last = page_decref(phys);
    if cfg!(any(debug_assertions, not(target_os = "none"))) {
        assert!(!last, "frame {phys:#x} was to be kept, and its last reference went");
    }
}

/// The last reference frees the frame: a holder gives its own up only once no CPU translates to the frame through it.
impl Drop for HeldFrame {
    fn drop(&mut self) {
        if page_decref(self.0) {
            pmm::free_page(PhysAddr::new(self.0));
        }
    }
}
