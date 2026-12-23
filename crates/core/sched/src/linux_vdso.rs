// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux vDSO: the shared object is sealed once at boot, and every Linux process maps that one copy read-execute
//! at `LINUX_VDSO_BASE` and is told where in `AT_SYSINFO_EHDR`. Where it cannot be mapped the process has no tag and its
//! C library calls the syscall.

#[cfg(feature = "personality-linux")]
mod on {
    use azos_arch::PAGE_SIZE;
    use azos_mm::{sealed, vmm};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static PA: AtomicUsize = AtomicUsize::new(0);
    static PAGES: AtomicUsize = AtomicUsize::new(0);
    static BASE: AtomicUsize = AtomicUsize::new(0);

    /// Seal `image` (`pages` pages, already checked to be the shape the C library maps) once, at boot, to be mapped at `base`.
    /// A base the user layout does not leave free, or a seal that fails, leaves every process without the tag.
    pub fn set_image(image: &'static [u8], base: usize, pages: usize) {
        let (floor, ceiling) = (azos_abi::foreign::RUNTIME_LIMIT, crate::process::LOCKED_ARENA_VA);
        if !crate::vdso_window::fits(base, pages, image.len(), PAGE_SIZE, floor, ceiling) {
            azos_records::kwarn!("[LINUX] the vDSO object does not fit its window: processes call the syscall");
            return;
        }
        let Some(run) = sealed::seal_with(pages, true, |dst| dst[..image.len()].copy_from_slice(image)) else {
            azos_records::kwarn!("[LINUX] the vDSO object could not be sealed: processes call the syscall");
            return;
        };
        PAGES.store(run.pages, Ordering::Relaxed);
        BASE.store(base, Ordering::Relaxed);
        PA.store(run.pa, Ordering::Release);
    }

    /// Map the object into `user_pt` and return `aux` with its address, plus the page-table frames the mapping built.
    /// Not mapped, and `aux` unchanged, when none was sealed or the data page it reads is not at `VDSO_USER_BASE`.
    pub fn with_vdso(user_pt: usize, aux: &azos_image::ImageAux) -> (azos_image::ImageAux, u32) {
        let (pa, pages) = (PA.load(Ordering::Acquire), PAGES.load(Ordering::Relaxed));
        let data = azos_mm::vdso::vdso_phys();
        if pa == 0 || data == 0 || vmm::translate(user_pt, azos_abi::vdso::VDSO_USER_BASE) != Some(data) {
            return (*aux, 0);
        }
        let _ = crate::scheduler::take_current_pt_build();
        let base = BASE.load(Ordering::Relaxed);
        let mapped = sealed::map(sealed::Run { pa, pages, exec: true }, user_pt, base);
        let built = crate::scheduler::take_current_pt_build();
        match mapped {
            Some(()) => (azos_image::ImageAux { sysinfo_ehdr: base as u64, ..*aux }, built),
            None => {
                azos_records::kwarn!("[LINUX] the vDSO object could not be mapped: this process calls the syscall");
                (*aux, built)
            }
        }
    }
}

#[cfg(feature = "personality-linux")]
pub use on::{set_image, with_vdso};

/// With the Linux personality out nothing is mapped and no tag is added.
#[cfg(not(feature = "personality-linux"))]
pub fn with_vdso(_user_pt: usize, aux: &azos_image::ImageAux) -> (azos_image::ImageAux, u32) {
    (*aux, 0)
}
