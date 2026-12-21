// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![cfg_attr(feature = "kasan", feature(sanitize))]

extern crate alloc;

pub mod addr;
pub mod frame;
pub mod buddy;
pub mod zone;
pub mod pmm;
pub mod access;
pub mod vmm;
/// Every page-table word goes through here.
pub mod pt;
#[cfg(feature = "pt-pool")]
pub mod ptpool;
#[cfg(feature = "pt-protection")]
pub mod ptprot;
/// CAS of a page-table word the user mapper and the kernel-half merge can race for.
pub mod pte_install;
/// Merged-root roster walk. One `PT_META` hold per root.
mod roster;
pub mod budget;
pub mod wx;
pub mod text_poke;
pub mod cow;
mod cow_table;
pub mod mapping;
/// A page's state in its object. The same word on every ISA.
pub mod slot;
pub mod anon_obj;
pub mod resv;
pub mod zpool;
pub mod aging;
pub mod swap;
pub mod pager;
pub mod aspace;
pub mod memobj;
pub mod contain;
/// Keeps a frame a kernel copy is using from being freed under it.
pub mod uaccess;
pub mod image_frames;
pub mod sealed;
pub mod kheap;
pub mod kstack;
mod kstack_lists;
/// Kconfig `KHEAP_GUARD_*`: red zones, poison and quarantine around every heap block.
pub mod kheap_guard;
#[cfg(feature = "kasan")]
pub mod kasan;
pub mod kheap_leaks;
pub mod slab;
pub mod cache;
pub mod boot_cache;
#[cfg(feature = "kheap-census")]
pub mod kheap_census;
pub mod vdso;
