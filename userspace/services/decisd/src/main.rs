// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `DECISD.ELF` serves `Decisions` on `endpoint.decisions` from admin-region records. A record's subject may be a task, so the row has to grant that view.
//! Badge `DECISIONS_EXPORT_BADGE` (a gateway's export-only right) is answered from `decisions/export` alone: Domains whose rows say `export_decisions = true`. `DECISD_SEAL_MARK` maps `klog.sec` read-only (none of the kernel's other records), and `sealed` reads the event and the seal that covers it.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod bin;

use azos_decisions::{MsgDesc, Service};
use azos_inspect_lib::{Inspector, Source, Value};
use azos_libsys as sys;
use azos_srv::sys::Calls;
use azos_srv::{Handler, Server};
use bin::BinSource;

const FILE_MAX: usize = bin::MAX * azos_decisions::PROVENANCE_SIZE;

static SERVICE: sys::Lock<Service<BinSource<azos_audit::Reader>>> = sys::Lock::new(Service(BinSource::new()));

/// `path`'s entries packed into `buf`, the first `size` bytes of each (a later minor's entry is longer), in slot order; an empty slot is skipped and the decoder sorts by id. Bytes written, or 0 when the tree is absent: no decision records, or no admin region.
fn read_entries(tree: &mut Inspector<'static>, path: &str, size: usize, buf: &mut [u8]) -> usize {
    tree.with(Source::Admin, |r| {
        let mut at = 0;
        let Some(dir) = r.lookup(path)? else { return Ok(0) };
        r.children(dir, &mut |_, v| {
            if let Value::Bytes(b) = v {
                if b.as_bytes().len() >= size && at + size <= buf.len() {
                    buf[at..at + size].copy_from_slice(&b.as_bytes()[..size]);
                    at += size;
                }
            }
        })?;
        Ok(at)
    })
    .unwrap_or(0)
}

/// Records are read again for every call. The kernel writes each one where it is recorded, so a call sees every decision made before it, with no wait.
struct Decisions<'a> {
    svc: &'a mut Service<BinSource<azos_audit::Reader>>,
    tree: Option<Inspector<'static>>,
    file: &'a mut [u8],
}

impl Handler<Calls> for Decisions<'_> {
    fn call(&mut self, _k: &mut Calls, _handle: u64, req: &MsgDesc, rep: &mut MsgDesc) {
        let tree = &mut self.tree;
        bin::serve(self.svc, req, rep, self.file, |path, size, buf| tree.as_mut().map_or(0, |t| read_entries(t, path, size, buf)));
    }
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    // The one reference, for the life of the program.
    let svc = SERVICE.lock().leak();
    let _ = sys::console_write(sys::STDOUT, b"[decisd] AzOS decision server (Decisions on endpoint.decisions)\n");
    let mut file = [0u8; FILE_MAX];
    let public = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).ok();
    let admin = sys::inspect_map(azos_abi::cap::SHM_INSPECT_ADMIN).ok();
    // SAFETY: the mappings live as long as the task, read-only, and the kernel
    // writes them only with aligned 64-bit stores.
    let tree = public.and_then(|p| unsafe { Inspector::from_mapped(p, admin) }.ok()).filter(|t| t.has_admin());
    if tree.is_none() {
        let _ = sys::console_write(sys::STDOUT, b"[decisd] no admin introspection region: it answers as if the kernel held no decision\n");
    }
    match azos_audit::map().map(|r| azos_audit::Reader::open(&r)) {
        Some(Ok(r)) => svc.0.set_ring(r),
        Some(Err(_)) => {
            let _ = sys::console_write(sys::STDOUT, b"[decisd] klog.sec holds no security ring of this format: sealed answers unavailable\n");
        }
        None => {}
    }
    Server::calls_only(Calls).run(&mut Decisions { svc, tree, file: &mut file })
}
