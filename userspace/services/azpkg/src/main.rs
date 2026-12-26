// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `AZPKG.ELF`: install signed application packages. Its authority is a `WRITE` call capability on `endpoint.packages` (`PKGD.ELF`, `userspace/lib/packages`). It reads the named file, which the shell opens and lends it, into a memory object, hands the installer that capability and the length, and prints the answer.
//!
//! ```text
//! azpkg admit FILE     would the device take the package in FILE? changes nothing
//! azpkg install FILE   admit it, stage it and journal the decision
//! azpkg fetch          get the package from the pinned HTTPS source SOURCE.CFG
//!                    describes and install it, as install does
//! azpkg update FILE    stage the whole-system update in FILE into the inactive slot
//! azpkg fetch-update   the same for a bundle the installer gets from SOURCE.CFG's source
//! azpkg list           the staged packages: name and version as their signed metadata says, and id
//! azpkg remove ID      unstage the package whose id is ID (64 hex digits)
//! azpkg remove F.AZP   delete the staged file F.AZP, which cannot be read
//! ```
//! Exit 0. 1 when the installer refused. 2 on a usage error, no endpoint, or no such file. 3 when the installer failed.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;
use azos_packages::cli::{self, Fail, Opener};
use azos_packages::{Cap, MsgDesc, PackagesClient, PkgMem, Transport};
use sys::roles::Role;
use sys::targets::File;

/// The transport: the v2 call on the endpoint capability. The package object is this call's alone, so a call that fails
/// before the installer took it closes it.
struct Ep(azos_abi::cap::HandleWord);

impl Transport for Ep {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        let sent = *msg;
        let r = azos_idl::Transport::call(&sys::dev::Ep(self.0), msg);
        if r.is_err() {
            // A refused admission leaves its counter-offer in `msg`, and what was sent did not move.
            let left = if msg.n_caps != 0 { &*msg } else { &sent };
            for c in left.caps.iter().take(left.n_caps as usize) {
                let _ = sys::caps::close(c.handle_word().unwrap_or(0));
            }
        }
        r
    }
}

/// The row's own directory. A program started without the file (over SSH) opens it there, and nowhere else.
const OWN: &[u8] = b"/fat";

/// The file lent under its place in the command line, or else the one called `path` in [`OWN`].
fn package_file(path: &[u8]) -> Option<sys::CapRef<'static, File>> {
    if let Ok(lent) = sys::roles::cap::<File>(Role::Grant(cli::FILE_PLACE)) {
        return Some(lent);
    }
    let name = if path.first() == Some(&b'/') { sys::name_beneath(OWN, path)? } else { path };
    sys::fs::open_own(name, sys::OpenFlags::READ).ok().map(sys::Cap::leak)
}

/// Reads the file into a new memory object. The call moves that capability to the installer. This program keeps the mapping and no handle. The installer releases it.
struct Files;

impl Opener for Files {
    fn open(&mut self, path: &[u8]) -> Option<(Cap<PkgMem>, u32)> {
        let mut p = [0u8; 128];
        if path.len() >= p.len() {
            return None;
        }
        p[..path.len()].copy_from_slice(path);
        let cpath = &p[..path.len() + 1];
        let file = package_file(cpath)?;
        let len = u32::try_from(sys::fs::stat(file).ok()?.size).ok().filter(|&n| n != 0)?;
        let (obj, va) = sys::mem::create_mapped((len as u64).div_ceil(sys::page_size() as u64), sys::SHM_RW).ok()?;
        // SAFETY: the kernel mapped `len` bytes, rounded up to pages, at `va`, read-write, for this task. The slice ends before the call that hands the object on.
        let dst = unsafe { core::slice::from_raw_parts_mut(va.as_ptr(), len as usize) };
        let mut at = 0;
        while at < dst.len() {
            match sys::fs::read_at(file, at as u64, &mut dst[at..]) {
                Ok(r @ 1..) => at += r,
                _ => {
                    let _ = sys::mem::release(obj);
                    return None;
                }
            }
        }
        Some((Cap::from_raw(obj.into_raw()), len))
    }
}

/// Output in whole pieces: a line is one `write`, so another task's output cannot land in the middle of it.
struct Out {
    b: [u8; 256],
    n: usize,
    to: sys::roles::Role,
}

impl Out {
    fn flush(&mut self) {
        let _ = sys::roles::write_all(self.to, &self.b[..self.n]);
        self.n = 0;
    }
}

impl core::fmt::Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &c in s.as_bytes() {
            if self.n == self.b.len() {
                self.flush();
            }
            self.b[self.n] = c;
            self.n += 1;
            if c == b'\n' {
                self.flush();
            }
        }
        Ok(())
    }
}

/// The row's `Cap<Endpoint>` (its only one; the topology says which). Ring 3 has no by-name lookup, so this scans pool indexes.
fn find_endpoint() -> Option<azos_abi::cap::HandleWord> {
    (0..azos_limits::IPC_ENDPOINTS as u32).find_map(|i| {
        sys::caps::find::<sys::targets::Endpoint>(i).ok().map(|h| h.raw())
    })
}

fn run() -> i32 {
    use core::fmt::Write;
    let mut out = Out { b: [0; 256], n: 0, to: sys::roles::Role::Out };
    let mut err = Out { b: [0; 256], n: 0, to: sys::roles::Role::Log };
    let mut args: [&[u8]; 4] = [b""; 4];
    let argc = sys::argc().saturating_sub(1).min(args.len());
    for (i, a) in args.iter_mut().enumerate().take(argc) {
        *a = sys::arg(i + 1).unwrap_or(b"");
    }
    let cmd = match cli::parse(&args[..argc]) {
        Ok(c) => c,
        Err(why) => {
            let _ = write!(err, "azpkg: {}\n{}", why, cli::USAGE);
            return 2;
        }
    };
    let Some(ep) = find_endpoint() else {
        let _ = write!(err, "azpkg: no packages endpoint (the row holds no call capability on endpoint.packages)\n");
        return 2;
    };
    let mut client = PackagesClient::new(Ep(ep));
    let code = match cli::run(&cmd, &mut client, &mut Files, &mut out) {
        Ok(code) => code,
        Err(Fail::Call(e)) => {
            let _ = write!(err, "azpkg: the installer did not answer: {:?}\n", e);
            3
        }
        Err(Fail::Open) => {
            let _ = write!(err, "azpkg: cannot open the package file (over SSH it has to be in /fat)\n");
            2
        }
        Err(Fail::Out) => 3,
    };
    out.flush();
    err.flush();
    code
}

#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: sys::StartupWord) -> ! {
    sys::startup_init(a1);
    let code = run();
    sys::exit(code)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(70);
}
