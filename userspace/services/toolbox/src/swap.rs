// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `swapon NAME` and `swapoff NAME` swap the area of the `[swap.NAME]` row on and off. The authority is the row's grant (`{ kind = "node", target = "swap.NAME", perm = "w" }`): a name the image's row was not given has no handle, and the tool says so. Exit status: 0 done, 1 refused or not given, 16 bad arguments.

use super::{fail, put, put_num, Role};
use azos_abi::call_error::{SwapError, TableError};
use azos_libsys as sys;

/// Bad arguments.
const EXIT_USAGE: i32 = 16;

pub fn run(on: bool) -> i32 {
    let who: &[u8] = if on { b"swapon" } else { b"swapoff" };
    let name = match (sys::argc(), sys::arg(1)) {
        (2, Some(n)) => n,
        _ => {
            fail(who, if on { b"usage: swapon NAME" } else { b"usage: swapoff NAME" });
            return EXIT_USAGE;
        }
    };
    let cap = match sys::caps::swap(name) {
        Ok(c) => c,
        Err(TableError::NotFound) => {
            fail(who, b"this image's row grants no swap right on that name");
            return 1;
        }
        Err(_) => {
            fail(who, b"not a swap row name");
            return EXIT_USAGE;
        }
    };
    let done = if on { sys::swap::on(&cap).map(Some) } else { sys::swap::off(&cap).map(|()| None) };
    match done {
        Ok(Some(slots)) => {
            let _ = put(Role::Out, name);
            let _ = put(Role::Out, b": ");
            put_num(Role::Out, slots as u64);
            let _ = put(Role::Out, b" slots\n");
            0
        }
        Ok(None) => 0,
        Err(e) => {
            fail(who, why(e));
            1
        }
    }
}

fn why(e: SwapError) -> &'static [u8] {
    match e {
        SwapError::Busy => b"busy: another call runs, or an area is already attached",
        SwapError::NotFound => b"the topology has no such row or volume",
        SwapError::Refused => b"the volume gives no fixed extents",
        SwapError::Again => b"a page still lives on the area; try again",
        SwapError::Invalid => b"no area of that row is attached",
        SwapError::Unsupported => b"this kernel has no swap on extents",
        SwapError::Cap(_) => b"the swap right was refused",
        _ => b"refused",
    }
}
