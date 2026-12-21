// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A tuple of [`BootCache`]s run as one set, in tuple order.

use azos_memory_api::BootCache;

pub trait BootCaches {
    /// Stops at the first cache that fails and returns its name.
    fn provision() -> Result<(), &'static str>;
    /// Runs every cache, even after one fails.
    fn preload() -> bool;
    fn sealed() -> bool;
}

macro_rules! boot_caches {
    ($($c:ident),+) => {
        impl<$($c: BootCache),+> BootCaches for ($($c,)+) {
            fn provision() -> Result<(), &'static str> {
                $($c::provision()?;)+
                Ok(())
            }
            fn preload() -> bool { $($c::preload())&+ }
            fn sealed() -> bool { $($c::sealed())&&+ }
        }
    };
}

boot_caches!(A);
boot_caches!(A, B);
boot_caches!(A, B, C);
boot_caches!(A, B, C, D);
boot_caches!(A, B, C, D, E);
boot_caches!(A, B, C, D, E, F);
boot_caches!(A, B, C, D, E, F, G);
boot_caches!(A, B, C, D, E, F, G, H);

#[cfg(test)]
mod tests {
    extern crate std;

    use super::BootCaches;
    use azos_memory_api::BootCache;
    use std::{cell::RefCell, vec, vec::Vec};

    struct State {
        log: Vec<&'static str>,
        fail: Option<&'static str>,
        unfilled: Option<&'static str>,
        open: Option<&'static str>,
    }

    std::thread_local!(static STATE: RefCell<State> =
        const { RefCell::new(State { log: Vec::new(), fail: None, unfilled: None, open: None }) });

    macro_rules! dummy {
        ($t:ident, $name:literal) => {
            struct $t;
            impl BootCache for $t {
                fn provision() -> Result<(), &'static str> {
                    STATE.with_borrow_mut(|s| {
                        s.log.push(concat!("provision ", $name));
                        if s.fail == Some($name) { Err($name) } else { Ok(()) }
                    })
                }
                fn preload() -> bool {
                    STATE.with_borrow_mut(|s| {
                        s.log.push(concat!("preload ", $name));
                        s.unfilled != Some($name)
                    })
                }
                fn sealed() -> bool { STATE.with_borrow(|s| s.open != Some($name)) }
            }
        };
    }

    dummy!(Tcp, "tcp");
    dummy!(Ep, "endpoint");
    dummy!(Obj, "memobj");

    type Set = (Tcp, Ep, Obj);

    fn reset(fail: Option<&'static str>, unfilled: Option<&'static str>, open: Option<&'static str>) {
        STATE.set(State { log: Vec::new(), fail, unfilled, open });
    }

    fn log() -> Vec<&'static str> { STATE.with_borrow(|s| s.log.clone()) }

    #[test]
    fn provision_runs_in_tuple_order() {
        reset(None, None, None);
        assert_eq!(Set::provision(), Ok(()));
        assert_eq!(log(), vec!["provision tcp", "provision endpoint", "provision memobj"]);
    }

    #[test]
    fn provision_stops_at_first_failure() {
        reset(Some("endpoint"), None, None);
        assert_eq!(Set::provision(), Err("endpoint"));
        assert_eq!(log(), vec!["provision tcp", "provision endpoint"]);
    }

    #[test]
    fn preload_runs_all_after_failure() {
        reset(None, Some("tcp"), None);
        assert!(!Set::preload());
        assert_eq!(log(), vec!["preload tcp", "preload endpoint", "preload memobj"]);
        reset(None, None, None);
        assert!(Set::preload());
        reset(None, Some("memobj"), None);
        assert!(!Set::preload());
    }

    #[test]
    fn sealed_needs_every_cache() {
        reset(None, None, None);
        assert!(Set::sealed());
        for open in ["tcp", "endpoint", "memobj"] {
            reset(None, None, Some(open));
            assert!(!Set::sealed(), "{open} open");
        }
    }
}
