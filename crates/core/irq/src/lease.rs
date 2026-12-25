// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A prepared interrupt route held by a driver that is not running yet. Dropped before the driver says it runs, it gives the
//! route's identities back, and only once the source is known unable to send its message: a block returned earlier would be
//! reissued while the device can still write the old one.

use core::ops::{Deref, DerefMut};

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Held,
    Running,
    Quiet,
}

pub struct Lease<'r, R> {
    route: &'r mut R,
    release: fn(&mut R),
    disarm: Option<&'r dyn Fn()>,
    state: State,
}

impl<'r, R> Lease<'r, R> {
    /// `release` gives the route's identities back; it must do nothing for a route that was never prepared.
    pub fn new(route: &'r mut R, release: fn(&mut R)) -> Self {
        Lease { route, release, disarm: None, state: State::Held }
    }

    /// `disarm` makes the driver stop answering for this route's identities. It runs before they go back, so the next holder of an
    /// identity is never matched first by the driver that failed.
    pub fn disarmed_by(mut self, disarm: &'r dyn Fn()) -> Self {
        self.disarm = Some(disarm);
        self
    }

    /// The driver is up and takes this route's interrupts.
    pub fn running(&mut self) {
        if self.state == State::Held {
            self.state = State::Running;
        }
    }

    pub fn is_running(&self) -> bool {
        self.state == State::Running
    }

    /// The source can no longer send a message (its MSI and MSI-X are off and read back off). Whatever the driver said before, the
    /// route goes back when the lease ends.
    pub fn quiet(&mut self) {
        self.state = State::Quiet;
    }
}

impl<R> Deref for Lease<'_, R> {
    type Target = R;
    fn deref(&self) -> &R {
        self.route
    }
}

impl<R> DerefMut for Lease<'_, R> {
    fn deref_mut(&mut self) -> &mut R {
        self.route
    }
}

impl<R> Drop for Lease<'_, R> {
    fn drop(&mut self) {
        if self.state == State::Quiet || cfg!(feature = "lease-release-unquiet-canary") && self.state == State::Held {
            if let Some(disarm) = self.disarm.filter(|_| !cfg!(feature = "lease-release-armed-canary")) {
                disarm();
            }
            (self.release)(self.route);
        }
    }
}
