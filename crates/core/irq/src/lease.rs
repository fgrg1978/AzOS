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
    release: fn(&mut R, &dyn Fn(u32)),
    disarm: Option<&'r dyn Fn(u32)>,
    state: State,
}

impl<'r, R> Lease<'r, R> {
    /// `release` gives the route's identities back, each told to the function it is handed before anything else is done with it. It must
    /// do nothing for a route that was never prepared.
    pub fn new(route: &'r mut R, release: fn(&mut R, &dyn Fn(u32))) -> Self {
        Lease { route, release, disarm: None, state: State::Held }
    }

    /// `disarm` makes the driver stop answering for the identity it is given. It runs before that one goes back, so the next holder is
    /// never matched first by the driver that failed. A driver refuses a second device of its kind while the first runs: what it answers
    /// for then is not this route's, and must stay.
    pub fn disarmed_by(mut self, disarm: &'r dyn Fn(u32)) -> Self {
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
            match self.disarm.filter(|_| !cfg!(feature = "lease-release-armed-canary")) {
                Some(disarm) => (self.release)(self.route, disarm),
                None => (self.release)(self.route, &|_| ()),
            }
        }
    }
}
