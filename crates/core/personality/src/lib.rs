// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A personality is the system-call ABI a task speaks.
//! [`personalities!`] matches the set, which is closed at build time.
//! A disabled personality is not compiled. There is no function-pointer table and no `dyn`.
//! The native arm is first. Each one is a zero-sized type: [`Personality`] plus the routing crate's traits.
#![no_std]
#![forbid(unsafe_code)]

use azos_abi::error::Status;

pub mod driver_env;

pub use azos_abi::personality::PersonalityId;

/// Per-task state in the scheduler slot word (`azos_sched::task::PersonalityState`).
/// The scheduler stores it, clears it for a new occupant, and copies it to a thread the task starts.
/// Only the personality reads it. All-zero is a fresh task.
pub trait StateWord: Copy + Default + Send + Sync + 'static {
    fn from_word(w: u64) -> Self;
    fn to_word(self) -> u64;
}

/// A personality that keeps nothing per task.
impl StateWord for () {
    #[inline(always)]
    fn from_word(_: u64) -> Self {}
    #[inline(always)]
    fn to_word(self) -> u64 {
        0
    }
}

/// What every personality is.
pub trait Personality: 'static {
    /// The id its tasks carry.
    const ID: PersonalityId;
    /// The `abi = "<name>"` row in [`PersonalityId::KNOWN`]. The personality list checks the pair.
    const NAME: &'static str;
    /// What it keeps per task: `()` for one that keeps nothing.
    type State: StateWord;
    /// A native status as this ABI's return word, when the kernel refuses before the personality runs.
    fn encode_status(s: Status) -> i64;
}

/// The native personality.
pub struct Native;

impl Personality for Native {
    const ID: PersonalityId = PersonalityId::NATIVE;
    const NAME: &'static str = "native";
    type State = ();
    #[inline(always)]
    fn encode_status(s: Status) -> i64 {
        s.to_syscall_ret()
    }
}

/// Does arm `want` take a call of `id`?
/// Outside the macro so the canary feature stays this crate's, whichever crate expands the list.
#[doc(hidden)]
#[inline(always)]
pub const fn arm(id: PersonalityId, want: PersonalityId) -> bool {
    cfg!(feature = "personality-first-arm-canary") || id.0 == want.0
}

/// Static dispatch over one list of personalities.
/// The list also generates `built(id) -> bool` and checks each `NAME` and `ID` against [`PersonalityId::KNOWN`].
/// A `fn` line becomes `fn name(id, params) -> ret`. The name in brackets is the id parameter, which `else` may read.
/// Each personality is one `match` arm, in list order, keeping its attributes so `#[cfg]` can omit it.
/// The arm calls `<P>::method` through the trait the expanding crate implements for `P`.
/// An id no arm takes runs `else`. One list, so no call is routed for a personality another call does not know.
#[macro_export]
macro_rules! personalities {
    (
        $list:tt
        $(
            $(#[$fm:meta])*
            $vis:vis fn $name:ident [ $id:ident ] $params:tt -> $ret:ty = $method:ident $args:tt else $default:expr ;
        )+
    ) => {
        $crate::__personality_registry! { $list }
        $( $crate::__personality_fn! { $list $(#[$fm])* $vis fn $name [ $id ] $params -> $ret = $method $args else $default } )+
    };
}

/// Each listed personality's name and id must be a row of [`PersonalityId::KNOWN`].
/// [`built`](self) reports whether this build lists an id, which is what a spawn asks of a row.
#[doc(hidden)]
#[macro_export]
macro_rules! __personality_registry {
    ( [ $( $(#[$m:meta])* $p:path ),+ $(,)? ] ) => {
        const _: () = {
            $(
                $(#[$m])*
                assert!(
                    $crate::PersonalityId::is_known(<$p as $crate::Personality>::NAME, <$p as $crate::Personality>::ID),
                    "a listed personality's NAME and ID are not a row of PersonalityId::KNOWN",
                );
            )+
        };

        /// Does this build answer personality `id`?
        pub fn built(id: $crate::PersonalityId) -> bool {
            match id {
                $(
                    $(#[$m])*
                    _ if id.0 == <$p as $crate::Personality>::ID.0 => true,
                )+
                _ => false,
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __personality_fn {
    (
        [ $( $(#[$m:meta])* $p:path ),+ $(,)? ]
        $(#[$fm:meta])*
        $vis:vis fn $name:ident [ $id:ident ] ( $($params:tt)* ) -> $ret:ty = $method:ident $args:tt else $default:expr
    ) => {
        $(#[$fm])*
        #[inline(always)]
        $vis fn $name($id: $crate::PersonalityId, $($params)*) -> $ret {
            match $id {
                $(
                    $(#[$m])*
                    _ if $crate::arm($id, <$p as $crate::Personality>::ID) => <$p>::$method $args,
                )+
                _ => $default,
            }
        }
    };
}
