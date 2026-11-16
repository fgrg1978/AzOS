// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The personality contract.
//!
//! A personality is the system-call ABI a task speaks: native, or a foreign
//! one such as Linux's. Which ones exist is closed at build time (Kconfig), so
//! a call is routed by a `match` over the enabled ones, generated from one
//! list by [`personalities!`]: a disabled personality's type, arm and code are
//! not compiled, and a native task's call meets the native arm first. There
//! is no table of function pointers and no `dyn`.
//!
//! A personality is a zero-sized type with static methods: [`Personality`]
//! here, and whatever calls the crate that lists them routes (each a trait of
//! that crate, implemented for the same types).
#![no_std]
#![forbid(unsafe_code)]

use azos_abi::error::Status;

pub mod driver_env;

pub use azos_abi::personality::PersonalityId;

/// A personality's per-task state as the word the scheduler keeps in the
/// task's slot (`azos_sched::task::PersonalityState`). The scheduler stores
/// it, clears it for a slot's new occupant and copies it to a thread the task
/// starts; only the personality reads it. All-zero is a fresh task's state.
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
    /// The row value that names it (`abi = "<name>"`): its row of
    /// [`PersonalityId::KNOWN`], which the list checks.
    const NAME: &'static str;
    /// What it keeps per task: `()` for one that keeps nothing.
    type State: StateWord;
    /// A native status as this personality's system-call return word: what a
    /// refusal the kernel decides before the personality runs (the Domain's
    /// pledge mask) answers its program.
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

/// Does arm `want` take a call of `id`? Out of the macro so the canary is
/// this crate's feature, whichever crate expands the list.
#[doc(hidden)]
#[inline(always)]
pub const fn arm(id: PersonalityId, want: PersonalityId) -> bool {
    cfg!(feature = "personality-first-arm-canary") || id.0 == want.0
}

/// The static dispatch over a list of personalities.
///
/// ```ignore
/// azos_personality::personalities! {
///     [azos_personality::Native, #[cfg(feature = "personality-linux")] crate::linux::Linux]
///     /// A call of the task's personality.
///     pub fn syscall[id](num: u64, a0: u64) -> i64 = syscall(num, a0) else native_default(num);
///     pub fn encode_status[id](s: Status) -> i64 = encode_status(s) else s.to_syscall_ret();
/// }
/// ```
///
/// The list also generates `built(id) -> bool` (does this build list `id`?)
/// and checks each listed personality's `NAME` and `ID` against
/// [`PersonalityId::KNOWN`].
///
/// Each `fn` line generates `fn name(id: PersonalityId, params) -> ret` (the
/// name in brackets is the id parameter's, which the `else` answer may read), one
/// `match` arm per listed personality in the list's order (each arm keeps the
/// attributes written before its type, so `#[cfg]` compiles it out), calling
/// `<P>::method(args)` through whatever trait the expanding crate implements
/// for `P`; an id no arm takes answers the `else` expression. One list, so no
/// call can be routed for a personality another call does not know.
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

/// The list's registry: each listed personality's name and id are a row of
/// [`PersonalityId::KNOWN`] (a build cannot list a personality under a name
/// rows do not use), and [`built`](self) answers whether an id is one this
/// build lists, what a spawn asks of a row's personality.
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
