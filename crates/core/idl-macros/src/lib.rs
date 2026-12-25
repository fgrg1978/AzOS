// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `#[azos_interface(id = N, level = L [, words = W])]`. `expand` is a plain function so the tests below see the exact error.
#![forbid(unsafe_code)]

mod lint;

use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote};
use syn::{
    parse::Parser, punctuated::Punctuated, spanned::Spanned, Expr, ExprLit, FnArg, Ident, ItemTrait, Lit, Meta,
    MetaNameValue, Pat, ReturnType, Token, TraitItem, Type,
};

/// ABI ceiling on inline words, checked here for a literal `words = W`
/// (the runtime asserts it again against `azos_abi`).
const WORDS_CEILING: usize = 8;

const FLAG_IDEMPOTENT: u8 = 1;
const FLAG_AT_MOST_ONCE: u8 = 2;
const FLAG_ONCE_ONLY: u8 = 4;
/// The effect word: the class (`azos_idl::EFFECT_*`) at bit 3, the physical
/// bit at 5.
const EFFECT_SHIFT: u8 = 3;
const FLAG_PHYSICAL: u8 = 1 << 5;

/// The failure-contract attributes (besides the three delivery flags); all of
/// them are removed from the emitted trait.
const CONTRACT_ATTRS: &[&str] =
    &["idempotent", "at_most_once", "once_only", "on_failure", "deadline_ns", "budget_us", "effect", "unstable", "op"];

/// `#[on_failure(..)]`: what the system does when the op's service fails.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnFailure {
    Degrade,
    SafeState,
    Restart,
    Escalate,
}

impl OnFailure {
    fn parse(name: &str) -> Option<OnFailure> {
        match name {
            "degrade" => Some(OnFailure::Degrade),
            "safe_state" => Some(OnFailure::SafeState),
            "restart" => Some(OnFailure::Restart),
            "escalate" => Some(OnFailure::Escalate),
            _ => None,
        }
    }
    /// The `azos_idl::OnFailure` variant this expands to.
    fn variant(self) -> Ident {
        match self {
            OnFailure::Degrade => format_ident!("Degrade"),
            OnFailure::SafeState => format_ident!("SafeState"),
            OnFailure::Restart => format_ident!("Restart"),
            OnFailure::Escalate => format_ident!("Escalate"),
        }
    }
}

#[proc_macro_attribute]
pub fn azos_interface(attr: proc_macro::TokenStream, item: proc_macro::TokenStream) -> proc_macro::TokenStream {
    match expand(attr.into(), item.into()) {
        Ok(ts) => ts.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

/// `#[azos_idl::unstable_layout]`: the type is a layout outside the ABI (the
/// snapshot lint records it as such). The item is emitted unchanged.
#[proc_macro_attribute]
pub fn unstable_layout(attr: proc_macro::TokenStream, item: proc_macro::TokenStream) -> proc_macro::TokenStream {
    if !attr.is_empty() {
        return syn::Error::new(Span::call_site(), "unstable_layout takes no arguments").to_compile_error().into();
    }
    item
}

struct Args {
    id: u32,
    level: u16,
    /// `words = W`, if given.
    words: Option<usize>,
}

fn int_value<T: core::str::FromStr>(nv: &MetaNameValue, what: &str) -> syn::Result<T>
where
    T::Err: core::fmt::Display,
{
    match &nv.value {
        Expr::Lit(ExprLit { lit: Lit::Int(i), .. }) => i.base10_parse::<T>(),
        other => Err(syn::Error::new(other.span(), format!("azos_interface: `{what}` must be an integer literal"))),
    }
}

fn parse_args(attr: TokenStream) -> syn::Result<Args> {
    let list = Punctuated::<MetaNameValue, Token![,]>::parse_terminated
        .parse2(attr)
        .map_err(|e| syn::Error::new(e.span(), format!("azos_interface: expected `id = N, level = L`: {e}")))?;
    let (mut id, mut level, mut words) = (None, None, None);
    for nv in &list {
        let key = nv.path.get_ident().map(|i| i.to_string()).unwrap_or_default();
        let dup = |k: &str| syn::Error::new_spanned(&nv.path, format!("azos_interface: `{k}` given twice"));
        match key.as_str() {
            "id" => {
                if id.is_some() { return Err(dup("id")); }
                id = Some(int_value::<u32>(nv, "id")?);
            }
            "level" => {
                if level.is_some() { return Err(dup("level")); }
                level = Some(int_value::<u16>(nv, "level")?);
            }
            "words" => {
                if words.is_some() { return Err(dup("words")); }
                words = Some(int_value::<usize>(nv, "words")?);
            }
            other => {
                return Err(syn::Error::new_spanned(
                    &nv.path,
                    format!("azos_interface: unknown argument `{other}` (expected `id`, `level`, `words`)"),
                ))
            }
        }
    }
    let id = id.ok_or_else(|| syn::Error::new(Span::call_site(), "azos_interface: missing `id = N` (a non-zero interface id)"))?;
    let level = level.ok_or_else(|| {
        syn::Error::new(Span::call_site(), "azos_interface: missing `level = L` (the interface's stability level, from 1)")
    })?;
    if id == 0 {
        return Err(syn::Error::new(Span::call_site(), "azos_interface: `id` 0 is reserved (a zeroed message must name no interface)"));
    }
    if level == 0 {
        return Err(syn::Error::new(Span::call_site(), "azos_interface: `level` 0 is reserved for the pre-IDL protocols; levels start at 1"));
    }
    if let Some(w) = words {
        if !(1..=WORDS_CEILING).contains(&w) {
            return Err(syn::Error::new(Span::call_site(), format!("azos_interface: `words = {w}` is outside 1..={WORDS_CEILING}, the ABI ceiling on inline words")));
        }
    }
    Ok(Args { id, level, words })
}

struct Param {
    name: Ident,
    ty: Type,
}

struct Method {
    ident: Ident,
    /// `&mut self` (true) or `&self` (false).
    mutable: bool,
    params: Vec<Param>,
    ret: Type,
    flags: u8,
    on_failure: Option<OnFailure>,
    /// `#[deadline_ns = N]`, 0 = none declared.
    deadline_ns: u64,
    /// `#[budget_us = N]`, 0 = none declared.
    budget_us: u32,
    /// `#[unstable]`.
    unstable: bool,
    /// `#[op = EXPR]`: the op number, a `u16` constant expression, when the
    /// interface takes its numbers from another table (the kernel's).
    op: Option<Expr>,
    attrs: Vec<syn::Attribute>,
}

/// The value of a `#[name = N]` attribute: a non-zero integer literal.
fn contract_int<T: core::str::FromStr + PartialEq + Default>(a: &syn::Attribute, name: &str, errs: &mut Vec<syn::Error>) -> Option<T>
where
    T::Err: core::fmt::Display,
{
    let Meta::NameValue(nv) = &a.meta else {
        errs.push(syn::Error::new_spanned(a, format!("azos_interface: `#[{name} = N]` takes an integer literal")));
        return None;
    };
    match int_value::<T>(nv, name) {
        Ok(v) if v == T::default() => {
            errs.push(syn::Error::new_spanned(a, format!("azos_interface: `{name} = 0` declares nothing; give a positive bound or drop the attribute")));
            None
        }
        Ok(v) => Some(v),
        Err(e) => {
            errs.push(e);
            None
        }
    }
}

const EFFECT_USAGE: &str = "azos_interface: `#[effect(..)]` takes one class, `safe`, `reversible` or `irreversible`, and optionally `physical`";

/// The effect word of `#[effect(class [, physical])]`.
fn effect_word(a: &syn::Attribute, errs: &mut Vec<syn::Error>) -> u8 {
    let words = match &a.meta {
        Meta::List(_) => a.parse_args_with(Punctuated::<Ident, Token![,]>::parse_terminated),
        _ => {
            errs.push(syn::Error::new_spanned(a, EFFECT_USAGE));
            return 0;
        }
    };
    let Ok(words) = words else {
        errs.push(syn::Error::new_spanned(a, EFFECT_USAGE));
        return 0;
    };
    let (mut class, mut physical) = (0u8, false);
    for w in &words {
        let c = match w.to_string().as_str() {
            "safe" => 1,
            "reversible" => 2,
            "irreversible" => 3,
            "physical" if !physical => {
                physical = true;
                continue;
            }
            "physical" => {
                errs.push(syn::Error::new_spanned(w, "azos_interface: `physical` given twice in `#[effect(..)]`"));
                continue;
            }
            _ => {
                errs.push(syn::Error::new_spanned(w, EFFECT_USAGE));
                continue;
            }
        };
        if class != 0 && !cfg!(feature = "effect-two-classes-canary") {
            errs.push(syn::Error::new_spanned(w, "azos_interface: `#[effect(..)]` names one class; an op has one effect class"));
        }
        class = c;
    }
    if class == 0 {
        errs.push(syn::Error::new_spanned(a, "azos_interface: `#[effect(..)]` needs a class; `physical` alone declares none"));
    }
    (class << EFFECT_SHIFT) | if physical { FLAG_PHYSICAL } else { 0 }
}

fn parse_method(tf: &syn::TraitItemFn, errs: &mut Vec<syn::Error>) -> Option<Method> {
    let sig = &tf.sig;
    let start = errs.len();
    if tf.default.is_some() {
        errs.push(syn::Error::new_spanned(&tf.default, "azos_interface: an interface method has no body; the implementation is the trait impl"));
    }
    if sig.asyncness.is_some() || sig.constness.is_some() || sig.unsafety.is_some() || sig.abi.is_some() || sig.variadic.is_some() {
        errs.push(syn::Error::new_spanned(sig, "azos_interface: an interface method is a plain `fn` (no async, const, unsafe, extern or variadic)"));
    }
    if !sig.generics.params.is_empty() || sig.generics.where_clause.is_some() {
        errs.push(syn::Error::new_spanned(&sig.generics, "azos_interface: an interface method has no generics or where clause"));
    }
    // Delivery flags and the failure contract.
    let mut flags = 0u8;
    let mut n_flags = 0;
    let mut on_failure: Option<OnFailure> = None;
    let mut deadline_ns = 0u64;
    let mut budget_us = 0u32;
    let mut effect = 0u8;
    let mut unstable = false;
    let mut op: Option<Expr> = None;
    let mut seen_contract: Vec<String> = Vec::new();
    let mut attrs = Vec::new();
    for a in &tf.attrs {
        let name = a.path().get_ident().map(|i| i.to_string());
        let f = match name.as_deref() {
            Some("idempotent") => FLAG_IDEMPOTENT,
            Some("at_most_once") => FLAG_AT_MOST_ONCE,
            Some("once_only") => FLAG_ONCE_ONLY,
            Some("op") => {
                match &a.meta {
                    Meta::NameValue(nv) if op.is_none() => op = Some(nv.value.clone()),
                    Meta::NameValue(_) => errs.push(syn::Error::new_spanned(a, format!("azos_interface: method `{}` has `#[op]` twice", sig.ident))),
                    _ => errs.push(syn::Error::new_spanned(a, "azos_interface: `#[op = N]` takes a `u16` constant expression")),
                }
                continue;
            }
            Some("dry") => {
                errs.push(syn::Error::new_spanned(a, "azos_interface: `#[dry(..)]` is reserved for what a method does in a rehearsal and is refused until rehearsals are served"));
                continue;
            }
            Some(n @ ("on_failure" | "deadline_ns" | "budget_us" | "effect" | "unstable")) => {
                if seen_contract.iter().any(|c| c == n) {
                    errs.push(syn::Error::new_spanned(a, format!("azos_interface: method `{}` has `#[{n}]` twice", sig.ident)));
                    continue;
                }
                seen_contract.push(n.to_string());
                match n {
                    "on_failure" => match a.parse_args::<Ident>() {
                        Ok(id) => match OnFailure::parse(&id.to_string()) {
                            Some(v) if matches!(&a.meta, Meta::List(_)) => on_failure = Some(v),
                            _ => errs.push(syn::Error::new_spanned(a, "azos_interface: `#[on_failure(..)]` takes one of `degrade`, `safe_state`, `restart`, `escalate`")),
                        },
                        Err(_) => errs.push(syn::Error::new_spanned(a, "azos_interface: `#[on_failure(..)]` takes one of `degrade`, `safe_state`, `restart`, `escalate`")),
                    },
                    "deadline_ns" => deadline_ns = contract_int::<u64>(a, n, errs).unwrap_or(0),
                    "budget_us" => budget_us = contract_int::<u32>(a, n, errs).unwrap_or(0),
                    "effect" => effect = effect_word(a, errs),
                    "unstable" if matches!(a.meta, Meta::Path(_)) => unstable = true,
                    _ => errs.push(syn::Error::new_spanned(a, "azos_interface: `#[unstable]` takes no arguments")),
                }
                continue;
            }
            _ => { attrs.push(a.clone()); continue; }
        };
        if !matches!(a.meta, Meta::Path(_)) {
            errs.push(syn::Error::new_spanned(a, "azos_interface: this attribute takes no arguments"));
        }
        flags |= f;
        n_flags += 1;
    }
    if n_flags > 1 {
        errs.push(syn::Error::new_spanned(&sig.ident, format!("azos_interface: method `{}` has more than one of #[idempotent], #[at_most_once], #[once_only]; they are mutually exclusive failure semantics", sig.ident)));
    }
    errs.extend(lint::check_contract(&sig.ident, flags & FLAG_ONCE_ONLY != 0, on_failure.is_some()));
    // Receiver.
    let mut mutable = false;
    let mut inputs = sig.inputs.iter();
    match inputs.next() {
        Some(FnArg::Receiver(r)) if r.reference.is_some() && r.colon_token.is_none() => mutable = r.mutability.is_some(),
        _ => errs.push(syn::Error::new_spanned(sig, "azos_interface: an interface method takes `&self` or `&mut self`")),
    }
    // Parameters.
    let mut params = Vec::new();
    for a in inputs {
        match a {
            FnArg::Typed(pt) if !pt.attrs.is_empty() && !cfg!(feature = "param-attr-ignored-canary") => errs.push(syn::Error::new_spanned(
                &pt.attrs[0],
                "azos_interface: a parameter takes no attribute; `#[label(..)]` is reserved for the per-parameter label policy and is refused until labels are evaluated",
            )),
            FnArg::Typed(pt) => match &*pt.pat {
                Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                    errs.extend(lint::check_param(&pi.ident, &pt.ty));
                    params.push(Param { name: pi.ident.clone(), ty: (*pt.ty).clone() });
                }
                other => errs.push(syn::Error::new_spanned(other, "azos_interface: a parameter is a plain name (`name: Type`)")),
            },
            FnArg::Receiver(r) => errs.push(syn::Error::new_spanned(r, "azos_interface: only the first parameter is the receiver")),
        }
    }
    // Name and return type.
    errs.extend(lint::check_method_name(&sig.ident, &sig.output));
    errs.extend(lint::check_return(&sig.output));
    let ret: Type = match &sig.output {
        ReturnType::Default => syn::parse_quote!(()),
        ReturnType::Type(_, t) => (**t).clone(),
    };
    if errs.len() > start {
        return None;
    }
    Some(Method { ident: sig.ident.clone(), mutable, params, ret, flags: flags | effect, on_failure, deadline_ns, budget_us, unstable, op, attrs })
}

/// The whole expansion. `Err` carries every refusal, combined.
pub(crate) fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let args = parse_args(attr)?;
    let tr: ItemTrait = syn::parse2(item)
        .map_err(|e| syn::Error::new(e.span(), "azos_interface applies to a trait (`pub trait Name { fn op(&mut self, ..) -> R; }`)"))?;

    let mut errs: Vec<syn::Error> = Vec::new();
    if !tr.generics.params.is_empty() || tr.generics.where_clause.is_some() {
        errs.push(syn::Error::new_spanned(&tr.generics, "azos_interface: an interface trait has no generics"));
    }
    if !tr.supertraits.is_empty() {
        errs.push(syn::Error::new_spanned(&tr.supertraits, "azos_interface: an interface trait has no supertraits"));
    }
    if tr.unsafety.is_some() || tr.auto_token.is_some() {
        errs.push(syn::Error::new_spanned(&tr.ident, "azos_interface: an interface trait is a plain `trait`"));
    }
    let mut methods = Vec::new();
    for it in &tr.items {
        match it {
            TraitItem::Fn(f) => {
                if let Some(m) = parse_method(f, &mut errs) {
                    methods.push(m);
                }
            }
            other => errs.push(syn::Error::new_spanned(other, "azos_interface: an interface trait holds methods only (no consts, types or macros)")),
        }
    }
    if tr.items.is_empty() {
        errs.push(syn::Error::new_spanned(&tr.ident, "azos_interface: an interface needs at least one method"));
    }
    if tr.items.len() >= u16::MAX as usize {
        errs.push(syn::Error::new_spanned(&tr.ident, "azos_interface: op numbers are 16 bits; too many methods"));
    }
    // Explicit op numbers are all or nothing: a position-numbered method
    // beside explicit ones could take a number the table already uses.
    let explicit = methods.iter().filter(|m| m.op.is_some()).count();
    if explicit != 0 && explicit != methods.len() {
        errs.push(syn::Error::new_spanned(&tr.ident, "azos_interface: either every method declares `#[op = N]` or none does"));
    }
    // Duplicate names cannot happen (rustc refuses), but two methods whose
    // names differ only in case would collide as `OP_*` constants.
    let mut seen: Vec<String> = Vec::new();
    for m in &methods {
        let up = m.ident.to_string().to_ascii_uppercase();
        if seen.contains(&up) {
            errs.push(syn::Error::new_spanned(&m.ident, "azos_interface: two methods differ only in case; their OP_* constants would collide"));
        }
        seen.push(up);
    }
    // The ring stub decodes `NAME`'s reply with `NAME_reply`.
    for m in &methods {
        let reply = format!("{}_reply", m.ident);
        if let Some(c) = methods.iter().find(|o| o.ident == reply) {
            errs.push(syn::Error::new_spanned(&c.ident, "azos_interface: a method named `<other>_reply` collides with the ring stub's decoder of `<other>`"));
        }
    }
    if let Some(mut first) = errs.pop() {
        while let Some(e) = errs.pop() {
            first.combine(e);
        }
        return Err(first);
    }

    Ok(generate(&args, &tr, &methods))
}

fn generate(args: &Args, tr: &ItemTrait, methods: &[Method]) -> TokenStream {
    let tname = &tr.ident;
    let vis = &tr.vis;
    let name_s = tname.to_string();
    let idl_ty = format_ident!("{}Idl", tname);
    let call_trait = format_ident!("{}Call", tname);
    let client = format_ident!("{}Client", tname);
    let direct = format_ident!("{}Direct", tname);
    let placed = format_ident!("{}Placed", tname);
    let ring = format_ident!("{}Ring", tname);
    let id = args.id;
    let level = args.level;
    let words_limit = match args.words {
        Some(w) => quote!(#w),
        None => quote!(::azos_idl::INLINE_WORDS_MAX),
    };

    // The trait as written, with the flag attributes removed.
    let mut clean = tr.clone();
    for it in clean.items.iter_mut() {
        if let TraitItem::Fn(f) = it {
            f.attrs.retain(|a| !a.path().get_ident().is_some_and(|i| CONTRACT_ATTRS.iter().any(|c| i == c)));
        }
    }

    let mut op_consts = Vec::new();
    let mut op_rows = Vec::new();
    let mut asserts = Vec::new();
    let mut dispatch_arms = Vec::new();
    let mut call_decls = Vec::new();
    let mut client_fns = Vec::new();
    let mut direct_fns = Vec::new();
    let mut placed_fns = Vec::new();
    let mut ring_fns = Vec::new();

    for (i, m) in methods.iter().enumerate() {
        // By position, stable ops count from 1 and unstable ones from
        // UNSTABLE_OP_BASE, each among their own: dropping, adding or
        // stabilising an unstable op moves no stable number, and a stable op
        // never takes a number an unstable one had.
        let rank = methods[..i].iter().filter(|o| o.unstable == m.unstable).count() as u16;
        let op = match (&m.op, m.unstable) {
            (Some(e), _) => quote!(#e),
            (None, false) => {
                let pos = rank + 1;
                quote!(#pos)
            }
            (None, true) => quote!(::azos_idl::UNSTABLE_OP_BASE + #rank),
        };
        let mname = &m.ident;
        let mname_s = mname.to_string();
        let op_const = format_ident!("OP_{}", mname_s.to_ascii_uppercase());
        let req_words_c = format_ident!("REQ_WORDS_{}", mname_s.to_ascii_uppercase());
        let req_caps_c = format_ident!("REQ_CAPS_{}", mname_s.to_ascii_uppercase());
        let rep_words_c = format_ident!("REP_WORDS_{}", mname_s.to_ascii_uppercase());
        let rep_caps_c = format_ident!("REP_CAPS_{}", mname_s.to_ascii_uppercase());
        let flags = m.flags;
        let (deadline_ns, budget_us, unstable) = (m.deadline_ns, m.budget_us, m.unstable);
        let unserved = if unstable {
            quote! {
                if !::azos_idl::SERVE_UNSTABLE {
                    return ::azos_idl::__private::Err(::azos_idl::IdlError::Unsupported);
                }
            }
        } else {
            quote!()
        };
        let on_failure = match m.on_failure {
            Some(v) => {
                let v = v.variant();
                quote!(::core::option::Option::Some(::azos_idl::OnFailure::#v))
            }
            None => quote!(::core::option::Option::None),
        };
        let pnames: Vec<&Ident> = m.params.iter().map(|p| &p.name).collect();
        let ptys: Vec<&Type> = m.params.iter().map(|p| &p.ty).collect();
        let ret = &m.ret;
        let docs = &m.attrs;

        op_consts.push(quote! {
            pub const #op_const: u16 = #op;
            pub const #req_words_c: usize = 1 #( + <#ptys as ::azos_idl::Wire>::WORDS )*;
            pub const #req_caps_c: usize = 0 #( + <#ptys as ::azos_idl::Wire>::CAPS )*;
            pub const #rep_words_c: usize = 1 + <#ret as ::azos_idl::Wire>::WORDS;
            pub const #rep_caps_c: usize = <#ret as ::azos_idl::Wire>::CAPS;
        });
        let m_msg = format!("azos_interface {name_s}::{mname_s}: the request does not fit the inline words (header + arguments)");
        let r_msg = format!("azos_interface {name_s}::{mname_s}: the reply does not fit the inline words (status + return)");
        let c_msg = format!("azos_interface {name_s}::{mname_s}: more capability entries than the ABI carries");
        let u_msg = format!("azos_interface {name_s}::{mname_s}: an unstable op is numbered at or above UNSTABLE_OP_BASE, a stable one below it");
        asserts.push(quote! {
            assert!((#idl_ty::#op_const >= ::azos_idl::UNSTABLE_OP_BASE) == #unstable, #u_msg);
            assert!(#idl_ty::#req_words_c <= #idl_ty::WORDS, #m_msg);
            assert!(#idl_ty::#rep_words_c <= #idl_ty::WORDS, #r_msg);
            assert!(#idl_ty::#req_caps_c <= ::azos_idl::CAPS_MAX, #c_msg);
            assert!(#idl_ty::#rep_caps_c <= ::azos_idl::CAPS_MAX, #c_msg);
        });
        op_rows.push(quote! {
            ::azos_idl::OpInfo {
                op: Self::#op_const,
                name: #mname_s,
                flags: #flags,
                req_words: Self::#req_words_c as u8,
                req_caps: Self::#req_caps_c as u8,
                rep_words: Self::#rep_words_c as u8,
                rep_caps: Self::#rep_caps_c as u8,
                on_failure: #on_failure,
                deadline_ns: #deadline_ns,
                budget_us: #budget_us,
                unstable: #unstable,
            }
        });

        let recv_call = if m.mutable { quote!(&mut *server) } else { quote!(&*server) };
        dispatch_arms.push(quote! {
            x if x == Self::#op_const => {
                #unserved
                r.expect(Self::#req_words_c, Self::#req_caps_c)?;
                #( let #pnames = <#ptys as ::azos_idl::Wire>::get(&mut r); )*
                r.finish()?;
                #[allow(clippy::let_unit_value, reason = "the generated call may return ()")]
                let out = <S as #tname>::#mname(#recv_call #( , #pnames )*);
                <#ret as ::azos_idl::Wire>::put(&out, w);
                ::azos_idl::__private::Ok(())
            }
        });

        let recv = if m.mutable { quote!(&mut self) } else { quote!(&self) };
        call_decls.push(quote! {
            #(#docs)*
            fn #mname(#recv #( , #pnames : #ptys )*) -> ::azos_idl::Result<#ret>;
        });
        client_fns.push(quote! {
            fn #mname(#recv #( , #pnames : #ptys )*) -> ::azos_idl::Result<#ret> {
                let mut msg = ::azos_idl::MsgDesc::default();
                msg.version = ::azos_idl::MSG_VERSION;
                msg.deadline = self.deadline_ns;
                msg.reply_caps = #idl_ty::#rep_caps_c as u8;
                {
                    let mut w = ::azos_idl::Writer::new(&mut msg);
                    w.word(::azos_idl::header(#idl_ty::ID, #idl_ty::LEVEL, #idl_ty::#op_const));
                    #( <#ptys as ::azos_idl::Wire>::put(&#pnames, &mut w); )*
                    w.finish();
                }
                ::azos_idl::Transport::call(&self.transport, &mut msg)?;
                let mut r = ::azos_idl::Reader::new(&msg);
                r.status()?;
                r.expect_reply(#idl_ty::#rep_words_c, #idl_ty::#rep_caps_c)?;
                let out = <#ret as ::azos_idl::Wire>::get(&mut r);
                r.finish()?;
                ::azos_idl::__private::Ok(out)
            }
        });
        placed_fns.push(quote! {
            fn #mname(#recv #( , #pnames : #ptys )*) -> ::azos_idl::Result<#ret> {
                match self {
                    Self::Direct(__stub) => <#direct<S> as #call_trait>::#mname(__stub #( , #pnames )*),
                    Self::Endpoint(__stub) => <#client<T> as #call_trait>::#mname(__stub #( , #pnames )*),
                }
            }
        });
        let reply_fn = format_ident!("{}_reply", mname);
        let r_doc = format!("Queue `{mname_s}` as one ring entry with `tag`: `false` when it was not queued, or when the op carries capability entries, which a ring entry does not.");
        let d_doc = format!("Decode the reply of a completed `{mname_s}` entry from the words it left, status first.");
        ring_fns.push(quote! {
            #[doc = #r_doc]
            pub fn #mname(&self, __tag: u64 #( , #pnames : #ptys )*) -> bool {
                let mut msg = ::azos_idl::MsgDesc::default();
                {
                    let mut w = ::azos_idl::Writer::new(&mut msg);
                    w.word(::azos_idl::header(#idl_ty::ID, #idl_ty::LEVEL, #idl_ty::#op_const));
                    #( <#ptys as ::azos_idl::Wire>::put(&#pnames, &mut w); )*
                    w.finish();
                }
                msg.n_caps == 0 && ::azos_idl::RingTransport::queue(&self.transport, &msg.words[..msg.n_words as usize], __tag)
            }
            #[doc = #d_doc]
            pub fn #reply_fn(&self, words: &[u64]) -> ::azos_idl::Result<#ret> {
                let mut msg = ::azos_idl::MsgDesc::default();
                let n = words.len().min(msg.words.len());
                msg.words[..n].copy_from_slice(&words[..n]);
                msg.n_words = n as u8;
                let mut r = ::azos_idl::Reader::new(&msg);
                r.status()?;
                r.expect_reply(#idl_ty::#rep_words_c, 0)?;
                let out = <#ret as ::azos_idl::Wire>::get(&mut r);
                r.finish()?;
                ::azos_idl::__private::Ok(out)
            }
        });
        let direct_recv = if m.mutable { quote!(&mut self.0) } else { quote!(&self.0) };
        direct_fns.push(quote! {
            fn #mname(#recv #( , #pnames : #ptys )*) -> ::azos_idl::Result<#ret> {
                #unserved
                ::azos_idl::__private::Ok(<S as #tname>::#mname(#direct_recv #( , #pnames )*))
            }
        });
    }

    let n_ops = methods.len();
    let zero_msg = format!("azos_interface {name_s}: op 0 is never valid (a zeroed message is refused)");
    let dup_msg = format!("azos_interface {name_s}: two methods have the same op number");
    quote! {
        #clean

        /// The generated support for the interface: its id, level, op table
        /// and server dispatcher, as associated items.
        // reason: generated for every interface; a client or a server uses
        // its own subset of it.
        #[allow(non_snake_case, dead_code, clippy::all, reason = "generated names follow the IDL, not Rust style; a service uses part of the surface")]
        #vis struct #idl_ty;

        // reason: as above.
        #[allow(non_snake_case, dead_code, clippy::all, reason = "generated names follow the IDL, not Rust style; a service uses part of the surface")]
        impl #idl_ty {
            /// The interface id.
            pub const ID: u32 = #id;
            /// The interface's stability level.
            pub const LEVEL: u16 = #level;
            /// Inline words available to a request or a reply.
            pub const WORDS: usize = #words_limit;
            #(#op_consts)*
            /// The op table: one row per method, in method order.
            pub const OPS: [::azos_idl::OpInfo; #n_ops] = [ #(#op_rows),* ];
            /// Does any op carry capability entries in its request?
            pub const TAKES_CAPS: bool = Self::REQ_CAPS_MAX != 0;
            /// The most capabilities one request carries: what the server's accept declares.
            pub const REQ_CAPS_MAX: u8 = {
                let mut i = 0;
                let mut most = 0;
                while i < #n_ops {
                    if Self::OPS[i].req_caps > most {
                        most = Self::OPS[i].req_caps;
                    }
                    i += 1;
                }
                most
            };

            /// The server dispatcher: decode the request in `req`, call the
            /// implementation, write the reply into `reply` (always a valid
            /// reply; its status says whether it was served). The result says
            /// the same, for the server's own accounting.
            pub fn dispatch<S: #tname + ?Sized>(
                server: &mut S,
                req: &::azos_idl::MsgDesc,
                reply: &mut ::azos_idl::MsgDesc,
            ) -> ::azos_idl::Result {
                ::azos_idl::__private::fresh_reply(reply);
                let res = {
                    let mut w = ::azos_idl::Writer::new(reply);
                    w.word(::azos_idl::STATUS_OK);
                    let r = Self::handle(server, req, &mut w);
                    w.finish();
                    r
                };
                if let ::azos_idl::__private::Err(e) = res {
                    ::azos_idl::__private::error_reply(reply, e);
                }
                res
            }

            fn handle<S: #tname + ?Sized>(
                server: &mut S,
                req: &::azos_idl::MsgDesc,
                w: &mut ::azos_idl::Writer<'_>,
            ) -> ::azos_idl::Result {
                let mut r = ::azos_idl::Reader::new(req);
                let h = r.header()?;
                if ::azos_idl::header_id(h) != Self::ID {
                    return ::azos_idl::__private::Err(::azos_idl::IdlError::BadInterface);
                }
                if ::azos_idl::header_level(h) > Self::LEVEL {
                    return ::azos_idl::__private::Err(::azos_idl::IdlError::LevelTooNew);
                }
                match ::azos_idl::header_op(h) {
                    #(#dispatch_arms)*
                    _ => ::azos_idl::__private::Err(::azos_idl::IdlError::BadOp),
                }
            }
        }

        const _: () = {
            assert!(#idl_ty::WORDS <= ::azos_idl::INLINE_WORDS_MAX, "azos_interface: `words` is above the ABI ceiling");
            #(#asserts)*
            let mut i = 0;
            while i < #n_ops {
                assert!(#idl_ty::OPS[i].op != 0, #zero_msg);
                let mut j = i + 1;
                while j < #n_ops {
                    assert!(#idl_ty::OPS[i].op != #idl_ty::OPS[j].op, #dup_msg);
                    j += 1;
                }
                i += 1;
            }
        };

        /// The caller's view of the interface: implemented by the client stub
        /// (through a transport) and the direct stub (in process).
        #vis trait #call_trait {
            #(#call_decls)*
        }

        /// The endpoint-call stub: packs each call into a message and sends it
        /// through the transport.
        #vis struct #client<T: ::azos_idl::Transport> {
            transport: T,
            deadline_ns: u64,
        }

        impl<T: ::azos_idl::Transport> #client<T> {
            pub const fn new(transport: T) -> Self {
                Self { transport, deadline_ns: 0 }
            }
            /// Every call carries this absolute deadline (nanoseconds on the
            /// monotonic clock; 0 = none).
            pub const fn with_deadline(mut self, deadline_ns: u64) -> Self {
                self.deadline_ns = deadline_ns;
                self
            }
            pub fn transport(&self) -> &T {
                &self.transport
            }
        }

        impl<T: ::azos_idl::Transport> #call_trait for #client<T> {
            #(#client_fns)*
        }

        /// The direct-call stub: the same calls on an implementation in this
        /// address space, with no message (the kernel-host placement).
        #vis struct #direct<S: #tname>(pub S);

        impl<S: #tname> #call_trait for #direct<S> {
            #(#direct_fns)*
        }

        /// A driver that runs in either of two hosts, as one caller's value:
        /// the direct-call stub when the implementation is in this address
        /// space, the endpoint-call stub when a task serves it on an
        /// endpoint. The code that calls through it (`#call_trait`) does not
        /// know which; the host that holds it picks the variant per call from
        /// the driver's current placement.
        #vis enum #placed<S: #tname, T: ::azos_idl::Transport> {
            Direct(#direct<S>),
            Endpoint(#client<T>),
        }

        impl<S: #tname, T: ::azos_idl::Transport> #call_trait for #placed<S, T> {
            #(#placed_fns)*
        }

        /// The ring stub: each call is one entry queued through the
        /// transport, with no trap; its reply is decoded from the words the
        /// completed entry left. Words only: an op that carries capability
        /// entries is not queued.
        // reason: generated for every interface; most are never on a ring.
        #[allow(dead_code, reason = "a service uses part of the generated ring wrapper")]
        #vis struct #ring<T: ::azos_idl::RingTransport> {
            transport: T,
        }

        // reason: generated for every interface; a caller queues the ops it uses.
        #[allow(dead_code, reason = "a service uses part of the generated ring wrapper")]
        impl<T: ::azos_idl::RingTransport> #ring<T> {
            pub const fn new(transport: T) -> Self {
                Self { transport }
            }
            pub fn transport(&self) -> &T {
                &self.transport
            }
            #(#ring_fns)*
        }
    }
}

#[cfg(test)]
mod tests;
