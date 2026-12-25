// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `#[main]` and `#[test]` for `azos_libsys`. Expansions call `::azos_libsys`,
//! so that crate must be a dependency under its own name.
#![forbid(unsafe_code)]

use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::{
    parse::Parser, punctuated::Punctuated, spanned::Spanned, Expr, ExprLit, ItemFn, Lit, MetaNameValue, ReturnType, Token,
    Type,
};

/// Entry of a `no_std` ring-3 program: `_start` runs `startup_init`, calls the function, then `exit`.
/// `panic_exit = N` adds a panic handler that exits with `N`; without it the program supplies its own.
#[proc_macro_attribute]
pub fn main(attr: proc_macro::TokenStream, item: proc_macro::TokenStream) -> proc_macro::TokenStream {
    finish(expand_main(attr.into(), item.into()))
}

/// A user-code harness test (`azos_libsys::utest`): `()` or `Result<(), &'static str>`.
/// It is registered in the `azos_ktest` section and run in name order. The linker script must keep that section.
#[proc_macro_attribute]
pub fn test(attr: proc_macro::TokenStream, item: proc_macro::TokenStream) -> proc_macro::TokenStream {
    finish(expand_test(attr.into(), item.into()))
}

fn finish(r: syn::Result<TokenStream>) -> proc_macro::TokenStream {
    match r {
        Ok(ts) => ts.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

/// Classifies the return types `#[main]` and `#[test]` accept.
#[derive(Debug, PartialEq, Eq)]
enum Ret {
    Unit,
    I32,
    Never,
    TestResult,
    Other,
}

fn ret_of(f: &ItemFn) -> Ret {
    match &f.sig.output {
        ReturnType::Default => Ret::Unit,
        ReturnType::Type(_, t) => match &**t {
            Type::Never(_) => Ret::Never,
            Type::Tuple(t) if t.elems.is_empty() => Ret::Unit,
            Type::Path(p) if p.qself.is_none() && p.path.is_ident("i32") => Ret::I32,
            Type::Path(p) if p.qself.is_none() => {
                // `Result<(), &'static str>`, however the path is spelled.
                let last = p.path.segments.last().unwrap();
                if last.ident == "Result" { Ret::TestResult } else { Ret::Other }
            }
            _ => Ret::Other,
        },
    }
}

fn no_params_no_async(f: &ItemFn, what: &str) -> syn::Result<()> {
    if !f.sig.inputs.is_empty() {
        return Err(syn::Error::new(f.sig.inputs.span(), format!("azos {what}: the function takes no arguments")));
    }
    if f.sig.asyncness.is_some() || f.sig.unsafety.is_some() || !f.sig.generics.params.is_empty() {
        return Err(syn::Error::new(f.sig.span(), format!("azos {what}: the function is a plain `fn`")));
    }
    if f.sig.abi.is_some() {
        return Err(syn::Error::new(f.sig.span(), format!("azos {what}: the function has the Rust ABI")));
    }
    Ok(())
}

pub(crate) fn expand_main(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let list = Punctuated::<MetaNameValue, Token![,]>::parse_terminated
        .parse2(attr)
        .map_err(|e| syn::Error::new(e.span(), format!("azos main: expected `panic_exit = N`: {e}")))?;
    let mut panic_exit: Option<i32> = None;
    for nv in &list {
        if !nv.path.is_ident("panic_exit") {
            return Err(syn::Error::new_spanned(&nv.path, "azos main: the only argument is `panic_exit = N`"));
        }
        if panic_exit.is_some() {
            return Err(syn::Error::new_spanned(&nv.path, "azos main: `panic_exit` given twice"));
        }
        panic_exit = Some(match &nv.value {
            Expr::Lit(ExprLit { lit: Lit::Int(i), .. }) => i.base10_parse::<i32>()?,
            other => return Err(syn::Error::new(other.span(), "azos main: `panic_exit` must be an integer literal")),
        });
    }
    let f: ItemFn = syn::parse2(item)?;
    no_params_no_async(&f, "main")?;
    let name = &f.sig.ident;
    let call = match ret_of(&f) {
        Ret::Unit => quote! { #name(); ::azos_libsys::exit(0) },
        Ret::I32 => quote! { ::azos_libsys::exit(#name()) },
        Ret::Never => quote! { #name() },
        _ => {
            return Err(syn::Error::new(
                f.sig.output.span(),
                "azos main: the function returns `()`, `i32` (the exit status) or `!`",
            ))
        }
    };
    let panic = panic_exit.map(|n| {
        quote! {
            #[panic_handler]
            fn __azos_panic(_info: &::core::panic::PanicInfo) -> ! {
                ::azos_libsys::exit(#n)
            }
        }
    });
    Ok(quote! {
        #f

        #[no_mangle]
        pub extern "C" fn _start(_a0: usize, a1: ::azos_libsys::StartupWord) -> ! {
            ::azos_libsys::startup_init(a1);
            #call
        }

        #panic
    })
}

pub(crate) fn expand_test(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(Span::call_site(), "azos test: takes no arguments"));
    }
    let f: ItemFn = syn::parse2(item)?;
    no_params_no_async(&f, "test")?;
    let name = &f.sig.ident;
    let label = name.to_string();
    // A `()` test passes unless it panics; the registry type is `fn() -> Result<(), &'static str>`.
    let (wrapper, run) = match ret_of(&f) {
        Ret::TestResult => (quote! {}, quote! { #name }),
        Ret::Unit => {
            let w = quote::format_ident!("__azos_test_{}", name);
            (quote! { fn #w() -> ::core::result::Result<(), &'static str> { #name(); Ok(()) } }, quote! { #w })
        }
        _ => {
            return Err(syn::Error::new(
                f.sig.output.span(),
                "azos test: the function returns `()` or `Result<(), &'static str>`",
            ))
        }
    };
    Ok(quote! {
        #f

        #wrapper

        const _: () = {
            #[used]
            #[link_section = "azos_ktest"]
            static ENTRY: ::azos_libsys::utest::KTest = ::azos_libsys::utest::KTest {
                name: #label,
                run: #run,
                phase: ::azos_libsys::utest::EARLY,
            };
        };
    })
}

#[cfg(test)]
mod tests;
