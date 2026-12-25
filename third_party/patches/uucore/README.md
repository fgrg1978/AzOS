# uucore 0.13.0

The common code of the uutils commands (https://github.com/uutils/coreutils/tree/main/src/uucore,
MIT). `third_party/ports/uutils/Cargo.toml` takes it through `[patch.crates-io]`.

The published crate always links Fluent and the ICU data it needs: 21 more crates, seven of them
under Unicode-3.0. No feature turns that off. Changes:

- `mods/locale.rs` and `mods/messages.rs` are AzOS code under the AzOS licence. They read the same
  `en-US.ftl` files with no Fluent, in English only. A program hands over the file of its command.
- Only the modules the commands of `third_party/ports/uutils` use are kept. `build.rs`, the tests,
  the other features and the `unix` and `windows` code are gone. A command that needs another
  module copies it from the published crate.
- The native target is the only one: a name is its bytes, and `util_name` also takes an image name
  (`CAT.ELF`).
- `error.rs`: an error of the native `std` carries its kind and no number, so its text is chosen by
  kind. A usage error also says how the command is called.
- `locales/en-US.ftl` keeps the strings those modules ask for.
