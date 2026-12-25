# fluent 0.17.0 (stand-in)

Not the published crate. The manifests of the uutils commands name `fluent` because upstream's
`translate!` macro expands to it. The macro in `third_party/patches/uucore` does not, so an empty
crate of that name and version keeps Fluent and its ICU data out of the lockfile and the vendor tree.
AzOS code under the AzOS licence.
