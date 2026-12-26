# Crates kept here

These are other projects' crates, each as published on crates.io at the
version below, with one patch of Porten's applied. `Cargo.toml` points at
them (`[patch.crates-io]`), so they are what the proxy is built with. They
are **changed copies**: every change is in the patch beside the crate, which
is the whole difference from what was published, and `tools/vendor.sh` says
what each change is for and makes these directories again from the published
crates.

| Crate | Version | From | Licence | Changes |
| --- | --- | --- | --- | --- |
| `h3` | 0.0.9 | [hyperium/h3](https://github.com/hyperium/h3) | MIT (`h3/LICENSE`) | `h3.patch` |
| `h3-quinn` | 0.0.12 | [hyperium/h3](https://github.com/hyperium/h3) | MIT (`h3-quinn/LICENSE`) | `h3-quinn.patch` |

Each crate keeps its authors' copyright and its own licence; Porten's licence
(`LICENSE` at the top) covers the rest of the repository.

The crates under `crates/` are another matter: they were Pingora's and are
now Porten's own code, kept up by hand. See [FORK.md](../FORK.md).
