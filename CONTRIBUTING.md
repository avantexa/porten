# Contributing

Bug reports, fixes and ideas are welcome. One person looks after Porten, so an answer can take a while.

**A security hole does not go here.** Report it in private: [SECURITY.md](SECURITY.md) says how.

## Reporting a bug

Open an issue, and say:

- the version (`porten --version`), and how the proxy runs: the binary, the image, Kubernetes;
- the config, cut down to what it takes to show the bug, without names or keys you want to keep to yourself;
- what you did, what happened, and what you expected.

## Before a larger change

Open an issue first and say what problem it solves. That saves you the work where the answer is no, or where the problem is better solved another way. A small fix needs none.

## Building

It takes a stable Rust, cmake and a C compiler.

```sh
cargo build --profile quick     # to try a change; the binary is target/quick/porten
```

## Testing

```sh
cargo test                      # the unit tests, and those that run the real binary
cargo test --test websocket     # the tests of one file in tests/
```

Some tests run the `openssl` command. Two things are tested only where the machine has what it takes, and pass without testing anything elsewhere: the hand-over needs Linux with TLS in the kernel (`sudo modprobe tls`), and the script that a browser at a banned address is given needs `node`.

Before you open a pull request, these should pass too:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

## What a change should bring

- **A test that fails without it.** Most tests start the proxy and talk to it as a client does: `tests/common` has what that takes.
- **The README**, where the change is one a user sees. It is the documentation, limits included.
- **For a change under `crates/`**, the tests there: `tools/crates-test.sh` runs them, and says what they need. That code began as Cloudflare's Pingora, and [FORK.md](FORK.md) says what has changed since.
- **For a new or updated dependency**, the licences: run `tools/third-party-licenses.py` and commit what it writes. What a dependency brings goes into every binary, so say why it is worth having.

The crates in `vendor/` are not edited by hand: `tools/vendor.sh` makes them, from the published crate and a patch.

## How a change gets in

Open a pull request on GitHub. It is reviewed there, and no tests run on its page: they run on the maintainer's own server, before the change goes into `main`. The `main` on GitHub is pushed from that server once everything has passed, so a pull request is not merged with GitHub's button. Your commits are brought in with your name on them, and the pull request is then shown as merged or closed by hand.

The name and address in your commits become public with them. If you would rather not show your address, GitHub can [give you one for this](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address).

## Licence

Porten is under the [Apache License, Version 2.0](LICENSE). What you contribute is under the same licence, as its section 5 says, unless you state otherwise.
