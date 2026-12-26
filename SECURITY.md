# Security

## Reporting a hole

Report it in private, through the repository's **Report a vulnerability**
form (under its Security tab), not in a public issue or pull request.

Say what you can of:

- the version or commit, and how the proxy was started (the config, cut down
  to what it takes);
- the request, the bytes or the steps that show it, and what happened;
- what you think it lets someone do.

You get an answer within seven days. A fix is made in private, released, and
then described in public with credit to whoever reported it, unless they
would rather not be named. There is no bounty.

## What counts

Anything that lets someone do what the proxy says it prevents. Of most
interest:

- **`protect`**: a request that carries what a finding is said to find and is
  not found, where the README does not name that shape as a limit; a request
  that costs far more to inspect than its size; a way to have another client
  banned.
- **Taking over from a running proxy**: sockets, clients or commands that go
  to a process without the hand-over key; a client served twice, or by
  nobody, when a hand-over fails part way.
- **Reading a request as the upstream does not**: request smuggling, a path
  or a host that a rule sees one way and the upstream another.
- **TLS and certificates**: a certificate or a key served or written where it
  should not be; a client certificate check that can be passed without one.
- **Memory and CPU**: a crash, or growth without a bound, from what a client
  or an upstream sends.

## What does not

- **The limits the README states.** `protect` is no replacement for fixing
  the application behind it, and the README says of each finding what it does
  not look for. A report that a stated limit is wrong to have is welcome as
  an ordinary issue.
- **Whoever is root on the machine, or runs as the proxy's own user with its
  files**, can do what the proxy can.
- **A config that asks for it**: `verify off`, an admin address open to
  everyone, a plugin.

## Which versions

Fixes go to `main` and into the next release. Older releases are not patched.
