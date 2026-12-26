# What changed

What each release brought, the newest first. A release's page on GitHub
says what its section here says.

Before 1.0 a release may change how a config is read or what the proxy
does with it. Where one does, its section says so first, under "Changes
that need a look".

## 0.1.0

The first release.

What Porten is and does is in the [README](https://github.com/avantexa/porten#readme). The archives hold a
binary for Linux on x86-64, 64-bit ARM and 32-bit ARM (ARMv7), and the
image `ghcr.io/avantexa/porten` holds the same three. The binaries for
x86-64 and 64-bit ARM need glibc 2.28 or newer; the one for 32-bit ARM is
built without the training the other two get, and needs glibc 2.36.
