# What changed

What each release brought, the newest first. A release's page on GitHub
says what its section here says.

Before 1.0 a release may change how a config is read or what the proxy
does with it. Where one does, its section says so first, under "Changes
that need a look".

## 0.1.0

Porten is a reverse proxy with automatic HTTPS and a config file you can read at a glance. This is its first release.

```
example.com {
    reverse_proxy localhost:3000
}
```

That is a complete config. It serves `example.com` over HTTPS with a certificate from Let's Encrypt, renews it, and redirects HTTP to HTTPS.

It is made for a proxy that stands alone: at the edge of your own network, with no CDN or filtering service in front of it, or on a small machine at a site where nobody is.

- **It defends itself.** `protect` refuses what is plainly an attack and shuts out clients that keep trying, and `rate_limit` and `ban` hold back those that ask too much. It is all in the proxy, written in the same file as the sites: see [the directives](https://github.com/avantexa/porten/blob/v0.1.0/README.md#directives).
- **A new version takes over without a gap.** The new proxy is handed the listening sockets of the old one, which finishes the requests it has. Where you ask for it, open WebSockets go over too: see [replacing a running proxy](https://github.com/avantexa/porten/blob/v0.1.0/README.md#replacing-a-running-proxy).
- **It is one small program.** One binary and one file, no runtime, no database. It speaks HTTP/1.1, HTTP/2, HTTP/3, WebSockets and gRPC, and it can cache responses.
- **It finds its sites where they run.** From the labels of [Docker](https://github.com/avantexa/porten/blob/v0.1.0/README.md#docker) containers, and as an Ingress or Gateway API controller on [Kubernetes](https://github.com/avantexa/porten/blob/v0.1.0/README.md#kubernetes).

### Getting it

The [quick start](https://github.com/avantexa/porten/blob/v0.1.0/README.md#quick-start) goes from here to a running proxy. The image is `ghcr.io/avantexa/porten:0.1.0`, for all three kinds of machine. The binaries are for Linux:

| Machine | File | Needs |
| --- | --- | --- |
| x86-64 (Intel, AMD) | `porten-0.1.0-x86_64-unknown-linux-gnu.tar.gz` | glibc 2.28 or newer |
| 64-bit ARM | `porten-0.1.0-aarch64-unknown-linux-gnu.tar.gz` | glibc 2.28 or newer |
| 32-bit ARM (ARMv7) | `porten-0.1.0-armv7-unknown-linux-gnueabihf.tar.gz` | glibc 2.36 or newer |

The one for 32-bit ARM is built without the profile-guided optimisation the other two get, so a request costs it more. All of them are built on GitHub from this tag, and you can [check that a download is one of them](https://github.com/avantexa/porten/blob/v0.1.0/README.md#checking-a-download).

### Good to know

- **Before 1.0 a release may change how a config is read** or what the proxy does with it. Where one does, its notes say so first.
- **`protect` does not replace fixing the application behind it.** What it leaves out is said where it is described.
- **Found a hole?** Please [report it in private](https://github.com/avantexa/porten/blob/v0.1.0/SECURITY.md), not in an issue.

Porten is licensed under the Apache License 2.0. Its HTTP stack began as Cloudflare's [Pingora](https://github.com/cloudflare/pingora) and is now Porten's own code: [FORK.md](https://github.com/avantexa/porten/blob/v0.1.0/FORK.md) says what was changed.
