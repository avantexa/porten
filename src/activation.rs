//! Sockets that systemd opened for the proxy and passed to it as it started
//! it: socket activation (`sd_listen_fds(3)`). systemd, or Podman for a
//! container it runs under systemd, then holds the ports, and the proxy
//! needs no right to open them itself: 80 and 443 for a user that is not
//! root, with no capability given. And they stay open while the proxy is
//! started again: who connects meanwhile waits in the queue, and is not
//! refused.
//!
//! The protocol: `LISTEN_PID` is the process the sockets are for, which
//! makes sure that a program the proxy starts does not take them for its
//! own; `LISTEN_FDS` how many there are, numbers 3 and on. A socket is used
//! for what the config listens on at its address, as one that a running
//! proxy hands over is, so that nothing in the config says where a socket
//! comes from. Where the config listens on every address of the machine, as
//! it does unless `bind` says otherwise, a socket that systemd made on
//! every address for the same port is that one: `ListenStream=443` is
//! `[::]:443`, for IPv4 too, and the clients' addresses come as IPv4
//! addresses all the same. One that nothing in the config listens at is
//! said in the log and left alone.
//!
//! The workers listen on one socket for each address, which they take
//! their connections from in turns: systemd makes one, and a user that is
//! not root cannot open more on a port below 1024. HAProxy's threads share
//! a socket they are given in the same way. HTTP/3 too: what arrives for a
//! connection of another worker is passed on to that worker, as when a
//! client's address has changed (see `relay`).
//!
//! What others do: Caddy takes such sockets where its config says
//! `fd/<number>`, HAProxy where a `bind` line says `fd@<number>`; nginx
//! has no way that it documents.

use std::net::SocketAddr;
use std::sync::Mutex;

/// The most sockets taken: whatever passes more is not to be believed.
const MOST: i32 = 64;

/// The names under which systemd says what it passed.
pub const VARIABLES: [&str; 3] = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"];

/// A socket systemd passed.
struct Passed {
    at: SocketAddr,
    kind: socket2::Type,
    socket: socket2::Socket,
}

static PASSED: Mutex<Vec<Passed>> = Mutex::new(Vec::new());

fn locked() -> std::sync::MutexGuard<'static, Vec<Passed>> {
    PASSED.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the proxy listens at: an address, and whether over UDP.
pub type Wanted = (SocketAddr, bool);

/// Takes the sockets that systemd passed to this process, if it passed
/// any, and says in the log which of them are used for what the config
/// listens at, `wanted`, and which are not. Called once as the proxy
/// starts, before it opens a socket of its own.
pub fn take(wanted: &[Wanted]) {
    let ours = std::env::var("LISTEN_PID").ok() == Some(std::process::id().to_string());
    let count = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|n| n.parse::<i32>().ok());
    let (true, Some(count)) = (ours, count) else {
        return;
    };
    let mut passed = locked();
    for fd in 3..3 + count.clamp(0, MOST) {
        let Some(socket) = crate::takeback::inherited(fd) else {
            log::warn!("what systemd passed as number {fd} is not a socket: it is not used");
            continue;
        };
        let socket = socket2::Socket::from(socket);
        let at = socket.local_addr().ok().and_then(|at| at.as_socket());
        let (Some(at), Ok(kind)) = (at, socket.r#type()) else {
            log::warn!(
                "systemd passed a socket as number {fd} that is not one for IP: it is not used"
            );
            continue;
        };
        passed.push(Passed { at, kind, socket });
    }
    for one in passed.iter() {
        let udp = one.kind == socket2::Type::DGRAM;
        let what = if udp { "UDP" } else { "TCP" };
        match wanted.iter().find(|wanted| covers(one, wanted.0, wanted.1)) {
            Some((at, _)) => log::info!(
                "systemd passed a {what} socket at {}: it is listened on for {at}",
                one.at
            ),
            None => log::warn!(
                "systemd passed a {what} socket at {}, which the config does not listen at: it is not used. The config listens at {}",
                one.at,
                listed(wanted)
            ),
        }
    }
}

/// What the config listens at, for the log.
fn listed(wanted: &[Wanted]) -> String {
    let each = wanted.iter().map(|(at, udp)| match udp {
        true => format!("{at} (UDP)"),
        false => at.to_string(),
    });
    each.collect::<Vec<_>>().join(", ")
}

/// Whether the socket `one` is the one for `at`.
fn covers(one: &Passed, at: SocketAddr, udp: bool) -> bool {
    let kind = match udp {
        true => socket2::Type::DGRAM,
        false => socket2::Type::STREAM,
    };
    one.kind == kind && serves(one.at, at)
}

/// Whether a socket at `its` address serves what the config listens at,
/// `at`: the same address, or every address for the same port where `at`
/// is every address too. Also for a socket that a running proxy hands
/// over, which may be one that systemd passed it.
pub fn serves(its: SocketAddr, at: SocketAddr) -> bool {
    let anywhere = its.ip().is_unspecified() && at.ip().is_unspecified();
    its == at || anywhere && its.port() == at.port()
}

/// A socket that systemd passed for `at` (over UDP or not), for one more
/// worker to listen on: a copy of the one there is.
fn copy(at: SocketAddr, udp: bool) -> Option<std::io::Result<socket2::Socket>> {
    let passed = locked();
    let one = passed.iter().find(|one| covers(one, at, udp))?;
    let copy = one.socket.try_clone().and_then(|copy| {
        copy.set_nonblocking(true)?;
        copy.set_cloexec(true)?;
        Ok(copy)
    });
    Some(copy)
}

/// The TCP socket that systemd passed for `at`, if it passed one: the
/// workers each get a copy of it.
pub fn tcp(at: SocketAddr) -> Option<std::io::Result<socket2::Socket>> {
    copy(at, false)
}

/// The UDP socket that systemd passed for `at`, if it passed one.
pub fn udp(at: SocketAddr) -> Option<std::io::Result<std::net::UdpSocket>> {
    copy(at, true).map(|copy| copy.map(Into::into))
}

/// Whether systemd passed a UDP socket for `at`: then the port is in use by
/// that socket, and not by another proxy.
pub fn passed_udp(at: SocketAddr) -> bool {
    let passed = locked();
    passed.iter().any(|one| covers(one, at, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passed(at: &str, kind: socket2::Type) -> Passed {
        let at: SocketAddr = at.parse().unwrap();
        let socket = socket2::Socket::new(socket2::Domain::for_address(at), kind, None).unwrap();
        Passed { at, kind, socket }
    }

    #[test]
    fn a_socket_is_for_its_own_address_and_every_address_for_every_address() {
        let any6 = passed("[::]:443", socket2::Type::STREAM);
        let any4: SocketAddr = "0.0.0.0:443".parse().unwrap();
        assert!(
            covers(&any6, any4, false),
            "ListenStream=443 for bind 0.0.0.0"
        );
        assert!(!covers(&any6, any4, true), "not for UDP");
        assert!(!covers(&any6, "0.0.0.0:80".parse().unwrap(), false));
        assert!(
            !covers(&any6, "127.0.0.1:443".parse().unwrap(), false),
            "where the config listens on one address, the socket has to be at it"
        );
        let one = passed("127.0.0.1:443", socket2::Type::STREAM);
        assert!(covers(&one, "127.0.0.1:443".parse().unwrap(), false));
        assert!(!covers(&one, any4, false), "one address is not every one");
        let udp = passed("0.0.0.0:443", socket2::Type::DGRAM);
        assert!(covers(&udp, any4, true));
        assert!(!covers(&udp, any4, false));
    }
}
