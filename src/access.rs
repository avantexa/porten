//! Who may use a site: address allow and deny lists, HTTP basic auth, and
//! certificates that clients show.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use base64::Engine;

use crate::client::Net;
use crate::client_cert::{self, Asked, Shown, Slot};
use http::request::Parts;

use crate::config::{self, Matcher, When};
use crate::forward_auth::ForwardAuth;
use crate::path::Reading;

/// The bcrypt work factor of `hash-password`.
const COST: u32 = 10;

/// A work factor above which a check takes long enough to be worth a word
/// at load: each step doubles it, and 14 takes a core for about a second.
const COSTLY: u32 = 12;

/// What a request's `Authorization` header comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    /// The name and password are right.
    In,
    /// They are not, or there were none.
    Out,
    /// The password could not be checked now, with the status to answer:
    /// too many checks for this client (429), or in all (503).
    Busy(u16),
}

pub struct Access {
    addresses: Vec<config::AddressRule>,
    users: Vec<config::User>,
    /// Digests of credentials that passed. Checking a password hash takes
    /// tens of milliseconds by design, far too long to repeat on every
    /// request; a digest of what was already proven is as good.
    proven: Mutex<HashSet<[u8; 32]>>,
    /// The checks under way, by the digest of what they check. A browser
    /// that loads a page sends its login with every part of it at once;
    /// that is one check, which the requests wait for together.
    under_way: Mutex<HashMap<[u8; 32], Weak<tokio::sync::OnceCell<bool>>>>,
    /// Where the checks run: `CHECKS`, but for tests.
    checks: &'static Checks,
    forward_auth: Vec<ForwardAuth>,
    /// The paths that ask a certificate of the client, each with where the
    /// authorities it is held to are found.
    certs: Vec<(config::ClientCert, std::sync::Arc<Slot>)>,
}

/// The rules that cover a request, with its path read one way. A request
/// has to pass under every reading of its path, see `crate::path`.
fn matching<'a, T>(
    rules: &'a [T],
    req: &'a Parts,
    reading: Reading<'a>,
    matcher: impl Fn(&T) -> (&Matcher, &When) + 'a,
) -> impl Iterator<Item = &'a T> {
    rules.iter().filter(move |r| {
        let (path, when) = matcher(r);
        path.restricts(reading) && when.matches(req)
    })
}

fn contains(nets: &[Net], ip: Option<IpAddr>) -> bool {
    ip.is_some_and(|ip| nets.iter().any(|n| n.contains(ip)))
}

impl Access {
    pub fn new(site: &config::Site) -> Access {
        for user in &site.users {
            if let Ok(parts) = user.hash.parse::<bcrypt::HashParts>()
                && parts.get_cost() > COSTLY
            {
                log::warn!(
                    "the password hash of {} costs {}: each check takes a core for a second or more, \
                     and only {} run at once; {COST} is enough",
                    user.name,
                    parts.get_cost(),
                    CHECKS.at_once,
                );
            }
        }
        Access {
            addresses: site.address_rules.clone(),
            users: site.users.clone(),
            proven: Mutex::new(HashSet::new()),
            under_way: Mutex::new(HashMap::new()),
            checks: &CHECKS,
            forward_auth: site.forward_auth.iter().map(ForwardAuth::new).collect(),
            certs: site
                .client_certs
                .iter()
                .map(|rule| (rule.clone(), client_cert::slot(rule)))
                .collect(),
        }
    }

    /// Whether any path of the site asks a certificate of the client.
    pub fn asks_certs(&self) -> bool {
        !self.certs.is_empty()
    }

    /// What the `client_cert` lines for this path make of what the client
    /// showed on its connection. `shown` is missing where the connection
    /// could show nothing.
    pub fn client_cert(
        &self,
        req: &Parts,
        reading: Reading,
        host: &str,
        shown: Option<&Shown>,
    ) -> Asked {
        let covering = matching(&self.certs, req, reading, |(rule, _)| {
            (&rule.matcher, &rule.when)
        });
        client_cert::asked(covering.map(|(rule, slot)| (slot, rule.tell)), host, shown)
    }

    /// Whether a client at this address may request this path. A deny rule
    /// always wins; where allow rules cover the path, one of them has to
    /// name the address. A client with no known address, its connection
    /// reset before it was asked, is on no list, and may be one that a deny
    /// names: where one covers the path, it is refused.
    pub fn address_allowed(&self, req: &Parts, reading: Reading, client: Option<IpAddr>) -> bool {
        let mut allowed = None;
        for rule in matching(&self.addresses, req, reading, |r| (&r.matcher, &r.when)) {
            let listed = contains(&rule.nets, client);
            if rule.allow {
                allowed = Some(allowed.unwrap_or(false) || listed);
            } else if listed || client.is_none() {
                return false;
            }
        }
        allowed.unwrap_or(true)
    }

    /// The auth services to ask about a request: those for its path,
    /// however that is read.
    pub fn forward_auth<'a, 'r>(
        &'a self,
        req: &Parts,
        readings: impl Iterator<Item = Reading<'r>> + Clone,
    ) -> Vec<&'a ForwardAuth> {
        self.forward_auth
            .iter()
            .filter(|f| f.when.matches(req) && readings.clone().any(|r| f.matcher.restricts(r)))
            .collect()
    }

    /// Every header that an auth service of this site vouches for.
    pub fn vouched(&self) -> impl Iterator<Item = &str> + Clone {
        let names = self.forward_auth.iter().flat_map(|f| f.copied());
        names.map(String::as_str)
    }

    /// Whether a `client_cert` line covers this path: the request is then
    /// refused, or its client is known by its certificate.
    pub fn needs_cert(&self, req: &Parts, reading: Reading) -> bool {
        matching(&self.certs, req, reading, |(rule, _)| {
            (&rule.matcher, &rule.when)
        })
        .next()
        .is_some()
    }

    /// Whether the path asks for a password at all.
    pub fn needs_login(&self, req: &Parts, reading: Reading) -> bool {
        matching(&self.users, req, reading, |u| (&u.matcher, &u.when))
            .next()
            .is_some()
    }

    /// Checks an `Authorization` header against the users for this path,
    /// for a client at this address.
    pub async fn logged_in(
        &self,
        req: &Parts,
        reading: Reading<'_>,
        authorization: Option<&str>,
        client: Option<IpAddr>,
    ) -> Login {
        let Some((name, password)) = authorization.and_then(credentials) else {
            return Login::Out;
        };
        // However the checks are shared, a login waits this long for a core
        // in all, and is then answered.
        let until = tokio::time::Instant::now() + self.checks.wait;
        let covering: Vec<_> =
            matching(&self.users, req, reading, |u| (&u.matcher, &u.when)).collect();
        let mut known = false;
        for user in covering.iter().filter(|u| u.name == name) {
            known = true;
            match self
                .check(&name, &password, &user.hash, client, until, true)
                .await
            {
                Ok(true) => return Login::In,
                Ok(false) => {}
                Err(status) => return Login::Busy(status),
            }
        }
        // A name that nobody has costs a check as well, against the hash of
        // a user who has one here, so as long as for a name that is known:
        // how soon a guess is answered does not tell which names are.
        if !known
            && let Some(user) = covering.first()
            && let Err(status) =
                (self.check(&name, &password, &user.hash, client, until, false)).await
        {
            return Login::Busy(status);
        }
        Login::Out
    }

    /// Whether `password` is the one `hash` was made from, as `name` sent
    /// it: from what was proven before, or from a check of its own, or
    /// from one under way for the same name and password. What passes is
    /// kept if it is `name`'s own hash: the password of one user under a
    /// name that nobody has proves nothing.
    async fn check(
        &self,
        name: &str,
        password: &str,
        hash: &str,
        client: Option<IpAddr>,
        until: tokio::time::Instant,
        own: bool,
    ) -> Result<bool, u16> {
        let digest = digest(name, password, hash);
        if self.proven.lock().unwrap().contains(&digest) {
            return Ok(true);
        }
        let shared = self.under_way(digest);
        let (password, hash) = (password.to_string(), hash.to_string());
        let checks = self.checks;
        let check = move || bcrypt::verify(password, &hash);
        let right = *(shared.cell.as_ref().unwrap())
            .get_or_try_init(move || checks.run(client, until, check))
            .await?;
        if right && own {
            self.proven.lock().unwrap().insert(digest);
        }
        Ok(right)
    }

    /// The check under way for this digest, or a new one.
    fn under_way(&self, digest: [u8; 32]) -> Shared<'_> {
        let mut under_way = self.under_way.lock().unwrap();
        let cell = match under_way.get(&digest).and_then(Weak::upgrade) {
            Some(cell) => cell,
            None => {
                let cell = Arc::new(tokio::sync::OnceCell::new());
                under_way.insert(digest, Arc::downgrade(&cell));
                cell
            }
        };
        Shared {
            access: self,
            digest,
            cell: Some(cell),
        }
    }
}

/// A check that requests wait for together; the last to stop waiting takes
/// it off the list.
struct Shared<'a> {
    access: &'a Access,
    digest: [u8; 32],
    cell: Option<Arc<tokio::sync::OnceCell<bool>>>,
}

impl Drop for Shared<'_> {
    fn drop(&mut self) {
        let Some(cell) = self.cell.take() else { return };
        let at = Arc::as_ptr(&cell);
        drop(cell);
        // Whoever lets go of it last finds it held by nobody. Others take
        // hold of a check under the lock, and of a new one where nobody
        // holds the old: the entry is this check's only while it points
        // here, which it can, as the entry keeps what it points at.
        let mut under_way = self.access.under_way.lock().unwrap();
        if under_way
            .get(&self.digest)
            .is_some_and(|w| w.as_ptr() == at && w.strong_count() == 0)
        {
            under_way.remove(&self.digest);
        }
    }
}

/// The password checks that may run at once, in the whole process, and
/// for each client.
///
/// A check takes a core for tens of milliseconds by design. Without a
/// bound, a flood of guesses has every core checking them, and a request
/// that needs no check waits behind them for a thread. With one, guesses
/// take a few cores and queue for them, and one client, or one network,
/// queues for no more than two at a time: what it guesses beyond that is
/// refused at once, and how many guesses run ahead of its ban is small.
struct Checks {
    at_once: usize,
    cores: Arc<tokio::sync::Semaphore>,
    /// How long a check waits for a core before the request is refused.
    wait: Duration,
    /// The checks each client has under way, or waiting.
    clients: Mutex<HashMap<Option<IpAddr>, u8>>,
}

/// How many checks one client, or one IPv6 network, may have at once.
const EACH: u8 = 2;

static CHECKS: LazyLock<Checks> = LazyLock::new(|| {
    // Half of the cores, so that guesses leave the rest to the traffic.
    let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
    Checks::new((cores / 2).max(1), Duration::from_secs(5))
});

impl Checks {
    fn new(at_once: usize, wait: Duration) -> Checks {
        Checks {
            at_once,
            cores: Arc::new(tokio::sync::Semaphore::new(at_once)),
            wait,
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Runs `check` off the workers once there is room for it, or says why
    /// it did not run: there was no core for it `until` then.
    async fn run<E>(
        &'static self,
        client: Option<IpAddr>,
        until: tokio::time::Instant,
        check: impl FnOnce() -> Result<bool, E> + Send + 'static,
    ) -> Result<bool, u16> {
        let turn = self
            .turn(client.map(crate::security::subject))
            .ok_or(429u16)?;
        let core = tokio::time::timeout_at(until, self.cores.clone().acquire_owned())
            .await
            .map_err(|_| 503u16)?
            .map_err(|_| 503u16)?;
        // The room is held by the check, not by the request: a request that
        // is dropped does not leave a check running beyond the bound. With
        // no more checks than cores, the blocking pool starts it at once.
        let done = tokio::task::spawn_blocking(move || {
            // The client's place goes before the core, so that a core free
            // again means a place free again too.
            let _held = (turn, core);
            matches!(check(), Ok(true))
        });
        Ok(matches!(done.await, Ok(true)))
    }

    /// A place among the checks of this client, if it has one left.
    fn turn(&'static self, client: Option<IpAddr>) -> Option<Turn> {
        let mut clients = self.clients.lock().unwrap();
        let count = clients.entry(client).or_default();
        if *count >= EACH {
            return None;
        }
        *count += 1;
        Some(Turn {
            checks: self,
            client,
        })
    }
}

/// A client's place among the checks, given back when dropped.
struct Turn {
    checks: &'static Checks,
    client: Option<IpAddr>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut clients = self.checks.clients.lock().unwrap();
        if let Some(count) = clients.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.client);
            }
        }
    }
}

/// The user name of a `Basic` authorization header.
pub fn user_name(header: &str) -> Option<String> {
    credentials(header).map(|(name, _)| name)
}

/// The user name and password of a `Basic` authorization header.
fn credentials(header: &str) -> Option<(String, String)> {
    let (scheme, encoded) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (name, password) = text.split_once(':')?;
    Some((name.to_string(), password.to_string()))
}

fn digest(name: &str, password: &str, hash: &str) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    // Lengths keep "a" + "bc" apart from "ab" + "c".
    for part in [name, password, hash] {
        context.update(&(part.len() as u64).to_be_bytes());
        context.update(part.as_bytes());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

/// Hashes a password for the `basic_auth` directive.
pub fn hash_password(password: &str) -> Result<String, String> {
    bcrypt::hash(password, COST).map_err(|e| format!("cannot hash the password: {e}"))
}

/// Whether `hash` is something `logged_in` can check.
pub fn valid_hash(hash: &str) -> bool {
    hash.parse::<bcrypt::HashParts>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(path: &str) -> Parts {
        http::Request::get(path).body(()).unwrap().into_parts().0
    }
    use crate::config::Config;

    fn access(body: &str) -> Access {
        let config = Config::parse(&format!(":80 {{\n{body}\n reverse_proxy :1\n}}")).unwrap();
        Access::new(&config.sites[0])
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    /// The readings of a path, as the proxy makes them.
    fn read(path: &str) -> (Parts, crate::path::Loose) {
        let plain = crate::path::plain(path).unwrap();
        (at(&plain), crate::path::loose(&plain).unwrap())
    }

    // What the proxy asks: whether a request passes however its path is
    // read.
    impl Access {
        fn allows(&self, path: &str, client: Option<IpAddr>) -> bool {
            let (req, loose) = read(path);
            crate::path::readings(req.uri.path(), &loose)
                .all(|reading| self.address_allowed(&req, reading, client))
        }

        fn asks_password(&self, path: &str) -> bool {
            let (req, loose) = read(path);
            crate::path::readings(req.uri.path(), &loose)
                .any(|reading| self.needs_login(&req, reading))
        }

        async fn lets_in(&self, path: &str, authorization: Option<&str>) -> bool {
            let (req, loose) = read(path);
            for reading in crate::path::readings(req.uri.path(), &loose) {
                if self.needs_login(&req, reading)
                    && self.logged_in(&req, reading, authorization, None).await != Login::In
                {
                    return false;
                }
            }
            true
        }
    }

    #[test]
    fn address_rules() {
        let open = access("");
        assert!(open.allows("/", ip("203.0.113.1")) && open.allows("/", None));

        let a = access(" allow /admin/* 10.0.0.0/8 192.0.2.7\n deny 10.6.6.6 198.51.100.0/24");
        // Only listed addresses reach the admin area; the rest is open.
        assert!(a.allows("/admin/users", ip("10.1.2.3")));
        assert!(a.allows("/admin", ip("192.0.2.7")));
        assert!(!a.allows("/admin/users", ip("203.0.113.1")));
        assert!(!a.allows("/admin/users", None));
        assert!(a.allows("/", ip("203.0.113.1")));
        // However the admin area is spelled.
        for path in [
            "//admin/users",
            "/./admin/users",
            "/x/../admin/users",
            "/%61dmin/users",
            "/ADMIN/users",
            "/admin%2Fusers",
            "/admin;v=1/users",
            "/admin\\users",
            "/admin./users",
            "/admin/",
        ] {
            assert!(a.allows(path, ip("10.1.2.3")), "{path}");
            assert!(!a.allows(path, ip("203.0.113.1")), "{path}");
        }
        // A denied address gets nowhere, even where it is also allowed.
        assert!(!a.allows("/", ip("198.51.100.20")));
        assert!(!a.allows("/admin/users", ip("10.6.6.6")));

        // A client whose address could not be read, as when its connection
        // was reset before it was asked, may be one that is denied: where a
        // deny covers the path, it is refused, and elsewhere let be.
        assert!(!a.allows("/", None));
        let some = access(" deny /x/* 10.0.0.0/8");
        assert!(!some.allows("/x/y", None) && some.allows("/y", None));
    }

    #[test]
    fn a_rule_holds_however_its_own_path_is_written() {
        let (inside, outside) = (ip("10.1.2.3"), ip("203.0.113.1"));
        // Capitals in the rule: the path in lower case is no way around it,
        // though it is its own loosest reading.
        let a = access(" allow /Admin/* 10.0.0.0/8\n deny /Old/Page 0.0.0.0/0");
        for path in ["/Admin/x", "/admin/x", "/ADMIN/x", "/%41dmin/x", "/admin"] {
            assert!(!a.allows(path, outside), "{path}");
            assert!(a.allows(path, inside), "{path}");
        }
        for path in ["/Old/Page", "/old/page", "/OLD/PAGE", "/old/page/"] {
            assert!(!a.allows(path, inside), "{path}");
        }
        assert!(a.allows("/administrator", outside) && a.allows("/old/pages", outside));

        // A slash at the end of the rule's path.
        let a = access(" deny /private/ 0.0.0.0/0");
        for path in ["/private/", "/private", "/Private", "/private//"] {
            assert!(!a.allows(path, inside), "{path}");
        }
        assert!(a.allows("/private/x", inside) && a.allows("/privately", inside));

        // A rule for what begins some way, with no slash where it ends:
        // the rest of a name is under it, however the name is spelled.
        let a = access(" deny /wp-login* 0.0.0.0/0");
        for path in [
            "/wp-login.php",
            "/wp-login",
            "/wp-login/x",
            "/wp-%6cogin.php",
            "/WP-login.php",
            "/wp-Login%2ephp",
            "/wp-login.php;x=1",
        ] {
            assert!(!a.allows(path, inside), "{path}");
        }
        assert!(a.allows("/wp-content/x", inside) && a.allows("/wp-logi", inside));

        // What the loose reading drops at the end of a name is not dropped
        // from such a rule, whose end is the middle of one.
        let a = access(" deny /file.* 0.0.0.0/0\n deny /my%20* 0.0.0.0/0");
        for path in [
            "/file.txt",
            "/FILE.TXT",
            "/file.",
            "/%66ile.txt",
            "/my%20files",
            "/My%20x",
        ] {
            assert!(!a.allows(path, inside), "{path}");
        }
        for path in ["/files/x", "/file", "/filed", "/my", "/myth"] {
            assert!(a.allows(path, inside), "{path}");
        }
        // Nor does a rule lose a letter of its own where the reading drops
        // what comes after it.
        let a = access(" deny /fax;v* 0.0.0.0/0\n deny /x;a* 0.0.0.0/0");
        for path in ["/favicon.ico", "/", "/other", "/fax", "/x"] {
            assert!(a.allows(path, inside), "{path}");
        }
        assert!(!a.allows("/fax;v1", inside));
        // One rule that opens a part of what another keeps closed opens no
        // more than it says.
        let a = access(" allow /internal/* 10.0.0.0/8\n allow /internal/pub.* 0.0.0.0/0");
        assert!(a.allows("/internal/pub.txt", outside));
        assert!(!a.allows("/internal/publish", outside));

        // An auth service is asked in lower case too.
        let a = access(" forward_auth /Auth/* 127.0.0.1:1");
        for path in ["/Auth/x", "/auth/x", "/AUTH/x", "/auth"] {
            let (req, loose) = read(path);
            let asked = a.forward_auth(&req, crate::path::readings(req.uri.path(), &loose));
            assert_eq!(asked.len(), 1, "{path}");
        }

        // A pattern with a capital.
        let a = access(" @admin path_regexp ^/Admin/\n deny @admin 0.0.0.0/0");
        for path in ["/Admin/x", "/admin/x", "/ADMIN/x"] {
            assert!(!a.allows(path, inside), "{path}");
        }
        assert!(a.allows("/x/admin/", inside));

        // Whoever is asked for a password is asked in lower case too.
        let hash = bcrypt::hash("s3cret", 4).unwrap();
        let a = access(&format!(" basic_auth /Private/* ada {hash}"));
        for path in ["/Private/x", "/private/x", "/PRIVATE/x", "/private"] {
            assert!(a.asks_password(path), "{path}");
        }
        assert!(!a.asks_password("/privateer"));
    }

    #[tokio::test]
    async fn basic_auth() {
        // Cost 4 keeps the test fast; the check does not care.
        let hash = bcrypt::hash("s3cret", 4).unwrap();
        let a = access(&format!(" basic_auth /private/* ada {hash}"));
        let header = |user: &str, password: &str| {
            let raw = format!("{user}:{password}");
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(raw)
            )
        };
        assert!(!a.asks_password("/"));
        assert!(a.asks_password("/private/notes"));
        for path in [
            "//private/notes",
            "/%70rivate/notes",
            "/Private/notes",
            "/private;x/notes",
        ] {
            assert!(a.asks_password(path), "{path}");
            assert!(!a.lets_in(path, None).await, "{path}");
        }
        assert!(!a.lets_in("/private/notes", None).await);
        assert!(!a.lets_in("/private/notes", Some("Bearer abc")).await);
        assert!(
            !a.lets_in("/private/notes", Some(&header("ada", "wrong")))
                .await
        );
        assert!(
            !a.lets_in("/private/notes", Some(&header("eve", "s3cret")))
                .await
        );
        assert!(a.proven.lock().unwrap().is_empty());
        // The first success is checked against the hash, later ones are not.
        for _ in 0..2 {
            assert!(
                a.lets_in("/private/notes", Some(&header("ada", "s3cret")))
                    .await
            );
        }
        assert_eq!(a.proven.lock().unwrap().len(), 1);
        assert!(
            !a.lets_in("/private/notes", Some(&header("ada", "s3cret2")))
                .await
        );

        assert!(valid_hash(&hash_password("x").unwrap()));
        assert!(!valid_hash("plain-text") && !valid_hash(""));
    }

    /// What holds checks until it is opened, or dropped: a test that fails
    /// with a check held then ends and says why. A check that waited on for
    /// the test would have the runtime wait for the check, for good.
    struct Gate(Arc<(Mutex<bool>, std::sync::Condvar)>);

    impl Gate {
        fn new() -> Gate {
            Gate(Arc::new((Mutex::new(false), std::sync::Condvar::new())))
        }

        /// A check that holds a core until the gate is open.
        fn held(&self) -> impl FnOnce() -> Result<bool, ()> + use<> {
            let gate = self.0.clone();
            move || {
                let (open, opened) = &*gate;
                let _open = opened.wait_while(open.lock().unwrap(), |open| !*open);
                Ok(false)
            }
        }

        fn open(&self) {
            let (open, opened) = &*self.0;
            *open.lock().unwrap() = true;
            opened.notify_all();
        }
    }

    impl Drop for Gate {
        fn drop(&mut self) {
            self.open();
        }
    }

    fn checks(at_once: usize, wait_ms: u64) -> &'static Checks {
        Box::leak(Box::new(Checks::new(
            at_once,
            Duration::from_millis(wait_ms),
        )))
    }

    fn soon(ms: u64) -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_millis(ms)
    }

    fn right() -> Result<bool, ()> {
        Ok(true)
    }

    /// Waits until `state` holds, for ten seconds at most: long enough for
    /// a machine that has much else to do.
    async fn until(state: impl Fn() -> bool) {
        for _ in 0..2000 {
            if state() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("it did not come to pass");
    }

    impl Checks {
        fn of(&self, client: &str) -> Option<u8> {
            let client = ip(client).map(crate::security::subject);
            self.clients.lock().unwrap().get(&client).copied()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn checks_beyond_the_cores_wait_and_then_are_refused() {
        let checks = checks(1, 1000);
        let gate = Gate::new();
        let running = tokio::spawn(checks.run(ip("192.0.2.1"), soon(10_000), gate.held()));
        until(|| checks.cores.available_permits() == 0).await;
        let start = std::time::Instant::now();
        assert_eq!(
            checks.run(ip("192.0.2.2"), soon(200), right).await,
            Err(503)
        );
        assert!(start.elapsed() >= Duration::from_millis(200));
        gate.open();
        assert_eq!(running.await.unwrap(), Ok(false));
        // The core is free again.
        assert_eq!(
            checks.run(ip("192.0.2.2"), soon(1000), right).await,
            Ok(true)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_and_its_network_have_two_checks() {
        let checks = checks(8, 1000);
        let gate = Gate::new();
        let first = tokio::spawn(checks.run(ip("2001:db8::1"), soon(10_000), gate.held()));
        let second = tokio::spawn(checks.run(ip("2001:db8::2"), soon(10_000), gate.held()));
        until(|| checks.cores.available_permits() == 6).await;
        // Another address of the same /64 is the same client.
        assert_eq!(
            checks.run(ip("2001:db8::3"), soon(1000), right).await,
            Err(429)
        );
        assert_eq!(
            checks.run(ip("2001:db8:0:1::1"), soon(1000), right).await,
            Ok(true)
        );
        gate.open();
        assert_eq!(
            (first.await.unwrap(), second.await.unwrap()),
            (Ok(false), Ok(false))
        );
        assert_eq!(
            checks.run(ip("2001:db8::3"), soon(1000), right).await,
            Ok(true)
        );
        assert!(checks.clients.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_that_leaves_keeps_its_check_in_the_bound() {
        let checks = checks(1, 1000);
        let gate = Gate::new();
        let running = tokio::spawn(checks.run(ip("192.0.2.1"), soon(10_000), gate.held()));
        until(|| checks.cores.available_permits() == 0).await;
        running.abort();
        let _ = running.await;
        // The check still runs, and still has the core and the client's place.
        assert_eq!(
            checks.run(ip("192.0.2.2"), soon(100), right).await,
            Err(503)
        );
        assert_eq!(checks.of("192.0.2.1"), Some(1));

        // One that leaves while it waits for a core gives its place back,
        // and its check is never run.
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let noted = ran.clone();
        let waiting = tokio::spawn(checks.run(ip("192.0.2.3"), soon(10_000), move || {
            noted.store(true, std::sync::atomic::Ordering::Relaxed);
            right()
        }));
        until(|| checks.of("192.0.2.3") == Some(1)).await;
        waiting.abort();
        let _ = waiting.await;
        assert_eq!(checks.of("192.0.2.3"), None);
        gate.open();
        until(|| checks.cores.available_permits() == 1).await;
        assert_eq!(
            checks.run(ip("192.0.2.2"), soon(1000), right).await,
            Ok(true)
        );
        assert!(!ran.load(std::sync::atomic::Ordering::Relaxed));
        assert!(checks.clients.lock().unwrap().is_empty());
    }

    const QUICK: &str = "$2y$04$gpQdXNW2Zxi67ZWSwvGw1uVN6YMBC9INNyKEbCqbBeuL0A66CRggy";

    fn basic(who: &str) -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(who)
        )
    }

    impl Access {
        /// What a login to `/` comes to.
        async fn login(&self, who: &str) -> Login {
            let (req, loose) = read("/");
            let reading = crate::path::readings(req.uri.path(), &loose)
                .next()
                .unwrap();
            self.logged_in(&req, reading, Some(&basic(who)), ip("192.0.2.1"))
                .await
        }
    }

    #[tokio::test]
    async fn a_stranger_is_checked_and_never_let_in() {
        let mut a = access(&format!(" basic_auth bob {QUICK}"));
        // With no core to check on, a stranger waits for one as bob does.
        a.checks = checks(0, 20);
        assert_eq!(a.login("eve:quick").await, Login::Busy(503));
        assert_eq!(a.login("bob:quick").await, Login::Busy(503));
        let a = access(&format!(" basic_auth bob {QUICK}"));
        assert_eq!(a.login("bob:quick").await, Login::In);
        // Bob's password under a name nobody has is checked against bob's
        // hash, matches it, and is still refused, and not kept as proven.
        assert_eq!(a.login("eve:quick").await, Login::Out);
        assert_eq!(a.proven.lock().unwrap().len(), 1);
        assert!(a.under_way.lock().unwrap().is_empty());
    }

    // On a clock of the test's own, which runs ahead to what is waited
    // for: on the machine's, a busy one made the logins late.
    #[tokio::test(start_paused = true)]
    async fn logins_that_share_a_check_share_its_wait() {
        let mut a = access(&format!(" basic_auth bob {QUICK}"));
        a.checks = checks(1, 300);
        // The one core is taken, as by a check that is long.
        let _core = a.checks.cores.clone().try_acquire_owned().unwrap();
        // The second takes over the check when the first gives up on it, and
        // does not wait its own time again.
        let start = tokio::time::Instant::now();
        let (one, two) = tokio::join!(a.login("bob:guess"), a.login("bob:guess"));
        assert_eq!((one, two), (Login::Busy(503), Login::Busy(503)));
        let took = start.elapsed();
        assert!(
            (Duration::from_millis(300)..Duration::from_millis(600)).contains(&took),
            "{took:?}"
        );
        assert!(a.under_way.lock().unwrap().is_empty());
    }
}
