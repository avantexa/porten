//! A site that is asked more than it can answer (`under_attack`).
//!
//! A flood that comes from thousands of addresses, each asking once or
//! twice, is under every limit that counts by client. What it cannot hide
//! is that the site has more to answer than it can: the queue of
//! `max_requests` fills, and clients are refused for it: twenty of them
//! within ten seconds. That is the proxy's own measure, which no one
//! client can talk it into, and from then on
//! a browser that asks for a page is given a task first, as one at a banned
//! address is (`challenge`). The cookie for having done it, a pass, gives
//! its address the standing in the queue of one that came back before the
//! attack (`gate`). What does not do the task waits as the rest do.
//!
//! How others do it, and what was taken from them:
//!
//! - Tor's onion services ask for no work until their queue is overloaded,
//!   and then refuse nobody for lack of it: requests are queued by the work
//!   they did. So here: nothing is refused for having no pass, it waits
//!   behind what has one.
//! - Cloudflare's "I'm Under Attack" is a switch that a person sets, and
//!   its own figures say that three of four floods are over within ten
//!   minutes, before anybody has set it. So the proxy sets it, and takes
//!   it back by itself; `on` and `off` are for the person who knows better.
//! - Anubis and Cloudflare both give the task to what says it is a browser
//!   asking for a page, and to nothing else: a program that reads JSON can
//!   do nothing with a page. The same test as for a ban's task is used
//!   (`challenge::navigation`), but that one which takes a page only for
//!   want of anything better, as a reader of feeds does, is none.
//! - None of them asks for more work as an attack goes on, but for Tor,
//!   whose clients are programs. Four times the work is half a minute on a
//!   phone and a tenth of a second for a program that hashes natively: the
//!   task is a toll that tells a browser from a tool that does not run a
//!   page's script, and no more is made of it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

use crate::config::UnderAttack;

/// Clients refused for the queue within `WITHIN` that say the site is
/// asked more than it can answer.
const REFUSED: u32 = 20;
const WITHIN: u64 = 10_000;
/// How long after the last of those the site is taken to be so: floods
/// come in waves.
const CALM: u64 = 120_000;

/// The cookie that says a browser did the task.
///
/// Named so that only this host can have set it (`__Host-`): a page at
/// another name of the same domain cannot put cookies of the name in the
/// browser's way of the real one.
pub const COOKIE: &str = "__Host-porten_pass";
/// The header its page sends the work in, to `challenge::PATH`.
pub const HEADER: &str = "porten-pass";
/// How long a pass is good for, in seconds, and how far the clocks of two
/// replicas may be apart.
pub const LIFE: u64 = 3600;
const SLACK: u64 = 300;

/// What is said of it in the log, where a ban's rule is.
pub const RULE: &str = "under_attack";

/// Whether a site is under attack, kept over reloads. One for all the
/// blocks of the config that are for the same name: each of them says for
/// itself whether it goes by it (`Site::under_attack`).
#[derive(Default)]
pub struct Attack {
    site: String,
    /// Until when it is taken to be, as `at` has the time. 0: it is not.
    until: AtomicU64,
    /// When the refusals being counted began, and whose they were: each
    /// client once.
    counted: Mutex<(u64, Vec<IpAddr>)>,
    /// Tasks given, and passes made of them.
    tasks: AtomicU64,
    passes: AtomicU64,
    /// What the blocks of the config in force say, for the metrics: one of
    /// them that it is under attack now, one that it may be.
    by_hand: AtomicBool,
    may: AtomicBool,
}

/// The states of the sites, by name.
struct Sites(BTreeMap<String, Arc<Attack>>);

static SITES: Mutex<Sites> = Mutex::new(Sites(BTreeMap::new()));

fn sites() -> std::sync::MutexGuard<'static, Sites> {
    SITES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Milliseconds since the proxy began, and never 0.
fn at() -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    START.elapsed().as_millis() as u64 + 1
}

impl Sites {
    fn of(&mut self, site: &str) -> Arc<Attack> {
        let attack = self.0.entry(site.to_string()).or_insert_with(|| {
            Arc::new(Attack {
                site: site.to_string(),
                ..Attack::default()
            })
        });
        attack.clone()
    }

    /// What the blocks of a config say, in place of what the one before
    /// said; and the states of sites that no config has any more go.
    fn loaded(&mut self, said: &[(Arc<Attack>, UnderAttack)]) {
        for attack in self.0.values() {
            attack.by_hand.store(false, Relaxed);
            attack.may.store(false, Relaxed);
        }
        for (attack, mode) in said {
            attack.by_hand.fetch_or(*mode == UnderAttack::On, Relaxed);
            attack.may.fetch_or(*mode != UnderAttack::Off, Relaxed);
        }
        self.0.retain(|_, attack| Arc::strong_count(attack) > 1);
    }

    /// Those that may be under attack, as the config in force has it, and
    /// whether a person says they are.
    fn shown(&self) -> Vec<(Arc<Attack>, bool)> {
        let may = |attack: &&Arc<Attack>| attack.may.load(Relaxed);
        let by_hand = |attack: &Arc<Attack>| (attack.clone(), attack.by_hand.load(Relaxed));
        self.0.values().filter(may).map(by_hand).collect()
    }
}

/// The state of a site, made on first use.
pub fn of(site: &str) -> Arc<Attack> {
    sites().of(site)
}

/// A config was loaded, whose blocks say this of their sites. Said at
/// once for all of them: the metrics show the old config or the new.
pub fn loaded(said: &[(Arc<Attack>, UnderAttack)]) {
    sites().loaded(said);
}

/// Says of every site whose attack is over that it is. Called about once
/// a second: no request need come for it to be said.
pub fn look() {
    let all: Vec<_> = sites().0.values().cloned().collect();
    let now = at();
    for attack in all {
        attack.lasts(now);
    }
}

impl Attack {
    /// A request was answered with the task.
    pub fn asked(&self) {
        self.tasks.fetch_add(1, Relaxed);
    }

    /// A pass was given for the task done.
    pub fn passed(&self) {
        self.passes.fetch_add(1, Relaxed);
    }

    /// Whether a block of the site that says `mode` is under attack now.
    pub fn on(&self, mode: UnderAttack) -> bool {
        match mode {
            UnderAttack::On => true,
            UnderAttack::Off => false,
            UnderAttack::Auto => self.lasts(at()),
        }
    }

    /// Whether the queue said so and it is not over. Whoever finds it over
    /// says so, once.
    fn lasts(&self, now: u64) -> bool {
        let until = self.until.load(Relaxed);
        if until == 0 {
            return false;
        }
        if now < until {
            return true;
        }
        if (self.until.compare_exchange(until, 0, Relaxed, Relaxed)).is_ok() {
            log::info!(
                "{} is no longer under attack: {}s have passed without {REFUSED} clients refused for its queue within {}s",
                self.site,
                CALM / 1000,
                WITHIN / 1000
            );
        }
        false
    }

    /// A request of `client` was refused for the queue of `max_requests`,
    /// at a block of the site that says `mode`: the queue was full, the
    /// request's turn did not come in time, or it made way for another.
    pub fn refused(&self, mode: UnderAttack, client: Option<IpAddr>) {
        if let (UnderAttack::Auto, Some(client)) = (mode, client) {
            self.refused_at(crate::security::subject(client), at());
        }
    }

    /// Each client counts once: one that asks for more than the queue
    /// gives it is refused as often as it likes, and says nothing about
    /// the site by that.
    fn refused_at(&self, client: IpAddr, now: u64) {
        let mut counted = self.counted.lock().unwrap_or_else(|e| e.into_inner());
        if now.saturating_sub(counted.0) > WITHIN {
            *counted = (now, Vec::new());
        }
        if counted.1.contains(&client) {
            return;
        }
        counted.1.push(client);
        if counted.1.len() < REFUSED as usize {
            return;
        }
        // The next lot is counted from here.
        *counted = (now, Vec::new());
        let was = self.until.swap(now + CALM, Relaxed);
        if was <= now {
            log::warn!(
                "{} is under attack: {REFUSED} clients were refused for its queue within {}s. Until {}s have passed without that, a browser that asks for a page over HTTPS is given a task first, and the limits for an attack count",
                self.site,
                WITHIN / 1000,
                CALM / 1000
            );
        }
    }
}

/// Whether a request is a browser's for a page, as far as it says: what
/// is given the task. A browser of the last years says so in so many words
/// (`Sec-Fetch-Mode`). One that does not is taken for one if a page is
/// what it asks for first: a reader of feeds that would take a page for
/// want of anything better is not.
pub fn asks_for_a_page(req: &http::request::Parts) -> bool {
    if !crate::challenge::navigation(req) {
        return false;
    }
    req.headers.contains_key("sec-fetch-mode")
        || (req.headers.get(http::header::ACCEPT))
            .and_then(|accept| accept.to_str().ok())
            .is_some_and(|accept| {
                let first = accept.split([',', ';']).next().unwrap_or_default();
                first.trim().eq_ignore_ascii_case("text/html")
            })
}

/// Until when a cookie's value is a pass for `subject`, the address that
/// sends it as bans count it, in seconds since 1970: it is the work for
/// that address, and ends within the time a pass is good for.
pub fn passes(value: &str, subject: IpAddr) -> Option<u64> {
    let now = crate::security::seconds_now();
    let until = crate::challenge::read(value, subject)?.until;
    (until > now && until <= now + LIFE + SLACK).then_some(until)
}

/// Until when a pass that is made now is good.
pub fn good_until() -> u64 {
    crate::security::seconds_now() + LIFE
}

/// The pass's `Set-Cookie`. Not `SameSite=Strict` as a ban's cookie is: a
/// browser that follows a link from another site sends it along, and is
/// not given the task again each time. What a page of another site loads
/// from here comes without it either way, and waits as the rest do.
pub fn set_cookie(value: &str, seconds: u64) -> String {
    format!("{COOKIE}={value}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Lax")
}

/// The sites' part of `/metrics`: of those that may be under attack.
pub fn render(out: &mut String) {
    let shown = sites().shown();
    render_of(&shown, at(), out);
}

fn render_of(sites: &[(Arc<Attack>, bool)], now: u64, out: &mut String) {
    use crate::metrics::label;
    use std::fmt::Write;
    if sites.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "# HELP porten_under_attack Whether the site is under attack: asked more than it can answer, or said to be.\n# TYPE porten_under_attack gauge"
    );
    for (attack, by_hand) in sites {
        let on = *by_hand || now < attack.until.load(Relaxed);
        let site = label(&attack.site);
        let _ = writeln!(
            out,
            "porten_under_attack{{site=\"{site}\"}} {}",
            u8::from(on)
        );
    }
    let _ = writeln!(
        out,
        "# HELP porten_attack_tasks_total Requests answered with the task of a site under attack.\n# TYPE porten_attack_tasks_total counter"
    );
    for (attack, _) in sites {
        let (site, tasks) = (label(&attack.site), attack.tasks.load(Relaxed));
        let _ = writeln!(out, "porten_attack_tasks_total{{site=\"{site}\"}} {tasks}");
    }
    let _ = writeln!(
        out,
        "# HELP porten_attack_passes_total Passes given for the task done.\n# TYPE porten_attack_passes_total counter"
    );
    for (attack, _) in sites {
        let (site, passes) = (label(&attack.site), attack.passes.load(Relaxed));
        let _ = writeln!(
            out,
            "porten_attack_passes_total{{site=\"{site}\"}} {passes}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(n: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(0xc633_6400 + n))
    }

    /// As many clients refused, one after the other from `at`.
    fn refuse(site: &Attack, clients: std::ops::Range<u32>, at: u64) -> u64 {
        let mut now = at;
        for n in clients {
            site.refused_at(client(n), now);
            now += 1;
        }
        now - 1
    }

    #[test]
    fn a_site_whose_queue_overflows_is_under_attack_until_it_has_been_calm() {
        let site = Attack::default();
        assert!(!site.lasts(1));
        // A few clients refused are a busy moment.
        refuse(&site, 0..REFUSED - 1, 1000);
        assert!(!site.lasts(2000));
        // And as many again are, if they are spread out.
        for n in 0..u64::from(REFUSED) {
            site.refused_at(client(100 + n as u32), 20_000 + n * (WITHIN + 1));
        }
        let now = 20_000 + u64::from(REFUSED) * (WITHIN + 1);
        assert!(!site.lasts(now));
        // One client that is refused a thousand times says nothing of the
        // site, nor do a few.
        for n in 0..1000 {
            site.refused_at(client(n % 5), now + WITHIN + 1 + u64::from(n));
        }
        let now = now + 2 * WITHIN + 2000;
        assert!(!site.lasts(now));
        // That many clients at once are not a busy moment.
        let began = refuse(&site, 0..REFUSED, now);
        assert!(site.lasts(began));
        assert!(site.lasts(began + CALM - 1));
        // A few more do not make it last, but as many again do.
        refuse(&site, 50..50 + REFUSED - 1, began + 1000);
        assert!(site.lasts(began + CALM - 1));
        assert_eq!(site.until.load(Relaxed), began + CALM);
        let last = refuse(&site, 70..70 + REFUSED, began + CALM - 50);
        assert!(site.lasts(began + CALM + 5));
        assert!(site.lasts(last + CALM - 1));
        // And it is over when none has been for a while.
        let over = last + CALM;
        assert!(!site.lasts(over));
        assert_eq!(site.until.load(Relaxed), 0);
        // One more is a busy moment again.
        site.refused_at(client(1), over + WITHIN + 1);
        assert!(!site.lasts(over + WITHIN + 2));
    }

    #[test]
    fn a_block_goes_by_it_or_says_for_itself() {
        let site = Attack::default();
        // Never, and nothing refused there is counted.
        for n in 0..100 {
            site.refused(UnderAttack::Off, Some(client(n)));
            site.refused(UnderAttack::On, Some(client(n)));
            site.refused(UnderAttack::Auto, None);
        }
        assert!(!site.on(UnderAttack::Auto) && !site.on(UnderAttack::Off));
        assert!(site.on(UnderAttack::On));
        // A block that goes by the queue, and its /64 is one client.
        for n in 0..100u16 {
            let one: IpAddr = format!("2001:db8:1:2::{n:x}").parse().unwrap();
            site.refused(UnderAttack::Auto, Some(one));
        }
        assert!(!site.on(UnderAttack::Auto));
        for n in 0..REFUSED {
            site.refused(UnderAttack::Auto, Some(client(n)));
        }
        assert!(site.on(UnderAttack::Auto) && !site.on(UnderAttack::Off));
    }

    #[test]
    fn the_blocks_of_a_name_share_what_the_queue_says_and_not_what_they_say() {
        let mut sites = Sites(BTreeMap::new());
        let shown = |sites: &Sites| {
            let mut out = String::new();
            render_of(&sites.shown(), 5, &mut out);
            out
        };
        assert_eq!(shown(&sites), "");
        let (first, second) = (sites.of("a.test"), sites.of("a.test"));
        assert!(Arc::ptr_eq(&first, &second));
        // Nothing is shown of a site until its config is whole.
        assert_eq!(shown(&sites), "");
        let said = [
            (first.clone(), UnderAttack::Off),
            (second.clone(), UnderAttack::Auto),
        ];
        sites.loaded(&said);
        let out = shown(&sites);
        assert!(
            out.contains("porten_under_attack{site=\"a.test\"} 0"),
            "{out}"
        );
        // What the queue says is for both, and each goes by it or not.
        refuse(&first, 0..REFUSED, at());
        assert!(second.on(UnderAttack::Auto) && !first.on(UnderAttack::Off));
        let out = shown(&sites);
        assert!(
            out.contains("porten_under_attack{site=\"a.test\"} 1"),
            "{out}"
        );
        // The next config says never, and what the last said is gone;
        // what the queue said is kept for one that says otherwise again.
        let third = sites.of("a.test");
        assert!(Arc::ptr_eq(&first, &third));
        sites.loaded(&[(third.clone(), UnderAttack::Off)]);
        assert_eq!(shown(&sites), "");
        // A site that a person says is under attack, and one that no
        // config has any more.
        drop((first, second, third, said));
        let b = sites.of("b.test");
        sites.loaded(&[(b.clone(), UnderAttack::On)]);
        let out = shown(&sites);
        assert!(
            out.contains("porten_under_attack{site=\"b.test\"} 1"),
            "{out}"
        );
        assert!(!out.contains("a.test"), "{out}");
        assert_eq!(sites.0.len(), 1);
    }

    #[test]
    fn only_what_asks_for_a_page_first_is_a_browser() {
        let req = |headers: &[(&str, &str)]| {
            let mut req = http::Request::builder().uri("/");
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            req.body(()).unwrap().into_parts().0
        };
        assert!(asks_for_a_page(&req(&[("sec-fetch-mode", "navigate")])));
        assert!(asks_for_a_page(&req(&[(
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )])));
        assert!(asks_for_a_page(&req(&[("accept", " Text/HTML;q=0.9")])));
        // What a page loads, a program, a reader of feeds.
        assert!(!asks_for_a_page(&req(&[
            ("sec-fetch-mode", "cors"),
            ("accept", "text/html")
        ])));
        assert!(!asks_for_a_page(&req(&[("accept", "*/*")])));
        assert!(!asks_for_a_page(&req(&[])));
        assert!(!asks_for_a_page(&req(&[(
            "accept",
            "application/rss+xml, application/atom+xml, text/html;q=0.5"
        )])));
    }

    #[test]
    fn a_pass_is_the_work_for_an_address_and_ends_within_the_hour() {
        let subject: IpAddr = "198.51.100.6".parse().unwrap();
        const SALT: &str = "00112233445566778899aabbccddeeff";
        let now = crate::security::seconds_now();
        let good = crate::challenge::tests::work(subject, now + LIFE, SALT);
        assert_eq!(passes(&good, subject), Some(now + LIFE));
        assert_eq!(passes(&good, "198.51.100.7".parse().unwrap()), None);
        // One that ended, and one for longer than a pass is good.
        let ended = crate::challenge::tests::work(subject, now - 1, SALT);
        assert_eq!(passes(&ended, subject), None);
        let long = crate::challenge::tests::work(subject, now + LIFE + SLACK + 60, SALT);
        assert_eq!(passes(&long, subject), None);
        assert_eq!(passes("check", subject), None);
    }
}
