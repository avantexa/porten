//! Replicas of the proxy telling each other about bans, and about what
//! they have counted.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;

/// A proxy whose one site bans a client after three refused requests, and
/// answers it six requests an hour for part of the site.
fn config(port: u16, admin: u16, upstream: u16, global: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n \
         trusted_proxies 127.0.0.1\n{global}}}\n\
         http://shared.test {{\n ban for 10m after 3 failures\n deny /forbidden/* 0.0.0.0/0\n \
         rate_limit /limited/* 6/h\n reverse_proxy 127.0.0.1:{upstream}\n}}\n"
    )
}

async fn status(port: u16, from: &str, path: &str) -> u16 {
    let request = client()
        .get(format!("http://127.0.0.1:{port}{path}"))
        .header("X-Forwarded-For", from);
    send(request, "shared.test").await.status
}

/// Gets `from` banned by the replica on `port`, a moment after this
/// returns: the third failure is counted as its answer goes out, and the
/// client may ask again before that, on another connection.
async fn ban(port: u16, from: &str) {
    for _ in 0..3 {
        assert_eq!(status(port, from, "/forbidden/x").await, 403);
    }
}

/// Like `eventually`, for what takes a look around by the replicas.
async fn in_time<F, Fut>(what: &str, seconds: u64, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let began = Instant::now();
    while !check().await {
        assert!(
            began.elapsed() < Duration::from_secs(seconds),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits for `proxy` to say `said`. A line is written by a thread of its
/// own, a moment after what it says has been done.
async fn says(proxy: &Proxy, said: &str) {
    let began = Instant::now();
    while !proxy.log().contains(said) {
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "timed out waiting for {said:?} in:\n{}",
            proxy.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The names and contents of what replicas published in a storage.
fn published(storage: &Path) -> Vec<(String, String)> {
    let Ok(dir) = std::fs::read_dir(storage.join("replicas")) else {
        return Vec::new();
    };
    dir.map(|entry| {
        let entry = entry.unwrap();
        (
            entry.file_name().into_string().unwrap(),
            std::fs::read_to_string(entry.path()).unwrap(),
        )
    })
    .collect()
}

#[tokio::test]
async fn replicas_share_bans() {
    let upstream = Upstream::start("app").await;
    let shared = tempfile::tempdir().unwrap();
    let (port_a, port_b, port_c) = (free_port(), free_port(), free_port());
    let (peers_a, peers_b, peers_c) = (free_port(), free_port(), free_port());
    let (admin_a, admin_c) = (free_port(), free_port());
    let storage = format!(" storage \"{}\"\n", shared.path().display());
    // The first names itself among the replicas, as a name that stands for
    // all of them does, and a third that publishes in a storage of its own.
    let a = Proxy::start(
        &config(
            port_a,
            admin_a,
            upstream.port,
            &format!(
                "{storage} replicas {peers_a} 127.0.0.1:{peers_a} 127.0.0.1:{peers_b} 127.0.0.1:{peers_c}\n"
            ),
        ),
        port_a,
    );
    let mut b = Proxy::start(
        &config(
            port_b,
            free_port(),
            upstream.port,
            &format!("{storage} replicas {peers_b} 127.0.0.1:{peers_a}\n"),
        ),
        port_b,
    );
    let c = Proxy::start(
        &config(
            port_c,
            admin_c,
            upstream.port,
            &format!(" replicas {peers_c} 127.0.0.1:{peers_a}\n"),
        ),
        port_c,
    );
    // The third is told nothing by anyone, as will be seen. It says that it
    // is not ready for requests while it waits to be, and then that it is,
    // with what it has.
    assert_eq!(ready(admin_c).await, 503);
    in_time("the third to stop waiting", 30, || async {
        ready(admin_c).await == 200
    })
    .await;
    // It is ready before it says so.
    says(
        &c,
        "not every replica has told this one what it knows after 5 s: it is ready for requests with what it has",
    )
    .await;

    // Turning it on is announced, with what it means.
    let notice = format!(
        "sharing bans and counts with the replicas at 127.0.0.1:{peers_a}, 127.0.0.1:{peers_b}, 127.0.0.1:{peers_c}: listening for them on 127.0.0.1:{peers_a}. This replica proves itself with a certificate it made, and takes for a replica whoever published one in the storage ({}), which the replicas must share. A replica can ban a client on all of them",
        shared.path().display()
    );
    assert!(a.log().contains(&notice), "{}", a.log());

    // A client banned on one replica is banned on the other, which never
    // saw it fail, whichever of the two it was.
    assert_eq!(status(port_b, "198.51.100.1", "/").await, 200);
    ban(port_a, "198.51.100.1").await;
    eventually("the ban where it was taken", || async {
        status(port_a, "198.51.100.1", "/").await == 403
    })
    .await;
    in_time("the ban on the second", 30, || async {
        status(port_b, "198.51.100.1", "/").await == 403
    })
    .await;
    // The line follows the ban by a moment: it is written by the thread
    // that writes the log, not by the one that took the ban.
    eventually("the second to say so", || async {
        b.log().contains(
            "shared.test: 198.51.100.1 is banned, as the replica at 127.0.0.1 reports (ban for 10m after 3 failures)",
        )
    })
    .await;
    ban(port_b, "198.51.100.2").await;
    in_time("the ban on the first", 30, || async {
        status(port_a, "198.51.100.2", "/").await == 403
    })
    .await;
    assert_eq!(status(port_b, "198.51.100.7", "/").await, 200);

    // What the two published is all there is in the storage about them, and
    // it holds nothing that could make a replica of whoever reads it.
    let files = published(shared.path());
    assert_eq!(files.len(), 2, "{files:?}");
    for (name, content) in &files {
        assert!(name.ends_with(".pem"), "{name}");
        assert!(content.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(!content.contains("PRIVATE KEY"));
    }
    // The third published elsewhere, so it is no replica to these two: it
    // is told nothing.
    assert_eq!(published(&c.dir.path().join("data/porten")).len(), 1);
    assert_eq!(status(port_c, "198.51.100.1", "/").await, 200);

    // The first reaches the second, and says how many it reaches.
    let reached = || reaches(admin_a);
    // The bans above may have come over the second's connection to the
    // first alone: each has one to the other, and each takes a moment.
    in_time("the first to reach the second", 30, || async {
        reached().await == "porten_replicas_reached 1"
    })
    .await;
    says(
        &a,
        &format!(
            "the replica at 127.0.0.1:{peers_b} is reached: bans and counts are shared with it"
        ),
    )
    .await;

    // Lifting it on one lifts it on the other.
    let (lifted, said) = a.cli(&["unban", "198.51.100.1"]);
    assert!(lifted, "{said}");
    eventually("the ban to be lifted on the second", || async {
        status(port_b, "198.51.100.1", "/").await == 200
    })
    .await;
    // It is lifted there before it is said.
    says(
        &b,
        "the bans of 198.51.100.1 were lifted, as the replica at 127.0.0.1 reports",
    )
    .await;

    // A replica that starts again knows nothing, not even the ban it made
    // itself, and is told all of it by the other.
    ban(port_a, "198.51.100.3").await;
    eventually("the third ban on the second", || async {
        status(port_b, "198.51.100.3", "/").await == 403
    })
    .await;
    b.restart(port_b);
    in_time("the restarted replica to know", 30, || async {
        status(port_b, "198.51.100.3", "/").await == 403
            && status(port_b, "198.51.100.2", "/").await == 403
    })
    .await;
    assert_eq!(status(port_b, "198.51.100.1", "/").await, 200);
    // It said that it was shutting down, so the first reports no trouble.
    let log = a.log();
    assert!(
        log.contains(&format!("the replica at 127.0.0.1:{peers_b} has shut down")),
        "{log}"
    );
    assert!(!log.contains("is no longer reached"), "{log}");
    // It made itself a new certificate, in the place of the old one.
    assert_eq!(published(shared.path()).len(), 2);
    in_time("the second to be reached again", 30, || async {
        reached().await == "porten_replicas_reached 1"
    })
    .await;

    // Word in plain text is not believed, whoever it is from: nothing
    // comes back, and nothing comes of it.
    {
        use std::io::{Read, Write};
        let mut conn = std::net::TcpStream::connect(("127.0.0.1", peers_b)).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let ban = r#"[{"banned":{"site":"shared.test","rule":"ban for 10m after 3 failures","client":"198.51.100.9","seconds":600}}]"#;
        let mut frame = ((ban.len() + 1) as u32).to_be_bytes().to_vec();
        frame.push(2);
        frame.extend(ban.as_bytes());
        conn.write_all(&frame).unwrap();
        let mut answer = Vec::new();
        let _ = conn.read_to_end(&mut answer);
        // At most what TLS says to someone who does not speak it.
        assert!(answer.len() < 16, "{answer:?}");
    }
    assert_eq!(status(port_b, "198.51.100.9", "/").await, 200);

    // Nor can the port be used to wear a replica out, or to keep the other
    // replicas from it. Of many connections that say nothing, none is
    // answered, and all but a few are closed at once...
    let held: Vec<_> = (0..200)
        .map(|_| std::net::TcpStream::connect(("127.0.0.1", peers_b)).unwrap())
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let open = held
        .iter()
        .filter(|conn| {
            use std::io::Read;
            conn.set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            let mut byte = [0u8; 1];
            let read = (&**conn).read(&mut byte);
            assert!(!matches!(read, Ok(1)), "something was sent to a stranger");
            // Still open if the read ran out of time instead of ending.
            read.is_err()
        })
        .count();
    assert!(open <= 16, "{open} of 200 are still open");
    // ...and the replica serves, and hears the other, as before.
    assert_eq!(status(port_b, "198.51.100.7", "/").await, 200);
    ban(port_a, "198.51.100.4").await;
    eventually("a ban during the flood", || async {
        status(port_b, "198.51.100.4", "/").await == 403
    })
    .await;
    drop(held);

    // The first knew its own address for what it was. Of the third it
    // says, after a while, that it is not a replica: both that it cannot
    // be told, and that it keeps calling.
    in_time("the first to say that the third is none", 60, || async {
        let log = a.log();
        log.contains(&format!(
            "the replica at 127.0.0.1:{peers_c} cannot be reached (its certificate is not from an authority that is believed here"
        )) && log.contains(
            "127.0.0.1 keeps calling on the port for replicas and is not taken for one: it does not believe this replica's certificate",
        )
    })
    .await;
    let log = a.log();
    assert!(
        !log.contains(&format!("the replica at 127.0.0.1:{peers_a} ")),
        "{log}"
    );
    assert!(
        !log.contains(&format!("the replica at 127.0.0.1:{peers_c} is reached")),
        "{log}"
    );
    assert_eq!(status(port_c, "198.51.100.3", "/").await, 200);
}

/// What the replica with its admin API on `admin` answers when asked whether
/// it is ready for requests.
/// A replica is replaced while it runs: the proxy that takes over is the
/// replica from then on, at the same address. It knows what the old one
/// knew, the others reach it and it reaches them, and bans go both ways as
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_is_replaced_while_it_runs() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let shared = tempfile::tempdir().unwrap();
    let (port_a, port_b) = (free_port(), free_port());
    let (peers_a, peers_b) = (free_port(), free_port());
    let (admin_a, admin_b) = (free_port(), free_port());
    let storage = format!(" storage \"{}\"\n", shared.path().display());
    let first = |upstream: u16| {
        config(
            port_a,
            admin_a,
            upstream,
            &format!("{storage} replicas {peers_a} 127.0.0.1:{peers_b}\n"),
        )
    };
    // The first to start is the one that the commands reach, and so the
    // one that a proxy started with `--replace` takes over from.
    let mut a = Proxy::start(&first(before.port), port_a);
    let b = Proxy::start(
        &config(
            port_b,
            admin_b,
            before.port,
            &format!("{storage} replicas {peers_b} 127.0.0.1:{peers_a}\n"),
        ),
        port_b,
    );
    let both_reach = || async {
        reaches(admin_a).await == "porten_replicas_reached 1"
            && reaches(admin_b).await == "porten_replicas_reached 1"
    };
    in_time("the two to reach each other", 30, both_reach).await;
    ban(port_b, "198.51.100.1").await;
    in_time("the ban on the first", 30, || async {
        status(port_a, "198.51.100.1", "/").await == 403
    })
    .await;

    let new = a.replacement(&first(after.port));
    in_time("the new one to answer", 60, || async {
        get(port_a, "shared.test", "/").await.upstream() == "after"
    })
    .await;
    assert!(a.wait_exit(Duration::from_secs(60)), "{}", a.log());
    assert!(new.log().contains("took over"), "{}", new.log());

    // What was known is known, by whichever way it came.
    assert_eq!(status(port_a, "198.51.100.1", "/").await, 403);
    assert_eq!(status(port_a, "198.51.100.9", "/").await, 200);
    // Each reaches the other again, and bans go both ways.
    in_time("the two to reach each other again", 30, both_reach).await;
    ban(port_a, "198.51.100.2").await;
    in_time("a ban of the new one on the other", 30, || async {
        status(port_b, "198.51.100.2", "/").await == 403
    })
    .await;
    ban(port_b, "198.51.100.3").await;
    in_time("a ban of the other on the new one", 30, || async {
        status(port_a, "198.51.100.3", "/").await == 403
    })
    .await;
    // The other saw a replica leave and one come, and no trouble.
    let log = b.log();
    assert!(!log.contains("is no longer reached"), "{log}");
    // One certificate for each address, as before.
    assert_eq!(published(shared.path()).len(), 2);
}

async fn ready(admin: u16) -> u16 {
    let ready = client().get(format!("http://127.0.0.1:{admin}/readyz"));
    send(ready, "localhost").await.status
}

/// How many other replicas the one with its admin API on `admin` reaches.
async fn reaches(admin: u16) -> String {
    let metrics = client().get(format!("http://127.0.0.1:{admin}/metrics"));
    let metrics = send(metrics, "localhost").await.body;
    let line = metrics
        .lines()
        .find(|line| line.starts_with("porten_replicas_reached "));
    line.unwrap().to_string()
}

/// Whether the replica on `port` refuses `from` a limited page: now, or a
/// moment later, the replicas telling each other what they counted a
/// moment after they did. Every try that is answered is counted itself, so
/// there are fewer of them than would use the limit up on their own.
async fn limited_within(tries: u32, port: u16, from: &str) -> bool {
    for _ in 0..tries {
        if status(port, from, "/limited/x").await == 429 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    false
}

#[tokio::test]
async fn replicas_count_together() {
    let upstream = Upstream::start("app").await;
    let shared = tempfile::tempdir().unwrap();
    let (port_a, port_b) = (free_port(), free_port());
    let (peers_a, peers_b) = (free_port(), free_port());
    let (admin_a, admin_b) = (free_port(), free_port());
    let storage = format!(" storage \"{}\"\n", shared.path().display());
    let start = |port: u16, admin: u16, own: u16, other: u16| {
        let global = format!("{storage} replicas {own} 127.0.0.1:{other}\n");
        Proxy::start(&config(port, admin, upstream.port, &global), port)
    };
    let a = start(port_a, admin_a, peers_a, peers_b);
    let mut b = start(port_b, admin_b, peers_b, peers_a);
    let both_reached = || async {
        reaches(admin_a).await == "porten_replicas_reached 1"
            && reaches(admin_b).await == "porten_replicas_reached 1"
    };
    in_time("the two to reach each other", 30, both_reached).await;
    // What follows counts in one hour, to its end, a restart of a replica
    // and all, which takes two minutes at the most.
    room_in_the_window(Duration::from_secs(3600), Duration::from_secs(130)).await;

    // A client that used up its limit on one replica gets nothing more from
    // the other, which never saw it.
    for _ in 0..6 {
        assert_eq!(status(port_a, "198.51.100.31", "/limited/x").await, 200);
    }
    assert_eq!(status(port_a, "198.51.100.31", "/limited/x").await, 429);
    assert!(limited_within(4, port_b, "198.51.100.31").await);
    // The rest of the site, and everybody else, are as they were.
    assert_eq!(status(port_b, "198.51.100.31", "/").await, 200);
    assert_eq!(status(port_b, "198.51.100.39", "/limited/x").await, 200);

    // Spread over the two, a client gets the limit once and not twice.
    for n in 0..6 {
        let port = [port_a, port_b][n % 2];
        assert_eq!(status(port, "198.51.100.32", "/limited/x").await, 200);
    }
    assert!(limited_within(2, port_a, "198.51.100.32").await);
    assert!(limited_within(2, port_b, "198.51.100.32").await);

    // So with the refused requests that lead to a ban: two on the first
    // and one on the second make three. The second may not have heard of
    // the two yet, so it gets another; on its own it would take three.
    // Failures are counted in ten minutes of the clock, and these in one
    // of them. (Waiting for the next leaves the hour enough room: its end
    // is more than two minutes away, and the next ten minutes begin within
    // seconds.)
    room_in_the_window(Duration::from_secs(600), Duration::from_secs(5)).await;
    for _ in 0..2 {
        assert_eq!(status(port_a, "198.51.100.33", "/forbidden/x").await, 403);
    }
    assert_eq!(status(port_b, "198.51.100.33", "/").await, 200);
    for _ in 0..2 {
        if status(port_b, "198.51.100.33", "/").await == 200 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(status(port_b, "198.51.100.33", "/forbidden/x").await, 403);
        }
    }
    // The last of them may have been the one in the loop's second turn.
    eventually("the ban on the second", || async {
        status(port_b, "198.51.100.33", "/").await == 403
    })
    .await;
    says(
        &b,
        "shared.test: 198.51.100.33 is banned for 10m after 3 failures, some of them at other replicas (ban for 10m after 3 failures)",
    )
    .await;
    in_time("the ban on the first", 30, || async {
        status(port_a, "198.51.100.33", "/").await == 403
    })
    .await;
    // A ban from what one replica saw alone says nothing of the others.
    ban(port_a, "198.51.100.34").await;
    says(
        &a,
        "shared.test: 198.51.100.34 is banned for 10m after 3 failures (ban for 10m after 3 failures)",
    )
    .await;

    // A replica that starts later is told what the others have counted,
    // and says that it is ready for requests once it has been: from then
    // on it refuses the client that it never saw.
    //
    // Or it says so with what it has, when the others have not told it
    // within five seconds, as on a machine with much to do: they take its
    // new certificate for a replica's only when they next look at the
    // storage, which takes a few of those seconds. What they counted then
    // comes a moment after. Which of the two it said is in its log, which
    // is written a moment after it is said.
    b.restart(port_b);
    in_time("the second to be ready again", 30, || async {
        ready(admin_b).await == 200
    })
    .await;
    let told = "the other replicas have told this one what they know: it is ready for requests";
    let as_it_is = "not every replica has told this one what it knows after 5 s";
    let began = Instant::now();
    let mut log = b.log();
    while !(log.contains(told) || log.contains(as_it_is)) {
        let late = began.elapsed() > Duration::from_secs(10);
        assert!(!late, "the second does not say how it got ready:\n{log}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        log = b.log();
    }
    if log.contains(told) {
        assert_eq!(status(port_b, "198.51.100.31", "/limited/x").await, 429);
        assert_eq!(status(port_b, "198.51.100.33", "/").await, 403);
    } else {
        // Not because it reached the other and was not told: it reached it
        // after it stopped waiting, if at all, or a moment before, when
        // what the other knows was still on its way.
        let reached = format!("the replica at 127.0.0.1:{peers_a} is reached");
        let when = |line: &str| {
            let at = line.split(' ').next().unwrap_or_default();
            humantime::parse_rfc3339(at).unwrap_or_else(|_| panic!("no time in {line}"))
        };
        let stopped = log.lines().find(|line| line.contains(as_it_is)).unwrap();
        let first = log.lines().take_while(|line| *line != stopped);
        if let Some(reached) = first.filter(|line| line.contains(&reached)).last() {
            let waited = when(stopped)
                .duration_since(when(reached))
                .unwrap_or_default();
            let long = waited > Duration::from_secs(1);
            assert!(!long, "it reached the other and was not told:\n{log}");
        }
        in_time("what the others counted, after all", 10, || async {
            status(port_b, "198.51.100.31", "/limited/x").await == 429
        })
        .await;
        in_time("the ban, after all", 10, || async {
            status(port_b, "198.51.100.33", "/").await == 403
        })
        .await;
    }
    assert_eq!(status(port_b, "198.51.100.39", "/limited/x").await, 200);
    in_time("the two to reach each other again", 30, both_reached).await;
}

/// What a replica says of the ban of `from`: the seconds that it has left,
/// and how many bans came before it in a row. Of replicas that share a
/// directory on one machine, as they do here, it is the first that the
/// command reaches.
fn ban_of(replica: &Proxy, from: &str) -> Option<(u64, u64)> {
    let report: serde_json::Value = serde_json::from_str(&replica.cli(&["security"]).1).unwrap();
    let bans = report["bans"].as_array().unwrap();
    let ban = bans.iter().find(|ban| ban["client"] == from)?;
    Some((ban["seconds_left"].as_u64()?, ban["earlier_bans"].as_u64()?))
}

#[tokio::test]
async fn replicas_make_bans_longer_together() {
    let upstream = Upstream::start("app").await;
    let shared = tempfile::tempdir().unwrap();
    // The port, the admin API and the port for the other replicas of
    // three, the last of which starts later.
    let ports: [(u16, u16, u16); 3] =
        std::array::from_fn(|_| (free_port(), free_port(), free_port()));
    let [
        (port_a, admin_a, _),
        (port_b, admin_b, _),
        (port_c, admin_c, _),
    ] = ports;
    let rule = "ban for 3s doubling up to 1m after 2 failures";
    let start = |n: usize| {
        let (port, admin, own) = ports[n];
        let all: Vec<_> = ports
            .iter()
            .map(|(.., peers)| format!("127.0.0.1:{peers}"))
            .collect();
        let config = format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n \
             trusted_proxies 127.0.0.1\n storage \"{}\"\n replicas {own} {}\n}}\n\
             http://shared.test {{\n {rule}\n deny /forbidden/* 0.0.0.0/0\n \
             reverse_proxy 127.0.0.1:{}\n}}\n",
            shared.path().display(),
            all.join(" "),
            upstream.port
        );
        Proxy::start(&config, port)
    };
    let (a, b) = (start(0), start(1));
    in_time("the two to reach each other", 30, || async {
        reaches(admin_a).await == "porten_replicas_reached 1"
            && reaches(admin_b).await == "porten_replicas_reached 1"
    })
    .await;

    let who = "198.51.100.51";
    let fails_twice = |port: u16| async move {
        for _ in 0..2 {
            assert_eq!(status(port, who, "/forbidden/x").await, 403);
        }
    };
    // What the client is answered by the two that are there from the start.
    let answered = || async move {
        (
            status(port_a, who, "/").await,
            status(port_b, who, "/").await,
        )
    };
    // A first ban, on one replica, is a ban on both; and it ends on both.
    fails_twice(port_a).await;
    in_time("the ban on both", 10, || async {
        answered().await == (403, 403)
    })
    .await;
    in_time("the end of it on both", 10, || async {
        answered().await == (200, 200)
    })
    .await;
    // The next begins on the other replica, which never saw the client
    // fail before: it is twice as long, and both know it for the second.
    fails_twice(port_b).await;
    in_time("the second ban on both", 10, || async {
        answered().await == (403, 403)
    })
    .await;
    let second = ban_of(&a, who);
    assert!(matches!(second, Some((4..=6, 1))), "{second:?}");
    // Said by the thread that writes the log, a moment after the ban.
    let said = format!(
        "shared.test: {who} is banned for 6s after 2 failures, having been banned once lately ({rule})"
    );
    eventually("the second to say so", || async { b.log().contains(&said) }).await;
    in_time("the end of the second on both", 15, || async {
        answered().await == (200, 200)
    })
    .await;

    // A replica that starts now is told of bans that are over as well. The
    // third ban begins there, and is twice as long again: for it and for
    // the others.
    let c = start(2);
    in_time("the third to be ready", 30, || async {
        ready(admin_c).await == 200
    })
    .await;
    // And told: on a machine with much to do, the others take its new
    // certificate for a replica's only when they next look at the storage,
    // and it may be ready with what it has before they have told it.
    in_time("the third to be told what the others know", 30, || async {
        c.log().contains("told this one what they know")
    })
    .await;
    fails_twice(port_c).await;
    in_time("the third ban", 10, || async {
        status(port_c, who, "/").await == 403
    })
    .await;
    says(
        &c,
        &format!(
            "shared.test: {who} is banned for 12s after 2 failures, having been banned twice lately ({rule})"
        ),
    )
    .await;
    in_time("the others to hear of it", 10, || async {
        matches!(ban_of(&a, who), Some((7..=12, 2))) && status(port_b, who, "/").await == 403
    })
    .await;
}

/// An authority and the files of certificates it signs.
struct Authority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl Authority {
    fn new() -> Authority {
        let mut root = rcgen::CertificateParams::default();
        root.distinguished_name = rcgen::DistinguishedName::new();
        root.distinguished_name
            .push(rcgen::DnType::CommonName, "an authority of the company");
        root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = root.self_signed(&key).unwrap().pem();
        Authority {
            issuer: rcgen::Issuer::new(root, key),
            pem,
        }
    }

    /// Writes a certificate for `name` and its key to `<file>.pem` and
    /// `<file>-key.pem` in `dir`, and the authority's to `ca.pem`.
    fn sign(&self, dir: &Path, file: &str, name: &str) {
        let mut leaf = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        leaf.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = leaf.signed_by(&key, &self.issuer).unwrap();
        // Written beside and moved into place, as tools that rotate
        // certificates do, so that no half of a file is ever read.
        let write = |name: String, content: String| {
            let beside = dir.join(format!("{name}.new"));
            std::fs::write(&beside, content).unwrap();
            std::fs::rename(beside, dir.join(name)).unwrap();
        };
        write(format!("{file}-key.pem"), key.serialize_pem());
        write(format!("{file}.pem"), cert.pem());
        write("ca.pem".to_string(), self.pem.clone());
    }
}

#[tokio::test]
async fn replicas_with_certificates_that_are_given() {
    let upstream = Upstream::start("app").await;
    let pki = tempfile::tempdir().unwrap();
    let authority = Authority::new();
    // Two replicas, and one of another setup that the same authority
    // signed a certificate for.
    authority.sign(pki.path(), "a", "edge-replica");
    authority.sign(pki.path(), "b", "edge-replica");
    authority.sign(pki.path(), "c", "lab-replica");
    let (port_a, port_b, port_c) = (free_port(), free_port(), free_port());
    let (peers_a, peers_b, peers_c) = (free_port(), free_port(), free_port());
    let replicas = |own: u16, file: &str, name: &str, others: String| {
        let at = |name: String| pki.path().join(name).display().to_string();
        format!(
            " replicas {own} {others} {{\n  cert \"{}\"\n  key \"{}\"\n  ca \"{}\"\n  name {name}\n }}\n",
            at(format!("{file}.pem")),
            at(format!("{file}-key.pem")),
            at("ca.pem".to_string())
        )
    };
    let start = |port: u16, own: u16, file: &str, name: &str, others: String| {
        let global = replicas(own, file, name, others);
        Proxy::start(&config(port, free_port(), upstream.port, &global), port)
    };
    // Nothing is shared between them but the authority they believe.
    let a = start(
        port_a,
        peers_a,
        "a",
        "edge-replica",
        format!("127.0.0.1:{peers_b} 127.0.0.1:{peers_c}"),
    );
    let b = start(
        port_b,
        peers_b,
        "b",
        "edge-replica",
        format!("127.0.0.1:{peers_a}"),
    );
    let c = start(
        port_c,
        peers_c,
        "c",
        "lab-replica",
        format!("127.0.0.1:{peers_a}"),
    );
    assert!(a.log().contains(&format!(
        "This replica proves itself with the certificate in {}, and takes for a replica whoever has one for \"edge-replica\" from an authority in {}",
        pki.path().join("a.pem").display(),
        pki.path().join("ca.pem").display()
    )));

    ban(port_a, "198.51.100.21").await;
    in_time("the ban on the second", 30, || async {
        status(port_b, "198.51.100.21", "/").await == 403
    })
    .await;
    ban(port_b, "198.51.100.22").await;
    in_time("the ban on the first", 30, || async {
        status(port_a, "198.51.100.22", "/").await == 403
    })
    .await;
    // Nothing was published anywhere: there is no storage in this.
    for proxy in [&a, &b, &c] {
        assert!(published(&proxy.dir.path().join("data/porten")).is_empty());
    }

    // A certificate from the same authority, for the replicas of another
    // setup, makes no replica of this one: the third is told nothing, and
    // what it says is not heard.
    ban(port_c, "198.51.100.23").await;
    eventually("the ban on the third", || async {
        status(port_c, "198.51.100.23", "/").await == 403
    })
    .await;
    assert_eq!(status(port_c, "198.51.100.21", "/").await, 200);
    in_time("the first to say that the third is none", 60, || async {
        a.log().contains(&format!(
            "the replica at 127.0.0.1:{peers_c} cannot be reached (its certificate is not for the name that replicas go by"
        ))
    })
    .await;
    assert_eq!(status(port_a, "198.51.100.23", "/").await, 200);

    // New certificates in the same files are taken up without a restart.
    authority.sign(pki.path(), "b", "edge-replica");
    in_time("the second to read its new certificate", 30, || async {
        b.log()
            .contains("the certificates for the replicas were read again: they changed")
    })
    .await;
    ban(port_a, "198.51.100.24").await;
    in_time("a ban after the change", 30, || async {
        status(port_b, "198.51.100.24", "/").await == 403
    })
    .await;
}

/// Connections from elsewhere, however many, do not keep a replica that
/// starts again from being heard: those from where the replicas are have
/// room of their own (review of 2026-12-13, L3). The flood comes from
/// 127.0.0.2, which Linux answers for as it does for 127.0.0.1.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_from_elsewhere_does_not_keep_a_replica_out() {
    let upstream = Upstream::start("app").await;
    let shared = tempfile::tempdir().unwrap();
    let (port_a, port_b) = (free_port(), free_port());
    let (peers_a, peers_b) = (free_port(), free_port());
    let (admin_a, admin_b) = (free_port(), free_port());
    let storage = format!(" storage \"{}\"\n", shared.path().display());
    let mut a = Proxy::start(
        &config(
            port_a,
            admin_a,
            upstream.port,
            &format!("{storage} replicas {peers_a} 127.0.0.1:{peers_b}\n"),
        ),
        port_a,
    );
    let _b = Proxy::start(
        &config(
            port_b,
            admin_b,
            upstream.port,
            &format!("{storage} replicas {peers_b} 127.0.0.1:{peers_a}\n"),
        ),
        port_b,
    );
    let both_reach = || async {
        reaches(admin_a).await == "porten_replicas_reached 1"
            && reaches(admin_b).await == "porten_replicas_reached 1"
    };
    in_time("the two to reach each other", 30, both_reach).await;

    // Bare connections to both ports for replicas, as fast as they go,
    // from another address, held until the replica lets them go: 512 at
    // most, well within what a test may have open. Both, since the two call
    // each other: the one that is not flooded would hear the other.
    let flooding = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut floods = Vec::new();
    for peers in [peers_a, peers_b, peers_a, peers_b] {
        let flooding = flooding.clone();
        floods.push(tokio::spawn(async move {
            let mut held = std::collections::VecDeque::new();
            while flooding.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok(socket) = tokio::net::TcpSocket::new_v4() else {
                    tokio::task::yield_now().await;
                    continue;
                };
                if socket.bind("127.0.0.2:0".parse().unwrap()).is_err() {
                    tokio::task::yield_now().await;
                    continue;
                }
                if let Ok(conn) = socket.connect(([127, 0, 0, 1], peers).into()).await {
                    held.push_back(conn);
                    if held.len() > 128 {
                        held.pop_front();
                    }
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    a.restart(port_a);
    in_time("the first to reach the second again", 30, || async {
        reaches(admin_a).await == "porten_replicas_reached 1"
    })
    .await;
    flooding.store(false, std::sync::atomic::Ordering::Relaxed);
    for flood in floods {
        flood.await.unwrap();
    }
}
