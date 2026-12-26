//! Password checks under load: how many run, for whom, and what they tell.

mod common;

use std::time::{Duration, Instant};

use common::*;

/// `s3cret` at bcrypt cost 12: a check takes a core for most of a second in
/// a test build, long enough for requests to meet while one runs.
const SLOW: &str = "$2y$12$K0ULlCIYIcCRKJJTGm.xHukwk2Bl9FsKYB9MW/xZzRaU0DHB9gukS";
/// `quick` at bcrypt cost 4, checked at once.
const QUICK: &str = "$2y$04$gpQdXNW2Zxi67ZWSwvGw1uVN6YMBC9INNyKEbCqbBeuL0A66CRggy";

fn config(port: u16, upstream: u16, more: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
         http://a.test {{\n basic_auth ada {SLOW}\n basic_auth bob {QUICK}\n{more} reverse_proxy :{upstream}\n}}\n"
    )
}

async fn login(port: u16, name: &str, password: &str) -> Reply {
    let request = client()
        .get(format!("http://127.0.0.1:{port}/"))
        .basic_auth(name, Some(password));
    send(request, "a.test").await
}

/// Statuses of logins sent at once, in order.
async fn at_once(port: u16, logins: &[(&'static str, String)]) -> Vec<u16> {
    let sent = logins.iter().map(|&(name, ref password)| {
        let password = password.clone();
        tokio::spawn(async move { login(port, name, &password).await.status })
    });
    let mut statuses = Vec::new();
    for reply in sent.collect::<Vec<_>>() {
        statuses.push(reply.await.unwrap());
    }
    statuses.sort();
    statuses
}

#[tokio::test]
async fn the_same_login_sent_at_once_is_checked_once() {
    let upstream = Upstream::start("a").await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, upstream.port, ""), port);

    // As a browser sends a page's parts: each would be a check of its own,
    // and all but two of them refused as too many for one client.
    let same = vec![("ada", "wrong".to_string()); 10];
    assert_eq!(at_once(port, &same).await, [401; 10]);
    let right = vec![("ada", "s3cret".to_string()); 10];
    assert_eq!(at_once(port, &right).await, [200; 10]);
}

#[tokio::test]
async fn a_client_has_two_checks_at_once() {
    let upstream = Upstream::start("a").await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, upstream.port, ""), port);

    let guesses: Vec<_> = (0..3).map(|n| ("ada", format!("guess{n}"))).collect();
    assert_eq!(at_once(port, &guesses).await, [401, 401, 429]);
    // Once they are done, the client has its two again.
    assert_eq!(at_once(port, &guesses[..2]).await, [401, 401]);

    // A check that could not run is not a wrong password, which would have
    // a browser ask for it again.
    let first = tokio::spawn(async move { login(port, "ada", "one").await });
    let second = tokio::spawn(async move { login(port, "ada", "two").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let refused = login(port, "ada", "three").await;
    assert_eq!(refused.status, 429);
    assert_eq!(refused.header("retry-after"), "1");
    assert_eq!(refused.header("www-authenticate"), "");
    assert_eq!(first.await.unwrap().status, 401);
    assert_eq!(second.await.unwrap().status, 401);
}

#[tokio::test]
async fn a_name_nobody_has_takes_as_long_to_refuse() {
    let upstream = Upstream::start("a").await;
    let port = free_port();
    // One user only, so that the hash a stranger is checked against is
    // the slow one.
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
         http://a.test {{\n basic_auth ada {SLOW}\n reverse_proxy :{}\n}}\n",
        upstream.port
    );
    let _proxy = Proxy::start(&config, port);

    let took = |name: &'static str| async move {
        let start = Instant::now();
        assert_eq!(login(port, name, "guess").await.status, 401);
        start.elapsed()
    };
    let known = took("ada").await;
    let unknown = took("eve").await;
    assert!(known > Duration::from_millis(100), "{known:?}");
    assert!(unknown > known / 2, "ada {known:?}, eve {unknown:?}");
}

/// Waits until the client is banned. What a request earns is counted once
/// its answer has gone out, so the next request may be judged before the
/// count: asking for a password is no failure, and is asked until refused.
///
/// Failures are counted in the clock's ten minutes, and those of the ten
/// minutes before weigh a little less: a test that waits for a ban makes
/// sure first (`room_in_the_window`) that its failures fall into one.
async fn banned(port: u16) {
    eventually("the ban", || async {
        get(port, "a.test", "/").await.status == 403
    })
    .await;
}

#[tokio::test]
async fn a_right_password_checked_while_the_client_is_banned_is_refused() {
    let upstream = Upstream::start("a").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &config(port, upstream.port, " ban for 10m after 3 failures\n"),
        port,
    );

    room_in_the_window(Duration::from_secs(600), Duration::from_secs(15)).await;

    // Ada's check takes most of a second. Logins that are none are
    // refused long before, with no check and so on a machine with one core
    // to check passwords on too, and have the client banned.
    let right = tokio::spawn(async move { login(port, "ada", "s3cret").await.status });
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..3 {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("Authorization", "Bearer something");
        assert_eq!(send(request, "a.test").await.status, 401);
    }
    banned(port).await;
    assert_eq!(right.await.unwrap(), 403);
}

/// A request that offers no password has not failed at anything: it is
/// asked for one, as a browser is on its first request and every program
/// that looks whether a login is needed. What counts towards a ban is a
/// password that was wrong.
#[tokio::test]
async fn asking_for_a_password_is_no_failure() {
    let upstream = Upstream::start("a").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &config(port, upstream.port, " ban for 10m after 3 failures\n"),
        port,
    );
    room_in_the_window(Duration::from_secs(600), Duration::from_secs(15)).await;
    for _ in 0..6 {
        let asked = get(port, "a.test", "/").await;
        assert_eq!(asked.status, 401);
    }
    // A wrong one counts, as does a name nobody has, and whatever else is
    // sent for a login.
    assert_eq!(login(port, "bob", "wrong").await.status, 401);
    assert_eq!(login(port, "eve", "wrong").await.status, 401);
    let request = client()
        .get(format!("http://127.0.0.1:{port}/"))
        .header("Authorization", "Bearer something");
    assert_eq!(send(request, "a.test").await.status, 401);
    banned(port).await;
    assert_eq!(login(port, "bob", "quick").await.status, 403);
}

/// What was found in a request counts whether or not the request was also
/// asked for a password: an attack on a page behind a login is one.
#[tokio::test]
async fn what_is_found_in_a_request_that_was_asked_still_counts() {
    let upstream = Upstream::start("a").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &config(
            port,
            upstream.port,
            " protect\n ban for 10m after 2 failures\n",
        ),
        port,
    );
    room_in_the_window(Duration::from_secs(600), Duration::from_secs(15)).await;
    for _ in 0..2 {
        let asked = get(port, "a.test", "/?id=1%20union%20select%201,2,3").await;
        assert_eq!(asked.status, 401);
    }
    banned(port).await;
}
