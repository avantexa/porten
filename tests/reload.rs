mod common;

use std::time::{Duration, Instant};

use common::*;

fn config(http: u16, upstream: u16) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 1\n}}\nhttp://a.test {{\n reverse_proxy :{upstream}\n}}\n"
    )
}

async fn serves(port: u16, name: &str) -> bool {
    get(port, "a.test", "/").await.upstream() == name
}

#[tokio::test]
async fn sighup_applies_valid_configs_and_rejects_bad_ones() {
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let port = free_port();
    let proxy = Proxy::start(&config(port, one.port), port);
    assert!(serves(port, "one").await);

    std::fs::write(&proxy.config, config(port, two.port)).unwrap();
    proxy.signal("HUP");
    eventually("the new upstream", || serves(port, "two")).await;

    // A config with a syntax error is refused; the previous one keeps running.
    std::fs::write(&proxy.config, "http://a.test {\n revers_proxy :1\n}\n").unwrap();
    proxy.signal("HUP");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(serves(port, "two").await);

    // So is one that would need different listening ports.
    std::fs::write(&proxy.config, config(free_port(), one.port)).unwrap();
    proxy.signal("HUP");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(serves(port, "two").await);
}

/// A SIGHUP as soon as the proxy answers, before what reloads has begun
/// beside the ports, as `systemctl reload` right after a start: it neither
/// ends the proxy, as a SIGHUP not taken does, nor goes unheard.
#[tokio::test]
async fn sighup_as_soon_as_the_proxy_answers() {
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    for _ in 0..8 {
        let port = free_port();
        let mut proxy = Proxy::start(&config(port, one.port), port);
        std::fs::write(&proxy.config, config(port, two.port)).unwrap();
        proxy.signal("HUP");
        assert!(
            !proxy.wait_exit(Duration::from_millis(300)),
            "{}",
            proxy.log()
        );
        eventually("the new upstream", || serves(port, "two")).await;
    }
}

#[tokio::test]
async fn reload_command_reports_the_outcome() {
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let port = free_port();
    let mut proxy = Proxy::start(&config(port, one.port), port);
    // The command reaches the proxy through a socket, which the proxy makes
    // a moment after its port is open.
    let socket = proxy.socket();
    eventually("the socket of the reload command", || async {
        socket.exists()
    })
    .await;

    // It is for the proxy's own user, whatever the umask it was started
    // under lets through.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // A client that connects and says nothing holds nobody up: neither the
    // command, nor a signal, nor a change of the file.
    let _silent = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    let endless = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    let _ = std::io::Write::write_all(&mut &endless, &[b'x'; 4096]);

    std::fs::write(&proxy.config, config(port, two.port)).unwrap();
    let asked = Instant::now();
    assert_eq!(
        proxy.cli(&["reload"]),
        (true, "Proxyfile: reloaded\n".into())
    );
    assert!(
        asked.elapsed() < Duration::from_secs(8),
        "{:?}",
        asked.elapsed()
    );
    // The command returns only after the new config is live.
    assert!(serves(port, "two").await);

    std::fs::write(&proxy.config, "http://a.test {\n revers_proxy :1\n}\n").unwrap();
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(!ok);
    assert!(
        output.starts_with("Proxyfile:2:2: unknown directive \"revers_proxy\""),
        "{output}"
    );

    std::fs::write(&proxy.config, config(free_port(), one.port)).unwrap();
    assert_eq!(
        proxy.cli(&["reload"]),
        (
            false,
            "the listening addresses changed; restart to apply this config\n".into()
        )
    );
    assert!(serves(port, "two").await);

    // After a clean shutdown there is nobody to talk to.
    std::fs::write(&proxy.config, config(port, two.port)).unwrap();
    proxy.signal("TERM");
    assert!(proxy.wait_exit(Duration::from_secs(15)));
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(!ok);
    assert!(
        output.starts_with("cannot reach a running proxy at "),
        "{output}"
    );
}

#[tokio::test]
async fn watch_follows_a_symlink_swap_and_certificate_rotation() {
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let (http, https) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let write_cert = |name: &str| {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        std::fs::write(dir.path().join("cert.pem"), cert.cert.pem()).unwrap();
        std::fs::write(dir.path().join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
    };
    write_cert("first.test");

    // A Kubernetes ConfigMap volume: the visible file is reached through a
    // symlink to a versioned directory, and an update swaps the symlink.
    let version = |name: &str, upstream: u16| {
        let v = dir.path().join(name);
        std::fs::create_dir(&v).unwrap();
        let text = format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n\
             http://a.test {{\n reverse_proxy :{upstream}\n}}\n\
             secure.test {{\n tls cert.pem key.pem\n reverse_proxy :{upstream}\n}}\n"
        );
        std::fs::write(v.join("Proxyfile"), &text).unwrap();
        text
    };
    let first = version("v1", one.port);
    version("v2", two.port);
    std::os::unix::fs::symlink("v1", dir.path().join("current")).unwrap();
    let path = dir.path().to_path_buf();

    let _proxy = Proxy::start_in(
        dir,
        &first,
        http,
        &["--watch", "--config", "current/Proxyfile"],
    );
    assert!(serves(http, "one").await);

    std::os::unix::fs::symlink("v2", path.join("next")).unwrap();
    std::fs::rename(path.join("next"), path.join("current")).unwrap();
    eventually("the swapped config", || serves(http, "two")).await;

    // A certificate file replaced on disk is served without any signal.
    let names = |port: u16| {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "openssl s_client -connect 127.0.0.1:{port} -servername secure.test </dev/null 2>/dev/null \
                 | openssl x509 -noout -ext subjectAltName"
            ))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    assert!(names(https).contains("DNS:first.test"));
    let rotated = rcgen::generate_simple_self_signed(vec!["second.test".to_string()]).unwrap();
    std::fs::write(path.join("cert.pem"), rotated.cert.pem()).unwrap();
    std::fs::write(path.join("key.pem"), rotated.signing_key.serialize_pem()).unwrap();
    eventually("the rotated certificate", || async {
        names(https).contains("DNS:second.test")
    })
    .await;
}

#[tokio::test]
async fn probes_and_graceful_shutdown() {
    let slow = Upstream::start_slow("slow", Duration::from_millis(1500)).await;
    let (port, admin) = (free_port(), free_port());
    let mut proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n grace_period 10\n}}\nhttp://a.test {{\n reverse_proxy :{}\n}}\n",
            slow.port
        ),
        admin,
    );
    wait_for_port(port);

    assert_eq!(get(admin, "x", "/healthz").await.status, 200);
    let ready = get(admin, "x", "/readyz").await;
    assert_eq!((ready.status, ready.body.as_str()), (200, "ready\n"));
    assert_eq!(get(admin, "x", "/other").await.status, 404);

    // SIGTERM arrives while a request is in flight.
    let in_flight = tokio::spawn(async move { get(port, "a.test", "/").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stopping = Instant::now();
    proxy.signal("TERM");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // While draining: not ready, still alive, and the request completes.
    let draining = get(admin, "x", "/readyz").await;
    assert_eq!(
        (draining.status, draining.body.as_str()),
        (503, "shutting down\n")
    );
    assert_eq!(get(admin, "x", "/healthz").await.status, 200);
    let reply = in_flight.await.unwrap();
    assert_eq!((reply.status, reply.upstream()), (200, "slow"));

    // Then the process exits on its own: once that request is answered,
    // with nothing else to finish, and not at the end of the grace period.
    assert!(
        proxy.wait_exit(Duration::from_secs(15)),
        "proxy did not exit"
    );
    let took = stopping.elapsed();
    assert!(took < Duration::from_secs(8), "{took:?}");
}

#[tokio::test]
async fn watch_follows_imported_files() {
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sites")).unwrap();
    let site =
        |host: &str, upstream: u16| format!("http://{host} {{\n reverse_proxy :{upstream}\n}}\n");
    std::fs::write(dir.path().join("sites/a.proxy"), site("a.test", one.port)).unwrap();
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\nimport sites/*.proxy\n"
        ),
        port,
        &["--watch"],
    );
    assert!(serves(port, "one").await);
    assert_eq!(get(port, "b.test", "/").await.status, 404);

    // A change to an imported file is picked up...
    let sites = proxy.dir.path().join("sites");
    std::fs::write(sites.join("a.proxy"), site("a.test", two.port)).unwrap();
    eventually("the changed import", || serves(port, "two")).await;
    // ...and so is a new file that the pattern matches.
    std::fs::write(sites.join("b.proxy"), site("b.test", one.port)).unwrap();
    eventually("the new site", || async {
        get(port, "b.test", "/").await.upstream() == "one"
    })
    .await;
}

#[tokio::test]
async fn a_change_is_seen_while_the_proxy_is_asked_all_the_time() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // A probe of readiness that asks over the control socket, every two
    // seconds in a Kubernetes DaemonSet, comes as often as the file is
    // looked at, and more often than a cluster's Services are: the wait for
    // a change is not to begin again with each.
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let port = free_port();
    let proxy = Proxy::start_in(
        tempfile::tempdir().unwrap(),
        &config(port, one.port),
        port,
        &["--watch"],
    );
    assert!(serves(port, "one").await);
    let socket = proxy.socket();
    eventually("the control socket", || async { socket.exists() }).await;
    let asking = tokio::spawn(async move {
        loop {
            if let Ok(mut stream) = tokio::net::UnixStream::connect(&socket).await {
                let _ = stream.write_all(b"ready\n").await;
                let mut answer = Vec::new();
                let read = stream.read_to_end(&mut answer);
                let _ = tokio::time::timeout(Duration::from_secs(2), read).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
    std::fs::write(&proxy.config, config(port, two.port)).unwrap();
    eventually("the changed file, while the proxy is asked", || {
        serves(port, "two")
    })
    .await;
    asking.abort();
}

#[tokio::test]
async fn one_that_asks_and_never_reads_holds_up_nothing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The answer to `config` is the whole config: a long one does not fit
    // in what the socket holds, and a client that asks and does not read
    // would have the proxy wait to write the rest, where reloads and every
    // other command wait too.
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let port = free_port();
    let long = |upstream| {
        let comment = format!("# {}\n", "x".repeat(1000)).repeat(8 * 1024);
        // After the global block, which the suite adds to when it runs
        // with every proxy handing its WebSockets over.
        format!("{}{comment}", config(port, upstream))
    };
    let proxy = Proxy::start_in(
        tempfile::tempdir().unwrap(),
        &long(one.port),
        port,
        &["--watch"],
    );
    assert!(serves(port, "one").await);
    let socket = proxy.socket();
    eventually("the control socket", || async { socket.exists() }).await;
    let mut silent = tokio::net::UnixStream::connect(&socket).await.unwrap();
    silent.write_all(b"config\n").await.unwrap();
    // A change is seen, and another command answered, all the same.
    std::fs::write(&proxy.config, long(two.port)).unwrap();
    eventually("the changed file, while one does not read", || {
        serves(port, "two")
    })
    .await;
    let mut asks = tokio::net::UnixStream::connect(&socket).await.unwrap();
    asks.write_all(b"ready\n").await.unwrap();
    let mut answer = String::new();
    let read = asks.read_to_string(&mut answer);
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .unwrap()
        .unwrap();
    assert!(answer.starts_with("ok"), "{answer}");
    drop(silent);
}

/// Connections to the control socket that say nothing keep no command
/// waiting: what each asks is read apart from where commands are done.
/// Before, each was waited on for two seconds in turn, and five of them
/// kept a probe of readiness waiting ten, of the three it has: whoever
/// could reach the socket, key or not, made a node not ready (the second
/// look at the review of 2026-12-13). More of them than are read at once
/// change nothing.
#[tokio::test]
async fn connections_that_say_nothing_keep_no_command_waiting() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let one = Upstream::start("one").await;
    let port = free_port();
    let proxy = Proxy::start_in(
        tempfile::tempdir().unwrap(),
        &config(port, one.port),
        port,
        &[],
    );
    assert!(serves(port, "one").await);
    let socket = proxy.socket();
    eventually("the control socket", || async { socket.exists() }).await;
    let ready = || async {
        let began = std::time::Instant::now();
        let mut asks = tokio::net::UnixStream::connect(&socket).await.unwrap();
        asks.write_all(b"ready\n").await.unwrap();
        let mut answer = String::new();
        let read = asks.read_to_string(&mut answer);
        tokio::time::timeout(Duration::from_secs(30), read)
            .await
            .unwrap()
            .unwrap();
        (answer, began.elapsed())
    };
    let mut silent = Vec::new();
    for _ in 0..5 {
        silent.push(tokio::net::UnixStream::connect(&socket).await.unwrap());
    }
    let (answer, took) = ready().await;
    assert!(answer.starts_with("ok"), "{answer}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    for _ in 0..60 {
        silent.push(tokio::net::UnixStream::connect(&socket).await.unwrap());
    }
    let (answer, took) = ready().await;
    assert!(answer.starts_with("ok"), "{answer}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    // And a reload is done meanwhile.
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    drop(silent);
}

/// Many that wait at the control socket, each with its command there, are
/// all answered: as after the proxy was busy with a reload or a hand-over,
/// or was stopped for a while. Only so many are read at once, and the one
/// that has waited longest is let go for one more: but each has looked for
/// its command before another is let in, so none is let go that had one
/// (the review of this change, 2026-12-14: of 40, the first 8 were).
#[tokio::test]
async fn commands_that_wait_together_are_all_answered() {
    use std::io::{Read, Write};
    let one = Upstream::start("one").await;
    let port = free_port();
    let proxy = Proxy::start_in(
        tempfile::tempdir().unwrap(),
        &config(port, one.port),
        port,
        &[],
    );
    assert!(serves(port, "one").await);
    let socket = proxy.socket();
    eventually("the control socket", || async { socket.exists() }).await;
    proxy.signal("STOP");
    let mut waiting = Vec::new();
    for _ in 0..40 {
        let mut asks = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        asks.write_all(b"ready\n").unwrap();
        waiting.push(asks);
    }
    proxy.signal("CONT");
    let answered = tokio::task::spawn_blocking(move || {
        // Half a minute for all of them.
        let until = std::time::Instant::now() + Duration::from_secs(30);
        let answered = |asks: &mut std::os::unix::net::UnixStream| {
            let left = until.saturating_duration_since(std::time::Instant::now());
            // Refused on a Mac where the proxy has answered and closed
            // already: then what it said is there to read at once.
            let _ = asks.set_read_timeout(Some(left.max(Duration::from_millis(1))));
            let mut answer = String::new();
            let _ = asks.read_to_string(&mut answer);
            answer.starts_with("ok")
        };
        waiting
            .iter_mut()
            .filter_map(|asks| answered(asks).then_some(()))
            .count()
    })
    .await
    .unwrap();
    assert_eq!(answered, 40);
}

/// The CPU time a process has used so far, in seconds: on Linux in the
/// kernel's ticks, as `ps` there counts whole seconds only.
#[cfg(target_os = "linux")]
fn cpu_seconds(pid: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // After the name in parentheses: the state is the third field, the user
    // and system time the fourteenth and fifteenth.
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    let ticks: f64 = fields[11].parse::<f64>().unwrap() + fields[12].parse::<f64>().unwrap();
    let out = std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .unwrap();
    ticks
        / String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<f64>()
            .unwrap()
}

/// As `ps` gives it here, in hundredths: `[[dd-]hh:]mm:ss.ss`.
#[cfg(not(target_os = "linux"))]
fn cpu_seconds(pid: u32) -> f64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "time=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let text = text.trim();
    let (days, rest) = match text.split_once('-') {
        Some((days, rest)) => (days.parse::<f64>().unwrap(), rest),
        None => (0.0, text),
    };
    let rest = rest
        .split(':')
        .fold(0.0, |sum, part| sum * 60.0 + part.parse::<f64>().unwrap());
    days * 86_400.0 + rest
}

/// A process that is stopped when this is dropped, as when a test fails.
struct Stopped(std::process::Child);

impl Drop for Stopped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn a_proxy_without_a_control_socket_waits_without_using_a_core() {
    // A second proxy started where one runs already finds the control
    // socket taken, and runs without one, waiting for what else may come.
    let one = Upstream::start("one").await;
    let first_port = free_port();
    let first = Proxy::start(&config(first_port, one.port), first_port);
    let socket = first.socket();
    eventually("the first proxy's control socket", || async {
        socket.exists()
    })
    .await;
    let dir = first.dir.path();
    let port = free_port();
    let second_config = config(port, one.port);
    std::fs::write(
        dir.join("Proxyfile.second"),
        as_run(&second_config).as_ref(),
    )
    .unwrap();
    let log = std::fs::File::create(dir.join("second.log")).unwrap();
    let second = Stopped(
        std::process::Command::new(env!("CARGO_BIN_EXE_porten"))
            .args(["run", "--config", "Proxyfile.second"])
            .current_dir(dir)
            .env("XDG_DATA_HOME", dir.join("data"))
            .env_remove("POD_NAME")
            .stderr(log.try_clone().unwrap())
            .stdout(log)
            .spawn()
            .unwrap(),
    );
    wait_for_port(port);
    assert!(serves(port, "one").await);
    let said = std::fs::read_to_string(dir.join("second.log")).unwrap();
    assert!(
        said.contains("in use by another running instance"),
        "{said}"
    );
    let before = cpu_seconds(second.0.id());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let used = cpu_seconds(second.0.id()) - before;
    drop(second);
    assert!(used < 1.0, "{used} s of CPU in 3 s");
    let said = std::fs::read_to_string(dir.join("second.log")).unwrap();
    assert!(!said.contains("panicked"), "{said}");
}

#[tokio::test]
async fn logs_to_a_file_and_starts_new_ones() {
    let one = Upstream::start("one").await;
    let port = free_port();
    let with_log = |log: &str| config(port, one.port).replacen("{\n", &format!("{{\n {log}\n"), 1);
    let mut proxy = Proxy::start(&with_log("log_file logs/a.log 1KB 2"), port);
    let dir = proxy.config.parent().unwrap().to_path_buf();
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
    // Each request asks for a path of its own, and its line is waited for
    // wherever the log is: lines are written a moment after the request,
    // and in order, so with the last of them all are there.
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let logs = [
        "logs/a.log",
        "logs/a.log.1",
        "logs/a.log.2",
        "logs/b.log",
        "stdout.log",
    ];
    let requests = |n: usize| {
        let (asked, read) = (&asked, &read);
        async move {
            let mut last = 0;
            for _ in 0..n {
                last = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                let reply = get(port, "a.test", &format!("/r{last}")).await;
                assert_eq!(reply.upstream(), "one");
            }
            let line = format!(" path=/r{last} ");
            eventually("the line of the last request", || async {
                logs.iter().any(|log| read(log).contains(&line))
            })
            .await;
            line
        }
    };

    // Each round is more than 1 KB of lines, so each starts a new file.
    for _ in 0..4 {
        requests(12).await;
    }
    let (current, older, oldest) = (
        read("logs/a.log"),
        read("logs/a.log.1"),
        read("logs/a.log.2"),
    );
    for file in [&current, &older, &oldest] {
        assert!(file.contains(" request "), "{file}");
        assert!(
            file.ends_with("\n") && file.lines().all(|l| l.starts_with("20")),
            "{file}"
        );
    }
    assert!(!dir.join("logs/a.log.3").exists());
    assert!(!proxy.log().contains(" request "), "{}", proxy.log());

    // A reload moves the log.
    std::fs::write(&proxy.config, with_log("log_file logs/b.log")).unwrap();
    assert_eq!(
        proxy.cli(&["reload"]),
        (true, "Proxyfile: reloaded\n".into())
    );
    requests(1).await;
    eventually("the line in the new file", || async {
        read("logs/b.log").contains(" request ")
    })
    .await;

    // A log that cannot be written is refused, and the old one stays.
    std::fs::write(&proxy.config, with_log("log_file Proxyfile/c.log")).unwrap();
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(
        !ok && output.starts_with("cannot open log file Proxyfile/c.log: "),
        "{output}"
    );
    let line = requests(1).await;
    assert!(read("logs/b.log").contains(&line), "{}", read("logs/b.log"));

    // Without the option the log is on standard output again.
    std::fs::write(&proxy.config, config(port, one.port)).unwrap();
    assert_eq!(
        proxy.cli(&["reload"]),
        (true, "Proxyfile: reloaded\n".into())
    );
    requests(1).await;
    eventually("the line on standard output", || async {
        proxy.log().contains(" request ")
    })
    .await;
    proxy.signal("TERM");
    assert!(proxy.wait_exit(Duration::from_secs(15)));
}

/// Each worker listens for signals by itself, from the moment it runs. One
/// that comes while they start reaches those that listen already, and the
/// process waits for all of them.
#[tokio::test]
async fn a_signal_that_comes_while_the_workers_start_stops_all_of_them() {
    let upstream = Upstream::start("one").await;
    for _ in 0..6 {
        let port = free_port();
        // The first worker has its port open; the others may still be on
        // their way.
        let mut proxy = Proxy::start(&config(port, upstream.port), port);
        proxy.signal("TERM");
        let left = proxy.wait_exit(Duration::from_secs(20));
        assert!(left, "proxy did not exit:\n{}", proxy.log());
    }
}

/// The socket that the commands go through is there before any port is:
/// a command run as soon as the proxy is seen to listen is answered.
#[tokio::test]
async fn the_commands_are_answered_as_soon_as_a_port_is_open() {
    let upstream = Upstream::start("one").await;
    for _ in 0..6 {
        let port = free_port();
        let proxy = Proxy::start(&config(port, upstream.port), port);
        let (answered, said) = proxy.cli(&["show-config"]);
        assert!(answered, "{said}");
    }
}

/// SIGQUIT stops the proxy as SIGTERM does: it finishes and leaves, here
/// with nothing to finish and a grace period of a second. Pingora answered
/// SIGQUIT by handing its listening sockets to whoever listened at a path,
/// which on Linux took it ten seconds or more when it had sockets to hand:
/// five of looking for someone and five of waiting for them to be ready
/// (elsewhere it could not hand them over, and only waited the second
/// five). That is gone from the crates.
#[tokio::test]
async fn a_quit_signal_stops_the_proxy_without_looking_for_a_successor() {
    let upstream = Upstream::start("one").await;
    let port = free_port();
    let mut proxy = Proxy::start(&config(port, upstream.port), port);
    assert!(serves(port, "one").await);
    let began = Instant::now();
    proxy.signal("QUIT");
    let left = proxy.wait_exit(Duration::from_secs(20));
    let took = began.elapsed();
    assert!(left, "proxy did not exit:\n{}", proxy.log());
    assert!(
        took < Duration::from_secs(8),
        "the proxy took {took:?} to leave:\n{}",
        proxy.log()
    );
}
