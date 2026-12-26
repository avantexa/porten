//! A log that is not taken: standard output into a pipe that nobody reads
//! for a while, a log file that is one, and a disk that is full. Nobody
//! who serves waits for the log, so every request is answered all the
//! same; lines are dropped and counted, and the log says so afterwards.

mod common;

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Whoever reads a proxy's log, and may stop doing so.
#[derive(Clone, Default)]
struct Reader {
    /// The lines that are not about requests.
    said: Arc<Mutex<Vec<String>>>,
    /// How many lines about requests have come.
    requests: Arc<AtomicU64>,
    /// Nothing is read until then.
    stopped_until: Arc<Mutex<Option<Instant>>>,
}

impl Reader {
    /// Reads `log` to its end in a thread of its own.
    fn of(log: impl Read + Send + 'static) -> Reader {
        let reader = Reader::default();
        let this = reader.clone();
        std::thread::spawn(move || this.read(log));
        reader
    }

    fn read(&self, mut log: impl Read) {
        let mut rest = Vec::new();
        let mut some = vec![0u8; 64 * 1024];
        loop {
            let until = *self.stopped_until.lock().unwrap();
            if let Some(until) = until.filter(|until| *until > Instant::now()) {
                std::thread::sleep(until - Instant::now());
                continue;
            }
            match log.read(&mut some) {
                Ok(n) if n > 0 => rest.extend_from_slice(&some[..n]),
                _ => return,
            }
            while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
                let line = String::from_utf8_lossy(&rest[..end]).into_owned();
                rest.drain(..=end);
                match line.contains(" request client=") {
                    true => drop(self.requests.fetch_add(1, Relaxed)),
                    false => self.said.lock().unwrap().push(line),
                }
            }
        }
    }

    fn stop_for(&self, long: Duration) {
        *self.stopped_until.lock().unwrap() = Some(Instant::now() + long);
    }

    /// The first line that is not about a request and has `part` in it.
    fn line_with(&self, part: &str) -> Option<String> {
        let said = self.said.lock().unwrap();
        said.iter().find(|line| line.contains(part)).cloned()
    }
}

/// A proxy whose standard output is a pipe that the test reads, or does not.
struct Piped {
    child: Child,
    read: Reader,
    http: u16,
    admin: u16,
    _dir: tempfile::TempDir,
}

impl Piped {
    /// `log` goes into the global options: nothing, or a `log_file`.
    async fn start(upstream: u16, log: &str) -> Piped {
        let (http, admin) = (free_port(), free_port());
        let dir = tempfile::tempdir().unwrap();
        let config = format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n admin 127.0.0.1:{admin}\n grace_period 1\n{log}}}\n\
             http://x.test {{\n reverse_proxy :{upstream}\n}}\n"
        );
        std::fs::write(dir.path().join("Proxyfile"), as_run(&config).as_ref()).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_porten"))
            .arg("run")
            .current_dir(dir.path())
            .env("XDG_DATA_HOME", dir.path().join("data"))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let read = Reader::of(child.stdout.take().unwrap());
        wait_for_port(http);
        Piped {
            child,
            read,
            http,
            admin,
            _dir: dir,
        }
    }

    async fn metric(&self, name: &str) -> u64 {
        metric(self.admin, name).await
    }

    /// Tells the proxy to stop, and says whether it has ended by itself
    /// within `wait`.
    fn stops_within(&mut self, wait: Duration) -> bool {
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status();
        let began = Instant::now();
        while began.elapsed() < wait {
            if self.child.try_wait().unwrap().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for Piped {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn metric(admin: u16, name: &str) -> u64 {
    let url = format!("http://127.0.0.1:{admin}/metrics");
    let all = client().get(url).send().await.unwrap().text().await;
    let all = all.unwrap();
    let line = all.lines().find(|line| line.starts_with(name));
    let value = line.and_then(|line| line.rsplit(' ').next()?.parse().ok());
    value.unwrap_or_else(|| panic!("no {name} in\n{all}"))
}

/// What clients saw of a proxy over a time.
#[derive(Default)]
struct Seen {
    answered: AtomicU64,
    /// What went wrong, if anything did.
    failed: Mutex<Vec<String>>,
    /// The longest that an answer took, in milliseconds.
    slowest: AtomicU64,
}

/// Asks the proxy for `long`, from eight connections that are kept and
/// from new ones, and says what came of it. Every request has a path of
/// over a thousand bytes, so that its line in the log is as long.
async fn ask_for(http: u16, long: Duration) -> Arc<Seen> {
    ask_with(http, long, 240).await
}

/// The same with a path of `parts` times five bytes.
async fn ask_with(http: u16, long: Duration, parts: usize) -> Arc<Seen> {
    let seen = Arc::new(Seen::default());
    let path = format!("/{}", "long/".repeat(parts));
    let until = Instant::now() + long;
    let mut users = Vec::new();
    for user in 0..10 {
        let (seen, path) = (seen.clone(), path.clone());
        // Two of the ten come anew for every request.
        let anew = user >= 8;
        users.push(tokio::spawn(async move {
            let mut kept: Option<TcpStream> = None;
            while Instant::now() < until {
                let began = Instant::now();
                let asked = async {
                    let mut conn = match kept.take() {
                        Some(conn) => conn,
                        None => TcpStream::connect(("127.0.0.1", http)).await?,
                    };
                    let close = if anew { "Connection: close\r\n" } else { "" };
                    let request = format!("GET {path} HTTP/1.1\r\nHost: x.test\r\n{close}\r\n");
                    conn.write_all(request.as_bytes()).await?;
                    // The upstream of these tests answers with a few bytes.
                    let mut answer = Vec::new();
                    let mut some = [0u8; 2048];
                    loop {
                        let n = conn.read(&mut some).await?;
                        if n == 0 {
                            return Err(std::io::ErrorKind::UnexpectedEof.into());
                        }
                        answer.extend_from_slice(&some[..n]);
                        let Some(head) = answer.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let text = String::from_utf8_lossy(&answer[..head]).to_ascii_lowercase();
                        let length = text.split("content-length: ").nth(1);
                        let length: usize = length
                            .and_then(|rest| rest.lines().next()?.trim().parse().ok())
                            .unwrap_or(0);
                        if answer.len() >= head + 4 + length {
                            let ok = answer.starts_with(b"HTTP/1.1 200 ");
                            return Ok::<_, std::io::Error>((conn, ok));
                        }
                    }
                };
                match tokio::time::timeout(Duration::from_secs(3), asked).await {
                    Ok(Ok((conn, true))) => {
                        seen.answered.fetch_add(1, Relaxed);
                        let took = began.elapsed().as_millis() as u64;
                        seen.slowest.fetch_max(took, Relaxed);
                        kept = (!anew).then_some(conn);
                    }
                    Ok(Ok((_, false))) => seen.failed.lock().unwrap().push("not a 200".to_string()),
                    Ok(Err(e)) => seen.failed.lock().unwrap().push(e.to_string()),
                    Err(_) => {
                        let what =
                            format!("no answer in 3 s, asked after {:?}", long - (until - began));
                        seen.failed.lock().unwrap().push(what);
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }));
    }
    for user in users {
        user.await.unwrap();
    }
    seen
}

/// The proxy's log goes into a pipe, and whoever reads it stops for twelve
/// seconds. Every request of that time is answered, on connections that
/// were open and on new ones, and none waits: the lines pile up to 4 MiB,
/// the ones after that are dropped and counted, and when the log is taken
/// again it says how many, once.
///
/// The lines are 16 KB long, so that a few hundred requests fill what is
/// kept: with lines of a kilobyte it took over three thousand in the ten
/// seconds, which a machine busy with other work did not always answer
/// (seen in CI, 2026-11-29).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_that_is_not_taken_for_twelve_seconds_leaves_nothing_unanswered() {
    let upstream = Upstream::start("one").await;
    let mut proxy = Piped::start(upstream.port, "").await;
    let asking = tokio::spawn(ask_with(proxy.http, Duration::from_secs(16), 3200));
    tokio::time::sleep(Duration::from_secs(1)).await;
    proxy.read.stop_for(Duration::from_secs(12));
    // What it was reading when it was told, it still counts.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = proxy.read.requests.load(Relaxed);
    // While nothing is read: the proxy says how many lines it has dropped
    // so far, to whoever asks, and it is not none.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let dropped = "porten_log_lines_dropped_total{kind=\"request\"}";
    let so_far = proxy.metric(dropped).await;
    assert!(
        so_far > 0,
        "nothing dropped after ten seconds without a reader"
    );
    assert_eq!(
        proxy.read.requests.load(Relaxed),
        before,
        "the reader has stopped"
    );

    let seen = asking.await.unwrap();
    let failed = seen.failed.lock().unwrap().clone();
    let answered = seen.answered.load(Relaxed);
    assert!(
        failed.is_empty(),
        "{} unanswered of {answered}: {:?}",
        failed.len(),
        &failed[..failed.len().min(5)]
    );
    let slowest = seen.slowest.load(Relaxed);
    assert!(slowest < 1000, "an answer took {slowest} ms");
    // Four times what fills the 4 MiB: the reader stopped for many lines.
    assert!(answered > 1000, "{answered} answered");

    // The log, taken again, says what it lost, once, and goes on.
    eventually("the log to say what it lost", || async {
        proxy.read.line_with("request lines were dropped").is_some()
    })
    .await;
    let line = proxy.read.line_with("request lines were dropped").unwrap();
    assert!(
        line.contains(" WARN  the log was not taken for 1"),
        "{line}"
    );
    let said: u64 = (line.split(" s: ").nth(1))
        .and_then(|rest| rest.split(' ').next()?.parse().ok())
        .unwrap_or_else(|| panic!("{line}"));
    assert_eq!(said, proxy.metric(dropped).await, "{line}");
    assert!(said >= so_far, "{line}");
    // Four of five megabytes of lines were kept: with what was dropped,
    // the lines that came are the requests that were answered.
    let came = || proxy.read.requests.load(Relaxed);
    eventually("the lines that were kept", || async {
        came() + said >= answered
    })
    .await;
    assert_eq!(came() + said, answered);
    let lines = proxy.read.said.lock().unwrap().clone();
    let told = lines.iter().filter(|line| line.contains("dropped")).count();
    assert_eq!(told, 1, "{lines:?}");
    assert_eq!(
        proxy
            .metric("porten_log_lines_dropped_total{kind=\"other\"}")
            .await,
        0
    );
    assert!(proxy.stops_within(Duration::from_secs(15)));
}

/// A proxy whose log nobody takes any more still stops when it is told
/// to: what waits is written as far as the log takes it, for two seconds,
/// and then the proxy ends without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_whose_log_is_not_taken_stops_all_the_same() {
    let upstream = Upstream::start("one").await;
    let mut proxy = Piped::start(upstream.port, "").await;
    proxy.read.stop_for(Duration::from_secs(600));
    let seen = ask_for(proxy.http, Duration::from_secs(2)).await;
    assert!(seen.failed.lock().unwrap().is_empty());
    let began = Instant::now();
    assert!(
        proxy.stops_within(Duration::from_secs(20)),
        "still there after 20 s"
    );
    // The grace period of a second, Pingora's own five at the most, and
    // the two that the log is given.
    assert!(
        began.elapsed() < Duration::from_secs(12),
        "{:?}",
        began.elapsed()
    );
}

/// The same with `log_file`: here a pipe with a name, whose reader stops
/// for a while. Nothing is unanswered, and the lines come again after.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_file_that_is_not_taken_leaves_nothing_unanswered() {
    let upstream = Upstream::start("one").await;
    let dir = tempfile::tempdir().unwrap();
    let pipe = dir.path().join("log");
    let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(made.success());
    // Opened by the reader's thread: that waits for the proxy to open its
    // end, as the proxy waits for this one.
    let read = Reader::default();
    let (this, path) = (read.clone(), pipe.clone());
    std::thread::spawn(move || this.read(std::fs::File::open(path).unwrap()));
    let log = format!(" log_file {}\n", pipe.display());
    let mut proxy = Piped::start(upstream.port, &log).await;
    let asking = tokio::spawn(ask_for(proxy.http, Duration::from_secs(8)));
    tokio::time::sleep(Duration::from_secs(1)).await;
    read.stop_for(Duration::from_secs(5));
    let seen = asking.await.unwrap();
    let failed = seen.failed.lock().unwrap().clone();
    assert!(failed.is_empty(), "{failed:?}");
    let slowest = seen.slowest.load(Relaxed);
    assert!(slowest < 1000, "an answer took {slowest} ms");
    let came = read.requests.load(Relaxed);
    ask_for(proxy.http, Duration::from_millis(300)).await;
    eventually("lines to come again", || async {
        read.requests.load(Relaxed) > came
    })
    .await;
    assert!(proxy.stops_within(Duration::from_secs(15)));
}

/// A disk that is full under the log file, which on Linux is what
/// `/dev/full` is to whoever writes to it. Every request is answered; the
/// lines cannot be written, and are counted as dropped, those about
/// requests and the others. The proxy stops as ever.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_disk_under_the_log_file_costs_the_lines_and_nothing_else() {
    let upstream = Upstream::start("one").await;
    let mut proxy = Piped::start(upstream.port, " log_file /dev/full\n").await;
    let seen = ask_for(proxy.http, Duration::from_secs(2)).await;
    let failed = seen.failed.lock().unwrap().clone();
    assert!(failed.is_empty(), "{failed:?}");
    let answered = seen.answered.load(Relaxed);
    assert!(answered > 100, "{answered} answered");
    let requests = "porten_log_lines_dropped_total{kind=\"request\"}";
    eventually("every line to be counted as lost", || async {
        proxy.metric(requests).await == answered
    })
    .await;
    // What the proxy said as it started went the same way.
    let other = proxy
        .metric("porten_log_lines_dropped_total{kind=\"other\"}")
        .await;
    assert!(other > 0);
    assert!(proxy.stops_within(Duration::from_secs(15)));
}

/// The level of a text line is in colour where `log_color always` asks for
/// it, and not on a standard output that is no terminal, as here, nor where
/// it says never; never anything but the level.
#[tokio::test]
async fn the_level_is_in_colour_where_asked() {
    let upstream = Upstream::start("app").await;
    for (setting, colored) in [
        ("", false),
        (" log_color always\n", true),
        (" log_color never\n", false),
    ] {
        let port = free_port();
        let config = format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n{setting}}}\nhttp://a.test {{\n reverse_proxy :{}\n}}\n",
            upstream.port
        );
        let proxy = Proxy::start(&config, port);
        assert_eq!(
            get(port, "a.test", "/").await.status,
            200,
            "{}",
            proxy.log()
        );
        eventually("the request's line", || async {
            proxy.log().contains(" request ")
        })
        .await;
        let log = proxy.log();
        assert_eq!(
            log.contains("\x1b[32mINFO\x1b[0m  request "),
            colored,
            "{setting}{log:?}"
        );
        // Nothing else is.
        let mut rest = log.clone();
        for word in [
            "\x1b[1;31mERROR\x1b[0m",
            "\x1b[33mWARN\x1b[0m",
            "\x1b[32mINFO\x1b[0m",
        ] {
            rest = rest.replace(word, "");
        }
        assert!(!rest.contains('\x1b'), "{log:?}");
    }

    // What a reload says goes from then on, and wherever text lines go.
    let port = free_port();
    let site = |global: &str| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n{global}}}\nhttp://a.test {{\n reverse_proxy :{}\n}}\n",
            upstream.port
        )
    };
    let proxy = Proxy::start(&site(""), port);
    assert_eq!(get(port, "a.test", "/").await.status, 200);
    let file = proxy.config.with_file_name("porten.log");
    let reloads = [
        (" log_color always\n".to_string(), None),
        (
            format!(" log_color always\n log_file {}\n", file.display()),
            Some(&file),
        ),
    ];
    for (global, written_to) in reloads {
        std::fs::write(&proxy.config, site(&global)).unwrap();
        proxy.signal("HUP");
        let log = || match written_to {
            None => proxy.log(),
            Some(file) => std::fs::read_to_string(file).unwrap_or_default(),
        };
        eventually("a request's line in colour", || async {
            let _ = get(port, "a.test", "/").await;
            log().contains("\x1b[32mINFO\x1b[0m  request ")
        })
        .await;
    }
}
