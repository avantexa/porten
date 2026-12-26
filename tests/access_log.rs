//! What the line of a request says: Apache's formats in a file of their
//! own, the fields that the config picks, and paths that have no lines.

mod common;

use std::path::Path;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// `quick` at bcrypt cost 4, checked at once.
const QUICK: &str = "$2y$04$gpQdXNW2Zxi67ZWSwvGw1uVN6YMBC9INNyKEbCqbBeuL0A66CRggy";

/// Sends `head` as it is and reads the answer to its end.
async fn raw(port: u16, head: &str) -> String {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = conn.read_to_end(&mut answer).await;
    String::from_utf8_lossy(&answer).into_owned()
}

fn lines(file: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    text.lines().map(str::to_string).collect()
}

/// The parts of a line of Apache's Combined format, as GoAccess reads it
/// (`%h %^[%d:%t %^] "%r" %s %b "%R" "%u"`): `None` for a line of any other
/// shape. A quote inside a quoted part is one with a backslash before it.
fn combined(line: &str) -> Option<Vec<String>> {
    let (client, rest) = line.split_once(" - ")?;
    let (user, rest) = rest.split_once(" [")?;
    let (time, rest) = rest.split_once("] ")?;
    let mut parts = vec![client.to_string(), user.to_string(), time.to_string()];
    let mut rest = rest;
    // The request, the status and bytes, the referer and the user agent.
    for n in 0..3 {
        rest = rest.strip_prefix('"')?;
        let mut end = None;
        let mut escaped = false;
        for (at, c) in rest.char_indices() {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => {
                    end = Some(at);
                    break;
                }
                _ => {}
            }
        }
        let end = end?;
        parts.push(rest[..end].to_string());
        rest = &rest[end + 1..];
        if n == 0 {
            let (status, after) = rest.strip_prefix(' ')?.split_once(' ')?;
            let (bytes, after) = after.split_once(' ')?;
            parts.push(status.to_string());
            parts.push(bytes.to_string());
            rest = after;
        } else if n == 1 {
            rest = rest.strip_prefix(' ')?;
        }
    }
    rest.is_empty().then_some(parts)
}

/// The time of Apache's line: `07/Dec/2026:15:04:05 +0000`.
fn apache_time(time: &str) -> bool {
    let b = time.as_bytes();
    time.len() == 26
        && b[2] == b'/'
        && b[6] == b'/'
        && b[11] == b':'
        && time.ends_with(" +0000")
        && [0, 1, 7, 8, 9, 10, 12, 13, 15, 16, 18, 19]
            .iter()
            .all(|at| b[*at].is_ascii_digit())
}

/// With `log combined` and `access_log`, the lines of requests are Apache's
/// and in their own file, where GoAccess reads them, whatever a client puts
/// in them; everything else, and why a request failed, is in the other log.
#[tokio::test]
async fn combined_lines_go_to_their_own_file_as_tools_read_them() {
    let upstream = Upstream::start("app").await;
    let (port, down) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("logs").join("access.log");
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n log combined\n access_log {}\n}}\n\
             http://a.test {{\n basic_auth /private/* bob {QUICK}\n reverse_proxy :{}\n}}\n\
             http://down.test {{\n reverse_proxy :{down}\n}}\n",
            access.display(),
            upstream.port
        ),
        port,
        &[],
    );

    let answer = raw(
        port,
        "GET /a?x=%22y%22 HTTP/1.1\r\nHost: a.test\r\nReferer: https://r.test/\r\n\
         User-Agent: ua \"q\" \\x é\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let length = (answer.lines())
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap()
        .to_string();
    let answer = raw(
        port,
        "GET /private/x HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic Ym9iOnF1aWNr\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(get(port, "down.test", "/gone").await.status, 502);

    eventually("three lines in the file of requests", || async {
        lines(&access).len() == 3
    })
    .await;
    let written = lines(&access);
    let parts: Vec<Vec<String>> = (written.iter())
        .map(|line| combined(line).unwrap_or_else(|| panic!("not Apache's: {line}")))
        .collect();
    for line in &parts {
        assert_eq!(line[0], "127.0.0.1", "{line:?}");
        assert!(apache_time(&line[2]), "{line:?}");
    }
    assert_eq!(
        parts[0][3..],
        [
            "GET /a?x=%22y%22 HTTP/1.1",
            "200",
            &length,
            "https://r.test/",
            r#"ua \"q\" \\x \xc3\xa9"#,
        ]
    );
    assert_eq!(parts[1][1], "bob");
    assert_eq!(parts[1][3..5], ["GET /private/x HTTP/1.1", "200"]);
    assert_eq!(parts[0][1], "-");
    // A page the proxy wrote itself, as long as it is.
    assert_eq!(parts[2][3..5], ["GET /gone HTTP/1.1", "502"]);
    assert_eq!(parts[2][6..], ["-", "-"]);

    // Why the last failed is said with the other lines, which have none of
    // Apache's.
    eventually("why the request failed", || async {
        proxy
            .log()
            .contains(" request client=127.0.0.1 method=GET host=down.test path=/gone status=502")
    })
    .await;
    let log = proxy.log();
    assert!(log.contains(" error="), "{log}");
    assert!(!log.contains("127.0.0.1 - "), "{log}");
    assert!(!log.contains("/private/x"), "{log}");
}

/// With `log json` and a block, a request's line has the fields picked and
/// no others, headers by the names nginx has for them, a request ID made
/// for it, and never a secret.
#[tokio::test]
async fn a_line_has_the_fields_picked_and_no_secret() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n log json {{\n  fields client status bytes uri request_id\n  \
             request_header User-Agent Cookie X-Missing\n  response_header Content-Type\n }}\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            upstream.port
        ),
        port,
    );
    let answer = raw(
        port,
        "GET /a?b=1 HTTP/1.1\r\nHost: a.test\r\nUser-Agent: curl/8.5\r\nCookie: session=secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let request_line = || {
        (proxy.log().lines())
            .find(|line| line.contains("\"msg\":\"request\""))
            .map(str::to_string)
    };
    eventually("the request's line", || async { request_line().is_some() }).await;
    let line = request_line().unwrap();
    let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&line).unwrap();
    let mut keys: Vec<&str> = fields.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "bytes",
            "client",
            "http_cookie",
            "http_user_agent",
            "level",
            "msg",
            "request_id",
            "sent_http_content_type",
            "status",
            "ts",
            "uri"
        ],
        "{line}"
    );
    assert_eq!(fields["client"], "127.0.0.1");
    assert_eq!(fields["status"], 200);
    assert!(fields["bytes"].as_u64().unwrap() > 0, "{line}");
    assert_eq!(fields["uri"], "/a?b=1");
    assert_eq!(fields["request_id"].as_str().unwrap().len(), 36, "{line}");
    assert_eq!(fields["http_user_agent"], "curl/8.5");
    assert_eq!(fields["http_cookie"], "REDACTED");
    assert_eq!(fields["sent_http_content_type"], "text/plain");
    assert!(!proxy.log().contains("secret"));
}

/// `log off` leaves out the lines of the requests it covers, but not of
/// one that something was wrong with: one that was refused, or whose path
/// some servers read as another.
#[tokio::test]
async fn a_path_with_no_lines_has_one_where_something_was_wrong() {
    let upstream = Upstream::start("app").await;
    // A login service that sends everyone to its page.
    let login = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let login_port = login.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut conn, _)) = login.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = conn
                    .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://login.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n log off /healthz/*\n log off /ready\n deny /healthz/secret 0.0.0.0/0\n reverse_proxy :{}\n}}\n\
             http://b.test {{\n log off\n forward_auth :{login_port}\n reverse_proxy :{}\n}}\n",
            upstream.port, upstream.port
        ),
        port,
    );
    assert_eq!(get(port, "a.test", "/healthz/live").await.status, 200);
    assert_eq!(get(port, "a.test", "/healthz/secret").await.status, 403);
    // Under /healthz as it stands, the page above it to a server that
    // decodes slashes.
    let _ = raw(
        port,
        "GET /healthz/..%2fadmin HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    // `/ready` to some servers, which drop what follows a semicolon, and
    // another path to others: served, and not quiet.
    assert_eq!(get(port, "a.test", "/ready;x=1").await.status, 200);
    assert_eq!(get(port, "a.test", "/ready").await.status, 200);
    // Sent to log in: turned away without an error.
    assert_eq!(get(port, "b.test", "/away").await.status, 302);
    assert_eq!(get(port, "a.test", "/other").await.status, 200);
    eventually("the line of the last request", || async {
        proxy.log().contains("path=/other")
    })
    .await;
    let log = proxy.log();
    assert!(!log.contains("path=/healthz/live"), "{log}");
    assert!(log.contains("path=/healthz/secret status=403"), "{log}");
    assert!(log.contains("path=/healthz/..%2fadmin"), "{log}");
    assert!(log.contains("path=\"/ready;x=1\" status=200"), "{log}");
    assert!(!log.contains("path=/ready status"), "{log}");
    assert!(log.contains("path=/away status=302"), "{log}");
}

/// A reload that turns Apache's format and its file on has the lines of
/// requests there from then on.
#[tokio::test]
async fn a_reload_moves_the_lines_of_requests() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let site = |global: &str| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n{global}}}\nhttp://a.test {{\n reverse_proxy :{}\n}}\n",
            upstream.port
        )
    };
    let proxy = Proxy::start(&site(""), port);
    let access = proxy.config.with_file_name("access.log");
    assert_eq!(get(port, "a.test", "/before").await.status, 200);
    eventually("the line of the first request", || async {
        proxy.log().contains("path=/before")
    })
    .await;
    std::fs::write(
        &proxy.config,
        site(&format!(" log common\n access_log {}\n", access.display())),
    )
    .unwrap();
    proxy.signal("HUP");
    eventually("a line of Apache's in its file", || async {
        let _ = get(port, "a.test", "/after").await;
        lines(&access)
            .iter()
            .any(|line| line.contains("\"GET /after HTTP/1.1\" 200 "))
    })
    .await;
    let written = lines(&access);
    assert!(
        written
            .iter()
            .all(|line| line.starts_with("127.0.0.1 - - [")),
        "{written:?}"
    );
    assert!(
        !written.iter().any(|line| line.contains("/before")),
        "{written:?}"
    );
}

/// A WebSocket's line is written when it ends, with the fields picked as
/// they were when it was answered: by Pingora, and on Linux also by what
/// carries WebSockets that are handed over.
#[tokio::test]
async fn a_websockets_line_has_the_fields_picked() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(conn).await else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    if message.is_text() && ws.send(message).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let mut ways = vec![""];
    if cfg!(target_os = "linux") {
        ways.push(" websocket_handover\n");
    }
    for way in ways {
        let port = free_port();
        let proxy = Proxy::start(
            &format!(
                "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n{way} log json {{\n  fields status bytes scheme\n  request_header User-Agent\n }}\n}}\n\
                 http://a.test {{\n reverse_proxy :{app}\n}}\n"
            ),
            port,
        );
        let mut request = "ws://a.test/chat".into_client_request().unwrap();
        request
            .headers_mut()
            .insert("User-Agent", "tester/1".parse().unwrap());
        let conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut ws, response) = tokio_tungstenite::client_async(request, conn)
            .await
            .unwrap();
        assert_eq!(response.status(), 101);
        ws.send(Message::text("hello")).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("hello"));
        ws.close(None).await.unwrap();
        while ws.next().await.is_some() {}

        let request_line = || {
            (proxy.log().lines())
                .find(|line| line.contains("\"msg\":\"request\""))
                .map(str::to_string)
        };
        eventually("the WebSocket's line", || async {
            request_line().is_some()
        })
        .await;
        let line = request_line().unwrap();
        let fields: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&line).unwrap();
        let mut keys: Vec<&str> = fields.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "bytes",
                "http_user_agent",
                "level",
                "msg",
                "scheme",
                "status",
                "ts"
            ],
            "{way}{line}"
        );
        assert_eq!(fields["status"], 101);
        assert_eq!(fields["scheme"], "http");
        assert_eq!(fields["http_user_agent"], "tester/1");
        // The echo and the close are of the body, and the answer's head is
        // not.
        assert!(fields["bytes"].as_u64().unwrap() > 0, "{way}{line}");
    }
}
