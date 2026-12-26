//! What stops the proxy, and how long it waits before it kills it.
//!
//! The grace period is the proxy's own: for that long after it is told to
//! stop, it finishes what it has, and closes its WebSockets and event
//! streams a few at a time. But what told it to stop has a patience of its
//! own, and kills the proxy when that is over, with everything that is
//! still open, in one instant: the very thing the grace period is there to
//! prevent. 500 WebSockets, a grace period of an hour and systemd's ninety
//! seconds: ten were closed one by one, and 490 in the same half second.
//!
//! Where the proxy can find out how long it will be given, it does, once,
//! as it starts. If that is less than its grace period it says so, and at a
//! stop it closes its long-lived connections within the time there is.
//! It never asks for more time: how long a stop may take is for whoever
//! runs the service to say.
//!
//! - **systemd** is asked over D-Bus, on the bus of the manager that
//!   started the proxy, for the `TimeoutStopUSec` of the unit this process
//!   belongs to. Any process may ask that; no program is started for it.
//! - **Kubernetes** is asked for this pod: its
//!   `terminationGracePeriodSeconds`, less the `preStop` sleep, which comes
//!   out of the same time. That takes leave to `get` pods in the pod's own
//!   namespace. Without it, nothing is known and nothing changes.
//! - **Docker** tells a container nothing about its stop timeout.
//!
//! Where it cannot be known, nothing is different from before.

use std::time::Duration;

/// What stops the proxy, where that could be found out.
#[derive(Debug, Clone, PartialEq)]
pub struct Stopper {
    /// Who it is, for the log.
    pub who: &'static str,
    /// How long it waits from telling the proxy to stop until it kills it.
    pub waits: Duration,
    /// Where that is set, for the log.
    pub set_by: &'static str,
}

impl Stopper {
    /// The time to close long-lived connections in, when a stop gives
    /// less than the grace period: what there is, less a tenth for the
    /// closing itself to be done in, which is at least two seconds and at
    /// most ten.
    pub fn within(&self) -> Duration {
        let margin = (self.waits / 10).clamp(Duration::from_secs(2), Duration::from_secs(10));
        self.waits
            .saturating_sub(margin)
            .max(Duration::from_secs(1))
    }
}

/// Finds out what stops this process and how long it waits, if that can be
/// known. Not longer than a few seconds, whatever is asked.
pub async fn find() -> Option<Stopper> {
    let asked = tokio::time::timeout(Duration::from_secs(4), async {
        if let Some(found) = systemd().await {
            return Some(found);
        }
        kubernetes().await
    });
    asked.await.ok().flatten()
}

/// Says at start what a stop will do, if the proxy is given less time for
/// it than its grace period.
pub fn warn(stopper: Option<&Stopper>, grace: Duration) {
    let Some(stopper) = stopper else { return };
    if stopper.waits >= grace {
        return;
    }
    log::warn!(
        "grace_period is {} s, but {} kills this proxy {} s after telling it to stop ({}): at a stop, WebSockets and event streams are closed a few at a time over {} s, and what else is open then is cut. Raise {} above the grace period, or replace the proxy while it runs",
        grace.as_secs(),
        stopper.who,
        stopper.waits.as_secs(),
        stopper.set_by,
        stopper.within().as_secs(),
        stopper.set_by,
    );
}

async fn kubernetes() -> Option<Stopper> {
    let api = crate::kube::Api::in_cluster("grace_period").ok()?;
    let pod = crate::kube::pod_name()?;
    match of_pod(&api, &pod).await {
        Ok(waits) => Some(Stopper {
            who: "Kubernetes",
            waits,
            set_by: "the pod's terminationGracePeriodSeconds, less its preStop sleep",
        }),
        Err(e) => {
            log::debug!("how long a stop of this pod may take is not known: {e}");
            None
        }
    }
}

/// How long the pod `pod` has from the signal to stop until it is killed:
/// its `terminationGracePeriodSeconds`, less the longest `preStop` sleep of
/// its containers, which runs before the signal and inside the same time.
async fn of_pod(api: &crate::kube::Api, pod: &str) -> std::io::Result<Duration> {
    let path = format!(
        "{}/api/v1/namespaces/{}/pods/{pod}",
        api.base, api.namespace
    );
    let (status, answer) = api.send(api.client.get(path)).await?;
    if status != 200 {
        return Err(api.refused("read this pod", status, &answer));
    }
    let spec = &answer["spec"];
    let whole = spec["terminationGracePeriodSeconds"].as_u64().unwrap_or(30);
    let sleeps = spec["containers"].as_array().into_iter().flatten();
    let sleeps = sleeps.filter_map(|c| c["lifecycle"]["preStop"]["sleep"]["seconds"].as_u64());
    let before = sleeps.max().unwrap_or(0);
    Ok(Duration::from_secs(whole.saturating_sub(before)))
}

#[cfg(not(target_os = "linux"))]
async fn systemd() -> Option<Stopper> {
    None
}

#[cfg(target_os = "linux")]
async fn systemd() -> Option<Stopper> {
    // Only what systemd started has a unit to ask about.
    std::env::var_os("INVOCATION_ID")?;
    // The manager of a user's services is on that user's bus.
    let notify = std::env::var("NOTIFY_SOCKET").unwrap_or_default();
    let bus = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(dir) if notify.starts_with("/run/user/") => format!("{dir}/bus"),
        _ => "/run/dbus/system_bus_socket".to_string(),
    };
    let asked = tokio::task::spawn_blocking(move || {
        dbus::stop_timeout(std::path::Path::new(&bus), std::process::id())
    });
    match asked.await {
        Ok(Ok(waits)) => Some(Stopper {
            who: "systemd",
            waits,
            set_by: "TimeoutStopSec in the unit",
        }),
        Ok(Err(e)) => {
            log::debug!("how long systemd waits for a stop is not known: {e}");
            None
        }
        Err(_) => None,
    }
}

/// The little of D-Bus that it takes to ask systemd one thing.
#[cfg(any(target_os = "linux", test))]
mod dbus {
    use std::io::{self, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    const PATIENCE: Duration = Duration::from_secs(2);
    /// No answer to these questions is anywhere near this long.
    const LARGEST: usize = 64 * 1024;

    fn odd(what: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, what.to_string())
    }

    fn pad(bytes: &mut Vec<u8>, to: usize) {
        while !bytes.len().is_multiple_of(to) {
            bytes.push(0);
        }
    }

    fn string(bytes: &mut Vec<u8>, text: &str) {
        pad(bytes, 4);
        bytes.extend_from_slice(&(text.len() as u32).to_le_bytes());
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
    }

    /// A call of a method, as it goes over the wire.
    pub(super) fn call(
        serial: u32,
        to: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        // Each field: its number, the type of its value, the value.
        for (number, kind, value) in [
            (1u8, b'o', path),
            (2, b's', interface),
            (3, b's', member),
            (6, b's', to),
        ] {
            pad(&mut fields, 8);
            fields.extend_from_slice(&[number, 1, kind, 0]);
            string(&mut fields, value);
        }
        if !signature.is_empty() {
            pad(&mut fields, 8);
            fields.extend_from_slice(&[8, 1, b'g', 0, signature.len() as u8]);
            fields.extend_from_slice(signature.as_bytes());
            fields.push(0);
        }
        // Little-endian, a method call, no flags, version 1.
        let mut message = vec![b'l', 1, 0, 1];
        message.extend_from_slice(&(body.len() as u32).to_le_bytes());
        message.extend_from_slice(&serial.to_le_bytes());
        message.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        message.extend_from_slice(&fields);
        pad(&mut message, 8);
        message.extend_from_slice(body);
        message
    }

    /// The body of the next answer to a call: what is neither an answer
    /// nor an error, a signal for one, is passed over.
    fn answer(bus: &mut UnixStream) -> io::Result<Vec<u8>> {
        loop {
            let mut fixed = [0u8; 16];
            bus.read_exact(&mut fixed)?;
            if fixed[0] != b'l' {
                return Err(odd("an answer in another byte order"));
            }
            let number = |at: usize| u32::from_le_bytes(fixed[at..at + 4].try_into().unwrap());
            let (body, fields) = (number(4) as usize, number(12) as usize);
            let fields = fields.div_ceil(8) * 8;
            if body > LARGEST || fields > LARGEST {
                return Err(odd("an answer too large to be one"));
            }
            let mut rest = vec![0u8; fields + body];
            bus.read_exact(&mut rest)?;
            match fixed[1] {
                2 => return Ok(rest.split_off(fields)),
                3 => {
                    let said = String::from_utf8_lossy(&rest[fields..]);
                    let said: String = said.chars().filter(|c| !c.is_control()).collect();
                    return Err(io::Error::other(format!("refused: {said}")));
                }
                _ => {}
            }
        }
    }

    /// Asks the systemd on the bus at `bus` how long it waits for the unit
    /// of process `process` to stop before it kills it.
    pub fn stop_timeout(bus: &Path, process: u32) -> io::Result<Duration> {
        let mut bus = UnixStream::connect(bus)?;
        bus.set_read_timeout(Some(PATIENCE))?;
        bus.set_write_timeout(Some(PATIENCE))?;
        // Who this is, the bus sees from the socket: the user's number is
        // sent as the protocol wants it, in hexadecimal digits of its
        // decimal digits.
        let user = nix::unistd::geteuid().as_raw().to_string();
        let user: String = user.bytes().map(|b| format!("{b:02x}")).collect();
        bus.write_all(format!("\0AUTH EXTERNAL {user}\r\n").as_bytes())?;
        let mut said = Vec::new();
        let mut byte = [0u8; 1];
        while !said.ends_with(b"\r\n") && said.len() < 256 {
            bus.read_exact(&mut byte)?;
            said.push(byte[0]);
        }
        if !said.starts_with(b"OK ") {
            return Err(odd("the bus does not take this user"));
        }
        bus.write_all(b"BEGIN\r\n")?;

        let daemon = "org.freedesktop.DBus";
        let hello = call(1, daemon, "/org/freedesktop/DBus", daemon, "Hello", "", &[]);
        bus.write_all(&hello)?;
        answer(&mut bus)?;

        let systemd = "org.freedesktop.systemd1";
        let unit = call(
            2,
            systemd,
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "GetUnitByPID",
            "u",
            &process.to_le_bytes(),
        );
        bus.write_all(&unit)?;
        let unit = answer(&mut bus)?;
        let length = unit.get(..4).ok_or_else(|| odd("no unit in the answer"))?;
        let length = u32::from_le_bytes(length.try_into().unwrap()) as usize;
        let unit = unit.get(4..4 + length).ok_or_else(|| odd("half a unit"))?;
        let unit = std::str::from_utf8(unit).map_err(|_| odd("a unit that is no text"))?;

        let mut body = Vec::new();
        string(&mut body, "org.freedesktop.systemd1.Service");
        string(&mut body, "TimeoutStopUSec");
        let property = call(
            3,
            systemd,
            unit,
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            &body,
        );
        bus.write_all(&property)?;
        // A variant: its type, which is one of 64 bits without a sign,
        // and the number, where a number of that size may begin.
        let value = answer(&mut bus)?;
        if value.get(..3) != Some(&[1, b't', 0][..]) {
            return Err(odd("a stop timeout that is no number"));
        }
        let micros = value.get(8..16).ok_or_else(|| odd("half a number"))?;
        let micros = u64::from_le_bytes(micros.try_into().unwrap());
        Ok(Duration::from_micros(micros))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn the_closing_is_done_inside_what_a_stop_gives() {
        let of = |seconds| Stopper {
            who: "systemd",
            waits: Duration::from_secs(seconds),
            set_by: "TimeoutStopSec in the unit",
        };
        assert_eq!(of(90).within(), Duration::from_secs(81));
        assert_eq!(of(25).within(), Duration::from_millis(22_500));
        assert_eq!(of(10).within(), Duration::from_secs(8));
        assert_eq!(of(3600).within(), Duration::from_secs(3590));
        // Next to nothing is still something to spread over.
        assert_eq!(of(2).within(), Duration::from_secs(1));
        assert_eq!(of(0).within(), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_pod_is_asked_how_long_it_is_given() {
        use crate::kube::fake::cluster;
        use serde_json::json;
        let (cluster, base) = cluster().await;
        let api = crate::kube::Api::at(&base);
        let pod = |spec: serde_json::Value| json!({"metadata": {"name": "porten-1"}, "spec": spec});
        let path = "/api/v1/namespaces/edge/pods/porten-1";

        // Not there, or not to be read: nothing is known.
        assert!(of_pod(&api, "porten-1").await.is_err());

        // The sleep before the signal comes out of the same time, and the
        // longest of them counts: the kubelet stops the containers together.
        let spec = json!({"terminationGracePeriodSeconds": 150, "containers": [
            {"name": "porten", "lifecycle": {"preStop": {"sleep": {"seconds": 5}}}},
            {"name": "beside"},
        ]});
        cluster.lock().unwrap().put(path, pod(spec));
        let given = of_pod(&api, "porten-1").await.unwrap();
        assert_eq!(given, Duration::from_secs(145));

        // Thirty seconds, where the pod does not say.
        cluster
            .lock()
            .unwrap()
            .put(path, pod(json!({"containers": [{"name": "porten"}]})));
        let given = of_pod(&api, "porten-1").await.unwrap();
        assert_eq!(given, Duration::from_secs(30));
    }

    /// Stands in for a bus with systemd on it: takes the three questions
    /// in their order and answers the last with `micros`. Returns what it
    /// was asked.
    fn bus(dir: &std::path::Path, micros: u64) -> std::thread::JoinHandle<Vec<Vec<u8>>> {
        let listener = std::os::unix::net::UnixListener::bind(dir.join("bus")).unwrap();
        std::thread::spawn(move || {
            let (mut asking, _) = listener.accept().unwrap();
            let mut line = [0u8; 256];
            let n = asking.read(&mut line).unwrap();
            assert!(line[..n].starts_with(b"\0AUTH EXTERNAL "));
            asking.write_all(b"OK 0123456789abcdef\r\n").unwrap();
            let mut begin = [0u8; 7];
            asking.read_exact(&mut begin).unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            // An answer: little-endian, a method return, and a body. A
            // signal first, which nobody asked for.
            let said = |kind: u8, body: &[u8]| {
                let mut message = vec![b'l', kind, 0, 1];
                message.extend_from_slice(&(body.len() as u32).to_le_bytes());
                message.extend_from_slice(&7u32.to_le_bytes());
                message.extend_from_slice(&0u32.to_le_bytes());
                message.extend_from_slice(body);
                message
            };
            let unit = "/org/freedesktop/systemd1/unit/porten_2eservice";
            let mut path = (unit.len() as u32).to_le_bytes().to_vec();
            path.extend_from_slice(unit.as_bytes());
            path.push(0);
            let mut number = vec![1, b't', 0, 0, 0, 0, 0, 0];
            number.extend_from_slice(&micros.to_le_bytes());
            let answers = [said(2, b""), said(2, &path), said(2, &number)];
            let mut asked = Vec::new();
            for answer in answers {
                let mut fixed = [0u8; 16];
                asking.read_exact(&mut fixed).unwrap();
                let body = u32::from_le_bytes(fixed[4..8].try_into().unwrap()) as usize;
                let fields = u32::from_le_bytes(fixed[12..16].try_into().unwrap()) as usize;
                let mut rest = vec![0u8; fields.div_ceil(8) * 8 + body];
                asking.read_exact(&mut rest).unwrap();
                asked.push([&fixed[..], &rest[..]].concat());
                asking.write_all(&said(4, b"news")).unwrap();
                asking.write_all(&answer).unwrap();
            }
            asked
        })
    }

    #[test]
    fn systemd_is_asked_over_its_bus() {
        let dir = tempfile::tempdir().unwrap();
        let listening = bus(dir.path(), 90_000_000);
        let waits = dbus::stop_timeout(&dir.path().join("bus"), 4242).unwrap();
        assert_eq!(waits, Duration::from_secs(90));
        let asked = listening.join().unwrap();
        let has = |message: &[u8], text: &str| {
            message
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        };
        assert!(has(&asked[0], "Hello"));
        // The second asks for the unit of the process, by its number.
        assert!(has(&asked[1], "GetUnitByPID"));
        assert!(asked[1].ends_with(&4242u32.to_le_bytes()));
        // The third asks that unit for the one property.
        assert!(has(
            &asked[2],
            "/org/freedesktop/systemd1/unit/porten_2eservice"
        ));
        assert!(has(&asked[2], "TimeoutStopUSec"));
        // Every part of a message begins where its kind may begin.
        assert_eq!(asked[1].len() % 4, 0);
        let call = dbus::call(9, "a.b", "/a", "a.b", "M", "u", &[1, 0, 0, 0]);
        assert_eq!(&call[..12], &[b'l', 1, 0, 1, 4, 0, 0, 0, 9, 0, 0, 0]);
        assert_eq!((call.len() - 4) % 8, 0);
    }

    #[test]
    fn a_bus_that_is_not_there_or_says_no_tells_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(dbus::stop_timeout(&dir.path().join("none"), 1).is_err());
    }
}
