//! Certificates that clients show (`client_cert`), against a running proxy.

mod common;

use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use common::*;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevokedCertParams, SerialNumber,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An authority that signs certificates for clients.
struct Authority {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

/// A client's certificate: with its key as an HTTP client takes them, as an
/// upstream is told of it, and the two apart.
struct Client {
    identity: Vec<u8>,
    header: String,
    certificate: CertificateDer<'static>,
    key: Vec<u8>,
}

fn named(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params
}

impl Authority {
    fn new(name: &str) -> Authority {
        let mut params = named(name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        Authority {
            pem: params.self_signed(&key).unwrap().pem(),
            issuer: Issuer::new(params, key),
        }
    }

    /// A certificate for a client, with a number of its own.
    fn signs(&self, name: &str, number: u64) -> Client {
        let mut params = named(name);
        params.serial_number = Some(SerialNumber::from(number));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, &self.issuer).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(certificate.der());
        Client {
            identity: format!("{}{}", certificate.pem(), key.serialize_pem()).into_bytes(),
            header: format!("client-cert: :{encoded}:"),
            certificate: certificate.der().clone(),
            key: key.serialize_der(),
        }
    }

    /// The list of the certificates that it took back, by their numbers.
    fn took_back(&self, numbers: &[u64]) -> String {
        let revoked = numbers.iter().map(|number| RevokedCertParams {
            serial_number: SerialNumber::from(*number),
            revocation_time: OffsetDateTime::now_utc() - Duration::hours(1),
            reason_code: None,
            invalidity_date: None,
        });
        let list = CertificateRevocationListParams {
            this_update: OffsetDateTime::now_utc() - Duration::hours(1),
            next_update: OffsetDateTime::now_utc() + Duration::days(7),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: revoked.collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        };
        list.signed_by(&self.issuer).unwrap().pem().unwrap()
    }
}

/// Written beside and moved into place, so that no half of a file is read.
fn write(dir: &Path, name: &str, content: &str) {
    let beside = dir.join(format!("{name}.new"));
    std::fs::write(&beside, content).unwrap();
    std::fs::rename(beside, dir.join(name)).unwrap();
}

/// A request over HTTPS.
struct Ask<'a> {
    port: u16,
    /// The site that the connection is made for, and the one that the
    /// request names if that is another.
    named: &'a str,
    host: Option<&'a str>,
    path: &'a str,
    client: Option<&'a Client>,
    /// A `Client-Cert` header that the client sends itself.
    claims: Option<&'a str>,
}

impl Ask<'_> {
    async fn send(&self) -> (reqwest::Version, Reply) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .resolve(self.named, ([127, 0, 0, 1], self.port).into());
        if let Some(shown) = self.client {
            client = client.identity(reqwest::Identity::from_pem(&shown.identity).unwrap());
        }
        // Over HTTP/2 a request is for the site of its connection, as far
        // as this client is concerned.
        if self.host.is_some() {
            client = client.http1_only();
        }
        let mut request = client
            .build()
            .unwrap()
            .get(format!("https://{}:{}{}", self.named, self.port, self.path));
        if let Some(host) = self.host {
            request = request.header("Host", host);
        }
        if let Some(claim) = self.claims {
            request = request.header("Client-Cert", claim);
        }
        let response = request.send().await.unwrap();
        let version = response.version();
        let reply = Reply {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: response.text().await.unwrap(),
        };
        (version, reply)
    }
}

/// Shows a certificate in a handshake and signs with a key, whether the two
/// belong together or not.
#[derive(Debug)]
struct Shows(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for Shows {
    fn resolve(
        &self,
        _authorities: &[&[u8]],
        _schemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// One request to the proxy on `port` for `host`, over a version of TLS, by
/// a client that shows the certificate of one and signs with the key of
/// another, if it shows any, and sends so many certificates along with it.
/// Returns the status of the answer, or nothing if the proxy would not
/// talk to it.
async fn over(
    version: &'static rustls::SupportedProtocolVersion,
    port: u16,
    host: &str,
    root: &str,
    shows: Option<(&Client, &Client, usize)>,
) -> Option<u16> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots);
    let config = match shows {
        Some((certificate, key, along)) => {
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.key.clone()));
            let key = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
            let chain = vec![certificate.certificate.clone(); 1 + along];
            let shown = CertifiedKey::new(chain, key);
            builder.with_client_cert_resolver(Arc::new(Shows(Arc::new(shown))))
        }
        None => builder.with_no_client_auth(),
    };
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = ServerName::try_from(host.to_string()).unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut tls = connector.connect(name, tcp).await.ok()?;
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes()).await.ok()?;
    let mut answer = Vec::new();
    // What was read before the connection went away still counts.
    let _ = tls.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    answer.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()
}

/// The proof is in the key, not in the certificate, which anyone may have
/// a copy of: a client that shows one and cannot sign with its key is not
/// talked to at all. So in both versions of TLS that are spoken.
#[tokio::test]
async fn a_certificate_without_its_key_proves_nothing() {
    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let staff = Authority::new("staff");
    write(dir.path(), "staff.pem", &staff.pem);
    let (ada, bob) = (staff.signs("ada", 1), staff.signs("bob", 2));
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n\
             closed.test {{\n tls internal\n client_cert signed by staff.pem\n reverse_proxy :{}\n}}\n",
            upstream.port
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let ask = |shows| over(version, https, "closed.test", &root, shows);
        assert_eq!(ask(Some((&ada, &ada, 0))).await, Some(200), "{version:?}");
        assert_eq!(ask(Some((&bob, &bob, 0))).await, Some(200), "{version:?}");
        assert_eq!(ask(None).await, Some(403), "{version:?}");
        // Ada's certificate, and no key to it.
        assert_eq!(ask(Some((&ada, &bob, 0))).await, None, "{version:?}");
        // A few certificates may come along with a client's own. Many more
        // than any real client has to show are not kept, nor is it.
        assert_eq!(ask(Some((&ada, &ada, 3))).await, Some(200), "{version:?}");
        assert_eq!(ask(Some((&ada, &ada, 40))).await, None, "{version:?}");
    }
}

/// A proxy in front that is trusted is believed about the certificate of a
/// client as it is about the client's address, on the sites that ask for
/// none themselves. Where nobody asks for certificates at all, the header
/// is one like any other.
#[tokio::test]
async fn a_trusted_proxy_in_front_says_which_certificate_it_was() {
    let upstream = Upstream::start("app").await;
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "staff.pem", &Authority::new("staff").pem);
    let up = upstream.port;
    let start = |trusted: &str, asks: &str| {
        let (http, https) = (free_port(), free_port());
        let config = format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n{trusted}}}\n\
             http://open.test {{\n reverse_proxy :{up}\n}}\n\
             closed.test {{\n tls internal\n{asks} reverse_proxy :{up}\n}}\n"
        );
        let files = tempfile::tempdir().unwrap();
        std::fs::copy(dir.path().join("staff.pem"), files.path().join("staff.pem")).unwrap();
        (Proxy::start_in(files, &config, http, &[]), http)
    };
    let passed_on = |port: u16| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("Client-Cert", ":Zm9yZ2Vk:")
            .header("Client-Cert-Chain", ":Zm9yZ2Vk:");
        let reply = send(request, "open.test").await;
        assert_eq!(reply.status, 200);
        reply.body.to_ascii_lowercase().contains("client-cert")
    };
    let asks = " client_cert signed by staff.pem\n";
    // Nobody asks for certificates: nothing is done about the header.
    let (_plain, port) = start("", "");
    assert!(passed_on(port).await);
    // A site asks: a client that says so itself is not passed on,
    let (_asking, port) = start("", asks);
    assert!(!passed_on(port).await);
    // unless it is a proxy that is trusted.
    let (_behind, port) = start(" trusted_proxies 127.0.0.1\n", asks);
    assert!(passed_on(port).await);
}

#[tokio::test]
async fn sites_ask_clients_for_certificates() {
    let upstream = Upstream::start("app").await;
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let (staff, guests) = (Authority::new("staff"), Authority::new("guests"));
    write(dir.path(), "staff.pem", &staff.pem);
    write(dir.path(), "guests.pem", &guests.pem);
    write(dir.path(), "staff.crl", &staff.took_back(&[]));
    let (ada, bob, eve) = (
        staff.signs("ada", 11),
        staff.signs("bob", 12),
        guests.signs("eve", 11),
    );

    let up = upstream.port;
    // The config, with lines of its own for the last site.
    let config = |open: &str| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n}}\n\
             closed.test {{\n tls internal\n client_cert signed by staff.pem {{\n  revoked staff.crl\n  tell_upstream\n }}\n reverse_proxy :{up}\n}}\n\
             partly.test {{\n tls internal\n client_cert /staff/* signed by staff.pem\n client_cert /guests/* signed by guests.pem\n \
             client_cert /both/* signed by staff.pem guests.pem\n reverse_proxy :{up}\n}}\n\
             open.test {{\n tls internal\n{open} reverse_proxy :{up}\n}}\n"
        )
    };
    let proxy = Proxy::start_in(dir, &config(""), https, &[]);
    let ask = |named: &'static str, path: &'static str, client: Option<&'static Client>| Ask {
        port: https,
        named,
        host: None,
        path,
        client,
        claims: None,
    };
    // The clients live as long as the test: what borrows them is passed
    // into requests that run one after another.
    let (ada, bob, eve): (&'static Client, &'static Client, &'static Client) = (
        Box::leak(Box::new(ada)),
        Box::leak(Box::new(bob)),
        Box::leak(Box::new(eve)),
    );
    let status = |named: &'static str, path: &'static str, client: Option<&'static Client>| async move {
        ask(named, path, client).send().await.1.status
    };

    // A certificate that the site's authority signed opens the site, over
    // HTTP/2 as over anything, and the upstream is told which it was.
    let (version, reply) = ask("closed.test", "/hello", Some(ada)).send().await;
    assert_eq!(version, reqwest::Version::HTTP_2);
    assert_eq!((reply.status, reply.upstream()), (200, "app"));
    let seen = reply.body.to_ascii_lowercase();
    assert!(seen.contains(&ada.header.to_ascii_lowercase()), "{seen}");
    // Without one, or with one from another authority, the answer is the
    // same as for any client that is refused, and says nothing more.
    let (_, refused) = ask("closed.test", "/hello", None).send().await;
    assert_eq!(
        (refused.status, refused.body.as_str()),
        (403, "Forbidden\n")
    );
    let (_, refused) = ask("closed.test", "/hello", Some(eve)).send().await;
    assert_eq!(
        (refused.status, refused.body.as_str()),
        (403, "Forbidden\n")
    );

    // A site that asks for none takes none, and tells its upstream of none.
    assert_eq!(status("open.test", "/", None).await, 200);
    let (_, reply) = ask("open.test", "/", Some(ada)).send().await;
    assert_eq!(reply.status, 200);
    assert!(!reply.body.to_ascii_lowercase().contains("client-cert"));
    // Nor is an upstream told where the line that takes it does not say
    // so: the certificate opens the path, and that is all.
    let (_, reply) = ask("partly.test", "/staff/x", Some(ada)).send().await;
    assert_eq!(reply.status, 200);
    assert!(!reply.body.to_ascii_lowercase().contains("client-cert"));

    // A site may ask on some paths only, and of other authorities on each.
    assert_eq!(status("partly.test", "/", None).await, 200);
    assert_eq!(status("partly.test", "/staff/x", None).await, 403);
    assert_eq!(status("partly.test", "/staff/x", Some(ada)).await, 200);
    assert_eq!(status("partly.test", "/staff/x", Some(eve)).await, 403);
    assert_eq!(status("partly.test", "/guests/x", Some(eve)).await, 200);
    assert_eq!(status("partly.test", "/guests/x", Some(ada)).await, 403);
    assert_eq!(status("partly.test", "/both/x", Some(ada)).await, 200);
    assert_eq!(status("partly.test", "/both/x", Some(eve)).await, 200);
    assert_eq!(status("partly.test", "/both/x", None).await, 403);

    // What says to an upstream which certificate was shown is the proxy's
    // word alone: a client cannot say it for itself, on a path that asks
    // for a certificate, on another path of such a site, or on a site that
    // asks for none, which may have the same upstream.
    let claims = |named: &'static str, path: &'static str, client: Option<&'static Client>| Ask {
        claims: Some(":Zm9yZ2Vk:"),
        ..ask(named, path, client)
    };
    let (_, reply) = claims("closed.test", "/", Some(ada)).send().await;
    let seen = reply.body.to_ascii_lowercase();
    assert_eq!(reply.status, 200);
    assert!(seen.contains(&ada.header.to_ascii_lowercase()), "{seen}");
    assert!(!seen.contains("zm9yz2vk"), "{seen}");
    assert_eq!(seen.matches("client-cert").count(), 1, "{seen}");
    for (site, path, client) in [
        ("partly.test", "/", None),
        ("partly.test", "/staff/x", Some(ada)),
        ("open.test", "/", None),
    ] {
        let (_, reply) = claims(site, path, client).send().await;
        assert_eq!(reply.status, 200);
        let seen = reply.body.to_ascii_lowercase();
        assert!(!seen.contains("client-cert"), "{site}{path}: {seen}");
    }

    // A request for a site that asks, on a connection that was made for
    // another site: without a certificate the client is told to come on a
    // connection of its own, where a browser will ask its user for one. A
    // certificate that the site takes is taken on any connection.
    let elsewhere = |client: Option<&'static Client>| Ask {
        host: Some("closed.test"),
        ..ask("open.test", "/", client)
    };
    let (_, reply) = elsewhere(None).send().await;
    assert_eq!(
        (reply.status, reply.body.as_str()),
        (421, "Misdirected request\n")
    );
    assert_eq!(elsewhere(Some(eve)).send().await.1.status, 421);
    assert_eq!(elsewhere(Some(ada)).send().await.1.status, 200);

    // The log says whose certificate it was, and why a request was refused.
    eventually("the log", || async {
        proxy.log().contains("on a connection made for open.test")
    })
    .await;
    let log = proxy.log();
    let line = |needle: &str| {
        log.lines()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no {needle} in {log}"))
            .to_string()
    };
    let good = line("\"client_cert\":\"CN=ada\"");
    assert!(
        good.contains("\"host\":\"closed.test\"") && good.contains("\"status\":200"),
        "{good}"
    );
    let none = line("\"refused\":\"the client showed no certificate\"");
    assert!(none.contains("\"status\":403"), "{none}");
    line(
        "\"refused\":\"the client's certificate is not taken: no authority that the site names has signed it\"",
    );
    let misdirected = line(
        "\"refused\":\"the client showed no certificate, on a connection made for open.test\"",
    );
    assert!(misdirected.contains("\"status\":421"), "{misdirected}");

    // A certificate is taken back: the list is read again with a reload,
    // and from then on its holder is refused.
    write(proxy.dir.path(), "staff.crl", &staff.took_back(&[11]));
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(ok, "{output}");
    assert_eq!(status("closed.test", "/", Some(ada)).await, 403);
    assert_eq!(status("closed.test", "/", Some(bob)).await, 200);
    // The line that names no list still takes it.
    assert_eq!(status("partly.test", "/staff/x", Some(ada)).await, 200);
    eventually("the log", || async {
        proxy
            .log()
            .contains("\"refused\":\"the client's certificate is not taken: it was taken back\"")
    })
    .await;

    // A file that cannot be used is refused whole, and what is running
    // goes on as it was.
    write(proxy.dir.path(), "staff.crl", "not a list\n");
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(!ok && output.contains("staff.crl"), "{output}");
    assert_eq!(status("closed.test", "/", Some(ada)).await, 403);
    assert_eq!(status("closed.test", "/", Some(bob)).await, 200);
    write(proxy.dir.path(), "staff.crl", &staff.took_back(&[11]));

    // More lines for the authorities that the port asks for already are
    // taken up by a reload.
    std::fs::write(
        &proxy.config,
        config(" client_cert /staff/* signed by staff.pem\n"),
    )
    .unwrap();
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(ok, "{output}");
    assert_eq!(status("open.test", "/", None).await, 200);
    assert_eq!(status("open.test", "/staff/x", None).await, 403);
    assert_eq!(status("open.test", "/staff/x", Some(bob)).await, 200);
    // A line for an authority that it did not ask for is not: clients that
    // were here before would not be asked, and would be refused.
    write(
        proxy.dir.path(),
        "others.pem",
        &Authority::new("others").pem,
    );
    std::fs::write(&proxy.config, config(" client_cert signed by others.pem\n")).unwrap();
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(!ok, "{output}");
    assert_eq!(
        output,
        format!(
            "clients of port {https} would be asked for a certificate from CN=others, which those that connected lately were not, and their TLS sessions are taken up as they were; restart to apply this config\n"
        )
    );
    assert_eq!(status("open.test", "/", None).await, 200);
    assert_eq!(status("open.test", "/staff/x", Some(bob)).await, 200);
}

/// The first line that asks for certificates on a port is taken up by a
/// restart, not by a reload.
#[tokio::test]
async fn the_first_line_on_a_port_takes_a_restart() {
    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let staff = Authority::new("staff");
    write(dir.path(), "staff.pem", &staff.pem);
    let ada: &'static Client = Box::leak(Box::new(staff.signs("ada", 1)));
    let config = |asks: &str| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n\
             site.test {{\n tls internal\n{asks} reverse_proxy :{}\n}}\n",
            upstream.port
        )
    };
    let mut proxy = Proxy::start_in(dir, &config(""), https, &[]);
    let status = |client: Option<&'static Client>| async move {
        let ask = Ask {
            port: https,
            named: "site.test",
            host: None,
            path: "/",
            client,
            claims: None,
        };
        ask.send().await.1.status
    };
    assert_eq!(status(None).await, 200);
    // The command reaches the proxy through a socket that the proxy makes
    // a moment after its ports are open.
    let socket = proxy.socket();
    eventually("the socket of the reload command", || async {
        socket.exists()
    })
    .await;

    std::fs::write(&proxy.config, config(" client_cert signed by staff.pem\n")).unwrap();
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(
        !ok && output.contains("would be asked for a certificate from CN=staff")
            && output.ends_with("restart to apply this config\n"),
        "{output}"
    );
    assert_eq!(status(None).await, 200);
    // After the restart everybody is asked, and held to it.
    proxy.restart(https);
    assert_eq!(status(None).await, 403);
    assert_eq!(status(Some(ada)).await, 200);
    // Taking the line away again is a matter of a reload.
    std::fs::write(&proxy.config, config("")).unwrap();
    eventually("the socket of the reload command", || async {
        socket.exists()
    })
    .await;
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(ok, "{output}");
    assert_eq!(status(None).await, 200);
}
