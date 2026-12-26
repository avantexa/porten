//! A simple reverse proxy with automatic HTTPS. The program is this library
//! plus a three-line `main`; a custom build adds plugins before starting
//! it (see [`plugin`]).

mod access;
mod activation;
mod admin;
mod attack;
mod blocks;
mod cache;
mod canary;
mod challenge;
mod client;
mod client_cert;
mod config;
mod container;
mod delay;
mod docker;
mod docker_gate;
mod drain;
mod fastcgi;
mod files;
mod forward_auth;
mod gate;
mod gateway;
mod geo;
mod goodbye;
mod grpc;
mod handover_key;
mod head;
mod headers;
mod hello;
mod http3;
mod ingress;
mod kube;
mod leave;
mod limits;
mod linger;
mod logger;
mod memory;
mod metrics;
mod mirror;
mod mmdb;
mod pages;
mod path;
mod placeholders;
pub mod plugin;
mod prior;
mod protect;
mod provider;
mod proxy;
mod proxy_protocol;
mod relay;
mod reload;
mod replicas;
mod router;
mod security;
mod server;
mod shut;
mod sockets;
mod srv;
mod state;
mod sticky;
mod stop;
mod stopper;
mod takeback;
mod takeover;
mod tls;
mod top;
mod trace;
mod tunnel;
mod udp;
mod upgrade;
mod upstream;
mod upstream_tls;
mod web;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use config::Config;

/// Freed blocks of the sizes a request takes are kept per thread: see
/// [`blocks`].
#[global_allocator]
static MEMORY: blocks::Kept = blocks::Kept;

/// What `--version` says: the version, and after it the commit the binary
/// was built from, where the build was told it in `PORTEN_COMMIT`, as the
/// build of a release is (`tools/release-build.sh`).
fn version() -> &'static str {
    const VERSION: &str = env!("CARGO_PKG_VERSION");
    match option_env!("PORTEN_COMMIT") {
        Some(commit) if !commit.is_empty() => {
            Box::leak(format!("{VERSION} ({commit})").into_boxed_str())
        }
        _ => VERSION,
    }
}

#[derive(Parser)]
#[command(version = version(), about = "A simple reverse proxy with automatic HTTPS")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the proxy in the foreground
    Run {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
        /// Reload when the config file or a certificate file it names changes
        #[arg(short, long)]
        watch: bool,
        /// Take over from the proxy that runs, with no moment in which
        /// nobody listens: this one listens on that one's sockets, and
        /// that one finishes what it has and leaves
        #[arg(long)]
        replace: bool,
    },
    /// Have the running proxy start the one that replaces it, from the
    /// program it was started as, which may be a new version by now: with
    /// no moment in which nobody listens
    Upgrade {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Tell the running proxy to load the config file again
    Reload {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Print the config that the running proxy runs, with its imports
    /// resolved and what it made of the cluster's Ingresses and Gateways
    ShowConfig {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Print the bans in force and how often each site's rules applied,
    /// as JSON
    Security {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Show what the requests of the moment have in common: the clients,
    /// networks, fingerprints, paths and User-Agents that most of them have
    Top {
        /// What to count by, with more rows: client, subnet, fingerprint,
        /// asn, country, host, folder, path or agent. All of them without
        what: Option<String>,
        /// How far back: 10s, 1m or 10m
        #[arg(short, long, default_value = "1m")]
        window: String,
        /// How many values of each kind: 5 of each, or 20 of one
        #[arg(short, long)]
        rows: Option<usize>,
        /// As JSON
        #[arg(long)]
        json: bool,
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Drop every response that the cache keeps
    Purge {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Take a site down for maintenance or bring it back; without
    /// arguments, say which sites are down
    Maintenance {
        /// on or off
        state: Option<String>,
        /// The site, by its first address as the config writes it
        site: Option<String>,
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Lift the bans of a client
    Unban {
        /// The client's address
        address: std::net::IpAddr,
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Exit with success if the running proxy is to be sent clients: for a
    /// probe. Only the proxy in this very container counts
    Ready {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Make a directory the proxy's own, for its sockets: for a container
    /// that runs as root before the proxy does, where the directory comes
    /// from the host. Run as root with CAP_CHOWN and no other
    PrepareSockets {
        /// The directory, as the container sees it
        dir: PathBuf,
        /// The user and group the proxy runs as, by number: 61443:61443
        #[arg(long)]
        user: String,
        /// The user and group it ran as before, by number: a directory that
        /// is theirs alone is given to the proxy's user
        #[arg(long)]
        from: Option<String>,
    },
    /// Pass on to Docker's socket the calls that sites from labels read,
    /// and refuse every other: for the proxy to be given in place of the
    /// socket itself
    DockerGate {
        /// Where to listen: the path of a Unix socket, or an address and
        /// port of TCP
        #[arg(long)]
        listen: String,
        /// Docker's socket
        #[arg(long, default_value = "/var/run/docker.sock")]
        docker: PathBuf,
    },
    /// Check the config file and exit
    Validate {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
    /// Read a password from standard input and print its hash for basic_auth
    HashPassword,
    /// Print the root certificate that signs "tls internal" sites, for
    /// clients to trust
    RootCert {
        /// Path to the config file
        #[arg(short, long, default_value = config::DEFAULT_FILE)]
        config: PathBuf,
    },
}

/// Reads and validates a config file. Errors are ready to print, prefixed
/// with the file name.
fn load(path: &Path) -> Result<Config, String> {
    config::source::load(path)
}

fn hash_password() -> Result<(), String> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        eprintln!("Enter the password (it will be shown as you type):");
    }
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the password: {e}"))?;
    let password = line.trim_end_matches(['\r', '\n']);
    if password.is_empty() {
        return Err("the password is empty".into());
    }
    println!("{}", access::hash_password(password)?);
    Ok(())
}

/// Prints the root certificate of the local authority, creating the
/// authority if the proxy has not done so yet.
fn root_cert(config: &Config) -> Result<(), String> {
    let storage = tls::storage::open(&config.global)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start: {e}"))?;
    let ca = runtime.block_on(tls::local_ca::LocalCa::load_or_create(storage.as_ref()))?;
    print!("{}", ca.root_pem);
    Ok(())
}

/// The whole program: reads the command line and does what it says. A
/// custom build registers its plugins and then calls this.
pub fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Run {
            config,
            watch,
            replace,
        } => {
            // What this was started as is what an upgrade starts again.
            upgrade::remember();
            let file = provider::FileProvider::new(config, watch);
            let ran = server::run(
                Arc::new(docker::Provider::new(ingress::Provider::new(file))),
                replace,
            );
            if ran.is_ok() {
                takeover::stay_until_stopped();
            }
            ran
        }
        Command::Upgrade { config } => load(&config)
            .and_then(|c| reload::ask(&c, "upgrade"))
            .map(|said| print!("{}: upgraded: {said}", config.display())),
        // Validating first means a typo is reported here, with its line
        // number, instead of only in the proxy's log.
        Command::Reload { config } => load(&config)
            .and_then(|c| reload::ask(&c, "reload"))
            .map(|_| println!("{}: reloaded", config.display())),
        Command::ShowConfig { config } => load(&config)
            .and_then(|c| reload::ask(&c, "config"))
            .map(|running| print!("{running}")),
        Command::Security { config } => load(&config)
            .and_then(|c| reload::ask(&c, "security"))
            .map(|report| print!("{report}")),
        Command::Top {
            what,
            window,
            rows,
            json,
            config,
        } => {
            let rows = rows.unwrap_or(if what.is_some() { 20 } else { 5 });
            let what = what.as_deref().unwrap_or("all");
            let form = if json { "json" } else { "text" };
            // One line, as every command is: a word that is none of those
            // counted by is told so by the proxy.
            match [what, &window]
                .iter()
                .any(|word| word.contains(char::is_whitespace))
            {
                true => Err(format!(
                    "\"{what} {window}\" is not what to count by and how far back"
                )),
                false => load(&config)
                    .and_then(|c| reload::ask(&c, &format!("top {what} {window} {rows} {form}")))
                    .map(|report| print!("{report}")),
            }
        }
        Command::Purge { config } => load(&config)
            .and_then(|c| reload::ask(&c, "purge"))
            .map(|dropped| print!("{dropped}")),
        Command::Maintenance {
            state,
            site,
            config,
        } => {
            let asked = match (state.as_deref(), site) {
                (None, None) => Ok("maintenance".to_string()),
                (Some(state @ ("on" | "off")), Some(site)) => {
                    Ok(format!("maintenance {state} {site}"))
                }
                _ => Err("usage: porten maintenance [on | off <site>]".to_string()),
            };
            asked
                .and_then(|asked| load(&config).and_then(|c| reload::ask(&c, &asked)))
                .map(|said| println!("{}", said.trim_end()))
        }
        Command::Unban { address, config } => load(&config)
            .and_then(|c| reload::ask(&c, &format!("unban {address}")))
            .map(|_| println!("the bans of {address} were lifted")),
        Command::Ready { config } => load(&config)
            .and_then(|c| reload::ask_own(&c, "ready"))
            .map(|said| println!("{said}")),
        Command::PrepareSockets { dir, user, from } => {
            sockets::prepare(&dir, &user, from.as_deref()).map(|said| println!("{said}"))
        }
        Command::DockerGate { listen, docker } => docker_gate::run(&listen, docker),
        // With what a start reads besides: a config that names a file
        // that is no database of addresses, or asks for one and names
        // none, is one that does not start.
        Command::Validate { config } => load(&config).and_then(|c| {
            for (_, note) in geo::load(&c)?.notes() {
                eprintln!("warning: {note}");
            }
            println!("{}: valid ({} site(s))", config.display(), c.sites.len());
            Ok(())
        }),
        Command::HashPassword => hash_password(),
        Command::RootCert { config } => load(&config).and_then(|c| root_cert(&c)),
    };
    // What the log has not been given yet, as far as it takes it now.
    logger::finish();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
