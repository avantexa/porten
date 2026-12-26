//! A key that a proxy which asks to take over has to show it has.
//!
//! The control socket lets in its own user only, and in its own directory.
//! Where a pod may choose its user, as in a cluster, a pod of another
//! namespace that runs as the proxy's and sees the host's directory asks
//! for the sockets as a proxy would, and is given every client. A directory mounted to be read only is
//! enough for that: a socket is connected to, not written. So where
//! `handover_key` is set, a proxy hands over only to one that proves it has
//! the same key: one kept where only the proxy's pods look, apart from the
//! sockets.
//!
//! The proof is a word in the line that asks, `proof <time>.<nonce>.<mac>`:
//! a keyed hash of the line, the time and a nonce. A proxy from before this
//! takes no notice of the word. A line is good for a minute, and once.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

/// The word before the proof.
pub const WORD: &str = "proof";

/// How far from now the time of a proof may be, in seconds.
const FRESH: u64 = 60;

/// The fewest bytes a key may have.
const SHORTEST: usize = 16;

static KEY: Mutex<Option<hmac::Key>> = Mutex::new(None);

/// The proofs that were taken, with their times, for a proof to be good
/// once.
static TAKEN: Mutex<VecDeque<(u64, String)>> = Mutex::new(VecDeque::new());

/// Takes the key from `file`, or makes one there if there is none: the
/// first proxy to start makes it, and those after it read it. Without a
/// file, a proxy hands over to its own user, as before: but not to
/// another pod of a cluster (see `takeover::keyless`). Read when the
/// proxy starts, and only then: a change to it takes a restart.
pub fn load(file: Option<&Path>) -> Result<(), String> {
    let key = match file {
        Some(file) => Some(hmac::Key::new(hmac::HMAC_SHA256, &read_or_make(file)?)),
        None => None,
    };
    *KEY.lock().unwrap() = key;
    Ok(())
}

/// Takes the key from `file`, which has to be there: for a command, which
/// makes none.
pub fn load_existing(file: &Path) -> Result<(), String> {
    *KEY.lock().unwrap() = Some(existing(file)?);
    Ok(())
}

fn existing(file: &Path) -> Result<hmac::Key, String> {
    let key = read(file).map_err(|e| format!("handover_key {}: {e}", file.display()))??;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &key))
}

fn read_or_make(file: &Path) -> Result<Vec<u8>, String> {
    let failed = |e: io::Error| format!("handover_key {}: {e}", file.display());
    match read(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        other => return other.map_err(failed)?,
    }
    // Made aside and linked into place, which fails if another proxy made
    // one meanwhile: then that one is read. Nobody reads half a key.
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| format!("handover_key {}: no random bytes", file.display()))?;
    // Named by a nonce, not by the process: in a container that is 1
    // every time, and one left by a crash would be in the way for good.
    let mut nonce = [0u8; 8];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| format!("handover_key {}: no random bytes", file.display()))?;
    let aside = file.with_extension(format!("{}.new", hex(&nonce)));
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&aside)
            .map_err(failed)?;
        made.write_all(format!("{}\n", hex(&bytes)).as_bytes())
            .and_then(|()| made.sync_all())
            .map_err(failed)?;
    }
    let linked = std::fs::hard_link(&aside, file);
    let _ = std::fs::remove_file(&aside);
    match linked {
        Ok(()) => log::info!("a hand-over key was made in {}", file.display()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(failed(e)),
    }
    read(file).map_err(failed)?
}

/// The key in `file`: what it holds, without the blanks around it. One
/// that others may read is no secret, and one that is short is guessed.
fn read(file: &Path) -> io::Result<Result<Vec<u8>, String>> {
    use std::os::unix::fs::MetadataExt;
    let mut opened = std::fs::File::open(file)?;
    let mode = opened.metadata()?.mode();
    if mode & 0o007 != 0 {
        return Ok(Err(format!(
            "handover_key {}: others may read it or write to it (mode {:o}): it is to be the proxy's alone",
            file.display(),
            mode & 0o7777
        )));
    }
    let mut key = Vec::new();
    opened.read_to_end(&mut key)?;
    let key = key.trim_ascii().to_vec();
    if key.len() < SHORTEST {
        return Ok(Err(format!(
            "handover_key {}: holds {} bytes, fewer than {SHORTEST}",
            file.display(),
            key.len()
        )));
    }
    Ok(Ok(key))
}

/// The line that asks to take over, `line` as it would be, with the proof
/// in it where a key is set: before the pod it names, which ends the line.
/// And the proof's time and nonce, by which the answer proves it too.
pub fn proven(line: &str) -> (String, Option<String>) {
    proven_with(key().as_ref(), line)
}

fn proven_with(key: Option<&hmac::Key>, line: &str) -> (String, Option<String>) {
    let (Some(key), Some(token)) = (key, token()) else {
        return (line.to_string(), None);
    };
    let line = line.trim_end_matches('\n');
    let (head, pod) = split_pod(line);
    let mac = hmac::sign(key, &signed(ASKS, &format!("{head}{pod}"), &token));
    let line = format!("{head} {WORD} {token}.{}{pod}\n", hex(mac.as_ref()));
    (line, Some(token))
}

/// Whether this proxy has a key.
pub fn set() -> bool {
    key().is_some()
}

/// Says why `asked`, what came after `takeover `, does not prove it has
/// the key, where one is set; else the proof's time and nonce, if there is
/// a key, for the answer to prove it too.
pub fn check(asked: &str) -> Result<Option<String>, &'static str> {
    check_with(key().as_ref(), asked)
}

fn check_with(key: Option<&hmac::Key>, asked: &str) -> Result<Option<String>, &'static str> {
    let Some(key) = key else {
        return Ok(None);
    };
    let words: Vec<&str> = asked.trim_end().split(' ').collect();
    let at = (words.iter().position(|word| *word == WORD)).ok_or(NO_KEY)?;
    let proof = words.get(at + 1).ok_or(NO_KEY)?;
    let rest: Vec<&str> = (words.iter().enumerate())
        .filter(|(n, _)| *n != at && *n != at + 1)
        .map(|(_, word)| *word)
        .collect();
    let line = format!("takeover {}", rest.join(" "));
    verified(key, ASKS, &line, proof).map(Some)
}

/// The first line of the answer to one that proved it has the key, `first`
/// as it would be, with a proof of this proxy's own in it: of that line and
/// of the time and nonce it was asked with, before the pod it names.
pub fn answered(first: &str, token: Option<&str>) -> String {
    answered_with(key().as_ref(), first, token)
}

fn answered_with(key: Option<&hmac::Key>, first: &str, token: Option<&str>) -> String {
    let (Some(key), Some(token)) = (key, token) else {
        return first.to_string();
    };
    let (head, pod) = split_pod(first);
    let mac = hmac::sign(key, &signed(ANSWERS, &format!("{head}{pod}"), token));
    format!("{head} {WORD} {}{pod}", hex(mac.as_ref()))
}

/// The first line of an answer to `token`, the time and nonce this proxy
/// asked with, without its proof, if it proves that the running proxy has
/// the key. Where none is set, the line as it is.
pub fn answer_proven(first: &str, token: Option<&str>) -> Result<String, &'static str> {
    answer_proven_with(key().as_ref(), first, token)
}

fn answer_proven_with(
    key: Option<&hmac::Key>,
    first: &str,
    token: Option<&str>,
) -> Result<String, &'static str> {
    let Some(key) = key else {
        return Ok(first.to_string());
    };
    let no = "the running proxy does not show that it has the hand-over key";
    let token = token.ok_or(no)?;
    let (head, pod) = split_pod(first);
    let (head, mac) = head.rsplit_once(&format!(" {WORD} ")).ok_or(no)?;
    let mac = unhex(mac).ok_or(no)?;
    let line = format!("{head}{pod}");
    hmac::verify(key, &signed(ANSWERS, &line, token), &mac).map_err(|_| no)?;
    Ok(line)
}

/// The line that comes before a command, where a key is set: the proof
/// that whoever sends the command has it.
pub fn command_proof(command: &str) -> Option<String> {
    command_proof_with(key().as_ref(), command)
}

fn command_proof_with(key: Option<&hmac::Key>, command: &str) -> Option<String> {
    let (key, token) = (key?, token()?);
    let mac = hmac::sign(key, &signed(COMMANDS, command, &token));
    Some(format!("{WORD} {token}.{}", hex(mac.as_ref())))
}

/// Whether a command needs no key: whether this proxy is ready says
/// nothing that is not known, and is asked by probes, from proxies from
/// before there was a key too; asking to take over proves the key itself.
pub fn needs_no_key(command: &str) -> bool {
    matches!(
        command.split(' ').next().unwrap_or(""),
        "ready" | "takeover"
    )
}

/// Says why `command` is refused where a key is set, `proof` being the
/// line that came before it, if one did.
pub fn command_refused(command: &str, proof: Option<&str>) -> Option<&'static str> {
    command_refused_with(key().as_ref(), command, proof)
}

fn command_refused_with(
    key: Option<&hmac::Key>,
    command: &str,
    proof: Option<&str>,
) -> Option<&'static str> {
    let key = key?;
    if needs_no_key(command) {
        return None;
    }
    let no = Some(NO_KEY_FOR_COMMANDS);
    let Some(proof) = proof.and_then(|line| line.strip_prefix(&format!("{WORD} "))) else {
        return no;
    };
    verified(key, COMMANDS, command, proof).err()
}

/// What a keyed hash is for, which is part of what it is of: so that one
/// made for one thing proves nothing of another.
const ASKS: &str = "porten hand-over";
const ANSWERS: &str = "porten hand-over answer";
const COMMANDS: &str = "porten command";

const NO_KEY: &str = "it hands over only to a proxy that has its hand-over key";
const NO_KEY_FOR_COMMANDS: &str =
    "this proxy takes commands only from whoever has its hand-over key";

fn key() -> Option<hmac::Key> {
    KEY.lock().unwrap().clone()
}

/// A line and the pod it names at its end, if it does.
fn split_pod(line: &str) -> (&str, String) {
    match line.split_once(" pod ") {
        Some((head, pod)) => (head, format!(" pod {pod}")),
        None => (line, String::new()),
    }
}

/// The time and a nonce, for a proof to be fresh and good once. None where
/// the system has no random bytes to give: then nothing is proven.
fn token() -> Option<String> {
    let mut nonce = [0u8; 16];
    SystemRandom::new().fill(&mut nonce).ok()?;
    Some(format!("{}.{}", now(), hex(&nonce)))
}

/// Checks a proof, `<time>.<nonce>.<mac>`, of `line` for `purpose`: that it
/// was made with the key, is fresh, and was not taken before. Returns its
/// time and nonce.
fn verified(
    key: &hmac::Key,
    purpose: &str,
    line: &str,
    proof: &str,
) -> Result<String, &'static str> {
    let no = match purpose {
        ASKS => NO_KEY,
        _ => NO_KEY_FOR_COMMANDS,
    };
    let (token, mac) = proof.rsplit_once('.').ok_or(no)?;
    let (time, _nonce) = token.split_once('.').ok_or(no)?;
    let (Ok(time), Some(mac)) = (time.parse::<u64>(), unhex(mac)) else {
        return Err(no);
    };
    hmac::verify(key, &signed(purpose, line, token), &mac).map_err(|_| no)?;
    let now = now();
    if time.abs_diff(now) > FRESH {
        return Err("its proof of the hand-over key is out of date");
    }
    let mut taken = TAKEN.lock().unwrap();
    while taken
        .front()
        .is_some_and(|(at, _)| at.abs_diff(now) > 2 * FRESH)
    {
        taken.pop_front();
    }
    if taken.iter().any(|(_, seen)| seen == token) {
        return Err("its proof of the hand-over key was used before");
    }
    taken.push_back((time, token.to_string()));
    Ok(token.to_string())
}

/// What a keyed hash is of: what it is for, the line, and its time and
/// nonce.
fn signed(purpose: &str, line: &str, token: &str) -> Vec<u8> {
    format!("{purpose}\n{line}\n{token}").into_bytes()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key of a file made in a fresh directory: the process's own key
    /// is left alone, which other tests hand over with.
    fn made() -> (tempfile::TempDir, hmac::Key) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("handover.key");
        let key = hmac::Key::new(hmac::HMAC_SHA256, &read_or_make(&file).unwrap());
        (dir, key)
    }

    #[test]
    fn a_key_is_made_once_and_read_after() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("handover.key");
        let first = read_or_make(&file).unwrap();
        let made = std::fs::read_to_string(&file).unwrap();
        assert_eq!(made.trim().len(), 64);
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(read_or_make(&file).unwrap(), first);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), made);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(existing(&file).is_ok());
        // One that others may read, or a short one, is refused; one that
        // is not there is not made for a command.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            read_or_make(&file)
                .unwrap_err()
                .contains("others may read it")
        );
        std::fs::write(&file, "short").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_or_make(&file).unwrap_err().contains("fewer than 16"));
        // As a Secret is mounted: the group's to read, through a link.
        let real = dir.path().join("..data");
        std::fs::write(&real, "0123456789abcdef0123456789abcdef\n").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o440)).unwrap();
        let linked = dir.path().join("key");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        assert!(existing(&linked).is_ok());
        assert!(existing(&dir.path().join("none")).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn both_ends_prove_the_key_and_commands_too() {
        let ((_a, mine), (_b, other)) = (made(), made());
        let (mine, other) = (Some(&mine), Some(&other));
        let (theirs, _) = proven_with(other, "takeover 2 42 state tunnels back pod p-2\n");
        let their_command = command_proof_with(other, "unban 192.0.2.1").unwrap();
        let (line, token) = proven_with(mine, "takeover 2 42 state tunnels back pod p-2\n");
        assert!(line.ends_with(" pod p-2\n"), "{line}");
        assert!(line.contains(" back proof "), "{line}");
        let asked = |line: &str| {
            line.trim_end()
                .strip_prefix("takeover ")
                .unwrap()
                .to_string()
        };
        // What an older proxy reads of it is what it read before.
        let words = asked(&line);
        assert!(
            words
                .split(" pod ")
                .next()
                .unwrap()
                .split(' ')
                .any(|w| w == "back")
        );
        assert_eq!(check_with(mine, &words), Ok(token.clone()));
        assert_eq!(
            check_with(mine, &words),
            Err("its proof of the hand-over key was used before")
        );
        // Another key's, none, or one for another line, is no proof.
        assert_eq!(check_with(mine, &asked(&theirs)), Err(NO_KEY));
        assert_eq!(
            check_with(mine, "2 42 state tunnels back pod p-2"),
            Err(NO_KEY)
        );
        let (other_pod, _) = proven_with(mine, "takeover 2 42 state pod p-2\n");
        assert_eq!(
            check_with(mine, &asked(&other_pod).replace("p-2", "p-3")),
            Err(NO_KEY)
        );
        let (fewer, _) = proven_with(mine, "takeover 2 42 state tunnels pod p-2\n");
        assert_eq!(
            check_with(mine, &asked(&fewer).replace(" tunnels", "")),
            Err(NO_KEY)
        );
        assert_eq!(check_with(mine, "2 42 state proof"), Err(NO_KEY));
        assert_eq!(check_with(mine, "2 42 state proof 1.2.zz"), Err(NO_KEY));
        // The answer proves it back, to that token only.
        let first = answered_with(mine, "ok 4 state tunnels pod p-1", token.as_deref());
        assert!(
            first.ends_with(" pod p-1") && first.contains(" proof "),
            "{first}"
        );
        assert_eq!(
            answer_proven_with(mine, &first, token.as_deref()).as_deref(),
            Ok("ok 4 state tunnels pod p-1")
        );
        let (_, another) = proven_with(mine, "takeover 2 42 state\n");
        assert!(answer_proven_with(mine, &first, another.as_deref()).is_err());
        assert!(answer_proven_with(other, &first, token.as_deref()).is_err());
        assert!(answer_proven_with(mine, "ok 4 state tunnels pod p-1", token.as_deref()).is_err());
        assert!(
            answer_proven_with(mine, &first.replace("ok 4", "ok 5"), token.as_deref()).is_err()
        );
        // A command comes with its proof, once; `ready` needs none.
        let proof = command_proof_with(mine, "unban 192.0.2.1").unwrap();
        assert_eq!(
            command_refused_with(mine, "unban 192.0.2.1", Some(&proof)),
            None
        );
        assert!(command_refused_with(mine, "unban 192.0.2.1", Some(&proof)).is_some());
        let proof = command_proof_with(mine, "unban 192.0.2.1").unwrap();
        assert!(command_refused_with(mine, "unban 192.0.2.2", Some(&proof)).is_some());
        assert!(command_refused_with(mine, "config", None).is_some());
        assert!(command_refused_with(mine, "unban 192.0.2.1", Some(&their_command)).is_some());
        assert_eq!(command_refused_with(mine, "ready", None), None);
        assert_eq!(command_refused_with(mine, "ready p-2", None), None);
        // Without a key, all is as it was.
        assert_eq!(
            proven_with(None, "takeover 1 42 state\n").0,
            "takeover 1 42 state\n"
        );
        assert_eq!(check_with(None, "1 42 state"), Ok(None));
        assert_eq!(answered_with(None, "ok 4", None), "ok 4");
        assert_eq!(
            answer_proven_with(None, "ok 4", None).as_deref(),
            Ok("ok 4")
        );
        assert_eq!(command_proof_with(None, "config"), None);
        assert_eq!(command_refused_with(None, "config", None), None);
    }
}
