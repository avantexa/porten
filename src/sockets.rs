//! Where the process keeps its own sockets: the one that commands reach it
//! through, those that HTTP/3 requests are handed to its workers on, and
//! the place Pingora looks for a successor at.
//!
//! They used to lie in the storage directory, and that one may be shared:
//! proxies on several machines keep their certificates in one directory so
//! that each has them. A socket is a thing of one machine. With the name
//! the same for all, each proxy that started took the sockets of the one
//! before from under it, and the commands reached at most the last.
//!
//! What others do:
//!
//! - tmux keeps its socket in `/tmp/tmux-<uid>`, and refuses a directory
//!   there that is not its user's alone.
//! - GnuPG moved its sockets out of the home directory, which is often on a
//!   network filesystem, to `/run/user/<uid>/gnupg`, with a directory named
//!   by a hash of the home it is for where that is not the usual one.
//! - PostgreSQL names its socket by its port, so that several servers share
//!   one directory.
//! - A service under systemd is given `/run/<name>` (`RuntimeDirectory=`).
//!
//! So the sockets are in a directory on the machine itself, that only the
//! proxy's user can write to, in a directory of their own for each storage:
//!
//! 1. under `/run/porten`, if that is there and the proxy's own, as systemd
//!    or a volume makes it;
//! 2. else under `/tmp/porten-<uid>`, which is made if it can be;
//! 3. else in the storage directory, as before: where nothing else can be
//!    written, as in a container with a read-only root.
//!
//! The commands look in the same places in the same order. Nothing of this
//! goes by the environment, which a service and the shell of whoever asks
//! about it do not share.

use std::fs::File;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use crate::config::APP;

/// The socket that commands reach the proxy through.
pub const CONTROL: &str = "porten.sock";
/// What marks a directory of sockets as in use: its proxy holds a lock on
/// this file for as long as it lives.
const IN_USE: &str = "in-use";

/// Whether `path` is a directory of this user's that nobody else can put
/// anything in. A link to one is not: whoever made the link chose where it
/// leads.
fn ours(path: &Path, uid: u32) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|is| is.is_dir() && is.uid() == uid && is.mode() & 0o022 == 0)
}

/// The name of the directory for the sockets of the proxy that keeps its
/// things in `storage`: the same for the proxy and for the commands, and
/// another for each storage.
///
/// In Kubernetes, the namespace too, where the pod is told it
/// (`POD_NAMESPACE`): two installations whose pods share the host's
/// directory for sockets by mistake, as a manifest copied to a second
/// namespace has them, do not meet there.
fn name(storage: &Path) -> String {
    let namespace = std::env::var("POD_NAMESPACE")
        .ok()
        .filter(|namespace| crate::kube::is_name(namespace));
    name_in(storage, namespace.as_deref())
}

fn name_in(storage: &Path, namespace: Option<&str>) -> String {
    let storage = std::fs::canonicalize(storage).unwrap_or_else(|_| storage.to_path_buf());
    let mut named = storage.as_os_str().as_encoded_bytes().to_vec();
    if let Some(namespace) = namespace {
        named.extend_from_slice(b"\0namespace ");
        named.extend_from_slice(namespace.as_bytes());
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &named);
    digest.as_ref()[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Makes `dir` the proxy's own for its sockets: its user's, and nobody
/// else's to look into or write to. For a container that runs as root
/// before the proxy does, with a directory from the host, which whatever
/// runs containers makes as root's and open to all to read.
///
/// Only a directory that is root's, or the proxy's already, is taken: one
/// that is someone else's is theirs. It is opened once, not by following
/// a link, and everything is done to what was opened, so that nothing can
/// be put in its place between a look and a change. The mode comes first
/// and the owner second: root changes the mode of what is root's without
/// more, and needs CAP_CHOWN for the owner, and nothing else.
///
/// `from` is a user the proxy ran as before, whose directory is given to
/// the new one, as it is: one that is that user's alone. The proxy of the
/// old user may still use it, and keeps its own directory in it, which
/// root without more capabilities than CHOWN cannot look into: the new
/// proxy keeps its sockets beside it (see `place_in`).
pub fn prepare(dir: &Path, user: &str, from: Option<&str>) -> Result<String, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let (uid, gid) = user_of(user)?;
    let from = from.map(user_of).transpose()?.map(|(from, _)| from);
    if from == Some(uid) {
        return Err("--from is the user the proxy ran as before, not the one it runs as".into());
    }
    if !dir.is_absolute() || dir.parent().is_none() {
        return Err(format!(
            "{}: the directory has to be named in full, and not be /",
            dir.display()
        ));
    }
    let failed = |e: std::io::Error| format!("{}: {e}", dir.display());
    let open = |only_a_path: bool| {
        // Opened as a path alone, a directory is looked at without being
        // read, which root without CAP_DAC_OVERRIDE may not do to one of
        // another user's that is closed to others, as the proxy's is.
        #[cfg(target_os = "linux")]
        let path = if only_a_path { libc::O_PATH } else { 0 };
        #[cfg(not(target_os = "linux"))]
        let path = {
            let _ = only_a_path;
            0
        };
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | path)
            .open(dir)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    format!("{}: not a directory, or a link to one", dir.display())
                }
                _ => failed(e),
            })
    };
    let looked = open(true)?;
    let is = looked.metadata().map_err(failed)?;
    if !is.is_dir() {
        return Err(format!("{}: not a directory", dir.display()));
    }
    let private = is.mode() & 0o077 == 0;
    match is.uid() {
        owner if owner == uid && private => {
            return Ok(format!(
                "{} is the proxy's already ({uid}:{}), and nobody else's",
                dir.display(),
                is.gid()
            ));
        }
        owner if owner == uid => {
            return Err(format!(
                "{} is the proxy's, and others may look into it or write to it (mode {:o}): that is for whoever made it so to undo",
                dir.display(),
                is.mode() & 0o7777
            ));
        }
        0 => {}
        owner if Some(owner) == from && private => return hand_over(dir, &looked, uid, gid),
        owner if Some(owner) == from => {
            return Err(format!(
                "{} is the user's that the proxy ran as before, and others may look into it or write to it (mode {:o}): it is left alone",
                dir.display(),
                is.mode() & 0o7777
            ));
        }
        owner => {
            return Err(format!(
                "{} belongs to user {owner}, which is neither root nor the proxy's user: it is left alone",
                dir.display()
            ));
        }
    }
    // Root's: opened again to be changed, which takes reading it, and only
    // if it is the very directory that was looked at.
    let opened = open(false)?;
    let again = opened.metadata().map_err(failed)?;
    if (again.dev(), again.ino()) != (is.dev(), is.ino()) {
        return Err(format!(
            "{}: another directory was put in its place meanwhile: it is left alone",
            dir.display()
        ));
    }
    opened
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(failed)?;
    std::os::unix::fs::fchown(&opened, Some(uid), Some(gid)).map_err(|e| {
        let more = match e.raw_os_error() {
            Some(libc::EPERM) => " (this needs root with CAP_CHOWN)",
            _ => "",
        };
        format!(
            "{}: cannot give it to {uid}:{gid}: {e}{more}",
            dir.display()
        )
    })?;
    Ok(format!(
        "{} is the proxy's now ({uid}:{gid}), and nobody else's",
        dir.display()
    ))
}

/// Gives the directory that was `looked` at, of the user the proxy ran as
/// before and nobody else's, to the one it runs as now. Done to what was
/// opened, as a path alone, which root may open without reading it.
#[cfg(target_os = "linux")]
fn hand_over(dir: &Path, looked: &File, uid: u32, gid: u32) -> Result<String, String> {
    use nix::unistd::{Gid, Uid};
    let flags = nix::fcntl::AtFlags::AT_EMPTY_PATH | nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW;
    let owner = (Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)));
    nix::unistd::fchownat(looked, "", owner.0, owner.1, flags)
        .map_err(|e| format!("{}: cannot give it to {uid}:{gid}: {e}", dir.display()))?;
    Ok(format!(
        "{} is the proxy's now ({uid}:{gid}), from the user it ran as before",
        dir.display()
    ))
}

#[cfg(not(target_os = "linux"))]
fn hand_over(dir: &Path, _: &File, _: u32, _: u32) -> Result<String, String> {
    Err(format!(
        "{}: a directory is given from one user to another on Linux only",
        dir.display()
    ))
}

/// A user and group by number, `uid:gid`, neither of them root's.
fn user_of(user: &str) -> Result<(u32, u32), String> {
    let wrong = || format!("\"{user}\" is not a user and group by number, such as 61443:61443");
    let (uid, gid) = user.split_once(':').ok_or_else(wrong)?;
    let (uid, gid): (u32, u32) = (
        uid.parse().map_err(|_| wrong())?,
        gid.parse().map_err(|_| wrong())?,
    );
    if uid == 0 || gid == 0 {
        return Err("the proxy is not to run as root, nor in root's group".into());
    }
    Ok((uid, gid))
}

/// The directories on this machine that sockets may be kept under, the
/// preferred one first.
fn bases(root: &Path, uid: u32) -> [PathBuf; 2] {
    [
        root.join("run").join(APP),
        root.join("tmp").join(format!("{APP}-{uid}")),
    ]
}

fn uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Where the sockets of the proxy with this storage may be: for a command
/// to look, in this order.
pub fn places(storage: &Path) -> Vec<PathBuf> {
    places_under(Path::new("/"), storage, uid())
}

fn places_under(root: &Path, storage: &Path, uid: u32) -> Vec<PathBuf> {
    let name = name(storage);
    // Both names: the one a proxy chose when it started, beside one of
    // another user's, is its own still once that one is gone.
    let mut places: Vec<PathBuf> = (bases(root, uid).iter())
        .filter(|base| ours(base, uid))
        .flat_map(|base| [base.join(&name), base.join(format!("{name}-{uid}"))])
        .filter(|place| ours(place, uid))
        .collect();
    places.push(storage.to_path_buf());
    places
}

/// The directory the running proxy keeps its sockets in. It is chosen once,
/// when the proxy starts.
pub fn place(storage: &Path) -> PathBuf {
    static PLACE: OnceLock<PathBuf> = OnceLock::new();
    PLACE
        .get_or_init(|| {
            let _ = std::fs::create_dir_all(storage);
            let (place, in_use) = claim(Path::new("/"), storage, uid());
            // Held for as long as the process lives.
            std::mem::forget(in_use);
            place
        })
        .clone()
}

/// The directory for the sockets of the proxy with storage `name` under
/// `base`: by that name, unless a directory by that name is another
/// user's. That is one of the user the proxy ran as before, that the new
/// one can neither use nor clear away: then by the name and this user's.
fn place_in(base: &Path, name: &str, uid: u32) -> PathBuf {
    let place = base.join(name);
    match std::fs::symlink_metadata(&place) {
        Ok(is) if is.uid() != uid => base.join(format!("{name}-{uid}")),
        _ => place,
    }
}

/// Makes a directory that is this user's alone, or finds it made.
fn private(path: &Path, uid: u32) -> bool {
    let _ = std::fs::DirBuilder::new().mode(0o700).create(path);
    ours(path, uid)
}

/// How long a start waits for its turn in a directory. A proxy has it for
/// as long as it takes to make a directory and to look at the others, which
/// is no time at all: whoever keeps it longer is no proxy.
const TURN: Duration = Duration::from_secs(5);

/// And how long one that starts again to take the work back waits for it.
const TURN_TAKING_BACK: Duration = Duration::from_millis(200);

/// How often it asks meanwhile.
const TURN_ASKED: Duration = Duration::from_millis(20);

/// Waits for the turn that `turn` stands for, for at most `long`: whether
/// it was had. `None` where the system cannot say.
///
/// Whoever can open the file can keep the turn, with no more than leave to
/// read it: another container of the proxy's user that was given the
/// directory to look into, as the hand-over key is there to keep out. A
/// start that waited without an end would never serve, and a new pod that
/// had been handed the sockets by then would hold them and serve nobody
/// (found by the review of 2026-12-15).
fn turn_within(turn: &File, long: Duration) -> Option<bool> {
    let until = std::time::Instant::now() + long;
    loop {
        match turn.try_lock() {
            Ok(()) => return Some(true),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(_)) => return None,
        }
        if std::time::Instant::now() >= until {
            return Some(false);
        }
        std::thread::sleep(TURN_ASKED);
    }
}

/// Takes a directory for the sockets of the proxy with this storage, and
/// clears away those of proxies that are gone. Returns it with the lock
/// that says it is in use.
fn claim(root: &Path, storage: &Path, uid: u32) -> (PathBuf, Option<File>) {
    // One that takes the work back has no such time: its pod is not ready
    // until it serves, and a pod that is not ready for some seconds while
    // a new one is there is deleted, and the rollout goes on with what has
    // just ended. Its directory is there already, with nothing to clear
    // that another start could be making.
    let wait = match crate::takeback::came() {
        true => TURN_TAKING_BACK,
        false => TURN,
    };
    claim_within(root, storage, uid, wait)
}

/// [`claim`], waiting for its turn in a directory for at most `turn`.
fn claim_within(root: &Path, storage: &Path, uid: u32, wait: Duration) -> (PathBuf, Option<File>) {
    let name = name(storage);
    let [run, tmp] = bases(root, uid);
    // The one under /tmp is made here; the one under /run is someone's to
    // give.
    let _ = std::fs::DirBuilder::new().mode(0o700).create(&tmp);
    if !ours(&tmp, uid) && tmp.exists() {
        log::warn!(
            "{} is not this user's alone, so no sockets are kept there",
            tmp.display()
        );
    }
    for base in [run, tmp] {
        if !ours(&base, uid) {
            continue;
        }
        // One proxy at a time takes or clears a directory here, so that
        // none is cleared between being made and being marked as in use.
        // One that another user left here, as one the proxy ran as before
        // does, is locked all the same, read only: put away, it could be
        // the one that another proxy has just made and locked.
        // Never through a link, and nothing but a file: what the user
        // before left under that name could otherwise name any file of
        // this user's, to be made here, or keep a start waiting.
        let at = base.join("turn");
        let open = |write: bool| {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(!write)
                .write(write)
                .create(write)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&at)
        };
        let turn = open(true).or_else(|_| open(false));
        let denied =
            (turn.as_ref().err()).is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let turn = turn
            .ok()
            .filter(|turn| turn.metadata().is_ok_and(|is| is.is_file()));
        let Some(turn) = turn else {
            // There, and no file this user can open: left by whoever had
            // the directory before. A directory that cannot be made is
            // passed over without a word, as it always was, and so is a
            // file that could not be opened for want of something else.
            if at
                .symlink_metadata()
                .is_ok_and(|is| !is.is_file() || denied)
            {
                log::warn!(
                    "{} is no file that this user can open, which it is whenever a proxy of this user made it: no sockets are kept in {} until it is removed, and a proxy that looks for another there finds none",
                    at.display(),
                    base.display()
                );
            }
            continue;
        };
        match turn_within(&turn, wait) {
            Some(true) => {}
            // Without its turn, then. What the turn keeps apart is two
            // proxies that start in the same moment, of which one could
            // clear the other's directory between its being made and its
            // being marked as in use: rare, and a start that never ends is
            // worse.
            Some(false) => log::warn!(
                "something has kept {} locked for {} ms, which no proxy does: this one goes on without its turn. Whatever can open that file can keep it locked: see who else is given {}",
                at.display(),
                wait.as_millis(),
                base.display()
            ),
            None => continue,
        }
        let place = place_in(&base, &name, uid);
        clear(&base, &place);
        if !private(&place, uid) {
            continue;
        }
        // Another proxy with the same storage on this machine may hold it
        // already, as the one that this proxy takes over from does: the
        // two share the directory, as they share the storage. So each
        // holds the lock in a way that others can hold it too, and the
        // directory is in use for as long as any of them lives; it is
        // cleared away by one that can have the lock to itself.
        let in_use = File::create(place.join(IN_USE))
            .ok()
            .filter(|in_use| in_use.try_lock_shared().is_ok());
        return (place, in_use);
    }
    (storage.to_path_buf(), None)
}

/// Removes the directories under `base` whose proxies are gone: those that
/// nobody holds the lock of. A proxy that is killed cannot clear up after
/// itself, and each start with another storage would leave one more.
fn clear(base: &Path, but: &Path) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let place = entry.path();
        if place == but || !place.is_dir() {
            continue;
        }
        let Ok(in_use) = File::open(place.join(IN_USE)) else {
            continue;
        };
        if in_use.try_lock().is_err() {
            continue;
        }
        // Only what a proxy puts there; a directory with anything else in
        // it stays.
        if let Ok(left) = std::fs::read_dir(&place) {
            for file in left.flatten() {
                let name = file.file_name();
                let name = name.to_string_lossy();
                if name == IN_USE || name.ends_with(".sock") {
                    let _ = std::fs::remove_file(file.path());
                }
            }
        }
        let _ = std::fs::remove_dir(&place);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The namespace, where it is given, is part of the name: two
    /// installations with one storage path but in two namespaces keep their
    /// sockets apart. Without one, the name is what it always was.
    #[test]
    fn the_namespace_is_part_of_the_name() {
        let storage = Path::new("/data");
        let plain = name_in(storage, None);
        assert_eq!(plain, name_in(storage, None));
        assert_ne!(plain, name_in(storage, Some("edge")));
        assert_ne!(
            name_in(storage, Some("edge")),
            name_in(storage, Some("edge-2"))
        );
        assert_eq!(
            name_in(storage, Some("edge")),
            name_in(storage, Some("edge"))
        );
        assert_eq!(plain.len(), 12);
    }

    #[test]
    fn the_user_is_given_by_number_and_is_not_root() {
        assert_eq!(user_of("65532:65532"), Ok((65532, 65532)));
        assert_eq!(user_of("1000:100"), Ok((1000, 100)));
        assert!(user_of("65532").is_err());
        assert!(user_of("porten:porten").is_err());
        assert!(user_of("0:65532").is_err());
        assert!(user_of("65532:0").is_err());
        assert!(user_of("-1:5").is_err());
    }

    /// What is taken and what is left alone, as far as a user who is not
    /// root can see it: a link, a file, a path that is not in full, and a
    /// directory that is this user's already. (Giving a directory of
    /// root's away takes root, and is run in a container.)
    #[test]
    fn a_directory_is_prepared_only_when_it_is_safe_to() {
        let own = nix::unistd::geteuid().as_raw();
        let group = nix::unistd::getegid().as_raw();
        if own == 0 || group == 0 {
            return;
        }
        let user = format!("{own}:{group}");
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("sockets");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let said = prepare(&dir, &user, None).unwrap();
        assert!(said.contains("is the proxy's already"), "{said}");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let said = prepare(&dir, &user, None).unwrap_err();
        assert!(said.contains("others may look into it"), "{said}");

        let link = base.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let said = prepare(&link, &user, None).unwrap_err();
        assert!(said.contains("not a directory, or a link to one"), "{said}");

        let file = base.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(prepare(&file, &user, None).is_err());
        assert!(prepare(Path::new("relative/dir"), &user, None).is_err());
        assert!(prepare(Path::new("/"), &user, None).is_err());
        // Someone else's is left alone: here, a user that is not this one
        // owns nothing this test can make, so the other way round: this
        // user's directory, prepared for another user.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let other = format!("{}:{group}", own + 1);
        let said = prepare(&dir, &other, None).unwrap_err();
        assert!(said.contains("neither root nor the proxy's user"), "{said}");

        // One of the user the proxy ran as before is given to the new one,
        // if it is that user's alone; which takes root, and this is not.
        let said = prepare(&dir, &other, Some(&user)).unwrap_err();
        #[cfg(target_os = "linux")]
        assert!(
            said.contains(&format!("cannot give it to {other}")),
            "{said}"
        );
        #[cfg(not(target_os = "linux"))]
        assert!(said.contains("on Linux only"), "{said}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let said = prepare(&dir, &other, Some(&user)).unwrap_err();
        assert!(
            said.contains("the proxy ran as before, and others may"),
            "{said}"
        );
        // Before is not now.
        let said = prepare(&dir, &user, Some(&user)).unwrap_err();
        assert!(said.contains("--from"), "{said}");
    }

    /// Where a directory by the storage's name is another user's, as one of
    /// the user that the proxy ran as before is, the proxy keeps its
    /// sockets beside it, by the name and its own user's.
    #[test]
    fn a_directory_of_the_user_before_is_left_where_it_is() {
        let (root, uid) = machine();
        let storage = root.path().join("storage");
        let run = root.path().join("run").join(APP);
        std::fs::create_dir_all(&run).unwrap();
        // The proxy's user's alone, whatever the umask says.
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        // This user's, which to a user one more is the user's before.
        let (before, _in_use) = claim(root.path(), &storage, uid);
        assert_eq!(place_in(&run, &name(&storage), uid), before);
        let now = uid + 1;
        let beside = run.join(format!("{}-{now}", name(&storage)));
        assert_eq!(place_in(&run, &name(&storage), now), beside);
        // One chosen beside it is looked in by the commands, and so it is
        // once the other one is gone.
        let ours = run.join(format!("{}-{uid}", name(&storage)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&ours)
            .unwrap();
        assert!(places_under(root.path(), &storage, uid).contains(&ours));
        std::fs::remove_dir_all(&before).unwrap();
        assert!(places_under(root.path(), &storage, uid).contains(&ours));
    }

    /// What takes turns in a directory is a file there, and is never
    /// opened through a link: the user the proxy ran as before, who had
    /// the directory, could have left one that names a file of the proxy's
    /// own, which every start would then empty (the second look at the
    /// review of 2026-12-13). Such a directory is not used. Nor is one
    /// where a pipe is left under that name, which would keep a start
    /// waiting.
    #[test]
    fn what_takes_turns_is_never_opened_through_a_link() {
        let (root, uid) = machine();
        let storage = root.path().join("storage");
        let run = root.path().join("run").join(APP);
        std::fs::create_dir_all(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        let kept = root.path().join("kept");
        std::fs::write(&kept, "the proxy's own").unwrap();
        std::os::unix::fs::symlink(&kept, run.join("turn")).unwrap();
        let (place, _in_use) = claim(root.path(), &storage, uid);
        assert!(!place.starts_with(&run), "{}", place.display());
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "the proxy's own");
        // A link to a file that is not there makes none.
        std::fs::remove_file(run.join("turn")).unwrap();
        let absent = root.path().join("absent");
        std::os::unix::fs::symlink(&absent, run.join("turn")).unwrap();
        let (place, _in_use) = claim(root.path(), &storage, uid);
        assert!(!place.starts_with(&run), "{}", place.display());
        assert!(!absent.exists());
        // A pipe.
        std::fs::remove_file(run.join("turn")).unwrap();
        nix::unistd::mkfifo(
            &run.join("turn"),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        let (place, _in_use) = claim(root.path(), &storage, uid);
        assert!(!place.starts_with(&run), "{}", place.display());
        // And a file, as a proxy makes it, is taken.
        std::fs::remove_file(run.join("turn")).unwrap();
        let (place, _in_use) = claim(root.path(), &storage, uid);
        assert!(place.starts_with(&run), "{}", place.display());
    }

    /// As root, in the container that runs first in Kubernetes: the
    /// directory of the node that the user before had alone is the new
    /// user's, and nothing in it is changed. Where the tests do not run as
    /// root, there is nothing to see.
    #[cfg(target_os = "linux")]
    #[test]
    fn as_root_a_directory_of_the_user_before_is_handed_over() {
        use std::os::unix::fs::{chown, symlink};
        if nix::unistd::geteuid().as_raw() != 0 {
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("node");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("x")).unwrap();
        chown(&dir, Some(65532), Some(65532)).unwrap();
        chown(dir.join("x"), Some(65532), Some(65532)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = base.path().join("link");
        symlink(&dir, &link).unwrap();
        assert!(prepare(&link, "61443:61443", Some("65532:65532")).is_err());
        assert_eq!(std::fs::metadata(&dir).unwrap().uid(), 65532);

        prepare(&dir, "61443:61443", Some("65532:65532")).unwrap();
        let is = std::fs::metadata(&dir).unwrap();
        assert_eq!(
            (is.uid(), is.gid(), is.mode() & 0o777),
            (61443, 61443, 0o700)
        );
        assert_eq!(std::fs::metadata(dir.join("x")).unwrap().uid(), 65532);
        assert_eq!(place_in(&dir, "x", 61443), dir.join("x-61443"));
        // And again: it is the proxy's already.
        prepare(&dir, "61443:61443", Some("65532:65532")).unwrap();
    }

    /// A machine with a `/tmp`, and the user that the tests run as.
    fn machine() -> (tempfile::TempDir, u32) {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("tmp")).unwrap();
        let uid = std::fs::metadata(root.path()).unwrap().uid();
        (root, uid)
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Whoever can read the file that takes turns can keep the turn, as
    /// another container of the proxy's user can that was given the
    /// directory to look into: a start waits a while, and then goes on
    /// without it, where it once waited for good.
    #[test]
    fn a_turn_that_is_kept_does_not_keep_a_start_waiting() {
        let (root, uid) = machine();
        let storage = root.path().join("storage");
        let run = root.path().join("run").join(APP);
        std::fs::create_dir_all(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        // A proxy was here, and left the file.
        let (place, in_use) = claim(root.path(), &storage, uid);
        assert!(place.starts_with(&run), "{}", place.display());
        drop(in_use);
        // Someone opens it to read, and keeps it locked.
        let kept = File::open(run.join("turn")).unwrap();
        kept.lock().unwrap();
        let short = Duration::from_millis(200);
        assert_eq!(turn_within(&kept, short), Some(true), "its own");
        let asked = std::time::Instant::now();
        let (again, in_use) = claim_within(root.path(), &storage, uid, short);
        let took = asked.elapsed();
        assert!(took >= short && took < Duration::from_secs(3), "{took:?}");
        // The same place as before, and in use.
        assert_eq!(again, place);
        assert!(in_use.is_some());
        // Let go, the turn is had at once.
        drop(kept);
        let asked = std::time::Instant::now();
        let (again, _in_use) = claim_within(root.path(), &storage, uid, short);
        assert_eq!(again, place);
        assert!(asked.elapsed() < short, "{:?}", asked.elapsed());
    }

    #[test]
    fn sockets_are_kept_on_the_machine_and_not_in_the_storage() {
        let (root, uid) = machine();
        let storage = root.path().join("shared");
        std::fs::create_dir(&storage).unwrap();
        let (place, in_use) = claim(root.path(), &storage, uid);
        let base = root.path().join(format!("tmp/{APP}-{uid}"));
        assert_eq!(place, base.join(name(&storage)));
        assert!(in_use.is_some());
        // For the proxy's user alone.
        assert_eq!((mode(&base), mode(&place)), (0o700, 0o700));
        // A command finds it there first, and looks in the storage last.
        assert_eq!(
            places_under(root.path(), &storage, uid),
            [place.clone(), storage.clone()]
        );
        // Another storage, another directory.
        let other = root.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let (elsewhere, _in_use) = claim(root.path(), &other, uid);
        assert_ne!(elsewhere, place);
        assert!(place.is_dir());
        // The same one however the storage is written.
        let roundabout = root.path().join("other/../shared/.");
        assert_eq!(name(&roundabout), name(&storage));
    }

    #[test]
    fn a_directory_under_run_comes_first_where_one_is_given() {
        let (root, uid) = machine();
        let storage = root.path().join("storage");
        let run = root.path().join("run").join(APP);
        std::fs::create_dir_all(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (place, _in_use) = claim(root.path(), &storage, uid);
        assert_eq!(place, run.join(name(&storage)));
        assert_eq!(places_under(root.path(), &storage, uid)[0], place);
    }

    #[test]
    fn a_directory_that_others_can_write_to_is_not_used() {
        // Made by someone else before the proxy came: open to all, a link
        // to elsewhere, or a file.
        for spoil in 0..3 {
            let (root, uid) = machine();
            let storage = root.path().join("storage");
            std::fs::create_dir(&storage).unwrap();
            let base = root.path().join(format!("tmp/{APP}-{uid}"));
            match spoil {
                0 => {
                    std::fs::create_dir(&base).unwrap();
                    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777))
                        .unwrap();
                }
                1 => std::os::unix::fs::symlink(&storage, &base).unwrap(),
                _ => std::fs::write(&base, "").unwrap(),
            }
            let (place, in_use) = claim(root.path(), &storage, uid);
            assert_eq!(place, storage, "{spoil}");
            assert!(in_use.is_none());
            assert_eq!(places_under(root.path(), &storage, uid), [storage]);
        }
        // Nor one of another user's: the directory is there, and is not
        // the asking user's.
        let (root, uid) = machine();
        let storage = root.path().join("storage");
        let (place, in_use) = claim(root.path(), &storage, uid + 1);
        assert!(root.path().join(format!("tmp/{APP}-{}", uid + 1)).is_dir());
        assert_eq!(place, storage);
        assert!(in_use.is_none());
    }

    #[test]
    fn where_nothing_else_can_be_written_the_storage_is_the_place() {
        // No /tmp at all, as in a container with a read-only root.
        let root = tempfile::tempdir().unwrap();
        let uid = std::fs::metadata(root.path()).unwrap().uid();
        let storage = root.path().join("data");
        let (place, in_use) = claim(root.path(), &storage, uid);
        assert_eq!(place, storage);
        assert!(in_use.is_none());
        assert_eq!(places_under(root.path(), &storage, uid), [storage]);
    }

    #[test]
    fn what_a_proxy_that_is_gone_left_behind_is_cleared_away() {
        let (root, uid) = machine();
        let stores: Vec<PathBuf> = (0..3)
            .map(|n| root.path().join(format!("storage-{n}")))
            .collect();
        for storage in &stores {
            std::fs::create_dir(storage).unwrap();
        }
        // Two proxies, one of which is killed with its sockets in place.
        let (gone, in_use) = claim(root.path(), &stores[0], uid);
        std::fs::write(gone.join(CONTROL), "").unwrap();
        std::fs::write(gone.join("another.sock"), "").unwrap();
        drop(in_use);
        let (alive, _held) = claim(root.path(), &stores[1], uid);
        std::fs::write(alive.join(CONTROL), "").unwrap();
        // And a directory with something in it that no proxy put there.
        let odd = alive.with_file_name("someone-elses");
        std::fs::create_dir(&odd).unwrap();
        std::fs::write(odd.join(IN_USE), "").unwrap();
        std::fs::write(odd.join("notes.txt"), "").unwrap();

        // The next to start clears away what the dead one left, and leaves
        // the living alone.
        let (third, _in_use) = claim(root.path(), &stores[2], uid);
        assert!(!gone.exists());
        assert!(alive.join(CONTROL).exists());
        assert!(third.is_dir());
        assert!(odd.join("notes.txt").exists());
        // One that comes back takes its own directory again.
        let (again, in_use) = claim(root.path(), &stores[0], uid);
        assert_eq!(again, gone);
        assert!(in_use.is_some());
    }

    #[test]
    fn two_proxies_with_one_storage_on_one_machine_share_the_directory() {
        let (root, uid) = machine();
        let storage = root.path().join("storage");
        std::fs::create_dir(&storage).unwrap();
        let (first, held) = claim(root.path(), &storage, uid);
        let (second, also_held) = claim(root.path(), &storage, uid);
        assert_eq!(first, second);
        assert!(held.is_some() && also_held.is_some());

        // The first one leaves, as a proxy does that another has taken
        // over from. The directory is the second one's still: a proxy
        // that starts elsewhere on the machine does not clear it away.
        std::fs::write(second.join(CONTROL), "").unwrap();
        drop(held);
        let other = root.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let (_elsewhere, _held) = claim(root.path(), &other, uid);
        assert!(second.join(CONTROL).exists());
        // Once the second has left too, it is.
        drop(also_held);
        let third = root.path().join("third");
        std::fs::create_dir(&third).unwrap();
        let (_there, _held) = claim(root.path(), &third, uid);
        assert!(!second.exists());
    }
}
