//! Durable state for certificate management, behind a trait so that proxy
//! replicas can share it. Keys are slash-separated paths such as
//! `certs/<ca>/<host>/cert.pem`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use async_trait::async_trait;

use crate::config::{Global, StorageKind};

/// A lock older than this is assumed to belong to a crashed process.
pub const STALE_LOCK: Duration = Duration::from_secs(10 * 60);

/// The storage that the config asks for.
pub fn open(global: &Global) -> Result<Arc<dyn Storage>, String> {
    Ok(match global.storage_kind {
        StorageKind::Directory => Arc::new(FileStorage::new(&global.storage)),
        StorageKind::Kubernetes => Arc::new(super::kube::KubeStorage::in_cluster()?),
    })
}

/// Refuses keys that could name something outside the storage.
pub fn check(key: &str) -> io::Result<()> {
    let safe = !key.is_empty()
        && key.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        });
    if safe {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid storage key \"{key}\""),
        ))
    }
}

#[async_trait]
pub trait Storage: Send + Sync {
    async fn load(&self, key: &str) -> io::Result<Option<Vec<u8>>>;
    async fn store(&self, key: &str, value: &[u8]) -> io::Result<()>;
    async fn delete(&self, key: &str) -> io::Result<()>;
    /// Everything stored under `group/`, each with the last part of its key.
    async fn list(&self, group: &str) -> io::Result<Vec<(String, Vec<u8>)>>;
    /// Takes a named lock so that only one process does a piece of work.
    /// Returns `None` if someone else holds it.
    async fn lock(&self, name: &str) -> io::Result<Option<Box<dyn Lock>>>;
}

/// A lock that is held. Release it when the work is done. One that is only
/// dropped is released if that is still possible, and otherwise stays until
/// it is stale: a lock kept elsewhere cannot always be given back by a
/// process that is on its way out.
#[async_trait]
pub trait Lock: Send + Sync {
    async fn release(self: Box<Self>);
}

/// Locks that this process holds, until they are given back: a proxy that
/// stops does not leave while it holds one (see `leave`), or the next to
/// want it would find it only once it is stale.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// How many locks this process holds.
pub fn locks_held() -> usize {
    HELD.load(Relaxed)
}

/// One lock in that count, for as long as this lives.
pub struct Holding(());

impl Holding {
    pub fn new() -> Holding {
        HELD.fetch_add(1, Relaxed);
        Holding(())
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        HELD.fetch_sub(1, Relaxed);
    }
}

/// Stores each key as a file under a root directory, readable only by the
/// owner. Correct for a single process, or several sharing the directory.
pub struct FileStorage {
    root: PathBuf,
}

impl FileStorage {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, key: &str) -> io::Result<PathBuf> {
        check(key)?;
        Ok(self.root.join(key))
    }
}

async fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = tokio::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir).await
}

#[async_trait]
impl Storage for FileStorage {
    async fn load(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        match tokio::fs::read(self.path(key)?).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn store(&self, key: &str, value: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;

        let path = self.path(key)?;
        let dir = path.parent().expect("a key path has a parent");
        create_private_dir(dir).await?;
        // Write to a temporary file and rename, so readers never see a
        // partial value.
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .await?;
        file.write_all(value).await?;
        file.sync_all().await?;
        drop(file);
        tokio::fs::rename(&tmp, &path).await
    }

    async fn delete(&self, key: &str) -> io::Result<()> {
        match tokio::fs::remove_file(self.path(key)?).await {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    async fn list(&self, group: &str) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut dir = match tokio::fs::read_dir(self.path(group)?).await {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut found = Vec::new();
        while let Some(entry) = dir.next_entry().await? {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            // Not what `store` is still writing, and nothing below.
            let unfinished = name
                .rsplit_once('.')
                .is_some_and(|(_, ext)| ext.starts_with("tmp"));
            if unfinished || check(&name).is_err() || !entry.file_type().await?.is_file() {
                continue;
            }
            // Gone again between the listing and the reading: not there.
            if let Some(value) = self.load(&format!("{group}/{name}")).await? {
                found.push((name, value));
            }
        }
        found.sort();
        Ok(found)
    }

    async fn lock(&self, name: &str) -> io::Result<Option<Box<dyn Lock>>> {
        let path = self.path(&format!("locks/{name}.lock"))?;
        create_private_dir(path.parent().expect("a lock path has a parent")).await?;
        for _ in 0..2 {
            let attempt = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path);
            match attempt {
                Ok(_) => {
                    return Ok(Some(Box::new(FileLock {
                        path,
                        _held: Holding::new(),
                    })));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let age = std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok());
                    match age {
                        Some(age) if age > STALE_LOCK => {
                            let _ = std::fs::remove_file(&path);
                        }
                        _ => return Ok(None),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }
}

struct FileLock {
    path: PathBuf,
    /// In the count of locks held until the file is removed.
    _held: Holding,
}

#[async_trait]
impl Lock for FileLock {
    /// Dropping it removes the file.
    async fn release(self: Box<Self>) {}
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn store_load_delete() {
        let dir = tempfile::tempdir().unwrap();
        let s = FileStorage::new(dir.path().join("data"));
        assert_eq!(s.load("certs/ca/a.com/key.pem").await.unwrap(), None);
        s.store("certs/ca/a.com/key.pem", b"one").await.unwrap();
        s.store("certs/ca/a.com/key.pem", b"two").await.unwrap();
        assert_eq!(
            s.load("certs/ca/a.com/key.pem").await.unwrap().unwrap(),
            b"two"
        );

        let file = dir.path().join("data/certs/ca/a.com/key.pem");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // No temporary files are left behind.
        assert_eq!(
            std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
            1
        );

        s.delete("certs/ca/a.com/key.pem").await.unwrap();
        s.delete("certs/ca/a.com/key.pem").await.unwrap();
        assert_eq!(s.load("certs/ca/a.com/key.pem").await.unwrap(), None);
    }

    #[tokio::test]
    async fn lists_what_a_group_holds() {
        let dir = tempfile::tempdir().unwrap();
        let s = FileStorage::new(dir.path().join("data"));
        // Nothing was ever stored there.
        assert!(s.list("replicas").await.unwrap().is_empty());
        s.store("replicas/b.pem", b"second").await.unwrap();
        s.store("replicas/a.pem", b"first").await.unwrap();
        s.store("replicas/deeper/c.pem", b"below").await.unwrap();
        s.store("elsewhere/d.pem", b"other").await.unwrap();
        // A write that another process has not finished.
        std::fs::write(dir.path().join("data/replicas/e.tmp77"), "half").unwrap();
        let listed = s.list("replicas").await.unwrap();
        assert_eq!(
            listed,
            [
                ("a.pem".to_string(), b"first".to_vec()),
                ("b.pem".to_string(), b"second".to_vec())
            ]
        );
        s.delete("replicas/a.pem").await.unwrap();
        assert_eq!(s.list("replicas").await.unwrap().len(), 1);
        assert!(s.list("../data").await.is_err());
    }

    #[tokio::test]
    async fn rejects_unsafe_keys() {
        let s = FileStorage::new("/nonexistent");
        for key in ["", "../x", "a/../b", "/abs", "a//b", "a/.hidden", "a b"] {
            assert!(s.load(key).await.is_err(), "{key}");
        }
    }

    #[tokio::test]
    async fn lock_is_exclusive_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let s = FileStorage::new(dir.path());
        let guard = s.lock("issue-a.com").await.unwrap();
        assert!(guard.is_some());
        assert!(s.lock("issue-a.com").await.unwrap().is_none());
        assert!(s.lock("issue-b.com").await.unwrap().is_some());
        drop(guard);
        assert!(s.lock("issue-a.com").await.unwrap().is_some());
    }
}
