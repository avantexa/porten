//! What a proxy is called toward a proxy in another container: what the two
//! tell each other apart by, see `takeover::hands_over`.
//!
//! In a pod the manifest says it (`POD_NAME`). Elsewhere nothing does, and
//! on the host's network the host name is the host's own, the same in every
//! container on it. But whatever runs a container gives it a file of its own
//! for `/etc/hostname`, in a directory named by the container's ID, and the
//! kernel says which file a mount comes from:
//!
//! - Docker: `/var/lib/docker/containers/<id>/hostname`;
//! - Podman: `.../overlay-containers/<id>/userdata/hostname`;
//! - containerd and CRI-O for a pod: the directory of the pod's sandbox,
//!   named by its ID in the same way.
//!
//! The ID is the 64 hexadecimal digits there, and the first 12 of them are
//! what `docker ps` and `podman ps` show. A container started again keeps
//! its ID, as a pod keeps its name. What a container says it is, it says of
//! itself, as with `POD_NAME`: who may hand over to whom is settled by who
//! can reach the sockets, and the names only keep apart what may.

use std::sync::OnceLock;

/// How many of the ID's digits a proxy goes by: as many as Docker and
/// Podman show.
const SHOWN: usize = 12;

/// The name this proxy goes by toward another proxy, which is `apart`, in
/// another container, or not: the pod's name where the manifest gives it,
/// and else, toward another container only, the ID of its own. Toward a
/// proxy in the same container it says nothing it was not told: the two
/// replace each other as on any machine.
pub fn name(apart: bool) -> Option<String> {
    match (given(), apart) {
        (Some(pod), _) => Some(pod.to_string()),
        (None, true) => id().map(str::to_string),
        (None, false) => None,
    }
}

/// The word for what a name names, for the log: `container` where the IDs
/// are the names, and else `pod`.
pub fn word() -> &'static str {
    match (given(), id()) {
        (None, Some(_)) => "container",
        _ => "pod",
    }
}

/// Whether this proxy is in a pod of a cluster: the cluster says where its
/// API is, as it does to every container of every pod. Not by `POD_NAME`,
/// which containers outside a cluster are given too, to go by a name.
pub fn in_cluster() -> bool {
    static CLUSTER: OnceLock<bool> = OnceLock::new();
    *CLUSTER.get_or_init(|| std::env::var_os("KUBERNETES_SERVICE_HOST").is_some())
}

fn given() -> Option<&'static str> {
    static GIVEN: OnceLock<Option<String>> = OnceLock::new();
    GIVEN.get_or_init(crate::kube::pod_given).as_deref()
}

/// The ID of the container this proxy runs in, as far as the system shows
/// it.
fn id() -> Option<&'static str> {
    static ID: OnceLock<Option<String>> = OnceLock::new();
    ID.get_or_init(|| {
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
        id_in(&mounts)
    })
    .as_deref()
}

/// The ID in what the kernel says of the mounts (`/proc/self/mountinfo`):
/// in the path of the file mounted at `/etc/hostname`, the last part that
/// is an ID. A mount over another is shown after it, so the last such
/// mount is the one seen.
fn id_in(mounts: &str) -> Option<String> {
    let from = mounts.lines().rev().find_map(|line| {
        // The ID of the mount, its parent's, the device, the path within
        // that device, and where it is mounted.
        let mut fields = line.split(' ');
        let from = fields.nth(3)?;
        (fields.next()? == "/etc/hostname").then_some(from)
    })?;
    let is_id = |part: &&str| {
        part.len() == 64 && part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let id = from.split('/').rev().find(is_id)?;
    Some(id[..SHOWN].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "b537b148b5e3af1fa3a9a6f7b0beab8bb82b00f7cc3b61de2cada4700f4657b0";

    /// As a container of Docker 29 on the host's network has it.
    fn docker() -> String {
        format!(
            "338 252 0:90 / / ro,relatime master:208 - overlay overlay rw,lowerdir=/x\n\
             347 338 252:0 /var/lib/docker/containers/{ID}/resolv.conf /etc/resolv.conf ro,relatime - ext4 /dev/mapper/vg-root rw\n\
             348 338 252:0 /var/lib/docker/containers/{ID}/hostname /etc/hostname ro,relatime - ext4 /dev/mapper/vg-root rw\n"
        )
    }

    #[test]
    fn docker_shows_the_id_in_the_path_of_the_hostname() {
        assert_eq!(id_in(&docker()).as_deref(), Some("b537b148b5e3"));
    }

    #[test]
    fn podman_shows_it_under_its_run_directory() {
        let mounts = format!(
            "612 600 0:25 /containers/storage/overlay-containers/{ID}/userdata/hostname /etc/hostname rw,nosuid,nodev - tmpfs tmpfs rw\n"
        );
        assert_eq!(id_in(&mounts).as_deref(), Some("b537b148b5e3"));
    }

    #[test]
    fn a_pod_shows_its_sandbox() {
        let mounts = format!(
            "1201 1190 253:1 /var/lib/rancher/k3s/agent/containerd/io.containerd.grpc.v1.cri/sandboxes/{ID}/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw\n"
        );
        assert_eq!(id_in(&mounts).as_deref(), Some("b537b148b5e3"));
    }

    #[test]
    fn a_hostname_mounted_over_it_is_the_one_that_counts() {
        let mounts = format!(
            "{}900 338 252:0 /etc/hostname /etc/hostname ro - ext4 /dev/sda1 rw\n",
            docker()
        );
        assert_eq!(id_in(&mounts), None);
    }

    #[test]
    fn nothing_where_nothing_is_mounted_there_or_nothing_is_an_id() {
        assert_eq!(
            id_in("22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"),
            None
        );
        assert_eq!(id_in(""), None);
        let short = "348 338 252:0 /var/lib/docker/containers/b537b148b5e3/hostname /etc/hostname ro - ext4 /dev/sda1 rw\n";
        assert_eq!(id_in(short), None);
        let upper = ID.to_uppercase();
        let upper =
            format!("348 338 252:0 /c/{upper}/hostname /etc/hostname ro - ext4 /dev/sda1 rw\n");
        assert_eq!(id_in(&upper), None);
        // Where it is mounted counts, not what the file is called.
        let elsewhere =
            format!("348 338 252:0 /c/{ID}/hostname /etc/hostname.d ro - ext4 /dev/sda1 rw\n");
        assert_eq!(id_in(&elsewhere), None);
    }
}
