//! Image-file disks: a container's writable storage with a hard size. Each
//! disk is a sparse ext4 image, loop-mounted on the host and bound into the
//! container, so writes stop at its size with ENOSPC and never fill the
//! host's disk. Docker's own volume driver cannot loop-mount, and the shim
//! does not run as root, so a root helper with a fixed set of operations,
//! `trusted-shim-disk`, owns the images and their mounts; the shim runs it
//! through `sudo -n`.
//!
//! A disk belongs to an allocation, not to one generation: a later
//! generation of the same allocation that names the disk again gets the same
//! data. The shim deletes it when a launch no longer names it or on an
//! explicit `delete_disks`, never on a generation's cleanup.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// Where the helper keeps images and mounts.
pub const ROOT: &str = "/var/lib/trusted-shim/disks";
pub const MIN_BYTES: u64 = 64 << 20;
pub const MAX_BYTES: u64 = 16 << 40;
/// The helper's exit status when an attach would shrink a disk.
pub const EXIT_SHRINK: i32 = 3;
/// The helper's exit status for arguments it does not take.
pub const EXIT_USAGE: i32 = 2;
/// mkfs, e2fsck and resize2fs of a large image can take minutes.
const HELPER_TIMEOUT: Duration = Duration::from_secs(900);

/// A disk as a launch asks for it, in `driver_options.disks`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disk {
    /// Names the disk within its allocation: `[a-z0-9-]`, 1 to 32 bytes.
    pub name: String,
    /// The absolute path in the container.
    pub target: String,
    /// The hard size. A later launch may grow a disk, never shrink it.
    pub bytes: u64,
}

impl Disk {
    pub(crate) fn validate(&self) -> Result<()> {
        let name = self.name.as_bytes();
        if name.is_empty()
            || name.len() > 32
            || !name
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            || !valid_target(&self.target)
            || !(MIN_BYTES..=MAX_BYTES).contains(&self.bytes)
        {
            return Err(Error::InvalidContract);
        }
        Ok(())
    }
}

/// An absolute, normal container path other than `/`, without the
/// separators of Docker's mount syntax.
pub(crate) fn valid_target(target: &str) -> bool {
    target.len() <= 1024
        && target.starts_with('/')
        && target != "/"
        && !target.ends_with('/')
        && !target.contains(['\0', ',', ':', '=', '\n'])
        && target
            .split('/')
            .skip(1)
            .all(|part| !matches!(part, "" | "." | ".."))
}

/// A disk resolved for one allocation: what the journal keeps, so that a
/// resume after a reboot attaches it again exactly as launched.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attached {
    pub id: String,
    pub target: String,
    pub bytes: u64,
    pub owner: Owner,
}

impl Attached {
    /// The host path Docker binds: a directory inside the image's
    /// filesystem, so it does not exist unless the disk is mounted and a
    /// container can never write to the host's disk in its place.
    pub fn source(&self) -> PathBuf {
        paths(Path::new(ROOT), &self.id).data
    }
}

/// The numeric owner of a disk's data directory, from the launch's `user`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

impl Owner {
    /// `uid:gid`, both numeric: a disk's owner can't depend on the image's
    /// passwd file. `u32::MAX` is chown's "unchanged" and never an owner.
    pub fn parse(user: &str) -> Result<Self> {
        let (uid, gid) = user.split_once(':').ok_or(Error::InvalidContract)?;
        let id = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| s.parse::<u32>().ok())
                .flatten()
                .filter(|id| *id != u32::MAX)
                .ok_or(Error::InvalidContract)
        };
        Ok(Self {
            uid: id(uid)?,
            gid: id(gid)?,
        })
    }
}

/// A disk's id: one allocation's disk by name, the same for each of its
/// generations and different for every other allocation.
pub(crate) fn id(slot: &str, name: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(
        format!("trusted-shim.disk.v1\0{slot}\0{name}").as_bytes(),
    ))
}

fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The helper's operations, as its command line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Op {
    /// Creates the disk if it is missing, checks it, mounts it if it is not
    /// mounted and grows it to `bytes`. It refuses to shrink a disk.
    Attach {
        id: String,
        bytes: u64,
        owner: Owner,
    },
    /// Unmounts the disk and frees its loop device. Its data stays.
    Detach { id: String },
    /// Detaches the disk and deletes its image.
    Delete { id: String },
}

impl Op {
    pub fn args(&self) -> Vec<String> {
        match self {
            Self::Attach { id, bytes, owner } => vec![
                "attach".into(),
                id.clone(),
                bytes.to_string(),
                owner.uid.to_string(),
                owner.gid.to_string(),
            ],
            Self::Detach { id } => vec!["detach".into(), id.clone()],
            Self::Delete { id } => vec!["delete".into(), id.clone()],
        }
    }

    pub fn parse(args: &[String]) -> Result<Self> {
        let number = |s: &String| {
            s.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| s.parse::<u64>().ok())
                .flatten()
                .ok_or(Error::InvalidContract)
        };
        let op = match args {
            [op, id, bytes, uid, gid] if op == "attach" => Self::Attach {
                id: id.clone(),
                bytes: number(bytes)?,
                owner: Owner::parse(&format!("{uid}:{gid}"))?,
            },
            [op, id] if op == "detach" => Self::Detach { id: id.clone() },
            [op, id] if op == "delete" => Self::Delete { id: id.clone() },
            _ => return Err(Error::InvalidContract),
        };
        let (Self::Attach { id, .. } | Self::Detach { id } | Self::Delete { id }) = &op;
        if !valid_id(id)
            || matches!(&op, Self::Attach { bytes, .. } if !(MIN_BYTES..=MAX_BYTES).contains(bytes))
        {
            return Err(Error::InvalidContract);
        }
        Ok(op)
    }
}

/// The node administrator's helper, from the daemon's `--options`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskConfig {
    /// The installed `trusted-shim-disk`, which sudoers lets the shim's user
    /// run as root without a password.
    pub helper: PathBuf,
}

#[derive(Clone, Debug)]
pub struct Helper {
    path: PathBuf,
}

impl Helper {
    /// Only a root-owned helper that no one else can change: the shim gives
    /// it root through sudo.
    pub fn open(config: &DiskConfig) -> Result<Self> {
        let metadata = std::fs::metadata(&config.helper).map_err(|_| Error::Unavailable)?;
        if !config.helper.is_absolute()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            return Err(Error::Untrusted);
        }
        Ok(Self {
            path: config.helper.clone(),
        })
    }

    pub async fn run(&self, op: &Op) -> Result<()> {
        let status = tokio::time::timeout(
            HELPER_TIMEOUT,
            tokio::process::Command::new("/usr/bin/sudo")
                .arg("-n")
                .arg("--")
                .arg(&self.path)
                .args(op.args())
                .env_clear()
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?;
        match status.code() {
            Some(0) => Ok(()),
            Some(EXIT_SHRINK) => Err(Error::InvalidContract),
            _ => Err(Error::Unavailable),
        }
    }
}

struct Paths {
    image: PathBuf,
    /// A new image before it is complete; an image under the final name is
    /// always a whole filesystem.
    partial: PathBuf,
    /// The tree mkfs copies into a new filesystem: the owned data directory.
    seed: PathBuf,
    mountpoint: PathBuf,
    data: PathBuf,
    lock: PathBuf,
}

fn paths(root: &Path, id: &str) -> Paths {
    let mountpoint = root.join(id);
    Paths {
        image: root.join(format!("{id}.img")),
        partial: root.join(format!("{id}.img.partial")),
        seed: root.join(format!("{id}.seed")),
        data: mountpoint.join("data"),
        mountpoint,
        lock: root.join(format!("{id}.lock")),
    }
}

/// Why the helper did not do an operation.
#[derive(Debug, Eq, PartialEq)]
pub enum Refusal {
    Shrink,
    Failed,
}

/// The root side: what `trusted-shim-disk` does, under `root`. One
/// operation at a time per disk, and each is idempotent, so a caller retries
/// one that it lost.
pub fn execute(root: &Path, op: &Op) -> std::result::Result<(), Refusal> {
    use fs2::FileExt;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let failed = |_| Refusal::Failed;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o711)
        .create(root)
        .map_err(failed)?;
    let (Op::Attach { id, .. } | Op::Detach { id } | Op::Delete { id }) = op;
    let p = paths(root, id);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&p.lock)
        .map_err(failed)?;
    lock.lock_exclusive().map_err(failed)?;
    match op {
        Op::Attach { bytes, owner, .. } => attach(&p, *bytes, *owner),
        Op::Detach { .. } => detach(&p),
        Op::Delete { .. } => {
            detach(&p)?;
            for file in [&p.image, &p.partial] {
                remove(std::fs::remove_file(file))?;
            }
            remove(std::fs::remove_dir_all(&p.seed))?;
            remove(std::fs::remove_dir(&p.mountpoint))?;
            sync_dir(root)
        }
    }
}

fn remove(result: std::io::Result<()>) -> std::result::Result<(), Refusal> {
    match result {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Refusal::Failed),
        _ => Ok(()),
    }
}

fn sync_dir(dir: &Path) -> std::result::Result<(), Refusal> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| Refusal::Failed)
}

fn attach(p: &Paths, bytes: u64, owner: Owner) -> std::result::Result<(), Refusal> {
    use std::os::unix::fs::DirBuilderExt;
    if !p.image.try_exists().map_err(|_| Refusal::Failed)? {
        create(p, bytes, owner)?;
    }
    let size = std::fs::metadata(&p.image)
        .map_err(|_| Refusal::Failed)?
        .len();
    if bytes < size {
        return Err(Refusal::Shrink);
    }
    let device = match loops(&p.image)?.as_slice() {
        [] => {
            // Only a filesystem no one has mounted can be checked.
            fsck(&p.image)?;
            let path = p.image.to_str().ok_or(Refusal::Failed)?;
            run("losetup", &["--direct-io=on", "--find", "--show", path])?
                .trim()
                .to_owned()
        }
        [device] => device.clone(),
        _ => return Err(Refusal::Failed),
    };
    match std::fs::DirBuilder::new().mode(0o700).create(&p.mountpoint) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(Refusal::Failed),
        _ => {}
    }
    let mountpoint = p.mountpoint.to_str().ok_or(Refusal::Failed)?;
    match mounted(
        &std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| Refusal::Failed)?,
        mountpoint,
    ) {
        None => {
            run(
                "mount",
                &[
                    "-t",
                    "ext4",
                    "-o",
                    "discard,nodev,nosuid",
                    &device,
                    mountpoint,
                ],
            )?;
        }
        Some(source) if source == device => {}
        Some(_) => return Err(Refusal::Failed),
    }
    if bytes > size {
        // Online: the container keeps running while its disk grows.
        let image = std::fs::OpenOptions::new()
            .write(true)
            .open(&p.image)
            .map_err(|_| Refusal::Failed)?;
        image.set_len(bytes).map_err(|_| Refusal::Failed)?;
        image.sync_all().map_err(|_| Refusal::Failed)?;
        run("losetup", &["--set-capacity", &device])?;
        run("resize2fs", &[&device])?;
    }
    let data = std::fs::symlink_metadata(&p.data).map_err(|_| Refusal::Failed)?;
    if !data.is_dir() {
        return Err(Refusal::Failed);
    }
    Ok(())
}

/// A new image, complete under its final name or not there at all: a sparse
/// file, then ext4 with no reserved blocks and an inode per 4 KiB, holding
/// only the owner's data directory.
fn create(p: &Paths, bytes: u64, owner: Owner) -> std::result::Result<(), Refusal> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    remove(std::fs::remove_file(&p.partial))?;
    remove(std::fs::remove_dir_all(&p.seed))?;
    let data = p.seed.join("data");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&data)
        .map_err(|_| Refusal::Failed)?;
    std::os::unix::fs::chown(&data, Some(owner.uid), Some(owner.gid))
        .map_err(|_| Refusal::Failed)?;
    let image = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p.partial)
        .map_err(|_| Refusal::Failed)?;
    image.set_len(bytes).map_err(|_| Refusal::Failed)?;
    let (seed, partial) = (
        p.seed.to_str().ok_or(Refusal::Failed)?,
        p.partial.to_str().ok_or(Refusal::Failed)?,
    );
    run(
        "mkfs.ext4",
        &[
            "-q",
            "-F",
            "-m",
            "0",
            "-i",
            "4096",
            "-E",
            "root_owner=0:0",
            "-d",
            seed,
            partial,
        ],
    )?;
    image.sync_all().map_err(|_| Refusal::Failed)?;
    std::fs::rename(&p.partial, &p.image).map_err(|_| Refusal::Failed)?;
    sync_dir(p.image.parent().ok_or(Refusal::Failed)?)?;
    remove(std::fs::remove_dir_all(&p.seed))
}

fn detach(p: &Paths) -> std::result::Result<(), Refusal> {
    let mountpoint = p.mountpoint.to_str().ok_or(Refusal::Failed)?;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| Refusal::Failed)?;
    if mounted(&mountinfo, mountpoint).is_some() {
        run("umount", &[mountpoint])?;
    }
    if p.image.try_exists().map_err(|_| Refusal::Failed)? {
        for device in loops(&p.image)? {
            run("losetup", &["--detach", &device])?;
        }
    }
    Ok(())
}

/// The loop devices backed by `image`.
fn loops(image: &Path) -> std::result::Result<Vec<String>, Refusal> {
    let image = image.to_str().ok_or(Refusal::Failed)?;
    Ok(run(
        "losetup",
        &["--noheadings", "--output", "NAME", "--associated", image],
    )?
    .lines()
    .map(str::trim)
    .filter(|line| !line.is_empty())
    .map(str::to_owned)
    .collect())
}

/// e2fsck's preen mode, which fixes what is safe to fix unattended. Exit 1
/// means it corrected errors; anything above needs an administrator.
fn fsck(image: &Path) -> std::result::Result<(), Refusal> {
    let status = command("e2fsck")
        .args(["-p".as_ref(), image.as_os_str()])
        .stdout(std::process::Stdio::null())
        .status()
        .map_err(|_| Refusal::Failed)?;
    match status.code() {
        Some(0 | 1) => Ok(()),
        _ => Err(Refusal::Failed),
    }
}

/// The source of the filesystem mounted last at `mountpoint`, from
/// `/proc/self/mountinfo`: `ID PARENT MAJ:MIN ROOT MOUNTPOINT ... - TYPE SOURCE OPTIONS`.
fn mounted(mountinfo: &str, mountpoint: &str) -> Option<String> {
    mountinfo.lines().rev().find_map(|line| {
        let (fields, rest) = line.split_once(" - ")?;
        (fields.split(' ').nth(4)? == mountpoint)
            .then(|| rest.split(' ').nth(1).map(str::to_owned))
            .flatten()
    })
}

/// Each tool by its absolute path, with nothing from the caller's environment.
fn command(program: &str) -> std::process::Command {
    let path = match program {
        "mount" | "umount" => "/usr/bin",
        _ => "/usr/sbin",
    };
    let mut command = std::process::Command::new(format!("{path}/{program}"));
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    command
}

fn run(program: &str, args: &[&str]) -> std::result::Result<String, Refusal> {
    let output = command(program)
        .args(args)
        .output()
        .map_err(|_| Refusal::Failed)?;
    if !output.status.success() {
        return Err(Refusal::Failed);
    }
    String::from_utf8(output.stdout).map_err(|_| Refusal::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_helper_takes_exactly_its_own_command_lines() {
        let id = "a".repeat(64);
        let owner = Owner {
            uid: 1000,
            gid: 1001,
        };
        for op in [
            Op::Attach {
                id: id.clone(),
                bytes: MIN_BYTES,
                owner,
            },
            Op::Detach { id: id.clone() },
            Op::Delete { id: id.clone() },
        ] {
            assert_eq!(Op::parse(&op.args()).unwrap(), op);
        }
        let short = "a".repeat(63);
        let upper = "A".repeat(64);
        for bad in [
            args(&[]),
            args(&["attach", &id, "67108864", "1000"]),
            args(&["attach", &id, "1", "1000", "1000"]),
            args(&["attach", &id, "+67108864", "1000", "1000"]),
            args(&["attach", &id, "67108864", "-1", "1000"]),
            args(&["attach", &id, "67108864", "4294967295", "1000"]),
            args(&["attach", &id, &(MAX_BYTES + 1).to_string(), "1000", "1000"]),
            args(&["detach", &short]),
            args(&["detach", &upper]),
            args(&["detach", "../etc"]),
            args(&["delete", &id, "extra"]),
            args(&["format", &id]),
        ] {
            assert!(Op::parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_owner_is_numeric_and_explicit() {
        assert_eq!(
            Owner::parse("1000:100").unwrap(),
            Owner {
                uid: 1000,
                gid: 100
            }
        );
        assert_eq!(Owner::parse("0:0").unwrap(), Owner { uid: 0, gid: 0 });
        for bad in [
            "1000",
            "agent:agent",
            "1000:",
            ":1000",
            "1000:1000:1",
            "+1:1",
            "4294967295:1",
            "",
        ] {
            assert!(Owner::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_disk_names_a_normal_path_and_a_bounded_size() {
        let disk = |name: &str, target: &str, bytes| Disk {
            name: name.into(),
            target: target.into(),
            bytes,
        };
        disk("home", "/home/agent", MIN_BYTES).validate().unwrap();
        disk("cache-2", "/var/cache/x", MAX_BYTES)
            .validate()
            .unwrap();
        for bad in [
            disk("", "/home", MIN_BYTES),
            disk("Home", "/home", MIN_BYTES),
            disk(&"a".repeat(33), "/home", MIN_BYTES),
            disk("home", "home", MIN_BYTES),
            disk("home", "/", MIN_BYTES),
            disk("home", "/home/", MIN_BYTES),
            disk("home", "/home//agent", MIN_BYTES),
            disk("home", "/home/../etc", MIN_BYTES),
            disk("home", "/home/a,readonly", MIN_BYTES),
            disk("home", "/home:/x", MIN_BYTES),
            disk("home", "/home", MIN_BYTES - 1),
            disk("home", "/home", MAX_BYTES + 1),
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_disk_id_is_the_allocations_and_the_names() {
        let a = id("slot-a", "home");
        assert!(valid_id(&a));
        assert_eq!(a, id("slot-a", "home"));
        assert_ne!(a, id("slot-b", "home"));
        assert_ne!(a, id("slot-a", "cache"));
        let attached = Attached {
            id: a.clone(),
            target: "/home".into(),
            bytes: MIN_BYTES,
            owner: Owner { uid: 1, gid: 1 },
        };
        assert_eq!(attached.source(), Path::new(ROOT).join(&a).join("data"));
    }

    #[test]
    fn the_last_mount_at_a_mountpoint_is_its_source() {
        let info = "\
22 1 259:1 / / rw,relatime shared:1 - ext4 /dev/root rw
90 22 7:3 / /var/lib/trusted-shim/disks/ab rw,nosuid,nodev,relatime shared:50 - ext4 /dev/loop3 rw,discard
91 90 7:4 / /var/lib/trusted-shim/disks/ab rw,relatime shared:51 - ext4 /dev/loop4 rw
92 22 7:5 / /var/lib/trusted-shim/disks/abc rw shared:52 - ext4 /dev/loop5 rw";
        assert_eq!(
            mounted(info, "/var/lib/trusted-shim/disks/ab").as_deref(),
            Some("/dev/loop4")
        );
        assert_eq!(
            mounted(info, "/var/lib/trusted-shim/disks/abc").as_deref(),
            Some("/dev/loop5")
        );
        assert_eq!(mounted(info, "/var/lib/trusted-shim/disks/a"), None);
    }
}
