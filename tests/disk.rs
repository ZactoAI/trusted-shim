//! The disk helper's root side against real loop devices. It needs root and
//! util-linux and e2fsprogs: `sudo cargo test --test disk -- --ignored`.
use std::{io::Write, os::unix::fs::MetadataExt, path::Path};
use trusted_shim::disk::{execute, Op, Owner, Refusal, MIN_BYTES};

fn mounted(path: &Path) -> bool {
    std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .any(|l| l.split(' ').nth(4) == Some(path.to_str().unwrap()))
}

/// Writes 1 MiB chunks, each flushed to the disk, until the filesystem is full.
fn fill(path: &Path) -> u64 {
    let mut file = std::fs::File::create(path).unwrap();
    let chunk = vec![7u8; 1 << 20];
    let mut written = 0;
    while file
        .write_all(&chunk)
        .and_then(|()| file.sync_all())
        .is_ok()
    {
        written += 1;
    }
    written
}

#[test]
#[ignore]
fn a_disk_is_created_capped_grown_kept_and_deleted() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "needs root");
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let root = dir.path().join("disks");
    let id = "d".repeat(64);
    let owner = Owner {
        uid: 1000,
        gid: 1000,
    };
    let attach = |bytes| Op::Attach {
        id: id.clone(),
        bytes,
        owner,
        bytes_per_inode: None,
    };
    let (image, mountpoint) = (root.join(format!("{id}.img")), root.join(&id));
    let data = mountpoint.join("data");

    execute(&root, &attach(MIN_BYTES)).unwrap();
    // Idempotent: a second attach finds it mounted.
    execute(&root, &attach(MIN_BYTES)).unwrap();
    assert!(mounted(&mountpoint));
    let meta = std::fs::metadata(&data).unwrap();
    assert_eq!(
        (meta.uid(), meta.gid(), meta.mode() & 0o777),
        (1000, 1000, 0o700)
    );
    // Sparse: an empty filesystem takes a fraction of its size on the host.
    assert!(std::fs::metadata(&image).unwrap().blocks() * 512 < MIN_BYTES / 4);
    // A file slot per 4 KiB unless the launch names another ratio.
    assert!(about(file_slots(&mountpoint), MIN_BYTES / 4096));

    let written = fill(&data.join("fill"));
    assert!(
        (40..64).contains(&written),
        "wrote {written} MiB into 64 MiB"
    );

    // Online growth while mounted.
    execute(&root, &attach(2 * MIN_BYTES)).unwrap();
    assert!(fill(&data.join("more")) >= 50);
    assert!(matches!(
        execute(&root, &attach(MIN_BYTES)),
        Err(Refusal::Shrink)
    ));

    // Detached, the data stays; attached again, it is back.
    for file in ["fill", "more"] {
        std::fs::remove_file(data.join(file)).unwrap();
    }
    std::fs::write(data.join("note"), b"kept").unwrap();
    execute(&root, &Op::Detach { id: id.clone() }).unwrap();
    execute(&root, &Op::Detach { id: id.clone() }).unwrap();
    assert!(!mounted(&mountpoint) && !data.exists());
    execute(&root, &attach(2 * MIN_BYTES)).unwrap();
    assert_eq!(std::fs::read(data.join("note")).unwrap(), b"kept");

    execute(&root, &Op::Delete { id: id.clone() }).unwrap();
    execute(&root, &Op::Delete { id: id.clone() }).unwrap();
    assert!(!mounted(&mountpoint) && !image.exists() && !mountpoint.exists());
    assert_eq!(
        std::fs::read_dir(&root).unwrap().count(),
        0,
        "a delete leaves nothing of the disk"
    );

    // Created with a file slot per 16 KiB, it has a quarter as many.
    let sparse = Op::Attach {
        id: id.clone(),
        bytes: MIN_BYTES,
        owner,
        bytes_per_inode: Some(16384),
    };
    execute(&root, &sparse).unwrap();
    assert!(about(file_slots(&mountpoint), MIN_BYTES / 16384));
    execute(&root, &Op::Delete { id: id.clone() }).unwrap();
}

/// Within 5% of `want`: mkfs rounds the slots to whole block groups.
fn about(have: u64, want: u64) -> bool {
    have.abs_diff(want) * 20 <= want
}

/// The file slots (inodes) of the filesystem mounted at `path`.
fn file_slots(path: &Path) -> u64 {
    let path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::statvfs(path.as_ptr(), &mut stat) }, 0);
    stat.f_files as u64
}

#[test]
#[ignore]
fn an_adopted_disk_keeps_its_data_size_and_owner() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "needs root");
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let root = dir.path().join("disks");
    let (from, to) = ("a".repeat(64), "b".repeat(64));
    let owner = Owner {
        uid: 1000,
        gid: 1000,
    };
    let attach = |id: &String| Op::Attach {
        id: id.clone(),
        bytes: MIN_BYTES,
        owner,
        bytes_per_inode: None,
    };
    execute(&root, &attach(&from)).unwrap();
    std::fs::write(root.join(&from).join("data").join("kept"), b"agent state").unwrap();
    let adopt = Op::Adopt {
        from: from.clone(),
        to: to.clone(),
    };
    // Not while it is mounted.
    assert_eq!(execute(&root, &adopt), Err(Refusal::Conflict));
    execute(&root, &Op::Detach { id: from.clone() }).unwrap();
    execute(&root, &adopt).unwrap();
    execute(&root, &adopt).unwrap();
    // Attached under its new id, as the native driver's launch does: the same data and owner.
    execute(&root, &attach(&to)).unwrap();
    let data = root.join(&to).join("data");
    assert_eq!(std::fs::read(data.join("kept")).unwrap(), b"agent state");
    let meta = std::fs::metadata(&data).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (1000, 1000));
    assert!(!root.join(format!("{from}.img")).exists());
    execute(&root, &Op::Delete { id: to }).unwrap();
}
