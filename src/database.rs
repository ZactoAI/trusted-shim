//! Private SQLite files.
use std::{
    fs::OpenOptions,
    io::{Error, ErrorKind, Result},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

/// Creates the database file at `path` for this user alone, if it is missing, and checks
/// that it is one. Its directory must be private too.
///
/// An existing file is never opened. Closing any handle on a file drops every lock this
/// process holds on it, SQLite's included: another process then takes the database for
/// unused and removes the write-ahead log under a live connection.
pub(crate) fn private(path: &Path) -> Result<()> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let file = std::fs::symlink_metadata(path)?;
    if !file.is_file()
        || file.uid() != unsafe { libc::geteuid() }
        || file.mode() & 0o077 != 0
        || file.nlink() != 1
    {
        return Err(Error::from(ErrorKind::PermissionDenied));
    }
    Ok(())
}
