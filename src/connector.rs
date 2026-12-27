//! One Docker allocation's connectors in a process of their own, so that its streams
//! outlive the daemon: a restarted daemon finds the running worker and takes it over.
//!
//! A worker listens on `networks/<key>.sock` and answers each connection with a line
//! that names the record it serves. Its daemon keeps that connection open: it ends when
//! the worker exits, and writing to it tells the worker to stop. The daemon leaves
//! without writing. The allocation's network lock, not this socket, is what keeps a
//! second connector away and what a cleanup waits for.
use crate::{
    contracts::ExecutionIdentity,
    data_plane::{self, NetworkConfig},
    disk::{DiskConfig, Helper},
    docker::DockerDriver,
    Error, Result,
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};
use tokio_util::sync::CancellationToken;

const PROTOCOL: u32 = 1;
/// How long a worker told to stop may take to close its streams.
const STOP: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize)]
struct Hello {
    protocol: u32,
    record_sha256: String,
}

/// A Unix socket path has 107 bytes at most, which a state directory and a key exceed:
/// the socket is named through its open directory instead.
fn short(directory: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{name}", directory.as_raw_fd()))
}

fn digest(record: &[u8]) -> String {
    hex::encode(Sha256::digest(record))
}

fn same_user(socket: &UnixStream) -> bool {
    socket
        .peer_cred()
        .is_ok_and(|peer| peer.uid() == unsafe { libc::geteuid() })
}

/// Removes what an ended worker leaves beside its record. Its allocation is closed for
/// good by now, so no other worker can follow it.
pub(crate) fn forget(networks: &Path, key: &str) {
    for suffix in ["worker", "sock"] {
        let _ = std::fs::remove_file(networks.join(format!("{key}.{suffix}")));
    }
}

/// The daemon's end of a running worker.
pub(crate) struct Worker {
    socket: UnixStream,
    record_sha256: String,
}

impl Worker {
    pub(crate) fn serves(&self, record: &[u8]) -> bool {
        self.record_sha256 == digest(record)
    }

    /// The worker already running for `key`, if there is one.
    pub(crate) async fn find(networks: &Path, key: &str) -> Option<Self> {
        let directory = File::open(networks).ok()?;
        let connect = async {
            let mut socket = BufReader::new(
                UnixStream::connect(short(&directory, &format!("{key}.sock"))).await?,
            );
            let mut line = String::new();
            (&mut socket).take(1024).read_line(&mut line).await?;
            Ok::<_, std::io::Error>((socket.into_inner(), line))
        };
        let (socket, line) = tokio::time::timeout(Duration::from_secs(5), connect)
            .await
            .ok()?
            .ok()?;
        let hello: Hello = serde_json::from_str(&line).ok()?;
        (same_user(&socket) && hello.protocol == PROTOCOL).then_some(Self {
            socket,
            record_sha256: hello.record_sha256,
        })
    }

    /// Starts a worker for the record stored under `key` and waits until it holds the
    /// allocation. It leaves the daemon's session, and stays when the daemon exits.
    pub(crate) async fn start(
        program: &Path,
        state: &Path,
        node_id: &str,
        disks: Option<&DiskConfig>,
        networks: &Path,
        key: &str,
    ) -> Result<Self> {
        let mut child = tokio::process::Command::new(program)
            .args(["--connect", key, "--state-dir"])
            .arg(state)
            .args(["--node-id", node_id, "--disks"])
            .arg(serde_json::to_string(&disks).map_err(|_| Error::InvalidContract)?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|_| Error::Unavailable)?;
        let found = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(worker) = Self::find(networks, key).await {
                    return Ok(worker);
                }
                if child.try_wait().map_err(|_| Error::Unavailable)?.is_some() {
                    return Err(Error::Unavailable);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or(Err(Error::Unavailable));
        if found.is_err() {
            let _ = child.start_kill();
        }
        // Reaps it whenever it ends.
        tokio::spawn(async move { child.wait().await });
        found
    }

    /// Returns once the worker is gone. `stop` ends it; dropping this leaves it running.
    pub(crate) async fn wait(mut self, stop: CancellationToken) {
        let mut byte = [0];
        tokio::select! {
            _ = self.socket.read(&mut byte) => return,
            _ = stop.cancelled() => {}
        }
        let _ = self.socket.write_all(b"\n").await;
        let gone = tokio::time::timeout(STOP, self.socket.read(&mut byte)).await;
        // Its open socket still proves the process is this one.
        if let (Err(_), Some(pid)) = (gone, self.socket.peer_cred().ok().and_then(|p| p.pid())) {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let _ = self.socket.read(&mut byte).await;
        }
    }
}

#[derive(Deserialize)]
struct Record {
    execution: ExecutionIdentity,
    config: NetworkConfig,
}

/// The worker: serves the record stored under `key` until `stop`, a daemon's request, or
/// the end of the runtime.
/// `disks` is the daemon's helper: an application restart attaches its disks again.
pub async fn run(
    state: &Path,
    node_id: String,
    key: &str,
    disks: Option<DiskConfig>,
    stop: CancellationToken,
) -> Result<()> {
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::InvalidContract);
    }
    let networks = state.join("networks");
    let bytes =
        std::fs::read(networks.join(format!("{key}.json"))).map_err(|_| Error::Unavailable)?;
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidContract)?;
    let mut driver = DockerDriver::new(state, node_id)?;
    if let Some(helper) = disks.and_then(|config| Helper::open(&config).ok()) {
        driver = driver.with_disks(helper);
    }
    // One worker per record, whatever starts it: only its holder may replace the socket.
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(networks.join(format!("{key}.worker")))
        .map_err(|_| Error::Unavailable)?;
    lock.try_lock_exclusive().map_err(|_| Error::Ownership)?;
    let directory = File::open(&networks).map_err(|_| Error::Unavailable)?;
    if directory.metadata().map_err(|_| Error::Unavailable)?.uid() != unsafe { libc::geteuid() } {
        return Err(Error::Untrusted);
    }
    let path = short(&directory, &format!("{key}.sock"));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).map_err(|_| Error::Unavailable)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::Unavailable)?;
    let mut hello = serde_json::to_vec(&Hello {
        protocol: PROTOCOL,
        record_sha256: digest(&bytes),
    })
    .map_err(|_| Error::InvalidContract)?;
    hello.push(b'\n');
    let result = {
        let control = async {
            let mut daemons = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    Ok((mut socket, _)) = listener.accept() => {
                        let hello = hello.clone();
                        daemons.spawn(async move {
                            if !same_user(&socket) || socket.write_all(&hello).await.is_err() {
                                return false;
                            }
                            // A byte asks for the end; a daemon that leaves sends none.
                            matches!(socket.read(&mut [0]).await, Ok(1))
                        });
                    }
                    Some(asked) = daemons.join_next() => if matches!(asked, Ok(true)) { return },
                }
            }
        };
        let ending = stop.clone();
        let serve = data_plane::serve(&driver, &record.execution, &record.config, ending.clone());
        tokio::pin!(serve, control);
        tokio::select! {
            result = &mut serve => result,
            _ = &mut control => { ending.cancel(); serve.await }
        }
    };
    let _ = std::fs::remove_file(&path);
    drop(lock);
    // The next worker can connect the runtime meanwhile.
    crate::management::restarts_done().await;
    result
}
