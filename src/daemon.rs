//! Private, versioned node-to-runtime protocol. The daemon, not its clients,
//! owns connector tasks. Losing a client never cancels an accepted operation.
use crate::{
    connector::Worker,
    contracts::ExecutionIdentity,
    data_plane::{self, NetworkConfig},
    docker::DockerDriver,
    runtime::{LaunchRequest, RuntimeDriver, RuntimeState},
    Error, Result,
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

pub const PROTOCOL: u32 = 1;
const MAX_REQUEST: usize = crate::provisioning::MAX_PROVISION_BYTES + 16 * 1024;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    #[serde(default)]
    pub machine: crate::machine::MachineConfig,
    /// Native enforcement connection, not an enable switch. Without it, only
    /// requests with no user access rules can use the driver directly.
    pub openshell: Option<crate::openshell_daemon::OpenShellConfig>,
    /// The root helper for image-file disks. Without it, a launch that asks
    /// for disks is unsupported.
    #[serde(default)]
    pub disks: Option<crate::disk::DiskConfig>,
    /// The runtime program, to run Docker allocations' connectors in processes that
    /// outlive this daemon (see `connector`). Without it they run, and end, in it.
    #[serde(skip)]
    pub connector: Option<PathBuf>,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverKind {
    #[default]
    Docker,
    Tee,
    #[serde(rename = "tee-simulation")]
    TeeSimulation,
    /// Read compatibility for existing native journals; never advertised as a driver.
    #[serde(rename = "openshell")]
    LegacyOpenShell,
}
impl DriverKind {
    fn is_docker(&self) -> bool {
        matches!(self, Self::Docker)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol: u32,
    pub node_id: String,
    pub command: Command,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Capabilities,
    Launch {
        request: Box<LaunchRequest>,
    },
    Allocate {
        execution: ExecutionIdentity,
        driver: DriverKind,
    },
    Provision {
        payload: Box<crate::provisioning::ProvisionRequest>,
    },
    Inspect {
        execution: ExecutionIdentity,
        #[serde(default)]
        driver: DriverKind,
    },
    Stop {
        execution: ExecutionIdentity,
        #[serde(default)]
        driver: DriverKind,
    },
    /// Starts an exited runtime again in place; see `DockerDriver::resume`, and
    /// `TeeDriver::resume` for a TEE runtime, which is admitted afresh first.
    Resume {
        execution: ExecutionIdentity,
        #[serde(default)]
        driver: DriverKind,
    },
    Delete {
        execution: ExecutionIdentity,
        #[serde(default)]
        driver: DriverKind,
    },
    /// Deletes a cleaned-up allocation's disks; see `DockerDriver::delete_disks`
    /// and `ManagedNativeDriver::delete_disks`.
    DeleteDisks {
        execution: ExecutionIdentity,
    },
    /// Moves a deleted Docker allocation's disks named `disks` to the native
    /// driver's ids for the same allocation, before its first policy-bound
    /// launch as `user`; see `DockerDriver::hand_over_disks`.
    AdoptDisks {
        execution: ExecutionIdentity,
        disks: Vec<String>,
        user: String,
    },
    /// A bounded window of a runtime's output; see `DockerDriver::read_logs`.
    Logs {
        execution: ExecutionIdentity,
        #[serde(default)]
        driver: DriverKind,
        /// Unix seconds with optional nanoseconds; absent, from the start.
        #[serde(default)]
        since: Option<String>,
    },
    Network {
        execution: ExecutionIdentity,
        config: NetworkConfig,
        #[serde(default)]
        driver: DriverKind,
    },
}

pub fn capabilities() -> Value {
    json!({"protocol": PROTOCOL, "drivers": ["docker"], "access_policy": {"provider":"openshell", "default":"driver_bounds"}, "features": [
        "data-plane-v1", "chisel-network-v1", "relay-members-v1", "runtime-management-v1", "single-use-ingress-v1", "forward-headers-v1", "runtime-daemon-v1", "openshell-access-v1", "runtime-resume-v1",
        "runtime-cpu-shares-v1", "runtime-long-stop-v1", "runtime-network-v1", "runtime-named-network-v1",
        "runtime-exit-status-v1", "runtime-run-to-completion-v1", "runtime-logs-v1",
        "runtime-isolation-v1"
    ]})
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkRecord {
    execution: ExecutionIdentity,
    config: NetworkConfig,
    #[serde(default, skip_serializing_if = "DriverKind::is_docker")]
    driver: DriverKind,
}

struct NetworkTask {
    record: Vec<u8>,
    stop: CancellationToken,
    task: JoinHandle<Result<()>>,
    health: Arc<crate::openshell_data_plane::Health>,
    /// It runs in a worker, which a stopping daemon leaves alone.
    outlives: bool,
}

impl NetworkTask {
    fn worker(record: Vec<u8>, worker: Worker) -> Self {
        let stop = CancellationToken::new();
        let asked = stop.clone();
        Self {
            record,
            stop,
            task: tokio::spawn(async move {
                worker.wait(asked).await;
                Ok(())
            }),
            health: Default::default(),
            outlives: true,
        }
    }
}

struct Daemon {
    driver: Option<DockerDriver>,
    tee: Option<crate::tee::TeeDriver>,
    machine: crate::machine::MachineProfile,
    machine_config_sha256: String,
    openshell: Option<crate::openshell_daemon::OpenShellRuntime>,
    node_id: String,
    creations: Mutex<()>,
    networks_dir: PathBuf,
    networks: Mutex<HashMap<String, NetworkTask>>,
    connector: Option<PathBuf>,
    disks: Option<crate::disk::DiskConfig>,
}

fn network_key(execution: &ExecutionIdentity) -> Result<String> {
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(execution).map_err(|_| Error::InvalidContract)?,
    )))
}

impl Daemon {
    fn lifecycle_driver(
        &self,
        execution: &ExecutionIdentity,
        requested: DriverKind,
    ) -> Result<DriverKind> {
        if let Some(native) = &self.openshell {
            if native.driver.claims(execution)? {
                return Ok(DriverKind::LegacyOpenShell);
            }
        }
        Ok(requested)
    }
    fn unclaimed_local(&self, execution: &ExecutionIdentity) -> Result<()> {
        if self
            .driver
            .as_ref()
            .map(|d| d.claims(execution))
            .transpose()?
            .unwrap_or(false)
            || self
                .tee
                .as_ref()
                .map(|d| d.backend().claims(execution))
                .transpose()?
                .unwrap_or(false)
        {
            return Err(Error::Ownership);
        }
        Ok(())
    }

    fn docker(&self) -> Result<&DockerDriver> {
        self.driver.as_ref().ok_or(Error::Unsupported)
    }
    fn tee(&self, driver: DriverKind) -> Result<&crate::tee::TeeDriver> {
        let tee = self.tee.as_ref().ok_or(Error::Unsupported)?;
        let expected = match driver {
            DriverKind::Tee => "tee",
            DriverKind::TeeSimulation => "tee-simulation",
            _ => return Err(Error::Unsupported),
        };
        if tee.driver() != expected {
            return Err(Error::Untrusted);
        }
        Ok(tee)
    }
    fn local(&self, driver: DriverKind) -> Result<&DockerDriver> {
        match driver {
            DriverKind::Docker => self.docker(),
            DriverKind::Tee | DriverKind::TeeSimulation => Ok(self.tee(driver)?.backend()),
            _ => Err(Error::Unsupported),
        }
    }
    fn runtime(&self, driver: DriverKind) -> Result<&dyn RuntimeDriver> {
        match driver {
            DriverKind::Docker => Ok(self.docker()?),
            DriverKind::Tee | DriverKind::TeeSimulation => Ok(self.tee(driver)?),
            _ => Err(Error::Unsupported),
        }
    }
    async fn network(&self, mut record: NetworkRecord) -> Result<Value> {
        record.driver = self.lifecycle_driver(&record.execution, record.driver)?;
        let key = network_key(&record.execution)?;
        let bytes = serde_json::to_vec(&record).map_err(|_| Error::InvalidContract)?;
        let mut networks = self.networks.lock().await;
        let mut replaced = None;
        if let Some(previous) = networks.get(&key) {
            if previous.record != bytes {
                // The operator's upstream helper and the relays' names are the
                // only fields that may change for a connected execution: its
                // record is otherwise the same, and it is connected again.
                let mut same = serde_json::from_slice::<NetworkRecord>(&previous.record)
                    .map_err(|_| Error::InvalidContract)?;
                same.config.tunnel_binary = record.config.tunnel_binary.clone();
                same.config.relays = record.config.relays.clone();
                if serde_json::to_vec(&same).map_err(|_| Error::InvalidContract)? != bytes {
                    return Err(Error::Ownership);
                }
                replaced = Some(key.clone());
            } else if !previous.task.is_finished() {
                return Ok(json!({"connected_worker": true}));
            }
        }
        // Validate and acquire the port/ownership fence before acknowledging.
        // The worker takes the same lock when it begins; competing legacy
        // connectors cannot silently redirect or duplicate this allocation.
        data_plane::validate_config(&record.config)?;
        if let Some(task) = replaced.and_then(|key| networks.remove(&key)) {
            // The running worker holds the fence until it drains.
            task.stop.cancel();
            let _ = task.task.await;
        }
        let program = self.connector.clone().filter(|_| record.driver.is_docker());
        if program.is_some() {
            if let Some(worker) = Worker::find(&self.networks_dir, &key).await {
                if worker.serves(&bytes) {
                    networks.insert(key, NetworkTask::worker(bytes, worker));
                    return Ok(json!({"connected_worker": true}));
                }
                // It serves an earlier record of this allocation.
                let stop = CancellationToken::new();
                stop.cancel();
                worker.wait(stop).await;
            }
        }
        match record.driver {
            DriverKind::Docker | DriverKind::Tee | DriverKind::TeeSimulation => {
                if self
                    .local(record.driver)?
                    .inspect(&record.execution)
                    .await?
                    .state
                    != RuntimeState::Ready
                {
                    return Err(Error::Ownership);
                }
                drop(
                    self.local(record.driver)?
                        .network_lease(&record.execution)
                        .await?,
                );
            }
            DriverKind::LegacyOpenShell => {
                let native = self.openshell.as_ref().ok_or(Error::Unsupported)?;
                native.supervisor_image.as_ref().ok_or(Error::Unsupported)?;
                drop(native.driver.network_lease(&record.execution).await?);
            }
        }
        let mut file =
            tempfile::NamedTempFile::new_in(&self.networks_dir).map_err(|_| Error::Unavailable)?;
        file.write_all(&bytes).map_err(|_| Error::Unavailable)?;
        file.as_file().sync_all().map_err(|_| Error::Unavailable)?;
        file.persist(self.networks_dir.join(format!("{key}.json")))
            .map_err(|_| Error::Unavailable)?;
        self.sync_networks()?;
        if let Some(program) = program {
            let state = self.networks_dir.parent().ok_or(Error::InvalidContract)?;
            let worker = Worker::start(
                &program,
                state,
                &self.node_id,
                self.disks.as_ref(),
                &self.networks_dir,
                &key,
            )
            .await?;
            networks.insert(key, NetworkTask::worker(bytes, worker));
            return Ok(json!({"connected_worker": true}));
        }
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let health = Arc::new(crate::openshell_data_plane::Health::default());
        let task = match record.driver {
            DriverKind::Docker | DriverKind::Tee | DriverKind::TeeSimulation => {
                let driver = self.local(record.driver)?.clone();
                tokio::spawn(async move {
                    data_plane::serve(&driver, &record.execution, &record.config, worker_stop).await
                })
            }
            DriverKind::LegacyOpenShell => {
                let native = self.openshell.as_ref().ok_or(Error::Unsupported)?;
                let driver = native.driver.clone();
                let image = native.supervisor_image.clone().ok_or(Error::Unsupported)?;
                let health = health.clone();
                tokio::spawn(async move {
                    crate::openshell_data_plane::serve(
                        &driver,
                        &record.execution,
                        &record.config,
                        &image,
                        worker_stop,
                        health,
                    )
                    .await
                })
            }
        };
        networks.insert(
            key,
            NetworkTask {
                record: bytes,
                stop,
                task,
                health,
                outlives: false,
            },
        );
        Ok(json!({"connected_worker": true}))
    }

    fn sync_networks(&self) -> Result<()> {
        File::open(&self.networks_dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Unavailable)
    }

    async fn forget_network(&self, execution: &ExecutionIdentity) -> Result<()> {
        let key = network_key(execution)?;
        let mut networks = self.networks.lock().await;
        // Delete/stop already holds the driver's durable fence. It cancels and
        // drains network leases before confirming cleanup to the scheduler.
        if let Some(task) = networks.remove(&key) {
            task.stop.cancel();
            let _ = task.task.await;
        }
        crate::connector::forget(&self.networks_dir, &key);
        match std::fs::remove_file(self.networks_dir.join(format!("{key}.json"))) {
            Ok(()) => self.sync_networks(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(Error::Unavailable),
        }
    }

    async fn execute(&self, request: Request) -> Result<Value> {
        if request.protocol != PROTOCOL || request.node_id != self.node_id {
            return Err(Error::InvalidContract);
        }
        match request.command {
            Command::Capabilities => {
                let mut value = capabilities();
                value["drivers"] = json!(self.machine.drivers);
                value["machine"] = json!(self.machine);
                value["machine_config_sha256"] = json!(self.machine_config_sha256);
                if let Some(native) = &self.openshell {
                    if native.mandate_server.as_ref().is_some_and(|s| s.ready()) {
                        value["features"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!(crate::openshell::mandates::CAPABILITY));
                    }
                    value["openshell_config_sha256"] = json!(native.configuration_sha256);
                    value["features"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("openshell-provisioning-v1"));
                    value["features"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("openshell-allocation-v1"));
                    if native.attachments {
                        value["features"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!("openshell-attachments-v1"));
                    }
                    if native.supervisor_image.is_some() {
                        value["features"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!("openshell-local-services-v1"));
                        value["features"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!("openshell-service-health-v1"));
                        value["features"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!("openshell-tcp-services-v1"));
                        value["features"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!("openshell-ingress-v1"));
                    }
                }
                if self.driver.as_ref().is_some_and(DockerDriver::has_disks) {
                    let features = value["features"].as_array_mut().unwrap();
                    features.push(json!("runtime-disks-v1"));
                    features.push(json!("runtime-disk-inode-ratio-v1"));
                }
                if self.tee.as_ref().is_some_and(|t| t.backend().has_disks()) {
                    value["features"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("runtime-disks-tee-v1"));
                }
                // Disks of a policy-bound launch go to the native driver as
                // labelled volumes, so its node must accept driver_config.
                if self
                    .openshell
                    .as_ref()
                    .is_some_and(|n| n.attachments && n.driver.has_disks())
                {
                    value["features"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("openshell-disks-v1"));
                    // A pod's Docker disks move to its policy-bound launch.
                    if self.driver.as_ref().is_some_and(DockerDriver::has_disks) {
                        value["features"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!("openshell-disk-adoption-v1"));
                    }
                }
                if self.tee.is_some() {
                    value["features"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("tee-startup-v1"));
                    value["features"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("runtime-resume-tee-v1"));
                }
                value["pid"] = json!(std::process::id());
                Ok(value)
            }
            Command::Launch { request } => {
                let _creation = self.creations.lock().await;
                crate::access::driver_bounds(&request)?;
                if self
                    .openshell
                    .as_ref()
                    .map(|n| n.driver.claims(&request.execution))
                    .transpose()?
                    .unwrap_or(false)
                {
                    return Err(Error::Ownership);
                }
                let driver: DriverKind = serde_json::from_value(json!(request.driver))
                    .map_err(|_| Error::Unsupported)?;
                serde_json::to_value(self.runtime(driver)?.launch(&request).await?)
                    .map_err(|_| Error::InvalidContract)
            }
            Command::Allocate { execution, driver } => {
                let _creation = self.creations.lock().await;
                let reserved = async {
                    if !matches!(driver, DriverKind::LegacyOpenShell) {
                        self.runtime(driver)?;
                    }
                    self.unclaimed_local(&execution)?;
                    self.openshell
                        .as_ref()
                        .ok_or(Error::Unsupported)?
                        .driver
                        .reserve(&execution)
                        .await
                }
                .await;
                logged("allocate", &execution, reserved.as_ref().map(|s| s.phase));
                serde_json::to_value(reserved?).map_err(|_| Error::InvalidContract)
            }
            Command::Provision { payload } => {
                let _creation = self.creations.lock().await;
                let execution = payload.request.execution.clone();
                let provisioned = async {
                    self.unclaimed_local(&payload.request.execution)?;
                    if payload.request.driver != "openshell" {
                        let driver = serde_json::from_value(json!(payload.request.driver))
                            .map_err(|_| Error::Unsupported)?;
                        self.runtime(driver)?;
                    }
                    self.openshell
                        .as_ref()
                        .ok_or(Error::Unsupported)?
                        .provision(*payload, self.tee.as_ref().map(|tee| tee.gate()))
                        .await
                }
                .await;
                logged(
                    "provision",
                    &execution,
                    provisioned.as_ref().map(|s| s.phase),
                );
                serde_json::to_value(provisioned?).map_err(|_| Error::InvalidContract)
            }
            Command::Inspect { execution, driver } => {
                match self.lifecycle_driver(&execution, driver)? {
                    DriverKind::Docker | DriverKind::Tee | DriverKind::TeeSimulation => {
                        serde_json::to_value(self.runtime(driver)?.inspect(&execution).await?)
                    }
                    DriverKind::LegacyOpenShell => {
                        let status = self
                            .openshell
                            .as_ref()
                            .ok_or(Error::Unsupported)?
                            .driver
                            .inspect(&execution)
                            .await?;
                        let ready = status.platform_ready
                            && self
                                .networks
                                .lock()
                                .await
                                .get(&network_key(&execution)?)
                                .is_some_and(|task| {
                                    !task.stop.is_cancelled()
                                        && !task.task.is_finished()
                                        && task.health.ready()
                                });
                        let mut value =
                            serde_json::to_value(status).map_err(|_| Error::InvalidContract)?;
                        value["application_ready"] = json!(ready);
                        Ok(value)
                    }
                }
                .map_err(|_| Error::InvalidContract)
            }
            Command::Resume { execution, driver } => {
                // Native OpenShell lifecycle stays a Fleet allocation operation.
                // A TEE restart is admitted afresh and can take the admission's
                // whole budget; it continues if the caller stops waiting.
                let status = match self.lifecycle_driver(&execution, driver)? {
                    DriverKind::Docker => self.docker()?.resume(&execution).await?,
                    DriverKind::Tee | DriverKind::TeeSimulation => {
                        self.tee(driver)?.resume(&execution).await?
                    }
                    DriverKind::LegacyOpenShell => return Err(Error::Unsupported),
                };
                serde_json::to_value(status).map_err(|_| Error::InvalidContract)
            }
            Command::Stop { execution, driver } => {
                match self.lifecycle_driver(&execution, driver)? {
                    DriverKind::Docker | DriverKind::Tee | DriverKind::TeeSimulation => {
                        self.runtime(driver)?.stop(&execution).await?;
                        self.forget_network(&execution).await?;
                    }
                    DriverKind::LegacyOpenShell => {
                        self.openshell
                            .as_ref()
                            .ok_or(Error::Unsupported)?
                            .driver
                            .stop(&execution)
                            .await?;
                        self.forget_network(&execution).await?;
                    }
                }
                Ok(json!({"stopped": true}))
            }
            Command::Delete { execution, driver } => {
                match self.lifecycle_driver(&execution, driver)? {
                    DriverKind::Docker | DriverKind::Tee | DriverKind::TeeSimulation => {
                        self.runtime(driver)?.delete(&execution).await?;
                        self.forget_network(&execution).await?;
                    }
                    DriverKind::LegacyOpenShell => {
                        self.openshell
                            .as_ref()
                            .ok_or(Error::Unsupported)?
                            .driver
                            .delete(&execution)
                            .await?;
                        self.forget_network(&execution).await?;
                    }
                }
                Ok(json!({"cleaned": true}))
            }
            Command::DeleteDisks { execution } => {
                // Each driver keeps its own allocations' disks: the native one
                // when it claims the allocation, else the TEE's or Docker's.
                let tee = self
                    .tee
                    .as_ref()
                    .map(|t| t.backend())
                    .filter(|b| b.claims(&execution).unwrap_or(false));
                match self.lifecycle_driver(&execution, DriverKind::Docker)? {
                    DriverKind::LegacyOpenShell => {
                        self.openshell
                            .as_ref()
                            .ok_or(Error::Unsupported)?
                            .driver
                            .delete_disks(&execution)
                            .await?
                    }
                    _ => match tee {
                        Some(backend) => backend.delete_disks(&execution).await?,
                        None => self.docker()?.delete_disks(&execution).await?,
                    },
                }
                Ok(json!({"deleted": true}))
            }
            Command::AdoptDisks {
                execution,
                disks,
                user,
            } => {
                // Only to a node whose native driver takes disks; the image keeps its owner.
                if !self
                    .openshell
                    .as_ref()
                    .is_some_and(|n| n.attachments && n.driver.has_disks())
                {
                    return Err(Error::Unsupported);
                }
                let owner = crate::disk::Owner::parse(&user)?;
                let target = crate::openshell_lifecycle::slot(&execution)?;
                let adopted = self
                    .docker()?
                    .hand_over_disks(&execution, &disks, owner, &target)
                    .await?;
                Ok(json!({"adopted": adopted}))
            }
            Command::Logs {
                execution,
                driver,
                since,
            } => match self.lifecycle_driver(&execution, driver)? {
                DriverKind::Docker | DriverKind::Tee | DriverKind::TeeSimulation => {
                    serde_json::to_value(
                        self.local(driver)?
                            .read_logs(&execution, since.as_deref())
                            .await?,
                    )
                    .map_err(|_| Error::InvalidContract)
                }
                // A native sandbox's output stays with its gateway.
                DriverKind::LegacyOpenShell => Err(Error::Unsupported),
            },
            Command::Network {
                execution,
                config,
                driver,
            } => {
                self.network(NetworkRecord {
                    execution,
                    config,
                    driver,
                })
                .await
            }
        }
    }

    async fn recover(&self) -> Result<()> {
        for entry in std::fs::read_dir(&self.networks_dir).map_err(|_| Error::Unavailable)? {
            let path = entry.map_err(|_| Error::Unavailable)?.path();
            if path.extension().is_none_or(|s| s != "json") {
                continue;
            }
            let bytes = std::fs::read(&path).map_err(|_| Error::Unavailable)?;
            let record: NetworkRecord =
                serde_json::from_slice(&bytes).map_err(|_| Error::InvalidContract)?;
            if path.file_stem().and_then(|s| s.to_str()) != Some(&network_key(&record.execution)?) {
                return Err(Error::InvalidContract);
            }
            // Recover connections only, never restart an application. Keep a
            // failed record for explicit retry when Docker is temporarily down.
            if self.network(record).await.is_err() {
                eprintln!("shim connector recovery deferred");
            }
        }
        Ok(())
    }

    async fn connection(&self, mut socket: UnixStream) -> Result<()> {
        let uid = std::fs::metadata(&self.networks_dir)
            .map_err(|_| Error::Unavailable)?
            .uid();
        if socket.peer_cred().map_err(|_| Error::Untrusted)?.uid() != uid {
            return Err(Error::Untrusted);
        }
        let mut bytes = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            (&mut socket)
                .take((MAX_REQUEST + 1) as u64)
                .read_to_end(&mut bytes),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?;
        let result = if bytes.len() > MAX_REQUEST {
            Err(Error::InvalidContract)
        } else {
            match serde_json::from_slice::<Request>(&bytes) {
                Ok(request) => self.execute(request).await,
                Err(_) => Err(Error::InvalidContract),
            }
        };
        let response = match result {
            Ok(result) => json!({"protocol": PROTOCOL, "result": result}),
            Err(error) => json!({"protocol": PROTOCOL, "error": error.to_string()}),
        };
        let bytes = serde_json::to_vec(&response).map_err(|_| Error::InvalidContract)?;
        tokio::time::timeout(Duration::from_secs(5), socket.write_all(&bytes))
            .await
            .map_err(|_| Error::Unavailable)?
            .map_err(|_| Error::Unavailable)
    }
}

/// Independently supervised service, accessible only to the owning OS user.
/// Shutdown closes this process's connectors, but never stops containers or releases
/// allocations; connectors in workers stay for the next daemon (`DaemonConfig::connector`).
pub async fn serve(state: &Path, node_id: String, stop: CancellationToken) -> Result<()> {
    serve_configured(state, node_id, DaemonConfig::default(), stop).await
}

pub async fn serve_configured(
    state: &Path,
    node_id: String,
    config: DaemonConfig,
    stop: CancellationToken,
) -> Result<()> {
    let machine = config.machine.resolve(crate::machine::detect()?)?;
    let machine_config_sha256 = config.machine.digest()?;
    if !state.is_absolute() || node_id.is_empty() {
        return Err(Error::InvalidContract);
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state)
        .map_err(|_| Error::Unavailable)?;
    let metadata = std::fs::symlink_metadata(state).map_err(|_| Error::Unavailable)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Untrusted);
    }
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(state.join("daemon.lock"))
        .map_err(|_| Error::Unavailable)?;
    lock.try_lock_exclusive().map_err(|_| Error::Ownership)?;
    // Like a runtime extension, a disk helper that is not usable takes
    // only its own launches offline: they are unsupported without it.
    let disks = match config
        .disks
        .as_ref()
        .map(|c| crate::disk::Helper::open(c).and_then(|h| h.check().map(|()| h)))
    {
        Some(Ok(helper)) => Some(helper),
        Some(Err(error)) => {
            eprintln!("shim disk helper unavailable: {error}");
            None
        }
        None => None,
    };
    let driver = if machine.drivers.iter().any(|d| d == "docker") {
        let driver = DockerDriver::new(state, node_id.clone())?;
        Some(match disks.clone() {
            Some(helper) => driver.with_disks(helper),
            None => driver,
        })
    } else {
        // Keep existing allocations recoverable; changing node labels is not a migration.
        if DockerDriver::has_allocations(state)? {
            return Err(Error::Ownership);
        }
        None
    };
    #[cfg(feature = "ziren")]
    let tee = match config.machine.tee.clone() {
        Some(c) => {
            let tee = crate::tee::TeeDriver::connect(state, node_id.clone(), c).await?;
            Some(match disks.clone() {
                Some(helper) => tee.with_disks(helper),
                None => tee,
            })
        }
        None => None,
    };
    #[cfg(not(feature = "ziren"))]
    let tee = {
        if config.machine.tee.is_some() {
            return Err(Error::Unsupported);
        }
        None
    };
    if tee.is_none() && state.join("tee/profile.sha256").exists() {
        // A pending attestation may not have a Docker record yet. Preserve its
        // cleanup authority as well as the already-created workloads.
        return Err(Error::Ownership);
    }
    if config.openshell.is_none() && state.join("openshell.sqlite").exists() {
        return Err(Error::Ownership);
    }
    let mut openshell = config
        .openshell
        .map(|c| crate::openshell_daemon::OpenShellRuntime::open(state, node_id.clone(), c))
        .transpose()?;
    if let (Some(native), Some(helper)) = (&mut openshell, disks) {
        native.driver = native.driver.clone().with_disks(helper);
    }
    if let Some(native) = &mut openshell {
        for (name, value) in std::mem::take(&mut native.extension_configs) {
            let result = if name == crate::openshell::mandates::EXTENSION {
                match serde_json::from_value(value) {
                    Ok(config) => {
                        crate::openshell::mandates::Server::bind(
                            config,
                            native.driver.clone(),
                            stop.clone(),
                        )
                        .await
                    }
                    Err(_) => Err(Error::InvalidContract),
                }
            } else {
                Err(Error::Unsupported)
            };
            match result {
                Ok(server) => native.mandate_server = Some(server),
                // Optional node capability failure must not take unrelated
                // workloads offline. Bound launches still fail closed.
                Err(error) => eprintln!("shim runtime extension unavailable: {error}"),
            }
        }
    }

    let socket_path = state.join("control.sock");
    match std::fs::remove_file(&socket_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Unavailable),
    }
    let listener = UnixListener::bind(&socket_path).map_err(|_| Error::Unavailable)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::Unavailable)?;
    let networks_dir = state.join("networks");
    std::fs::create_dir_all(&networks_dir).map_err(|_| Error::Unavailable)?;
    std::fs::set_permissions(&networks_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::Unavailable)?;
    let daemon = Arc::new(Daemon {
        driver,
        tee,
        machine,
        machine_config_sha256,
        openshell,
        node_id,
        creations: Mutex::new(()),
        networks_dir,
        networks: Mutex::new(HashMap::new()),
        connector: config.connector,
        disks: config.disks,
    });
    daemon.recover().await?;
    let slots = Arc::new(Semaphore::new(32));
    let mut requests = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = requests.join_next(), if !requests.is_empty() => {},
            incoming = listener.accept() => {
                let (socket, _) = incoming.map_err(|_| Error::Unavailable)?;
                let Ok(slot) = slots.clone().try_acquire_owned() else { continue; };
                let daemon = daemon.clone();
                requests.spawn(async move { let _slot = slot; let _ = daemon.connection(socket).await; });
            }
        }
    }
    drop(listener);
    let _ = std::fs::remove_file(&socket_path);
    // Finish accepted lifecycle operations before shutting down connectors.
    while requests.join_next().await.is_some() {}
    for (_, task) in daemon.networks.lock().await.drain() {
        if task.outlives {
            continue;
        }
        task.stop.cancel();
        let _ = task.task.await;
    }
    drop(lock);
    Ok(())
}

/// One line per allocation request, without its payload. A provision refused
/// in the OpenShell driver also logs the step that refused it.
fn logged(
    command: &str,
    execution: &ExecutionIdentity,
    outcome: std::result::Result<crate::openshell_lifecycle::ProvisioningPhase, &Error>,
) {
    match outcome {
        Ok(phase) => tracing::info!(
            namespace = %execution.namespace,
            workload = %execution.workload,
            allocation = %execution.allocation_id,
            generation = execution.generation,
            ?phase,
            "{command}"
        ),
        Err(error) => tracing::warn!(
            namespace = %execution.namespace,
            workload = %execution.workload,
            allocation = %execution.allocation_id,
            generation = execution.generation,
            error = ?error,
            "{command} refused"
        ),
    }
}
