//! Durable ownership for native OpenShell provisioning. This is a privileged
//! node adapter, not an agent API. The authorization ledger stays in the central
//! gateway; a node must use an authenticated client for that authority.
//!
//! Compute readiness is deliberately not application readiness. Only the native
//! gateway can join supervisor, policy and fence evidence before exposing a route.
use crate::{
    admission::execution_digest,
    attestation::AttestationRequirement,
    openshell::{NativeCreate, NativeDriver},
    proof::ProofRequirement,
    runtime::LaunchRequest,
    Error, Result,
};
use fs2::FileExt;
use openshell_core::proto::compute::v1::DriverSandbox;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use trusted_contracts::ExecutionIdentity;
use trusted_rail::{rego::commitment, AuthorizationLedger, EvaluationRequest, ExecutionGrant};

fn hash(domain: &str, value: &impl Serialize) -> Result<String> {
    commitment(domain, value).map_err(|_| Error::InvalidContract)
}
fn db<T>(result: rusqlite::Result<T>) -> Result<T> {
    result.map_err(|_| Error::Unavailable)
}

/// These parameters must be evaluated by Rail before obtaining a proof-backed
/// grant. The native digest binds the exact gateway-prepared protobuf bytes,
/// including split launch credentials, without putting credentials in the proof.
impl NativeCreate {
    pub fn authorization_parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "launch_sha256": self.launch_sha256,
            "native_sha256": self.native_sha256,
            "native_policy_sha256": self.policy_sha256,
        })
    }
    pub fn authorization_resource(&self) -> String {
        format!("openshell/sandbox/{}", self.sandbox.id)
    }

    /// Shared by central delivery admission and the final machine boundary.
    /// This checks bindings only; central Consume still verifies freshness and
    /// the proof-backed single-use grant before the native mutation.
    pub fn validate_authorization(
        &self,
        request: &LaunchRequest,
        authorization: &EvaluationRequest,
    ) -> Result<()> {
        if self.launch_sha256 != hash("trusted-shim.launch.v1", request)?
            || self.sandbox.workspace
                != crate::openshell_gateway::workspace_name(&request.execution.namespace)
            || authorization.execution != request.execution
            || authorization.operation != "runtime.create"
            || authorization.resource != self.authorization_resource()
            || authorization.parameters != self.authorization_parameters()
        {
            return Err(Error::Untrusted);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisioningPhase {
    Reserved,
    Authorizing,
    Dispatched,
    Created,
    Stopping,
    Stopped,
    Deleting,
    Deleted,
}

/// The step of a provision that refused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchStep {
    /// The launch asks for `mandate-v2` and this node's mandate server is not up.
    MandateServer,
    /// The launch has services and the node has no supervisor image.
    Supervisor,
    NativeValidation,
    Ledger,
    Grant,
    /// The launch's attestation or proof requirements.
    Trust,
    Authorization,
    /// The slot or its sandbox belongs to another execution.
    Ownership,
    Attestation,
    Disks,
    Dispatch,
    /// The policy grant was not consumed.
    Consume,
    Send,
}

/// Why the last provision of an allocation was refused. Kept on its record
/// until a launch succeeds; it names the error's kind, never its detail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub step: LaunchStep,
    pub error: String,
    /// Unix seconds.
    pub at: u64,
}

/// No native spec, environment, credentials or platform diagnostic messages.
#[derive(Clone, Debug, Serialize)]
pub struct ProvisioningStatus {
    pub execution: ExecutionIdentity,
    pub sandbox_id: String,
    pub phase: ProvisioningPhase,
    pub present: bool,
    pub platform_ready: bool,
    /// Sanitized native protobuf, for Fleet's control-plane observation only.
    /// This is not a service route or a declaration of application readiness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_observation_base64: Option<String>,
    /// Why its last provision was refused, until one succeeds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<Refusal>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    execution: ExecutionIdentity,
    launch_sha256: String,
    native_sha256: String,
    authorization_sha256: String,
    sandbox_id: String,
    sandbox_name: String,
    workspace: String,
    phase: ProvisioningPhase,
    instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    services: Option<crate::openshell_services::AdmittedServices>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mandates: Option<trusted_rail_execution::LaunchBinding>,
    /// Its image-file disks, bound into the sandbox; they outlive its generations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    disks: Vec<crate::disk::Attached>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<Refusal>,
}

/// An allocation's native slot: the same for each of its generations on its node.
pub(crate) fn slot(e: &ExecutionIdentity) -> Result<String> {
    if e.generation == 0
        || [
            &e.namespace,
            &e.workload,
            &e.allocation_id,
            &e.lease_id,
            &e.node_id,
        ]
        .iter()
        .any(|v| v.is_empty() || v.len() > 256 || v.contains('\0'))
    {
        return Err(Error::InvalidContract);
    }
    hash(
        "trusted-shim.openshell.slot.v1",
        &(&e.namespace, &e.workload, &e.allocation_id, &e.node_id),
    )
}

/// The directory is node-private and durable across upgrades. Tombstones and
/// sandbox identity claims are retained; wiping it while allocations exist is unsafe.
#[derive(Clone)]
pub struct ManagedNativeDriver {
    state: PathBuf,
    node_id: String,
    connection: Arc<Mutex<Connection>>,
    native: NativeDriver,
    /// The root helper for image-file disks, where the node has one.
    disks: Option<crate::disk::Helper>,
}

impl ManagedNativeDriver {
    pub(crate) fn claims(&self, execution: &ExecutionIdentity) -> Result<bool> {
        Ok(self.read(&self.slot(execution)?)?.is_some_and(|r| {
            r.phase != ProvisioningPhase::Deleted || r.execution.generation >= execution.generation
        }))
    }
    pub fn open(state: PathBuf, node_id: String, native: NativeDriver) -> Result<Self> {
        if !state.is_absolute() || node_id.is_empty() {
            return Err(Error::InvalidContract);
        }
        let metadata = std::fs::symlink_metadata(&state).map_err(|_| Error::Unavailable)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Untrusted);
        }
        let path = state.join("openshell.sqlite");
        crate::database::private(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => Error::Untrusted,
            _ => Error::Unavailable,
        })?;
        let connection = db(Connection::open(path))?;
        db(connection.busy_timeout(std::time::Duration::from_secs(5)))?;
        db(connection.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS allocations(slot TEXT PRIMARY KEY, record TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS identities(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL);",
        ))?;
        db(connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS mandate_receipts(
            sandbox TEXT NOT NULL, request TEXT NOT NULL, receipt TEXT NOT NULL,
            PRIMARY KEY(sandbox,request));",
        ))?;
        File::open(&state)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            state,
            node_id,
            connection: Arc::new(Mutex::new(connection)),
            native,
            disks: None,
        })
    }

    /// Launches may ask for image-file disks, which `helper` attaches.
    pub fn with_disks(mut self, helper: crate::disk::Helper) -> Self {
        self.disks = Some(helper);
        self
    }

    pub fn has_disks(&self) -> bool {
        self.disks.is_some()
    }

    /// Runs the disk helper's `op` for each of `disks`.
    async fn each_disk(
        &self,
        disks: &[crate::disk::Attached],
        op: impl Fn(&crate::disk::Attached) -> crate::disk::Op,
    ) -> Result<()> {
        if disks.is_empty() {
            return Ok(());
        }
        let helper = self.disks.as_ref().ok_or(Error::Unsupported)?;
        for disk in disks {
            helper.run(&op(disk)).await?;
        }
        Ok(())
    }

    fn private_file(path: PathBuf) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| Error::Unavailable)?;
        let m = file.metadata().map_err(|_| Error::Unavailable)?;
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.permissions().mode() & 0o077 != 0
            || m.nlink() != 1
        {
            return Err(Error::Untrusted);
        }
        Ok(file)
    }
    fn slot(&self, e: &ExecutionIdentity) -> Result<String> {
        if e.node_id != self.node_id {
            return Err(Error::Ownership);
        }
        slot(e)
    }
    async fn lock(&self, slot: &str) -> Result<File> {
        let path = self.state.join(format!("openshell-{slot}.lock"));
        tokio::task::spawn_blocking(move || {
            let file = Self::private_file(path)?;
            file.lock_exclusive().map_err(|_| Error::Unavailable)?;
            Ok(file)
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
    fn read(&self, slot: &str) -> Result<Option<Record>> {
        let c = self.connection.lock().map_err(|_| Error::Unavailable)?;
        let record: Option<String> = db(c
            .query_row(
                "SELECT record FROM allocations WHERE slot=?1",
                [slot],
                |r| r.get(0),
            )
            .optional())?;
        record
            .map(|r| serde_json::from_str(&r).map_err(|_| Error::Untrusted))
            .transpose()
    }
    fn save(&self, slot: &str, record: &Record, fresh: bool) -> Result<()> {
        let json = serde_json::to_string(record).map_err(|_| Error::InvalidContract)?;
        let mut c = self.connection.lock().map_err(|_| Error::Unavailable)?;
        let tx = db(c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate))?;
        if fresh {
            tx.execute(
                "INSERT INTO identities VALUES(?1,?2)",
                params![record.sandbox_id, record.sandbox_name],
            )
            .map_err(|_| Error::Ownership)?;
        }
        db(tx.execute("INSERT INTO allocations VALUES(?1,?2) ON CONFLICT(slot) DO UPDATE SET record=excluded.record", params![slot, json]))?;
        db(tx.commit())
    }
    fn owned(&self, slot: &str, execution: &ExecutionIdentity) -> Result<Record> {
        let record = self.read(slot)?.ok_or(Error::Ownership)?;
        if &record.execution != execution {
            return Err(Error::Ownership);
        }
        Ok(record)
    }
    async fn observe(&self, slot: &str, record: &mut Record) -> Result<Option<DriverSandbox>> {
        if record.sandbox_id.is_empty() {
            return Ok(None);
        }
        let sandbox = self
            .native
            .inspect(&record.sandbox_id, &record.sandbox_name)
            .await?;
        if let Some(s) = &sandbox {
            if s.workspace != record.workspace {
                return Err(Error::Ownership);
            }
            if let Some(status) = &s.status {
                if let Some(expected) = &record.instance_id {
                    if status.instance_id != *expected {
                        return Err(Error::Ownership);
                    }
                } else if !status.instance_id.is_empty() {
                    record.instance_id = Some(status.instance_id.clone());
                    self.save(slot, record, false)?;
                }
            }
        }
        Ok(sandbox)
    }
    fn status(record: &Record, sandbox: Option<&DriverSandbox>) -> ProvisioningStatus {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use prost::Message;
        ProvisioningStatus {
            execution: record.execution.clone(),
            sandbox_id: record.sandbox_id.clone(),
            phase: record.phase,
            last_error: record.last_error.clone(),
            native_observation_base64: sandbox
                .and_then(|s| crate::openshell_gateway::control_observation(s).ok())
                .map(|s| STANDARD.encode(s.encode_to_vec())),
            present: sandbox.is_some(),
            platform_ready: sandbox.and_then(|s| s.status.as_ref()).is_some_and(|s| {
                !s.deleting
                    && s.conditions
                        .iter()
                        .any(|c| c.r#type == "Ready" && c.status == "True")
            }),
        }
    }

    /// Grant is minted only after remote policy proof verification. Replays only
    /// inspect the original sandbox; neither a timeout nor a missing resource
    /// authorizes another CreateSandbox. The owner must reconcile ambiguous work.
    pub async fn launch(
        &self,
        request: &LaunchRequest,
        prepared: NativeCreate,
        authorization: &EvaluationRequest,
        grant: &ExecutionGrant,
        ledger: &dyn AuthorizationLedger,
    ) -> Result<ProvisioningStatus> {
        self.launch_with_attestation(request, prepared, authorization, grant, ledger, None)
            .await
    }

    /// The node-owned gate applies to every new native create on a TEE node.
    /// Reconciliation and cleanup remain independent of proof service availability.
    pub async fn launch_with_attestation(
        &self,
        request: &LaunchRequest,
        prepared: NativeCreate,
        authorization: &EvaluationRequest,
        grant: &ExecutionGrant,
        ledger: &dyn AuthorizationLedger,
        attestation: Option<&crate::tee::AttestationGate>,
    ) -> Result<ProvisioningStatus> {
        let mut step = LaunchStep::Trust;
        let launched = self
            .launch_steps(
                request,
                prepared,
                authorization,
                grant,
                ledger,
                attestation,
                &mut step,
            )
            .await;
        if let Err(error) = &launched {
            self.refuse(&request.execution, step, error).await;
        }
        launched
    }

    /// Logs a refused provision and keeps the reason on the allocation's record,
    /// if it has one for this execution. Recording it is best effort.
    pub async fn refuse(&self, execution: &ExecutionIdentity, step: LaunchStep, error: &Error) {
        tracing::warn!(
            namespace = %execution.namespace,
            workload = %execution.workload,
            allocation = %execution.allocation_id,
            generation = execution.generation,
            ?step,
            error = ?error,
            "provision refused"
        );
        let refusal = Refusal {
            step,
            error: format!("{error:?}"),
            at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        };
        let recorded = async {
            let slot = self.slot(execution)?;
            let _lock = self.lock(&slot).await?;
            match self.read(&slot)? {
                Some(mut record)
                    if record.execution == *execution
                        && !matches!(
                            record.phase,
                            ProvisioningPhase::Deleting | ProvisioningPhase::Deleted
                        ) =>
                {
                    record.last_error = Some(refusal);
                    self.save(&slot, &record, false)
                }
                _ => Ok(()),
            }
        }
        .await;
        if let Err(e) = recorded {
            tracing::warn!(allocation = %execution.allocation_id, error = ?e, "refusal not recorded");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch_steps(
        &self,
        request: &LaunchRequest,
        prepared: NativeCreate,
        authorization: &EvaluationRequest,
        grant: &ExecutionGrant,
        ledger: &dyn AuthorizationLedger,
        attestation: Option<&crate::tee::AttestationGate>,
        step: &mut LaunchStep,
    ) -> Result<ProvisioningStatus> {
        if let Some(gate) = attestation {
            gate.validate_request(request)?;
        } else if request.trust.attestation != AttestationRequirement::SkipNonTee
            || request.trust.attestation_proof != ProofRequirement::NotRequired
        {
            return Err(Error::Unsupported);
        }
        // This grant proves provisioning policy only. It does not enable a
        // proof-required agent action boundary or attest a non-TEE machine.
        if request.trust.policy_proof != ProofRequirement::NotRequired {
            return Err(Error::Unsupported);
        }
        *step = LaunchStep::Authorization;
        let digest = execution_digest(authorization, grant)?;
        prepared.validate_authorization(request, authorization)?;
        let services = crate::openshell_services::AdmittedServices::prepare(request, &prepared)?;
        *step = LaunchStep::Ownership;
        let slot = self.slot(&request.execution)?;
        let _lock = self.lock(&slot).await?;
        if let Some(mut old) = self.read(&slot)? {
            if old.execution == request.execution && old.phase != ProvisioningPhase::Reserved {
                if old.launch_sha256 != prepared.launch_sha256
                    || old.native_sha256 != prepared.native_sha256
                    || old.authorization_sha256 != digest
                    || !matches!(
                        old.phase,
                        ProvisioningPhase::Dispatched | ProvisioningPhase::Created
                    )
                {
                    return Err(Error::Ownership);
                }
                let observed = self.observe(&slot, &mut old).await?;
                return Ok(Self::status(&old, observed.as_ref()));
            }
            if old.execution != request.execution
                && (old.phase != ProvisioningPhase::Deleted
                    || request.execution.generation <= old.execution.generation
                    || self.observe(&slot, &mut old).await?.is_some())
            {
                return Err(Error::Ownership);
            }
        }
        if self
            .native
            .inspect(&prepared.sandbox.id, &prepared.sandbox.name)
            .await?
            .is_some()
        {
            return Err(Error::Ownership);
        }
        // Hashes bind the exact launch, native protobuf and policy; bearer
        // tokens never enter the RA witness. Do not consume the policy grant
        // until the synchronous RA gate has accepted the receipt.
        *step = LaunchStep::Attestation;
        let admission = if let Some(gate) = attestation {
            let admission = gate
                .authorize(&request.execution, &prepared.authorization_parameters())
                .await?;
            admission.ensure_fresh()?;
            Some(admission)
        } else {
            None
        };
        *step = LaunchStep::Disks;
        let disks = match &prepared
            .sandbox
            .spec
            .as_ref()
            .and_then(|s| s.policy.as_ref())
        {
            _ if request.disks.is_empty() => Vec::new(),
            Some(policy) => {
                if self.disks.is_none() {
                    return Err(Error::Unsupported);
                }
                super::attachments::disks(request, super::disk_owner(policy)?)?
            }
            None => return Err(Error::InvalidContract),
        };
        let mut record = Record {
            execution: request.execution.clone(),
            launch_sha256: prepared.launch_sha256.clone(),
            native_sha256: prepared.native_sha256.clone(),
            authorization_sha256: digest.clone(),
            sandbox_id: prepared.sandbox.id.clone(),
            sandbox_name: prepared.sandbox.name.clone(),
            workspace: prepared.sandbox.workspace.clone(),
            phase: ProvisioningPhase::Authorizing,
            instance_id: None,
            services,
            mandates: super::mandates::binding(request)?,
            disks,
            last_error: None,
        };
        // Idempotent and never consumes authority; upstream admission inspects
        // these volumes, so they must exist before native validation. A disk's
        // volume is backed by its mount, so it comes after the helper mounts it.
        self.native.ensure_volumes(request).await?;
        self.each_disk(&record.disks, |d| crate::disk::Op::Attach {
            id: d.id.clone(),
            bytes: d.bytes,
            owner: d.owner,
            bytes_per_inode: d.bytes_per_inode,
        })
        .await?;
        self.native
            .ensure_disk_volumes(request, &record.disks)
            .await?;
        *step = LaunchStep::Dispatch;
        let dispatch = self.native.prepare_dispatch(prepared).await?;
        self.save(&slot, &record, true)?;
        *step = LaunchStep::Consume;
        ledger
            .consume(grant, &request.execution, &digest)
            .await
            .map_err(|_| Error::Untrusted)?;
        execution_digest(authorization, grant)?; // consumption may outlive validity
        *step = LaunchStep::Send;
        record.phase = ProvisioningPhase::Dispatched;
        self.save(&slot, &record, false)?;
        execution_digest(authorization, grant)?;
        if let Some(admission) = &admission {
            admission.ensure_fresh()?;
        }
        dispatch.send().await?;
        record.phase = ProvisioningPhase::Created;
        self.save(&slot, &record, false)?;
        let observed = self.observe(&slot, &mut record).await?;
        Ok(Self::status(&record, observed.as_ref()))
    }

    pub async fn inspect(&self, execution: &ExecutionIdentity) -> Result<ProvisioningStatus> {
        let slot = self.slot(execution)?;
        let _lock = self.lock(&slot).await?;
        let mut record = self.owned(&slot, execution)?;
        let observed = self.observe(&slot, &mut record).await?;
        Ok(Self::status(&record, observed.as_ref()))
    }

    fn network_paths(&self, execution: &ExecutionIdentity) -> Result<(PathBuf, PathBuf)> {
        self.slot(execution)?;
        let id = hash("trusted-shim.openshell.network.v1", execution)?;
        Ok((
            self.state.join(format!("{id}.native-network.lock")),
            self.state.join(format!("{id}.native-network.closed")),
        ))
    }

    /// Durable single-use journal for this node's native request-bound ingress.
    pub(crate) fn invocation_journal(&self) -> PathBuf {
        self.state.join("native-http-invocations.sqlite")
    }

    /// Resolve only the immutable sandbox ID authenticated by OpenShell's
    /// extension JWT. Display names and workload headers confer no authority.
    /// The sandbox's mandate binding and the platform hosts its launch named.
    pub(crate) fn mandate_binding(
        &self,
        sandbox: &str,
    ) -> Result<(trusted_rail_execution::Binding, Vec<String>)> {
        let connection = self.connection.lock().map_err(|_| Error::Unavailable)?;
        let record: Option<String> = db(connection
            .query_row(
                "SELECT record FROM allocations WHERE json_extract(record,'$.sandbox_id')=?1",
                [sandbox],
                |r| r.get(0),
            )
            .optional())?;
        let record: Record =
            serde_json::from_str(&record.ok_or(Error::Ownership)?).map_err(|_| Error::Untrusted)?;
        if record.execution.node_id != self.node_id
            || !matches!(
                record.phase,
                ProvisioningPhase::Dispatched | ProvisioningPhase::Created
            )
        {
            return Err(Error::Ownership);
        }
        let launch = record.mandates.ok_or(Error::Untrusted)?;
        let hosts = launch.platform_hosts().to_vec();
        let binding = launch
            .bind(record.execution)
            .map_err(|_| Error::InvalidContract)?;
        Ok((binding, hosts))
    }

    /// `None` records a request passed to a platform host without the Authority.
    pub(crate) fn remember_mandate(
        &self,
        sandbox: &str,
        request: &str,
        receipt: Option<&trusted_rail_execution::Receipt>,
    ) -> Result<()> {
        let body = serde_json::to_string(&receipt).map_err(|_| Error::InvalidContract)?;
        let connection = self.connection.lock().map_err(|_| Error::Unavailable)?;
        db(connection.execute(
            "INSERT INTO mandate_receipts VALUES(?1,?2,?3)",
            params![sandbox, request, body],
        ))?;
        Ok(())
    }

    pub(crate) fn mandate_receipt(
        &self,
        sandbox: &str,
        request: &str,
    ) -> Result<Option<trusted_rail_execution::Receipt>> {
        let connection = self.connection.lock().map_err(|_| Error::Unavailable)?;
        let body: Option<String> = db(connection
            .query_row(
                "SELECT receipt FROM mandate_receipts WHERE sandbox=?1 AND request=?2",
                params![sandbox, request],
                |r| r.get(0),
            )
            .optional())?;
        serde_json::from_str(&body.ok_or(Error::Ownership)?).map_err(|_| Error::Untrusted)
    }
    pub(crate) async fn network_lease(
        &self,
        execution: &ExecutionIdentity,
    ) -> Result<crate::openshell_services::NativeNetworkLease> {
        let slot = self.slot(execution)?;
        let _lock = self.lock(&slot).await?;
        let mut record = self.owned(&slot, execution)?;
        if record.phase != ProvisioningPhase::Created {
            return Err(Error::Ownership);
        }
        let binding = record.services.clone().ok_or(Error::Unsupported)?;
        let sandbox = self
            .observe(&slot, &mut record)
            .await?
            .ok_or(Error::Ownership)?;
        if !Self::status(&record, Some(&sandbox)).platform_ready {
            return Err(Error::Unavailable);
        }
        let (path, closed) = self.network_paths(execution)?;
        let file = Self::private_file(path)?;
        file.try_lock_exclusive().map_err(|_| Error::Ownership)?;
        if closed.try_exists().map_err(|_| Error::Unavailable)? {
            return Err(Error::Ownership);
        }
        Ok(crate::openshell_services::NativeNetworkLease {
            fence: crate::data_plane::NetworkFence {
                _file: file,
                closed,
            },
            sandbox,
            binding,
        })
    }

    async fn drain_network(&self, execution: &ExecutionIdentity) -> Result<File> {
        let (path, closed) = self.network_paths(execution)?;
        Self::private_file(closed)?
            .sync_all()
            .map_err(|_| Error::Unavailable)?;
        File::open(&self.state)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Unavailable)?;
        let file = Self::private_file(path)?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match file.try_lock_exclusive() {
                Ok(()) => return Ok(file),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await
                }
                Err(_) => return Err(Error::Unavailable),
            }
        }
    }

    /// Hold an admitted allocation before private provisioning material arrives.
    /// No credentials, proof consumption or native mutation is needed. Cleanup
    /// leaves a tombstone so a delayed grant cannot revive a cancelled lease.
    pub async fn reserve(&self, execution: &ExecutionIdentity) -> Result<ProvisioningStatus> {
        let slot = self.slot(execution)?;
        let _lock = self.lock(&slot).await?;
        if let Some(mut old) = self.read(&slot)? {
            let observed = self.observe(&slot, &mut old).await?;
            if old.execution == *execution {
                return Ok(Self::status(&old, observed.as_ref()));
            }
            if old.phase != ProvisioningPhase::Deleted
                || execution.generation <= old.execution.generation
                || observed.is_some()
            {
                return Err(Error::Ownership);
            }
        }
        let record = Record {
            execution: execution.clone(),
            launch_sha256: String::new(),
            native_sha256: String::new(),
            authorization_sha256: String::new(),
            sandbox_id: String::new(),
            sandbox_name: String::new(),
            workspace: crate::openshell_gateway::workspace_name(&execution.namespace),
            phase: ProvisioningPhase::Reserved,
            mandates: None,
            instance_id: None,
            services: None,
            disks: Vec::new(),
            last_error: None,
        };
        self.save(&slot, &record, false)?;
        Ok(Self::status(&record, None))
    }

    /// Cleanup uses persisted ownership, even after the launch grant expires.
    pub async fn delete(&self, execution: &ExecutionIdentity) -> Result<()> {
        let slot = self.slot(execution)?;
        let _lock = self.lock(&slot).await?;
        let mut record = self.owned(&slot, execution)?;
        let observed = self.observe(&slot, &mut record).await?;
        // An unanswered create may still be in flight. An absent snapshot is
        // insufficient to release its reservation or authorize a new generation.
        if record.phase == ProvisioningPhase::Dispatched && observed.is_none() {
            return Err(Error::Unavailable);
        }
        record.phase = ProvisioningPhase::Deleting;
        self.save(&slot, &record, false)?;
        let _network = self.drain_network(execution).await?;
        if !record.sandbox_id.is_empty() {
            self.native
                .delete(&record.sandbox_id, &record.sandbox_name)
                .await?;
        }
        // The data stays for a later generation; see `delete_disks`.
        self.each_disk(&record.disks, |d| crate::disk::Op::Detach {
            id: d.id.clone(),
        })
        .await?;
        record.phase = ProvisioningPhase::Deleted;
        self.save(&slot, &record, false)
    }

    /// Deletes the disks of a deleted allocation, which keeps them for a later
    /// generation until then. Only its last generation's deleted record qualifies.
    pub async fn delete_disks(&self, execution: &ExecutionIdentity) -> Result<()> {
        let slot = self.slot(execution)?;
        let _lock = self.lock(&slot).await?;
        let mut record = self.owned(&slot, execution)?;
        if record.phase != ProvisioningPhase::Deleted {
            return Err(Error::Ownership);
        }
        super::attachments::remove_disk_volumes(&record.disks).await?;
        self.each_disk(&record.disks, |d| crate::disk::Op::Delete {
            id: d.id.clone(),
        })
        .await?;
        if !record.disks.is_empty() {
            record.disks.clear();
            self.save(&slot, &record, false)?;
        }
        Ok(())
    }

    pub async fn stop(&self, execution: &ExecutionIdentity) -> Result<()> {
        let slot = self.slot(execution)?;
        let _lock = self.lock(&slot).await?;
        let mut record = self.owned(&slot, execution)?;
        if matches!(
            record.phase,
            ProvisioningPhase::Deleting | ProvisioningPhase::Deleted
        ) {
            return Err(Error::Ownership);
        }
        let observed = self.observe(&slot, &mut record).await?;
        if record.phase == ProvisioningPhase::Dispatched && observed.is_none() {
            return Err(Error::Unavailable);
        }
        record.phase = ProvisioningPhase::Stopping;
        self.save(&slot, &record, false)?;
        let _network = self.drain_network(execution).await?;
        if !record.sandbox_id.is_empty() {
            self.native
                .stop(&record.sandbox_id, &record.sandbox_name)
                .await?;
        }
        let observed = self.observe(&slot, &mut record).await?;
        if observed.as_ref().is_some_and(|s| {
            !s.status.as_ref().is_some_and(|status| {
                status.conditions.iter().any(|c| {
                    c.r#type == "Ready" && c.status == "False" && c.reason == "ContainerExited"
                })
            })
        }) {
            return Err(Error::Unavailable);
        }
        record.phase = ProvisioningPhase::Stopped;
        self.save(&slot, &record, false)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_record_from_before_refusals_were_kept_still_loads() {
        let record: super::Record = serde_json::from_value(serde_json::json!({
            "execution": {"namespace": "n", "workload": "w", "allocation_id": "a",
                "lease_id": "l", "generation": 1, "node_id": "node"},
            "launch_sha256": "", "native_sha256": "", "authorization_sha256": "",
            "sandbox_id": "", "sandbox_name": "", "workspace": "ws",
            "phase": "reserved", "instance_id": null
        }))
        .unwrap();
        assert!(record.last_error.is_none());
        assert!(!serde_json::to_string(&record)
            .unwrap()
            .contains("last_error"));
    }
}
