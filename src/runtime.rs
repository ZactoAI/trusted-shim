use crate::{attestation::AttestationRequirement, proof::ProofRequirement, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use trusted_contracts::{ExecutionIdentity, PolicyRef};
use trusted_data_router::ServiceSpec;
use trusted_rail::{EvaluationRequest, ExecutionGrant};

/// Hard limits, not merely Ray admission resources. An unsupported explicit
/// limit must fail; implementations must report effective values after launch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub cpu_millicores: Option<u64>,
    pub memory_bytes: Option<u64>,
    /// Relative CPU weight under contention, Docker's `--cpu-shares` (cgroup v2
    /// `cpu.weight`), within 2..=262144. None keeps the runtime's default
    /// weight of 1024. Omission preserves existing launch commitments and
    /// recovery journals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_shares: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRequirements {
    pub attestation: AttestationRequirement,
    pub policy_proof: ProofRequirement,
    pub attestation_proof: ProofRequirement,
}

/// Built from existing app manifests by an authorized control-plane adapter.
/// `driver` identifies runtime infrastructure, not agent business logic. Environment
/// may contain credentials, so the launch request deliberately has no Debug impl.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchRequest {
    pub execution: ExecutionIdentity,
    /// Required native middleware extensions. Keys identify versioned adapters;
    /// payloads are opaque to the scheduler and never enter the sandbox.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
    pub driver: String,
    pub image: String,
    pub command: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub limits: ResourceLimits,
    pub policy: PolicyRef,
    /// User-authored OpenShell access rules, independent of the runtime driver.
    /// None means no restrictions beyond the driver's own boundary. Omission
    /// preserves existing launch commitments and recovery journals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_policy_sha256: Option<String>,
    pub trust: TrustRequirements,
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub driver_options: serde_json::Value,
    /// Host GPU ids Fleet/Ray granted to this exact allocation. The native
    /// driver receives exactly these CDI devices, never a count-only request.
    /// Omission preserves existing launch commitments and recovery journals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpus: Vec<String>,
    /// Durable storage that outlives generations of this workload. The node
    /// derives each volume from the execution's namespace/workload and `name`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<DurableMount>,
    /// Image-file disks of a policy-bound launch, which the native driver mounts as
    /// labelled volumes backed by them:
    /// owned by its policy's numeric `run_as_user` and `run_as_group`. A launch
    /// on the shim's own drivers names its disks in `driver_options.disks`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<crate::disk::Disk>,
}

/// A named, node-local volume scoped to one workload; never a host path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableMount {
    pub name: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    Starting,
    Ready,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub execution: ExecutionIdentity,
    pub runtime_id: String,
    pub state: RuntimeState,
    pub effective_limits: ResourceLimits,
    pub port: Option<u16>,
    /// How the container's process ended, once it has: set while `state` is
    /// `stopped` and the container exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitStatus>,
}

/// How a runtime's process ended, as its container reports it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitStatus {
    /// The process's exit code; 128 + n after signal n, as for a shell.
    pub code: i64,
    /// The kernel's OOM killer ended a process in the container.
    pub oom_killed: bool,
    /// When the process last started and when it ended, in RFC 3339.
    pub started_at: String,
    pub finished_at: String,
}

/// One machine, with no node selection or cluster resource allocator.
/// Each call must verify full execution ownership. Replayed launches are
/// idempotent for the same authorized request; divergent requests are rejected.
#[async_trait]
pub trait RuntimeDriver: Send + Sync {
    async fn launch(&self, request: &LaunchRequest) -> Result<RuntimeStatus>;
    async fn inspect(&self, execution: &ExecutionIdentity) -> Result<RuntimeStatus>;
    async fn stop(&self, execution: &ExecutionIdentity) -> Result<()>;
    /// Success means cleanup is confirmed, so Fleet may release reservations.
    /// Correctly owned cleanup must remain possible after trust credentials expire.
    async fn delete(&self, execution: &ExecutionIdentity) -> Result<()>;
}

/// A non-bypassable action boundary. The implementation checks/consumes the
/// central single-use grant against this exact request before invoking upstream
/// enforcement. Network connection authorization alone is not an execution grant.
#[async_trait]
pub trait ActionExecutor: Send + Sync {
    /// Returns a bounded application result. Streaming operations need a separate
    /// data-plane adapter; they must not tunnel payloads through the control gateway.
    async fn execute(&self, request: &EvaluationRequest, grant: &ExecutionGrant)
        -> Result<Vec<u8>>;
}
