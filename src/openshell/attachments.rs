//! GPU and durable-storage attachments for the unmodified native Docker driver.
//! Fleet/Ray choose the GPUs and the admitted app manifest chooses the mounts;
//! this module only translates them into upstream's exact CDI device and named
//! volume forms, and binds the gateway's native bytes to that translation.
use crate::{
    runtime::{DurableMount, LaunchRequest},
    Error, Result,
};
use openshell_core::resource_admission::DriverAdmissionConfig;
use prost_types::{value::Kind, ListValue, Struct, Value};
use std::{collections::BTreeMap, process::Stdio, time::Duration};

/// Upstream's CDI name for NVIDIA devices; Ray ids are the device indexes.
const CDI_GPU_PREFIX: &str = "nvidia.com/gpu=";
/// Upstream substitutes this whole label value with the sandbox workspace.
const WORKSPACE_PLACEHOLDER: &str = "${workspace}";
const MAX_ATTACHMENTS: usize = 16;

fn string(value: impl Into<String>) -> Value {
    Value {
        kind: Some(Kind::StringValue(value.into())),
    }
}

/// Shape checks only. Fleet separately binds GPUs to Ray's grant and mounts
/// to the admitted manifest before any launch reaches a node.
pub(crate) fn validate(request: &LaunchRequest) -> Result<()> {
    let mut gpus = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    let mut targets = std::collections::BTreeSet::new();
    if request.gpus.len() > MAX_ATTACHMENTS
        || request.mounts.len() > MAX_ATTACHMENTS
        || request.disks.len() > MAX_ATTACHMENTS
        || request.disks.iter().any(|d| {
            d.validate().is_err()
                || !valid_target(&d.target)
                || !targets.insert(&d.target)
                || request.disks.iter().filter(|o| o.name == d.name).count() > 1
        })
        || request.gpus.iter().any(|id| {
            id.is_empty()
                || id.len() > 64
                || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || !gpus.insert(id)
        })
        || request.mounts.iter().any(|m| {
            !valid_name(&m.name)
                || !valid_target(&m.target)
                || !names.insert(&m.name)
                || !targets.insert(&m.target)
        })
    {
        return Err(Error::InvalidContract);
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_target(target: &str) -> bool {
    target.len() <= 1024
        && target.starts_with('/')
        && target
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'\\' && b != b',' && b != b':')
        && target[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Stable across generations, so data survives replacement and resume, but
/// scoped to one workload: another workload cannot name this volume.
pub fn volume_name(request: &LaunchRequest, mount: &DurableMount) -> Result<String> {
    let digest = trusted_rail::rego::commitment(
        "trusted-shim.openshell.volume.v1",
        &(
            &request.execution.namespace,
            &request.execution.workload,
            &mount.name,
        ),
    )
    .map_err(|_| Error::InvalidContract)?;
    Ok(format!("fleet-{}", &digest[..40]))
}

/// A disk's volume, named from its id, so each generation finds the same one.
pub(crate) fn disk_volume_name(id: &str) -> String {
    format!("fleet-disk-{id}")
}

/// A policy-bound launch's image-file disks. The native driver mounts each as a
/// labelled local volume backed by the disk's mount directory (`ensure_disk_volumes`),
/// which does not exist unless the shim's helper mounted it, so a container can never
/// write to the host's own disk in its place.
pub(crate) fn disks(
    request: &LaunchRequest,
    owner: crate::disk::Owner,
) -> Result<Vec<crate::disk::Attached>> {
    if request.disks.is_empty() {
        return Ok(Vec::new());
    }
    let slot = crate::openshell_lifecycle::slot(&request.execution)?;
    Ok(request
        .disks
        .iter()
        .map(|d| crate::disk::Attached {
            id: crate::disk::id(&slot, &d.name),
            target: d.target.clone(),
            bytes: d.bytes,
            owner,
            bytes_per_inode: d.bytes_per_inode,
        })
        .collect())
}

/// The selected driver's inner `driver_config`, exactly as upstream forwards it.
pub(crate) fn driver_config(request: &LaunchRequest) -> Result<Option<Struct>> {
    let mut fields = BTreeMap::new();
    if !request.gpus.is_empty() {
        let devices = request
            .gpus
            .iter()
            .map(|id| string(format!("{CDI_GPU_PREFIX}{id}")))
            .collect();
        fields.insert(
            "cdi_devices".to_owned(),
            Value {
                kind: Some(Kind::ListValue(ListValue { values: devices })),
            },
        );
    }
    if !request.mounts.is_empty() || !request.disks.is_empty() {
        let mut mounts = Vec::new();
        for mount in &request.mounts {
            mounts.push(Value {
                kind: Some(Kind::StructValue(Struct {
                    fields: BTreeMap::from([
                        ("type".to_owned(), string("volume")),
                        ("source".to_owned(), string(volume_name(request, mount)?)),
                        ("target".to_owned(), string(mount.target.clone())),
                        (
                            "read_only".to_owned(),
                            Value {
                                kind: Some(Kind::BoolValue(mount.read_only)),
                            },
                        ),
                    ]),
                })),
            });
        }
        let slot = (!request.disks.is_empty())
            .then(|| crate::openshell_lifecycle::slot(&request.execution))
            .transpose()?;
        for disk in &request.disks {
            let id = crate::disk::id(slot.as_deref().unwrap_or_default(), &disk.name);
            mounts.push(Value {
                kind: Some(Kind::StructValue(Struct {
                    fields: BTreeMap::from([
                        ("type".to_owned(), string("volume")),
                        ("source".to_owned(), string(disk_volume_name(&id))),
                        ("target".to_owned(), string(disk.target.clone())),
                        (
                            "read_only".to_owned(),
                            Value {
                                kind: Some(Kind::BoolValue(false)),
                            },
                        ),
                    ]),
                })),
            });
        }
        fields.insert(
            "mounts".to_owned(),
            Value {
                kind: Some(Kind::ListValue(ListValue { values: mounts })),
            },
        );
    }
    Ok((!fields.is_empty()).then_some(Struct { fields }))
}

/// The public envelope keyed by the active compute driver.
pub(crate) fn public_driver_config(request: &LaunchRequest) -> Result<Option<Struct>> {
    Ok(driver_config(request)?.map(|inner| Struct {
        fields: BTreeMap::from([(
            "docker".to_owned(),
            Value {
                kind: Some(Kind::StructValue(inner)),
            },
        )]),
    }))
}

/// Exactly one GPU per granted device; never a driver-chosen default.
pub(crate) fn gpu_count(request: &LaunchRequest) -> Option<u32> {
    (!request.gpus.is_empty()).then_some(request.gpus.len() as u32)
}

async fn docker(args: &[&str]) -> Result<Vec<u8>> {
    // Same pinned local daemon as the Docker runtime path. Workload environment
    // cannot redirect DOCKER_HOST or a context. Never log argv or Docker errors.
    let mut command = tokio::process::Command::new("/usr/bin/docker");
    command
        .arg("--host=unix:///var/run/docker.sock")
        .args(args)
        .env_remove("DOCKER_CONTEXT")
        .env_remove("DOCKER_HOST")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(60), command.output())
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?;
    if !output.status.success() {
        return Err(Error::Unavailable);
    }
    Ok(output.stdout)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Volume {
    driver: String,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    options: Option<BTreeMap<String, String>>,
}

async fn inspect(name: &str) -> Result<Option<Volume>> {
    // `inspect` alone cannot distinguish absence from an unavailable daemon.
    let filter = format!("name=^{name}$");
    let listed = docker(&["volume", "ls", "-q", "--filter", &filter]).await?;
    if !String::from_utf8_lossy(&listed)
        .split_whitespace()
        .any(|v| v == name)
    {
        return Ok(None);
    }
    let raw = docker(&["volume", "inspect", "--format", "{{json .}}", name]).await?;
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|_| Error::Unavailable)
}

fn admission(policy: &str) -> Result<DriverAdmissionConfig> {
    let admission: DriverAdmissionConfig =
        serde_json::from_str(policy.strip_prefix("v1:").ok_or(Error::Untrusted)?)
            .map_err(|_| Error::Untrusted)?;
    admission.validate().map_err(|_| Error::Untrusted)?;
    Ok(admission)
}

/// Whether the node's acknowledged driver policy accepts attachments at all.
/// Advertised so Fleet never places GPU or durable-storage workloads elsewhere.
pub(crate) fn supported(admission_policy: &str) -> bool {
    admission(admission_policy).is_ok_and(|a| a.allow_driver_config)
}

/// The node's admission policy, the launch's workspace, and the labels that
/// policy requires of a volume in it.
fn labels(
    namespace: &str,
    admission_policy: &str,
) -> Result<(DriverAdmissionConfig, String, BTreeMap<String, String>)> {
    let admission = admission(admission_policy)?;
    if !admission.allow_driver_config {
        return Err(Error::Unsupported);
    }
    let workspace = crate::openshell_gateway::workspace_name(namespace);
    let labels = admission
        .resource_admission
        .required_labels
        .iter()
        .map(|(k, v)| {
            let value = if v == WORKSPACE_PLACEHOLDER {
                workspace.clone()
            } else {
                v.clone()
            };
            (k.clone(), value)
        })
        .collect();
    Ok((admission, workspace, labels))
}

async fn create(name: &str, labels: &BTreeMap<String, String>, opts: &[String]) -> Result<()> {
    let mut args = vec!["volume", "create", "--driver", "local"];
    let pairs: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    for pair in &pairs {
        args.extend(["--label", pair.as_str()]);
    }
    for opt in opts {
        args.extend(["--opt", opt.as_str()]);
    }
    args.push(name);
    docker(&args).await.map(drop)
}

/// The local volume's options that back a disk's volume with its mount directory.
fn disk_options(id: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("type".to_owned(), "none".to_owned()),
        ("o".to_owned(), "bind".to_owned()),
        (
            "device".to_owned(),
            crate::disk::source(id).to_string_lossy().into_owned(),
        ),
    ])
}

/// Whether a held volume is exactly the disk's: a local volume with these labels,
/// backed by the disk's mount directory and nothing else.
fn is_disk_volume(volume: &Volume, labels: &BTreeMap<String, String>, id: &str) -> bool {
    volume.driver == "local"
        && volume.labels.as_ref() == Some(labels)
        && volume.options.as_ref() == Some(&disk_options(id))
}

/// Provision each disk's volume once the helper has mounted the disk: a local
/// volume backed by its mount directory, with the labels the node's admission
/// policy requires, which upstream admits where it refuses every host bind. An
/// existing volume of that name is used only if it is exactly the disk's.
pub(crate) async fn ensure_disk_volumes(
    namespace: &str,
    disks: &[crate::disk::Attached],
    admission_policy: &str,
) -> Result<()> {
    if disks.is_empty() {
        return Ok(());
    }
    let (_, _, mut labels) = labels(namespace, admission_policy)?;
    labels.insert("trusted-shim.openshell/disk".into(), "v1".into());
    for disk in disks {
        if !crate::disk::is_mounted(&disk.id) {
            return Err(Error::Unavailable);
        }
        let name = disk_volume_name(&disk.id);
        if inspect(&name).await?.is_none() {
            let opts: Vec<String> = disk_options(&disk.id)
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            create(&name, &labels, &opts).await?;
        }
        // Verify what the daemon holds, including after a concurrent create.
        let volume = inspect(&name).await?.ok_or(Error::Unavailable)?;
        if !is_disk_volume(&volume, &labels, &disk.id) {
            return Err(Error::Untrusted);
        }
    }
    Ok(())
}

/// Removes the disks' volumes, before the disks themselves are deleted.
pub(crate) async fn remove_disk_volumes(disks: &[crate::disk::Attached]) -> Result<()> {
    for disk in disks {
        let name = disk_volume_name(&disk.id);
        if inspect(&name).await?.is_some() {
            docker(&["volume", "rm", &name]).await?;
        }
    }
    Ok(())
}

/// Idempotently provision each durable volume with the labels the node's
/// upstream admission policy requires for this workspace. Existing volumes are
/// never relabeled or adopted unless upstream admission already accepts them,
/// and must be plain local volumes, not host binds. Volumes are never removed
/// here: cleanup of a runtime keeps its data for later generations.
pub(crate) async fn ensure_volumes(request: &LaunchRequest, admission_policy: &str) -> Result<()> {
    if request.mounts.is_empty() {
        return Ok(());
    }
    let (admission, workspace, mut labels) =
        labels(&request.execution.namespace, admission_policy)?;
    labels.insert("trusted-shim.openshell/volume".into(), "v1".into());
    for mount in &request.mounts {
        let name = volume_name(request, mount)?;
        if inspect(&name).await?.is_none() {
            create(&name, &labels, &[]).await?;
        }
        // Verify what the daemon holds, including after a concurrent create.
        let volume = inspect(&name).await?.ok_or(Error::Unavailable)?;
        let held = volume.labels.unwrap_or_default();
        if volume.driver != "local"
            || volume.options.is_some_and(|o| !o.is_empty())
            || held
                .get("trusted-shim.openshell/volume")
                .map(String::as_str)
                != Some("v1")
            || (admission.resource_admission.enabled
                && admission
                    .resource_admission
                    .admit(&workspace, &held)
                    .is_err())
        {
            return Err(Error::Untrusted);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_volume_is_used_only_if_its_labels_and_device_are_the_disks() {
        let id = "ab".repeat(32);
        let labels = BTreeMap::from([("openshell.ai/workspace".to_owned(), "w".to_owned())]);
        let volume = |labels: &BTreeMap<String, String>, id: &str| Volume {
            driver: "local".into(),
            labels: Some(labels.clone()),
            options: Some(disk_options(id)),
        };
        assert!(is_disk_volume(&volume(&labels, &id), &labels, &id));
        let mut other = labels.clone();
        other.insert("openshell.ai/workspace".into(), "x".into());
        assert!(!is_disk_volume(&volume(&other, &id), &labels, &id));
        assert!(!is_disk_volume(
            &volume(&labels, &"cd".repeat(32)),
            &labels,
            &id
        ));
        let mut plain = volume(&labels, &id);
        plain.options = None;
        assert!(!is_disk_volume(&plain, &labels, &id));
    }

    #[tokio::test]
    async fn a_disk_that_is_not_mounted_gets_no_volume() {
        let disk = crate::disk::Attached {
            id: "ef".repeat(32),
            target: "/home/agent".into(),
            bytes: 1 << 30,
            owner: crate::disk::Owner {
                uid: 1000,
                gid: 1000,
            },
            bytes_per_inode: None,
        };
        assert!(matches!(
            ensure_disk_volumes("ns", &[disk], r#"v1:{"allow_driver_config":true}"#).await,
            Err(Error::Unavailable)
        ));
    }

    #[test]
    fn attachments_are_supported_only_by_an_acknowledged_permissive_policy() {
        let allowed = r#"v1:{"allow_driver_config":true}"#;
        assert!(super::supported(allowed));
        for policy in [
            r#"v1:{"allow_driver_config":false}"#,
            r#"v1:{}"#,
            r#"{"allow_driver_config":true}"#,
            "approved",
            "",
        ] {
            assert!(!super::supported(policy), "{policy}");
        }
    }
}
