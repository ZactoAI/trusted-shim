//! The always-present access layer is independent of runtime infrastructure.
//! An absent user policy adds no restriction to the driver's own boundary.
//! A configured policy must be enforced by the native OpenShell boundary;
//! failures must never turn it into the unrestricted default.
use crate::{runtime::LaunchRequest, Error, Result};

pub fn validate(request: &LaunchRequest) -> Result<()> {
    // Unknown required extensions must never disappear into a permissive driver.
    if request.extensions.len() > 8
        || serde_json::to_vec(&request.extensions)
            .map_err(|_| Error::InvalidContract)?
            .len()
            > 65536
        || request.extensions.values().any(|v| !v.is_object())
    {
        return Err(Error::InvalidContract);
    }
    if request
        .extensions
        .keys()
        .any(|key| key != super::mandates::EXTENSION)
    {
        return Err(Error::Unsupported);
    }
    super::mandates::binding(request)?;
    if let Some(hash) = &request.access_policy_sha256 {
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::InvalidContract);
        }
    }
    Ok(())
}

pub fn requires_native(request: &LaunchRequest) -> bool {
    // Compatibility for already prepared envelopes and durable allocations.
    request.access_policy_sha256.is_some()
        || !request.extensions.is_empty()
        || request.driver == "openshell"
}

pub fn driver_bounds(request: &LaunchRequest) -> Result<()> {
    validate(request)?;
    if requires_native(request) || !request.disks.is_empty() {
        return Err(Error::Unsupported);
    }
    Ok(())
}

pub fn native_policy(request: &LaunchRequest, actual_sha256: &str) -> Result<()> {
    validate(request)?;
    match request.access_policy_sha256.as_deref() {
        Some(expected) if expected == actual_sha256 => Ok(()),
        None if request.driver == "openshell" || !request.extensions.is_empty() => Ok(()),
        _ => Err(Error::Untrusted),
    }
}
