//! Per-allocation connector ownership. The runtime's persisted service map is
//! authoritative; a gateway response cannot redirect the local target.
use crate::{
    contracts::ExecutionIdentity,
    docker::DockerDriver,
    runtime::{RuntimeDriver, RuntimeState},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use trusted_data_router::ServiceSpec;
use trusted_router_transport::{
    edge,
    grants::{self, Purpose, Verifier},
};

/// Node-owned settings inside Fleet's existing apps.yaml, never agent input.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub gateway_url: String,
    pub relay_url: String,
    pub token_file: PathBuf,
    pub public_key_file: PathBuf,
    pub issuer: String,
    /// Operator-owned upstream helper, inside the existing node configuration.
    /// Omission preserves the transport of an already deployed node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_binary: Option<PathBuf>,
    /// The relays that serve beside each other behind `relay_url`, by name. Each service
    /// keeps a tunnel to every one, at `relay/NAME/`, and is reachable through any.
    /// Empty for a single relay at `relay_url` itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
}

impl NetworkConfig {
    /// Where a service opens its tunnels, without a trailing slash.
    fn relay_bases(&self) -> Result<Vec<String>> {
        endpoint(&self.relay_url, "wss", "ws")?;
        let base = self.relay_url.trim_end_matches('/');
        let named = |name: &String| {
            !name.is_empty()
                && name.len() <= 63
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        };
        let distinct: std::collections::HashSet<_> = self.relays.iter().collect();
        if self.relays.len() > 4
            || distinct.len() != self.relays.len()
            || !distinct.into_iter().all(named)
        {
            return Err(Error::InvalidContract);
        }
        if self.relays.is_empty() {
            return Ok(vec![base.to_owned()]);
        }
        Ok(self
            .relays
            .iter()
            .map(|name| format!("{base}/relay/{name}"))
            .collect())
    }
}

pub(crate) fn validate_config(config: &NetworkConfig) -> Result<()> {
    if let Some(binary) = &config.tunnel_binary {
        let meta = std::fs::metadata(binary).map_err(|_| Error::InvalidContract)?;
        if !binary.is_absolute()
            || !meta.is_file()
            || meta.permissions().mode() & 0o022 != 0
            || meta.permissions().mode() & 0o111 == 0
        {
            return Err(Error::InvalidContract);
        }
    }
    endpoint(&config.gateway_url, "https", "http")?;
    config.relay_bases()?;
    Verifier::from_file(config.public_key_file.clone(), config.issuer.clone())
        .map_err(|_| Error::InvalidContract)?;
    read_private(&config.token_file)?;
    Ok(())
}

pub struct NetworkLease {
    pub(crate) fence: NetworkFence,
    pub(crate) services: Vec<ServiceSpec>,
    pub(crate) target: SocketAddr,
    pub(crate) ingress: std::collections::BTreeMap<String, crate::management::Ingress>,
}
pub(crate) struct NetworkFence {
    pub(crate) _file: File,
    pub(crate) closed: PathBuf,
}
impl NetworkFence {
    pub(crate) async fn cancelled(&self) {
        loop {
            // An unreadable fence is also a reason to close network access.
            if !matches!(self.closed.try_exists(), Ok(false)) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn read_private(path: &Path) -> Result<String> {
    if !path.is_absolute() {
        return Err(Error::InvalidContract);
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > 16384 {
        return Err(Error::InvalidContract);
    }
    let value = std::fs::read_to_string(path).map_err(|_| Error::Unavailable)?;
    let token = value.trim();
    if token.is_empty() || token.contains(['\r', '\n']) {
        return Err(Error::InvalidContract);
    }
    Ok(token.to_owned())
}

fn endpoint(value: &str, secure: &str, local: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).map_err(|_| Error::InvalidContract)?;
    if url.scheme() != secure
        && !(url.scheme() == local && matches!(url.host_str(), Some("127.0.0.1" | "[::1]")))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(Error::InvalidContract);
    }
    Ok(url)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    token: String,
}

async fn grant(
    config: &NetworkConfig,
    relay: &str,
    verifier: &Verifier,
    client: &reqwest::Client,
    execution: &ExecutionIdentity,
    service: &ServiceSpec,
) -> Result<(String, String, u64)> {
    let mut response = client
        .post(format!(
            "{}/v1/runtime/registration",
            config.gateway_url.trim_end_matches('/')
        ))
        .bearer_auth(read_private(&config.token_file)?)
        .json(&serde_json::json!({"execution": execution, "service": service}))
        .send()
        .await
        .map_err(|_| Error::Unavailable)?;
    if !response.status().is_success() {
        return Err(Error::Untrusted);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
        if bytes.len() + chunk.len() > 16384 {
            return Err(Error::Untrusted);
        }
        bytes.extend_from_slice(&chunk);
    }
    let registration: Registration =
        serde_json::from_slice(&bytes).map_err(|_| Error::Untrusted)?;
    let permit = verifier
        .verify(&registration.token, Purpose::Register)
        .map_err(|_| Error::Untrusted)?;
    if &permit.execution != execution
        || permit.service != service.id
        || permit.exp <= grants::now() + 15
    {
        return Err(Error::Untrusted);
    }
    Ok((
        format!("{relay}/v1/connect/{}", permit.route_id()),
        registration.token,
        permit.exp,
    ))
}

// Refresh the registration lease on the existing transport. Access grants on
// individual application streams keep their own expiry/revocation semantics.
#[allow(clippy::too_many_arguments)]
async fn renew_registration(
    config: &NetworkConfig,
    relay: &str,
    verifier: &Verifier,
    client: &reqwest::Client,
    execution: &ExecutionIdentity,
    service: &ServiceSpec,
    connection_url: &str,
    mut expires_at: u64,
) {
    let mut renew_url = match reqwest::Url::parse(connection_url) {
        Ok(url) => url,
        Err(_) => return,
    };
    let scheme = if renew_url.scheme() == "wss" {
        "https"
    } else {
        "http"
    };
    if renew_url.set_scheme(scheme).is_err() {
        return;
    }
    renew_url.set_path(&format!("{}/renew", renew_url.path()));
    let mut delay = (expires_at.saturating_sub(grants::now()) / 2).clamp(1, 30);
    loop {
        let remaining = expires_at.saturating_sub(grants::now());
        if remaining == 0 {
            return;
        }
        let attempt = async {
            tokio::time::sleep(Duration::from_secs(delay)).await;
            let (url, token, next_expiry) =
                grant(config, relay, verifier, client, execution, service).await?;
            if url != connection_url {
                return Err(Error::Untrusted);
            }
            let response = client
                .post(renew_url.clone())
                .bearer_auth(token)
                .send()
                .await
                .map_err(|_| Error::Unavailable)?;
            if response.status() != reqwest::StatusCode::NO_CONTENT {
                return Err(Error::Untrusted);
            }
            Ok(next_expiry)
        };
        match tokio::time::timeout(Duration::from_secs(remaining), attempt).await {
            Ok(Ok(next)) => {
                expires_at = expires_at.max(next);
                delay = (expires_at.saturating_sub(grants::now()) / 2).clamp(1, 30);
            }
            Ok(Err(_)) => delay = 1,
            Err(_) => return,
        }
    }
}

/// Blocks for this allocation's lifetime. The supervisor may restart the
/// connector, but cannot restart or substitute a missing/stopped runtime.
pub async fn serve(
    driver: &DockerDriver,
    execution: &ExecutionIdentity,
    config: &NetworkConfig,
    stop: CancellationToken,
) -> Result<()> {
    endpoint(&config.gateway_url, "https", "http")?;
    config.relay_bases()?;
    let verifier = Verifier::from_file(config.public_key_file.clone(), config.issuer.clone())
        .map_err(|_| Error::InvalidContract)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| Error::Unavailable)?;
    let lease = driver.network_lease(execution).await?;
    let mut tasks = tokio::task::JoinSet::new();
    let children = CancellationToken::new();
    let _cancel_on_error = children.clone().drop_guard();
    let mut servers = Vec::new();
    for service in lease.services.clone() {
        let config = config.clone();
        let verifier = verifier.clone();
        let client = client.clone();
        let execution = execution.clone();
        let target = if service.endpoint_ref == "app" {
            lease.target
        } else {
            let (target, server) = crate::management::bind(
                driver.clone(),
                execution.clone(),
                service.clone(),
                verifier.clone(),
                lease.ingress.get(&service.id.service).cloned(),
                lease.target,
                children.clone(),
            )
            .await?;
            servers.push(server);
            target
        };
        let shutdown = children.clone();
        tasks.spawn(connect_service(
            config, verifier, client, execution, service, target, shutdown,
        ));
    }
    let monitor = async {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !matches!(driver.inspect(execution).await, Ok(status) if status.state == RuntimeState::Ready)
            {
                return;
            }
        }
    };
    tokio::select! { _ = stop.cancelled() => {}, _ = lease.fence.cancelled() => {}, _ = monitor => {}, _ = tasks.join_next() => {} }
    children.cancel();
    while tasks.join_next().await.is_some() {}
    // Transport streams are closed before releasing the port. Cancel idle HTTP
    // servers too; lifecycle ownership locks fence any queued administration.
    for server in servers {
        server.abort();
        let _ = server.await;
    }
    // Only now can cleanup acquire the network lock and reassign the host port.
    drop(lease);
    Ok(())
}

// Shared by native and Docker adapters; targets always come from owned records.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_service(
    config: NetworkConfig,
    verifier: Verifier,
    client: reqwest::Client,
    execution: ExecutionIdentity,
    service: ServiceSpec,
    target: SocketAddr,
    shutdown: CancellationToken,
) {
    // Validated before; without a tunnel the caller ends the whole connector.
    let Ok(relays) = config.relay_bases() else {
        return;
    };
    // Independent of each other: one relay that is away leaves the others' streams alone.
    futures_util::future::join_all(relays.iter().map(|relay| {
        connect_relay(
            &config, relay, &verifier, &client, &execution, &service, target, &shutdown,
        )
    }))
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn connect_relay(
    config: &NetworkConfig,
    relay: &str,
    verifier: &Verifier,
    client: &reqwest::Client,
    execution: &ExecutionIdentity,
    service: &ServiceSpec,
    target: SocketAddr,
    shutdown: &CancellationToken,
) {
    let mut backoff = 1;
    loop {
        let registration = tokio::select! {
            _ = shutdown.cancelled() => return,
            registration = grant(config, relay, verifier, client, execution, service) => registration,
        };
        if let Ok((url, token, exp)) = registration {
            let started = tokio::time::Instant::now();
            let active_stop = CancellationToken::new();
            let active = async {
                if let Some(binary) = &config.tunnel_binary {
                    edge::connect_chisel(binary, &url, &token, target, active_stop.clone()).await
                } else {
                    edge::connect(&url, &token, target, active_stop.clone()).await
                }
            };
            tokio::pin!(active);
            tokio::select! {
                _ = &mut active => {},
                _ = shutdown.cancelled() => { active_stop.cancel(); let _ = active.await; return; },
                _ = renew_registration(config, relay, verifier, client, execution, service, &url, exp) => {
                    active_stop.cancel(); let _ = active.await;
                },
            }
            if started.elapsed() > Duration::from_secs(30) {
                backoff = 1;
            }
        }
        tokio::select! { _ = shutdown.cancelled() => return, _ = tokio::time::sleep(Duration::from_secs(backoff)) => {} }
        backoff = (backoff * 2).min(30);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, routing::get, Json, Router};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use trusted_router_transport::{grants::Grant, relay::Relay};

    fn config(relay_url: String, relays: &[&str]) -> NetworkConfig {
        NetworkConfig {
            gateway_url: "http://127.0.0.1:1".into(),
            relay_url,
            token_file: "/token".into(),
            public_key_file: "/key".into(),
            issuer: "gateway".into(),
            tunnel_binary: None,
            relays: relays.iter().map(|r| r.to_string()).collect(),
        }
    }

    #[test]
    fn relay_addresses() {
        let bases = |relays: &[&str]| config("wss://data.example/".into(), relays).relay_bases();
        assert_eq!(bases(&[]).unwrap(), ["wss://data.example"]);
        assert_eq!(
            bases(&["a", "b"]).unwrap(),
            ["wss://data.example/relay/a", "wss://data.example/relay/b"]
        );
        for bad in [
            &["a", "a"][..],
            &[""],
            &["../a"],
            &["a", "b", "c", "d", "e"],
        ] {
            assert!(bases(bad).is_err(), "{bad:?}");
        }
        // A node that names none keeps the record its running connections were started with.
        let one = serde_json::to_value(config("wss://data.example/".into(), &[])).unwrap();
        assert!(one.get("relays").is_none());
    }

    async fn listen(router: Router) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        address
    }

    /// A relay whose end closes every connection it has, as a crash does.
    fn relay(directory: &Path, name: &str, port: u16) -> (tokio::runtime::Runtime, SocketAddr) {
        let key = std::fs::read(directory.join("pub")).unwrap();
        let verifier = Verifier::new(&key, "gateway".into()).unwrap();
        let relay = Relay::new(verifier, &directory.join(format!("{name}.db"))).unwrap();
        let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.spawn(async move { relay.serve(TcpListener::from_std(listener).unwrap()).await });
        (runtime, address)
    }

    /// The front the relays are behind: `/relay/a/` is the first one's.
    async fn front(relays: [SocketAddr; 2]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = vec![0; 16384];
                    let n = client.read(&mut head).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&head[..n]).into_owned();
                    let first = head.contains(" /relay/a/");
                    assert!(first || head.contains(" /relay/b/"), "{head}");
                    let head = head.replacen(if first { "/relay/a/" } else { "/relay/b/" }, "/", 1);
                    let Ok(mut relay) = TcpStream::connect(relays[usize::from(!first)]).await
                    else {
                        return;
                    };
                    let _ = relay.write_all(head.as_bytes()).await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
                });
            }
        });
        address
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_tunnel_to_each_relay() {
        let temp = tempfile::tempdir().unwrap();
        let path = |name: &str| temp.path().join(name);
        for args in [
            vec!["genpkey", "-algorithm", "ED25519", "-out", "key"],
            vec!["pkey", "-in", "key", "-pubout", "-out", "pub"],
        ] {
            let mut openssl = std::process::Command::new("openssl");
            assert!(openssl
                .args(args)
                .current_dir(temp.path())
                .status()
                .unwrap()
                .success());
        }
        std::fs::set_permissions(path("pub"), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(path("token"), "node").unwrap();
        std::fs::set_permissions(path("token"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let execution: ExecutionIdentity = serde_json::from_value(serde_json::json!({
            "namespace":"n","workload":"w","allocation_id":"a","lease_id":"l","generation":1,"node_id":"node"
        }))
        .unwrap();
        let service: ServiceSpec = serde_json::from_value(serde_json::json!({
            "id":{"namespace":"n","workload":"w","service":"http"},"protocol":"http1","endpoint_ref":"app"
        }))
        .unwrap();
        let grant: Grant = serde_json::from_value(serde_json::json!({
            "iss":"gateway","aud":grants::AUDIENCE,"sub":"node","nbf":grants::now(),"exp":grants::now() + 60,
            "purpose":"register","execution":execution,"service":service.id,
            "policy":{"issuer":"gateway","policy_id":"p","version":1,"sha256":"ab".repeat(32)}
        }))
        .unwrap();
        let key = std::fs::read(path("key")).unwrap();
        let token = grants::sign(&key, &grant).unwrap();
        let access = grants::sign(
            &key,
            &Grant {
                purpose: Purpose::Access,
                ..grant.clone()
            },
        )
        .unwrap();
        let gateway = listen(Router::new().route(
            "/v1/runtime/registration",
            axum::routing::post(move || async move { Json(serde_json::json!({ "token": token })) }),
        ))
        .await;
        let app = listen(Router::new().route(
            "/",
            get(|| async {
                Body::from_stream(futures_util::stream::unfold((), |()| async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Some((Ok::<_, std::io::Error>("tick"), ()))
                }))
            }),
        ))
        .await;
        let (a, first) = relay(temp.path(), "a", 0);
        let (b, second) = relay(temp.path(), "b", 0);
        let config = NetworkConfig {
            gateway_url: format!("http://{gateway}"),
            token_file: path("token"),
            public_key_file: path("pub"),
            ..config(
                format!("ws://{}", front([first, second]).await),
                &["a", "b"],
            )
        };
        validate_config(&config).unwrap();
        let verifier = Verifier::from_file(path("pub"), "gateway".into()).unwrap();
        let stop = CancellationToken::new();
        let client = reqwest::Client::new();
        let connector = tokio::spawn(connect_service(
            config,
            verifier,
            client.clone(),
            execution,
            service,
            app,
            stop.clone(),
        ));
        let open = |relay: SocketAddr| {
            let url = format!("http://{relay}/v1/http/{}/", grant.route_id());
            let request = client.get(url).header("x-trusted-access", &access);
            async move {
                for _ in 0..200 {
                    match request.try_clone().unwrap().send().await {
                        Ok(response) if response.status() == 200 => return response,
                        _ => tokio::time::sleep(Duration::from_millis(50)).await,
                    }
                }
                panic!("no tunnel to {relay}");
            }
        };
        let mut lost = open(first).await;
        let mut kept = open(second).await;
        assert_eq!(kept.chunk().await.unwrap().unwrap(), "tick");
        a.shutdown_background();
        while let Ok(Some(_)) = lost.chunk().await {}
        // The other relay's stream goes on, and it takes new requests.
        for _ in 0..50 {
            assert!(kept.chunk().await.unwrap().is_some());
        }
        open(second).await;
        // A relay that is back gets its tunnel again.
        let (a, _) = relay(temp.path(), "a", first.port());
        open(first).await;
        assert!(kept.chunk().await.unwrap().is_some());
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(5), connector)
            .await
            .unwrap()
            .unwrap();
        a.shutdown_background();
        b.shutdown_background();
    }
}
