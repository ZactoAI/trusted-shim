//! Observed HTTP execution through the same Authority SDK as wallet signing.
//! The gateway authenticates the supervisor; the node resolves its immutable
//! sandbox ID to a private Fleet binding. Workload headers never select it.
use crate::{openshell_lifecycle::ManagedNativeDriver, runtime::LaunchRequest, Error, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use openshell_core::{
    extension_protocol::{
        http_hooks_middleware_metadata, validate_gateway_metadata, ExtensionFamily,
    },
    middleware::{
        HttpRequestHookResultStream, HttpResponseHookResultStream, WebSocketResponseStream,
    },
    proto::{
        middleware::v1::{
            http_hooks_server::{HttpHooks, HttpHooksServer},
            supervisor_middleware_server::{SupervisorMiddleware, SupervisorMiddlewareServer},
        },
        *,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_util::sync::CancellationToken;
use tonic::{Request as Rpc, Response, Status};
use trusted_rail_enforce::{type_request, Adapters, Observed, Typed};
use trusted_rail_execution::{Begin, Client, HttpAuthority, PublicKeys, Receipt};

pub const EXTENSION: &str = "mandate-v2";
pub const CAPABILITY: &str = "runtime-extension:mandate-v2";

/// Decode only inside the adapter; Fleet carries these bytes without interpreting them.
pub fn binding(request: &LaunchRequest) -> Result<Option<trusted_rail_execution::LaunchBinding>> {
    request
        .extensions
        .get(EXTENSION)
        .map(|value| {
            let binding: trusted_rail_execution::LaunchBinding =
                serde_json::from_value(value.clone()).map_err(|_| Error::InvalidContract)?;
            binding.validate().map_err(|_| Error::InvalidContract)?;
            Ok(binding)
        })
        .transpose()
}

/// The middleware's registered name, as a policy's `network_middlewares` entry
/// names it. ClawUp's pod policy writes the same string
/// (`runtime-provisioner/pod_policy.go`), so the two must agree: `validate_policy`
/// below matches on it, and a policy whose middleware is named otherwise looks
/// like one that has no mandate middleware at all.
pub const NAME: &str = "ZactoAI/authority-v2";
/// The name policies of earlier launches give the same middleware. A launch is
/// bound to its policy's hash, so its policy keeps this name for its lifetime.
/// The gateway registers this name too, at the same endpoint and audience.
pub const EARLIER_NAME: &str = "attestx/authority-v2";
fn is_authority(middleware: &str) -> bool {
    [NAME, EARLIER_NAME].contains(&middleware)
}

/// OpenShell's own maximum for a middleware's payload
/// (`MAX_MIDDLEWARE_PAYLOAD_BYTES`); model requests with long histories need it.
/// The gateway registration's `max_payload_bytes` sets the effective limit.
const MAX_BODY: u64 = 4 * 1024 * 1024;

/// No passthrough or audit-mode route may bypass the observed HTTP boundary.
/// This stage must be last, so earlier middleware mutations are evaluated.
pub fn validate_policy(request: &LaunchRequest, policy: &sandbox::v1::SandboxPolicy) -> Result<()> {
    let guards: Vec<_> = policy
        .network_middlewares
        .values()
        .filter(|m| is_authority(&m.middleware))
        .collect();
    let Some(binding) = binding(request)? else {
        // Installing the extension on a node does not opt all its workloads
        // into Mandate. Reject an accidental policy attachment before launch,
        // rather than contacting the middleware for an unregistered workload.
        return if guards.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidContract)
        };
    };
    binding.validate().map_err(|_| Error::InvalidContract)?;
    if guards.len() != 1 {
        return Err(Error::Untrusted);
    }
    let guard = guards[0];
    if !matches!(guard.on_error.as_str(), "" | "fail_closed")
        || guard.config.as_ref().is_some_and(|c| !c.fields.is_empty())
        || !guard
            .endpoints
            .as_ref()
            .is_some_and(|e| e.include == ["**"] && e.exclude.is_empty())
        || policy
            .network_middlewares
            .values()
            .any(|m| !is_authority(&m.middleware) && m.order >= guard.order)
        || policy
            .network_policies
            .values()
            .flat_map(|p| &p.endpoints)
            .any(|e| {
                !matches!(e.protocol.as_str(), "rest" | "graphql" | "json-rpc" | "mcp")
                    || e.tls != 0
                    || e.enforcement != 1
            })
    {
        return Err(Error::Untrusted);
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub authority_url: String,
    pub authority_token_file: PathBuf,
    /// The Authority's whole key set, the `key_set` of its `GET /v1/key`:
    /// `{"ed25519": "<hex>", "ml-dsa-65": "<hex>"}`. Every answer must carry
    /// one valid signature for each key here and no other (trusted-rail
    /// protocol 3), so a set missing one of the Authority's keys refuses
    /// every answer.
    pub authority_public_key: BTreeMap<String, String>,
    pub gateway_issuer: String,
    pub gateway_audience: String,
    pub gateway_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_file: Option<PathBuf>,
    /// Checks each decision's proof once there is one. Without it, none is checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_check: Option<super::proofs::Config>,
}

fn private_file(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if !path.is_absolute() {
        return Err(Error::InvalidContract);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Unavailable)?;
    let meta = file.metadata().map_err(|_| Error::Unavailable)?;
    if !meta.is_file()
        || meta.permissions().mode() & 0o077 != 0
        || ![0, unsafe { libc::geteuid() }].contains(&meta.uid())
    {
        return Err(Error::Untrusted);
    }
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    if bytes.is_empty() || bytes.len() > 65536 {
        return Err(Error::InvalidContract);
    }
    Ok(bytes)
}
/// The Authority's pinned key set. An empty set, an unknown algorithm or a
/// malformed key is a configuration error.
fn authority_keys(set: &BTreeMap<String, String>) -> Result<PublicKeys> {
    PublicKeys::from_hex(set).map_err(|_| Error::InvalidContract)
}
fn key(value: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = hex::decode(value)
        .map_err(|_| Error::InvalidContract)?
        .try_into()
        .map_err(|_| Error::InvalidContract)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidContract)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    iat: i64,
    exp: i64,
    jti: String,
    caller_kind: String,
    sandbox_id: Option<String>,
}
struct Authentication {
    issuer: String,
    audience: String,
    key: VerifyingKey,
}
impl Authentication {
    fn verify<T>(&self, request: &Rpc<T>) -> std::result::Result<Claims, Status> {
        let denied = || Status::unauthenticated("invalid OpenShell extension credential");
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .ok_or_else(denied)?;
        if token.len() > 16384 {
            return Err(denied());
        }
        let parts: Vec<_> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(denied());
        }
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).map_err(|_| denied())?)
                .map_err(|_| denied())?;
        if header["alg"] != "EdDSA"
            || header["typ"] != "openshell-ext+jwt"
            || header.get("crit").is_some()
        {
            return Err(denied());
        }
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).map_err(|_| denied())?;
        self.key
            .verify_strict(
                format!("{}.{}", parts[0], parts[1]).as_bytes(),
                &Signature::from_slice(&signature).map_err(|_| denied())?,
            )
            .map_err(|_| denied())?;
        let claims: Claims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).map_err(|_| denied())?)
                .map_err(|_| denied())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| denied())?
            .as_secs() as i64;
        if claims.iss != self.issuer
            || claims.aud != self.audience
            || claims.iat < 0
            || claims.iat > now
            || claims.exp <= now
            || claims
                .exp
                .checked_sub(claims.iat)
                .is_none_or(|ttl| !(1..=3600).contains(&ttl))
            || claims.jti.is_empty()
            || claims.jti.len() > 256
        {
            return Err(denied());
        }
        match (claims.caller_kind.as_str(), claims.sandbox_id.as_deref()) {
            ("gateway", None) if claims.sub == claims.iss => {}
            ("supervisor", Some(id))
                if !id.is_empty()
                    && id.len() <= 256
                    && claims.sub == format!("spiffe://openshell/sandbox/{id}") => {}
            _ => return Err(denied()),
        }
        Ok(claims)
    }
}

pub struct Server {
    ready: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}
impl Server {
    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire) && !self.task.is_finished()
    }
    pub async fn bind(
        config: Config,
        driver: ManagedNativeDriver,
        stop: CancellationToken,
    ) -> Result<Self> {
        if config.gateway_issuer.is_empty() || config.gateway_audience.is_empty() {
            return Err(Error::InvalidContract);
        }
        let url = reqwest::Url::parse(&config.authority_url).map_err(|_| Error::InvalidContract)?;
        if url.scheme() != "https"
            && !(url.scheme() == "http"
                && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "::1")))
        {
            return Err(Error::InvalidContract);
        }
        let token = String::from_utf8(private_file(&config.authority_token_file)?)
            .map_err(|_| Error::InvalidContract)?;
        let client = Client::new(
            HttpAuthority::new(config.authority_url, token.trim().into())
                .map_err(|_| Error::InvalidContract)?,
            authority_keys(&config.authority_public_key)?,
        );
        let client = Arc::new(client);
        // Enforcement never depends on this: a mistake here must not refuse requests.
        let verifier = config.proof_check.as_ref().and_then(|check| {
            super::proofs::verifier(check)
                .inspect_err(|error| eprintln!("shim mandate proof check unavailable: {error}"))
                .ok()
                .map(|verifier| (verifier, check.overdue_s))
        });
        let service = Middleware {
            driver: driver.clone(),
            client: client.clone(),
            checks: verifier.is_some(),
            adapters: Arc::new(Adapters::builtin()),
            prices: Arc::new(super::prices::Prices::new()?),
            authentication: Arc::new(Authentication {
                issuer: config.gateway_issuer,
                audience: config.gateway_audience,
                key: key(&config.gateway_public_key)?,
            }),
        };
        let (mut server, listener) =
            transport(config.listen, config.tls_cert_file, config.tls_key_file).await?;
        let ready = Arc::new(AtomicBool::new(true));
        let active = ready.clone();
        if let Some((verifier, overdue_s)) = verifier {
            let checker = super::proofs::Checker {
                journal: driver.mandate_journal(),
                client,
                verifier,
                overdue_s,
            };
            tokio::spawn(checker.run(stop.clone()));
        }
        let task = tokio::spawn(async move {
            let _ = server
                .add_service(
                    SupervisorMiddlewareServer::new(service.clone())
                        .max_decoding_message_size(1024 * 1024),
                )
                .add_service(
                    HttpHooksServer::new(service)
                        .max_decoding_message_size(MAX_BODY as usize + 64 * 1024),
                )
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), stop.cancelled())
                .await;
            active.store(false, Ordering::Release);
        });
        Ok(Self { ready, task })
    }

    /// Serves only what the OpenShell gateway itself asks of this middleware:
    /// its manifest (`Describe`) and its config check (`ValidateConfig`), with
    /// the same manifest and checks as on a node, and nothing that needs one.
    ///
    /// The middleware runs on every node, and a supervisor reaches it on its
    /// own node, so the registration's `grpc_endpoint` is a loopback address.
    /// A gateway that runs elsewhere, as Fleet's embedded gateway does, dials
    /// the same address on its own host and finds this server there, so it can
    /// describe the middleware without reaching any node. Only the gateway's
    /// own credential is accepted: no sandbox runs beside it.
    pub async fn manifest(config: ManifestConfig, stop: CancellationToken) -> Result<Self> {
        if config.gateway_issuer.is_empty() || config.gateway_audience.is_empty() {
            return Err(Error::InvalidContract);
        }
        let service = Manifest {
            authentication: Arc::new(Authentication {
                issuer: config.gateway_issuer,
                audience: config.gateway_audience,
                key: key(&config.gateway_public_key)?,
            }),
        };
        let (mut server, listener) =
            transport(config.listen, config.tls_cert_file, config.tls_key_file).await?;
        let ready = Arc::new(AtomicBool::new(true));
        let active = ready.clone();
        let task = tokio::spawn(async move {
            let _ = server
                .add_service(
                    SupervisorMiddlewareServer::new(service).max_decoding_message_size(1024 * 1024),
                )
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), stop.cancelled())
                .await;
            active.store(false, Ordering::Release);
        });
        Ok(Self { ready, task })
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// [`Server::manifest`]'s settings: the gateway-facing half of [`Config`].
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestConfig {
    pub listen: SocketAddr,
    pub gateway_issuer: String,
    pub gateway_audience: String,
    pub gateway_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_file: Option<PathBuf>,
}

/// The server builder and listener for `listen`: TLS from the operator's
/// private files, or plaintext on loopback only.
async fn transport(
    listen: SocketAddr,
    cert: Option<PathBuf>,
    secret: Option<PathBuf>,
) -> Result<(tonic::transport::Server, tokio::net::TcpListener)> {
    let mut server = tonic::transport::Server::builder().concurrency_limit_per_connection(32);
    match (cert, secret) {
        (Some(cert), Some(secret)) => {
            // tonic's TLS server takes rustls's process-wide provider, and a build that links
            // more than one (OpenShell's crates bring aws-lc-rs, this crate ring) has none:
            // building the server would panic. Choose ring unless the process already chose.
            let _ = rustls::crypto::ring::default_provider().install_default();
            let identity =
                tonic::transport::Identity::from_pem(private_file(&cert)?, private_file(&secret)?);
            server = server
                .tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))
                .map_err(|_| Error::InvalidContract)?;
        }
        (None, None) if listen.ip().is_loopback() => {}
        _ => return Err(Error::InvalidContract),
    }
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|_| Error::Unavailable)?;
    Ok((server, listener))
}

/// The manifest a gateway admits policies against: the same on every node
/// and from [`Server::manifest`].
fn manifest(audience: &str) -> MiddlewareManifest {
    MiddlewareManifest {
        name: NAME.into(),
        service_version: env!("CARGO_PKG_VERSION").into(),
        expected_audience: audience.into(),
        extension: Some(http_hooks_middleware_metadata(
            NAME,
            openshell_core::VERSION,
        )),
        bindings: vec![
            // Select upgrades too, so fail-closed denial happens before the
            // upstream handshake rather than leaving a WebSocket bypass.
            MiddlewareBinding {
                operation: SupervisorMiddlewareOperation::WebsocketMessage as i32,
                phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                max_payload_bytes: MAX_BODY,
                ..Default::default()
            },
            MiddlewareBinding {
                operation: SupervisorMiddlewareOperation::HttpRequest as i32,
                phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                max_payload_bytes: MAX_BODY,
                ..Default::default()
            },
            MiddlewareBinding {
                operation: SupervisorMiddlewareOperation::HttpResponse as i32,
                phase: SupervisorMiddlewarePhase::PreReturn as i32,
                ..Default::default()
            },
        ],
    }
}
/// `Describe` for a caller already authenticated.
fn describe(
    audience: &str,
    request: Rpc<MiddlewareDescribeRequest>,
) -> std::result::Result<Response<MiddlewareManifest>, Status> {
    let manifest = manifest(audience);
    validate_gateway_metadata(
        ExtensionFamily::SupervisorMiddleware,
        NAME,
        manifest.extension.as_ref(),
        request.into_inner().gateway,
    )
    .map_err(|_| Status::failed_precondition("HTTP hooks v2 required"))?;
    Ok(Response::new(manifest))
}
/// `ValidateConfig` for a caller already authenticated.
fn validate_config(
    request: Rpc<ValidateConfigRequest>,
) -> std::result::Result<Response<ValidateConfigResponse>, Status> {
    let request = request.into_inner();
    let valid = is_authority(&request.middleware_name)
        && request.config.is_none_or(|c| c.fields.is_empty());
    Ok(Response::new(ValidateConfigResponse {
        valid,
        reason: if valid {
            String::new()
        } else {
            "bindings come from the node's private allocation journal".into()
        },
    }))
}

/// The gateway's half of the middleware ([`Server::manifest`]).
#[derive(Clone)]
struct Manifest {
    authentication: Arc<Authentication>,
}
impl Manifest {
    fn gateway<T>(&self, request: &Rpc<T>) -> std::result::Result<(), Status> {
        match self.authentication.verify(request)?.caller_kind.as_str() {
            "gateway" => Ok(()),
            _ => Err(Status::permission_denied(
                "only the gateway describes this middleware here",
            )),
        }
    }
}
#[tonic::async_trait]
impl SupervisorMiddleware for Manifest {
    type EvaluateWebSocketSessionStream = WebSocketResponseStream;
    async fn describe(
        &self,
        request: Rpc<MiddlewareDescribeRequest>,
    ) -> std::result::Result<Response<MiddlewareManifest>, Status> {
        self.gateway(&request)?;
        describe(&self.authentication.audience, request)
    }
    async fn validate_config(
        &self,
        request: Rpc<ValidateConfigRequest>,
    ) -> std::result::Result<Response<ValidateConfigResponse>, Status> {
        self.gateway(&request)?;
        validate_config(request)
    }
    async fn evaluate_http_request(
        &self,
        _: Rpc<HttpRequestEvaluation>,
    ) -> std::result::Result<Response<HttpRequestResult>, Status> {
        Err(Status::failed_precondition(ON_THE_NODE))
    }
    async fn evaluate_web_socket_session(
        &self,
        _: Rpc<tonic::Streaming<WebSocketSessionEvent>>,
    ) -> std::result::Result<Response<Self::EvaluateWebSocketSessionStream>, Status> {
        Err(Status::failed_precondition(ON_THE_NODE))
    }
}
const ON_THE_NODE: &str = "requests are authorized by the middleware on the sandbox's node";

/// A plain HTTPS request (`Typed::Http`: not money, not refused) to one of
/// the agent's platform hosts passes without the Authority. Money and refused
/// requests to the same hosts still take their own paths.
fn platform_pass(hosts: &[String], typed: &Typed, scheme: &str, host: &str, port: u32) -> bool {
    matches!(typed, Typed::Http(_))
        && scheme.eq_ignore_ascii_case("https")
        && port == 443
        && hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
}

/// A platform pass decided from the head alone, so a large upload (a backup to
/// object storage) needs no body: not to a model host, not to a model
/// endpoint's path, and not a JSON body, which could be a model request on any
/// host. Everything else reads the body first.
fn head_pass(
    hosts: &[String],
    typed: &Typed,
    target: (&str, &str, u32, &str),
    content_type: Option<&str>,
    model_host: bool,
) -> bool {
    let (scheme, host, port, path) = target;
    platform_pass(hosts, typed, scheme, host, port)
        && !model_host
        && trusted_rail_enforce::toolcalls::Format::of(path).is_none()
        && !content_type.is_some_and(|t| t.to_ascii_lowercase().contains("json"))
}

#[derive(Clone)]
struct Middleware {
    driver: ManagedNativeDriver,
    client: Arc<Client<HttpAuthority>>,
    /// Whether the proofs of what is dispatched are checked.
    checks: bool,
    adapters: Arc<Adapters>,
    prices: Arc<super::prices::Prices>,
    authentication: Arc<Authentication>,
}
fn denied(code: &str) -> HttpDenial {
    HttpDenial {
        diagnostics: Some(MiddlewareDiagnostics {
            reason: "The Authority could not authorize or record this request".into(),
            reason_code: code.into(),
            ..Default::default()
        }),
    }
}
fn continued() -> HttpPreflightResult {
    HttpPreflightResult {
        decision: Some(http_preflight_result::Decision::ContinueWithoutBody(
            HttpContinue {},
        )),
        ..Default::default()
    }
}

impl Middleware {
    /// Whether the request passes at its head as a platform pass (recorded as
    /// one). Any doubt reads the body and takes `authorize`.
    fn pass_head(&self, sandbox: &str, head: &HttpRequestHookPreflight) -> bool {
        let (Some(context), Some(request)) = (head.context.as_ref(), head.request.as_ref()) else {
            return false;
        };
        let Some(target) = request.target.as_ref() else {
            return false;
        };
        if context.sandbox_id != sandbox
            || context.request_id.is_empty()
            || head.phase != SupervisorMiddlewarePhase::PreCredentials as i32
            || !is_authority(&head.middleware_name)
            || head.config.as_ref().is_some_and(|c| !c.fields.is_empty())
        {
            return false;
        }
        let Ok((_, platform)) = self.driver.mandate_binding(sandbox) else {
            return false;
        };
        let Ok(port) = u16::try_from(target.port) else {
            return false;
        };
        let headers: Vec<_> = request
            .headers
            .iter()
            .map(|h| (h.name.as_str(), h.value.as_str()))
            .collect();
        let content_type = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| *v);
        let typed = type_request(
            &Observed {
                method: &target.method,
                scheme: &target.scheme,
                host: &target.host,
                port,
                path: &target.path,
                query: &target.query,
                binary: context
                    .originating_process
                    .as_ref()
                    .map_or("unknown", |p| p.binary.as_str()),
                headers: &headers,
                body: &[],
            },
            &self.adapters,
        );
        head_pass(
            &platform,
            &typed,
            (&target.scheme, &target.host, target.port, &target.path),
            content_type,
            self.adapters.is_model_host(&target.host),
        ) && self
            .driver
            .mandate_journal()
            .remember(sandbox, &context.request_id, None, None)
            .is_ok()
    }

    async fn authorize(
        &self,
        sandbox: &str,
        head: &HttpRequestHookPreflight,
        body: &[u8],
    ) -> std::result::Result<Option<Receipt>, Status> {
        let fail = || Status::permission_denied("mandate execution refused");
        let context = head.context.as_ref().ok_or_else(fail)?;
        if context.sandbox_id != sandbox
            || context.request_id.is_empty()
            || head.phase != SupervisorMiddlewarePhase::PreCredentials as i32
            || !is_authority(&head.middleware_name)
            || head.config.as_ref().is_some_and(|c| !c.fields.is_empty())
            || body.len() > MAX_BODY as usize
        {
            return Err(fail());
        }
        let (binding, platform) = self.driver.mandate_binding(sandbox).map_err(|_| fail())?;
        let request = head.request.as_ref().ok_or_else(fail)?;
        let target = request.target.as_ref().ok_or_else(fail)?;
        let binary = context
            .originating_process
            .as_ref()
            .map_or("unknown", |p| p.binary.as_str());
        let headers: Vec<_> = request
            .headers
            .iter()
            .map(|h| (h.name.as_str(), h.value.as_str()))
            .collect();
        let typed = type_request(
            &Observed {
                method: &target.method,
                scheme: &target.scheme,
                host: &target.host,
                port: u16::try_from(target.port).map_err(|_| fail())?,
                path: &target.path,
                query: &target.query,
                binary,
                headers: &headers,
                body,
            },
            &self.adapters,
        );
        if platform_pass(&platform, &typed, &target.scheme, &target.host, target.port) {
            self.driver
                .mandate_journal()
                .remember(sandbox, &context.request_id, None, None)
                .map_err(|_| fail())?;
            return Ok(None);
        }
        let action = match self.prices.value(typed, &self.adapters).await {
            Typed::Money(action) | Typed::Http(action) => action,
            Typed::Refused(_) => return Err(fail()),
        };
        let payload=trusted_rail::rego::commitment("trusted-shim.observed-http.v2",&json!({
            "method":target.method,"scheme":target.scheme,"host":target.host,"port":target.port,
            "path":target.path,"query":target.query,"headers":headers,"body_sha256":hex::encode(Sha256::digest(body))
        })).map_err(|_|fail())?;
        let ask = trusted_rail_execution::Request {
            binding,
            action_id: context.request_id.clone(),
            kind: trusted_rail_execution::Kind::HttpRequest,
            action: trusted_rail_execution::Action {
                operation: action.operation,
                resource: action.resource,
                parameters: action.parameters,
            },
            payload_sha256: payload,
        };
        let Begin::Dispatch(permit) = self.client.begin(ask).await.map_err(|_| fail())? else {
            return Err(fail());
        };
        let receipt = permit.receipt();
        let check_at = self.checks.then(super::proofs::now);
        self.driver
            .mandate_journal()
            .remember(sandbox, &context.request_id, Some(&receipt), check_at)
            .map_err(|_| fail())?;
        Ok(Some(receipt))
    }
}

#[tonic::async_trait]
impl SupervisorMiddleware for Middleware {
    type EvaluateWebSocketSessionStream = WebSocketResponseStream;
    async fn describe(
        &self,
        request: Rpc<MiddlewareDescribeRequest>,
    ) -> std::result::Result<Response<MiddlewareManifest>, Status> {
        self.authentication.verify(&request)?;
        describe(&self.authentication.audience, request)
    }
    async fn validate_config(
        &self,
        request: Rpc<ValidateConfigRequest>,
    ) -> std::result::Result<Response<ValidateConfigResponse>, Status> {
        self.authentication.verify(&request)?;
        validate_config(request)
    }
    async fn evaluate_http_request(
        &self,
        _: Rpc<HttpRequestEvaluation>,
    ) -> std::result::Result<Response<HttpRequestResult>, Status> {
        Err(Status::unimplemented("authenticated HTTP hooks required"))
    }
    async fn evaluate_web_socket_session(
        &self,
        _: Rpc<tonic::Streaming<WebSocketSessionEvent>>,
    ) -> std::result::Result<Response<Self::EvaluateWebSocketSessionStream>, Status> {
        Err(Status::permission_denied(
            "WebSocket mandate enforcement is not supported",
        ))
    }
}

#[tonic::async_trait]
impl HttpHooks for Middleware {
    type EvaluateHttpRequestHookStream = HttpRequestHookResultStream;
    type EvaluateHttpResponseHookStream = HttpResponseHookResultStream;
    async fn evaluate_http_request_hook(
        &self,
        request: Rpc<tonic::Streaming<HttpRequestHookEvent>>,
    ) -> std::result::Result<Response<Self::EvaluateHttpRequestHookStream>, Status> {
        let sandbox = self
            .authentication
            .verify(&request)?
            .sandbox_id
            .ok_or_else(|| Status::permission_denied("supervisor credential required"))?;
        let mut events = request.into_inner();
        let service = self.clone();
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        tokio::spawn(async move {
            use http_request_hook_event::Event;
            use http_request_hook_result::Result as Wire;
            let mut forwarded = false;
            let run = async {
                let Some(HttpRequestHookEvent {
                    event: Some(Event::Preflight(head)),
                }) = events.message().await?
                else {
                    return Err(Status::invalid_argument("preflight required"));
                };
                let bodyless = head.declared_body_bytes == Some(0)
                    || head
                        .unavailable_body_modes
                        .iter()
                        .any(|m| m.reason == HttpBodyUnavailableReason::Bodyless as i32);
                let receipt;
                if service.pass_head(&sandbox, &head) {
                    receipt = None;
                    sender
                        .send(Ok(HttpRequestHookResult {
                            result: Some(Wire::PreflightResult(continued())),
                        }))
                        .await
                        .map_err(|_| Status::cancelled("closed"))?;
                } else if bodyless {
                    receipt = service.authorize(&sandbox, &head, &[]).await?;
                    sender
                        .send(Ok(HttpRequestHookResult {
                            result: Some(Wire::PreflightResult(continued())),
                        }))
                        .await
                        .map_err(|_| Status::cancelled("closed"))?;
                } else {
                    let limit = head
                        .limits
                        .as_ref()
                        .map_or(0, |l| l.max_whole_body_bytes)
                        .min(MAX_BODY);
                    if !head
                        .permitted_body_modes
                        .contains(&(HttpBodyMode::WholeBody as i32))
                        || limit == 0
                        || head.declared_body_bytes.is_some_and(|n| n > limit)
                    {
                        return Err(Status::permission_denied("body cannot be inspected"));
                    }
                    let inspect = HttpPreflightResult {
                        decision: Some(http_preflight_result::Decision::Inspect(HttpInspect {
                            mode: Some(http_inspect::Mode::WholeBody(HttpWholeBodyMode {
                                max_body_bytes: limit,
                            })),
                        })),
                        ..Default::default()
                    };
                    sender
                        .send(Ok(HttpRequestHookResult {
                            result: Some(Wire::PreflightResult(inspect)),
                        }))
                        .await
                        .map_err(|_| Status::cancelled("closed"))?;
                    if !matches!(
                        events.message().await?,
                        Some(HttpRequestHookEvent {
                            event: Some(Event::Begin(_))
                        })
                    ) {
                        return Err(Status::invalid_argument("body begin required"));
                    }
                    let Some(HttpRequestHookEvent {
                        event: Some(Event::WholeBody(body)),
                    }) = events.message().await?
                    else {
                        return Err(Status::invalid_argument("whole body required"));
                    };
                    if body.data.len() > limit as usize {
                        return Err(Status::permission_denied("body too large"));
                    }
                    receipt = service.authorize(&sandbox, &head, &body.data).await?;
                    sender
                        .send(Ok(HttpRequestHookResult {
                            result: Some(Wire::WholeBodyResult(HttpWholeBodyResult {
                                body: Some(http_whole_body_result::Body::Unchanged(
                                    HttpUnchanged {},
                                )),
                                ..Default::default()
                            })),
                        }))
                        .await
                        .map_err(|_| Status::cancelled("closed"))?;
                }
                forwarded = true;
                // Normal ends only confirm this middleware stage. Only the
                // response hook below records an observed upstream response.
                if let Some(HttpRequestHookEvent {
                    event: Some(Event::SessionEnd(end)),
                }) = events.message().await?
                {
                    if end.reason != MiddlewareSessionEndReason::Normal as i32 {
                        if let Some(receipt) = receipt {
                            let _ = service.client.observed(receipt, Err(())).await;
                        }
                    }
                }
                Ok::<(), Status>(())
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(30), run).await,
                Ok(Ok(()))
            ) && !forwarded
            {
                let _ = sender
                    .send(Ok(HttpRequestHookResult {
                        result: Some(Wire::Deny(denied("mandate_refused"))),
                    }))
                    .await;
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }
    async fn evaluate_http_response_hook(
        &self,
        request: Rpc<tonic::Streaming<HttpResponseHookEvent>>,
    ) -> std::result::Result<Response<Self::EvaluateHttpResponseHookStream>, Status> {
        let sandbox = self
            .authentication
            .verify(&request)?
            .sandbox_id
            .ok_or_else(|| Status::permission_denied("supervisor credential required"))?;
        let mut events = request.into_inner();
        let service = self.clone();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            let work = async {
                let Some(HttpResponseHookEvent {
                    event: Some(http_response_hook_event::Event::Preflight(head)),
                }) = events.message().await?
                else {
                    return Err(Status::invalid_argument("response preflight required"));
                };
                let context = head
                    .context
                    .ok_or_else(|| Status::permission_denied("context required"))?;
                let response = head
                    .response
                    .ok_or_else(|| Status::invalid_argument("response required"))?;
                if context.sandbox_id != sandbox
                    || !is_authority(&head.middleware_name)
                    || head.phase != SupervisorMiddlewarePhase::PreReturn as i32
                    || !(200..=599).contains(&response.status_code)
                {
                    return Err(Status::permission_denied("response binding mismatch"));
                }
                // A stopped allocation may still deliver its in-flight result.
                // The immutable sandbox credential and durable receipt bind it;
                // reporting an outcome never authorizes another dispatch.
                let receipt = service
                    .driver
                    .mandate_receipt(&sandbox, &context.request_id)
                    .map_err(|_| Status::permission_denied("request not dispatched"))?;
                // A platform pass asked nothing, so it has no outcome to record.
                if let Some(receipt) = receipt {
                    service.client.observed(receipt,Ok(json!({"http_status":response.status_code,"evidence":"observed_response"}))).await.map_err(|_|Status::unavailable("outcome not recorded"))?;
                }
                Ok::<(), Status>(())
            };
            let result = if matches!(
                tokio::time::timeout(Duration::from_secs(15), work).await,
                Ok(Ok(()))
            ) {
                http_response_hook_result::Result::PreflightResult(continued())
            } else {
                http_response_hook_result::Result::BlockDelivery(denied("outcome_not_recorded"))
            };
            let _ = sender
                .send(Ok(HttpResponseHookResult {
                    result: Some(result),
                }))
                .await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn extension_credentials_are_pinned_scoped_and_not_bootstrap_tokens() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let auth = Authentication {
            issuer: "gateway".into(),
            audience: "authority".into(),
            key: key.verifying_key(),
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({"iss":"gateway","aud":"authority","sub":"spiffe://openshell/sandbox/immutable-id",
            "iat":now,"exp":now+60,"jti":"unique","caller_kind":"supervisor","sandbox_id":"immutable-id"});
        let rpc = |claims: &Value, typ: &str, key: &SigningKey| {
            let header = URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json!({"alg":"EdDSA","typ":typ})).unwrap());
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
            let signed = format!("{header}.{payload}");
            let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).to_bytes());
            let mut request = Rpc::new(());
            request.metadata_mut().insert(
                "authorization",
                format!("Bearer {signed}.{signature}").parse().unwrap(),
            );
            request
        };
        assert_eq!(
            auth.verify(&rpc(&claims, "openshell-ext+jwt", &key))
                .unwrap()
                .sandbox_id
                .as_deref(),
            Some("immutable-id")
        );
        assert!(auth.verify(&rpc(&claims, "JWT", &key)).is_err());
        assert!(auth
            .verify(&rpc(
                &claims,
                "openshell-ext+jwt",
                &SigningKey::from_bytes(&[43; 32])
            ))
            .is_err());
        for (field, value) in [
            ("iss", json!("other")),
            ("aud", json!("other")),
            ("sub", json!("display-name")),
            ("sandbox_id", json!("other-id")),
            ("caller_kind", json!("gateway")),
            ("exp", json!(now)),
            ("iat", json!(now + 3600)),
        ] {
            let mut bad = claims.clone();
            bad[field] = value;
            assert!(
                auth.verify(&rpc(&bad, "openshell-ext+jwt", &key)).is_err(),
                "{field}"
            );
        }
    }

    #[tokio::test]
    async fn the_gateway_describes_the_middleware_where_no_sandbox_runs() {
        use openshell_core::{
            extension_protocol::gateway_metadata,
            proto::middleware::v1::supervisor_middleware_client::SupervisorMiddlewareClient,
        };
        use tonic::Code;
        let key = SigningKey::from_bytes(&[42; 32]);
        let config = |listen: &str| ManifestConfig {
            listen: listen.parse().unwrap(),
            gateway_issuer: "gateway".into(),
            gateway_audience: "authority".into(),
            gateway_public_key: hex::encode(key.verifying_key().to_bytes()),
            tls_cert_file: None,
            tls_key_file: None,
        };
        // Plaintext only on loopback, as on a node.
        assert!(
            Server::manifest(config("0.0.0.0:0"), CancellationToken::new())
                .await
                .is_err()
        );
        let listen = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let stop = CancellationToken::new();
        let server = Server::manifest(config(&listen.to_string()), stop.clone())
            .await
            .unwrap();
        assert!(server.ready());
        let mut client = SupervisorMiddlewareClient::connect(format!("http://{listen}"))
            .await
            .unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let gateway = json!({"iss":"gateway","aud":"authority","sub":"gateway",
            "iat":now,"exp":now+60,"jti":"one","caller_kind":"gateway"});
        let supervisor = json!({"iss":"gateway","aud":"authority","sub":"spiffe://openshell/sandbox/id",
            "iat":now,"exp":now+60,"jti":"two","caller_kind":"supervisor","sandbox_id":"id"});
        fn rpc<T>(claims: Option<&Value>, key: &SigningKey, message: T) -> Rpc<T> {
            let mut request = Rpc::new(message);
            if let Some(claims) = claims {
                let header = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&json!({"alg":"EdDSA","typ":"openshell-ext+jwt"})).unwrap(),
                );
                let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
                let signed = format!("{header}.{payload}");
                let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).to_bytes());
                request.metadata_mut().insert(
                    "authorization",
                    format!("Bearer {signed}.{signature}").parse().unwrap(),
                );
            }
            request
        }
        let describe = || MiddlewareDescribeRequest {
            gateway: Some(gateway_metadata(ExtensionFamily::SupervisorMiddleware)),
        };

        // The same manifest a node gives, so the gateway admits the same policies.
        let manifest = client
            .describe(rpc(Some(&gateway), &key, describe()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(manifest, super::manifest("authority"));
        assert_eq!(manifest.name, NAME);
        assert_eq!(
            client
                .describe(rpc(
                    Some(&gateway),
                    &key,
                    MiddlewareDescribeRequest::default()
                ))
                .await
                .unwrap_err()
                .code(),
            Code::FailedPrecondition
        );
        let validate = |name: &str| ValidateConfigRequest {
            middleware_name: name.into(),
            ..Default::default()
        };
        assert!(
            client
                .validate_config(rpc(Some(&gateway), &key, validate(NAME)))
                .await
                .unwrap()
                .into_inner()
                .valid
        );
        assert!(
            client
                .validate_config(rpc(Some(&gateway), &key, validate(EARLIER_NAME)))
                .await
                .unwrap()
                .into_inner()
                .valid
        );
        assert!(
            !client
                .validate_config(rpc(Some(&gateway), &key, validate("other")))
                .await
                .unwrap()
                .into_inner()
                .valid
        );

        // Only the gateway, and nothing a node does.
        assert_eq!(
            client
                .describe(rpc(None, &key, describe()))
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated
        );
        assert_eq!(
            client
                .describe(rpc(
                    Some(&gateway),
                    &SigningKey::from_bytes(&[43; 32]),
                    describe()
                ))
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated
        );
        assert_eq!(
            client
                .describe(rpc(Some(&supervisor), &key, describe()))
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            client
                .validate_config(rpc(Some(&supervisor), &key, validate(NAME)))
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        #[allow(deprecated)] // the unary hook nodes refuse too
        let evaluated = client
            .evaluate_http_request(rpc(Some(&gateway), &key, HttpRequestEvaluation::default()))
            .await;
        assert_eq!(evaluated.unwrap_err().code(), Code::FailedPrecondition);

        // Fleet starts it from the same extension names as a node's config.
        let named = |name: &str, payload: Value| {
            crate::openshell_gateway::extensions([(name.into(), payload)].into(), stop.clone())
        };
        assert!(matches!(
            named("other-v1", json!({})).await,
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            named(EXTENSION, json!({"authority_url": "https://authority"})).await,
            Err(Error::InvalidContract)
        ));
        let loopback = serde_json::to_value(config("127.0.0.1:0")).unwrap();
        assert_eq!(named(EXTENSION, loopback).await.unwrap().len(), 1);

        stop.cancel();
        for _ in 0..100 {
            if !server.ready() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!server.ready());
    }

    /// The gateway and every node serve the middleware over TLS, on loopback, from a build
    /// that links two rustls providers.
    #[tokio::test]
    async fn the_middleware_serves_tls_in_a_build_with_two_rustls_providers() {
        use openshell_core::{
            extension_protocol::gateway_metadata,
            proto::middleware::v1::supervisor_middleware_client::SupervisorMiddlewareClient,
        };
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let issued = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let private = |name: &str, pem: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, pem).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            path
        };
        let key = SigningKey::from_bytes(&[42; 32]);
        let listen = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let stop = CancellationToken::new();
        let _server = Server::manifest(
            ManifestConfig {
                listen,
                gateway_issuer: "gateway".into(),
                gateway_audience: "authority".into(),
                gateway_public_key: hex::encode(key.verifying_key().to_bytes()),
                tls_cert_file: Some(private("middleware.pem", issued.cert.pem())),
                tls_key_file: Some(private(
                    "middleware.key",
                    issued.signing_key.serialize_pem(),
                )),
            },
            stop.clone(),
        )
        .await
        .unwrap();
        let channel = tonic::transport::Endpoint::from_shared(format!("https://{listen}"))
            .unwrap()
            .tls_config(
                tonic::transport::ClientTlsConfig::new()
                    .ca_certificate(tonic::transport::Certificate::from_pem(issued.cert.pem())),
            )
            .unwrap()
            .connect()
            .await
            .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({"iss":"gateway","aud":"authority","sub":"gateway",
            "iat":now,"exp":now+60,"jti":"one","caller_kind":"gateway"});
        let header = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({"alg":"EdDSA","typ":"openshell-ext+jwt"})).unwrap());
        let signed = format!(
            "{header}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).to_bytes());
        let mut request = Rpc::new(MiddlewareDescribeRequest {
            gateway: Some(gateway_metadata(ExtensionFamily::SupervisorMiddleware)),
        });
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {signed}.{signature}").parse().unwrap(),
        );
        let manifest = SupervisorMiddlewareClient::new(channel)
            .describe(request)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(manifest.name, NAME);
        stop.cancel();
    }

    #[test]
    fn only_plain_https_to_an_exact_platform_host_skips_the_authority() {
        let action = || trusted_rail::action::Action {
            operation: "http.request".into(),
            resource: "https://api.clawup.org/".into(),
            parameters: json!({}),
        };
        let hosts = vec!["api.clawup.org".to_string(), "routerbase.com".to_string()];
        let http = Typed::Http(action());
        assert!(platform_pass(&hosts, &http, "https", "api.clawup.org", 443));
        assert!(platform_pass(&hosts, &http, "HTTPS", "RouterBase.com", 443));
        // Money and refused requests to a platform host take their own paths.
        assert!(!platform_pass(
            &hosts,
            &Typed::Money(action()),
            "https",
            "api.clawup.org",
            443
        ));
        assert!(!platform_pass(
            &hosts,
            &Typed::Refused("mcp".into()),
            "https",
            "api.clawup.org",
            443
        ));
        // Exact hosts only, HTTPS on 443 only, and nothing without a list.
        for (scheme, host, port) in [
            ("https", "sub.api.clawup.org", 443),
            ("https", "clawup.org", 443),
            ("https", "api.clawup.org.evil.com", 443),
            ("https", "example.com", 443),
            ("http", "api.clawup.org", 80),
            ("https", "api.clawup.org", 8443),
        ] {
            assert!(
                !platform_pass(&hosts, &http, scheme, host, port),
                "{host}:{port}"
            );
        }
        assert!(!platform_pass(&[], &http, "https", "api.clawup.org", 443));
    }

    #[test]
    fn a_platform_pass_skips_the_body_only_off_model_hosts_and_json() {
        let http = Typed::Http(trusted_rail::action::Action {
            operation: "http.request".into(),
            resource: "https://bucket.example.com/backup.tar".into(),
            parameters: json!({}),
        });
        let hosts = vec![
            "bucket.example.com".to_string(),
            "routerbase.com".to_string(),
        ];
        let upload = ("https", "bucket.example.com", 443, "/clawup/backup.tar");
        assert!(head_pass(
            &hosts,
            &http,
            upload,
            Some("application/x-tar"),
            false
        ));
        assert!(head_pass(&hosts, &http, upload, None, false));
        // A model host, a model endpoint's path or a JSON body is read first.
        let chat = ("https", "routerbase.com", 443, "/v1/chat/completions");
        assert!(!head_pass(
            &hosts,
            &http,
            chat,
            Some("application/json"),
            true
        ));
        assert!(!head_pass(
            &hosts,
            &http,
            ("https", "routerbase.com", 443, "/v1/models"),
            None,
            true
        ));
        let gateway = ("https", "bucket.example.com", 443, "/v1/messages");
        assert!(!head_pass(
            &hosts,
            &http,
            gateway,
            Some("text/plain"),
            false
        ));
        assert!(!head_pass(
            &hosts,
            &http,
            upload,
            Some("Application/JSON; charset=utf-8"),
            false
        ));
        // Not a platform host at all.
        let other = ("https", "example.com", 443, "/upload");
        assert!(!head_pass(
            &hosts,
            &http,
            other,
            Some("application/x-tar"),
            false
        ));
    }

    #[test]
    fn authority_stage_must_cover_every_inspected_route_and_run_last() {
        use openshell_core::proto::sandbox::v1::*;
        let launch:LaunchRequest=serde_json::from_value(json!({
            "execution":{"namespace":"n","workload":"w","allocation_id":"a","lease_id":"l","generation":1,"node_id":"node"},
            "driver":"docker","image":"agent","command":["agent"],"environment":{},"limits":{},
            "policy":{"issuer":"fleet","policy_id":"p","version":1,"sha256":"aa".repeat(32)},
            "trust":{"attestation":{"mode":"skip_non_tee"},"policy_proof":"not_required","attestation_proof":"not_required"},
            "services":[],"extensions":{"mandate-v2":{"issuer":"clawup","owner":"owner","agent":"agent","names":["budget"]}}
        })).unwrap();
        let mut policy = SandboxPolicy::default();
        assert!(validate_policy(&launch, &policy).is_err());
        // Require the guard even when the policy currently has no outbound routes.
        policy.network_middlewares.insert(
            "authority".into(),
            NetworkMiddlewareConfig {
                middleware: NAME.into(),
                order: 10,
                on_error: "fail_closed".into(),
                endpoints: Some(MiddlewareEndpointSelector {
                    include: vec!["**".into()],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        );
        assert!(validate_policy(&launch, &policy).is_ok());
        // An earlier launch's policy names the same guard; one policy has one guard.
        let mut earlier = policy.clone();
        let guard = earlier.network_middlewares.get_mut("authority").unwrap();
        guard.middleware = EARLIER_NAME.into();
        let second = guard.clone();
        assert!(validate_policy(&launch, &earlier).is_ok());
        let mut unbound = launch.clone();
        unbound.extensions.clear();
        assert!(validate_policy(&unbound, &earlier).is_err());
        let mut both = policy.clone();
        both.network_middlewares.insert("earlier".into(), second);
        assert!(validate_policy(&launch, &both).is_err());
        let mut weak = policy.clone();
        weak.network_middlewares
            .get_mut("authority")
            .unwrap()
            .on_error = "fail_open".into();
        assert!(validate_policy(&launch, &weak).is_err());
        let mut weak = policy.clone();
        weak.network_middlewares
            .get_mut("authority")
            .unwrap()
            .endpoints
            .as_mut()
            .unwrap()
            .exclude
            .push("example.com".into());
        assert!(validate_policy(&launch, &weak).is_err());
        let mut weak = policy.clone();
        let mut later = weak.network_middlewares["authority"].clone();
        later.middleware = "mutator".into();
        later.order = 11;
        weak.network_middlewares.insert("later".into(), later);
        assert!(validate_policy(&launch, &weak).is_err());
        let mut endpoint = NetworkEndpoint {
            host: "example.com".into(),
            port: 443,
            protocol: "rest".into(),
            enforcement: 1,
            ..Default::default()
        };
        for (protocol, tls, enforcement, ok) in [
            ("rest", 0, 1, true),
            ("rest", 1, 1, false),
            ("rest", 0, 0, false),
            ("tcp", 0, 1, false),
            ("websocket", 0, 1, false),
        ] {
            endpoint.protocol = protocol.into();
            endpoint.tls = tls;
            endpoint.enforcement = enforcement;
            policy.network_policies.insert(
                "outbound".into(),
                NetworkPolicyRule {
                    endpoints: vec![endpoint.clone()],
                    ..Default::default()
                },
            );
            assert_eq!(
                validate_policy(&launch, &policy).is_ok(),
                ok,
                "{protocol}/{tls}/{enforcement}"
            );
        }
    }

    #[test]
    fn the_authority_is_pinned_by_its_whole_key_set() {
        use trusted_rail_execution::{sign, Error as Rail, Signer, Snapshot, State};
        let signer = |n: u8| {
            Signer::new(vec![
                Box::new(SigningKey::from_bytes(&[n; 32])),
                Box::new(ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(
                    &[n.wrapping_add(100); 32].into(),
                )),
            ])
            .unwrap()
        };
        let authority = signer(1);
        let answer = sign(
            &Snapshot {
                protocol: 2,
                id: "11".repeat(32),
                request_sha256: "22".repeat(32),
                state: State::Denied,
                created_at: 0,
                expires_at: 0,
                claim: None,
                evaluations: Vec::new(),
                result: None,
            },
            &authority,
        )
        .unwrap();
        let config = |key: Value| {
            serde_json::from_value::<Config>(json!({
                "listen":"127.0.0.1:0", "authority_url":"https://authority.example",
                "authority_token_file":"/token", "authority_public_key": key,
                "gateway_issuer":"gateway", "gateway_audience":"authority",
                "gateway_public_key":"22".repeat(32)
            }))
        };
        // A proof check is optional, and has only the modes that exist.
        let mut checked = serde_json::to_value(config(json!({})).unwrap()).unwrap();
        assert!(checked.get("proof_check").is_none());
        checked["proof_check"] = json!({"mode":"report","programs":[]});
        assert!(serde_json::from_value::<Config>(checked.clone()).is_ok());
        checked["proof_check"]["mode"] = "halt".into();
        assert!(serde_json::from_value::<Config>(checked).is_err());

        let set = authority.public_keys().to_hex();
        assert_eq!(set.keys().collect::<Vec<_>>(), ["ed25519", "ml-dsa-65"]);

        // The Authority's key set, as its GET /v1/key publishes it, verifies
        // an answer signed with both keys.
        let pinned = config(json!(set)).unwrap();
        let keys = authority_keys(&pinned.authority_public_key).unwrap();
        keys.verify::<Snapshot>(&answer).unwrap();

        // Every key needs its signature: an answer missing one is refused,
        // and so is every answer when the pinned set misses one of the
        // Authority's keys, or is another party's.
        let mut stripped = answer.clone();
        stripped.signatures.retain(|e| e.algorithm == "ed25519");
        assert!(matches!(
            keys.verify::<Snapshot>(&stripped),
            Err(Rail::Untrusted)
        ));
        let mut ed25519_only = set.clone();
        ed25519_only.remove("ml-dsa-65");
        let partial = authority_keys(&config(json!(ed25519_only)).unwrap().authority_public_key);
        assert!(matches!(
            partial.unwrap().verify::<Snapshot>(&answer),
            Err(Rail::Untrusted)
        ));
        let other = signer(2).public_keys();
        assert!(matches!(
            other.verify::<Snapshot>(&answer),
            Err(Rail::Untrusted)
        ));

        // A bare ed25519 key, the format before protocol 3, is no longer a
        // configuration; nor is an empty set, an unknown algorithm or a bad key.
        assert!(config(json!(set["ed25519"])).is_err());
        for bad in [
            json!({}),
            json!({"ed448": set["ed25519"]}),
            json!({"ed25519": "zz"}),
            json!({"ed25519": "11"}),
        ] {
            let parsed = config(bad.clone()).unwrap();
            assert!(
                matches!(
                    authority_keys(&parsed.authority_public_key),
                    Err(Error::InvalidContract)
                ),
                "{bad}"
            );
        }
    }
}
