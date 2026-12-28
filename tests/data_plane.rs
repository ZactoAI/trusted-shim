use axum::{
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use trusted_router_transport::{
    grants::{self, Grant, Purpose, Verifier, AUDIENCE},
    relay::Relay,
};
use trusted_shim::{
    contracts::{PolicyRef, ServiceId},
    data_plane::{self, NetworkConfig},
    docker::DockerDriver,
    runtime::{LaunchRequest, RuntimeDriver},
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Docker and preloaded python:3.12-slim"]
async fn real_runtime_drains_network_before_releasing_its_port() {
    runtime_network(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Docker and preloaded python:3.12-slim"]
async fn a_stream_outlives_its_shim() {
    runtime_network(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Docker, python:3.12-slim and TRUSTED_ROUTER_TUNNEL_BINARY"]
async fn a_chisel_stream_outlives_its_shim() {
    runtime_network(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Docker, python:3.12-slim and TRUSTED_ROUTER_TUNNEL_BINARY"]
async fn real_runtime_chisel_drains_network_before_releasing_its_port() {
    runtime_network(true, false).await;
}

/// The runtime program as a node's service runs it, and a client of its socket.
struct Shim {
    process: std::process::Child,
    state: std::path::PathBuf,
}
impl Shim {
    async fn start(program: &std::path::Path, state: &std::path::Path) -> Self {
        let mut shim = Self {
            process: Self::spawn(program, state),
            state: state.into(),
        };
        shim.ready().await;
        shim
    }
    fn spawn(program: &std::path::Path, state: &std::path::Path) -> std::process::Child {
        std::process::Command::new(program)
            .args(["--serve", "--state-dir"])
            .arg(state)
            .args(["--node-id", "local-edge"])
            .spawn()
            .unwrap()
    }
    async fn ready(&mut self) {
        for _ in 0..500 {
            if tokio::net::UnixStream::connect(self.state.join("control.sock"))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the shim did not start");
    }
    async fn call(&self, command: serde_json::Value) -> serde_json::Value {
        let answer = self.send(command).await;
        assert!(answer["error"].is_null(), "{answer}");
        answer["result"].clone()
    }
    async fn send(&self, command: serde_json::Value) -> serde_json::Value {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut socket = tokio::net::UnixStream::connect(self.state.join("control.sock"))
            .await
            .unwrap();
        let request = json!({"protocol":1,"node_id":"local-edge","command":command});
        socket
            .write_all(&serde_json::to_vec(&request).unwrap())
            .await
            .unwrap();
        socket.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
    fn end(&mut self, signal: &str) {
        assert!(std::process::Command::new("kill")
            .args([signal, &self.process.id().to_string()])
            .status()
            .unwrap()
            .success());
        self.process.wait().unwrap();
    }
    /// The processes that hold this state's connections.
    fn workers(&self) -> Vec<String> {
        let state = self.state.to_str().unwrap().as_bytes();
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter(|p| {
                std::fs::read(p.path().join("cmdline")).is_ok_and(|line| {
                    let args: Vec<_> = line.split(|b| *b == 0).collect();
                    args.contains(&b"--connect".as_slice()) && args.contains(&state)
                })
            })
            .map(|p| p.file_name().into_string().unwrap())
            .collect()
    }
}
impl Drop for Shim {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        for pid in self.workers() {
            let _ = std::process::Command::new("kill").arg(pid).status();
        }
    }
}

/// `restarts`: the runtime program owns the allocation, and is stopped, killed and
/// replaced by another copy of itself while a client reads the application's stream.
async fn runtime_network(chisel: bool, restarts: bool) {
    let temp = tempfile::tempdir().unwrap();
    let private = temp.path().join("key.pem");
    let public = temp.path().join("pub.pem");
    assert!(std::process::Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&private)
        .status()
        .unwrap()
        .success());
    assert!(std::process::Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&private)
        .args(["-pubout", "-out"])
        .arg(&public)
        .status()
        .unwrap()
        .success());
    let key = std::fs::read(private).unwrap();
    std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o644)).unwrap();
    let issuer = "test-gateway";
    let relay = Relay::new(
        Verifier::new(&std::fs::read(&public).unwrap(), issuer.into()).unwrap(),
        &temp.path().join("routes.db"),
    )
    .unwrap();
    let tunnel_binary = chisel.then(|| {
        std::path::PathBuf::from(
            std::env::var_os("TRUSTED_ROUTER_TUNNEL_BINARY").expect("build pinned helper"),
        )
    });
    if let Some(binary) = &tunnel_binary {
        relay
            .enable_chisel(
                trusted_router_transport::chisel::Broker::start(binary)
                    .await
                    .unwrap(),
            )
            .unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = listener.local_addr().unwrap();
    let relay_task = tokio::spawn(relay.serve(listener));
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let suffix = temp.path().file_name().unwrap().to_string_lossy();
    let request: LaunchRequest = serde_json::from_value(json!({
        "execution":{"namespace":"film","workload":"comfy-test","allocation_id":suffix,"lease_id":"lease","generation":1,"node_id":"local-edge"},
        "driver":"docker","image":"python:3.12-slim","command":["python","-u","-c",
            "from http.server import BaseHTTPRequestHandler,HTTPServer\nimport time\nclass Handler(BaseHTTPRequestHandler):\n def do_GET(self):\n  self.send_response(200);self.end_headers()\n  try:\n   while True:\n    self.wfile.write(b'data: stream\\n\\n');self.wfile.flush();time.sleep(.05)\n  except (BrokenPipeError,ConnectionResetError): pass\n def log_message(self,*args): pass\nHTTPServer(('0.0.0.0',8080),Handler).serve_forever()"],
        "environment":{},"limits":{"cpu_millicores":250,"memory_bytes":134217728},
        "policy":{"issuer":"fleet","policy_id":"no-policy-claim","version":0,"sha256":""},
        "trust":{"attestation":{"mode":"skip_non_tee"},"policy_proof":"not_required","attestation_proof":"not_required"},
        "services":[{"id":{"namespace":"film","workload":"comfy-test","service":"http"},"protocol":"http1","endpoint_ref":"app"},
            {"id":{"namespace":"film","workload":"comfy-test","service":"control"},"protocol":"http1","endpoint_ref":"control"}],
        "driver_options":{"port":port,"container_port":8080,"stop_timeout_s": if restarts { 6 } else { 1 }}
    })).unwrap();
    let grant = Grant {
        iss: issuer.into(),
        aud: AUDIENCE.into(),
        sub: "film-owner".into(),
        nbf: grants::now(),
        exp: grants::now() + 120,
        purpose: Purpose::Register,
        http_request: None,
        access: None,
        execution: request.execution.clone(),
        service: ServiceId {
            namespace: "film".into(),
            workload: "comfy-test".into(),
            service: "http".into(),
        },
        policy: PolicyRef {
            issuer: issuer.into(),
            policy_id: "service-access".into(),
            version: 1,
            sha256: "ab".repeat(32),
        },
    };
    let control = Grant {
        service: request.services[1].id.clone(),
        ..grant.clone()
    };
    let tokens: Vec<_> = [&grant, &control]
        .into_iter()
        .zip(&request.services)
        .map(|(grant, service)| {
            (
                json!({"execution":request.execution,"service":service}),
                grants::sign(&key, grant).unwrap(),
            )
        })
        .collect();
    let handler = move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
        let token = tokens
            .iter()
            .find(|(expected, _)| *expected == body)
            .map(|(_, token)| token.clone());
        async move {
            if headers.get("authorization").and_then(|v| v.to_str().ok())
                != Some("Bearer test-node-bootstrap")
            {
                return Err(StatusCode::FORBIDDEN);
            }
            let token = token.ok_or(StatusCode::FORBIDDEN)?;
            Ok(Json(json!({"token":token})))
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_addr = listener.local_addr().unwrap();
    let gateway_task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route("/v1/runtime/registration", post(handler)),
        )
        .await
        .unwrap();
    });
    let node_key = temp.path().join("node.token");
    std::fs::write(&node_key, "test-node-bootstrap").unwrap();
    std::fs::set_permissions(&node_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = NetworkConfig {
        gateway_url: format!("http://{gateway_addr}"),
        relay_url: format!("ws://{relay_addr}"),
        token_file: node_key,
        public_key_file: public,
        issuer: issuer.into(),
        tunnel_binary,
        relays: vec![],
    };
    let driver =
        Arc::new(DockerDriver::new(temp.path().join("state"), "local-edge".into()).unwrap());
    let program = std::path::PathBuf::from(env!("CARGO_BIN_EXE_trusted-shim-runtime"));
    let mut shim = match restarts {
        true => Some(Shim::start(&program, &temp.path().join("state")).await),
        false => None,
    };
    let runtime_id = match &shim {
        Some(shim) => shim
            .call(json!({"operation":"launch","request":request}))
            .await["runtime_id"]
            .as_str()
            .unwrap()
            .to_owned(),
        None => driver.launch(&request).await.unwrap().runtime_id,
    };
    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &self.0])
                .output();
        }
    }
    let _cleanup = Cleanup(runtime_id);
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(if restarts { 60 } else { 3 }))
        .build()
        .unwrap();
    for _ in 0..80 {
        if http
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let execution = request.execution.clone();
    let node_driver = driver.clone();
    let connect = json!({"operation":"network","execution":execution,"config":config});
    let network = match &shim {
        Some(shim) => {
            assert_eq!(shim.call(connect.clone()).await["connected_worker"], true);
            None
        }
        None => Some(tokio::spawn(async move {
            data_plane::serve(&node_driver, &execution, &config, CancellationToken::new()).await
        })),
    };
    let access = grants::sign(
        &key,
        &Grant {
            purpose: Purpose::Access,
            http_request: None,
            access: None,
            ..grant.clone()
        },
    )
    .unwrap();
    let url = format!("http://{relay_addr}/v1/http/{}/", grant.route_id());
    let mut response = None;
    for _ in 0..80 {
        if let Ok(r) = http
            .get(&url)
            .header("x-trusted-access", &access)
            .send()
            .await
        {
            if r.status() == 200 {
                response = Some(r);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut response = response.expect("route became live");
    assert!(response
        .chunk()
        .await
        .unwrap()
        .unwrap()
        .starts_with(b"data: stream"));
    if let Some(shim) = &mut shim {
        let workers = shim.workers();
        assert_eq!(workers.len(), 1);
        let upgraded = temp.path().join("upgraded-shim");
        std::fs::copy(&program, &upgraded).unwrap();
        for signal in ["-TERM", "-KILL", "-TERM"] {
            shim.end(signal);
            // Longer than the stream could live on what was already on its way.
            for _ in 0..40 {
                assert!(!response.chunk().await.unwrap().unwrap().is_empty());
            }
            shim.process = Shim::spawn(&upgraded, &shim.state);
            shim.ready().await;
            assert_eq!(shim.call(connect.clone()).await["connected_worker"], true);
            assert_eq!(shim.workers(), workers, "the restarted shim replaced it");
        }
        // The administrator restarts the application through the same worker, which
        // sees its runtime stop meanwhile and must still start it again.
        let started = || {
            let out = std::process::Command::new("docker")
                .args([
                    "inspect",
                    "--format",
                    "{{.State.StartedAt}} {{.State.Running}}",
                ])
                .arg(&_cleanup.0)
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        let before = started();
        let access_app = access.clone();
        let access = grants::sign(
            &key,
            &Grant {
                purpose: Purpose::Access,
                ..control.clone()
            },
        )
        .unwrap();
        let restart = format!("http://{relay_addr}/v1/http/{}/restart", control.route_id());
        // The answer is lost with the connection.
        let _ = http
            .post(&restart)
            .header("x-trusted-access", &access)
            .send()
            .await;
        let mut after = started();
        for _ in 0..100 {
            if after != before && after.trim_end().ends_with("true") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            after = started();
        }
        assert!(
            after != before && after.trim_end().ends_with("true"),
            "{after}"
        );
        // Fleet's next probe connects it again.
        response = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let _ = shim.send(connect.clone()).await;
                match http
                    .get(&url)
                    .header("x-trusted-access", &access_app)
                    .send()
                    .await
                {
                    Ok(r) if r.status() == 200 => return r,
                    _ => tokio::time::sleep(Duration::from_millis(200)).await,
                }
            }
        })
        .await
        .expect("the restarted application is reachable");
        assert!(!response.chunk().await.unwrap().unwrap().is_empty());
        let gone = shim
            .call(json!({"operation":"delete","execution":request.execution}))
            .await;
        assert_eq!(gone["cleaned"], true);
        assert!(shim.workers().is_empty());
        let left = std::fs::read_dir(shim.state.join("networks")).unwrap();
        assert_eq!(left.count(), 0);
    } else {
        driver.delete(&request.execution).await.unwrap();
    }
    if let Some(network) = network {
        tokio::time::timeout(Duration::from_secs(2), network)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    assert!(driver.network_lease(&request.execution).await.is_err());
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(Some(_)) = response.chunk().await {}
    })
    .await
    .unwrap();
    let _reused = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    assert_eq!(
        http.get(&url)
            .header("x-trusted-access", &access)
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    relay_task.abort();
    gateway_task.abort();
}
