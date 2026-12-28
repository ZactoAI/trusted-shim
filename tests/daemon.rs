use serde_json::{json, Value};
use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use tokio_util::sync::CancellationToken;

async fn call(path: &Path, request: Value) -> Value {
    let mut stream = UnixStream::connect(path).await.unwrap();
    stream
        .write_all(&serde_json::to_vec(&request).unwrap())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn one_shot_runtime_advertises_the_cpu_weight() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_trusted-shim-runtime"))
        .arg("--capabilities")
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(value["features"]
        .as_array()
        .unwrap()
        .contains(&json!("runtime-cpu-shares-v1")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_protocol_survives_clients_and_rejects_incompatible_takeover() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let socket = state.join("control.sock");
    let stop = CancellationToken::new();
    let daemon_stop = stop.clone();
    let daemon_state = state.clone();
    let daemon = tokio::spawn(async move {
        trusted_shim::daemon::serve(&daemon_state, "node-one".into(), daemon_stop).await
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let request = json!({"protocol":1,"node_id":"node-one","command":{"operation":"capabilities"}});
    let before = call(&socket, request.clone()).await;
    assert_eq!(before["result"]["protocol"], 1);
    // Fleet resumes a crashed runtime only where the daemon advertises it.
    assert!(before["result"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("runtime-resume-v1")));
    // Fleet sends limits.cpu_shares only where the daemon advertises it.
    assert!(before["result"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("runtime-cpu-shares-v1")));
    // Fleet asks for a grace period above 90 s only where this is advertised.
    assert!(before["result"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("runtime-long-stop-v1")));
    // Fleet sends driver_options.network only where this is advertised.
    assert!(before["result"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("runtime-network-v1")));
    // Fleet names a network of the node's only where this is advertised.
    assert!(before["result"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("runtime-named-network-v1")));
    // Fleet runs a batch job on the shim only where both are advertised.
    for feature in ["runtime-exit-status-v1", "runtime-run-to-completion-v1"] {
        assert!(before["result"]["features"]
            .as_array()
            .unwrap()
            .contains(&json!(feature)));
    }
    // TEE resume is advertised separately, and only by a node with a TEE driver;
    // this one has none, so it refuses a TEE resume.
    assert!(!before["result"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("runtime-resume-tee-v1")));
    let tee_resume = json!({"protocol":1,"node_id":"node-one","command":{"operation":"resume",
        "execution":{"namespace":"test","workload":"daemon","allocation_id":"tee","lease_id":"one",
            "generation":1,"node_id":"node-one"},"driver":"tee"}});
    assert!(call(&socket, tee_resume).await.get("error").is_some());
    // Fleet reads a runtime's output through the daemon where it advertises
    // this. A read checks its start and the allocation before reaching Docker.
    assert!(before["result"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("runtime-logs-v1")));
    let logs = |since: Value| {
        json!({"protocol":1,"node_id":"node-one","command":{"operation":"logs",
            "execution":{"namespace":"test","workload":"daemon","allocation_id":"logs",
                "lease_id":"one","generation":1,"node_id":"node-one"},"since":since}})
    };
    for since in ["10m", "-1", "2026-11-23T10:00:00Z", "1.1234567890"] {
        assert_eq!(
            call(&socket, logs(json!(since))).await["error"],
            "invalid runtime or trust contract"
        );
    }
    for since in [Value::Null, json!("1795428000.000000001")] {
        assert_eq!(
            call(&socket, logs(since)).await["error"],
            "execution is not owned by this allocation"
        );
    }
    assert!(
        trusted_shim::daemon::serve(&state, "node-one".into(), CancellationToken::new())
            .await
            .is_err()
    );
    // A failed second daemon must not unlink the first daemon's socket.
    assert_eq!(call(&socket, request.clone()).await, before);
    for invalid in [
        json!({"protocol":2,"node_id":"node-one","command":{"operation":"capabilities"}}),
        json!({"protocol":1,"node_id":"other-node","command":{"operation":"capabilities"}}),
        json!({"protocol":1,"node_id":"node-one","command":{"operation":"shell","command":"false"}}),
    ] {
        assert!(call(&socket, invalid).await.get("error").is_some());
    }
    // A client can exit halfway through a request without terminating workers.
    let mut broken = UnixStream::connect(&socket).await.unwrap();
    broken.write_all(b"{\"protocol\":").await.unwrap();
    drop(broken);
    assert_eq!(call(&socket, request).await, before);
    stop.cancel();
    daemon.await.unwrap().unwrap();
    assert!(!socket.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local Docker and preloaded alpine:3.21"]
async fn disconnected_client_and_daemon_restart_do_not_restart_the_container() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let socket = state.join("control.sock");
    let stop = CancellationToken::new();
    let daemon_stop = stop.clone();
    let daemon_state = state.clone();
    let daemon = tokio::spawn(async move {
        trusted_shim::daemon::serve(&daemon_state, "node-one".into(), daemon_stop).await
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let execution = json!({"namespace":"test","workload":"daemon","allocation_id":root.path().file_name().unwrap().to_str().unwrap(),
        "lease_id":"one","generation":1,"node_id":"node-one"});
    let envelope = |command| json!({"protocol":1,"node_id":"node-one","command":command});
    let launch = envelope(json!({"operation":"launch","request":{
        "execution":execution,"driver":"docker","image":"alpine:3.21","command":["sleep","300"],"environment":{},
        "limits":{"cpu_millicores":250,"memory_bytes":33554432},
        "policy":{"issuer":"test","policy_id":"no-policy-claim","version":0,"sha256":""},
        "trust":{"attestation":{"mode":"skip_non_tee"},"policy_proof":"not_required","attestation_proof":"not_required"},
        "services":[],"driver_options":{"stop_timeout_s":1}}}));
    let mut client = UnixStream::connect(&socket).await.unwrap();
    client
        .write_all(&serde_json::to_vec(&launch).unwrap())
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    drop(client);
    let inspect = envelope(json!({"operation":"inspect","execution":execution}));
    let mut status = Value::Null;
    for _ in 0..100 {
        status = call(&socket, inspect.clone()).await;
        if status["result"]["state"] == "ready" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(status["result"]["state"], "ready");
    let name = status["result"]["runtime_id"].as_str().unwrap().to_owned();
    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &self.0])
                .output();
        }
    }
    let _cleanup = Cleanup(name.clone());
    let snapshot = || {
        let output = std::process::Command::new("docker")
            .args(["inspect", &name])
            .output()
            .unwrap();
        serde_json::from_slice::<Value>(&output.stdout).unwrap()[0]["State"].clone()
    };
    let before = snapshot();
    stop.cancel();
    daemon.await.unwrap().unwrap();
    assert_eq!(snapshot(), before);
    let stop = CancellationToken::new();
    let daemon_stop = stop.clone();
    let daemon = tokio::spawn(async move {
        trusted_shim::daemon::serve(&state, "node-one".into(), daemon_stop).await
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(call(&socket, launch).await, status);
    assert_eq!(snapshot(), before);
    // Only the supervisor's explicit resume brings a crashed runtime back.
    let resume = envelope(json!({"operation":"resume","execution":execution}));
    assert_eq!(
        call(&socket, resume.clone()).await["result"]["state"],
        "ready"
    );
    assert_eq!(snapshot(), before);
    assert!(std::process::Command::new("docker")
        .args(["kill", &name])
        .status()
        .unwrap()
        .success());
    assert_eq!(
        call(&socket, inspect.clone()).await["result"]["state"],
        "stopped"
    );
    assert_eq!(
        call(&socket, resume.clone()).await["result"]["state"],
        "ready"
    );
    assert_eq!(snapshot()["Running"], true);
    assert_eq!(
        call(
            &socket,
            envelope(json!({"operation":"stop","execution":execution}))
        )
        .await["result"]["stopped"],
        true
    );
    assert!(call(&socket, resume).await.get("error").is_some());
    assert_eq!(snapshot()["Running"], false);
    assert_eq!(
        call(
            &socket,
            envelope(json!({"operation":"delete","execution":execution}))
        )
        .await["result"]["cleaned"],
        true
    );
    stop.cancel();
    daemon.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local Docker and preloaded alpine:3.21"]
async fn recovered_connection_takes_a_new_tunnel_helper_only() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let socket = state.join("control.sock");
    let start = |stop: CancellationToken| {
        let state = state.clone();
        tokio::spawn(
            async move { trusted_shim::daemon::serve(&state, "node-one".into(), stop).await },
        )
    };
    async fn ready(socket: &Path, daemon: &mut tokio::task::JoinHandle<trusted_shim::Result<()>>) {
        for _ in 0..500 {
            if socket.exists() {
                return;
            }
            if daemon.is_finished() {
                panic!("daemon exited: {:?}", daemon.await.unwrap().err());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("daemon did not start");
    }
    let mut stop = CancellationToken::new();
    let mut daemon = start(stop.clone());
    ready(&socket, &mut daemon).await;
    let execution = json!({"namespace":"test","workload":"helper","allocation_id":root.path().file_name().unwrap().to_str().unwrap(),
        "lease_id":"one","generation":1,"node_id":"node-one"});
    let envelope = |command| json!({"protocol":1,"node_id":"node-one","command":command});
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let launch = envelope(json!({"operation":"launch","request":{
        "execution":execution,"driver":"docker","image":"alpine:3.21","command":["sleep","300"],"environment":{},
        "limits":{"cpu_millicores":250,"memory_bytes":33554432},
        "policy":{"issuer":"test","policy_id":"no-policy-claim","version":0,"sha256":""},
        "trust":{"attestation":{"mode":"skip_non_tee"},"policy_proof":"not_required","attestation_proof":"not_required"},
        "services":[{"id":{"namespace":"test","workload":"helper","service":"http"},"protocol":"http1","endpoint_ref":"app"}],
        "driver_options":{"port":port,"container_port":8080,"stop_timeout_s":1}}}));
    let status = call(&socket, launch).await;
    assert_eq!(status["result"]["state"], "ready", "{status}");
    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &self.0])
                .output();
        }
    }
    let _cleanup = Cleanup(status["result"]["runtime_id"].as_str().unwrap().to_owned());
    let helper = |name: &str| {
        let path = root.path().join(name);
        std::fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let (private, public) = (root.path().join("key.pem"), root.path().join("pub.pem"));
    for args in [
        vec![
            "genpkey",
            "-algorithm",
            "ED25519",
            "-out",
            private.to_str().unwrap(),
        ],
        vec![
            "pkey",
            "-in",
            private.to_str().unwrap(),
            "-pubout",
            "-out",
            public.to_str().unwrap(),
        ],
    ] {
        assert!(std::process::Command::new("openssl")
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    let token = root.path().join("node.token");
    std::fs::write(&token, "token").unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let network = |helper: &Path, issuer: &str| {
        envelope(
            json!({"operation":"network","execution":execution,"config":{
            "gateway_url":"http://127.0.0.1:9","relay_url":"ws://127.0.0.1:9",
            "token_file":token,"public_key_file":public,"issuer":issuer,"tunnel_binary":helper}}),
        )
    };
    let (old, new) = (helper("old-helper"), helper("new-helper"));
    let connected = json!({"protocol":1,"result":{"connected_worker":true}});
    assert_eq!(call(&socket, network(&old, "fleet")).await, connected);
    // A restarted daemon recovers the old helper's record.
    stop.cancel();
    daemon.await.unwrap().unwrap();
    stop = CancellationToken::new();
    daemon = start(stop.clone());
    ready(&socket, &mut daemon).await;
    assert_eq!(call(&socket, network(&new, "fleet")).await, connected);
    let records: Vec<_> = std::fs::read_dir(state.join("networks"))
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    assert_eq!(records.len(), 1);
    assert!(records[0].contains("new-helper"));
    // So may the relays it keeps a tunnel to.
    let mut both = network(&new, "fleet");
    both["command"]["config"]["relays"] = json!(["a", "b"]);
    assert_eq!(call(&socket, both).await, connected);
    // Any other change still belongs to another owner.
    assert!(call(&socket, network(&new, "other")).await["error"].is_string());
    stop.cancel();
    daemon.await.unwrap().unwrap();
}
