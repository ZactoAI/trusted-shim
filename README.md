# trusted-shim

The machine-local runtime under [zkm-fleet](https://github.com/ProjectZKM/zkm-fleet).
Fleet schedules workloads across machines. On each machine, shim runs them,
connects their services out to the data relay, and enforces what may start:
attestation and a verified remote proof for confidential workloads, and policy
admission for actions.

```text
Fleet scheduling and allocation
  -> fleet-node / per-machine Ray
    -> shim: OpenShell access layer -> RuntimeDriver -> Docker / TEE runtime
    -> shim: router connector -> independent data relay

central policy gateway -> approved policy/program + authorization ledger
startup: shim -> rail -> remote proof -> verification -> grant -> create
action:  preflight evaluation -> durable receipt job + grant -> dispatch
         receipt job -> remote proof -> verification (background)
```

- **Fleet** owns placement, retries and confirmed release of resources.
- **Shim** owns one machine's authorized executions, their state and their
  outbound connections.
- **[trusted-rail](https://github.com/ZactoAI/trusted-rail)** evaluates policy
  with a pinned Regorus engine; the same engine runs inside its Ziren guest.
- **The remote proof network** generates proofs; shim checks them with Ziren's
  upstream verifier. Shim never starts a local prover.

## Running it

The image workflow publishes `ghcr.io/ZactoAI/trusted-shim:sha-<full-commit>`
(and version tags for `v*`) with two executables:

- `trusted-shim-runtime`, the node service.
- `trusted-shim-socket`, a small static helper for the native OpenShell
  supervisor image.

`cargo build --bin trusted-shim-disk` builds the root helper for image-file
disks; see [Disks](#disks).

Fleet's node installer starts the service in its own systemd unit:

```sh
trusted-shim-runtime --serve --state-dir /var/lib/zkm-fleet/shim --node-id machine-name
```

Keep it out of fleet-node's cgroup, with no `PartOf`/`BindsTo` on it, so upgrading
the node never stops shim or its workloads. Keep the state directory across
restarts and upgrades: it holds each allocation's journal and fences.

The service listens only on `STATE/control.sock` (mode 0600, same UID). Each
connection sends one bounded JSON request and closes its write half:

```json
{"protocol":1,"node_id":"machine-name","command":{"operation":"capabilities"}}
```

The reply has `protocol` and either `result` or `error`. Operations are
`capabilities`, `launch`, `inspect`, `stop`, `resume`, `delete`, `delete_disks`,
`adopt_disks`, `logs`, `network`, `allocate` and `provision`. A request runs to completion even if the caller
disconnects.

Other modes: `--probe-machine` reports the TEE devices it sees (not a successful
attestation), and `--state-dir DIR --node-id ID` without `--serve` runs a single
request from stdin.

## Drivers

A launch selects one driver:

| Driver | Runs | Before it starts |
|---|---|---|
| `docker` | A Docker container on the host, with hard CPU/memory limits when requested | Nothing beyond the request checks |
| `tee` | Docker inside an already measured TDX/SNP confidential VM | Fresh evidence and a verified remote proof, at launch and at every restart |
| `tee-simulation` | The same path, with sample evidence and no hardware | The same, for tests. Never satisfies a hardware allocation |

The OpenShell access layer applies to every driver. With no user rules it adds
nothing; with rules, shim requires native OpenShell enforcement before creating
the runtime. `openshell` as a driver name is kept only for existing journals.

A Running allocation whose container exits stays down until Fleet asks shim to
`resume` it. Shim then starts the same container again with its state intact; a
TEE runtime gets a fresh admission first. A stopped or deleted allocation is
never resumed, and a missing container is never recreated.

## Capabilities

`capabilities` reports the drivers this machine offers and these features. Fleet
uses only what a node advertises.

| Feature | Meaning |
|---|---|
| `runtime-daemon-v1` | The persistent `--serve` service |
| `data-plane-v1` | Outbound service connections through the data relay |
| `chisel-network-v1` | Connections can use an upstream Chisel client (`tunnel_binary`) |
| `relay-members-v1` | `relays`: the names of relays that serve beside each other behind `relay_url`. Each service keeps a tunnel to every one, at `relay/NAME/` |
| `runtime-management-v1` | The administrator `control` service: metadata, logs, exec, restart |
| `single-use-ingress-v1` | Ingress rules with `single_use: true` |
| `forward-headers-v1` | Ingress rules with `forward_headers`: the caller's own `x-` headers passed on to the application |
| `runtime-resume-v1` | `resume` for Docker runtimes |
| `runtime-cpu-shares-v1` | `limits.cpu_shares`: a CPU weight under contention, not a cap |
| `runtime-long-stop-v1` | `driver_options.stop_timeout_s` up to 3600 s, the grace period between SIGTERM and SIGKILL |
| `runtime-network-v1` | `driver_options.network`: `none` (loopback only) or `host` (refused on TEE) instead of Docker's default network |
| `runtime-named-network-v1` | `driver_options.network`: `{"named": NAME}`, a Docker network the node's administrator made, with no published port or services |
| `runtime-exit-status-v1` | `exit`: how an exited container's process ended, including an OOM kill |
| `runtime-run-to-completion-v1` | `driver_options.run_to_completion`: a run that ends with its process, such as a batch job |
| `runtime-logs-v1` | `logs`: a runtime's output from a point in time, in windows of up to 1 MiB |
| `runtime-isolation-v1` | `driver_options.isolation`, hardening for untrusted code; `driver_options.log`, a rotated log; and `driver_options.network: "isolated"`, the shim's network on which containers cannot reach each other |
| `runtime-disks-v1` | `driver_options.disks`: image-file disks with a hard size, and `delete_disks`. Only on a node whose disk helper passes its check |
| `runtime-disk-inode-ratio-v1` | A disk's `bytes_per_inode`: one file slot per that many bytes, a power of two from 1 KiB to 64 KiB, when the disk is created (4 KiB without it). Offered with `runtime-disks-v1`; the disk helper must be this release's |
| `openshell-access-v1` | The OpenShell access layer |
| `tee-startup-v1` | This node has a TEE driver |
| `runtime-resume-tee-v1` | `resume` for TEE runtimes, behind a fresh admission |
| `openshell-provisioning-v1`, `openshell-allocation-v1` | A native OpenShell endpoint is configured |
| `openshell-attachments-v1` | Native GPUs and durable volumes |
| `openshell-disks-v1` | A policy-bound launch's top-level `disks`, mounted in its native sandbox. Offered with `openshell-attachments-v1` on a node whose disk helper passes its check |
| `openshell-disk-adoption-v1` | `adopt_disks`: a deleted Docker allocation's disks move to its policy-bound launch. Offered with `openshell-disks-v1` where the Docker driver has disks too |
| `runtime-disks-tee-v1` | `driver_options.disks` on the TEE driver, attached inside the confidential VM |
| `openshell-local-services-v1`, `openshell-service-health-v1`, `openshell-tcp-services-v1`, `openshell-ingress-v1` | Native services, their health, TCP services and restricted ingress |

## Disks

A disk is a sparse ext4 image under `/var/lib/trusted-shim/disks`, loop-mounted
on the host, so its writes stop at its size. The Docker driver binds its data
directory into the container; a native sandbox gets it as a volume of the disk's
own filesystem. The shim runs as
an ordinary user, so a root helper with a few fixed operations owns the images
and mounts. Install it root-owned, let the shim's user run it through sudo, and
name it in the daemon's `--options`:

```sh
install -o root -g root -m 0755 trusted-shim-disk /usr/local/libexec/trusted-shim-disk
echo 'ubuntu ALL=(root) NOPASSWD: /usr/local/libexec/trusted-shim-disk' > /etc/sudoers.d/trusted-shim-disk
trusted-shim-runtime --serve ... --options '{"disks":{"helper":"/usr/local/libexec/trusted-shim-disk"}}'
```

The helper needs util-linux 2.29 and e2fsprogs 1.43 or later. It runs
`mkfs.ext4`, `e2fsck`, `resize2fs`, `losetup`, `mount` and `umount` from the
first of `/usr/sbin`, `/sbin`, `/usr/bin` and `/bin` that has each one, root's
and writable by no one else. The daemon runs `sudo -n trusted-shim-disk check`
when it starts: unless that finds every tool, the node offers no
`runtime-disks-v1`, and the daemon's log names what is missing. Each disk takes
a loop device while it is attached.

A policy-bound launch, which the native OpenShell driver creates, names its
disks in the request's top-level `disks` rather than in `driver_options`. Its
policy's `process.run_as_user` and `run_as_group` must be numeric and not root:
they own the disk, and the native driver runs the sandbox as them. The shim
mounts each disk before the native create and gives it to the native driver as
a local volume of the disk's ext4 filesystem on its loop device
(`fleet-disk-<disk id>`, mounted `discard,nodev,nosuid`), with the labels the
node's resource admission requires. The sandbox mounts only its data directory
(`subpath`). The driver admits it as it admits the launch's durable volumes: it
is no host bind, so the driver needs no `enable_bind_mounts`, which would admit
any host path. Both mounts are one filesystem, so the disk's size bounds both. The shim
checks the sandbox's `driver_config` exactly as it checks the launch's volumes,
and uses an existing volume of that name only if its labels and device are the
disk's; one with the disk's labels and another device, such as its loop device
before a reboot, is replaced while no container uses it. Deleting the allocation detaches its disks; `delete_disks` deletes each
disk's volume, then the disk.

## Documentation

- [Design](docs/design.md): the architecture and the reasons behind it, for the
  node runtime, TEE admission, policy admission and native OpenShell.
- [Attestation guest](attestation/README.md) and
  [contract acceptance](contracts/README.md).

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
python3 scripts/check_engine_features.py
```

Tests that need real Docker are ignored by default:

```sh
docker pull alpine:3.21
cargo test --locked --test docker -- --ignored
cargo test --locked --test daemon -- --ignored
cargo test --locked --all-features --test tee simulated_ -- --ignored
```

Proof networks, receipts and ledgers in tests are orchestration doubles, not ZK
proofs, and no test starts a prover. Other ignored tests need extra
services: stock Trustee (`TRUSTEE_TEST_ENDPOINT`, run in CI) and a pinned
OpenShell gateway binary (`OPENSHELL_GATEWAY_BINARY`).

## Authority execution middleware

Mandate enforcement is opt-in per workload: only a launch with an explicit
`extensions["mandate-v2"]` binding requires it. Unbound workloads, including ethproof, GOAT and
film, need no Mandate credentials, service availability or network calls. Their
existing runtime access, attestation and proof requirements still apply. A native
policy must not attach `ZactoAI/authority-v2` to an unbound workload; this mismatch
is rejected before launch. Workload names do not enable or bypass enforcement.

`openshell.extensions["mandate-v2"]` makes `ZactoAI/authority-v2` available on a node; it does not
register workloads or change their policies. Omitting it leaves the Mandate
client and server uninitialized. It requires an operator
configured Authority URL and private token file, the Authority's pinned key set,
and the OpenShell extension JWT issuer, audience and pinned gateway key. The key
set, `authority_public_key`, is the `key_set` of the Authority's `GET /v1/key`,
`{"ed25519": "<hex>", "ml-dsa-65": "<hex>"}`: every answer must carry one valid
signature for each key in it (trusted-rail protocol 3), so a bare ed25519 key is
refused, and a set missing one of the Authority's keys refuses every answer. Use
`listen` with an IP/port; `tls_cert_file` and `tls_key_file` are required unless
listening on loopback. Credentials are regular root/current-user owned files,
mode 0600, and cannot be symlinks. Register the service under its exact name at
the OpenShell gateway with HTTP hooks support, a 256 KiB payload bound and a
sufficient request timeout (up to 30 seconds).

The middleware also answers to `attestx/authority-v2`, the name in the policies of
earlier launches: a launch is bound to its policy's hash, so its policy keeps its
name. A gateway with such launches registers both names at the same
`grpc_endpoint`, each with the same explicit `audience`, the shim's
`gateway_audience`. A policy attaches one of them.

A gateway on another host than its nodes, such as Fleet's embedded gateway,
still describes every registered middleware when it starts. Register
`ZactoAI/authority-v2` at a loopback `grpc_endpoint` (`https://127.0.0.1:PORT`;
one CA, and on every node the same port and a certificate for IP `127.0.0.1`),
so each supervisor reaches the middleware on its own node. Beside the gateway,
`Server::manifest` serves that address from a `ManifestConfig` (`listen`,
`gateway_issuer`, `gateway_audience`, `gateway_public_key` and the TLS files).
It answers only `Describe` and `ValidateConfig`, with the node's manifest, and
only to the gateway's own credential. It holds no Authority credential and
authorizes no request.

Fleet carries a generic `extensions` object: up to eight versioned keys, object
payloads, and 64 KiB in total. Every key is required: unknown adapters fail closed
and extensions require native provisioning. Fleet compares the admitted object
with the launch object unchanged; it does not interpret adapter payloads. Empty
extensions are omitted to preserve unbound launch and node configuration hashes.
Legacy top-level `mandates` launch/config fields are rejected; migrate them to
`extensions["mandate-v2"]` before launching again. Existing allocation journals
retain their private binding and remain available for inspection and cleanup.

Mandate extension payloads carry `{issuer,owner,agent,names,protocol:2,
required_capabilities:["http-mandates-v2"]}` outside the sandbox. The node resolves
the authenticated supervisor's immutable sandbox ID through its private allocation
journal; labels, request headers and display names cannot select the binding.
Native policies must select this last, fail-closed stage for `include:["**"]`
without exclusions. Every allowed outbound endpoint must inspect HTTP in enforce
mode. Raw protocols, TLS passthrough, WebSocket upgrades and unsupported streams
are refused. The normal Docker driver cannot run a mandate-bound launch.

`runtime-extension:mandate-v2` is advertised only while the middleware server is running.
If the optional middleware fails to initialize, the daemon continues without
that capability so unrelated workloads and lifecycle operations remain available.
Mandate-bound launches are refused until the middleware is available; an Authority
outage fails their requests closed. Fixing initialization requires a daemon restart.
It uses `trusted-rail-execution` for atomic multi-mandate authorization, exclusive
claims, durable receipts and observed response reporting. If dispatch or outcome
is ambiguous, budget remains consumed and the request is not resent. An HTTP
response is an observed result, not proof of settlement. This adds no TEE claim.
The Authority backend must separately authorize the exact allocation/lease/node
binding for the supplied credential; never give this token to the sandbox.

An order that the market may fill at another price than its own, a sell or one whose
trigger fills at the market, is valued at the exchange's current price before the
Authority decides it. The node reads that price from the exchange itself, over HTTPS, at
the host the adapter names (Hyperliquid's `/info`), so it needs to reach it. An order
that could open a position is refused when the price cannot be read.

### Checking proofs

The Authority signs a decision at once and proves it minutes later. With `proof_check`
in the extension's configuration, the node fetches each dispatched request's proof and
checks that it is valid and covers exactly the signed decision:

```json
"proof_check": {"mode": "report", "overdue_s": 3600, "programs": [{
  "program_vkey_hash": "0x…", "stark_vk_sha256": "…", "stark_vk_file": "/etc/…/vk.bin"}]}
```

The two hashes are in the Authority's `guest/program.json`, and the file is its
`guest/vk.bin`. List every guest the Authority may prove with, and add a new one here
before the Authority starts to use it.

`report` changes no request. Two findings are logged as errors and kept, with the signed
decision, in `mandate_checks` and `mandate_receipts` of the node's `openshell.sqlite`: a
valid proof that covers another decision, and a proof that is invalid twice. A proof that
is late, by a program not listed, or not answered for is logged as a warning after
`overdue_s` and given up after seven days. If the check cannot start, for example because
of a missing key file, it says so in the journal and enforcement continues without it.
It needs a build with the `ziren` feature, whose locked Ziren can verify the guest's
proofs; `tests/receipt.rs` checks that with a real one.
