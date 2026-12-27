# Design

The architecture of trusted-shim and the reasons behind it. See the
[README](../README.md) for an overview and how to run it.

## Node runtime

### A service of its own

Shim runs as its own systemd service, outside fleet-node's cgroup, so upgrading
or restarting the node never stops shim or its workloads. A node restart just
reconnects to the running shim.

Fleet talks to shim through one private Unix socket that accepts only shim's own
UID. Each request is one bounded JSON message, and an accepted request runs to
completion even if the caller goes away. A lost connection never leaves an
operation half done.

### Connections outlive the service

Each Docker allocation's connections, its tunnel to the relay with the `control` and
ingress listeners in front of the application, run in a process of their own that shim
starts from its own program. A shim that stops, crashes or is upgraded leaves those
processes running, and the next one finds each through a socket beside its record in
`networks/` and takes it over, so open streams continue. The service unit needs
`KillMode=process`: with `control-group`, systemd ends them together with shim.

The allocation's network lock stays the only authority: a stop or delete closes it and
waits for its holder, whichever shim started that process. A process keeps the program it
was started with until its runtime or its record changes. To move one to the current
program at once, end it; Fleet's next probe connects the allocation again, and its open
streams close.

TEE and OpenShell allocations keep their connections inside shim, so a restart closes
those streams and connects them again.

### Never run anything twice

Fleet owns placement and retries. Shim owns what actually happens on the machine:

- Each allocation has its own lock, an fsynced journal and Docker labels that
  bind the container to the exact request and execution.
- After a restart, shim finds the same container again. A changed request, a
  stale lease or an old generation is rejected, and deleted generations stay
  fenced by tombstones.
- A missing container, or a start whose outcome is unknown, is never rerun
  automatically. Fleet must confirm cleanup and allocate a new generation.

The design prefers an operator reconciling an unclear case over a duplicate
execution, so shim's state directory must survive restarts and upgrades.

### Docker driver

Requested CPU and memory become hard limits, checked at start and on every
inspect. An optional CPU weight (`limits.cpu_shares`, Docker's `--cpu-shares`)
divides CPU under contention in proportion to weight, so a low-weight workload
gets a small share next to others and otherwise uses what they leave idle. It is
checked the same way. For a TEE runtime the limits and the weight are in the
admitted request digest. The native OpenShell path refuses a weight, since
OpenShell's create request has no field for it. Images must already be present, environment goes through a private
file rather than the command line, and ports bind host loopback only. Plain
Docker is not a policy boundary for an agent's shell, so requests that need a
policy proof or attestation are refused on this path rather than downgraded.

### Stopping

A stop, delete or restart gives the process its grace period between SIGTERM and
SIGKILL, up to an hour, so a job can checkpoint. The allocation is fenced first,
so nothing starts it again, and the grace period runs without the allocation's
lock, so `inspect` reports `stopping` meanwhile and nothing queues behind it. The
container is stopped by its id, which never names a later generation's
container. Delete removes a container that outlasts its grace period.

### Networks

A container is on Docker's default bridge network unless its launch chooses
another. `none` leaves it loopback only, with no egress, port or services, for a
job that needs no network. `host` puts it in the host's own network namespace,
where it listens on its port itself and can reach every service on the host,
loopback included, so only a trusted workload should get it. A TEE runtime
refuses `host`: in the confidential VM it would reach the attestation agent,
which serves evidence on loopback. `{"named": NAME}` puts it on a Docker network
the node's administrator made, and what it reaches there is that network's
business: an internal network with a filtering proxy gives a build job a short
list of hosts and nothing else. The shim publishes no port and offers no
services on such a network, and the name is a user-defined network's, never one
of Docker's own modes (`bridge`, `default`, `container:ID`). A chosen network is
part of the committed launch, and inspect refuses a container whose network
differs.

The shim's own network, `isolated`, is a bridge named `trusted-shim` with
inter-container traffic off. It has egress like the default network, and the
shim publishes the port on host loopback, but containers on it cannot reach
each other. The shim makes it on first use and checks on every launch that it
is still a bridge with egress and that setting off; a network of that name with
anything else fails the launch.

### Isolation

A launch with `isolation` runs code its operator does not control. Every
capability is dropped except those it lists, each from Docker's default set;
`no-new-privileges` stops setuid binaries from gaining any; and `pids` bounds
processes and threads. `read_only_root` leaves the container writable only at its
tmpfs mounts, disks and volumes. A tmpfs mount has a size, and its pages count
against the memory limit. Inspect checks each setting, as it checks limits.

### Logs on disk

`log` rotates the container's own log, Docker's json-file, at `bytes`, keeping
`files` files, so a chatty container never fills the node's disk. Without it the
container gets the daemon's default log, which may not rotate. Inspect checks it.

### Disks

A disk is an allocation's writable storage with a hard size: a sparse ext4
image, loop-mounted on the host. A Docker container binds its data directory; a
native sandbox mounts a volume of the same filesystem from its loop device. Writes past its
size fail with ENOSPC inside the container and never fill the host's disk;
deleted data goes back to the host, since the mount discards freed blocks. Its
owner is the launch's numeric `user`, `uid:gid`, which owns the disk's data
directory when the disk is made.

The disk belongs to the allocation, not to one generation. A later generation
that names it again gets the same data, and may grow it while it runs but never
shrink it. A launch that no longer names a disk deletes it, and `delete_disks`
deletes the rest once the allocation's last generation is cleaned up. Cleanup
alone only unmounts a disk.

Docker binds the data directory inside the mounted filesystem, which does not
exist unless the disk is mounted, so a container never writes to the host's disk
in its place. The shim mounts each disk before it creates or starts a
container, since nothing is mounted after a reboot; before mounting, the helper
checks the filesystem with `e2fsck -p`.

The shim is not root, and Docker's volume driver can't loop-mount, so a root
helper, `trusted-shim-disk`, run through `sudo -n`, owns the images and mounts.
It takes one of four operations (attach, detach, delete, adopt) on disk ids the
shim derived, and keeps each image complete under its final name or not there at
all.

The Docker and native drivers derive an allocation's disk ids from different
slots, so an allocation that moves from Docker to a policy-bound launch would
find no disk of its own. `adopt_disks` moves them: given the native launch's
execution, its disk names and its `user`, the Docker driver hands over each disk
its record holds, and the helper renames the image to the native id. Only an
allocation whose Docker generation is deleted, has no container, and is older
than the native one hands its disks over, and only to the same `uid:gid`: the
image keeps its owner. The helper refuses while the disk is mounted or both ids
hold an image, and the same adoption again finds it done.

### Runs to completion

A batch job is a run to completion: it has no port or services, and it ends when
its process does. Its container is never started again, not by `resume` or
`restart` and not by a replayed launch, so each retry is a new execution that
Fleet schedules. The container is kept until `delete`, so Fleet can still read
how it ended (its exit code, whether the OOM killer ended it, and when) and
collect its logs. Any runtime reports that exit status once its process has
ended.

### Logs

Fleet follows a runtime's output through the daemon's `logs` operation, so it
needs no access to Docker and works the same for a TEE runtime inside its
confidential VM. Each read returns up to 1 MiB from a point in time, stdout and
stderr together in Docker's order with each line's timestamp, plus where the next
read starts. Reads in a row see every line once: a read cut at the limit stops
before the time of its last whole line, and the next one starts at that time.
The container's output stays readable until `delete`, after it exits too.

### Resume after a crash

A crashed container keeps its writable layer. Fleet can therefore ask shim to
`resume` a Running allocation whose container exited, and shim starts the same
container again with its state intact. Shim never recreates a missing container
and never resumes a stopped or deleted allocation, so a stop or delete stays
final.

### Outbound service connections

Workloads publish no host ports. Shim connects each service *out* to an
independent data relay, which works through NAT and keeps nodes unreachable from
outside:

1. Shim gets a signed registration grant from the central gateway for one exact
   execution and service. The gateway checks the live allocation and its policy.
2. Shim verifies the grant and dials the fixed relay over TLS.
3. Grants are short leases that shim keeps renewing, so a service Fleet
   withdraws stops being reachable soon after, even if the node can't be
   contacted.

Stop and delete close every stream before the container is removed or its port
reused, and a reconnect never replays a request. On top of this:

- **Administration** (logs, exec, restart) is a reserved `control` service that
  needs an administrator grant. The Docker daemon is never exposed.
- **Restricted ingress** exposes only declared paths and methods. Shim can
  inject the application's credential on the node, so clients never see it.
- **Single-use ingress** records an invocation in a private ledger *before*
  forwarding it, so a replay is refused.

## TEE startup and resume

### Trust model

Shim and its local Docker run *inside* an already measured confidential VM. Shim
does not create that VM or turn host Docker into an enclave. The VM's measured
init-data confines shim, its endpoint key and its local runtime, so they are part
of what gets attested.

### Admission

Before creating a TEE runtime, shim runs one admission:

1. It builds a **binding** for this launch: the measured profile, init-data,
   endpoint key, execution identity, request digest, a fresh nonce and an expiry.
2. It asks the local attestation agent for evidence over that binding, which
   ties the evidence to this exact launch.
3. The remote proof network runs an approved Ziren guest that verifies the
   evidence. For Intel TDX it uses Automata's pinned DCAP verifier.
4. Shim verifies the receipt against the approved program and the commitment it
   expects, and launches only while the binding is fresh (at most five minutes).

A Trustee appraisal token is not a proof and never authorizes a launch. The
guest commits to its whole input, and shim computes the commitment it expects
itself, so a prover cannot swap in a weaker profile, an old clock or another
launch. An admission job is recorded before it is submitted, and a submission
with an unknown outcome is only polled afterwards, never resent.

### Resume

A crashed TEE runtime gets a new, fresh admission for each restart, for exactly
the request its launch was admitted with. A restarted confidential runtime must
be verified again, not assumed to be the same. One admission starts the
container once, and a failed or expired admission leaves it stopped.

The `tee-simulation` driver runs the same path with sample evidence for tests. It
never satisfies a hardware allocation.

## Policy admission

### Architecture

- **trusted-rail** evaluates policy with a pinned Regorus engine. The same
  engine runs natively and inside its Ziren guest, so both reach the same
  decision.
- **The central policy gateway**, in Fleet, holds the authoritative ledger:
  approved policies, context, budgets and grants. It never runs on an untrusted
  execution node.
- **Nodes** only reserve and consume grants, with scoped, short-lived
  credentials.
- **The remote proof network** proves evaluations, and every receipt is checked
  with Ziren's upstream verifier. Shim never starts a local prover.

### Two modes

Proving takes time, so startup and actions are admitted differently:

- **Strict admission, for startup.** Nothing starts until a proof of an Allow
  decision has been verified.
- **Preflight, for actions.** Proving every serial tool call would add the proof
  network's latency to each step. So the gateway decides at once, and the proof
  (receipt) is generated in the background from the inputs recorded at the
  time. Verifying a receipt never issues authorization.

Preflight is a central administration API, never a mode an agent can choose.

### Grants

A grant is a single-use authorization for one exact request and execution. It
is consumed at the ledger before the action is dispatched, and it is not refunded
if the action fails. Policy changes, revocation and Fleet's scheduler state all
invalidate it early. If the reply to a consume is lost, the grant stays spent
and nothing is dispatched again: a reconciliation is preferred to a duplicate
side effect.

## Native OpenShell

Plain Docker cannot constrain what an agent does in its shell. OpenShell can,
so shim uses it through its upstream interfaces, unmodified. Its access layer
applies to every driver: with no user rules it adds nothing; with rules, shim
requires native enforcement before it creates the runtime.

A native launch is authorized centrally and executed locally:

1. Fleet reserves the allocation on the node before any credentials exist.
2. Fleet and the stock OpenShell gateway prepare the sandbox, and a
   `runtime.create` evaluation bound to the complete launch input is proven.
3. Fleet delivers the result over the private socket. Shim checks it, consumes
   the grant at the central ledger, then creates the sandbox exactly once.

Credentials never reach arguments, status or node state. Shim records sandbox
ownership locally without them, so stop, delete and inspect still work during a
gateway outage, and a create that got no answer is never resent.

Native services also publish no host ports. Shim reaches the workload over SSH
through the stock supervisor, pinned to the host key from the proof-bound launch,
and services then go out through the same relay connector as Docker ones.
