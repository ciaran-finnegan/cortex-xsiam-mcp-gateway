# Deployment Examples

These are container examples for Docker Compose, Kubernetes and AWS ECS on
Fargate. **They are untested examples to adapt.** Nobody has built the image
from them, started them, or applied them to a cluster. The first line of every
example file says so. They show the settings the gateway needs today, and they
were checked against the code and the other pages. They were not run.

For the identity side of a deployment, see
[Reference Architectures](REFERENCE_ARCHITECTURES.md) and
[Enterprise Deployment](ENTERPRISE_DEPLOYMENT.md). For the settings, see
[Configuration](CONFIGURATION.md). Before production use, go through the
[Security Review Checklist](SECURITY_REVIEW_CHECKLIST.md).

| Example | Files |
| --- | --- |
| Docker Compose, single host | [`docker-compose.yml`](examples/deploy/docker-compose.yml) |
| Kubernetes | [`gateway.yaml`](examples/deploy/kubernetes/gateway.yaml), [`networkpolicy.yaml`](examples/deploy/kubernetes/networkpolicy.yaml), [`external-secret.yaml`](examples/deploy/kubernetes/external-secret.yaml) |
| AWS ECS on Fargate behind an internal load balancer | [`task-definition.json`](examples/deploy/ecs/task-definition.json), [`service.json`](examples/deploy/ecs/service.json) |

The project publishes no container image. Build one from the
[`Dockerfile`](../Dockerfile) and push it to your own registry. The examples use
placeholders for the registry, tenant, account and identity values
(`api-your-tenant.example.test`, `123456789012`, and so on).

## What every example has to get right

### Exactly one replica

Run one gateway process. Several parts of its state live in the process, and a
second replica gets its own copy:

- The existing pages say so in several places.
  [Enterprise Deployment](ENTERPRISE_DEPLOYMENT.md#deployment-requirements) asks
  for a load-balancing design that accounts for process-local query concurrency
  and replay state. [Configuration](CONFIGURATION.md#xql-cost-guard) says the
  result cache, approval totals, quota readings, reservations and slot timings
  live in the gateway process, so N replicas allow up to N times the approval
  cap and can each admit queries against the same reserve.
  [Security Model](SECURITY_MODEL.md#known-gaps) repeats it.
  [Engagement Modes](ENGAGEMENT_MODES.md#case-store) says to use one replica for
  the case store. The [README](../README.md#http-deployment) lists query
  concurrency, the gateway nonce cache and the case store as per process.
- The signed-gateway replay cache (`MCP_GATEWAY_NONCE_CACHE_SIZE`) is in memory
  in `src/usecase/identity.py`. With two replicas a replayed assertion is
  accepted by the replica that has not seen it.
- Engagement session state (mode, scope, facts) is stored through FastMCP's
  session state. The code configures no persistent store, so treat it as in
  process. I did not check FastMCP itself.
- The roadmap item "distributed query rate limiting and gateway replay/cursor
  state for horizontally scaled deployments" is still open
  ([Roadmap](ROADMAP.md)).

So every example sets one replica, and an update that stops the old copy before
it starts the new one: `strategy: Recreate` on Kubernetes,
`minimumHealthyPercent: 0` and `maximumPercent: 100` on ECS, no `--scale` on
Compose. An update therefore has a short gap. MCP sessions end with the process,
and clients must reconnect.

[Learning](LEARNING.md) is the one part built for several gateway processes:
each writes its own journal file. That does not make the gateway itself safe to
replicate.

### Transport and identity

- `MCP_TRANSPORT=streamable-http`. The default is `stdio`, which does not
  listen on a port.
- An identity mode other than `none`. In `src/main.py`,
  `validate_transport_security` raises at start when the transport is not stdio,
  `MCP_IDENTITY_AUTH_MODE` is `none`, and `MCP_ALLOW_UNAUTHENTICATED_HTTP` is not
  `true`. The examples use `entra`. Leave `MCP_ALLOW_UNAUTHENTICATED_HTTP` unset.
- Leave `LOG_SEARCH_DEFAULT_GROUPS` unset. Default groups are not authorization.
- The gateway listens on plain HTTP at `MCP_HOST:MCP_PORT` (default
  `0.0.0.0:8080`), path `MCP_PATH` (default `/api/v1/stream/mcp`). It has no TLS
  of its own. End TLS at a proxy, ingress or load balancer.
- The default tool and dataset policies name the groups `Admin`, `Security`,
  `SOC`, `Tier1` and `learner`. Entra tokens carry group object IDs unless you
  use app roles, so set `TOOL_ACCESS_POLICY` and `LOG_SEARCH_DATASET_POLICY` to
  your own values. The examples leave the defaults in place and say so.

### Start-up checks that stop the process

The process exits with status 1 (`main()` in `src/main.py`) when:

- HTTP transport has identity mode `none` and no override (above).
- `MCP_IDENTITY_AUTH_MODE=api_key` and `MCP_API_KEYS` is malformed. An empty
  registry starts, logs a warning, and rejects every caller.
- `DATASET_CATALOGUE_OVERLAY_PATH` is set and the file is unreadable or invalid.
- `ENGAGEMENT_STORE_DIR` is relative, inside the repository (`/app` in the
  image), or has a `.git` in any parent, or `ENGAGEMENT_MODE_POLICY` is invalid.
- `SCRIPT_RUN_ENABLED=true` with an invalid allow-list, state directory or
  results directory, or `FILE_RETRIEVAL_ENABLED=true` with an invalid or missing
  `FILE_RETRIEVAL_RESULTS_DIR`.
- `CORTEX_MCP_PAPI_AUTH_HEADER` or `CORTEX_MCP_PAPI_AUTH_ID` is empty. The
  server lifespan in `src/service/cortex_mcp/server.py` raises "Missing
  authentication headers". I read this in the code and did not run it.

It starts but logs a warning when `COST_GUARD_DAILY_QUOTA_UNITS` is `0`, and
when `TENANT_PACK_DIR` is unset or learning is off (cost estimates are then seed
values). The examples leave `TENANT_PACK_DIR` unset, so expect the second
warning. Read the first lines of the container log after every start.

### Secrets: injected at start, never in the file

The gateway reads the XSIAM key from the environment. These variables are
secrets: `CORTEX_MCP_PAPI_AUTH_HEADER`, `CORTEX_MCP_PAPI_AUTH_ID`,
`DATASET_QUERY_CURSOR_SECRET`, `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_API_KEY`,
`MCP_GATEWAY_SHARED_SECRET`, `MCP_API_KEYS` (hashes only) and the variables named
by `api_key_env` and `api_key_id_env` in `XSIAM_CREDENTIAL_PROFILES`
([Secrets And API Keys](SECRETS.md)).

| Platform | How the example injects them |
| --- | --- |
| Compose | The variables have no value in the file. Compose copies them from the environment of `docker compose up`, which a secret manager fills (`op run --env-file=.env.op -- docker compose up -d`). |
| Kubernetes | The Deployment reads keys from a Secret by name. `external-secret.yaml` names the entries in your secret store; the External Secrets Operator writes the Secret. |
| ECS | The task definition `secrets` list holds Secrets Manager ARNs in `valueFrom`. ECS fetches them at task start with the task execution role. |

What the examples do not stop: on Compose, anyone with access to the Docker
socket can read the container's environment with `docker inspect`. On
Kubernetes, anyone who can read Secrets in the namespace can read them. Restrict
both.

`DATASET_QUERY_CURSOR_SECRET` must stay the same across restarts if open
cursors should survive. Cursors live 15 minutes by default
(`DATASET_QUERY_CURSOR_TTL_SECONDS`).

### A writable volume, and what a volume holds

The root filesystem is read-only in the examples. Settings that name a
directory need a writable volume. Each directory must be absolute, outside
`/app`, and have no `.git` in a parent. The results and ledger directories must
also be closed to group and others: the gateway creates them with mode `0700`
and refuses an existing one that is open (`_ensure_private_dir` in
`src/usecase/script_run.py`). The examples therefore mount the volume at
`/var/lib/cortex-mcp` and point each setting at a subdirectory that the gateway
creates itself.

| Setting | Holds | If the volume is ephemeral | Used in the examples |
| --- | --- | --- | --- |
| `ENGAGEMENT_STORE_DIR` | Principal-scoped case files: scope, facts, query log and case spend. | Cases do not survive a restart, and the session budget no longer follows a case across sessions ([Engagement Modes](ENGAGEMENT_MODES.md#case-store)). Session state is lost anyway. | Yes, `/var/lib/cortex-mcp/engagements`. |
| `TENANT_PACK_DIR` | The learning journal. The learner process writes the learned facts and the replay cache here. | Learned facts are lost and cost estimates go back to seed values. The gateway alone only appends a journal. | No. Learning needs the learner process, which the examples do not include (see below). |
| `SCRIPT_RUN_STATE_DIR` | `script_runs.json`, the run ledger. | A restart loses run records and resets the daily caps, so a restart bypasses the caps ([Configuration](CONFIGURATION.md#run-ledger)). | No: script runs are off. |
| `SCRIPT_RUN_RESULTS_DIR` | Files retrieved by script runs. | The files are lost. | No. |
| `FILE_RETRIEVAL_RESULTS_DIR` | Zips from `retrieve_endpoint_files`. Required when that feature is on. | The files are lost. Action records and daily counts are memory only in any case. | No: retrieval is off. |

`DATASET_CATALOGUE_OVERLAY_PATH` is a file you provide, not a state directory.
Mount it read-only from a ConfigMap or similar.

To turn script runs or file retrieval on, add the settings from
[Configuration](CONFIGURATION.md#endpoint-script-execution) and
[Configuration](CONFIGURATION.md#endpoint-file-retrieval), with each directory
under the mounted volume, for example
`SCRIPT_RUN_STATE_DIR=/var/lib/cortex-mcp/script-state`.

State kept only in the process, whatever the volume: the cost guard cache,
approval totals and quota readings, pending approvals, the gateway nonce cache,
FastMCP session state, and file retrieval action records.

The learner is a second entry point, `python -m learner tick`, run every few
minutes from a timer, and it must share the tenant pack directory with the
gateway ([Learning](LEARNING.md#running-the-learner)). The examples leave it
out, because it needs a volume two workloads can write, and a ReadWriteOnce
volume or an EFS access point is set up differently for that. If you add it,
run it from the same image with the same user.

### Health checking

There is a health endpoint. `src/service/cortex_mcp/server.py` registers
`GET /ping/`, which returns `{"status": "ok"}`, and
`src/service/cortex_mcp/identity_middleware.py` lets `/ping` and `/ping/` through
without identity. A test covers it
(`test_identity_middleware_allows_health_check_without_identity`). Use the path
with the trailing slash. I listed the app's routes: they are the MCP path and
`/ping/`, nothing else.

It proves that the process answers HTTP. It does not check XSIAM, the API key,
the Entra setup or the volume. There is no deeper check in the code, and the
examples do not invent one. A real end-to-end check is an authenticated MCP call
from a client, for example `get_xql_query_quota`.

The image has no `HEALTHCHECK`, and it installs nothing but pip and Poetry on
the Python base image, so do not rely on `curl` inside it. The Compose and ECS
examples use Python:

```text
python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/ping/', timeout=3)"
```

`urlopen` raises on a non-2xx status, so the command exits non-zero on failure.
Kubernetes and the load balancer call `/ping/` over HTTP.

### Non-root user and a read-only root filesystem

- The `Dockerfile` creates the system user `mcpuser` and runs as it (`USER
  mcpuser`). That is a name. Kubernetes cannot check a name against
  `runAsNonRoot`, so the manifest sets numeric ids. Get the real ones with
  `docker run --rm --entrypoint id IMAGE -u mcpuser` (and `-g`). The manifests
  use 999 as a guess for a system user. That value is not verified.
- Read-only root filesystem: verified from the files, untested in a running
  container. The `Dockerfile` sets `PYTHONDONTWRITEBYTECODE=1`, so Python does
  not write bytecode. A scan of `src/` finds writes only under directories named
  by settings (the engagement, learning, script run and file retrieval code),
  and `src/cli.py`, which `main.py` does not use, writes update files. Logs go to
  stderr. What I could not check is what the dependencies write at run time.
  The examples add a small `/tmp` as a writable scratch area. Start with the
  read-only setting on in a test environment and read the log. If something
  fails to write, find out what before turning it off.
- All examples drop every Linux capability and block privilege escalation.

### Egress limited to the XSIAM API host

The gateway needs these outbound connections:

| To | Why |
| --- | --- |
| The host in `CORTEX_MCP_PAPI_URL`, port 443 | XSIAM API calls, and downloads of retrieved files (the key is sent only to this host). |
| The host in `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_URL`, port 443 | Audit export, when enabled. Usually the same tenant API host. |
| The host in `ENTRA_JWKS_URI`, by default `login.microsoftonline.com`, port 443 | Signing keys, in `entra` and `entra_or_gateway` mode. Not needed in `gateway` or `api_key` mode, or when `ENTRA_JWT_PUBLIC_KEY` is set. |
| DNS, your registry, secret store and log service | Platform needs outside the gateway. |

The platform filters differ, and none of them is a name filter by default:

- Compose: Docker has no name-based egress filter. Use a firewall on the host,
  or an egress proxy. The Compose file does not configure one. Whether the
  gateway honours proxy variables is unverified.
- Kubernetes: `networkpolicy.yaml` allows ingress only from the ingress or AI
  gateway namespace, and egress only to DNS and an address range for the XSIAM
  host. NetworkPolicy matches addresses. If the tenant's addresses change, use
  your network plugin's name-based rules or a proxy.
- ECS: a security group matches addresses and other groups, not names. Put the
  task in private subnets with no public IP, allow outbound 443 only, and use a
  network firewall or proxy that filters by name for the XSIAM and Entra hosts.
  VPC endpoints cover ECR, Secrets Manager, CloudWatch Logs and EFS.

### Audit log destination

Audit events are JSON lines on the `cortex_xsiam_mcp.audit` logger. The
gateway's log handler writes to stderr, so they appear in the container log
beside the ordinary log lines. They are emitted at `INFO`, so keep `LOG_LEVEL` at
`INFO` or lower. Route the container log to a durable store: the Docker log
driver on Compose (the example rotates at 50 MB times 10 files, which is not
retention), the cluster's log collector on Kubernetes, and `awslogs` on ECS.

The second destination is Cortex XSIAM itself:
`AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED=true` with the collector URL and key. An
export failure is logged and does not block a call unless
`AUDIT_LOG_FAIL_CLOSED=true` ([Audit Logging](AUDIT_LOGGING.md#fail-closed-mode)).
The examples turn the collector on. Create the collector in XSIAM first, or turn
the setting off.

## Docker Compose, single host

[`docker-compose.yml`](examples/deploy/docker-compose.yml) runs two services. A
one-shot `volume-init` gives a new named volume to the gateway user with mode
`0700`, because a new named volume is owned by root. It sets the mode before it
changes the owner, since it keeps only the `CHOWN` capability and could not
change the mode afterwards, and it leaves a volume the gateway user already owns
alone. That command sequence was run with those capabilities on throwaway
volumes; the Compose file as a whole was not. The `gateway` service runs
as that user, with a read-only root, a `/tmp` tmpfs, no capabilities and the
`/ping/` health check.

Before the first start, build the image and read the user ids:

```bash
docker build -t cortex-xsiam-mcp-gateway:local .
export GATEWAY_UID="$(docker run --rm --entrypoint id cortex-xsiam-mcp-gateway:local -u mcpuser)"
export GATEWAY_GID="$(docker run --rm --entrypoint id cortex-xsiam-mcp-gateway:local -g mcpuser)"
```

Start it with the secrets in the environment of the command, never in a file:

```bash
op run --env-file=.env.op -- docker compose -f docs/examples/deploy/docker-compose.yml up -d
```

The port is published on `127.0.0.1` only. Put a TLS proxy on the host in front
of it, and keep the gateway port closed to the network.

## Kubernetes

[`gateway.yaml`](examples/deploy/kubernetes/gateway.yaml) holds the namespace
(Pod Security `restricted`), a service account without a token, the settings
ConfigMap, a 1 GiB ReadWriteOnce claim, the Deployment and a ClusterIP Service.
The Deployment has one replica, `Recreate`, three probes on `/ping/`, a
read-only root, `/tmp` in memory and the state volume at `/var/lib/cortex-mcp`.

[`networkpolicy.yaml`](examples/deploy/kubernetes/networkpolicy.yaml) allows
ingress to port 8080 from one namespace, and egress to DNS and one address
range. [`external-secret.yaml`](examples/deploy/kubernetes/external-secret.yaml)
names four entries in the secret store and produces the Secret the Deployment
reads. It needs the External Secrets Operator. Any tool that produces a Secret
from your store works in its place.

```bash
kubectl apply -f docs/examples/deploy/kubernetes/gateway.yaml
kubectl apply -f docs/examples/deploy/kubernetes/external-secret.yaml
kubectl apply -f docs/examples/deploy/kubernetes/networkpolicy.yaml
```

Apply `gateway.yaml` first: it creates the namespace. The pod waits for the
Secret that `external-secret.yaml` produces.

`fsGroup` changes the volume root to be group-writable. That does not matter
here, because the gateway creates its own subdirectories with mode `0700`.
Do not point `SCRIPT_RUN_STATE_DIR`, `SCRIPT_RUN_RESULTS_DIR` or
`FILE_RETRIEVAL_RESULTS_DIR` at the mount point itself: the gateway refuses a
directory open to group or others.

## AWS ECS on Fargate behind an internal load balancer

[`task-definition.json`](examples/deploy/ecs/task-definition.json) is a Fargate
task with one container. Non-secret settings are in `environment`. Secrets are in
`secrets`, each a Secrets Manager ARN in `valueFrom`; the first two use the
`:json-key::` form to read one key of a JSON secret. The container runs as
`mcpuser`, with a read-only root, no capabilities, an EFS volume for state at
`/var/lib/cortex-mcp`, an ephemeral volume at `/tmp`, the `/ping/` health check
and `awslogs`.

[`service.json`](examples/deploy/ecs/service.json) is a skeleton for
`aws ecs create-service --cli-input-json`: one task, `minimumHealthyPercent` 0
and `maximumPercent` 100 so the old task stops before the new one starts, private
subnets, no public IP, and a target group on the container port.

JSON has no comments, so the examples carry a `tags` entry `status:
untested-example-adapt-before-use` at the top. It also marks the resources you
create from them.

Points to set up around them:

- ECS reads `secrets` with the task execution role, which needs
  `secretsmanager:GetSecretValue` on those secrets. The task role is for what the
  gateway itself calls; it needs nothing for this example.
- The EFS access point must create its root directory as the gateway user's
  numeric ids with permissions `0700`. The task definition has `mcpuser` by name,
  and an access point needs numbers, so read them from the image as above. EFS
  volumes need Fargate platform version 1.4.0 or later.
- The load balancer is an internal Application Load Balancer with an HTTPS
  listener and a certificate, a target group of type `ip` on port 8080 over HTTP,
  and a health check on path `/ping/`. Set the idle timeout above the longest
  tool call. A query can run up to `XQL_TIMEOUT_APPROVED_CEILING_SECONDS` (300 s)
  and an approval prompt can wait `COST_GUARD_ELICITATION_TIMEOUT_SECONDS`
  (120 s). That is my reading of the settings, not a tested figure.
- One task means no stickiness setting is needed.
- Security group: inbound 8080 from the load balancer's group only; outbound as
  described under egress above.
- Fargate needs `cpu` and `memory`. The 512 and 1024 values are a starting point,
  not a measurement.

## Not covered

- TLS termination, certificates and the AI gateway or ingress in front of the
  gateway.
- The learner process and a shared volume for it.
- Several replicas. Not supported until the roadmap item above is done.
- stdio use. That runs on a workstation: [Secrets And API Keys](SECRETS.md).
- Image building, signing and scanning. There is no published image.

## What was verified, and what was not

Verified by reading the code, tests and pages:

- The `/ping/` route, its response, and that identity is not required for it.
- The start-up rule for HTTP with identity mode `none`, and the other start-up
  checks listed above.
- The names and defaults of every setting used in the example files. A script
  checked each name against `src/config/config.py`.
- The directory rules for each state directory, and that the gateway creates
  them with mode `0700`.
- That `Dockerfile` has `USER mcpuser` and no `HEALTHCHECK` and no `EXPOSE`.
- That the example YAML and JSON files parse.

Not verified:

- That the image builds, starts and passes the health check with these settings.
- That the gateway runs with a read-only root filesystem.
- The numeric user id of `mcpuser` in the image (999 is a guess).
- That Compose, the manifests and the task definition are accepted by the
  platforms, including the External Secrets Operator `apiVersion`.
- That the network policy and the security group rules leave the gateway able to
  reach everything it needs.
- Whether the gateway honours proxy environment variables.
- Memory, CPU and storage sizes.
