# OPS_DEPLOYMENT.md — Progressive Delivery Runbook

> **Single authoritative source for blue/green and canary deployments of
> the S3 Encryption Gateway on Kubernetes.**
>
> Baseline: **0.13.0**. The topology examples originated in V0.6-OPS-1.
> See `docs/plans/V0.6-OPS-1-plan.md` for design rationale and references.

> **0.12.0 upgrade warning:** The generic rolling, blue/green, and canary
> recipes below must not be used to mix pre-0.12.0 and 0.12.0 MPU writers.
> Follow [`docs/MIGRATION.md`](MIGRATION.md) first: drain or abort encrypted
> MPUs, scale to one old replica, perform the state-v2 writer upgrade, and
> verify readiness before resuming normal traffic. These recipes are suitable
> for the post-upgrade traffic shift or for changes that do not alter the
> encrypted-MPU writer protocol.

> **MPU seal and rollback warning (GH-438):** Before any GH-438-capable
> writer can create a v3-sealed MPU manifest, all replicas that may read it must
> support v3. A mixed-version canary serving writes is therefore unsafe if an
> older replica can subsequently read those objects. Retain the old passwords,
> key-files, KEKs and companion manifests. Do not route traffic back to an older
> reader after v3 writes without a verified recovery plan. Use the coordinated
> procedure in [migration](MIGRATION.md#013-upgrade-notice); the traffic-switch
> scripts do not check format compatibility or make rollback safe.

> **GH-454 multipart state warning:** Drain encrypted multipart traffic before
> upgrading across the GH-454 boundary, upgrade all replicas, then resume.
> Before rollback to older gateways, drain uploads with new part records. Mixed-version traffic cannot
> safely translate new client ETags. See [migration](MIGRATION.md#013-upgrade-notice).

---

## Table of Contents

1. [Overview — when to use which strategy](#1-overview)
2. [Stateful Invariants — read this before any cutover](#2-stateful-invariants)
3. [Blue/Green Recipe](#3-bluegreen-recipe)
4. [Canary Recipe (Traefik)](#4-canary-recipe-traefik)
5. [Interaction with Key Rotation](#5-interaction-with-key-rotation)
6. [Interaction with Encrypted Multipart Uploads (Valkey)](#6-interaction-with-encrypted-multipart-uploads)
7. [Interaction with the FIPS Build](#7-interaction-with-the-fips-build)
8. [Observability — per-track dashboards](#8-observability--per-track-dashboards)
9. [Troubleshooting — top 5 footguns](#9-troubleshooting)
10. [Gateway API appendix (portable, controller-agnostic)](#10-gateway-api-appendix)
11. [Optional: Argo Rollouts / Flagger overlay](#11-optional-argo-rollouts--flagger)
12. [Migration note for ingress-nginx operators](#12-migration-note-for-ingress-nginx-operators)
14. [Choosing a values overlay](#14-choosing-a-values-overlay-v06-ops-2)
15. [References](#15-references)

---

## 1. Overview

### When to use which strategy

| Strategy | Use when | Traffic shift | Rollback time |
|---|---|---|---|
| **Rolling update** (chart default) | Backward-compatible code change with no schema or API break | Gradual, pod-by-pod | ~30 s |
| **Blue/Green** | Need instant, atomic flip; want to pre-warm the new version; data-plane break is tolerable during a short propagation window | Atomic (Service selector patch) | ~1 s API + 5–30 s kube-proxy |
| **Canary** | Risk-averse rollout; new version is production-untested; want to validate SLIs against real traffic before committing | Progressive (5 → 25 → 50 → 100) | ~1 s (Traefik weight patch) |
| **Neither** | Dev / staging / single-replica deployment | — | — |

**Key reference**: Ibryam & Huss, *Kubernetes Patterns, 2nd Ed.* Ch. 3 "Declarative
Deployment" — the authoritative taxonomy of Kubernetes release strategies.

---

## 2. Stateful Invariants

> **Read this section before any cutover or canary promotion. Violating
> these invariants causes data loss or availability incidents.**

The S3 Encryption Gateway is not a stateless proxy. It carries two pieces
of state that survive across pod restarts and traffic flips:

### 2.1 Active Key Version Parity

Both tracks need compatible key providers, active wrapping keys, retained decrypt
keys, original passwords, and access to the shared Valkey state envelope. Keep
the same active wrapping key during the traffic shift; rotate separately after
the fleet is coordinated (§5). A matching version number alone does not prove
that keys, provider permissions or historical formats are readable.

**Verification:** Compare the two releases' reviewed non-secret configuration and
secret references, provider identities, key IDs/versions, password and Valkey
settings without printing secret values. Verify provider access on each replica,
read representative old objects and manifests through each track, and test new
writes/reads only where the format compatibility warning above permits them.
There is no `verify-key-parity.sh` in this repository and no automatic parity proof.
Follow the provider-specific [rotation checklist](KMS_COMPATIBILITY.md#dual-read-window-and-key-rotation).

### 2.2 Encrypted MPU State Store (Valkey) Must Be Shared

In-flight multipart upload state is stored in Valkey under
the key `mpu:<sha256(uploadId)>` (ADR 0009). If a client starts a
`CreateMultipartUpload` on blue and the traffic flip happens before
`CompleteMultipartUpload`, the subsequent `UploadPart` or `CompleteMPU`
request will land on green — and green **must** see the same Valkey state
or the upload aborts with `NoSuchUpload`.

**Rule: both colours/tracks MUST share a single Valkey cluster. The per-release
Valkey subchart (`valkey.enabled: true`) is WRONG for blue/green and canary
topologies. Set `valkey.enabled: false` on all releases and supply a shared
external Valkey address or its Sentinels.**

The chart enforces this at render time: setting `track: blue` with
`valkey.enabled: true` produces a `helm template` failure:

```
Error: ... valkey.enabled must be false and config.multipartState.valkey.addr or
.sentinel must point to a shared external Valkey cluster.
```

See §6 for the shared Valkey setup steps and `docs/examples/bluegreen/external-valkey.yaml`
for a minimal standalone Valkey manifest.

### 2.3 Readiness + Connection Draining

The Service selector flip (§3.8) is atomic from the Kubernetes API server's
point of view but kube-proxy propagates the iptables/IPVS changes
asynchronously. Propagation tail is typically 5–30 s per node (Burns et al.,
*Kubernetes Best Practices, 2nd Ed.* Ch. 4).

In-flight S3 requests on the old colour — long `CopyObject`, 5 GiB
`UploadPart`, 100 MiB range GET — need to drain gracefully.

**Rule: set `terminationGracePeriodSeconds` ≥ 99th-p request duration + a
`preStop` sleep ≥ kube-proxy propagation tail (10 s minimum).**

The example values files bake in:

```yaml
terminationGracePeriodSeconds: 60
lifecycle:
  preStop:
    exec:
      command: ["sh", "-c", "sleep 10"]
```

Tune these values for your workload. For workloads with large objects or
slow `CopyObject` operations, increase to 120–300 s.

### 2.4 Precondition Checklist (run before every cutover)

- [ ] If `cors.mode: gateway` is enabled: confirm Valkey AOF and/or RDB on retained storage, take an independent recent backup, and exercise restore before cutover; verify the same policy through each replica after rollout. Do not infer policy durability from a healthy connection.
- [ ] Before the first gateway-mode enablement (not just later cutovers), confirm persistent Valkey on retained storage, an independent backup, and a successfully exercised restore.
- [ ] Both releases' Deployments are `Available`.
- [ ] Key, password, provider, state and reader compatibility are checked on both tracks as in §2.1; rollback is safe for every format already written.
- [ ] Both releases point at the **same** external Valkey address.
- [ ] New release has been smoke-tested via `kubectl port-forward`.
- [ ] Analysis window on the new release (read replicas, staged traffic, or
      load test) shows no elevated error rate or latency.
- [ ] PodDisruptionBudgets are in place on both colours.
- [ ] `terminationGracePeriodSeconds` and `preStop` sleep are configured.

---

## 3. Blue/Green Recipe

### Architecture

```
                    ┌────────────────────────────┐
                    │  gateway Service           │
                    │  (operator-owned,          │
                    │   selector: track=blue)    │
                    └─────────────┬──────────────┘
                                  │
           ┌──────────────────────┴──────────────────────┐
           │                                             │
  ┌────────▼──────────┐                      ┌──────────▼────────┐
  │ Release: gw-blue  │                      │ Release: gw-green │
  │ track=blue        │                      │ track=green       │
  │ valkey.enabled=F  │                      │ valkey.enabled=F  │
  └────────┬──────────┘                      └──────────┬────────┘
           │                                             │
           └──────────────────┬──────────────────────────┘
                              │
               ┌──────────────▼───────────────┐
               │ External Valkey              │
               │ (shared, cluster-scoped)     │
               └──────────────────────────────┘
```

### Step-by-step procedure

These examples are templates, not complete production values. Prepare reviewed
overlays for backend and gateway credentials, encryption keys, shared Valkey
authentication/TLS and network access. For upgrade or rollback across versions,
complete the migration preconditions above before exposing writes. Do not run a
new chart against an existing stable release without reviewing its rendered image,
configuration and all existing values; `helm upgrade` can otherwise change them.

**Step 1 — Deploy or verify shared external Valkey**

```bash
# Option A: isolated development only; persistence and TLS are disabled.
kubectl create namespace mpu-state --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f docs/examples/bluegreen/external-valkey.yaml

# Option B: use a reviewed shared production Valkey deployment with TLS.

# Verify connectivity for option A only; production TLS/auth differs:
kubectl -n mpu-state run valkey-test --image=valkey/valkey:7.2-alpine \
  --rm -it --restart=Never -- valkey-cli -h valkey-shared ping
# Expected: PONG
```

**Step 2 — Install the blue release**

```bash
helm install gw-blue helm/s3-encryption-gateway \
  --namespace s3-gateway \
  --values helm/s3-encryption-gateway/examples/values-blue.yaml \
  --values reviewed-operator-values.yaml
```

**Step 3 — Verify blue is Ready**

```bash
kubectl -n s3-gateway wait --for=condition=available --timeout=120s \
  deployment/gw-blue-s3-encryption-gateway
kubectl -n s3-gateway get pods -l track=blue
```

**Step 4 — Deploy the shared operator-owned Service**

```bash
# Adjust namespace in service.yaml if needed, then:
kubectl apply -f docs/examples/bluegreen/service.yaml -n s3-gateway

# Verify it selects blue pods:
kubectl -n s3-gateway get endpointslices -l kubernetes.io/service-name=gateway
```

**Step 5 — Install the green release**

The green release runs the new image version but must use the **same** active
key version and shared Valkey as blue.

```bash
helm install gw-green helm/s3-encryption-gateway \
  --namespace s3-gateway \
  --values helm/s3-encryption-gateway/examples/values-green.yaml \
  --values reviewed-operator-values.yaml \
  --set image.tag=0.13.0
```

**Step 6 — Key parity check**

Perform the manual key and reader-compatibility checks in §2.1 on both tracks;
do not infer key parity from matching version labels alone.

**Step 7 — Smoke test green directly**

```bash
kubectl -n s3-gateway port-forward deployment/gw-green-s3-encryption-gateway 9090:8080 &
# Run your S3 smoke test against localhost:9090
aws s3 ls s3://your-bucket --endpoint-url http://localhost:9090
kill %1
```

**Step 8 — Cutover**

```bash
docs/examples/bluegreen/cutover.sh green
# Or manually:
kubectl -n s3-gateway patch service gateway \
  -p '{"spec":{"selector":{"app.kubernetes.io/name":"s3-encryption-gateway","track":"green"}}}'
```

**Step 9 — Observe analysis window (≥ 15 min)**

Use the [per-track queries and scrape prerequisites](#8-observability--per-track-dashboards).
Verify that the selected traffic and metric series are present before making a decision.

**Step 10 — Rollback if needed**

Only after confirming that blue can read **all** data written by green, including
v3 MPU seals, and that the recovery plan is valid:

```bash
docs/examples/bluegreen/cutover.sh blue
```

**Step 11 — Retire the old colour after soak**

```bash
helm uninstall gw-blue --namespace s3-gateway
```

---

## 4. Canary Recipe (Traefik)

### Prerequisites

- Traefik **≥ v3.0** is the cluster ingress controller.
  - v3.0 changed the CRD API group from `traefik.containo.us` to `traefik.io`.
    The chart emits `traefik.io/v1alpha1`; pre-v3 clusters must upgrade Traefik first.
- Both `gw-stable` and `gw-canary` chart releases.
- Shared external Valkey (same requirement as blue/green — see §2.2).

### Architecture

```
          ┌──────────────────────────────────┐
          │ IngressRoute (operator-owned)    │
          │ Host(`s3.example.com`)           │
          │  → kind: TraefikService          │
          └──────────────────┬───────────────┘
                             │
          ┌──────────────────▼───────────────┐
          │ TraefikService (kind: Weighted)  │
          │  gw-stable  weight: 95           │
          │  gw-canary  weight:  5           │
          │  sticky cookie: gw-pin           │
          └───────────┬──────────────────────┘
                      │
        ┌─────────────┴────────────┐
   ┌────▼────────────┐    ┌────────▼────────┐
   │ Release: stable │    │ Release: canary │
   │ compatible      │    │ compatible      │
   └────────┬────────┘    └────────┬────────┘
            └──────────┬───────────┘
                       │
          ┌────────────▼────────────┐
          │ External Valkey        │
          │ (shared)               │
          └────────────────────────┘
```

### Step-by-step procedure

**Step 1 — Stable release: ensure it uses its own Service and no Ingress**

Before any changes, review migration and reader compatibility. Preserve the
stable release's image, secrets, policies and other values in a complete reviewed
overlay; the chart below otherwise defaults to the 0.13.0 image. Confirm
the rendered result before applying. Then update the stable release if needed:

```bash
helm upgrade gw-stable helm/s3-encryption-gateway \
  --namespace s3-gateway \
  --values helm/s3-encryption-gateway/examples/values-canary-stable.yaml \
  --values reviewed-stable-values.yaml
```

**Step 2 — Install the canary release**

```bash
helm install gw-canary helm/s3-encryption-gateway \
  --namespace s3-gateway \
  --values helm/s3-encryption-gateway/examples/values-canary-canary.yaml \
  --values reviewed-canary-values.yaml \
  --set image.tag=0.13.0
```

**Step 3 — Apply the operator-owned Traefik manifests**

Edit `docs/examples/canary/traefikservice.yaml` and `ingressroute.yaml` to
use your actual Service names, namespace, and hostname, then:

```bash
kubectl apply -f docs/examples/canary/traefikservice.yaml -n s3-gateway
kubectl apply -f docs/examples/canary/ingressroute.yaml -n s3-gateway
```

**Step 4 — Verify both releases are Ready and the split is active**

```bash
kubectl -n s3-gateway get deployment -l app.kubernetes.io/name=s3-encryption-gateway
kubectl -n s3-gateway get traefikservice,ingressroute
```

**Step 5 — Observe canary SLIs during soak window**

Use the [per-track queries and scrape prerequisites](#8-observability--per-track-dashboards).
Confirm that metrics and traffic are present before promoting.

If metrics look good, promote progressively:

**Step 6 — Progressive weight promotion**

```bash
docs/examples/canary/promote.sh 25   # 25 % canary
# Wait for soak window; re-check SLIs.

docs/examples/canary/promote.sh 50   # 50 % canary
# Wait for soak window; re-check SLIs.

docs/examples/canary/promote.sh 100  # full promotion
```

**Step 7 — Rollback if SLIs degrade**

Run these commands only if the stable track can safely read all data written by
the canary and the verified rollback plan permits it. Otherwise stop writes and
follow the [recovery plan](MIGRATION.md#013-upgrade-notice); the scripts do not
check the manifest format. The emergency script also uninstalls the canary.

```bash
# Non-emergency (graceful, snaps weight to 0):
docs/examples/canary/promote.sh --rollback

# Emergency (immediately snaps to 0, then removes the canary release):
docs/examples/canary/rollback.sh
```

**Step 8 — Role swap after full promotion**

After `promote.sh 100` and a final soak:

1. Upgrade `gw-stable` to the new image (the version that was canary):
   ```bash
   helm upgrade gw-stable helm/s3-encryption-gateway \
     --namespace s3-gateway \
     --values helm/s3-encryption-gateway/examples/values-canary-stable.yaml \
     --values reviewed-stable-values.yaml \
     --set image.tag=0.13.0
   ```
2. Update `docs/examples/canary/traefikservice.yaml` weights back to 100/0
   (stable=100, canary=0) and apply.
3. `helm uninstall gw-canary --namespace s3-gateway`
4. Advance the KMS key version if desired (see §5).

---

## 5. Interaction with Key Rotation

Keep key rotation separate from the traffic shift. After promotion, coordinate
all remaining writers and retain decrypt access for every object, manifest,
state envelope and backup, including anything needed for rollback. Do not assume
a dual-read window automatically makes old replicas able to read new keys.

Follow the [provider-specific rotation procedure](KMS_COMPATIBILITY.md#dual-read-window-and-key-rotation)
and [admin endpoints](RUNBOOK.md#rotation-endpoints): `/admin/kms/rotate/start`,
`/status`, and `/commit` form a multi-step workflow where supported. Promotion
state is process-local; target the intended replicas or coordinate a deployment,
not arbitrary calls through a load balancer.

Cross-reference: ADR 0007 "Admin API & Key Rotation".

---

## 6. Interaction with Encrypted Multipart Uploads

The gateway keeps in-flight MPU state in Valkey under `mpu:<sha256(uploadId)>`.
The encrypted completed-object companion manifest is distinct from that state.
The shared `mpu:state-key-wrapped` envelope is a recovery dependency; retain it
and the keys that unwrap it. See [state operations](RUNBOOK.md#valkey-state-at-rest-encryption).

**For blue/green and canary:**

- A single S3 SDK session can issue `CreateMultipartUpload` on the old colour
  and `UploadPart` on the new colour (after the flip/promotion). Both must
  see the same Valkey state — hence the shared external Valkey requirement.
- The optional Traefik sticky cookie only affects clients that retain and return
  it. Do not assume S3 SDKs do so, or that it reduces Valkey calls. Shared state,
  compatible keys, writer protocols and readers are required independently of
  stickiness.

**Shared Valkey setup:**

Gateway-managed CORS (`cors.mode: gateway`) makes Valkey the authoritative
policy store. Before rollout, confirm AOF and/or RDB
persistence on retained storage, take an independent recent backup, and exercise
a restore. All gateway replicas must use the same external Valkey and switch to
gateway mode together. A healthy Valkey connection is not evidence that CORS
keys survived a reset; runtime `PUT/DELETE ?cors` edits are not reloaded from
static config files. Verify rules through each replica after cutover.

If backend bucket deletion succeeds but CORS-key cleanup fails, the gateway
returns `503 ServiceUnavailable` although the backend bucket may already be
gone. Retry/remediate the stale policy cleanup before reusing that bucket name;
gateway-mediated creation refuses to proceed until stale-key cleanup succeeds.

For standalone gateway-CORS deployment, configure the same durability and
backup contract even without blue/green. The in-chart Valkey subchart is a
development convenience and is not automatically a proven persistent production
policy store.

Option A — minimal standalone StatefulSet **for isolated development only**.
It disables RDB and AOF and provides no TLS; a PVC does not make its state
durable. It is unsuitable for gateway CORS, production recovery, or a secure
production MPU store. A development plaintext connection also requires the
explicit gateway development override documented in [deployment](DEPLOYMENT.md#multipart-upload-state-store-valkey).
```bash
kubectl apply -f docs/examples/bluegreen/external-valkey.yaml
```

Option B — a production shared Valkey service: configure TLS, authentication,
persistence and recovery as required, and provide a gateway-reachable endpoint.
The gateway connects to one address, as shown here, or finds the primary through
[Valkey Sentinel](#valkey-sentinel). It does not support Valkey Cluster.
For example:
```yaml
config:
  multipartState:
    valkey:
      addr:
        value: "valkey-cluster.your-ns.svc.cluster.local:6379"
      tls:
        enabled:
          value: "true"
        caFile:
          value: "/etc/valkey-tls/ca.crt"
```

#### Valkey Sentinel

```yaml
config:
  multipartState:
    valkey:
      sentinel:
        masterName:
          value: "gateway-state"
        addrs:
          value: "sentinel-0.example.com:26379,sentinel-1.example.com:26379,sentinel-2.example.com:26379"
```

The gateway gets the primary from the Sentinels and uses only that node, for MPU
state, the size cache, gateway CORS rules and health checks. `sentinel` replaces
`addr`; the gateway refuses to start with both. Restart all replicas after a change.

- **Credentials:** `username` and `password_env` apply to the data nodes only. If
  the Sentinels need a login, set `sentinel.username` and `sentinel.password_env`.
  With Helm, set `VALKEY_SENTINEL_USERNAME` and `VALKEY_SENTINEL_PASSWORD_ENV`
  through `extraEnv`, and the variable that holds the password. A restricted
  Sentinel user needs `SENTINEL CKQUORUM` and `SENTINEL GET-MASTER-ADDR-BY-NAME`.
- **Majority:** run at least three Sentinels on separate hosts and list them all. The
  gateway queries them for every new connection and reuses a connection for at most
  5 seconds. It connects to the primary that more than half of the listed Sentinels
  report, and ignores a Sentinel whose `SENTINEL CKQUORUM` check fails. Without a
  majority the gateway treats Valkey as down, even if the primary works. Sentinels
  also count replaced Sentinels, so run `SENTINEL RESET` after you replace one.
- **TLS:** the `tls` settings apply to the Sentinels and to the data nodes. Each
  certificate must be valid for the address that the gateway connects to. For a
  data node that is the address that the Sentinels report: an IP address, unless
  the Sentinels run with `resolve-hostnames yes` and `announce-hostnames yes` and
  the data nodes announce a host name (`replica-announce-ip`).

**During a failover:**

- Multipart requests get `503 ServiceUnavailable` until a replica is promoted. That
  takes the `down-after-milliseconds` of the Sentinels (default 30 s) and usually
  about 10 seconds more. Clients that retry long enough continue the same upload.
- Readiness fails as well. With the default probe a pod leaves the Service after
  about 30 s, and then GET and single PUT requests fail too. Set
  `down-after-milliseconds` well below that, for example to 5000.
- Requests that use the size cache succeed, but can take about 10 seconds longer
  while the host of the former primary does not respond.
- If the connection is lost while a part is being recorded, retries of that part
  can get `409 OperationAborted` until `reservation_lease` (default 2 minutes) ends.
- A `CompleteMultipartUpload` that is in flight can fail although the backend
  finished it. Compare the ETag or modification time of the object. If it did not
  change and a retry keeps failing, start a new upload.
- With `cors.mode: gateway`, CORS preflight requests get `503 ServiceUnavailable`.

**A failover can lose acknowledged writes,** because Valkey replicates
asynchronously. A former primary that is still reachable, after a manual failover or
when it is cut off from the Sentinels, can also accept writes that are discarded
later. `min-replicas-to-write 1` on the data nodes limits this to
`min-replicas-max-lag` (default 10 s). Use it with at least two replicas: with one,
the promoted node has no replica and refuses writes.

Enable persistence on every data node. A primary without persistence that restarts
before the Sentinels detect it comes back empty, and its replicas then delete their
copy.

A lost write has these effects:

- An upload that was just created is unknown (`NoSuchUpload`): start it again. Keep
  `allow_untracked_plaintext_uploads` off: with it, the gateway stores the parts of
  such an upload unencrypted.
- A part is missing (`InvalidPart` on complete): send the same part again. **Never
  send different content for that part number.** The record that rejects changed
  content is lost too, and both contents would be encrypted with the same nonces.
  Abort the upload and start a new one instead.
- A gateway CORS rule returns to its earlier version: check recent rule changes
  after a failover.
- `ListObjects` can show the former size of an object until it is written again.
- The wrapped state key `mpu:state-key-wrapped` is written once, by the first
  gateway that starts on an empty Valkey. If it is lost, gateways that start later
  cannot read the state of the others, and stay unready until that state expires.
  Check that the replicas have it before you send traffic.

Cross-reference: ADR 0009 "Encrypted Multipart Uploads".

---

## 7. Interaction with the FIPS Build

Use the same reviewed FIPS policy and build profile across tracks. FIPS builds
have a restricted algorithm set; do not assume a FIPS track can read objects
written using a non-FIPS algorithm. Test the required historical formats and key
providers against the destination profile before traffic or rollback.

**Verification:**

```bash
# Check image digests / tags for both releases:
kubectl -n s3-gateway get pods -l app.kubernetes.io/name=s3-encryption-gateway \
  -o jsonpath='{range .items[*]}{.metadata.labels.track}{"\t"}{.spec.containers[0].image}{"\n"}{end}'
```

Confirm both tracks use the intended profile, and verify the actual image digests
and format compatibility; matching a suffix alone is not evidence of compliance.

Cross-reference: ADR 0005 "FIPS Profile".

---

## 8. Observability — Per-Track Dashboards

The chart adds a `track` target label through monitor relabeling, not through
the gateway metric definitions. A ServiceMonitor is rendered only when both
`serviceMonitor.enabled` and `service.enabled` are true. The blue/green examples
disable the per-release Service and PodMonitor, so they render **neither** monitor
by default. Enable a PodMonitor for each release, use a dedicated metrics port,
and configure Prometheus Operator selection and network policy, for example:

```yaml
metrics:
  port: 9090
podMonitor:
  enabled: true
  labels: {} # add labels required by your Prometheus selector
```

The dedicated listener is unauthenticated HTTP; restrict network access. Canary
releases with per-release Services can instead use ServiceMonitors. Confirm
targets are UP and that `track` is present before relying on queries. Gateway
metrics do not necessarily cover auth rejections or every streaming failure;
use ingress/client observations as additional SLIs.

### Per-track Prometheus queries

```prometheus
# Request rate by track:
sum(rate(s3_client_requests_total{track="canary"}[5m]))

# Error rate by track:
sum(rate(s3_client_requests_total{track="canary",status_code=~"5.."}[5m]))
  / sum(rate(s3_client_requests_total{track="canary"}[5m]))

# p99 latency by track:
histogram_quantile(0.99,
  sum by (le) (rate(http_request_duration_seconds_bucket{track="canary"}[5m])))

# Process-local active MPU gauge; increments/decrements may occur on different
# replicas. Do not use it as an authoritative shared-store inventory:
gateway_mpu_active_uploads{track="canary"}
```

### Grafana dashboard variable

Add a `track` variable to your Grafana dashboard:

```
Label: Track
Type: Query
Query: label_values(s3_client_requests_total, track)
```

Then use `{track=~"$track"}` in all panel queries.

---

## 9. Troubleshooting

### 9.1 Service selector didn't flip (kube-proxy cache)

**Symptom:** Traffic still goes to the old colour 30+ seconds after the patch.

**Diagnosis:**
```bash
# Check if the endpointslice shows the new colour's pods:
kubectl -n s3-gateway get endpointslices \
  -l kubernetes.io/service-name=gateway \
  -o jsonpath='{range .items[*].endpoints[*]}{.targetRef.name}{"\t"}{.conditions.ready}{"\n"}{end}'

# Check if the Service selector was patched:
kubectl -n s3-gateway get service gateway \
  -o jsonpath='{.spec.selector}'
```

**Fix:** kube-proxy propagates asynchronously. Wait up to 60 s. If it still
doesn't flip, check that both colours' pods actually have the `track` label:

```bash
kubectl -n s3-gateway get pods -l app.kubernetes.io/name=s3-encryption-gateway \
  --show-labels | grep track
```

### 9.2 Multipart upload fails after cutover (`NoSuchUpload`)

**Symptom:** `NoSuchUpload` errors from S3 clients after a traffic flip.

**Root cause:** The new colour is not pointing at the same Valkey cluster as
the old colour, or the Valkey address is wrong.

**Diagnosis:**
```bash
# Check VALKEY_ADDR, or VALKEY_SENTINEL_ADDRS with Sentinel, on both releases:
kubectl -n s3-gateway get pods -l track=green \
  -o jsonpath='{.items[0].spec.containers[0].env}' | \
  python3 -c "import sys,json; e=json.load(sys.stdin); print([x for x in e if x['name'] in ('VALKEY_ADDR', 'VALKEY_SENTINEL_ADDRS')])"
```

Both colours must show the same Valkey or Sentinel addresses. If they differ, update the
values file and run `helm upgrade`.

### 9.3 Decrypt fails on the new colour reading the old colour's objects

**Symptom:** HTTP 500 or `DecryptionError` on GET requests after cutover.

**Possible causes:** missing retained key/password, provider permissions, state
envelope, incompatible manifest format, metadata, or key mismatch. Perform the
manual checks in §2.1 and inspect errors without exposing secrets. Restore the
required read capability and verify representative objects before switching
traffic; matching active version numbers or a dual-read setting is not proof.

### 9.4 Client SDK retries storm during cutover

**Symptom:** Error rate spike lasting 5–30 s immediately after the selector
patch; clients see connection refused or reset errors.

**Root cause:** `terminationGracePeriodSeconds` is too short. Pods on the old
colour terminate before in-flight requests finish.

**Fix:** Increase `terminationGracePeriodSeconds` and add a `preStop` sleep:

```yaml
terminationGracePeriodSeconds: 120   # increase for large-object workloads
lifecycle:
  preStop:
    exec:
      command: ["sh", "-c", "sleep 30"]   # match your kube-proxy propagation tail
```

### 9.5 Traefik canary not splitting traffic

**Symptom:** 100 % of traffic goes to one backend despite the weighted TraefikService.

**Causes and fixes:**

1. **TraefikService name mismatch.** The IngressRoute `services[].name` must
   match the `TraefikService` metadata name exactly:
   ```bash
   kubectl -n s3-gateway get traefikservice,ingressroute
   ```

2. **Weights don't sum to 100.** The chart guard rejects this at render time
   if you use the chart-managed TraefikService, but the operator-owned manifest
   has no guard. Check:
   ```bash
   kubectl -n s3-gateway get traefikservice gateway-weighted \
     -o jsonpath='{.spec.weighted.services[*].weight}'
   ```

3. **Service selectors don't match any pods.** The TraefikService references
   Kubernetes Services by name; those Services must have endpoints:
   ```bash
   kubectl -n s3-gateway get endpoints gw-stable-s3-encryption-gateway gw-canary-s3-encryption-gateway
   ```

4. **Traefik version < v3.0.** This chart emits `traefik.io/v1alpha1` (v3+ API
   group). Pre-v3 Traefik used `traefik.containo.us/v1alpha1` and will ignore
   resources with the new group. Upgrade Traefik first.
   ```bash
   kubectl -n traefik get deployment traefik \
     -o jsonpath='{.spec.template.spec.containers[0].image}'
   ```

---

## 10. Gateway API Appendix

For operators standardised on the Kubernetes Gateway API (Traefik, Envoy
Gateway, Cilium, Istio, Contour — all conformant), the portable alternative
to the Traefik `TraefikService` is a single `HTTPRoute` with weighted
`backendRefs`:

```yaml
# docs/examples/gateway-api/httproute.yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: gateway
  namespace: s3-gateway
spec:
  parentRefs:
    - name: public-gateway
  hostnames: ["s3.example.com"]
  rules:
    - backendRefs:
        - name: gw-stable-s3-encryption-gateway
          port: 80
          weight: 95
        - name: gw-canary-s3-encryption-gateway
          port: 80
          weight: 5
```

Apply:
```bash
kubectl apply -f docs/examples/gateway-api/httproute.yaml -n s3-gateway
```

Promote by patching the `weight` fields directly:
```bash
kubectl patch httproute gateway -n s3-gateway --type=json \
  -p '[
    {"op":"replace","path":"/spec/rules/0/backendRefs/0/weight","value":50},
    {"op":"replace","path":"/spec/rules/0/backendRefs/1/weight","value":50}
  ]'
```

**All stateful invariants from §2 apply identically.**

> **Note:** In 0.13.0 the example is operator-owned; the chart does not template
> `HTTPRoute`. Validate weighted routing against the chosen controller.

---

## 11. Optional: Argo Rollouts / Flagger

For automated metric-driven canary promotion, Flagger or Argo Rollouts may be
integrated separately. Automatic rollback is unsafe unless format/key
compatibility has been verified first; disable it when returning to an older
reader could make already-written objects unreadable.

These tools consume the same Traefik IngressRoute/TraefikService primitives
described in §4 and drive the weight progression via their own controllers.
They are not the default because they require installing a controller
dependency that many operators do not have.

**Illustrative Flagger configuration (not verified against a live controller):**

```yaml
# canary.flagger.yaml (not a chart template — operator-owned)
apiVersion: flagger.app/v1beta1
kind: Canary
metadata:
  name: gw
  namespace: s3-gateway
spec:
  targetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: gw-canary-s3-encryption-gateway
  ingressRef:
    apiVersion: traefik.io/v1alpha1
    kind: IngressRoute
    name: gateway
  analysis:
    interval: 1m
    threshold: 5
    maxWeight: 100
    stepWeight: 10
    metrics:
      - name: request-success-rate
        thresholdRange:
          min: 99
        interval: 1m
      - name: request-duration
        thresholdRange:
          max: 500   # ms p99
        interval: 1m
```

Documentation: https://docs.flagger.app/tutorials/traefik-progressive-delivery

---

## 12. Migration Note for ingress-nginx Operators

The chart's standard `ingress.enabled` path continues to work — Traefik,
Contour, HAProxy Ingress, and Emissary all consume `networking.k8s.io/v1`
Ingress resources. You do not need to change anything for single-release
deployments.

For canary deployments, `nginx.ingress.kubernetes.io/canary-*` annotations
are **not generated** by this chart. They only work with ingress-nginx and
ingress-nginx is in maintenance-mode upstream. The recommended migration is:

1. Stay on `ingress.enabled` for normal single-release deployments (no change).
2. For canary, use either:
   - **Traefik**: migrate to `ingress.traefik.enabled` and use the
     `TraefikService` weighted recipe in §4.
   - **Gateway API** (controller-portable): use the `HTTPRoute` recipe in §10.

---

## 14. Choosing a Values Overlay (V0.6-OPS-2)

The chart ships four values overlay files. Compose them with `helm install -f` in
the order shown — later overlays take precedence over earlier ones.

| Overlay | When to use | Enables | Disables |
|---------|-------------|---------|----------|
| `values.yaml` | Always — base defaults | Single-replica, info log, TLS off | HPA, PDB, NetworkPolicy, ServiceMonitor |
| `values.prod.yaml` | Production clusters | 3-replica HA floor, HPA (3–20), PDB (minAvailable: 2), NetworkPolicy, ServiceMonitor, TLS via cert-manager, audit, rate-limit, preStop hook | — |
| `values.dev.yaml` | Local kind/minikube | Debug log, audit logging, in-cluster Valkey subchart | HPA, PDB, NetworkPolicy, ServiceMonitor |
| `values.fips.yaml` | FIPS 140-3 regulated environments | FIPS image tag (`0.13.0-fips`), runtime environment and compliance pod annotations | — |

**Composition order examples:**

```bash
# Production (most common):
helm install s3gw . \
  -f values.yaml \
  -f values.prod.yaml \
  -f my-cluster-secrets.yaml    # backend creds, encryption password

# Production + FIPS:
helm install s3gw . \
  -f values.yaml \
  -f values.prod.yaml \
  -f values.fips.yaml \
  -f my-cluster-secrets.yaml

# Local development:
helm install s3gw . \
  -f values.yaml \
  -f values.dev.yaml \
  --set config.backend.endpoint.value=http://minio.local:9000 \
  --set config.backend.accessKey.value=minioadmin \
  --set config.backend.secretKey.value=minioadmin \
  --set config.encryption.password.value=dev-only-insecure

# Blue/green production:
helm install gw-blue . \
  -f values.yaml \
  -f values.prod.yaml \
  -f examples/values-blue.yaml \
  -f my-cluster-secrets.yaml
```

**Values not set by any overlay (operator-supplied):**

- `config.backend.accessKey` / `secretKey` / `endpoint`
- `config.encryption.password` and any `config.encryption.keyManager.*` settings
- `config.auth.credentials` / gateway credential secrets and shared Valkey/TLS settings
- `ingress.*` host and TLS secret
- `certManager.issuer.*`

All four overlays are validated by `values.schema.json` on every `helm lint`
run. See §§ "Values Validation" in `helm/s3-encryption-gateway/README.md`
and the full plan at `docs/plans/V0.6-OPS-2-plan.md`.

---

## 15. References

1. Bilgin Ibryam & Roland Huss, *Kubernetes Patterns, 2nd Edition* (O'Reilly, 2023),
   Ch. 3 "Declarative Deployment" — authoritative taxonomy of release strategies.
2. Marko Luksa, *Kubernetes in Action, 2nd Edition* (Manning, 2026),
   Ch. 11 "Services", Ch. 16 "Deployment Strategies" — blue/green selector-flip.
3. Brendan Burns et al., *Kubernetes Best Practices, 2nd Edition* (O'Reilly, 2023),
   Ch. 4 "Services and Ingress" — terminationGracePeriodSeconds + preStop sizing.
4. Betsy Beyer et al., *The Site Reliability Workbook* (O'Reilly, 2018),
   Ch. 16 "Canarying Releases" — SRE-canonical canary procedure.
5. Jez Humble & David Farley, *Continuous Delivery* (Addison-Wesley, 2010),
   Ch. 10 — original blue/green and canary articulation.
6. Rahul Sharma & Akshay Mathur, *Traefik API Gateway for Microservices* (Apress, 2020),
   Ch. 6-7 — IngressRoute, TraefikService kind Weighted, sticky sessions.
7. Heather Adkins et al., *Building Secure and Reliable Systems* (O'Reilly, 2020),
   Ch. 18-19 — fail-closed defaults, rollback-first posture.
8. ADR 0007 — Admin API & Key Rotation (`docs/adr/0007-admin-api-key-rotation.md`)
9. ADR 0009 — Encrypted Multipart Uploads (`docs/adr/0009-encrypted-multipart-uploads.md`)
10. Traefik Proxy docs — IngressRoute / TraefikService:
    https://doc.traefik.io/traefik/providers/kubernetes-crd/
11. Kubernetes Gateway API — HTTPRoute:
    https://gateway-api.sigs.k8s.io/api-types/httproute/
