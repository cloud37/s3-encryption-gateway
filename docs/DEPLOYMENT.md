# Deployment and Configuration

## Strict read migration (GH-380)

`require_encryption: true` denies plaintext reads and copy sources in matching
buckets. This changes behavior even for policies enabled before GH-380. Inventory
and migrate plaintext through separately authorized backend tooling before
enabling the flag; same-key gateway CopyObject cannot migrate a protected
plaintext source. Native backend SSE does not satisfy gateway encryption.
After a successful policy reload, new reads and cache hits use the new policy;
a failed reload retains the previous policy. Temporarily disabling the flag can
restore plaintext access but also removes this protection, so evaluate that
rollback risk and re-enable only after migration.

This guide owns installation, runtime configuration, backend selection, credentials,
and bucket policy. Exact fields/defaults live in [config.yaml.example](../config.yaml.example),
[configuration source](../internal/config/config.go), and the
[Helm reference](../helm/s3-encryption-gateway/README.md). **Baseline: v0.13.0.**

GH-322, GH-356 and GH-353 are included in **0.13.0**; they are not in the
v0.12.3 image. Check provider-specific limitations and validate the intended
browser/client and backend combination before deployment.

## Contents

- [Quick start deployment](#quick-start-deployment)
- [Configuration sources](#configuration-sources)
- [Backend selection and TLS](#backend-selection-and-tls)
- [Frontend access-key policies](#frontend-access-key-policies)
- [Configuring gateway credentials](#configuring-gateway-credentials)
- [Bucket encryption policies](#bucket-encryption-policies)
- [Reverse proxies and load balancers](#reverse-proxies-and-backend-load-balancers)
- [Gateway-managed CORS](#gateway-managed-cors-gh-322)
- [Signed browser POST](#signed-browser-post-gh-353)
- [Multipart state and spool prerequisites](#multipart-upload-state-store-valkey)
- [Security and network controls](#security-and-network-controls)
- [Health checks and monitoring](#health-checks-and-monitoring)
- [Troubleshooting](#troubleshooting)

Other topic owners: [S3 compatibility](S3_API_IMPLEMENTATION.md),
[key management/rotation](KMS_COMPATIBILITY.md), [migration](MIGRATION.md),
[operations/admin](RUNBOOK.md), [observability](OBSERVABILITY.md),
[performance/scaling](PERFORMANCE.md), and [progressive delivery](OPS_DEPLOYMENT.md).

## Quick Start Deployment

Choose a protected backend and gateway endpoint, generate persistent keys, and
configure gateway credentials independently of backend IAM. Current encrypted
MPUs require shared Valkey; without it explicitly disable multipart or configure
an appropriate bypass policy rather than relying on silent plaintext fallback.
Do not use production credentials for local tests.

### Docker

```bash
openssl rand -base64 32  # Save as S3EG_AES_KEK in a secrets manager.
```

After the image is published and verified, provide the necessary env values
securely and run it in an isolated test environment:

```bash
docker run --name s3-gateway -p 8080:8080 \
  -e BACKEND_ENDPOINT -e BACKEND_REGION -e BACKEND_ACCESS_KEY -e BACKEND_SECRET_KEY \
  -e ENCRYPTION_PASSWORD \
  -e KEY_MANAGER_ENABLED=true -e KEY_MANAGER_PROVIDER=self_contained \
  -e SELF_CONTAINED_TYPE=aes \
  -e SELF_CONTAINED_AES_KEYS \
  -e GW_CRED_0_ACCESS_KEY -e GW_CRED_0_SECRET_KEY \
  -e SERVER_DISABLE_MULTIPART_UPLOADS=true \
  cloud37io/s3-encryption-gateway:0.13.0
```

`SELF_CONTAINED_AES_KEYS` is `1=base64:<generated key>`; use documented env mapping,
not arbitrary `${VAR}` interpolation in YAML. `ENCRYPTION_PASSWORD` retains legacy
read/password-envelope compatibility and is still required by production startup.
The example disables MPU explicitly; enable it only after state/key setup below.
Terminate TLS before exposing this endpoint outside a trusted test network.

### Kubernetes / Helm

```bash
kubectl create secret generic s3-encryption-gateway-secrets \
  --from-literal=backend-access-key=YOUR_BACKEND_KEY \
  --from-literal=backend-secret-key=YOUR_BACKEND_SECRET \
  --from-literal=encryption-password=YOUR_EXISTING_OR_NEW_PASSWORD \
  --from-literal=gateway-access-key=YOUR_GATEWAY_KEY \
  --from-literal=gateway-secret-key=YOUR_GATEWAY_SECRET
# Configure keys, backend, TLS, Valkey or explicit MPU disable in reviewed values.
helm upgrade --install s3-encryption-gateway ./helm/s3-encryption-gateway \
  -f reviewed-operator-values.yaml
```

Use [chart values/schema](../helm/s3-encryption-gateway/) and
[key-manager examples](KMS_COMPATIBILITY.md) to fill actual fields. Keep secrets
out of Git/shell logs. Render with `helm template`, verify mounts and env, then
apply; upgrades before 0.12 require the coordinated migration procedure, not an
unreviewed rolling image change. Raw [k8s manifests](../k8s/) are examples to review
against your current secrets, state, network, and storage setup.

### Verify deployment

Check readiness/liveness, then a **signed** PUT→GET→HEAD→DELETE using gateway
credentials. Verify byte equality, permissions, endpoint/path style, and stateful
MPU if enabled. A 200 health probe alone does not prove writable spools or S3 access.
Use [client recipes](S3_CLI_TOOLS.md), [compatibility](S3_API_IMPLEMENTATION.md),
and [tests](TESTING.md). Do not inspect internal encryption headers through gateway
HEAD; those are intentionally filtered.

## Configuration Sources

Start with `config.yaml.example`. `CONFIG_PATH` chooses the server config file
(default config.yaml); the production server does not implement an arbitrary
`--config`/`--validate` command-line interface. File configuration and documented env overrides
are loaded/validated at startup; the runtime schema and Helm value nesting are not
interchangeable. Helm uses value/valueFrom wrappers and secret mounts. Main-config/
credentials-file changes support validated reload for eligible fields; process
env/Helm changes and key/transport settings may require restart.

`server` sets read/write/header/idle timeouts, header size, trusted proxy CIDRs,
multipart/buffer/spool controls, and HTTPS/HSTS behavior. `cache` is optional
in-process response caching; `rate_limit` is request admission, not bucket access.
Audit/tracing/metrics controls and supported field names are in config/schema and
[observability](OBSERVABILITY.md), not copied speculative env tables here.
Built-in compression is removed; old `COMPRESSION_*` examples are not supported
runtime tuning. See [compression migration](MIGRATION.md#removing-compression-v10).

## Backend Selection and TLS

`backend.type` / BACKEND_TYPE selects s3 (default), gcs, or azure adapters around
configured S3-compatible endpoints. This is not native cloud-API support or full
product certification. Supply endpoint/region/access/secret and outgoing addressing
for the actual provider. Gateway inbound path-style addressing is independent.

```yaml
backend:
  type: s3
  endpoint: https://storage.example.com
  region: us-east-1
  access_key: "<backend access key>"
  secret_key: "<backend secret key>"
  use_path_style: true
  force_http1: true # default; set false to allow HTTP/2 negotiation
  tls:
    ca_file: /etc/gateway/backend-ca.pem
```

### Adapter-specific constraints

| Adapter | Gateway behavior | Boundary |
|---|---|---|
| S3 | Typed SDK plus registered config passthrough | Provider APIs/setup vary; missing gateway option mapping remains missing |
| GCS | Lowercase metadata; UploadPart shim rejects part numbers above 32; fallback Last-Modified on copy | Compatible XML/HMAC endpoint required; native UploadPartCopy/lock delegation differs, test the actual API |
| Azure | PUT metadata key/8 KiB aggregate validation; BlobNotFound mapping; explicit lock APIs return NotImplemented | Compatible endpoint required, no turnkey native Blob SDK contract; metadata budget depends on envelope |

See [S3 provider evidence](S3_API_IMPLEMENTATION.md#backend-and-encryption-mode-coverage).
The GCS default endpoint is storage.googleapis.com; Azure may derive an endpoint
from account_name, but successful construction is not proof that the endpoint
supports the requested S3 operation. Prefer explicit validated endpoint settings.

### Backend TLS trust

HTTPS uses system roots. backend.tls.ca_file / BACKEND_TLS_CA_FILE appends a private
issuing CA and preserves hostname checks; restart after trust changes. Explicit
insecure_skip_verify disables verification for diagnostics only. TLS settings
cannot secure plain HTTP. Configure final endpoint/region; passthrough redirects
are returned rather than followed/replayed to another destination.

`backend.force_http1` / `BACKEND_FORCE_HTTP1` defaults to true, restricting
backend traffic to HTTP/1.1. On upgrade, deployments using default protocol
negotiation will switch to HTTP/1.1; set `backend.force_http1: false` or
`BACKEND_FORCE_HTTP1=false` to retain normal negotiation (required for an
HTTP/2-only backend). Changes require a restart. This does not disable TLS or
change certificate verification. See [HTTP/2 upload troubleshooting](PERFORMANCE.md#slow-backend-http2-uploads).

## Frontend Access-Key Policies

**Frontend keys are the gateway credentials presented by applications**, not the
backend storage keys or encryption KEKs. Each `auth.credentials` entry attaches
an authorization policy to one access-key/secret-key pair. The policy controls
which buckets and operations that client may use.

| Control | Configuration | Purpose |
|---|---|---|
| Frontend authorization | `auth.credentials[].buckets`, `permissions`, `bucket_permissions` | Who may read/write objects or manage buckets through the gateway |
| Encryption policy | `policies` / `GW_POLICY_N_*` | How objects in matching buckets are encrypted or explicitly bypassed |
| Backend authorization | `backend.access_key` / `backend.secret_key` and provider IAM | What storage operations the gateway's backend identity may perform |

An encryption-policy match never grants frontend access. A frontend scope never
selects an encryption key, backend endpoint, or backend identity. A backend bucket
policy also cannot override a gateway denial. The admin bearer token is a separate
operational credential; `bucket_permissions: [manage]` does not grant admin API access.

### Bucket scopes and defaults

| Credential setting | Effective authorization |
|---|---|
| `buckets` omitted | Unrestricted bucket scope (backward-compatible default) |
| `buckets: []` | Deny all bucket access; ListBuckets returns an empty filtered inventory |
| `buckets: ["reports", "tenant-a-*"]` | Exact `reports` bucket plus names beginning with `tenant-a-` |
| `buckets: ["*"]` | Explicit unrestricted scope; broad authority, especially with bucket grants |
| `permissions` omitted | Object `rw` (read/write), not read-only |
| `bucket_permissions` omitted or `[]` | No bucket creation, deletion, or configuration-mutation grants |

Scope entries are exact names, one trailing-prefix `*`, or a bare `*`. Embedded
or repeated wildcards such as `tenant-*-prod` and `tenant-**`, whitespace, empty
entries, and duplicate entries are rejected. This is **not the general glob
grammar of encryption policies**; other characters do not introduce wildcard
operators. Multiple valid scope entries are alternatives, not ordered deny rules.

`PROXIED_BUCKET` intersects with every credential's scope and can only narrow it.
Use explicit scopes/permissions rather than relying on permissive defaults.
Scope applies to bucket names, **not object-key prefixes**: `reports/*` is not a
way to grant only certain objects inside `reports`.

### Object permissions and bucket grants

| Permission / grant | Allows within the effective bucket scope |
|---|---|
| `permissions: ro` | Supported object/configuration reads, HEAD, listings; no object mutation |
| `permissions: rw` | Reads plus supported object writes, deletes, copies, multipart operations, tagging/ACL/retention/hold mutations |
| `bucket_permissions: [create]` | CreateBucket, additionally requiring `ALLOW_BUCKET_CREATION=true` |
| `bucket_permissions: [delete]` | DeleteBucket; no separate global enable switch |
| `bucket_permissions: [manage]` | Supported bucket configuration PUT/DELETE, such as policy, CORS, lifecycle, versioning, bucket ACL, encryption, or Object Lock configuration |

These controls are independent: `rw` does not imply any bucket grant; `manage`
does not imply `create`, `delete`, or object writes. A key with `ro` and `manage`
can modify bucket configuration while remaining unable to write/delete objects.
Grants do not enable an unsupported S3 operation or bypass backend IAM, provider
limits, or governance-retention safeguards. See the
[operation-to-permission inventory](S3_API_IMPLEMENTATION.md#scope-and-interpretation).

### Example frontend roles

Use separate secrets for applications and management services. These are runtime
YAML credentials, also suitable as the list in an `AUTH_CREDENTIALS_FILE` (omit the
outer `auth.credentials` mapping for that file).

```yaml
auth:
  credentials:
    # Read-only reporting application.
    - access_key: reports-reader
      secret_key_env: REPORTS_READER_SECRET
      buckets: [reports]
      permissions: ro
      bucket_permissions: []

    # Tenant application: object operations only, no bucket administration.
    - access_key: tenant-a-writer
      secret_key_env: TENANT_A_WRITER_SECRET
      buckets: ["tenant-a-*"]
      permissions: rw
      bucket_permissions: []

    # Configuration manager: may configure reports, but not write its objects.
    - access_key: reports-manager
      secret_key_env: REPORTS_MANAGER_SECRET
      buckets: [reports]
      permissions: ro
      bucket_permissions: [manage]

    # Trusted provisioning service, restricted to a bucket-name namespace.
    - access_key: tenant-provisioner
      secret_key_env: TENANT_PROVISIONER_SECRET
      buckets: ["tenant-*"]
      permissions: ro
      bucket_permissions: [create, delete]
```

The provisioning example needs the global create switch to create buckets; its
delete grant does not let it delete individual objects or bypass the backend's
nonempty-bucket restriction. Use a bare `*` only when intentionally granting
backend-wide authority to a trusted service.

### Enforcement, updates, and verification

The gateway authenticates the frontend signature, checks effective scope and
operation permissions, then uses the separate backend identity. CopyObject and
UploadPartCopy require both source read scope and destination write scope; a
destination-only grant cannot read another tenant's bucket. ListBuckets is
filtered for both `ro` and `rw`; lifecycle grants do not expand inventory scope.
Qualifying credential-free CORS preflight is a narrow exception and still enforces
`PROXIED_BUCKET`; the actual S3 request remains authenticated and authorized.

Main-config/`AUTH_CREDENTIALS_FILE` updates reload validated credential snapshots;
invalid replacements retain prior live credentials. Process-env/Helm values
require restart. Remove a key or narrow its policy to deny subsequent requests,
including presigned requests; this does not undo completed operations or promise
to cancel a stream already accepted. Supply secret material securely, preferably
with `secret_key_env`/Secret references, and avoid duplicate access keys.

With each role, verify allowed reads/writes and explicit denials: an out-of-scope
GET, a reader PUT/DELETE, and a writer CreateBucket/configuration PUT without
grants. Expect gateway `403 AccessDenied` for scope/permission denials before
backend access. Creation with a valid create grant but the global gate disabled
has a separate 501 refusal. Test backend permissions too; gateway approval is
not proof that storage will accept the operation.

**Model limits:** there is no frontend AWS IAM JSON policy evaluator, per-object
prefix/action-list policy, explicit-deny statement language, or per-key backend
credential selection. For those isolation needs, use supported bucket scopes or
separate deployments rather than assuming AWS IAM semantics.

## Configuring Gateway Credentials

Apply the [frontend access-key policy](#frontend-access-key-policies) using runtime
YAML, an external credentials file, indexed environment variables, or Helm values.
Keep frontend authorization separate from [bucket encryption policies](#bucket-encryption-policies).

### Indexed environment variables

| Variable | Meaning |
|---|---|
| `GW_CRED_N_ACCESS_KEY` / `GW_CRED_N_SECRET_KEY` | Frontend credential pair |
| `GW_CRED_N_BUCKETS` | Comma-separated exact/prefix scope entries; present but empty means deny-all |
| `GW_CRED_N_PERMISSIONS` | `ro` or `rw`; explicitly empty is invalid |
| `GW_CRED_N_BUCKET_PERMISSIONS` | Comma-separated `create`, `delete`, `manage` grants |
| `GW_CRED_N_LABEL` | Optional audit label, not an authorization selector |
| `GW_CRED_N_SESSION_TOKEN` / `GW_CRED_N_EXPIRES_AT` | Optional session token and GMT RFC3339 deadline; explicitly setting token to empty clears that indexed token, and its deadline must also be removed/replaced consistently |

Do not confuse that indexed override with a named YAML `session_token_env`:
the named source must resolve nonempty and a missing/empty value is a startup
validation error. To return that YAML credential to static credentials, remove
`session_token_env` and `expires_at`; an empty named env value is not a clear
operation. See [the example configuration](../config.yaml.example).

Start at index 0 without gaps. For a new env-defined key, an unset buckets variable
means unrestricted; set it explicitly for tenant/app keys. If overriding an existing
YAML credential by access key, unset policy fields retain its configured values;
an empty bucket-grants variable does not clear existing grants. Use the runtime
credential list to remove grants explicitly rather than assuming an empty env
override revokes them.

### Helm credentials

```yaml
config:
  auth:
    credentials:
      - accessKey:
          valueFrom:
            secretKeyRef:
              name: gateway-auth-secrets
              key: access-key
        secretKey:
          valueFrom:
            secretKeyRef:
              name: gateway-auth-secrets
              key: secret-key
        label: tenant-a
        buckets: ["tenant-a-*"]
        permissions: rw
        bucketPermissions: []
```

Credential `buckets` and `bucketPermissions` are direct lists; `permissions` is
`ro`/`rw`. Access/secret keys support `value`/`valueFrom` wrappers. Indexed
GW_CRED_N_ACCESS_KEY/SECRET_KEY env values are process-start settings. A Secret
with a full YAML/JSON credential list can be referenced through
config.auth.existingCredentialsSecret.name/key; chart mounts it and sets
AUTH_CREDENTIALS_FILE. It supersedes inline chart credential entries.

### Full Credentials List From a Single Secret

```yaml
config:
  auth:
    existingCredentialsSecret:
      name: gateway-credentials
      key: credentials.yaml
```

The secret's credentials.yaml value is a list of runtime access_key/secret_key/
scope/grant records, not Helm valueFrom structures. Bare-metal/container deployments
can use AUTH_CREDENTIALS_FILE and protected secret_key_env sources. Keep access-key/
secret generation and lifecycle in your secrets system; `openssl rand -hex 16`
and `openssl rand -hex 32` can generate identifiers/secrets without example reuse.

### Presigned URL Lifetime and Clock Skew (GH-345)

Keep clocks synchronized. AUTH_CLOCK_SKEW_TOLERANCE (default 5m) governs header
replay/future skew, not a presigned URL's lifetime. v0.12.3 honors signed expiry;
restore 5m if enlarged only as workaround. Changing live permissions can still
revoke URLs. See [exact auth errors](S3_API_IMPLEMENTATION.md#sigv4-request-time-and-presigned-expiration).

### Legacy SigV2 Migration

Disabled by default. Temporarily set auth.allow_legacy_signature_v2 or
AUTH_ALLOW_LEGACY_SIGNATURE_V2=true only while migrating clients to SigV4 and
draining old URLs. The removed backend.use_client_credentials path is not current
authentication; move clients into gateway credentials instead.

## Bucket Encryption Policies

Policies choose crypto behavior, not access. File globs under policies (or POLICIES
env) and GW_POLICY_N_* indexed rules match bucket globs independently of credential
scope grammar. Encryption/password/provider overrides apply to matching buckets.

```yaml
# config.yaml
policies: [/etc/gateway/policies/*.yaml]
```

```yaml
# policy/tenant.yaml
id: tenant-a
buckets: ["tenant-a-*"]
encryption:
  password: "<protected tenant secret>"
  preferred_algorithm: ChaCha20-Poly1305
encrypt_multipart_uploads: true
```

Explicit application-encrypted bypass:

```yaml
id: restic
buckets: [restic-backups]
disable_encryption: true
```

disable_encryption implies plaintext MPU; require_encryption is mutually exclusive.
Omitted encrypt_multipart_uploads enables it. See PolicyConfig for supported fields,
not a speculative per-policy feature table. Protect policy secrets and follow
[key setup](KMS_COMPATIBILITY.md) for provider overrides.

### Precedence and Merging

File globs are ordered with lexical matches; env policies append in index order
until first absent GW_POLICY_N_ID. **First match wins**, not later env override.
Use GW_POLICY_0_ID/BUCKETS/ENCRYPTION_PASSWORD/ENCRYPTION_ALGORITHM for documented
env mapping. Review ordering with actual bucket names before rollout.

### Atomic Reloads

File/SIGHUP reload validates a complete policy snapshot before replacement. Invalid
sets retain old policies and reject reload before live credentials/gates change.
These are component snapshots, not one global transaction. Env/Helm changes require
restart; key/provider changes need reviewed rotation/deployment. GH-339 prevents
new bypass miswrites but does not repair old ones; use
[controlled recovery](MIGRATION.md#recovering-gh-339-bypass-bucket-miswrites).

## Reverse Proxies and Backend Load Balancers

### SeaweedFS versioned-listing warning

Version `0.13.0` includes the GH-410 gateway pagination fix but does
not fix native SeaweedFS versioned-listing omissions (confirmed with 4.52–4.54).
Affected listings can return success while silently missing existing keys.
Do not use them for delete-enabled sync, backup inventory, or completeness-critical
migration. Larger pages and suspension of existing version histories are not
verified repairs. There is no runtime feature gate blocking affected requests;
review the [compatibility limitation](S3_API_IMPLEMENTATION.md#seaweedfs-versioned-listing-limitation)
before selecting SeaweedFS.

### Signed browser POST (GH-353)

**0.13.0; see the [verification scope](TESTING.md#gh-353-post-acceptance-contract).** Use path-style
`POST https://gateway.example/bucket` with a browser form generated by a trusted
server-side signer. The browser receives only the prepared URL and form fields;
never place the gateway secret, backend credentials, or signer credentials in
browser JavaScript. Configure a frontend credential with `rw` and the required
bucket scope. The gateway verifies the SigV4 POST policy and uses the separate
backend identity; it does not issue or refresh STS credentials. Session-token
credentials must include a future/valid deployment deadline when used; deadlines
are exclusive at request time. Environment/Helm changes require a restart, while
mounted credentials files use the validated atomic credential snapshot reload.
Invalid file replacement leaves the prior snapshot active; rotate file content
then signal reload, and roll environment-based changes through deployment.

Complete GH-353 POST is unsupported on RustFS and SeaweedFS pending upstream
fixes and independent verification; this is not a general write prohibition.
User-reported B2 and Wasabi focused SDK/browser runs provide bounded evidence,
not full conformance or final acceptance. See the [testing contract](TESTING.md#gh-353-post-acceptance-contract)
for observed metadata limitations, skipped cases and evidence scope.

The request is `multipart/form-data`, no query string, scalar policy fields
before exactly one final `file` part. The key value is UTF-8; the gateway supports
`${filename}` expansion to the filename basename after either slash style, as
well as literal keys. Policy
`content-length-range` measures file bytes, not MIME framing. Default file cap is
5 GiB, further bounded by policy, configured request/global spool budget, and
`server.max_part_buffer` for non-streaming/buffered encryption engines (default
64 MiB). Form/MIME overhead has a separate 20 KiB limit. Full file, MIME framing,
and plaintext checksum verification complete before a backend write. The policy
must cover bucket/key/algorithm/credential/date and every submitted non-exempt
field; exact matching is the default, with only the documented `starts-with`
fields and signed inclusive file-byte range available. The policy deadline is
exclusive, may be shortened by the configured session deadline, and has no
expiry grace.

#### boto3 server-side signer and curl example

Run signing code only in a trusted server process with the gateway access key
and secret (and optional gateway session token) provisioned through its secret
manager. Install the pinned boto3 version in an isolated application
environment; it is shown here as an example dependency version, not a gateway
host test instruction:

```bash
set -euo pipefail
umask 077
POST_TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/s3gw-post.XXXXXXXX")
export POST_TMP_DIR
trap 'rm -rf -- "$POST_TMP_DIR"' EXIT
trap 'exit 1' HUP INT TERM
python3 -m venv .venv
. .venv/bin/activate
python -m pip install 'boto3==1.43.111'
export GATEWAY_ENDPOINT='https://gateway.example'
export GATEWAY_BUCKET='browser-uploads'
export GATEWAY_KEY='incoming/example.bin'
export AWS_ACCESS_KEY_ID='gateway-form-access'
export AWS_SECRET_ACCESS_KEY='provided-by-secret-manager'
export AWS_SESSION_TOKEN='' # set only for a configured gateway session credential
export AWS_DEFAULT_REGION='us-east-1'
export POST_FORM_PATH="$POST_TMP_DIR/form.json"
python3 - <<'PY'
import json, os
import boto3
from botocore.config import Config

credentials = {
    'aws_access_key_id': os.environ['AWS_ACCESS_KEY_ID'],
    'aws_secret_access_key': os.environ['AWS_SECRET_ACCESS_KEY'],
}
if os.environ.get('AWS_SESSION_TOKEN'):
    credentials['aws_session_token'] = os.environ['AWS_SESSION_TOKEN']
s3 = boto3.client('s3', endpoint_url=os.environ['GATEWAY_ENDPOINT'],
    region_name=os.environ['AWS_DEFAULT_REGION'],
    config=Config(signature_version='s3v4', s3={'addressing_style': 'path'}),
    **credentials)
form = s3.generate_presigned_post(
    Bucket=os.environ['GATEWAY_BUCKET'], Key=os.environ['GATEWAY_KEY'],
    Fields={'Content-Type': 'application/octet-stream', 'x-amz-meta-source': 'web'},
    Conditions=[{'Content-Type': 'application/octet-stream'},
                {'x-amz-meta-source': 'web'},
                ['content-length-range', 1, 10485760]],
    ExpiresIn=600)
with open(os.environ['POST_FORM_PATH'], 'w', encoding='utf-8') as output:
    json.dump(form, output)
PY
```

The private directory is created once for this shell session, and `trap` removes
it on exit or handled signals. Keep this shell session open while running the
upload snippet below. The temporary JSON contains a reusable bearer form
policy/signature (and a session token when configured); do not publish, print,
or log it. A JSON-aware reader writes a curl config file inside the private
directory. Policy/signature/session values do not appear in curl argv or stdout.

```bash
python3 - <<'PY'
import json, os
form = json.load(open(os.environ['POST_FORM_PATH'], encoding='utf-8'))
def quote(value):
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"').replace('\r', '\\r').replace('\n', '\\n') + '"'
lines = ['fail-with-body', 'silent', 'show-error']
for name, value in form['fields'].items():
    lines.append('form-string = ' + quote(f'{name}={value}'))
lines.append('form = ' + quote('file=@./upload.bin;type=application/octet-stream'))
with open(os.path.join(os.environ['POST_TMP_DIR'], 'curl.conf'), 'w', encoding='utf-8') as output:
    output.write('\n'.join(lines) + '\n')
PY
curl --config "$POST_TMP_DIR/curl.conf" "$(python3 -c 'import json,os; print(json.load(open(os.environ["POST_FORM_PATH"], encoding="utf-8"))["url"])')"
unset AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
```

The signer example uses a literal key. The gateway supports key interpolation
and signed `starts-with` key conditions; whether a particular SDK signer can
construct the desired interpolated-key policy is a separate compatibility
question. Verify that your signer emits a policy covering the expanded key
before relying on it.

The curl config contains reusable signed fields but is protected by the private
directory and `umask 077`; curl uses the exact prepared form URL rather than a
reconstructed endpoint. Production forms should be held in application memory
and submitted by the browser. Run both shell blocks in the same shell so cleanup
occurs only after the upload.
The endpoint is the gateway, never the backend. A default success response is
204 with empty body and ETag visible only where the gateway response exposes it;
set a signed `success_action_status=201` condition to request namespace-qualified
XML. Redirect success is 303 and requires exact policy coverage; use an explicit
redirect allowlist in the signer. The gateway does not fetch redirect targets,
resolve them, or forward credentials.

#### AWS JavaScript signer and browser FormData

Run the signer on a trusted server-side Node service with the same gateway-only
credentials. The browser receives the in-memory prepared form object and file,
not a secret key. Install the same version of both AWS packages in the
server-side application's isolated package root:

```bash
npm install --save-exact @aws-sdk/client-s3@3.1146.0 @aws-sdk/s3-presigned-post@3.1146.0
```

Trusted server-side signer (ES module; path-style endpoint):

```js
import { S3Client } from '@aws-sdk/client-s3';
import { createPresignedPost } from '@aws-sdk/s3-presigned-post';

const client = new S3Client({
  endpoint: process.env.GATEWAY_ENDPOINT,
  region: process.env.AWS_DEFAULT_REGION || 'us-east-1',
  forcePathStyle: true,
  credentials: {
    accessKeyId: process.env.GW_ACCESS_KEY,
    secretAccessKey: process.env.GW_SECRET_KEY,
    ...(process.env.GW_SESSION_TOKEN ? { sessionToken: process.env.GW_SESSION_TOKEN } : {}),
  },
});
const post = await createPresignedPost(client, {
  Bucket: process.env.GATEWAY_BUCKET,
  Key: 'incoming/example.bin',
  Fields: { 'Content-Type': 'application/octet-stream' },
  Conditions: [
    { 'Content-Type': 'application/octet-stream' },
    ['content-length-range', 1, 10 * 1024 * 1024],
  ],
  Expires: 600,
});
// Return `post` to an authenticated browser application over its protected API.
```

Browser-side code (the page does not receive signer credentials):

```js
const form = new FormData();
for (const [name, value] of Object.entries(preparedPost.fields)) {
  form.append(name, String(value));
}
form.append('file', selectedFile, selectedFile.name); // append last
const response = await fetch(preparedPost.url, { method: 'POST', body: form });
// Do not set Content-Type manually: fetch supplies the multipart boundary.
// Default success is 204/empty; the gateway exposes ETag only as configured.
if (!response.ok) throw new Error(`Gateway upload failed (${response.status})`);
```

#### CORS, TLS, KMS, and local disk

The browser page's origin must be allowed by CORS and ETag must be explicitly
listed in `ExposeHeader` if browser JavaScript needs to read it. Browser preflight
is credential-free; actual POST remains SigV4-authenticated. Configure one
authority only: opt-in `cors.mode: gateway` uses GH-322's shared Valkey store and
its backup/restore procedure. Existing `cors.mode: passthrough` remains available
for deployments that deliberately rely on backend CORS, but does not guarantee
gateway-generated POST error/success headers; mandatory GH-353 browser acceptance
uses gateway mode. Do not add native fallback or a second CORS policy store.

For SSE-S3/KMS/C, backend encryption is additional to gateway encryption. The
backend provider must support the selected mode; backend KMS policy must permit
the gateway backend identity to encrypt and later decrypt/read. KMS requests may
incur provider charges. SSE-C additionally requires direct TLS or a trusted
immediate proxy peer whose single `X-Forwarded-Proto: https` value is overwritten
by that proxy, network-isolated from untrusted clients, plus verified HTTPS to
the backend. Do not infer trust from `X-Forwarded-For`; do not disable TLS
verification. A TLS-terminating proxy-to-gateway plaintext hop remains a trusted
network assumption, not encrypted transport.

POST temporarily stores plaintext and ciphertext in separate files with mode
0600, charged against a shared aggregate spool quota and removed after completion
or error. The 5 GiB request default and 10 GiB aggregate spool defaults are
capacity ceilings, not recommended free-space targets; budget for concurrent
uploads, filesystem overhead, and cleanup/restart behavior. Use a private,
ephemeral volume with bounded quota, restrict node/pod access, and assess data
residual/privacy requirements. Encrypted temporary storage can reduce at-rest
exposure; it does not replace access control or lifecycle cleanup. Plaintext
spools are temporary and are not durable recovery data.

For durable GH-322 CORS policy, follow the shared [Valkey backup and recovery
runbook](RUNBOOK.md#gateway-cors-valkey-data-loss-and-recovery). Do not treat the
POST spool as a backup or as multipart state.

### Inbound addressing and compatibility

Use https://gateway/bucket/key. DNS alone does not enable bucket.gateway routing.
Preserve signed Host/path/query; do not proxy-decode copy sources. Backend SDK
addressing/credential settings are independent. See [S3 options](S3_API_IMPLEMENTATION.md).

### URL-encoded copy sources (GH-346)

Through v0.12.2, encoded copy sources could fail or select an encoded-looking
sibling. v0.12.3 decodes identity once and re-encodes backend copies. Preserve the
signed header; audit earlier successful escaped-key copies/moves and recover from
backups/versions if wrong bytes were copied/deleted. The fix cannot repair old copies.
See [copy fields](S3_API_IMPLEMENTATION.md#writes-copies-and-multipart-options).

### Frontend header preservation

v0.12.2 GH-338 filtering builds a separate S3-focused backend request and removes
client proxy identity/hop fields before signing. Incoming X-Forwarded-* remains
available to auditing only when trusted-proxy CIDRs permit it. No trusted proxies
by default; do not trust arbitrary headers or strip legitimate signed S3 fields.
Affected <=0.12.1 proxy workaround strips X-Forwarded-For before it reaches the
gateway but loses forwarded client identity; upgrade instead where possible.
The signed zero Content-Length issue remains in v0.12.3; the fix is in
0.13.0, with details below.

### Signed zero Content-Length (GH-356)

Clients such as Stalwart's rust-s3 can sign Content-Length: 0 on bodiless DELETE;
Go proxies may omit that header. Version 0.12.3 rejects the resulting signature,
though direct/unsigned-content-length controls can work. **Version 0.13.0**
reconstructs only a known nonnegative request length for both header/presigned
auth, preserving explicit headers and never inferring unknown/chunked length.

Upgrade to a release containing GH-356; no proxy/credential/clock-skew/key/object
migration is required. Retry failed purge operations; the fix does not clean up
old objects itself. Until then, use a client-supported signing option or trusted
direct route. Never edit SignedHeaders after signing or force zero for request
bodies. Preserve original signed Host/path/query and other headers. See the
[canonicalization contract](S3_API_IMPLEMENTATION.md#sigv4-signed-content-length-gh-356).

### Backend redirects, KMS TLS, and audit sinks

Passthrough redirects are returned, not followed. Cosmian hostname-skip requires
configured CA chain validation; OpenBao custom-CA exception is also hostname-only.
Backend/Valkey/audit verification bypasses are diagnostic insecure settings, not
substitutes for trusted certs. Invalid audit TLS/file modes reject delivery rather
than weakening it. Audit files default 0600; safe group-readable modes require
explicit reviewed configuration. Keep their parent directories protected.

## Gateway-managed CORS (GH-322)

**0.13.0:** Default passthrough is unchanged. Enable gateway
mode only with shared persistent Valkey on retained storage and an independently
tested backup/restore. This opt-in makes policy durable, unlike upload TTL state.
Roll replicas together; mode changes require restart. API XML edits are not loaded
from static config or recreated when an empty store becomes healthy.

```yaml
cors:
  mode: gateway
  allow_credentials: false
```

Configure Origin/method/header rules via signed PUT /bucket?cors using a gateway
credential scoped to the bucket with `bucket_permissions: [manage]`. Object
`rw` permission alone does not grant bucket management; GET /bucket?cors needs
bucket read access, while DELETE also requires `manage`. See the
[frontend role examples](#example-frontend-roles). XML example:

```xml
<CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <CORSRule>
    <AllowedOrigin>https://console.example.com</AllowedOrigin>
    <AllowedMethod>PUT</AllowedMethod>
    <AllowedMethod>POST</AllowedMethod>
    <AllowedHeader>content-type</AllowedHeader>
    <AllowedHeader>x-amz-*</AllowedHeader>
    <ExposeHeader>ETag</ExposeHeader>
    <MaxAgeSeconds>3600</MaxAgeSeconds>
  </CORSRule>
</CORSConfiguration>
```

Include POST for multipart completion and expose ETag explicitly for JavaScript.
Actual upload auth remains required. Backend ListObjects permission is needed
for management existence probes, not native bucket CORS. Full management/preflight
errors and header ownership are in the [S3 reference](S3_API_IMPLEMENTATION.md#gateway-managed-cors-gh-322).

Fallback rule arrays use strict JSON env values (CORS_FALLBACK_ALLOWED_ORIGINS/
METHODS/HEADERS/EXPOSE_HEADERS); max age is a decimal integer. Keep fallback narrow:
it applies only when bucket policy is absent and can broaden exposure after data
loss. allow_credentials=true is nonstandard and echoes validated concrete origins,
never wildcard authorization with credentials. Readiness/persistence warnings do
not prove backups or policy presence. See [recovery](RUNBOOK.md#gateway-cors-valkey-data-loss-and-recovery).

## Multipart Upload State Store (Valkey)

Encrypted MPU requires shared Valkey and key management. State metadata uses a
random shared DEK stored as mpu:state-key-wrapped, not the old password-derived
new-write scheme. Keep state-envelope/keys/backups; default plaintext fallback off.
The Helm `encryptionPassword` field does not select the 0.13.0 state key, and
the server uses the main password for legacy-state reads; see the precise
[state-key caveat](RUNBOOK.md#enabling-encryption-and-verification) before migration.
VALKEY_ADDR/USERNAME/PASSWORD_ENV/DB,
VALKEY_SENTINEL_MASTER_NAME/ADDRS/USERNAME/PASSWORD_ENV
(see [Valkey Sentinel](OPS_DEPLOYMENT.md#valkey-sentinel)),
TLS CA/cert/key fields, TTL (7 days), pool, reservation lease, state_v2_writer and legacy-routing settings live in config/schema.
Use explicit development plaintext override only in controlled tests.

Blue/green/canary must share external state across releases; see
[progressive delivery](OPS_DEPLOYMENT.md). Follow coordinated state writer upgrade,
not mixed old mutable/new claim writers. See [state operations](RUNBOOK.md#valkey-state-at-rest-encryption).

### Temporary spool storage

Signed body verification needs a writable private spool directory, even while
the root filesystem stays read-only. Current charts supply /tmp emptyDir by
default; keep overriding mounts writable. server.spool_directory selects another
volume; configure disk/ephemeral limits above the aggregate process budget.
Defaults: 5 GiB/request, 10 GiB/process; part cap 64 MiB. Concurrent copy/part
buffers need memory too. See [capacity](PERFORMANCE.md#valkey-and-spool-capacity).

## Docker Container Design

Use maintained [Dockerfile](../Dockerfile) / [FIPS Dockerfile](../Dockerfile.fips),
not a duplicated sample build. They own version/runtime/user/health-check behavior.
FIPS is static CGO-disabled and has its own [build/module constraints](ENCRYPTION_DESIGN.md#fips-build-profile).

## Kubernetes Deployment

Chart and [k8s examples](../k8s/) supply resources to adapt, not one universal
secure deployment. Configure appropriate service/ingress/controller TLS, secrets,
state, metrics listener, storage, pod security, and disruption budgets. Helm
value nesting differs from runtime YAML. Review rendered objects against your
cluster policies and dependencies before applying.

## Security and Network Controls

Run nonroot, deny unnecessary privilege/capabilities, and retain read-only root with
bounded writable spools. Use current Pod Security admission/securityContext, not
removed PodSecurityPolicy API. Restrict ingress, admin/metrics access, and egress
to actual backend/KMS/Valkey/DNS; a generic 443-only rule breaks other required
dependencies. Trusted proxies and rate limits are not substitutes for S3 scopes.
TLS may terminate at ingress or gateway; HSTS forcing is explicit when appropriate.

Key backups, ciphertext metadata/manifests, and state recovery must survive pod
loss. GitOps tracks **non-secret** configuration; a generic stateless label does
not remove these recovery dependencies. See [runbook](RUNBOOK.md) and [migration](MIGRATION.md).

## Health Checks and Monitoring

Use /live for liveness, /ready or /readyz for dependency readiness, and supported
exact MinIO/RustFS health aliases. Metrics bind dedicated port when configured,
otherwise admin fallback or legacy data-plane fallback; protect whichever is used.
Choose ServiceMonitor/NetworkPolicy targeting the actual listener. Canonical
metric/audit/tracing/dashboard/profiling recipes are in [observability](OBSERVABILITY.md).

## Resource Management and Scaling

Measure peak part/copy/spool/KDF/provider load before selecting CPU/memory/disk,
HPA, termination grace, and topology/disruption settings. Use
[performance/scaling](PERFORMANCE.md) and maintained HPA/KEDA examples. Special
writer-version migration can override ordinary rolling strategy; never copy an
old maxSurge example as proof the upgrade is safe.

## Troubleshooting

| Symptom | Check |
|---|---|
| Startup/CrashLoop | Actual config/env, persistent key source, Valkey TLS/unwrap/writer capability, logs |
| Ready but S3 returns 500 | Private writable spool, signed body mode, typed backend/crypto failures |
| Signature failure via proxy | Preserved Host/path/signed headers, encoded copy source, release fixes and zero-length exception |
| 403 bucket mutation | Independent create/delete/manage grants and global creation gate, backend IAM |
| Missing metrics | Actual metrics/admin/data listener, auth, ServiceMonitor port, policy |
| Slow sync / large part failure | Listing size/ETag limits, fallback costs, part cap, disk budget, backend/KMS |
| Old objects fail after key change | Retained keys/password/metadata/manifests and reader limits, not encryption downgrade |

Use [runbook playbooks](RUNBOOK.md#alert-playbooks) for incident response. Guidance
was checked against repository sources; no external O'Reilly MCP verification was
available. Do not infer full production certification from a sample manifest.
