# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Backend HTTP/1.1 transport selection for slow HTTP/2 backends (GH-462), with
  YAML, environment and Helm configuration.
- Valkey Sentinel support: with `multipart_state.valkey.sentinel` instead of
  `addr`, the gateway follows the primary through a failover. Available in YAML,
  environment and Helm configuration. A failover can lose recently acknowledged
  state; see [Valkey Sentinel](https://github.com/cloud37/s3-encryption-gateway/blob/main/docs/OPS_DEPLOYMENT.md#valkey-sentinel).

### Changed

- Backend requests now default to HTTP/1.1. On upgrade, set
  `backend.force_http1: false`, `BACKEND_FORCE_HTTP1=false`, or Helm
  `config.backend.forceHttp1.value` to `"false"` to retain normal protocol
  negotiation (required for HTTP/2-only backends). Restart after changing the
  setting; TLS verification is unchanged.

### Fixed

- `CompleteMultipartUpload` and `AbortMultipartUpload` return 503 instead of
  `InvalidPart` or `OperationAborted` when Valkey answers reads but refuses the
  state change.

## [0.13.0] — 2026-12-11

This release carries forward the changes in 0.13.0-rc1 through rc5. Review the
upgrade and provider limitations below before deploying; release artifacts must
be published and verified independently.

### Added

- **Gateway-managed bucket CORS (GH-322):** Optional shared-Valkey authority for
  preflight and gateway responses. Persistent storage and tested backup/restore
  are required in gateway mode; passthrough remains the default.
- **Signed browser POST (GH-353):** Bounded SigV4 form uploads, configured
  session credentials and backend SSE options through the normal gateway write
  path. Supported fields and providers are limited as documented.

### Fixed and changed

- **s3cmd upload ETags (GH-454):** Non-FIPS encrypted non-SSE-C PUT and new
  encrypted multipart part responses return plaintext MD5. Completion validates
  client tags and retains backend tags; existing part tags and immutable retry
  protection are preserved.
- Recover signed zero Content-Length behind compatible proxies (GH-356), enforce
  `require_encryption` on plaintext read and copy sources (GH-380), correct
  filtered-listing pagination (GH-410), and optimize verified chunked range
  reads (GH-409).
- Seal new MPU manifests with KeyManager-wrapped keys while preserving historical
  password-sealed readers (GH-438); consolidate operational and S3 compatibility
  documentation (GH-357).
- Update security dependencies, tooling and provider fixtures. Since RC5, Go was
  updated to 1.27.5, AWS SDK Go v2 S3 to v1.118.1, KMIP to v0.10.0, AWS CLI to
  v2.43.7, boto3 to v1.44.23 and the SeaweedFS test fixture to v4.57.

### Upgrade and limitations

- **GH-454 multipart rollout:** Drain encrypted multipart traffic, upgrade every
  replica, then resume. Before rollback to older gateways, drain uploads with new
  part records. See [migration](https://github.com/cloud37/s3-encryption-gateway/blob/main/docs/MIGRATION.md#013-upgrade-notice).
- **ETags:** Plaintext MD5 reveals equality and can enable guessing of predictable
  content; it is not an integrity guarantee. Streaming PUT response tags can
  differ from later GET/HEAD tags. SSE-C and new FIPS uploads use backend tags;
  s3cmd's MD5 check can fail in FIPS builds.
- **MPU key retention and rollback (GH-438):** Retain original passwords,
  key-files, required KEKs and companion manifests; historical seals are not
  automatically migrated. Readers before GH-438, including RC3 and earlier,
  cannot read v3 seals. Upgrade all readers before new-format writes and have a
  verified recovery plan before rollback. Startup and password-only KeyManagers
  still require a password.
- **Strict reads:** `require_encryption: true` also denies existing plaintext
  reads and copy sources, including under existing policies. Inventory and
  migrate them before enabling or upgrading. Earlier coordinated-upgrade and
  writable-spool requirements remain applicable.
- **Providers and validation:** SeaweedFS versioned listings can silently omit
  keys; do not use affected listings for delete-enabled sync, backup inventory or
  completeness-critical migrations. Complete GH-353 browser POST remains
  unsupported on RustFS and SeaweedFS. Validate the intended browser, client and
  provider; skipped scenarios are not passes. The GH-410 reporter verified RC3
  on one OpenStack Swift environment, not all Swift deployments.
- **HTTP/2 throughput (GH-462):** Some backends may show slow uploads over
  HTTP/2; assess the issue and any workaround for the deployment.

## [0.13.0-rc5] — 2026-12-08

### Release candidate: validate before production use

This candidate is prepared for isolated, non-production validation and
supersedes RC4. It includes the RC1–RC4 changes and subsequent dependency and
conformance updates, plus GH-454. The final 0.13.0 release is not yet prepared
by this section. Historical validation describes those candidates, not rebuilt
RC5 artifacts; requester/browser/provider acceptance and OpenStack Swift
verification remain pending.

### Added

- **Gateway-managed bucket CORS (GH-322):** Optional shared-Valkey policy
  authority for preflight and gateway responses. Default passthrough is unchanged;
  persistent storage and tested backup/restore are required in gateway mode.
- **Signed browser POST (GH-353):** Bounded SigV4 form uploads, configured
  session credentials, and backend SSE options through the normal gateway write
  path. POST and provider support are subject to the documented subset and limits.

### Fixed and changed

- **s3cmd upload ETags (GH-454):** Non-FIPS encrypted non-SSE-C PUT and new
  encrypted multipart part responses return plaintext MD5 for compatible clients.
  Multipart completion validates client tags while retaining backend tags for
  the backend; existing part tags and immutable retry protection are preserved.
- Recover signed zero Content-Length behind compatible proxies (GH-356); enforce
  `require_encryption` on plaintext read and copy sources (GH-380).
- Correct filtered-listing pagination (GH-410) and optimize verified chunked
  range reads (GH-409).
- Seal new MPU manifests with KeyManager-wrapped keys (GH-438) while preserving
  historical password-sealed readers. Add a password-change conformance test.
- Consolidate operational and S3 compatibility documentation (GH-357), update
  security dependencies, tooling and provider fixtures, and refresh the gosec
  suppression inventory without weakening its checks.
- Since RC4, update AWS SDK Go v2 S3 to v1.117.1, OpenTelemetry to v1.48.0,
  `golang.org/x/crypto` to v0.60.0, Redis Go to v9.24.1, and the Valkey chart
  to the 1.1.x series, along with other dependencies and test fixtures.

### Upgrade and limitations

- **GH-454 multipart rollout:** Drain encrypted multipart traffic, upgrade every
  gateway replica, then resume it. Older gateways cannot translate new part tags;
  drain uploads containing new part records before rolling back. Existing parts
  keep their original tags. See [migration](https://github.com/cloud37/s3-encryption-gateway/blob/main/docs/MIGRATION.md#013-upgrade-notice).
- **ETag limitations:** Plaintext MD5 reveals equality and can enable guessing of
  predictable content; it is not an integrity guarantee. Streaming PUT response
  tags can differ from later GET/HEAD tags. SSE-C and new FIPS uploads use backend
  tags; s3cmd's MD5 check can fail in FIPS builds. See [CLI tools](https://github.com/cloud37/s3-encryption-gateway/blob/main/docs/S3_CLI_TOOLS.md).
- **Validation scope:** Source-tree GH-454 and multipart safety checks passed on
  local MinIO, Garage, RustFS and SeaweedFS, including real s3cmd and AWS CLI
  uploads. RustFS initially returned 503 during fixture setup and passed on retry.
  Focused FIPS checks passed on MinIO, with s3cmd cases skipped. These checks are
  not full provider-matrix, rebuilt RC5 image, or publication acceptance.
- **MPU key retention and rollback:** Keep the original password/key-file and
  required KEKs for historical password-sealed manifests; they are not migrated
  automatically. Releases before GH-438, including 0.13.0-rc3 and earlier,
  cannot read new v3 manifest seals; RC4 includes GH-438. Upgrade all readers
  before new-format writes and retain a verified recovery plan before
  rolling back. Startup and password-only KeyManagers still require a password.
- **Strict reads:** `require_encryption: true` also denies existing plaintext
  reads and copy sources. Inventory and migrate them before enabling the policy;
  already-enabled policies change behavior too. Earlier 0.12 coordinated-upgrade
  and writable-spool requirements remain applicable.
- **Provider limitations:** SeaweedFS versioned listings can silently omit keys;
  do not use affected listings for delete-enabled sync, backup inventory, or
  completeness-critical migrations. The GH-410 fix does not fix that backend
  defect. Complete GH-353 browser POST remains unsupported on RustFS and SeaweedFS.
  Skipped tests are not passes. See the [compatibility reference](https://github.com/cloud37/s3-encryption-gateway/blob/main/docs/S3_API_IMPLEMENTATION.md)
  and [testing scope](https://github.com/cloud37/s3-encryption-gateway/blob/main/docs/TESTING.md#gh-353-post-acceptance-contract).

## [0.13.0-rc4] — 2026-11-30

### ⚠️ Release Candidate: Validate Before Production Use ⚠️

This candidate supersedes `0.13.0-rc3` for isolated, non-production validation.
It retains the RC3 feature scope and documented provider limitations. Requester,
browser/provider acceptance and OpenStack Swift verification remain pending;
the SeaweedFS versioned-listing defect is not fixed or certified by this release.

### Fixed

- **Envelope-mode MPU manifest key lifecycle (GH-438):** Seal new multipart
  manifests with a separate random key wrapped through the KeyManager, rather
  than always deriving the sealing key from `encryption.password`. The versioned
  `mpu-manifest-v3` seal authenticates a bounded envelope body header, companion
  identity, and binding ID. Newly written externally KEK-wrapped manifests remain
  readable after changing the gateway password, provided the required KEK is
  retained. The MPU payload and manifest JSON formats remain unchanged.
- **CI suppression inventory:** Refresh two existing gosec suppression line
  references shifted by GH-438; suppression rules, justifications, and the strict
  inventory check are unchanged.

### Upgrade and validation notes

- **Keep the original password/key-file:** Historical password-sealed MPU
  manifests require both their original password and the retained payload KEK.
  They remain readable but are not automatically migrated. Password-only
  KeyManagers remain password-dependent, and startup still requires a password.
  No dedicated manifest-only migration tool is included. See
  [key retention](docs/KMS_COMPATIBILITY.md#dual-read-window-and-key-rotation).
- **Rollback:** Older gateway versions cannot read the new v3 manifest seals.
  Upgrade all readers before enabling writers of the new format; do not roll
  back to RC3 or earlier after writing v3 manifests without a verified recovery
  plan. Preserve the required wrapping-key versions and manifest companions.
- Local crypto/API race suites, focused GH-438 FIPS/race regressions, and vet
  passed. The CI inventory correction passed its focused race test. These checks
  are not full rebuilt-RC4 provider conformance or publication scan/signing evidence.
- The RC3 SeaweedFS warnings and scoped conformance exclusions remain in effect;
  skipped cases are not passes. Do not use affected versioned listings for
  delete-enabled sync, backup inventory, or completeness-critical migrations.

## [0.13.0-rc3] — 2026-11-17

### ⚠️ Release Candidate: Validate Before Production Use ⚠️

This `0.13.0-rc3` candidate supersedes `0.13.0-rc2` for isolated,
non-production validation.
It retains the RC2 feature scope and security dependency fixes. OpenStack Swift
verification of GH-410 and requester/browser/provider acceptance remain pending.
**SeaweedFS versioned listings have a known silent-key-omission defect; this
candidate does not fix or certify that backend behavior.**

### Fixed

- **Filtered listing pagination (GH-410):** Refill ListObjects pages using only
  the remaining capacity after filtering gateway-owned MPU manifests. Preserve
  backend continuation state without discarding visible objects or producing a
  truncated page with an empty token. Count common prefixes toward page capacity
  and reject missing/repeated refill tokens and oversized refill responses.
- **Single-PUT chunked range reads (GH-409):** Optimize encrypted range reads to
  avoid unnecessary full-object downloads while preserving verification.

### Dependencies

- Update Go to 1.27.4, AWS SDK Go v2 (core v1.48.0, config v1.33.18,
  credentials v1.21.0, S3 v1.114.10), `golang.org/x/crypto` to v0.59.0,
  and Moby API to v1.57.0. Refresh AWS CLI to v2.40.3, boto3 to v1.44.3,
  Helm to v4.3.2, the Valkey subchart to the 1.0.x series, and SeaweedFS to v4.54.

### Known limitations and validation

- **SeaweedFS versioned listings:** Native ListObjects V1/V2 can silently omit
  existing objects across page boundaries. Confirmed with SeaweedFS 4.52–4.54
  using ordinary backend PUTs without the gateway, encryption, or MPU. This also
  affects ordinary keys such as `a` alongside `a.bak`; it is not manifest-specific.
  Increasing page size to 1000 does not guarantee completeness. Suspending
  versioning does not repair listings of existing version histories.
- **Safety:** Do not use affected SeaweedFS listings for delete-enabled sync,
  backup inventory, or completeness-critical migrations. The warning is not a
  runtime feature gate; affected requests remain possible. See the
  [compatibility limitation](docs/S3_API_IMPLEMENTATION.md#seaweedfs-versioned-listing-limitation).
- **Scoped conformance exclusion:** Only the SeaweedFS versioned GH-410 case is
  skipped as unsupported by default, not reported as a pass. The same strict
  assertions run on a fresh verified unversioned SeaweedFS bucket and remain
  unchanged on other providers. Set
  `GATEWAY_TEST_SEAWEEDFS_VERSIONED_PAGINATION=1` to execute the known-failing
  versioned regression when checking an upstream fix. Unrelated tests and
  release gates remain required.
- The GH-410 gateway fix and the upstream SeaweedFS defect are separate. Swift
  has not been tested locally; compare complete key sets at page sizes 100 and
  1000 against the backend before accepting the fix in the reported environment.

## [0.13.0-rc2] — 2026-11-10

### ⚠️ Release Candidate: Validate Before Production Use ⚠️

This candidate supersedes `0.13.0-rc1` and carries the same GH-322/GH-353/GH-356/
GH-357/GH-380 feature and documentation scope for feature-requester and operator
validation in isolated, non-production environments. It also updates vulnerable
Go dependencies identified by the RC1 release-image scan. Do not use either
candidate for production workloads; external provider/browser acceptance remains
an explicit validation requirement.

### Fixed

- **Release-image vulnerability scan:** Update `github.com/go-jose/go-jose/v4`
  to v4.1.6 and `golang.org/x/net` to v0.62.0, fixing the HIGH-severity
  CVE-2026-116587 and CVE-2026-78661 findings that caused the RC1 Trivy gate to
  fail. These are transitive modules brought in by OpenBao's API client.

### Release candidate scope

- Includes gateway-managed bucket CORS (GH-322), signed browser POST and
  configured session/backend SSE options (GH-353), signed zero Content-Length
  recovery (GH-356), documentation/compatibility updates (GH-357), and strict
  encrypted-source reads (GH-380), with the RC1 candidate's Go, AWS SDK,
  tooling, and conformance updates. See the [RC1 change details](#0130-rc1--2026-11-10).
- Requester/browser/provider validation remains required. RC1 local test results
  do not substitute for testing this rebuilt RC2 artifact.

## [0.13.0-rc1] — 2026-11-10

### ⚠️ Release Candidate: Validate Before Production Use ⚠️

This release candidate is for feature-requester and operator validation in
isolated, non-production environments. In particular, exercise gateway-managed
CORS and signed browser POST against the intended browser/client and S3 provider
before enabling them in production. This preparation does not claim full live
browser/provider acceptance of GH-353. Gateway-managed CORS is opt-in; passthrough
remains the default. Existing 0.12 coordinated-upgrade requirements still apply.

### Added

- **Gateway-managed bucket CORS (GH-322, opt-in):** `cors.mode: gateway` stores
  bucket XML in shared, non-expiring Valkey and applies policy to preflight and
  actual gateway responses. Persistent Valkey and independently maintained,
  tested backup/restore are prerequisites when opting in. Default passthrough
  remains unchanged and does not gain a CORS durability requirement; runtime
  API updates are not reloaded from configuration files.

- **Signed browser POST Object (GH-353):** Add bounded path-style SigV4
  `multipart/form-data` form uploads through normal authentication, bucket
  authorization, shared encryption/write, metadata, and response-projection
  paths. Enforce closed field/condition semantics, original-policy signing,
  file-byte size/checksum validation, pre-write private plaintext/ciphertext
  spooling, and 200/201/204/303 response behavior. Backend SSE-S3/KMS/C options
  encrypt gateway ciphertext; they do not replace gateway encryption.

- **Configured session credentials and backend SSE options (GH-353):** Add
  configured gateway session-token/deadline validation to ordinary SigV4 and
  POST without STS issuance/refresh or SigV2 session support; preserve the
  independent backend identity. SSE-C requires trusted HTTPS ingress and
  verified backend HTTPS, uses request-scoped keys, disables SSE-C cache reuse,
  does not auto-rotate keys, and rejects copy/MPU key inputs. POST temporary
  plaintext and ciphertext use private spool files against a shared quota.
  Validate backend-specific SSE behavior and SSE-C denial/cache behavior with
  the target provider before production use; support remains provider-dependent.

### Fixed

- **Signed Content-Length behind reverse proxies (GH-356):** SigV4 requests
  whose `SignedHeaders` includes `content-length` can authenticate when a Go
  frontend proxy omits `Content-Length: 0` on a bodiless request such as DELETE.
  Recover missing canonical values from known nonnegative request length,
  preserve explicit headers, and never infer an unknown/chunked length. Incorrect
  signatures still return 403 `SignatureDoesNotMatch` before backend access.

- **Require encrypted source reads (GH-380):** Existing `require_encryption:
  true` policies reject plaintext GET, HEAD, CopyObject, and UploadPartCopy
  sources, including ranges and versions. Migrate plaintext before enabling the
  policy; already-enabled policies also change behavior. See
  [deployment guidance](docs/DEPLOYMENT.md#strict-read-migration-gh-380).

### Changed

- **Reader-oriented documentation consolidation (GH-357):** Consolidate
  superseded topic guides into reader-oriented owners, rebuild task navigation,
  and correct stale configuration, migration, FIPS, and operational guidance.
- **S3 compatibility and authorization documentation (GH-357):** Publish a
  release-scoped compatibility overview and inventory pinned SDK operations,
  aliases, browser extensions, options, provider evidence, and known limitations.
  Clarify frontend credential policy visibility and distinguish route support
  from provider workflow certification.
- **Build, CI, and conformance maintenance:** Repair conformance and FIPS gates,
  resolve the session-token security-scan finding, update signed POST runner
  pins, satisfy Go vet for POST tests, and avoid locking boto3 to a specific
  version in conformance setup.

### Dependencies

- Require Go 1.27.3. Update the AWS SDK for Go v2 family (core v1.47.8,
  config v1.33.17, credentials v1.20.17, and S3 v1.114.9), Smithy Go v1.28.9,
  MinIO Go v7.4.1, Redis Go v9.23.0, Prometheus client
  v1.25.0, OpenTelemetry v1.47.0, `golang.org/x/crypto` v0.58.0,
  `golang.org/x/sys` v0.50.0, and Testcontainers Go v0.45.0, alongside their
  compatible transitive modules.
- Refresh compatibility/test tooling, including AWS CLI v2.39.7, boto3
  v1.43.127, Garage v2.5.0, SeaweedFS v4.53, OpenBao v2.7.2, Cosmian KMS
  v5.29.0, Rclone v1.76, Helm v4.3.1, and release/signing actions.

### Documentation

- Document gateway-managed CORS configuration, durability, rollout, and
  recovery; signed POST policy, browser, SSE, and deployment contracts; strict
  encrypted-source read migration; reverse-proxy signed-length behavior; and
  release validation boundaries. Provider/SDK/browser validation limitations
  are called out rather than presented as blanket certification.

## [0.12.3] — 2026-10-02

This patch release fixes backend error classification during encrypted object
reads, honors signed presigned URL lifetimes, and preserves URL-encoded copy
source identities. It includes all significant changes since
`s3-encryption-gateway-0.12.2`, including dependency and compatibility updates.

### ⚠️ Upgrade considerations ⚠️

`0.12.3` retains the coordinated-upgrade requirements introduced by `0.12.0`
and the metadata, reload, and transport contracts introduced by `0.12.2`.
If the currently deployed version is earlier than `0.12.0-rc1`, follow the full
[0.12 upgrade instructions](docs/MIGRATION.md). No additional encryption-policy,
key, credential, or object-format migration is required for these fixes.

- Operators who enlarged `AUTH_CLOCK_SKEW_TOLERANCE` solely to keep presigned
  URLs working can restore the `5m` default. Presigned URLs use their signed
  `X-Amz-Expires` deadline; header-signed requests retain the replay window.
- Preserve client copy-source encoding and signed headers through frontend
  proxies; do not add proxy-side decoding. Audit earlier successful copies or
  moves involving escaped keys: affected releases could select an encoded-looking
  sibling object. This fix prevents new miscopies but does not repair existing
  destinations or recover deleted sources. See the
  [copy-source upgrade and recovery guidance](docs/DEPLOYMENT.md#url-encoded-copy-sources-gh-346).
- Backend availability failures no longer generate false decrypt/tamper alerts.
  Monitor backend S3 errors separately from genuine cryptographic failures; see
  the [observability guide](docs/OBSERVABILITY.md).

### Fixed

- **URL-encoded copy sources (GH-346):** CopyObject and UploadPartCopy decode
  `x-amz-copy-source` exactly once before source authorization and reads. Keys
  containing spaces, non-ASCII characters, `+`, literal percent sequences, and
  encoded slashes (including AWS SDK for PHP folder keys) select the intended
  object rather than returning `NoSuchKey` or silently copying an encoded-looking
  sibling. Preserve key slashes and encoded query characters, decode version
  selectors separately, and re-encode backend-native copy headers. Malformed
  escapes return 400 `InvalidArgument` before backend access; scope denials
  remain 403 `AccessDenied`. Includes Tier 1 signed-handler/wire/fuzz coverage
  and provider-neutral Tier 2 copy matrices, with failures reproduced before
  the fix on all four local providers. Garage's stale versioning capability is
  removed after 2.4.1 returned 501 `NotImplemented` for PutBucketVersioning.
- **Presigned URL lifetime and errors (GH-345):** SigV4 presigned requests
  remain valid for their signed `X-Amz-Expires` duration instead of being cut
  off by the five-minute authentication clock-skew window. Header-signed
  requests retain their existing replay window, and excessively future-dated
  presigned requests are still rejected. Expired URLs return 403 `AccessDenied`
  ("Request has expired."); excessive skew returns 403 `RequestTimeTooSkewed`.
  Presigned expiry must be exactly one decimal integer in 1–604800 seconds;
  missing, duplicate, malformed, zero, negative, and overflowing values are
  rejected with 400 `InvalidArgument`, without backend access. Includes
  SDK-signed Tier 1 regressions and provider-neutral Tier 2 delayed-download,
  error, invalid-expiry, and header-skew cases. Operators who enlarged
  `AUTH_CLOCK_SKEW_TOLERANCE` solely as a workaround can restore `5m`.
- **Object-read backend error classification (GH-344):** Backend failures
  during chunked-v2 terminal preflight and object-read planning retain S3 error
  semantics instead of becoming decrypt failures. `NoSuchKey` returns 404,
  `AccessDenied` returns 403, and `SlowDown` / `ServiceUnavailable` return 503
  with their respective S3 codes. Full/ranged GET, cache validation, HEAD,
  CopyObject, and UploadPartCopy distinguish storage failures from crypto
  failures; backend acquisition failures no longer emit failed-decrypt or
  tamper audit events/metrics. Genuine authentication failures still fail
  closed. Includes deterministic unit and four-provider conformance coverage
  for the PUT → GET → DELETE → GET inconsistency reported on Swift-backed S3.

### Dependencies

- Updated `github.com/cenkalti/backoff/v7` to v7.0.1.
- Updated `github.com/moby/moby/api` to v1.56.1.
- Updated `github.com/openbao/openbao/api/v2` to v2.7.1.
- Updated the OpenTelemetry Go modules, SDK, and trace exporters to v1.47.0,
  including the metric and log modules. Updated transitive Google API/RPC
  generated modules (`google.golang.org/genproto/googleapis/api` and
  `google.golang.org/genproto/googleapis/rpc`) to
  `v0.0.0-20260928230214-8a89bd6388cc`.
- Updated the AWS CLI compatibility image to v2.37.8.
- Updated boto3 compatibility testing to v1.43.107.
- Updated the OpenBao compatibility image to v2.7.1.
- Updated the Cosmian KMS conformance image to v5.28.0.
- Cleaned up stale Go dependency checksums and recorded the current benchstat
  tooling checksum without changing its pinned `golang.org/x/perf` version.

### Tests and documentation

- Added deterministic SDK-signed, real-router, backend-wire, and fuzz regressions
  for the three fixes, with provider-neutral Tier 2 matrices against MinIO,
  Garage, RustFS, and SeaweedFS. Coverage checks backend isolation, exact source
  and version selection, expiry/skew boundaries, stable S3 errors, and absence
  of plaintext or diagnostic leakage. Strengthened existing presigned assertions.
- Corrected Garage's conformance capabilities: v2.4.1 does not support bucket
  versioning, so version-selection cases are now capability-gated accordingly.
- Documented backend-versus-crypto error provenance and observability, presigned
  lifetime and clock-skew configuration (including Helm schema/value guidance),
  copy-source encoding and PHP/Laravel compatibility, recovery precautions, and
  focused Tier 1/Tier 2 regression commands. Annotated the historical presigned
  security-audit finding and refreshed shifted gosec suppression locations
  without adding suppressions.

## [0.12.2] — 2026-09-30

This patch release fixes bucket-policy reload races and backend signing behind
reverse proxies, centralizes object metadata handling, and hardens numeric,
KMS, audit, and passthrough transport boundaries. It includes all significant
changes since `0.12.1`.

### ⚠️ Upgrade considerations ⚠️

`0.12.2` retains the coordinated-upgrade requirements introduced by `0.12.0`.
If the currently deployed version is earlier than `0.12.0-rc1`, follow the full
[0.12 upgrade instructions](docs/MIGRATION.md), including staged writers,
encrypted-MPU state-v2, KDF limits, rollback, and object-location binding.
The chart retains the writable `/tmp` spool default introduced in `0.12.1`.

- The GH-339 reload fix prevents new encrypted writes to bypass buckets; it
  does not repair existing miswrites. Preserve original keys, object locations,
  and metadata and follow the [controlled recovery procedure](docs/MIGRATION.md#recovering-gh-339-bypass-bucket-miswrites).
- CopyObject COPY (including an omitted directive) inherits source metadata and
  ignores request metadata. Use REPLACE to change destination metadata. Writes
  using canonical, compact, or legacy gateway-reserved metadata names are
  rejected before backend I/O. See the [metadata contract](docs/METADATA_MODEL.md).
- Passthrough backend redirects are returned unchanged rather than followed.
  Configure the final backend endpoint/region. Cosmian hostname-skip mode
  requires a configured CA and still verifies its chain. Invalid custom audit
  TLS settings and unsafe audit-file destinations are rejected; explicitly fix
  permissions or TLS configuration. See [deployment guidance](docs/DEPLOYMENT.md#backend-redirects-kms-tls-and-audit-sinks).

### Fixed

- **Atomic bucket-policy reloads (GH-339):** SIGHUP and main-config or
  credentials-file reloads build and validate the complete file/environment
  policy set before replacing it under one lock. Requests no longer see an
  empty or file-only policy set, preventing silently encrypted writes to
  `disable_encryption` buckets. Failed policy loads retain the previous set and
  reject the reload before live credentials or runtime gates are changed.
  Source precedence and intentional policy removal remain unchanged. This fix
  prevents new miswrites; previously affected objects need a controlled rewrite.
- **Passthrough signing behind reverse proxies (GH-338):** Bucket location,
  creation/configuration, ListBuckets, multipart-upload listing, object
  tagging/ACL/restore, and CORS forwarding no longer sign incoming proxy
  headers such as `X-Forwarded-For`. Backend load balancers can append to these
  transport headers without invalidating the gateway's signature. Passthrough
  requests now allow only end-to-end S3/content/conditional/range/CORS headers;
  client authentication, proxy identity, cookies, tracing, arbitrary headers,
  and hop-by-hop fields are removed before backend signing. Inbound headers
  remain available for gateway auditing and trusted-proxy IP extraction.
- **Proxy response header hygiene:** Strip the standard `Trailer` header and
  all fields nominated by `Connection`, in addition to fixed hop-by-hop fields.
- **Encrypted-MPU UploadPartCopy range bounds:** Retain the validated/resolved
  plaintext size when selecting a full chunked-source range. Remove a redundant
  unchecked `uint64`-to-`int64` conversion that could overwrite the bounded range
  end, fixing the CI gosec G115 finding without adding a suppression.
- **Object metadata preservation:** Preserve all six standard content headers
  and user metadata across encrypted PUT, CopyObject, multipart creation,
  UploadPartCopy, HEAD, and full/ranged GET. Passthrough and bypass writes use
  native backend headers; adapters consistently normalize returned metadata.
- **Encrypted-MPU reads, listings, and deletion:** Project stored content/user
  metadata, ETag, and version headers on full/ranged GET; translate listing
  sizes from authenticated manifest totals; delete v1/v2 companion manifests
  with primary objects, including version-aware cleanup. Ranged-GET failures
  use stable S3 error XML and consistent error metrics.
- **Cache freshness and response projection:** Cache only complete bounded
  plaintext bodies, validate every hit against the current backend ETag, and
  re-project current metadata, version headers, and authenticated `response-*`
  GET overrides. Hide gateway encryption metadata on HEAD and GET.
- **Unknown-length streaming writes:** Persist the exact plaintext size with a
  metadata-replacing backend copy that preserves standard and user metadata.

### Security

- **Suppression-audit hardening:** Validate metadata/AAD wire lengths and wide
  fallback slice bounds, PBKDF2 ceilings, MPU numeric layouts and coordinates,
  declared part lengths, and chunk counters before conversion or cipher use.
  Validate manifest serialization and checked completion totals before backend
  mutation. Valid legacy wire formats remain readable.
- **KMS and audit transport verification:** Cosmian's hostname-skip opt-in now
  actually verifies the configured CA chain. Audit sinks warn on insecure TLS
  and reject invalid custom TLS settings rather than falling back to system
  roots. Audit file writes reject unsafe modes, symlinks and nonregular files.
- **Passthrough redirect isolation:** Return backend redirects unchanged; do
  not follow them or replay credentials/bodies to a different destination.

### Changed

- **Centralized object metadata (V1.0-S3-6):** Share the metadata registry,
  canonical/compact/legacy aliases, format classification, plaintext-size
  resolution, MPU manifest loading, persistence, response projection, and
  error/stream handling across object paths. Valid legacy formats remain
  readable; unknown markers and invalid manifest pointers fail closed.
- **Copy and write metadata contract:** COPY inherits source metadata; REPLACE
  uses request metadata and excludes request Content-Length/ETag. Reject
  gateway-reserved metadata aliases and invalid copy directives before backend
  side effects.
- **Test runtime and reproducibility:** Use bounded PBKDF2 fixtures for format
  and API behavior tests without changing production defaults or explicit KDF
  coverage. Move the full 400 MiB MPU fixture behind the load tag while keeping
  a smaller cross-part Tier 1 regression. Pin local MinIO fixtures to a public
  Chainguard digest and enforce digest-aware image checks.

### Dependencies

- Updated the AWS SDK for Go v2 S3 service module
  (`github.com/aws/aws-sdk-go-v2/service/s3`) to v1.114.0.
- Updated `golang.org/x/perf` (benchstat tooling) to
  `v0.0.0-20260929162123-406019bb8b68`.
- Updated the AWS CLI compatibility image to v2.37.6.
- Updated boto3 compatibility testing to v1.43.106.
- Updated the SeaweedFS conformance image to v4.48.
- Updated the ORAS setup action (`oras-project/setup-oras`) to v2.0.2.

### Tests and documentation

- Added deterministic Tier 1 policy-source-boundary, failed-load,
  shared-manager, concurrent-lookup, and real credentials-file watcher
  regressions. Added provider-neutral Tier 2 failed-reload and concurrent-write
  checks for plaintext backend bytes, encryption markers, GET responses, and
  listing sizes. Documented reload publication, failure handling, legacy
  workarounds, and recovery precautions in the policy and testing guides.
- Added Tier 1 production-router regressions and capability-gated,
  provider-neutral Tier 2 proxy-header conformance tests. An in-process backend
  frontend verifies signatures before and after appending `X-Forwarded-For`,
  then forwards to the real provider; no extra reverse-proxy container is
  required. Coverage includes S3/CORS header preservation and scoped
  ListBuckets responses.
- Documented the passthrough header contract, reverse-proxy deployment
  behavior, legacy Caddy workaround, and focused regression commands.
- Rebuilt the complete gosec suppression inventory with an independent Tier 1
  AST guard and refresh/check script. Suppressions require rule IDs and
  scanner-readable reasons; broad linter suppressions and the global G104
  exclusion were removed. CI pins gosec v2.29.0. Added numeric, TLS, filesystem,
  and provider-neutral redirect/private-CA regressions.
- Added deterministic object-format/header goldens, source drift and real-router
  parity guards, and provider-neutral metadata matrices covering PUT,
  COPY/REPLACE, MPU, UploadPartCopy, HEAD, full/fixed/open/suffix GET, cache
  freshness, reserved-key rejection, response overrides, listing sizes, and
  companion deletion.
- Published the metadata ownership/precedence inventory and ADR 0018, expanded
  S3/encryption/testing guidance, added a reproducible metadata benchmark target,
  and documented same-command Tier 1 runtime comparisons.

## [0.12.1] — 2026-09-28

This hotfix release restores authenticated HTTPS upload compatibility for
current AWS CLI and boto3 clients, and fixes the default Helm deployment's
writable verified-body spool storage.

### ⚠️ Upgrading from versions before 0.12.0-rc1 ⚠️

`0.12.1` is a hotfix on the 0.12 release line; it does **not** remove the
coordinated-upgrade requirements introduced by `0.12.0`. If the currently
deployed version is earlier than `0.12.0-rc1`, follow the complete
[0.12.0 upgrade instructions](docs/MIGRATION.md)
and the authoritative migration procedure there.
In particular, preserve the staged writer rollout, encrypted-MPU state-v2,
KDF-limit, and object-location-binding precautions. The `0.12.1` Helm chart
only eliminates the separate writable `/tmp` spool-volume workaround required
by the published `0.12.0` chart.

### Fixed

- **Authenticated unsigned AWS-chunked trailers (GH-329):** Valid
  `STREAMING-UNSIGNED-PAYLOAD-TRAILER` PutObject and UploadPart requests no
  longer fail with `400 InvalidRequest` when gateway credentials and TLS are
  enabled. The gateway now requires per-chunk signatures only for the two
  signed streaming modes; unsigned-trailer requests retain SigV4 header
  authentication and trailer-checksum validation.

- **Helm writable verified-body spool:** The chart now mounts a disk-backed
  `emptyDir` at `/tmp` and configures that directory as the verified-body spool
  location. Signed requests therefore work with the default read-only root
  filesystem. Operator-provided `/tmp` mounts through `extraVolumeMounts` take
  precedence.

### Changed

- **HTTPS client compatibility coverage:** Tier 2 conformance now exercises
  authenticated TLS single-part and multipart uploads using the pinned AWS CLI
  and boto3 compatibility clients, covering the unsigned AWS-chunked trailer
  path before release.

### Dependencies

- Updated the AWS SDK for Go v2 monorepo, including `config`, `credentials`,
  and S3 service modules, to the latest compatible patch releases.
- Updated the AWS CLI compatibility image to v2.37.4.
- Updated boto3 compatibility testing to v1.43.103.
- Updated the OpenBao compatibility image to v2.7.0.

### Documentation

- Documented the writable-spool upgrade requirement for the published 0.12.0
  chart and the default spool behavior in 0.12.1.
- Archived completed 0.12 implementation records, including the ListBuckets
  forwarding work, in the versioned issue history.
- Updated the supported-release policy to identify the current 0.12 release
  line as the security-fix target.

## [0.12.0] — 2026-09-21

This stable release includes the changes from `0.12.0-rc1`, `0.12.0-rc2`, and
`0.12.0-rc3`, together with the dependency, compatibility-image, and release
automation updates made after `rc3`.

### ⚠️ Upgrade Instructions ⚠️

This release changes encryption write formats, multipart-upload state
coordination, authentication defaults, and deployment prerequisites. Do not
perform a rolling upgrade that leaves pre-0.12.0 and 0.12.0 writers serving
the same workload.

**Helm deployments with a read-only root filesystem require writable spool
storage before switching images.** The chart defaults to
`securityContext.readOnlyRootFilesystem: true`, but does not mount a writable
temporary directory. The `0.12.0` image spools verified SigV4 request bodies
to a temporary file before dispatch, including signed, empty-body GET requests
such as ListObjects. Without a writable spool directory, authenticated requests
can fail with HTTP 500 `InternalError` before reaching the S3 backend. Mount a
writable volume and set `config.server.spoolDirectory.value` to its path; a
per-pod `emptyDir` is sufficient. See the [Helm values example in the migration
guide](docs/MIGRATION.md#temporary-spool-storage-for-helm-deployments).

1. Use Go 1.27.1 or later for build and runtime environments.
2. Migrate SigV2 clients to SigV4 before upgrading. SigV2 is disabled by
   default; during a controlled migration only, set
   `auth.allow_legacy_signature_v2: true` (or
   `AUTH_ALLOW_LEGACY_SIGNATURE_V2=true`). This opt-in is temporary, and
   enabled SigV2 requests use the hardened canonicalization rules.
3. Drain v1-only readers before enabling chunked-v2 writers. Once v2 objects
   exist, roll back only to a v2-capable release. Rewrite chunked-v1 objects
   through the gateway with GET-through-gateway -> PUT-through-gateway when
   authenticated completeness is required.
4. Before enabling the state-v2 encrypted-MPU writer, drain or abort
   in-flight encrypted MPUs and complete a separate scale-down to one old
   replica. For Helm deployments, first run
   `helm upgrade RELEASE CHART --reuse-values --set replicaCount=1` and wait
   for `kubectl rollout status deployment/DEPLOYMENT`. Only then perform the
   image upgrade with
   `--set-string config.multipartState.valkey.stateV2Writer.enabled.value=true`.
   Helm renders `VALKEY_MPU_STATE_V2_WRITER=true` on every replica; the first
   state-v2 writer atomically initializes `mpu:writer-version` and later
   replicas verify it. Do not run state-v1 and state-v2 writers together.
   Drain or abort state-v2 MPUs before any rollback.
5. Inventory KDF parameters before lowering decrypt limits. Rewrite objects
   above the new operational limits, then deploy the new limits uniformly to
   every replica; do not run a mixed-limit fleet.
6. Do not backend-move, copy, or rename objects written by this release.
   Use gateway `CopyObject` or GET-through-gateway -> PUT-through-gateway so
   location binding is regenerated.

The authoritative coordinated upgrade, rollback, KDF, object-rewrite, and
legacy-MPU procedures are in [`docs/MIGRATION.md`](docs/MIGRATION.md).

### Security

- **SigV2 hardening (V1.0-SEC-44):** SigV2 is disabled by default. The
  temporary opt-in now authenticates routing-sensitive S3 subresources.

- **Non-streaming SigV4 payload integrity (V1.0-SEC-43):** Concrete signed
  payloads are hashed and verified before downstream dispatch; mismatches are
  rejected atomically while `UNSIGNED-PAYLOAD` remains compatible.

- **Object location binding (V1.0-SEC-42):** New encrypted writes bind
  ciphertext authentication to the gateway bucket/key location. Legacy
  objects remain readable, but backend-native moves fail authentication.

- **Authenticated chunked completeness (V1.0-SEC-37):** New chunked-v2
  objects authenticate exact data-chunk count and plaintext size with a
  terminal record. Chunked-v1 objects remain readable and are classified as
  `class_e_chunked_v1` for GET-through-gateway -> PUT-through-gateway migration.

- **Nonce-safe encrypted MPUs (V1.0-SEC-38, V1.0-SEC-48):** Encrypted parts
  immutably claim their first content. Identical retries remain safe; changed
  replacements are rejected. A bounded, token-fenced reservation lease can
  recover identical retries after ambiguous backend responses without
  permitting changed plaintext to reuse deterministic nonces.

- **Bounded KDF decrypt costs (V1.0-SEC-39):** Password-envelope and metadata
  KDF parameters are checked against hard and configurable operational limits
  at every decrypt boundary. Lowering limits can make existing objects
  unreadable, so use the documented inventory and rewrite procedure.

- **SigV2/SigV4 presigned-signature redaction (V1.0-SEC-40):** Access logs
  and tracing redact presigned signatures.

- **Verified SigV4 streaming payloads (V1.0-SEC-41):** Seed, chunk, terminal
  signature, trailer, and checksum validation completes before backend or
  object state mutation. Verified temporary bodies use bounded per-operation
  and process-wide budgets.

- **Bounded verified-payload spooling (V1.0-SEC-49):** SigV4 and AWS-chunked
  temporary bodies are bounded by per-operation and process-wide aggregate
  budgets. Overloaded requests fail with 413 or 503, and spool usage is
  exposed through metrics.

- **Fail-closed multipart routing (V1.0-SEC-46):** Creation-time encrypted
  or plaintext mode is persisted for Valkey-tracked MPUs. Missing state
  returns `NoSuchUpload` instead of selecting plaintext. Legacy untracked
  plaintext is available only through the temporary
  `MPU_ALLOW_UNTRACKED_PLAINTEXT_UPLOADS=true` migration switch.

- **Encrypted chunk manifest bounds (V1.0-SEC-45):** Out-of-range chunk sizes
  are rejected before arithmetic, allocation, source reads, or
  authentication.

- **Explicit bucket administration (V1.0-SEC-47):** Bucket configuration
  PUT/DELETE operations require the independent scoped `manage` grant and
  raw configuration bodies are capped at 1 MiB.

- **Tar extraction dependency (issue #274):** Updated
  `github.com/moby/go-archive` to v0.3.0, resolving `GO-2026-6253`.

- **Backend TLS trust (GH-285):** HTTPS backends support custom CA trust and
  an explicitly unsafe `insecure_skip_verify` diagnostic option.

### Added

- **Per-credential authorization (V1.0-AUTH-2):** Credentials support exact,
  prefix, and explicit unrestricted (`*`) bucket scopes, with independent
  `create`, `delete`, and `manage` grants. An explicitly empty bucket list is
  deny-all, and ListBuckets is filtered by effective scope.

- **Authorized bucket management:** Optional, default-disabled CreateBucket
  and independently scoped DeleteBucket passthrough are available when the
  global gate, credential grant, and backend permissions allow them.

- **Configurable KDF decrypt limits:** YAML, environment, and Helm settings
  expose PBKDF2 and Argon2id operational decrypt ceilings.

- **KMS reauthentication observability:** Added
  `gateway_kms_reauth_total` and outage/token-revocation regression coverage.

- **S3-compatible health aliases:** `/minio/health/live`,
  `/minio/health/ready`, `/health/live`, and `/health/ready` map to the
  gateway's liveness and readiness handlers with exact-match authentication
  bypass semantics.

- **Signed Helm OCI publishing (GH-277):** Charts are published as signed,
  digest-addressable OCI artifacts at
  `ghcr.io/cloud37/s3-encryption-gateway-helm`; the GitHub Pages chart
  repository remains supported.

- **Operational controls:** Helm and server configuration expose verified
  spool directories and budgets, encrypted-MPU reservation leases, legacy
  MPU migration mode, backend TLS settings, and Valkey ephemeral-storage
  guidance.

### Fixed

- **ListBuckets forwarding (V1.0-S3-7):** Raw ListBuckets and passthrough
  requests share backend endpoint resolution and TLS handling, including
  scheme-less endpoints and explicit credential-permission combinations.

- **Retryable chunked PutObject:** Known-length streaming bodies are bounded
  and seekable so AWS SDK backend retries can replay them. Zero-length bodies
  now use the known-length path, and retry coverage exercises transient 5xx
  failures.

- **OpenBao/Vault token recovery:** Failed renewals and request-time 401/403
  responses trigger storm-bounded reauthentication and one retry instead of
  leaving the adapter unavailable until the original lease expires.

- **AWS CLI CRC64NVME uploads (GH-283):** The default AWS-chunked trailer is
  validated and compatibility images are pinned and managed.

- **Encrypted object ETags (issue #272):** Restored ETags on HEAD, full GET,
  ranged GET, cached GET, and SigV4-forwarded GET responses are serialized as
  quoted HTTP entity-tags exactly once.

- **Backend SSL configuration (issue #284):** `BACKEND_USE_SSL` strictly
  overrides YAML configuration and controls scheme-less backend endpoints in
  SDK and proxy clients; explicit endpoint schemes remain authoritative.

- **Helm probes and release CI:** Removed the invalid
  `insecureSkipTLSVerify` probe field, isolated artifact work in runner
  temporary directories, and moved OCI publication to ORAS so the chart
  package has its own GHCR repository.

- **Browser presigned PUT CORS preflight (issue #318):** Genuine unauthenticated
  browser `OPTIONS` preflights now reach the backend CORS handler, while
  malformed or credentialed `OPTIONS` requests remain authenticated and the
  actual presigned operation continues to require SigV4 authentication.

### Changed

- The project now requires Go 1.27.1.

- Unit-test and FIPS-test CI use a 20-minute Go timeout with a 45-minute job
  limit. `make security-scan` uses the module-declared toolchain.

- HSM-tagged validation remains disabled while the PKCS#11 provider is a
  non-functional skeleton.

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2` to v1.47.0.
- Updated `github.com/aws/aws-sdk-go-v2/config` to v1.33.5.
- Updated `github.com/aws/aws-sdk-go-v2/credentials` to v1.20.5.
- Updated `github.com/aws/aws-sdk-go-v2/service/s3` to v1.113.2.
- Updated `github.com/aws/smithy-go` to v1.28.2.
- Updated `github.com/openbao/openbao/api/v2` to v2.7.0.
- Updated `golang.org/x/crypto` to v0.57.0.
- Updated `golang.org/x/sys` to v0.48.0.
- Updated `golang.org/x/perf` to revision `22c9c6c9d4da`.
- Updated `go.opentelemetry.io/otel` to v1.46.0.
- Updated `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc`
  to v1.46.0.
- Updated `go.opentelemetry.io/otel/exporters/stdout/stdouttrace` to v1.46.0.
- Updated `go.opentelemetry.io/otel/sdk` to v1.46.0.
- Updated `go.opentelemetry.io/otel/trace` to v1.46.0.
- Updated `google.golang.org/grpc` to v1.83.2.
- Updated `github.com/sirupsen/logrus` to v1.10.2.
- Updated `github.com/prometheus/client_model` to v0.6.3.
- Updated Helm used in CI to v4.3.0.
- Updated the Valkey chart dependency to `~0.12.0`.
- Updated the AWS CLI compatibility image to v2.36.50.
- Updated the boto3 compatibility image to v1.43.99.
- Updated the SeaweedFS compatibility image to v4.47.
- Updated the Valkey compatibility image to v9.2.
- Updated the MinIO compatibility image to the pinned
  `RELEASE.2025-09-07T16-13-09Z.hotfix.7aa24e772`.
- Updated the OpenBao compatibility image to v2.6.2.
- Updated the Cosmian KMS compatibility image to v5.27.1.
- Updated the Restic compatibility image to v0.19.1.
- Updated the Rclone compatibility image to v1.75.

### Documentation

- Consolidated the coordinated 0.12.0 upgrade and rollback procedures in
  [`docs/MIGRATION.md`](docs/MIGRATION.md), including SigV2 migration, state-v2
  MPU rollout, chunked-v1 rewriting, KDF-limit rollout, and location-binding
  restrictions.
- Documented explicit bucket scopes, backend TLS trust, verified-payload
  spool controls, AWS CLI CRC64NVME compatibility, health aliases, and signed
  OCI chart installation and verification.

## [0.12.0-rc3] — 2026-09-09

### ⚠️ Release Candidate: Do Not Upgrade Production ⚠️

This is a release candidate for validation in isolated, non-production
environments only. Do **not** upgrade a productive environment to this version:
state-v2 encrypted MPU writers cannot be rolled back to pre-0.12.0 releases.
Wait for the stable 0.12.0 release before scheduling a production upgrade.

### Security

- **Encrypted MPU reservation recovery (V1.0-SEC-48):** identical retries can
  recover after a bounded, token-fenced lease without permitting changed
  plaintext to reuse deterministic nonces. The reservation lease and migration
  controls are configurable for operators.

- **Explicit bucket configuration administration (V1.0-SEC-47):** Bucket
  configuration PUT/DELETE operations require the independent scoped `manage`
  grant, and raw configuration bodies are capped at 1 MiB.

- **Fail-closed multipart routing (V1.0-SEC-46):** Persist creation-time
  encrypted/plaintext mode for every Valkey-tracked MPU. Missing state returns
  `NoSuchUpload` instead of selecting plaintext. Legacy untracked plaintext
  requires `MPU_ALLOW_UNTRACKED_PLAINTEXT_UPLOADS=true` temporarily.

- **Encrypted chunk manifest bounds (V1.0-SEC-45):** Reject out-of-range
  chunk sizes before range arithmetic, allocation, source reads, or
  authentication, preventing malformed metadata from causing attacker-sized
  resource use.

- **Bounded verified-payload spooling (V1.0-SEC-49):** SigV4 and AWS-chunked
  temporary bodies are bounded by per-operation and process-wide aggregate
  budgets. Overloaded requests fail with 413 or 503, and spool usage is exposed
  through metrics.

- **Backend TLS trust configuration (GH-285):** Add custom-CA trust
  configuration and an explicitly unsafe `insecure_skip_verify` diagnostic
  option for HTTPS backends.

### Added

- **Signed Helm OCI publishing (GH-277):** Helm charts are now published as
  signed, digest-addressable OCI artifacts to GHCR, while the existing GitHub
  Pages chart repository remains supported.

- **Explicit unrestricted bucket scopes (V1.0-AUTH-2):** Credentials can
  explicitly request unrestricted bucket access with `*`, while an explicitly
  empty bucket list continues to mean deny-all. Bucket configuration
  documentation and Compose examples now describe these scopes.

- **Operational configuration controls (V1.0-SEC-48, V1.0-SEC-49, GH-285):**
  Helm and server configuration expose verified-spool directory and budget
  controls, encrypted MPU reservation leases, legacy untracked-plaintext MPU
  migration mode, backend TLS settings, and Valkey ephemeral-storage guidance.

### Fixed

- **ListBuckets backend forwarding (V1.0-S3-7):** Raw ListBuckets and passthrough
  requests now share backend endpoint resolution and TLS handling; explicit
  credential permissions no longer correlate with gateway-generated 502 errors.

- **AWS CLI CRC64NVME uploads (issue #283):** validate the default CRC64NVME
  AWS-chunked trailer and pin/manage the compatibility images used by
  conformance tests.

- **Backend SSL configuration (issue #284):** `BACKEND_USE_SSL` now strictly
  overrides YAML configuration and controls the scheme for scheme-less backend
  endpoints in both SDK and proxy clients; explicit endpoint schemes remain
  authoritative.

- **Helm probe and CI fixes (issue #290):** Removed the invalid
  `insecureSkipTLSVerify` field from Kubernetes probes and made Helm artifact
  testing use runner temporary directories.

### Changed

- **Go toolchain:** The project now requires Go 1.27.1.

### Dependencies

- Updated `github.com/alicebob/miniredis/v2` to v2.39.0.
- Updated `github.com/aws/aws-sdk-go-v2` to v1.46.0.
- Updated `github.com/aws/aws-sdk-go-v2/config` to v1.33.3.
- Updated `github.com/aws/aws-sdk-go-v2/credentials` to v1.20.3.
- Updated `github.com/aws/aws-sdk-go-v2/service/s3` to v1.112.0.
- Updated `github.com/minio/crc64nvme` to v1.1.1.
- Updated `github.com/moby/moby/api` to v1.56.0.
- Updated `golang.org/x/crypto` to v0.57.0.
- Updated `golang.org/x/perf` to revision `22c9c6c9d4da`.
- Updated `golang.org/x/sys` to v0.48.0.
- Updated the Valkey Helm dependency to ~0.12.0.
- Updated the AWS CLI compatibility image to v2.36.41.
- Updated the boto3 compatibility image to v1.43.90.
- Updated the MinIO compatibility image to v7.2.20.
- Updated the Python compatibility image to v3.14.
- Updated the OpenBao compatibility image to v2.6.2.
- Updated the Cosmian KMS compatibility image to v5.27.1.
- Updated the Restic compatibility image to v0.19.1.
- Updated the Rclone compatibility image to v1.75.
- Updated the Valkey compatibility image to v9.

### Documentation

- **Release and operational documentation (GH-277, GH-283, GH-285,
  V1.0-AUTH-2, V1.0-SEC-45–V1.0-SEC-49):** Documented backend TLS trust and
  diagnostic settings, explicit credential bucket scopes, AWS CLI CRC64NVME
  compatibility, verified-spool controls, and the security hardening and
  operational migration procedures above.

## [0.12.0-rc2] — 2026-09-01

### ⚠️ Release Candidate: Do Not Upgrade Production ⚠️

This is a release candidate for validation in isolated, non-production
environments only. Do **not** upgrade a productive environment to this version:
state-v2 encrypted MPU writers cannot be rolled back to pre-0.12.0 releases.
Wait for the stable 0.12.0 release before scheduling a production upgrade.

### Fixed

- **Encrypted object ETag serialization (issue #272):** Restored ETags on
  encrypted-object HEAD, full GET, ranged GET, cached GET, and SigV4-forwarded
  GET responses are now returned as quoted HTTP entity-tags. Stored ETags remain
  opaque, while response boundaries serialize them exactly once for S3 client
  compatibility.
- **Performance baseline CI:** Removed an invalid cumulative-allocation assertion
  that was presented as a peak-heap check, allowed the full nightly benchmark
  corpus enough time to finish, and made PR benchmark runs genuinely advisory.
  Failed benchmark output is now included in the advisory comment, whose sticky
  update no longer relies on an unsupported action input.

### Security

- **Tar extraction dependency (issue #274):** Upgraded
  `github.com/moby/go-archive` from `v0.2.0` to `v0.3.0`, resolving
  `GO-2026-6253` and restoring a passing `govulncheck` security gate.

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2` to v1.45.1.
- Updated `github.com/aws/aws-sdk-go-v2/config` to v1.33.2.
- Updated `github.com/aws/aws-sdk-go-v2/credentials` to v1.20.2.
- Updated `github.com/aws/aws-sdk-go-v2/service/s3` to v1.110.0.
- Updated `github.com/aws/smithy-go` to v1.28.1.
- Updated `github.com/prometheus/client_model` to v0.6.3.
- Updated `github.com/sirupsen/logrus` to v1.10.2.
- Updated `go.opentelemetry.io/otel` to v1.46.0.
- Updated `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc` to v1.46.0.
- Updated `go.opentelemetry.io/otel/exporters/stdout/stdouttrace` to v1.46.0.
- Updated `go.opentelemetry.io/otel/sdk` to v1.46.0.
- Updated `go.opentelemetry.io/otel/trace` to v1.46.0.
- Updated `golang.org/x/perf` to revision `19be9d8e6c70`.

### Documentation

- Moved the existing authorized bucket-management guidance from the top of the
  README into its configuration section.

## [0.12.0-rc1] — 2026-08-23

### ⚠️ Release Candidate: Do Not Upgrade Production ⚠️

This is a release candidate for validation in isolated, non-production
environments only. Do **not** upgrade a productive environment to this version:
state-v2 encrypted MPU writers cannot be rolled back to pre-0.12.0 releases.
Wait for the stable 0.12.0 release before scheduling a production upgrade.

### ⚠️ SigV2 Clients Will Fail Authentication By Default ⚠️

**Upgrading breaks existing SigV2 clients unless you explicitly opt in to the
legacy signature scheme.** Before upgrading, migrate clients to SigV4 or set
`auth.allow_legacy_signature_v2: true` (or
`AUTH_ALLOW_LEGACY_SIGNATURE_V2=true`). This opt-in is temporary; enabled SigV2
requests now also authenticate routing-sensitive S3 subresources and clients
with incorrect SigV2 canonicalization can fail authentication.

### ⚠️ Upgrade Instructions ⚠️

This release changes encryption write formats and deployment prerequisites. Do
not use a rolling mix of pre-0.12.0 and 0.12.0 writers.

1. Use Go 1.27.0 or later for build and runtime environments.
2. Drain v1-only readers before enabling chunked-v2 writers. Once v2 objects
   exist, roll back only to a v2-capable release; rewrite v1 objects through the
   gateway when authenticated completeness is required.
3. Before deploying the state-v2 writer, drain or abort in-flight encrypted
   MPUs and complete a separate scale-down to one old replica:
   `helm upgrade RELEASE CHART --reuse-values --set replicaCount=1`. Wait for
   `kubectl rollout status deployment/DEPLOYMENT` to succeed before the image
   upgrade. Do not combine the scale-down with the image upgrade or run state-v1
   and state-v2 writers together. On the second Helm upgrade, set
    `--set-string config.multipartState.valkey.stateV2Writer.enabled.value=true`.
    Helm supplies the
   `VALKEY_MPU_STATE_V2_WRITER=true` to every replica; the gateway derives the
   fixed internal protocol capability. The first state-v2 writer atomically
   initializes Valkey `mpu:writer-version`;
   later replicas verify it. Drain or abort state-v2 MPUs before rollback.
4. Inventory KDF parameters before lowering decrypt limits, then deploy the new
   limit uniformly across all replicas.
5. Do not backend-move, copy, or rename objects written by this release. Use
   gateway `CopyObject` or GET-through-gateway -> PUT-through-gateway so the
   location binding is regenerated.

See [`docs/MIGRATION.md`](docs/MIGRATION.md) for the required coordinated
upgrade and rollback procedures.

### Security

- **V1.0-SEC-44 SigV2 hardening:** SigV2 is now disabled by default. Existing
  clients must explicitly opt in while migrating to SigV4; see the SigV2
  compatibility warning above. Enabled SigV2 requests now authenticate
  routing-sensitive S3 subresources.

- **V1.0-SEC-43 non-streaming SigV4 payload integrity:** concrete signed
  payloads are hashed and verified before downstream dispatch; mismatches are
  rejected atomically while `UNSIGNED-PAYLOAD` remains compatible.

- **V1.0-SEC-42 object location binding:** New writes bind ciphertext to their
  gateway bucket/key location; legacy objects remain readable, but backend-
  native moves fail authentication. Use gateway `CopyObject` or
  GET-through-gateway -> PUT-through-gateway rewriting for migration. See
  `docs/MIGRATION.md`.

- **V1.0-SEC-37 authenticated chunked completeness:** New chunked v2 objects
  authenticate their exact data-chunk count and plaintext size with a terminal
  record, and unknown manifest versions fail closed. V1 chunked objects remain
  readable for compatibility but are classified as `class_e_chunked_v1` and
  require GET-through-gateway -> PUT-through-gateway re-encryption; no external
  discovery tooling is required. Deployments must drain v1-only readers before
  enabling v2 writers; once v2 objects exist, rollback is allowed only to a
  release that understands v2.

- **V1.0-SEC-38 nonce-safe encrypted multipart uploads:** Encrypted multipart
  uploads now immutably claim the first content submitted for each part number.
  Identical `UploadPart` and `UploadPartCopy` retries remain safe and return
  the original ETag; changed replacements return `409 OperationAborted` and
  require aborting the upload. Completed-object manifest and ciphertext formats
  remain compatible. Legacy in-flight encrypted MPUs are abort-only after a
  coordinated rollout; drain or abort them before deploying or rolling back to
  a version-1 writer. Helm upgrades must first scale the old deployment to one
  replica and wait for that rollout to complete, then upgrade the image with
   `--set-string config.multipartState.valkey.stateV2Writer.enabled.value=true`.
   Helm supplies the
  `VALKEY_MPU_STATE_V2_WRITER=true`; the gateway derives the fixed internal
  protocol capability. The first state-v2 writer atomically initializes
  `mpu:writer-version`; later replicas verify it.
  Readiness remains `503` for a missing or incompatible capability. See
  `docs/RUNBOOK.md`.

- **V1.0-SEC-39 bounded KDF decrypt costs:** Password-envelope and metadata KDF
  parameters are validated against hard bounds and configurable operational
  decrypt limits at every decrypt boundary. The defaults preserve supported
  data (`PBKDF2 <= 2,000,000`, Argon2id `time <= 10`, `memory <= 65,536 KiB`,
  `threads <= 255`); lowering a limit can make existing objects unreadable.
  Inventory and rewrite above-limit objects, then roll limits out uniformly as
  documented in `docs/MIGRATION.md`.

- **V1.0-SEC-40 presigned-signature redaction:** Access logs and tracing always
  redact SigV2 and SigV4 presigned signatures.

- **V1.0-SEC-41 SigV4 streaming payload verification:** Supported AWS SigV4
  streaming payload modes now verify the seed, every chunk and terminal
  signature, trailers, and trailer checksums before backend clients or object
  state are mutated. Decoded verified payloads are atomically spooled with
  bounded memory; malformed framing and unsupported modes are rejected.

- **Security scan integer-boundary hardening:** Protocol and metadata-derived
  numeric values are now range-checked before narrowing conversions across
  chunked ranges, MPU state, streaming payloads, and trailer checksums. CRC-32
  checksums now use canonical big-endian encoding.

### Added

- Optional, default-disabled authorized `CreateBucket` passthrough with a global
  gate and scoped explicit `create` permission, plus independently scoped
  explicit `DeleteBucket` permission; `rw` does not imply bucket management access.

- Configurable KDF decrypt limits in YAML, environment variables, and Helm:
  `encryption.kdf.decrypt_limits.pbkdf2.max_iterations` and
  `encryption.kdf.decrypt_limits.argon2id.{max_time,max_memory,max_threads}`.

- **`gateway_kms_reauth_total`** counter, labelled by provider, auth method and
  outcome. Token recovery was previously silent. The first sample is the startup
  login; a sustained rate above that means tokens are dying early.

- **KMS outage and token-revocation regression tests.** `mockBaoServer` now
  models a whole-server outage (every path 5xxs, login included) and per-token
  expiry, covering recovery after an outage, recovery from a revoked token while
  the server is healthy, and re-login coalescing under concurrent load.

### Security

- **V1.0-AUTH-2:** Add per-credential bucket scopes and read-only/read-write authorization.
- Restrict bucket lifecycle operations to explicit credential grants and filter ListBuckets responses by effective scope.
- Fail closed on ambiguous route/query shapes: non-empty subresource selectors, mixed selectors, and parentless parameters can no longer fall through to generic CreateBucket/DeleteBucket handling, and `x-id` can accompany but never identify an operation.
- CopyObject and UploadPartCopy now parse and authorize source and destination buckets inside the handlers before any backend client acquisition, independent of middleware ordering.

### Fixed

- **Retryable `PutObject` bodies (ADR 0010):** A chunked-encrypted upload hands
  `PutObject` a streaming ciphertext reader, which is not an `io.Seeker`. The AWS
  SDK rewinds the request body before a retry, so on that path every retryable
  backend failure aborted with `failed to rewind transport stream for retry,
  request stream is not seekable` instead of being retried, leaving the backend
  retry policy inert on the one path that carries every ordinary write. A
  transient backend `500` therefore surfaced to the client as a hard error;
  against Backblaze B2 this was measured at roughly 3% of uploads. `PutObject`
  bodies of known length now go through the same bounded `SeekableBody` wrapper
  `UploadPart` already uses, capped by `server.max_part_buffer`, so the SDK can
  replay them. A declared `Content-Length: 0` counts as a known length: it was
  previously indistinguishable from an absent header, which sent a valid
  zero-byte upload down the unknown-length streaming path. Bodies of genuinely
  unknown length keep the streaming path unchanged. As a
  consequence of the body becoming seekable, these requests now also carry
  `Content-MD5` and a signed payload rather than `UNSIGNED-PAYLOAD`. Added unit
  coverage for the rewind contract in both directions and a
  `PERF2_Retry_503_ChunkedPut` conformance case — the existing retry conformance
  tests all ran with chunking disabled, which yields a seekable body and never
  exercised rewind-on-retry.
- **Documentation corrections (V1.0-AUTH-2):**
  - Removed obsolete "Client Credentials Mode" section from Helm chart README and replaced it with a note that the gateway uses its own backend identity (ADR-0012).
  - Corrected `docs/ARCHITECTURE.md` and `docs/DEPLOYMENT.md` to describe `PROXIED_BUCKET` as a global restriction that intersects with credential scope, not a per-credential field.
  - Fixed malformed YAML indentation in `README.md`, `docs/S3_CLI_TOOLS.md`, and `config.yaml.example` for `auth.credentials` examples.
- **Lint fixes (V1.0-AUTH-2):** Fixed unchecked `watcher.Close()` errors in `internal/config/config.go` hot-reload code and empty-branch warnings in `internal/api/auth.go`.

- **OpenBao/Vault adapter never recovered from a token that died early.** The
  `LifetimeWatcher` was created without a `RenewBehavior`, and the zero value is
  `RenewBehaviorIgnoreErrors`, under which a failed `renew-self` does not close
  `DoneCh`. Since re-login was driven solely by `DoneCh`, a token revoked or
  expired ahead of its lease left the adapter answering every
  `WrapKey`/`UnwrapKey`/`HealthCheck` with `403 permission denied` for up to a
  full lease period — an hour under a typical `token_ttl=1h`. Nothing else
  retried either, because `classifyError` maps 403 to `ErrProviderUnavailable`,
  which `RetryingKeyManager` treats as permanent. In Kubernetes the pod stayed
  `Running` and unready, so recovery required a manual restart.

  The watcher now uses `RenewBehaviorErrorOnErrors`, so a failed renewal
  re-logs-in instead of idling out the lease, and any request rejected with
  401/403 triggers an on-demand re-login and one retry — recovery no longer
  waits on the lease clock. Both paths are storm-bounded, which is load-bearing:
  under `IgnoreErrors` the watcher busy-loops on `renew-self` (measured 44,097
  requests in 7s), and answering every prompt failure with a login is worse
  still because each one mints server state (21,741 logins in 3s from a role
  granted `lookup-self` but not `renew-self`). Concurrent 403s coalesce into one
  re-login, a lease that was never renewable backs off exponentially, and every
  login attempt on every path is floored at one per second — keyed on attempts,
  not successes, so it holds when the login itself is what is failing. `token`
  auth is exempt; the operator owns that credential's lifecycle.

### Changed

- The project now requires Go 1.27.0; builder images use Go 1.27.

- Unit-test and FIPS unit-test CI commands now use a 20-minute Go test timeout,
  with a 45-minute GitHub Actions job limit, matching the project's test target
  and preventing the default job timeout from terminating the suite.

- `make security-scan` now runs `govulncheck` through the module toolchain,
  ensuring it uses the Go version declared by `go.mod`.

- HSM-tagged test and vet jobs are disabled because the PKCS#11 provider remains
  a non-functional skeleton. They will return when a supported provider fixture
  is available.

### Dependencies

- Updated the AWS SDK for Go v2 module family and Smithy dependencies.
- Updated `github.com/minio/minio-go/v7` to v7.3.0,
  `github.com/sirupsen/logrus` to v1.10.1,
  `github.com/stretchr/testify` to v1.12.1, and `golang.org/x/crypto` to v0.55.0.
- Updated Helm used in CI to v4.2.4.

## [0.11.10] — 2026-08-11

### Added

- **Issue #236 copy-path regression coverage:** Added provider-agnostic Tier 2
  tests for AWS CLI server-side copies, chunked self-contained encryption,
  legacy encryption, encrypted metadata blobs, explicit `REPLACE` metadata
  directives, and `UploadPartCopy` after multipart completion. These tests
  verify standard metadata and plaintext integrity across the remaining copy
  paths instead of relying only on direct `PutObject` coverage. The chunked
  self-contained flow also verifies the source object's direct GET response
  before copying, ensuring browser and presigned downloads restore
  `Content-Type`, `Cache-Control`, and `Content-Disposition` rather than
  exposing the backend ciphertext headers.

- **External-provider conformance hardening:** Added bounded request contexts
  to compatibility and multipart helpers so stalled provider responses fail
  with a useful timeout instead of consuming the entire test run. Added a
  lower-cost legacy KDF fixture for the fallback MPU upgrade test so it checks
  compatibility without imposing production PBKDF2 cost on every external run.

### Security

### Fixed

- **Backblaze and Wasabi conformance capability declarations:** Corrected the
  external-provider matrix to skip unsupported Backblaze object tagging and
  AWS Go SDK compatibility checks, and unsupported Wasabi Object Lock checks.
  Provider-specific S3 compatibility assertions now tolerate restricted
  account permissions, provider-reported bucket locations, and `405` CORS
  preflight responses.

- **Chunked copy metadata restoration (issue #236):** Chunked decryption now
  reconstructs the client-visible `Content-Type`, `Cache-Control`, and
  `Content-Disposition` values before `CopyObject` re-encrypts the destination.
  This prevents production-shaped self-contained chunked copies from falling
  back to `application/octet-stream` or dropping cache and disposition headers.

- **Encrypted metadata-blob copy preservation (issue #236):** Client-visible
  standard headers remain available outside the encrypted metadata blob so
  copy operations can inherit them without reading the source body.

### Changed

### Removed

### Dependencies

- Updated the AWS SDK for Go v2 module family and related Smithy dependencies.
- Updated AWS SDK for Go v2 core, config, credentials, S3, and transitive service
  modules, including `service/s3` from v1.107.0 to v1.107.1.

## [0.11.9] — 2026-08-10

### Added

- **Client traffic observability (issue #230):** Added
  `s3_client_requests_total{operation,bucket,status_code}` and
  `s3_client_bytes_total{bucket,direction}` with bounded bucket labels and
  exact-once route accounting. Client byte metrics count actual application
  bytes, including decoded AWS streaming uploads and successful partial/range
  writes, without counting SDK retries or internal copy traffic. Completed
  semantic operation/error parity for passthrough and Object Lock routes,
  distinguished CopyObject and UploadPartCopy operations, and preserved all
  existing metric schemas. Added response-writer interface, partial-write,
  streaming, retry, cardinality, passthrough, Object Lock, and internal-copy
  regression coverage, together with Helm wiring tests and per-bucket Grafana
  throughput, status, and error-ratio panels.

- **Regression coverage (issue #236):** Added provider-agnostic Tier 2 coverage
  for copying objects encrypted with the self-contained AES key manager. The
  test verifies that `Content-Type`, `Cache-Control`, and `Content-Disposition`
  survive `CopyObject` and remain available on both HEAD and GET responses,
  ensuring the completed metadata fix does not regress on the copy path.

- **Changelog-backed GitHub Release notes (issue #243):** Release automation now publishes
  the matching version section from `CHANGELOG.md` as the GitHub Release notes,
  with validation for missing, empty, or duplicate entries and a link back to
  the full changelog. Added a local-only backfill script that previews updates
  for existing releases and supports explicitly applying changes to all
  releases or a selected version.

### Security

### Fixed

- **Standard object metadata restoration (issue #236):** Completed the
  standard metadata fix for the non-chunked self-contained key-management path.
  `Content-Type` is now persisted alongside `Cache-Control` and
  `Content-Disposition`, and HEAD responses apply restored plaintext metadata
  after backend ciphertext headers so `application/octet-stream` cannot
  overwrite the original content type. Copy operations use metadata returned
  by source decryption, preserving the same values when encrypted objects are
  copied.

### Changed

### Removed

### Dependencies

- Migrated the key-manager retry dependency to
  `github.com/cenkalti/backoff/v7` while preserving existing retry behavior.
- Updated the AWS SDK for Go v2 S3 module to v1.107.0 and
  `github.com/aws/smithy-go` to v1.27.7.
- Updated Testcontainers Go and its MinIO and Redis modules to v0.44.0.
- Refreshed the Go module graph, including transitive Docker, OpenTelemetry,
  and system utility dependencies.

## [0.11.8] — 2026-08-06

### Added

- **Valkey health outage conformance coverage (issue #232):** Added provider-
  agnostic Tier 2 coverage for `gateway_mpu_valkey_up` transitions from healthy
  to unhealthy when the shared Valkey endpoint becomes unavailable. The test
  covers both single-gateway and two-gateway configurations.

- **V1.0 implementation planning:** Added implementation plans for the
  authentication, observability, and S3 workstreams in `docs/plans/`, along
  with their related issue-tracker entries.

- **OpenBao / HashiCorp Vault Transit documentation:** Documented the Transit
  KMS adapter, including token, AppRole, and Kubernetes authentication, TLS,
  health checks, and key rotation configuration.

### Security

### Fixed

- **Versioned MPU manifest deletion (issue #240):** Object and batch deletes now
  inspect primary-object metadata before attempting companion manifest cleanup,
  avoiding unnecessary manifest operations for ordinary objects. Encrypted MPU
  manifests are resolved with `HEAD` and deleted by their exact version ID when
  supported, preventing an extra delete marker on versioned backends. Added unit
  and provider-agnostic conformance coverage.

- **Passthrough ranged GETs (issue #242):** Ranged reads of unencrypted
  passthrough objects now forward the requested range to the backend and stream
  the already-sliced response without applying the absolute range a second
  time. This fixes `416 InvalidRange` responses for ranges starting at a
  nonzero offset, including the ranged reads used by restic restores. Added
  unit and multi-provider conformance coverage.

- **Standard object metadata preservation (issue #236):** Encrypted objects now
  preserve and restore `Content-Type`, `Cache-Control`, and `Content-Disposition`
  across direct `PutObject`, `CopyObject`, and multipart uploads. Copy operations
  inherit source metadata unless the destination request explicitly overrides it,
  while multipart initiation maps these values to the backend's native S3 object
  fields so they survive completion. The metadata remains intact through chunked,
  legacy, fallback, and compacted encryption formats, and HEAD/GET responses
  expose the original values, including through the Signature V4 forwarding path.
  Added unit and provider-agnostic conformance coverage for direct writes, copies,
  and completed multipart uploads.

### Changed

### Removed

### Dependencies

- Updated the AWS SDK for Go v2 monorepo, including `service/s3` to v1.106.5,
  and `github.com/aws/smithy-go` to v1.27.6.
- Updated `github.com/redis/go-redis/v9` to v9.22.0.
- Updated OpenTelemetry modules to v1.45.0 and the HTTP instrumentation to
  v0.61.0.
- Updated gRPC to v1.83.0 and related generated API modules.

## [0.11.7] — 2026-07-27

Version `0.11.6` was built by CI but its release and tag were removed after
the release pipeline failed. The release was skipped because the container
build exposed a high-severity gRPC vulnerability in `google.golang.org/grpc`
v1.81.1; the dependency is now updated to v1.82.1 in this release.

### Added

- **Real rclone ncdu benchmark (issue #216):** Added a manually-run,
  TTY-backed benchmark that executes the real `rclone ncdu` client against
  both the direct backend and the gateway. It records scan duration, object
  counts, and size-cache metrics across registered providers, with optional
  NDJSON output. The benchmark is isolated behind the
  `conformance,benchmark_rclone_ncdu` build tags and is documented in
  `docs/TESTING.md`.

- **Disable-encryption listing conformance coverage (issue #216):** Added a
  provider-agnostic Tier 2 test verifying that both ListObjects v1 and
  ListObjectsV2 expose the exact plaintext size for objects in a bucket using
  `disable_encryption`.

### Security

- **System endpoint prefix authorization:** Requests to paths such as
  `/metrics-tenant/object` no longer bypass single-bucket authorization. Only
  exact health, readiness, liveness, and metrics endpoint paths are treated as
  system endpoints.

### Fixed

- **Full-object encrypted range reads:** Requests covering the complete
  plaintext object now bypass ciphertext range optimization and use the full
  fetch/decrypt path. Backend ciphertext length is treated as authoritative
  when persisted plaintext-size metadata is stale, preventing range-reader
  failures for common `bytes=0-` requests.

- **AWS chunked encrypted multipart uploads (issue #228):** `UploadPart` now
  decodes `STREAMING-*` AWS chunked request bodies before both encrypted and
  plaintext multipart processing. This prevents chunk framing from being
  interpreted as payload and avoids encrypted parts being reduced to AEAD
  overhead only. Added encrypted, plaintext, and malformed-body regression
  coverage.

- **Continuous Valkey health metric (issue #232):**
  `gateway_mpu_valkey_up` now receives an immediate startup probe and periodic
  health updates, including failure and recovery transitions. The probe has a
  one-second timeout, an idempotent shutdown path, and a configurable
  `VALKEY_HEALTH_CHECK_INTERVAL` with a 30-second default.

- **Bypass-bucket listing efficiency (issue #216):** ListObjects now skips
  size-cache lookups, MPU manifest checks, and fallback `HeadObject` requests
  for buckets matched by `disable_encryption`, because their backend sizes are
  already plaintext sizes. The runbook now explicitly warns that enabling
  fallback HEADs without persistent Valkey or KeyDB can cause one backend HEAD
  request per uncached object on every cold listing.

### Changed

### Removed

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2` and related modules.
- Updated `github.com/ovh/kmip-go` to v0.9.2.
- Updated `github.com/prometheus/client_golang` to v1.24.1.
- Updated the Helm Valkey dependency to approximately v0.11.0.
- Updated the GitHub Actions `actions/setup-python` action to v7.

## [0.11.5] — 2026-07-18

### Added

- **Large-list enumeration benchmark (issue #216):** Added a manual benchmark
  for comparing direct backend and gateway `ListObjectsV2` performance across
  local and configured external providers, including warm-cache, cold-cache,
  fallback-HEAD, and translation-disabled scenarios.

### Security

### Fixed

- **Bounded-memory ranged encrypted MPU GETs (issue #219):** Ranged reads of
  encrypted multipart objects now decrypt and stream one AEAD chunk at a time
  instead of buffering the complete ciphertext range and accumulated plaintext.
  This prevents concurrent large downloads from exhausting gateway memory while
  preserving plaintext range mapping, response headers, and authentication
  failure handling.

### Changed

### Removed

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2/service/s3` from v1.105.1 to v1.105.2.
- Updated `github.com/aws/smithy-go` from v1.27.3 to v1.27.4.
- Updated the GitHub Actions `actions/setup-go` action to v7.

## [0.11.4] — 2026-07-14

Release 0.11.3 was skipped as it was built with a potential Buffer Overflow.

### Added

- **MinIO Go multipart conformance coverage:** Added an end-to-end multipart
  upload test using `minio-go`'s `NewMultipartUpload`, `PutObjectPart`, and
  `CompleteMultipartUpload` APIs. The test runs against all multipart-capable
  conformance providers and covers the client behaviour that strips quotes from
  part ETags.

### Security

### Fixed

- **Encrypted MPU copy ranges:** `UploadPartCopy` now decrypts only the
  requested plaintext range when copying from an encrypted multipart-upload
  source, instead of buffering the complete source object. This avoids the
  legacy copy-source size cap for large encrypted MPU objects and preserves
  correct range semantics.

- **Decrypted object sizes:** GET, HEAD, and listing paths now report accurate
  plaintext sizes for legacy AEAD and chunked-encrypted objects, including
  objects with short final chunks, missing size metadata, or stale persisted
  size metadata. Optimized encrypted range requests are also clamped to the
  actual ciphertext length.

- **Multipart ETag compatibility:** `CompleteMultipartUpload` now accepts both
  quoted and unquoted ETags emitted by compatible clients such as `minio-go`,
  validates the value, and canonicalizes it to the quoted form before backend
  processing. This resolves `Invalid ETag format` failures during multipart
  uploads.

- **Encrypted MPU manifest visibility (issue #217):** Client-facing
  `ListObjects` responses no longer expose gateway-owned `.mpu-manifest`
  companion objects. This prevents synchronization tools such as `rclone`
  from treating required encryption metadata as ordinary user objects and
  deleting it. GET failures caused by a missing MPU manifest now return a
  dedicated diagnostic without exposing the internal manifest key.

### Changed

### Removed

### Dependencies

- Updated the AWS SDK for Go v2 monorepo, including `config` to v1.32.30,
  `credentials` to v1.19.29, `service/s3` to v1.105.1, and related AWS service
  modules.
- Updated `github.com/minio/minio-go/v7` to v7.2.1 for multipart conformance
  coverage and client compatibility verification.
- Updated the Helm test and release workflows to use Helm v4.2.3.

## [0.11.0] — 2026-07-09

### Added

- **V1.0-KMS-3 — OpenBao / HashiCorp Vault Transit KeyManager adapter**:
  Envelope encryption via the Transit secrets engine (`transit/encrypt` /
  `transit/decrypt`); the KEK stays non-exportable in the server. Registered
  under the provider names `openbao`, `openbao-transit`, `vault`, and
  `vault-transit` (the Transit API is identical across OpenBao and Vault).
  Supports `token`, `approle`, and `kubernetes` auth methods with an
  in-process token-renewal goroutine (LifetimeWatcher + re-login on
  expiry/revocation — no sidecar required). Implements `RotatableKeyManager`:
  rotation drives the server-side `transit/keys/<key>/rotate` RPC and the
  gateway follows the server's `latest_version`. `HealthCheck` probes
  `auth/token/lookup-self` so an expired token is detected (resolves
  GAP-KMS3-3, which `sys/health` alone could not) and that the configured
  Transit key exists and is readable (`404 → ErrKeyNotFound`), so a wrong
  `key_name` or missing key-read policy cannot report a "healthy but broken"
  data plane. Builds under `-tags=fips`. Files:
  `internal/crypto/keymanager_openbao.go`, `internal/api/crypto_factory.go`,
  `internal/config/config.go`.

- **ListObjects plaintext size translation (V1.0-S3-3):** New `SizeCache` index
  mapping (bucket, key) → plaintext size, backed by a Valkey hash per bucket.
  `handleListObjects` resolves ciphertext sizes through a three-phase pipeline:
  1. existing `maxKeys<=10` HEAD path (unchanged), 2. Valkey `HMGET` batch
  lookup (single round-trip), 3. opt-in bounded concurrent HEAD fallback
  (`list_size_translate.fallback_head_enabled`). The write-through index is
  populated by `PutObject`, `CompleteMultipartUpload`, and `CopyObject`; evicted
  by `DeleteObject` and `DeleteObjects`. All cache operations are fail-soft:
  Valkey errors degrade to ciphertext sizes without 5xx. Three new Prometheus
  metrics: `list_size_cache_hits_total`, `list_size_cache_misses_total`,
  `list_size_fallback_head_total`. New config stanza `list_size_translate`
  with `enabled`, `fallback_head_enabled`, `fallback_head_concurrency`,
  `fallback_head_timeout`.

### Security

### Fixed

- **Key rotation now survives the KMS decorator stack.** The retry, circuit
  breaker, and DEK-cache decorators exposed only the `KeyManager` method set, so
  the admin rotation API's `km.(RotatableKeyManager)` assertion failed (and
  `/admin/kms/rotate/*` returned "rotation not supported") whenever any KMS
  decorator was enabled — affecting every rotatable adapter (Cosmian,
  self-contained AES, memory, OpenBao). The decorators now conditionally forward
  `RotatableKeyManager` to the wrapped adapter
  (`internal/crypto/keymanager_decorator_rotation.go`).

### Changed

### Removed

### Dependencies

- Add `github.com/openbao/openbao/api/v2` v2.6.0 (MPL-2.0) for the OpenBao/Vault
  Transit KeyManager adapter.
- Updated `github.com/aws/aws-sdk-go-v2` monorepo (v1.42.0 → v1.42.1,
  `config` v1.32.25 → v1.32.29, `credentials` v1.19.24 → v1.19.28,
  `service/s3` v1.104.0 → v1.105.0).
- Updated `github.com/aws/smithy-go` to v1.27.3.
- Updated `golang.org/x/crypto` to v0.54.0.
- Updated `golang.org/x/sys` to v0.47.0.
- Updated `golang.org/x/perf` digest to `82a0b07`.
- Removed unused `github.com/cenkalti/backoff/v6` direct dependency (v5 remains
  in use).
- Go module directive updated to 1.26.5.

## [0.10.2] — 2026-06-26

### Added

### Security

- **V1.0-SEC-30 — Security audit 2026-06-23 remediation**:
  (A) Fix `/metrics` path-prefix authentication bypass — exact-match
  system endpoints only (`internal/api/auth_middleware.go`).
  (B) Replace HKDF-Extract state-encryption key with a random state DEK
  wrapped by the existing KeyManager (envelope pattern); no password
  derivation on the MPU hot path; V1 legacy key retained for 7-day
  backward-compatible decrypt (`internal/mpu/state.go`,
  `cmd/server/main.go`).
  (C) Fail-closed Valkey state decryption — AEAD failure no longer
  silently falls back to plaintext; new opt-in
  `allow_legacy_plaintext_state` flag for one-time migration
  (`internal/mpu/state.go`, `internal/config/config.go`).

### Fixed

- **Bucket-level trailing-slash 404 (restic / MC / minio-go)** — S3 clients
  that address bucket-level operations with a trailing slash
  (`HEAD /bucket/`, `PUT /bucket/`, `GET /bucket/?list-type=2`, …) received
  HTTP 404 "The specified bucket does not exist" because gorilla/mux's
  `/{bucket}` route template does not match `/{bucket}/`. The new
  `StripBucketTrailingSlash` middleware normalises single-segment paths
  from `/<bucket>/` to `/<bucket>` before route matching; multi-segment
  paths (`/<bucket>/<key>/`) are preserved because S3 keys may end with
  `/`. Fixes #198 ("Restic: The specified bucket does not exist").

### Changed

- **Valkey state encryption now requires a KeyManager.** Deployments
  with `encrypt_state: true` and no `key_manager` configured will fail
  to start. In password-only mode, the `PasswordKeyManager` wraps the
  state DEK automatically (one-time PBKDF2 cost at startup, not
  per-call). Set `encrypt_state: false` to disable state encryption.

### Removed

### Dependencies

## [0.10.1] — 2026-06-23

### Added

- **V1.0-CONFIG-1 — Per-bucket encryption bypass + flat ENV policy config**:
  `PassthroughEngine` (no-op encryption) for buckets marked with
  `disable_encryption: true` in policy; HTTP 409
  `EncryptionConfigurationMismatch` is returned when a client tries to PUT
  an already-encrypted object into a bypass bucket. All `PolicyConfig` fields
  are now configurable via indexed environment variables (`GW_POLICY_N_*`)
  without any policy YAML files — hot-reload resets and reloads from both
  file and environment sources on every SIGHUP. Startup emits a warning for
  each policy with `disable_encryption: true`. Conformance tests cover
  round-trip, at-rest plaintext verification, mixed bypass/encrypt buckets,
  ENV-only policy loading, conflict rejection, and HTTP 409 responses.
  See `docs/plans/V1.0-CONFIG-1-plan.md`.

### Fixed

- **Harbor ListObjects blob-size regression**: legacy single-PUT
  chunked-encrypted objects written before `MetaOriginalSize` was persisted
  exposed ciphertext sizes in small `ListObjects(max-keys=1)` stat-style
  listings (used by Docker Distribution as a `HeadObject` fallback).
  `handleListObjects` now translates object sizes to plaintext by looking
  up object metadata, matching the size-derivation logic already used by
  `HeadObject`. Keeps normal large listings fast while fixing Harbor
  compatibility for legacy encrypted blobs.

- **README Docker examples used stale credential env var names**
  (PR #195): the `docker run` snippets still referenced the pre-v0.8 names
  `GW_ACCESS_KEY_N` / `GW_SECRET_KEY_N` instead of the current
  `GW_CRED_N_ACCESS_KEY` / `GW_CRED_N_SECRET_KEY`. Only documentation
  changed — the variables the gateway reads have been `GW_CRED_*` since
  V1.0-AUTH-1.

### Dependencies

- Updated AWS SDK Go v2 monorepo to v1.104.0.
- Updated `github.com/cenkalti/backoff/v5` to v6.
- Updated `github.com/moby/moby/api` to v1.55.0.
- Updated `golang.org/x/perf` digest to 9e4b9dd.
- Updated Helm release valkey to ~0.10.0.
- Updated dependency helm to v4.2.2.
- Updated `actions/checkout` action to v7.
- Updated `github.com/redis/go-redis` to v9.21.0.
- Updated `testcontainers-go` monorepo to v0.43.0.

## [0.10.0] — 2026-06-09

### ⚠️ Breaking ⚠️

- **Built-in compression removed (V1.0-MAINT-2)**: The `compression` config
  stanza, `CompressionEngine`, compression metadata constants, and
  decompression-bomb guard are removed. All `NewEngine*` constructors and
  `NewEngineWithOpts` no longer accept a `compressionEngine` parameter.
  Users who need compressed+encrypted objects should compose with
  [s4](https://github.com/abyo-software/s4) before the gateway:

  ```
  client → s4 → s3-encryption-gateway → storage
  ```

  **Migration**: objects stored with `x-amz-meta-compression-enabled: true`
  must be re-uploaded (decrypt via old gateway version, re-upload
  uncompressed) before upgrading. See `docs/MIGRATION.md`.

- **`s3eg-migrate` offline migration tool removed (V1.0-CLI-2)**: The
  gateway-bypassing `s3eg-migrate` binary (batch re-encryption,
  `BackfillLegacyNoAAD`, KDF migration) is replaced by the read-only
  `s3eg-cli` audit tool. Re-encrypt legacy objects through the gateway
  using any standard S3 client:

  ```
  aws s3 cp s3://bucket/key - --endpoint-url $GATEWAY | \
    aws s3 cp - s3://bucket/key --endpoint-url $GATEWAY
  ```

  The gateway decrypts on GET via fallback paths and re-encrypts on PUT with
  current parameters. `s3eg-migrate` is retained as a deprecation shim.
  See `docs/MIGRATION.md` and `docs/S3_CLI_TOOLS.md`.

### Added

- **V1.0-KMS-1 — KMS Production Readiness**: Retry-with-backoff decorator
  (`RetryingKeyManager`), circuit-breaker decorator
  (`CircuitBreakerKeyManager`) with three-state fail-fast, DEK unwrap cache
  (`CachingKeyManager`) using true LRU with hit-time reordering, and periodic
  health-check goroutine. Four new Prometheus metrics:
  `gateway_kms_dek_cache_hits_total`, `gateway_kms_dek_cache_misses_total`,
  `gateway_kms_circuit_breaker_state`, `gateway_kms_retry_attempts_total`.
  KMS outage degraded-mode runbook section in `docs/RUNBOOK.md`.
  See `docs/plans/V1.0-KMS-1-plan.md`.

- **V1.0-S3-1 — ACL and Lifecycle Header Passthrough**: `PutObject` and
  `CreateMultipartUpload` now forward ACL inline headers
  (`x-amz-acl`, `x-amz-grant-*`) to the backend. Lifecycle headers
  (`x-amz-storage-class`, `x-amz-website-redirect-location`,
  `x-amz-server-side-encryption-*`, `x-amz-object-lock-*`) are passed through
  on PUT operations. Updated inline header passthrough feature matrix in
  `docs/S3_API_IMPLEMENTATION.md`. See `docs/plans/V1.0-S3-1-plan.md`.

- **V1.0-COMPAT-1 — SDK/Tool Compatibility Matrix**: Automated smoke tests for
  AWS SDK Go v2, boto3, awscli, s5cmd, rclone, and minio-py against all local
  providers. Published `docs/SDK_COMPATIBILITY.md` with pass/fail and caveats.
  CI `compat-matrix` job added to conformance workflow.
  See `docs/plans/V1.0-COMPAT-1-plan.md`.

- **V1.0-PERF-1 — Scale & Throughput Guidance**: Named load profiles
  (`make test-load-smoke`, `test-load-spike`, `test-load-high-throughput`)
  and `bench-load-capture` for all four profiles. Shipped tuned HPA overlay
  (`examples/values-hpa-tuned.yaml`) and KEDA `ScaledObject` example
  (`examples/values-keda-example.yaml`). Published `docs/SCALING.md` with
  empirical sizing tables, HPA configuration guidance, graceful-shutdown
  formulae, and three gateway SLOs (availability 99.9%, p99 latency 500ms,
  throughput 80% of linear). Load profile corpus committed under
  `docs/perf/v1.0-perf-1/`. Updated `docs/PERFORMANCE.md` with cross-reference
  and `docs/perf/v0.6-qa-1/slo-summary.md` with v1.0 SLO section.
  See `docs/plans/V1.0-PERF-1-plan.md`.

- **V1.0-OPS-1 — Supply-chain & Publishing**: Multi-arch images (linux/amd64,
  linux/arm64) published to Docker Hub via docker buildx; FIPS image
  (linux/amd64) published to Docker Hub with `-fips` tag suffix; SPDX-JSON
  SBOM generated by syft and attached to GitHub release assets; cosign keyless
  OIDC attestation on Docker Hub image digest (SLSA provenance); Artifact Hub
  annotations added to Chart.yaml; Artifact Hub annotation CI gate added to
  helm-test.yml; `make docker-buildx` and `make sbom` targets added for local
  developer parity. See `docs/plans/V1.0-OPS-1-plan.md`.

- **V1.0-ECOSYS-1 — Additional Backends via Shims**: New `backend.type`
  discriminator (`s3`, `gcs`, `azure`) with config validation and env-var
  wiring. GCS shim (`gcsClient`) with automatic metadata key lowercasing,
  32-part multipart-upload limit, and `CopyObject` LastModified fallback.
  Azure shim (`azureClient`) with metadata size/key validation (8 KiB limit),
  `BlobNotFound` → `NoSuchKey` mapping, and ObjectLock `NotImplemented` stubs.
  Test providers for GCS (external, gated by env vars) and Azure/Azurite
  (Testcontainers). Published `docs/BACKENDS.md` with per-backend caveat
  tables. Compile-time `var _ Client = ...` assertions verify all shims
  satisfy the S3 client interface. See `docs/plans/V1.0-ECOSYS-1-plan.md`.

- **V1.0-CLI-2 — Gateway-Aware Audit Tooling (`s3eg-cli`)**: New read-only
  audit binary with three sub-commands (`inspect`, `verify-key`,
  `list-algorithm`). Replaces the removed `s3eg-migrate` offline migration
  tool. Re-encryption now uses the GET-through-gateway → PUT-through-gateway
  pattern. Adds `encryption.allow_unmarked_no_aad_fallback` config flag
  (default false) for controlled no-AAD recovery. `s3eg-migrate` retained as
  a deprecation shim. See `docs/plans/V1.0-CLI-2-plan.md`.

- **Harbor integration guide**: Published `docs/integrations/harbor.md` with
  required storage configuration (`disableredirect: true` in Helm chart,
  `redirect.disable: true` in standalone `harbor.yml`), explanation of why the
  redirect path is incompatible with the gateway, and a map of Docker
  Distribution S3 driver calls to gateway behaviour.

### Removed

- **V1.0-CLI-1 — Developer CLI (rejected)**: The proposed `presign`, `put`,
  `get`, `head` CLI commands are fully covered by existing S3-compatible tools
  (`awscli`, `s5cmd`, `mc`). No gateway-specific wrapper binary is needed.
  Superseded by `docs/S3_CLI_TOOLS.md` and V1.0-CLI-2.

### Fixed

- **KMS-1 LRU ordering and close safety**: `CachingKeyManager` LRU upgraded
  from slice-based FIFO to `container/list`-based true LRU with hit-time
  reordering. Added `sync.Once` guard on `close(stopCleanup)` for double-close
  safety. Added `closed bool` flag to `CircuitBreakerKeyManager` to prevent
  Open→Half-Open recovery after `Close()`.

- **Auth: remove `AWSSecretAccessKey` extraction from URL query parameters**:
  SigV2 secret-key extraction from `?AWSAccessKeyId=...` query parameters
  (Method 1) is no longer supported. Only presigned-URL signatures (Method 2)
  and Authorization headers (Method 3) are recognised.

- **MPU part and manifest encryption metrics**: `gateway_encrypted_object_bytes`
  and `gateway_decrypted_object_bytes` are now correctly incremented for
  multipart-upload part uploads and manifest creations.

- **`ErrNotImplemented` tightened for backend shims**: GCS and Azure shims use
  a typed sentinel error (`errors.New`), allowing callers to detect unsupported
  operations via `errors.Is`.

- **Rclone compatibility**: bumped `--s3-copy-cutoff` from 0 to 1 for rclone
  1.68 minimum compatibility.

- **KDF legacy read nil-pointer**: fixed nil-pointer dereference in
  legacy-KDF-iteration fallback path when KDF params metadata is absent.

- **Harbor/Docker Distribution encrypted MPU compatibility**: plaintext-size
  translation for HeadObject, ListObjects, and ListParts so Docker Distribution's
  size checks (`statHead`, `statList`, `validateBlob`) see the correct byte count
  instead of inflated ciphertext sizes. Added `SourceClassMPUEncrypted`
  classification so `CopyObject` and `UploadPartCopy` correctly decrypt
  MPU-encrypted sources during Harbor's `moveBlob()` staging path. ListParts
  response now always includes `IsTruncated` (even when false) to prevent a
  nil-pointer dereference in Docker Distribution's S3 driver. Fixes
  "blob invalid length" errors when Harbor pushes images through the gateway.

- **Content-MD5 for Ceph/MinIO backends**: `PutObject` and `UploadPart` now
  compute and send the legacy `Content-MD5` header when the body is seekable.
  Older S3-compatible backends (Ceph, certain MinIO versions) require this
  header; AWS SDK v2 dropped automatic MD5 computation in favour of
  `x-amz-checksum-*`.

- **Passthrough client-auth stripping**: `forwardToBackend` now unconditionally
  strips `Authorization`, `X-Amz-Content-Sha256`, `X-Amz-Date`, and
  `X-Amz-Security-Token` headers, and removes presigned query parameters
  (`X-Amz-Signature`, `X-Amz-Credential`, etc.) before forwarding. The gateway
  always re-signs with its own backend credentials. Previously, the client's
  signature (bound to the original `Host` header) was forwarded verbatim,
  causing the backend to reject authenticated passthrough requests.

- **Negative-byte Prometheus panic**: `handlePassthrough` clamps
  `resp.ContentLength` from -1 (chunked encoding, no `Content-Length` header)
  to 0 before passing to the metrics counter. `RecordHTTPRequest` guards
  against `bytes <= 0`. Prevents a Prometheus `Counter.Add` panic on chunked
  backend responses.

- **PutObject ETag and oversized Range saturation**: `PutObject` now returns
  the backend ETag so the handler can surface it in the response header.
  `applyRangeRequest` saturates the range end to `dataLen-1` when the
  requested end exceeds the object size (RFC 7233 §4.2), instead of returning
  `416 Range Not Satisfiable`. Fixes s5cmd multipart downloads which request
  default 50 MiB parts that may exceed the final object size.

### CI & Dependencies

- Go version bumped to 1.26.4; CI images updated.
- Updated `github.com/aws/aws-sdk-go-v2` to v1.42.0, `aws-sdk-go-v2/service/s3`
  to v1.103.3, `aws-sdk-go-v2/config` to v1.32.25,
  `aws-sdk-go-v2/credentials` to v1.19.24.
- Updated `github.com/aws/smithy-go` to v1.27.2.
- Updated `golang.org/x/crypto` to v0.53.0.
- Updated `golang.org/x/perf` digest to 712aea8.
- Updated `github.com/cenkalti/backoff` from v4 to v5 (v5.0.3); stale v4
  direct dependency removed from `go.mod`; retry key manager migrated to v5.
- Updated `github.com/ovh/kmip-go` to v0.9.1.
- Updated `github.com/moby/moby/api` to v1.54.2 (for Azurite Testcontainers).
- Updated `github.com/redis/go-redis/v9` to v9.20.1.
- Updated `docker/setup-qemu-action` to v4, `docker/setup-buildx-action` to v4,
  `docker/login-action` to v4, `docker/build-push-action` to v7.
- Updated `sigstore/cosign-installer` to v4.
- Updated `aquasecurity/trivy-action` to v0.36.0.
- Updated Alpine Docker base image to v3.24; runtime stage now runs
  `apk upgrade` to pull patched libraries (fixes Trivy findings for
  `libcrypto3` and `libssl3`).
- Updated Helm CLI in CI workflows to v4.2.1.
- **Fixed prerelease flag in chart-releaser workflow**: removed invalid
  `releaseNotesFile` key from `.github/cr.yaml`; added explicit
  `gh release edit --prerelease` step after chart-releaser for versions
  with pre-release suffixes (`-rc*`, `-alpha*`, `-beta*`). Makes the
  GitHub release prerelease flag deterministic rather than relying on
  GitHub's SemVer heuristics.

## [0.9.0] — 2026-05-28

### ⚠️ Repository Migration ⚠️

- **GitHub repository moved**: `kenchrcum/s3-encryption-gateway` →
  `cloud37/s3-encryption-gateway`. Update any bookmarks, CI references, and
  `go get` import paths accordingly. The Go module path is now
  `github.com/cloud37/s3-encryption-gateway`.

- **Docker image moved**: `kenchrcum/s3-encryption-gateway` →
  `cloud37io/s3-encryption-gateway`. Update any `image:` references in
  Kubernetes manifests, Helm values, and `docker pull` commands.

- **Helm chart repository moved**: `https://kenchrcum.github.io/s3-encryption-gateway/`
  → `https://cloud37.github.io/s3-encryption-gateway/`. Update your `helm repo add`
  commands and FluxCD / ArgoCD `HelmRepository` resources.

### Security

- **Auth failure audit events on all rejection paths**: `auth.failure` audit
  events are now emitted on every S3 authentication rejection path (SigV4,
  SigV2, presigned URL) as well as on admin bearer-auth failures. Provides
  complete audit coverage for authentication events in SIEM and log aggregation
  pipelines.

- **V1.0-OPS-2 — Security scanning in CI pipeline**: Added `govulncheck`
  (dependency vulnerability scanning), `gosec` (static analysis), and Trivy
  (container image scanning) to the CI pipeline. A new `.github/workflows/security.yml`
  workflow runs both `govulncheck` and `gosec` on every PR to `main` and every
  push to `main`. The `helm.yml` release workflow builds the Docker image and
  runs Trivy with CRITICAL severity blocking the release. `Makefile` updated
  with `security-scan`, `gosec`, and `trivy-scan` targets for local parity.
  Initial `gosec` triage completed: 27 G115, 3 G402, 2 G703, 3 G704, 3 G101,
  1 G404 HIGH findings suppressed with `#nosec` annotations and documented in
  `docs/security/gosec-suppressions.md`. Gosec configured with `-severity=high`
  so only HIGH findings gate CI.

### Added

- **Argon2id KDF support** (V1.0-CRYPTO-1): New selectable KDF algorithm
  `"argon2id"` as an alternative to the default `"pbkdf2-sha256"`. Uses OWASP
  2024 defaults (m=19456 KiB, t=2, p=1). FIPS builds reject argon2id at
  config validation time. Backwards-compatible: existing objects encrypted with
  PBKDF2 are transparently decrypted via `x-amz-meta-kdf-params` metadata.
  Configurable via `kdf.algorithm`, `kdf.argon2id.*` YAML keys and
  `S3GW_KDF_*` environment variables. Helm chart and `config.yaml.example`
  updated with annotated argon2id stanza. Full multipart round-trip and
  conformance tests added; all existing PBKDF2 callers migrated to the new
  options API.

- **Valkey at-rest encryption for multipart-upload state** (V1.0-CRYPTO-2):
  All `UploadState` blobs persisted in Valkey are now encrypted with
  AES-256-GCM using a dedicated key derived via HKDF-SHA256. The encryption
  password is sourced from `VALKEY_ENCRYPTION_PASSWORD` (or falls back to the
  main `ENCRYPTION_PASSWORD` with a distinct salt). Backwards-compatible:
  plaintext blobs are read via a transparent fallback and expire naturally via
  TTL. Configurable via `multipart_state.valkey.encryption_password_env` and
  `encrypt_state`. Helm chart, schema, deployment template, and runbook
  (`docs/RUNBOOK.md`) fully updated.

- **Object metadata encryption** (V1.0-CRYPTO-3): All S3 object metadata values
  (e.g. user-supplied `x-amz-meta-*` headers) are now optionally encrypted
  at rest using AES-256-GCM with a dedicated metadata key. The `MetaEncrypted`
  marker is preserved outside the encrypted blob so the gateway can detect
  encrypted objects on `HEAD` and `GET` responses. Configurable via
  `crypto.metadata_encryption.key` / `METADATA_ENCRYPTION_KEY` environment
  variable. Mutual-exclusion validation prevents misconfiguration.
  Full metadata encryption round-trip, tamper-detection, and configuration
  validation tests included.

- **Turnkey dashboards and alerting** (V1.0-OBS-1): Grafana dashboard (8 rows,
  33 panels) and PrometheusRule (10 alert rules) now ship as opt-in Helm resources
  (`monitoring.grafana.dashboard.enabled`, `monitoring.prometheusRule.enabled`).
  8 new Prometheus metrics added: `gateway_kms_healthy`, `gateway_metadata_encryption_enabled`,
  `gateway_tls_cert_expiry_seconds`, `gateway_key_rotation_objects_total`,
  `gateway_kdf_algorithm_active`, `gateway_admin_api_requests_total`,
  `gateway_admin_api_request_duration_seconds`, `gateway_mpu_active_uploads`,
  `gateway_encrypted_object_bytes`. Dashboard supports stacked-by-pod
  visualisation with `$pod`/`$namespace`/`$datasource`/`$interval` template
  variables. Local verification via `hack/export-dashboard.sh`. Documentation
  updated in `docs/OBSERVABILITY.md` and `docs/RUNBOOK.md`.

- **Dedicated decrypt-bytes metrics for MPU and full-object GET paths**:
  `gateway_decrypted_object_bytes` is now incremented on both the MPU and
  single-object `GetObject` code paths, giving accurate decryption throughput
  metrics for all read paths.

- **Self-contained envelope encryption provider** (V1.0-KMS-4): New
  `"self_contained"` `KeyManager` adapter supporting AES-256-GCM (symmetric)
  and RSA-OAEP/SHA-256 (asymmetric) DEK wrapping with no external KMS
  dependencies. Includes `AESKEKManager` (with `RotatableKeyManager` for key
  rotation), `RSAKEKManager`, factory registration, env-var injection
  (`SELF_CONTAINED_AES_KEYS`), YAML config schema, ADR-0013, and full test
  suite (unit, conformance, fuzz, integration). Wired as the default Helm
  KMS provider. See `docs/KMS_COMPATIBILITY.md` for configuration examples.

  **Updated between rc1 and rc2**: The Helm `selfContained.aes.keys` value
  was restructured from a flat composite string (`"1=env:VAR,2=env:VAR2"`) to
  a list of typed entries. Each entry specifies a `version` and exactly one of
  `value` (inline base64), `secretKeyRef`, or `configMapKeyRef`. The chart
  synthesises `SELF_CONTAINED_AES_KEY_V{version}` env vars and the
  `SELF_CONTAINED_AES_KEYS` composite string automatically. Kubernetes Secrets
  synced from HashiCorp Vault or other secrets managers can now be referenced
  directly without manual string composition:
  ```yaml
  selfContained:
    aes:
      keys:
        - version: 1
          secretKeyRef:
            name: s3-gateway-master-key
            key: master_key
  ```

- **`ENCRYPTION_MODES.md` guide**: new documentation page covering all
  supported encryption modes, KDF options, and provider-specific
  compatibility notes.

- **SigV2 policy flag and presigned URL expiry cap**: a new
  `auth.allow_sigv2` policy flag (default `true`) lets operators disable
  SigV2 entirely per-bucket or globally. Presigned URL `Expires` query
  parameter is capped to a configurable maximum (default 7 days) consistent
  with the SigV4 presigned URL cap introduced in 0.8.0.

### Performance

- **`DecryptRangeOptimized` — zero-seek range decryption**: new
  `DecryptRangeOptimized` method on the crypto engine that assumes the
  caller has already fetched only the ciphertext byte-range from the backend.
  The range-decrypt reader is extended with an `isOptimizedSource` flag that
  skips all forward chunk-seeking when the source is already aligned to the
  requested range. `handleGetObject` now uses this path, removing unnecessary
  full-object reads on ranged GETs. Range-decryption failures now escalate to
  `InternalError` instead of silently falling back to a full-object read (which
  would read beyond the already-applied backend byte-range).

### Fixed

- **`FallbackKeyManager` for legacy password-wrapped MPU DEKs**: objects
  written before a self-contained KEK provider was activated store their
  `WrappedDEK` with `provider="password"`. After upgrading, `serveMPURangedGet`
  routed all `UnwrapKey` calls to the new primary `KeyManager`, which returned
  `ErrUnwrapFailed` because it cannot unwrap a PBKDF2+AES-GCM envelope.
  Introduced `FallbackKeyManager` (`internal/crypto/keymanager_fallback.go`)
  that wraps a primary `KeyManager` with a `passwordKeyManager` fallback:
  `UnwrapKey` tries the primary first; if `ErrUnwrapFailed` is returned and
  `envelope.Provider == "password"`, it falls back to the password KM.
  `WrapKey` always delegates to the primary so new objects are never written
  with legacy password wrapping. No config changes required.

- **`BuildKeyManager` — self-contained provider no longer falls through**: the
  `self_contained` provider fell through to the generic default branch in
  `BuildKeyManager`, which called `crypto.Open` with an empty config map,
  causing the runtime error `keymanager/self-contained: "type" field is
  required (must be "aes" or "rsa")`. A dedicated `"self_contained"` case now
  constructs the config map from `cfg.SelfContained` and delegates correctly.

- **`x-amz-meta-encrypted` no longer filtered from HEAD responses**: the
  `x-amz-meta-encrypted` marker was incorrectly stripped from `HEAD` object
  responses, preventing clients from detecting encrypted objects. It is now
  preserved and forwarded.

- **Go module path corrected** after repository migration: stale
  `github.com/kenchrcum/s3-encryption-gateway` import paths updated
  throughout the codebase to `github.com/cloud37/s3-encryption-gateway`.

- **`internal/api` mock `GetObject` byte-range support**: the race-detector
  test `TestContentRangeMapping/last_byte` failed because
  `mockS3Client.GetObject` ignored the `Range` request header,
  causing the range-optimised decrypt reader to read the wrong chunk
  and fail AEAD authentication. The mock now respects byte ranges,
  matching the behaviour of `mpuMockS3Client`.

- **`export-dashboard.sh` unbound variable**: a missing variable reference
  in `hack/export-dashboard.sh` caused the script to fail with `unbound
  variable` in strict-mode shells. Fixed.

- **SeaweedFS conformance test volume size**: test volume increased from
  128 MiB to 1 GiB to prevent OOM kills on full-matrix benchmark runs.

### CI & Infrastructure

- **Encryption benchmark matrix** (`make benchmark-local`): new benchmark
  infrastructure covering 18 configurations across three operation types
  (Chunked PutObject, Encrypted MPU, RangedGet) and all encryption modes
  (PBKDF2 100k/600k, argon2id, AES KEK, RSA KEK, Cosmian KMIP). Results are
  emitted as NDJSON for automated regression gating. Benchmark configs include
  a 100k PBKDF2 floor (for comparison only — not production-recommended) and
  KMIP-backed ranged-read scenarios. Full results published in
  `docs/ENCRYPTION_MODES.md`.

- **Grafana dashboard overhaul**: the bundled Grafana dashboard
  (`helm/s3-encryption-gateway/dashboards/s3-encryption-gateway.json`) was
  substantially expanded — 432 lines → 2239 lines, adding per-mode encryption
  throughput panels, KMS health status, metadata encryption indicators, and
  improved template variable support.

- **Conformance test timeout increased to 30 minutes**: the
  `test-conformance-local` CI job timeout raised from the previous default
  to 30 minutes to accommodate the full multi-provider conformance matrix
  without spurious timeouts on slow CI runners.

- **Conformance tests unified across all local providers**: MinIO- and
  Garage-specific CI jobs removed; all conformance tests now run against
  the full set of local providers (MinIO, Garage, RustFS, SeaweedFS) in a
  single job matrix, reducing CI surface area and duplication.

- **Go version bumped to 1.26.3**: CI and Docker images updated to Go 1.26.3;
  FIPS build jobs skip non-FIPS algorithm tests to avoid false failures.

- **`gosec` runs via `go run`**: the `gosec` CI step now uses `go run
  github.com/securego/gosec/...` instead of a Docker image to avoid
  Go version mismatches between the CI runner and the gosec image.

- **Helm release skips duplicate publish**: the chart-releaser step in the
  release workflow is skipped when the chart version has already been
  published, and the binary-build and README-copy steps are also skipped
  accordingly — preventing duplicate-release errors on documentation-only
  pushes.

- **Conformance tests run per-provider in a CI matrix**:
  `conformance-local` now shards MinIO, Garage, RustFS, and SeaweedFS
  across four parallel jobs (one provider per `ubuntu-latest` runner)
  instead of running all providers concurrently on a single runner.
  Prevents resource exhaustion (SIGTERM / exit 143) caused by simultaneous
  Docker container startup under the `-race` memory overhead.

- **Removed `needs: [unit]` from conformance-local**: conformance tests
  now execute in parallel with unit tests rather than waiting for them,
  reducing overall PR gate wall-clock time.

- **RustFS test environment compatibility**: the conformance test fixture
  now sets `RUSTFS_ALLOW_INSECURE_DEFAULT_CREDENTIALS=true` to accommodate
  `rustfs/rustfs:latest` rejecting default credentials on non-loopback
  interfaces.

- **Performance-baseline workflow label fix**: removed the `--label
  perf-regression` requirement from `gh issue create` and `gh issue list`
  calls in `.github/workflows/performance-baseline.yml` to fix failures
  when the repository does not have that label.

### Dependencies

- Updated `golang.org/x/crypto` to v0.52.0
- Updated `aws-sdk-go-v2/config` to v1.32.18, `aws-sdk-go-v2/credentials` to v1.19.17, `aws-sdk-go-v2/service/ssooidc` to v1.36.0
- Updated `ghcr.io/cosmian/kms` to 5.22.0
- Updated `go.opentelemetry.io/otel` monorepo to v1.44.0
- Updated `github.com/aws/aws-sdk-go-v2/service/s3` to v1.102.0
- Updated `github.com/aws/smithy-go` to v1.26.0
- Updated `github.com/redis/go-redis/v9` to v9.20.0

## [0.8.0] — 2026-05-18

### ⚠️ Breaking ⚠️

- **Unified credential store replacing `use_client_credentials`** (V1.0-AUTH-1):
  the legacy `use_client_credentials` boolean passthrough has been removed. A
  new `auth.credentials` configuration block supports multiple named
  `GatewayCredential` entries. A `CredentialStore` interface and
  `StaticCredentialStore` handle per-credential S3 client construction;
  `AuthMiddleware` dispatches SigV4 and SigV2 validation against the
  configured credential set. The Helm chart removes `useClientCredentials` in
  favour of `auth.credentials`.

  **Migration**: replace `backend.use_client_credentials: true` with
  `auth.credentials` entries matching your S3-compatible backend credentials.
  See `config.yaml.example` and ADR-0012 for the new format.

### Security

This release addresses all 23 findings from the 2026-05-04 deep security
analysis. As documented in that report (§7), **none of the findings
represent immediately exploitable remote vulnerabilities in a correctly
deployed instance**. They are defence-in-depth gaps, design-level
correctness improvements, and hardening measures. The gateway was safe to
run before this release; these changes raise the security floor further.

#### Defence-in-Depth & Design Correctness

- **`context.Context` propagation through `EncryptionEngine`** (V1.0-SEC-C02):
  `Encrypt`, `Decrypt`, `DecryptRange`, and the fallback v2 decoder now
  accept a `context.Context` as their first argument. KMS wrap/unwrap
  operations (KMIP over TLS) are now cancellable when the originating HTTP
  request is cancelled or times out, preventing goroutine leaks under KMS
  outage. OpenTelemetry spans created inside the engine are now children of
  the HTTP request span, restoring distributed trace continuity.

- **Remove `defaultWriter` audit fallback** (V1.0-SEC-C01): the
  `defaultWriter` type — which emitted raw audit events via `fmt.Printf`
  without applying field redaction — has been removed. `StdoutSink` (which
  correctly applies `redactMetadata`) is now the fallback when no explicit
  sink is configured. Sensitive metadata fields (object keys, algorithm
  identifiers, KMS key IDs) can no longer appear unredacted in container
  log streams via this path.

- **Length-prefixed AAD canonicalization** (V1.0-SEC-H01): `buildAAD` now
  uses a length-prefixed TLV encoding (`writeLengthPrefixed`) instead of
  a bare pipe-delimited concatenation. The previous format allowed a crafted
  metadata value containing a pipe character to produce an AAD collision
  between two distinct objects. The new format is injection-proof. Legacy
  objects continue to decrypt via the retained `buildAADLegacy` path;
  `s3eg-migrate --migration-class sec-h01` re-seals objects under the new
  AAD scheme.

- **Remove `keyResolver` two-oracle path** (V1.0-SEC-H02): the
  `keyResolver` feature (struct field, both constructors, `SetKeyResolver`,
  `WithKeyResolver` option) has been removed entirely. It created a
  second GCM oracle that could be queried without AAD verification when
  an attacker had S3 backend write access. The single-key
  `MetaLegacyNoAAD` fallback for explicitly tagged legacy objects is
  retained as a documented backward-compatibility path.

- **Configurable PBKDF2 iteration count, default raised to 600 000**
  (V1.0-SEC-H03): the default PBKDF2 iteration count is raised from
  100 000 to 600 000 (NIST SP 800-132 §5.3, 2023 guidance). The count
  is now operator-configurable via `crypto.kdf.pbkdf2.iterations` and is
  recorded in per-object metadata so mixed-iteration deployments decrypt
  correctly. An Argon2id compile-time gate is included for future
  migration. KDF parameters are propagated by the migration tool
  (`s3eg-migrate --migration-class sec-h03`). New config key:
  `crypto.kdf.pbkdf2.iterations` (default `600000`).

- **Decompression bomb protection** (V1.0-SEC-M05): `io.LimitReader` is
  now applied immediately after `Decompress` returns on both the primary
  and fallback decrypt paths. The limit is
  `MetaCompressionOriginalSize + 65536` bytes (64 KiB format-overhead
  tolerance). Objects without a recorded original size are still decompressed
  without a limit (as before), but objects that carry the size metadata are
  now bounded.

#### Hardening & Operational Correctness

- **Single `time.Now()` capture + credential-date cross-check**
  (V1.0-SEC-H04): `ValidateSignatureV4` now captures a single
  `now := time.Now().UTC()` at entry and reuses it for all time-based
  checks. The credential-date component of the scope string is
  cross-validated against `now` (±1 day) to prevent attackers from
  constructing a credential scope that maps to a different signing key.
  Presigned URLs with `X-Amz-Expires` values exceeding 7 days (604 800
  seconds) are now rejected with `400 AuthorizationQueryParametersError`
  (V1.0-SEC-M04).

- **Admin token zeroized on shutdown** (V1.0-SEC-H05): `AdminServer.Shutdown()`
  now calls `zeroBytes(s.tokenCache)` and sets `s.tokenCache = nil` before
  returning, ensuring the bearer token is cleared from memory when the
  process is shutting down.

- **Rate limiter client map cap** (V1.0-SEC-H06): the in-memory per-client
  token-bucket map is now bounded by `maxRateLimitClients = 100 000`
  entries. Requests from clients beyond that limit are served without
  rate limiting rather than expanding the map without bound, preventing
  a slow-path memory exhaustion attack.

- **TLS config for audit HTTP sink** (V1.0-SEC-H07): the audit HTTP sink
  now accepts a `SinkTLSConfig` block (`ca_file`, `cert_file`, `key_file`,
  `insecure_skip_verify`, `min_version`). `min_version` is validated at
  startup and only `"1.2"` and `"1.3"` are accepted. The configured
  `tls.Config` is wired into the sink's `http.Transport`, replacing the
  previous default (system CA pool, TLS 1.0 minimum). New config keys:
  `audit.http.tls.*`.

- **Policy manager reloaded on hot-reload** (V1.0-SEC-M06):
  `ApplyConfigChanges` now calls `policyManager.LoadPolicies` after
  successfully applying a config file update. Previously, policy files
  were only read at startup; a hot-reload could silently leave stale
  policy in effect.

- **Hot-reload config path guard corrected** (V1.0-SEC-M03): the
  `configPath != "config.yaml"` string comparison that prevented
  hot-reload from triggering for any config file named something other
  than the default has been removed. Hot-reload now triggers for any
  non-empty `configPath`.

- **Valkey TLS `min_version` validated** (V1.0-SEC-M07): `buildTLSConfig`
  for the Valkey connection now validates the configured `min_version`
  string via an explicit switch. Unknown values return an error at
  startup rather than silently defaulting to the Go TLS minimum. Empty
  string and `"1.3"` default to TLS 1.3; `"1.2"` is accepted explicitly.

- **Batch-sink flush errors routed through `slog`** (V1.0-SEC-M02):
  `BatchSink` flush errors are now emitted via `slog.Error(...)` instead
  of being written to `os.Stderr` with `fmt.Fprintf`. Audit infrastructure
  errors now appear in structured log output alongside all other server
  errors, and are visible in log aggregation pipelines.

- **Unknown YAML config keys rejected** (V1.0-SEC-L04): the config YAML
  decoder now calls `dec.KnownFields(true)`. Typos and unrecognised keys
  in `config.yaml` are rejected at startup rather than silently ignored,
  preventing misconfiguration from going undetected.

#### Post-RC1 Security Hardening

- **Token file permission check at startup** (V1.0-SEC-M08): `buildTokenSource()`
  now calls `os.Stat()` on the admin bearer-token file before reading it and
  hard-fails startup if the file is group- or world-readable (`perm & 0077 != 0`).
  Previously only the periodic refresh loop checked permissions, allowing a
  world-readable token file to be silently accepted on initial load.

- **Require CA certificate when `InsecureSkipVerify` is enabled**
  (V1.0-SEC-M09): `buildCosmianTLSConfig()` now returns a hard error when
  `InsecureSkipVerify=true` but no `ca_cert` is configured. This prevents a
  fully unverified TLS connection to the KMS endpoint with no pinned trust
  anchor.

- **Harden TLS config in `forwardSignatureV4Request`** (V1.0-SEC-M10):
  the request-forwarding path used by CopyObject/UploadPartCopy now enforces
  TLS 1.2 minimum, restricted cipher suites, and curve preferences matching
  the main S3 client.

- **`ForceHTTPS` config for HSTS behind reverse proxies** (V1.0-SEC-M11):
  a new `server.force_https` setting unconditionally sends the
  `Strict-Transport-Security` header regardless of `r.TLS`. In deployments
  behind TLS-terminating reverse proxies, HSTS was previously never emitted
  because Go sees `r.TLS == nil`, leaving clients vulnerable to SSL-stripping.

- **ProxyClient TLS hardening** (V1.0-SEC-M12): `NewProxyClient` replaces
  the bare `&http.Client{}` with a fully configured transport enforcing TLS 1.2
  minimum, restricted cipher suites (AES-256-GCM / CHACHA20-POLY1305), X25519/P-256
  curves, and connection timeouts (60s total, 90s idle, 10s response header).
  This aligns the proxy transport with the hardened TLS configs used elsewhere.

- **`x-amz-tagging` redacted from traces and logs** (V1.0-SEC-M13): `x-amz-tagging`
  moved from the safe-headers list to the sensitive-headers list in tracing
  middleware and added to the sensitive-query-params list in logging middleware.
  Object tags can contain PII or business-sensitive metadata.

- **SigV2 time-bound validation** (V1.0-SEC-M14): `ValidateSignatureV2` now
  validates the `Date` header (±5 min clock skew) and `Expires` query parameter
  against server time, preventing indefinite replay of captured SigV2 requests.
  Previously SigV2 had no temporal checks at all.

- **Query-param secret-key extraction flagged** (V1.0-SEC-M15): a new
  `FromQueryParam` field on `ClientCredentials` lets callers detect when the
  secret key was extracted from the URL query string (Method 1) and log a
  security warning. Methods 2 (presigned URL) and 3 (Authorization header)
  set `FromQueryParam=false`.

### Added

- **Dedicated unauthenticated metrics listener** (V1.0-OBS-2): a new
  `metrics.addr` configuration key (`METRICS_ADDR`) enables serving `/metrics`
  on a dedicated HTTP port separate from both the S3 data-plane and the admin
  port. Access control is delegated to Kubernetes NetworkPolicy. Fallback chain
  preserved: if `metrics.addr` is empty and admin is enabled, `/metrics` stays on
  the admin port; if admin is also disabled, it falls back to the S3 port.
  Helm chart templates (service, ServiceMonitor, PodMonitor, NetworkPolicy)
  are updated for the dedicated listener.

- **S3 passthrough handlers for bucket/object subresources** (V1.0-S3-2):
  generic passthrough (`handlePassthrough` + `forwardToBackend`) proxies S3
  subresource requests to the upstream backend with hop-by-hop header stripping
  and SigV4 signing. New routes include `ListBuckets`, `DeleteBucket`, bucket
  subresources (location, versioning, ACL, policy, CORS, lifecycle, encryption,
  notification, replication, logging, requestPayment, website, inventory,
  analytics, intelligent-tiering, uploads), object subresources (tagging get/put/delete,
  ACL get/put, restore), `POST /{bucket}/{key}?select` (`501 NotImplemented`),
  and `OPTIONS` CORS preflight. See `docs/S3_API_IMPLEMENTATION.md`.

### Changed

- **Multipart upload encryption now defaults to `true`** (V0.6-SEC-3 follow-up):
  `EncryptMultipartUploads` changed from `bool` to `*bool` so an omitted field
  defaults to `true`. Buckets without an explicit policy now require MPU
  encryption by default; operators must set `encrypt_multipart_uploads: false`
  to opt out.

### Fixed

- **XML injection prevention in ListObjects response**: `generateListObjectsXML`
  now uses `encoding/xml.Marshal` instead of raw string concatenation, preventing
  XML injection when object keys contain XML-special characters.

- **Object lock handlers routed to correct client**: `PutObjectRetention`,
  `GetObjectRetention`, `PutObjectLegalHold`, `GetObjectLegalHold` now use the
  proxied backend client instead of the service-account client, fixing
  `AccessDenied` failures when `auth.credentials` is in use.

- **SeaweedFS conformance test disk-full handling**: the conformance test suite
  now handles `OutOfSpace` errors from SeaweedFS gracefully instead of failing
  the entire suite.

- **Orphaned MPU manifest cleanup on object deletion** (#140): `DeleteObject`
  and `DeleteObjects` now issue a best-effort delete for the companion
  `<key>.mpu-manifest` file after a successful primary delete. A 404 on the
  manifest delete is silently ignored; unexpected errors are logged but never
  propagate as primary delete failures.

- **Backend error body truncation in CopyObject / UploadPartCopy**: backend
  error response bodies are now truncated to 1 KiB via `io.LimitReader`,
  preventing unbounded backend internals (stack traces, infrastructure URLs)
  from leaking into application logs.

- **BoundedQueue context-cancellation hang** (V1.0-S3-2): blocked `Read`/`Write`
  callers in `BoundedQueue` are now broadcast-woken when the queue's context is
  cancelled, preventing indefinite hangs during server shutdown.

- **ListObjects performance and v1 pagination correctness** (V1.0-S3-2): removed
  the serial per-object `HeadObject` loop that caused N-fold latency explosion
  for large listings. `ListObjects` now returns backend ciphertext sizes directly;
  accurate plaintext sizes remain available via `HeadObject` and `GetObject`.
  Fixed `<MaxKeys>` XML element to emit the requested limit instead of the
  returned count. Fixed v1 marker query parameter being ignored; mapped to
  `StartAfter` with `<NextMarker>` in the XML response.

- **Canonical original-size metadata key** (V1.0-S3-2): removed duplicate
  `x-amz-meta-original-content-length` metadata key in favour of the canonical
  `x-amz-meta-encryption-original-size`. `handlePutObject` now passes the
  original size as `Content-Length`, which the engine already reads;
  `filterS3Metadata` strips the standard header before sending to S3.
  Backward-compatible fallback to `original-content-length` retained for
  existing objects.

- **Hot-reload gracefully disabled when config file is absent**: when running
  with environment-variable-only configuration (e.g. Helm deployments), the
  server now detects the missing config file and disables hot-reload instead
  of failing.

### Dependencies

- Updated `golang.org/x/crypto` to v0.51.0
- Updated `golang.org/x/sys` to v0.44.0
- Updated `golang.org/x/perf` digest to 3cf3409
- Updated `github.com/alicebob/miniredis/v2` to v2.38.0

### Documentation

- Added V1.0-AUTH-1 design documentation (ADR-0012, architecture, deployment,
  and README updates) for the unified credential store.
- Added CRYPTO-2 issue tracking Valkey at-rest encryption for a future release.
- Added prominent production warning to `InsecureAllowPlaintext` in config
  example and Helm chart values.
- Added `SECURITY.md` with security policy and vulnerability reporting
  procedures.

## [0.7.2] — 2026-05-07

### Fixed

- **Default `ReadTimeout` disabled** (#135 follow-up): the default 15-second
  `ReadTimeout` set a hard TCP connection deadline that fired mid-stream on
  large object downloads regardless of `WriteTimeout` settings.  `ReadTimeout`
  now defaults to `0` (disabled); `ReadHeaderTimeout` (10s) continues to guard
  against slow-loris attacks.  Helm values `config.server.readTimeout` and
  `config.server.writeTimeout` are both updated to `"0s"`.

- **Active streaming write-deadline refresh** (#135 follow-up): even when
  `WriteTimeout` is set to a non-zero value (either explicitly in config or
  via `SERVER_WRITE_TIMEOUT`), the gateway now extends the HTTP write deadline
  every `timeout/2` interval while bytes are actively flowing. This prevents
  long-running S3 object downloads from being killed mid-stream, regardless of
  the configured timeout value.

- **Network-error handling on standard encrypted GET path**: the non-MPU
  `GetObject` streaming path now also distinguishes network aborts from
  decryption failures and logs them at Warn level rather than Error, matching
  the MPU path introduced in 0.7.1.

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2/service/s3` to v1.101.0

## [0.7.1] — 2026-05-06

### Fixed

- **MPU large-object restore timeout** (#135): the default 15-second HTTP
  `WriteTimeout` caused the server to abort TCP connections mid-stream when
  restoring large encrypted multipart-upload objects (e.g. CNPG backups with
  multi-part data). The default `WriteTimeout` is now disabled (0) so the
  gateway can stream arbitrarily large objects without artificial cut-offs.
  Operators who rely on a hard deadline can still set `write_timeout` in the
  server configuration. (Note: `ReadTimeout` also required disabling — see 0.7.2.)

- **Misleading tamper-detection log on network errors**: when a client
  disconnect or network timeout occurred during an MPU object stream, the
  gateway logged it as `"MPU decrypt failed mid-stream after 200 OK"` and
  emitted `mpu_tamper_detected_midstream` audit/metric events. The handler
  now distinguishes `*net.OpError` timeouts, `ECONNRESET`, and `EPIPE` from
  actual authentication failures, logging network aborts at Warn level with
  no tamper side-effects.

## [0.7.0] — 2026-05-04

### Security

- **HKDF-based chunk-IV derivation** (V1.0-SEC-2): new chunked objects now
  use HKDF-SHA256 instead of XOR for per-chunk IV derivation. Objects carry
  `x-amz-meta-enc-iv-deriv="hkdf-sha256"`; legacy objects without the flag
  continue to decrypt via the retained XOR read path (deprecated until v3.0).
  Operators can migrate legacy objects with `s3eg-migrate --migration-class sec2`.

- **Restrict AAD fallback to explicitly marked legacy objects** (V1.0-SEC-4):
  the blind `gcm.Open(..., nil)` fallback is now gated behind
  `x-amz-meta-enc-legacy-no-aad="true"`. New objects never receive this flag.
  Recovery path: `s3eg-migrate backfill-legacy-no-aad` followed by
  `s3eg-migrate --migration-class sec4`.

- **Streaming chunked metadata-fallback format v2** (V1.0-SEC-27): eliminates
  the redundant outer `aead.Seal` from `encryptChunkedWithMetadataFallback`.
  The fallback body is now a streaming
  `[4-byte BE metadata_length][metadata_json][chunked_stream]`. Peak allocation
  is now O(chunkSize + metadataSize) regardless of object size. A new
  `x-amz-meta-encryption-fallback-version: "2"` header identifies the format;
  legacy objects remain readable via the preserved v1 decoder.

- **UploadPartCopy buffer caps** (V1.0-SEC-29): capped two unbounded
  `io.ReadAll` calls in chunked-source `UploadPartCopy` handling at
  `maxCopyPartRangeBytes` (5 GiB). All `io.ReadAll` sites now have consistent
  bounding comments.

### Added

- **Offline migration tool** (`s3eg-migrate`) (V1.0-MAINT-1): new CLI for
  batch re-encryption and format migration. Supports scoped migration
  (`--migration-class all | sec2 | sec4 | sec27`), dry-run, post-write
  verification, resumable state file, and a `backfill-legacy-no-aad`
  sub-command. See `docs/MIGRATION.md`.
- `Makefile` targets `migrate`, `migrate-multiarch`, `build-multiarch`.
- `.github/workflows/helm.yml` now builds and attaches `s3eg-migrate` binaries
  (linux/amd64, linux/arm64, darwin/arm64) to every Helm chart release.

### Changed

- Exported `IsEncryptionMetadata` and `IsCompressionMetadata` from
  `internal/crypto/engine.go` so the migration tool can reuse them.

### Fixed

- **Constant-time token comparison** in `internal/admin/auth.go`: replaced
  string equality with `hmac.Equal` for bearer-token validation.
- **Chunked-mode startup warning** in `cmd/server/main.go`: emits an explicit
  `WARN`-level log when `chunked_mode: true` is set, reminding operators that
  chunked encryption is opt-in and has provider-specific compatibility
  implications.

### Dependencies

- Updated `github.com/fsnotify/fsnotify` to v1.10.1

---

## [0.6.4] — 2026-04-29

### Security

This patch release addresses eighteen security findings from the v1.0 deep
security analysis (DAF-01 through DAF-18). All fixes are non-breaking; no
configuration changes are required unless noted.

- **SigV4 header auth: clock-skew / replay protection** (V1.0-SEC-11):
  `ValidateSignatureV4` now validates `X-Amz-Date` against server time for
  header-based SigV4 requests using a configurable clock-skew tolerance
  (`auth.sigv4_clock_skew`, default 5 minutes). A monotonic request counter
  (`X-Amz-Nonce`) is supported as an optional anti-replay mechanism.

- **Remove key padding in `deriveKey`** (V1.0-SEC-12):
  Removed the catastrophic fallback that repeated the key prefix to reach
  `keySize`. Keys shorter than 32 bytes now return an error immediately.
  Companion validation added in `decryptChunked` and `DecryptRange`
  (V1.0-SEC-15), so unexpectedly short KMS keys are rejected rather than
  padded.

- **Bounded goroutine spawning in audit BatchSink** (V1.0-SEC-13):
  `BatchSink.WriteEvent` now uses a semaphore (`maxConcurrentFlushes`)
  instead of spawning unbounded goroutines. Events dropped under backpressure
  are counted by `dropped_audit_events_total`.

- **Streaming chunked encryption** (V1.0-SEC-14):
  `encryptChunked` no longer calls `io.ReadAll` on the entire plaintext.
  Memory usage is now bounded by the chunk pipeline regardless of object size.

- **Trusted-proxy-aware tracing middleware** (V1.0-SEC-16):
  `TracingMiddleware` now uses the existing `TrustedProxies` configuration
  when extracting client IPs for `http.client_ip` span attributes. It no
  longer blindly trusts `X-Real-IP` or the leftmost `X-Forwarded-For` entry.

- **Redact presigned signatures from OTel spans** (V1.0-SEC-17):
  `HTTPURL` span attributes now contain `scheme://host/path` only. The query
  string (including `X-Amz-Signature`) is excluded; a separate redaction-safe
  `http.query` attribute is available when `redactSensitive=false`.

- **Remove debug Printf from S3 client** (V1.0-SEC-18):
  All `debug.Enabled()` blocks in `internal/s3/client.go` now use
  `slog.Debug(..., "len", len(v))` instead of `fmt.Printf` with 30-character
  value previews. No raw metadata (salt, IV, wrapped key) is ever logged.

- **Remove double-buffering in metadata fallback encrypt** (V1.0-SEC-27):
  `encryptWithMetadataFallback` no longer holds both plaintext and ciphertext
  in memory simultaneously. Peak heap is now `objectSize + overhead` instead
  of `2× objectSize` for large objects.

- **Password loaded as `[]byte` from the start** (V1.0-SEC-19):
  `cmd/server/main.go` now loads the encryption password directly into a
  `[]byte` slice and zeroizes it immediately after passing it to the engine
  constructor. Go's immutable `string` intermediate is eliminated; the
  explicit security guidance in `docs/SECURITY.md` is updated accordingly.

- **TTL-based engine cache with `Close()` on eviction** (V1.0-SEC-20):
  `engineCache` is now a TTL cache with a background sweep goroutine. Engines
  are `Close()`d and their passwords zeroized on eviction and on server
  shutdown, preventing unbounded accumulation of active password buffers.

- **Admin `MaxHeaderBytes`** (V1.0-SEC-21):
  The admin HTTP server now explicitly sets `MaxHeaderBytes` (64 KB default),
  preventing memory exhaustion via oversized headers.

- **Cached admin token with refresh loop** (V1.0-SEC-22):
  The admin bearer token is now read once at startup and cached in a
  `RWMutex`-protected field. A `tokenRefreshLoop` re-reads the file every 30
  seconds and validates permissions, eliminating per-request disk I/O without
  losing the ability to rotate tokens at runtime.

- **Hardened TLS cipher suites** (V1.0-SEC-23):
  Both admin listener and Cosmian KMS TLS configs now explicitly restrict
  `CipherSuites` (ECDHE+AES-256-GCM / CHACHA20-POLY1305) and
  `CurvePreferences` (X25519, P-256). CBC-mode ciphers are rejected.

- **Recovery middleware is outermost** (V1.0-SEC-24):
  Middleware ordering corrected so `RecoveryMiddleware` wraps all other
  middleware (logging, security headers, tracing, bucket validation, rate
  limiting). Panics in any layer now gracefully return HTTP 500 instead of
  crashing the server goroutine.

- **Multipart upload respects configured algorithm** (V1.0-SEC-25):
  `initMPUEncryptionState` now calls `engine.PreferredAlgorithm()` instead of
  hardcoding `"AES256GCM"`. `NewMPUPartEncryptReader` and `NewMPUDecryptReader`
  accept an `algorithm string` parameter. This means policies configured for
  `ChaCha20-Poly1305` are honored for multipart uploads.

- **Audit FileSink permissions** (V1.0-SEC-26):
  Audit log files are now created with `0600` permissions instead of `0644`.

- **Admin token file TOCTOU fix** (V1.0-SEC-28):
  Token file validation now uses `os.Lstat` instead of `os.Stat` to detect
  symlinks and prevent TOCTOU races between permission check and read.

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2` to v1.41.7
- Updated `github.com/aws/aws-sdk-go-v2/credentials` to v1.19.16
- Updated `github.com/aws/aws-sdk-go-v2/service/s3` to v1.100.1

---

## [0.6.3] — 2026-04-28

### Security

This patch release addresses eight security findings from the v0.6 security
analysis. All fixes are non-breaking; no configuration changes are required
unless noted.

- **Sensitive data zeroization, constant-time audit & crypto hygiene**
  (V1.0-SEC-1): Six concrete crypto-hardening findings in `internal/crypto/`:
  - `engine.password` changed from `string` to `[]byte`; new `Close()` method
    zeroizes the password buffer before deallocation.
  - `mpuDecryptReader.returnEncBuf()` now zeroizes `r.dek` after use; the
    reader defensively copies the caller's DEK so the caller can safely
    `zeroBytes(dek)` immediately after construction.
  - Removed base64-encoded wrapped-key material from error messages; only
    non-secret length information is retained.
  - `computeETag` split into build-tagged files (`etag_default.go` with
    `crypto/md5`, `etag_fips.go` with SHA-256) so FIPS builds never link
    MD5. ETag remains an S3 protocol identifier with no cryptographic
    security requirement.
  - KMIP adapter ECB comment corrected: `keymanager_cosmian.go` now
    documents that AES-KW (RFC 3394) or AES-GCM is used internally and
    that ECB is **not** suitable for key wrapping.
  - Constant-time comparison audit confirmed: all credential/token
    comparisons use `hmac.Equal` or `subtle.ConstantTimeCompare`.

- **Remove debug logging of cryptographic parameters** (V1.0-SEC-3):
  All `fmt.Printf` calls inside `debug.Enabled()` blocks in
  `internal/crypto/engine.go` have been replaced with `slog.Debug(...)`.
  Raw cryptographic values (salt bytes, IV bytes, ciphertext previews) are
  never logged; only lengths are recorded. A startup warning is emitted at
  `WARN` level when debug mode is active.

- **Integer overflow in encrypted range calculation** (V1.0-SEC-5):
  `calculateEncryptedByteRange` in `internal/crypto/range_optimization.go`
  now validates inputs before `int64` promotion and returns an `error` on
  overflow, preventing incorrect byte-range offsets on 32-bit platforms or
  adversarially crafted metadata.

- **X-Forwarded-For header spoofing** (V1.0-SEC-6):
  `getClientIP` and `getClientKey` no longer blindly trust the leftmost IP in
  `X-Forwarded-For`. A new `TrustedProxies []string` configuration field
  (`server.trusted_proxies`) accepts CIDRs; when the immediate remote peer is
  a trusted proxy, the gateway walks the XFF chain right-to-left to find the
  first non-trusted IP. Default is empty (fail-safe: `RemoteAddr` always used).
  See `docs/POLICY_CONFIGURATION.md` for configuration examples.

- **Replaced `math/rand` with `crypto/rand` in retry jitter** (V1.0-SEC-7):
  All four backend retry jitter strategies (`full`, `decorrelated`, `equal`,
  `none`) in `internal/s3/retry.go` now use `crypto/rand.Reader` via the new
  `cryptoRandInt63n` helper. This removes the only `math/rand` usage in the
  codebase and eliminates the suppressed `gosec` G404 finding. Behaviour is
  unchanged; jitter values remain in the expected statistical bounds.

- **Hardened HTTP transport for audit sink** (V1.0-SEC-8):
  `internal/audit/sink.go` now constructs `*http.Client` with a fully
  configured `http.Transport` (TLS handshake timeout, response header timeout,
  idle/max connection limits, per-host concurrency cap). All limits are
  exposed as `HTTPTransportConfig` fields under `audit.http.*` in
  `config.yaml` for operator tuning. Slow or unresponsive audit endpoints
  no longer risk connection exhaustion. A `dropped_audit_events_total`
  Prometheus counter tracks events lost under backpressure.

- **Startup warning for `InsecureSkipVerify`** (V1.0-SEC-9):
  When `InsecureSkipVerify` is enabled for Cosmian KMS or Valkey TLS
  connections, an `ERROR`-level log is emitted at startup with the exact
  environment variable name and a clear MITM warning, ensuring operators
  cannot accidentally run with disabled certificate verification in
  production without an alert-pipeline-visible indication.

- **Rate limiter timing side-channel mitigation** (V1.0-SEC-10):
  `RateLimiter.Allow` in `internal/middleware/security.go` now enforces a
  constant minimum execution time (`minAllowTime = 50µs`) via a deferred
  spin-wait, preventing timing measurements from revealing token-bucket state.
  Benchmark confirms P99 latency stays within `minAllowTime + 20µs`.

### Dependencies

- Updated `github.com/redis/go-redis/v9` to v9.19.0
- Updated `github.com/ovh/kmip-go` to v0.8.1
- Updated `peter-evans/create-or-update-comment` to v5

---

## [0.6.2] — 2026-04-27

### Changed

- **First-class inline bucket policies** (`helm/`): The Helm chart now accepts
  bucket policy definitions directly in `values.yaml` via a top-level
  `policies` list, eliminating the need for manual `extraVolumes` /
  `extraVolumeMounts` to mount policy files. Each entry maps 1:1 to
  `PolicyConfig` (`internal/config/policy.go`) and supports all fields:
  `encrypt_multipart_uploads`, `require_encryption`, `disallow_lock_bypass`,
  and per-bucket `encryption` / `compression` / `rate_limit` overrides.

  The chart renders a `<release>-policies` ConfigMap from the list, mounts it
  at `/etc/s3-gateway/policies/`, and sets `POLICIES=/etc/s3-gateway/policies/*.yaml`
  automatically. The previous `config.policies.value` path-glob approach is
  preserved for operators who mount policy files from an external source; a new
  render-time guard (Guard 6) enforces that both paths cannot be set
  simultaneously. Schema validation (`values.schema.json`) enforces the
  required `id` and `buckets` fields at `helm install --dry-run` time.

  Example:

  ```yaml
  valkey:
    enabled: true

  policies:
    - id: encrypted-uploads
      buckets:
        - "my-important-bucket"
        - "logs-*"
      encrypt_multipart_uploads: true
      require_encryption: true
  ```

### Fixed

- **Gremlins v0.6 API compatibility** (`.github/workflows/mutation.yml`,
  `scripts/mutation-report.sh`): Gremlins v0.6 removed the `--only-covered`
  flag (now the default), renamed `--json-output` to `-o`, and changed the
  JSON output schema from a `.mutants[]` array to flat top-level fields
  (`mutants_total`, `mutants_killed`, etc.). The mutation workflow and report
  script were updated accordingly. Added `permissions.issues: write` so the
  regression-issue step can create and comment on issues via `GITHUB_TOKEN`.

### CI & Infrastructure

- **Helm README synced to `gh-pages`** (`.github/workflows/helm.yml`): The
  release workflow now copies `helm/s3-encryption-gateway/README.md` to the
  `gh-pages` branch automatically so the Artifact Hub listing stays current
  without a manual step.

- **chart-releaser skipped when version is unchanged**
  (`.github/workflows/helm.yml`): The release job now checks whether the chart
  version in `Chart.yaml` has already been published before invoking
  `chart-releaser`, preventing duplicate-release errors on documentation-only
  pushes to `main`.

- **Helm test suite stabilised** (`.github/workflows/helm-test.yml`,
  `helm/s3-encryption-gateway/scripts/test-progressive-delivery.sh`): Fixed
  two categories of failures — flaky assertions in the progressive-delivery
  script and a Helm 3 / Helm 4 API incompatibility in flag handling. Both
  Helm 3 and Helm 4 are now exercised in CI.

- **Removed stale `coverage-fips.out` artefact**: The accidentally-committed
  FIPS coverage profile (72 k lines) has been removed from the repository.

---

## [0.6.1] — 2026-04-25

### Testing & Quality

- **Coverage gate ≥ 75% and mutation testing** (V0.6-QA-2): The project now
  enforces a hard ≥ 75% statement coverage gate on every PR and push to `main`
  via `scripts/coverage-gate.sh`, wired into the `coverage-gate` CI job in
  `.github/workflows/conformance.yml`. The FIPS build profile (`-tags=fips`)
  is gated separately. Nightly mutation testing via
  [Gremlins](https://github.com/go-gremlins/gremlins) runs on `internal/config`,
  `internal/api`, `internal/s3`, and `internal/middleware` with a ≥ 70%
  kill-rate target; `internal/crypto` is covered by fuzz tests instead.
  See [`docs/COVERAGE.md`](docs/COVERAGE.md) for the exclusion policy and
  regeneration guide.

- **Per-provider performance baselines** (V0.6-QA-1): established a
  reproducible measurement methodology and committed baseline corpus
  under `docs/perf/v0.6-qa-1/` (micro-benchmarks for 19 tracked Go
  functions + macro JSON per local provider — MinIO, Garage, RustFS,
  SeaweedFS). A nightly `performance-baseline` GitHub workflow re-runs
  both the micro and per-provider soak suites and fails on > 15 %
  throughput drops, > 20 % p95 growth, > 25 % p99 growth, any new
  `allocs/op`, or any new error where the baseline was zero (thresholds
  per plan §6.1). Pull requests receive a sticky advisory benchstat
  comment (never fails the PR — CI runners are too noisy for per-PR
  gating). Two new benchmarks — `BenchmarkMPUDecryptReader_100MiB` and
  the three `BenchmarkUploadPartCopy_*` variants — close the benchmark
  gaps flagged by PERF-1 and S3-1. See
  [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) and
  [`docs/plans/V0.6-QA-1-plan.md`](docs/plans/V0.6-QA-1-plan.md).

### Operations & Helm

- **Helm values JSON Schema** (V0.6-OPS-2): the chart now ships
  `values.schema.json` (JSON Schema draft-07), validated by `helm lint`,
  `helm install`, and `helm upgrade` before the chart renders.

  - **~140 leaf keys covered** with type constraints, enums, patterns, and
    descriptions. Typos like `config.encriptoin.*` are now caught at lint
    time, not at pod startup.
  - **Schema-encoded invariants** (I1–I3, I5, I7): `track + valkey.enabled`
    conflict, dual-ingress conflict, weighted-without-Traefik conflict,
    KeyManager provider validation, and TLS cert requirement.
  - **New `values.prod.yaml` overlay**: hardened production defaults —
    3-replica HA floor, HPA (3–20 replicas), PDB (minAvailable: 2),
    NetworkPolicy, Prometheus ServiceMonitor, TLS via cert-manager, audit
    logging, rate limiting, preStop hook, and zone-level topology spread.
  - **New `values.dev.yaml` overlay**: minimal local-development defaults —
    1 replica, debug log level, audit logging, in-cluster Valkey subchart.
  - **15 negative schema tests** (`tests/schema/bad-*.yaml`) and 6 positive
    tests (`tests/schema/good-*.yaml`), with `run-negative.sh` harness.
  - **CI extended** with 5 new jobs: `lint-base`, `lint-overlays`,
    `schema-negative`, `schema-drift`, `render-overlays`.
  - **Chart version bumped 0.5.10 → 0.6.0** (additive, non-breaking for
    valid values; schema rejects values that always silently produced broken
    deployments).

  See `docs/plans/V0.6-OPS-2-plan.md` and the "Values Validation" section in
  `helm/s3-encryption-gateway/README.md`.

- **Blue/green and canary deployment recipes** (V0.6-OPS-1): the Helm chart
  now ships production-safe progressive-delivery topologies for zero-downtime
  upgrades of the S3 Encryption Gateway.

  - **New chart value `track`** (default `""`): labels pods for selector-based
    traffic routing. Set to `"blue"`, `"green"`, `"stable"`, or `"canary"`.
    Single-release deployments see no change (backward compatible; empty track
    emits no label).

  - **New `ingress.traefik.*` values**: first-class Traefik v3 CRD support.
    - `ingress.traefik.enabled: true` renders a `traefik.io/v1alpha1`
      `IngressRoute` as the replacement for the standard `networking.k8s.io/v1`
      Ingress. Mutually exclusive with `ingress.enabled` (chart enforces this).
    - `ingress.traefik.weighted.enabled: true` renders a `kind: Weighted`
      `TraefikService` + companion `IngressRoute` for the canary traffic-split
      topology. Weights must sum to 100 (chart enforces this).

  - **New `terminationGracePeriodSeconds` and `lifecycle` values**: expose
    pod lifecycle knobs for safe connection draining during traffic flips.
    Default `terminationGracePeriodSeconds: 30` preserves existing behaviour.

  - **Template-time guard-rails** (`templates/validate.yaml`):
    - `track` + `valkey.enabled: true` → render-time error (shared Valkey
      required for MPU state continuity across traffic flips).
    - `track` without a Valkey address → render-time error.
    - `ingress.enabled` + `ingress.traefik.enabled` both true → render-time error.
    - `ingress.traefik.weighted.enabled` without `ingress.traefik.enabled` → error.
    - Weighted services not summing to 100 → render-time error.

  - **New chart templates**: `templates/ingressroute.yaml`,
    `templates/traefikservice.yaml` (both opt-in; emit zero output by default).

  - **Per-track Prometheus relabeling**: `ServiceMonitor` and `PodMonitor`
    templates now emit a `track` relabel rule when `track` is set, enabling
    per-track PromQL queries and Grafana dashboard filtering.

  - **Example values files** (`helm/s3-encryption-gateway/examples/`):
    `values-blue.yaml`, `values-green.yaml`, `values-canary-stable.yaml`,
    `values-canary-canary.yaml`, `values-traefik-single.yaml`.

  - **Raw manifest examples** (`docs/examples/`):
    - `bluegreen/service.yaml` — operator-owned shared Service for the
      selector-flip pattern.
    - `bluegreen/external-valkey.yaml` — minimal shared Valkey StatefulSet.
    - `bluegreen/cutover.sh` — cutover and rollback script.
    - `canary/traefikservice.yaml`, `canary/ingressroute.yaml` — operator-owned
      Traefik resources for the weighted canary split.
    - `canary/promote.sh` — progressive weight promotion (5 → 25 → 50 → 100).
    - `canary/rollback.sh` — emergency rollback script.
    - `gateway-api/httproute.yaml` — portable Gateway API `HTTPRoute` equivalent
      (documentation appendix; not a chart template in v0.6).

  - **Operator runbook**: `docs/OPS_DEPLOYMENT.md` is the single authoritative
    source for blue/green and canary procedures, including the stateful
    invariants (shared Valkey, key-version parity, draining semantics),
    per-track observability, troubleshooting guide, Gateway API appendix,
    and Argo Rollouts / Flagger optional overlay recipe.

  - **CI**: `.github/workflows/helm-test.yml` extended with progressive-delivery
    render checks and guard-rail smoke tests.

  - See `docs/plans/V0.6-OPS-1-plan.md` for full design rationale.

### Observability

- **Admin pprof profiling endpoints** (V0.6-OBS-1): production-safe runtime
  profiling is now available at `/admin/debug/pprof/*` on the **admin
  listener** when `admin.profiling.enabled: true`.

  - **Disabled by default.** Enabling requires `admin.enabled: true`;
    on non-loopback addresses also requires `admin.tls.enabled: true`.

  - **Security-inheriting.** All 11 pprof endpoints (index, cmdline,
    profile, symbol, trace, heap, goroutine, allocs, block, mutex,
    threadcreate) reuse the existing admin bearer-token auth, rate
    limiter, and TLS — no new auth surface.

  - **Semaphore-bounded.** `/profile` and `/trace` are bounded by
    `max_concurrent_profiles` (default 2) and `max_profile_seconds`
    (default 60); excess requests return `429 Retry-After: 1`.

  - **Block/mutex profiling knobs.** `block_rate` and `mutex_fraction`
    (both default 0/off) are passed to
    `runtime.SetBlockProfileRate` / `SetMutexProfileFraction` at startup.

  - **Audited.** Every fetch emits a `pprof_fetch` audit event with
    endpoint, duration, and HTTP status.

  - **New Prometheus metrics:** `s3_gateway_admin_pprof_requests_total
    {endpoint, outcome}` (bounded cardinality: 11 × 4 = 44 label
    combinations) and `gateway_admin_profiling_enabled` gauge.

  - **Dockerfile `STRIP_SYMBOLS` build-arg.** Both `Dockerfile` and
    `Dockerfile.fips` now accept `--build-arg STRIP_SYMBOLS=false` to
    produce a symbolicated binary for profiling sessions without
    permanently removing symbols from production images. Use
    `make profile-image` as a convenience shortcut.

  - **Operator recipes** added to `docs/OBSERVABILITY.md §"Runtime
    Profiling"` (CPU flamegraph, heap snapshot, goroutine-leak workflow).

  - **Admin API reference** updated in `docs/ADMIN_API.md` with the
    route table and response code semantics.

  - **New config keys** (all optional, default `false`/`0`):
    `admin.profiling.enabled`, `.block_rate`, `.mutex_fraction`,
    `.max_concurrent_profiles` (default 2), `.max_profile_seconds`
    (default 60). See `config.yaml.example` for the annotated stanza.

  - **ADR 0011** filed: `docs/adr/0011-admin-profiling-endpoints.md`.

  - See `docs/plans/V0.6-OBS-1-plan.md` for full design rationale.

### Performance

- **Configurable S3 backend retry policy** (V0.6-PERF-2):
  Replaced the SDK-default retryer with a gateway-specific `aws.RetryerV2`
  implementation (`internal/s3/retry.go`) backed by the new
  `backend.retry.*` configuration stanza:

  - **Operator-configurable knobs** (all optional, defaults match SDK
    behaviour): `mode` (`standard` | `adaptive` | `off`),
    `max_attempts` (1–10, default 3), `initial_backoff` (default 100 ms),
    `max_backoff` (default 20 s), `jitter`
    (`full` | `decorrelated` | `equal` | `none`, default `full`),
    `per_operation` override map, `safe_copy_object` gate.

  - **Idempotency safeguards**: `CompleteMultipartUpload` now defaults to
    `max_attempts: 1` (non-idempotent post-commit); retrying a successful
    Complete would return `NoSuchUpload` and confuse the caller. Callers
    that need retry should do so at the application layer.

  - **HTTP 429 classified as retryable** for all backends (the SDK's
    default classifier only retries 429 if the response body contains a
    known throttle error code, which Wasabi and Hetzner do not include).

  - **Crypto errors are hard non-retryable** (`ErrInvalidEnvelope`,
    `ErrUnwrapFailed`, `ErrKeyNotFound`, `ErrProviderUnavailable`) — no
    auto-retry on tamper-detected objects.

  - **Context-aware sleep** — request cancellation interrupts a sleeping
    retry without goroutine leaks.

  - **`Retry-After` header honoured** for HTTP 429/503 responses.

  - **Three new Prometheus metrics**:
    `s3_backend_retries_total{operation, reason, mode}`,
    `s3_backend_attempts_per_request{operation}`,
    `s3_backend_retry_give_ups_total{operation, final_reason}`, and
    `s3_backend_retry_backoff_seconds` histogram.

  - **Audit event** `backend.retry_give_up` emitted on data-plane write
    give-ups (not on read-path give-ups to avoid noise).

  - **`adaptive` mode** available for contended backends; wraps the SDK's
    `retry.AdaptiveMode` token bucket.

  - **`off` mode** disables retries entirely for debug and
    conformance-test isolation.

  - See `docs/adr/0010-backend-retry-policy.md` and
    `config.yaml.example` for the full knob reference.

- **Zero-copy streaming on hot data paths** (V0.6-PERF-1): eliminated
  full-object in-memory buffers on the most allocation-heavy paths:

  - **`handleGetObject` optimised range path**: the `io.ReadAll` at the
    partial-content response stage is replaced with `io.CopyBuffer`
    directly to the response writer using a pooled 64 KiB buffer.
    `Content-Length` is computed from the already-known plaintext range,
    so no intermediate `[]byte` slice is needed.

  - **`handleCopyObject`**: the double-allocation
    (`ReadAll(decryptedReader)` → `Encrypt(bytes.NewReader(decryptedData))`
    → `ReadAll(encryptedReader)`) is reduced to a single allocation
    inside the engine. `decryptedReader` is now passed directly to
    `Encrypt`, eliminating the intermediate `decryptedData []byte`. A
    legacy-source size cap (`Server.MaxLegacyCopySourceBytes`, default
    256 MiB) is now also enforced on `handleCopyObject` (previously
    only on `UploadPartCopy`).

  - **`handleUploadPart`**: `io.ReadAll(r.Body)` and
    `io.ReadAll(encReader)` are replaced with a pooled
    `SeekableBody` wrapper (`internal/s3/seekable_body.go`) that
    satisfies the AWS SDK V2 SigV4 seekable-body contract while capping
    heap per part at `Server.MaxPartBuffer` (new config knob, default
    **64 MiB**). Parts above the cap are refused with HTTP 413 before
    any backend write occurs.

  - **Compression engine** (`internal/crypto/compression.go`):
    `Compress` now returns a streaming `io.Pipe` reader instead of
    buffering the full compressed output; `Decompress` returns a
    `*gzip.Reader` wrapping the plaintext directly. The post-hoc
    "skip if compressed ≥ original" size check is removed in favour of
    the `ShouldCompress` pre-filter (size + content-type), consistent
    with nginx / Envoy precedent. ADR 0006 addendum documents the
    behaviour change.

  - **Engine compression branch** (`internal/crypto/engine.go`): the
    `bytes.NewReader(compressedData)` intermediate re-wrap is eliminated;
    the compression pipe reader flows directly into the AEAD boundary.
    The engine Decrypt path also drops a redundant `io.ReadAll →
    bytes.NewReader` round-trip.

  - **Streaming MPU part encrypt reader**
    (`internal/crypto/mpu_encrypter.go`, Phase G): `NewMPUPartEncryptReader`
    now returns a true streaming `io.Reader` (`*mpuEncryptReader`) that
    encrypts one 64 KiB AEAD chunk per `Read` call. Peak heap per part
    is O(chunkSize + tagSize) ≈ 65 KiB regardless of part size, down
    from O(plaintext + ciphertext). The DEK is defensively copied by
    the reader so that callers may safely zero their DEK slice
    immediately after the constructor returns (fixing a latent bug
    where `defer zeroBytes(dek)` would corrupt IVs under the previous
    streaming design). IV derivation remains deterministic — retries
    produce byte-identical ciphertext.

### Added

- **Unified multi-provider conformance test suite** (V0.6-QA-4):
  Introduced `test/provider/`, `test/harness/`, and
  `test/conformance/` packages implementing a three-tier test taxonomy
  (Unit / Conformance / Soak+Load+Chaos). The new `Provider` interface
  and Testcontainers-Go-backed MinIO (`minio/minio:RELEASE.2024-11-07T00-52-20Z`),
  Garage (`dxflrs/garage:v2.3.0`), and Valkey (`valkey/valkey:8.0-alpine`)
  implementations replace the four inconsistent test harness variants
  that existed previously. 32 provider-agnostic conformance tests
  cover PutGet, Head, List, Delete, BatchDelete, CopyObject, ranged
  reads (including cross-chunk boundaries), chunked and legacy AEAD
  encryption, multipart upload (basic / abort / list-parts),
  UploadPartCopy (full / range / plaintext / legacy / mixed / abort /
  cross-bucket), object tagging, presigned URLs, key-rotation
  dual-read window, Object Lock retention / legal-hold / bypass-refused,
  metadata round-trip, and concurrent operations under `-race`.
  External S3 vendors (AWS, Wasabi, Backblaze B2, Hetzner) plug in
  via a one-file pattern and activate automatically when credentials
  are set. A mechanical `matrix_guard_test.go` AST check prevents
  provider-name literals from appearing in conformance test bodies;
  `scripts/test-isolation.sh` prevents regression to `docker-compose`
  / hard-coded ports / binary backend invocations.

  New `make` targets: `test-conformance`, `test-conformance-local`,
  `test-conformance-minio`, `test-conformance-external`,
  `test-isolation-check`. `make test-comprehensive` now runs
  tier-1 + local conformance + isolation check without requiring
  `docker-compose up`. See `docs/TESTING.md`.

  **Phase-1 hotfix**: `StartSharedMinIOServerForProvider` in
  `test/minio.go` now creates the bucket before returning, fixing the
  root cause of the `TestProvider_Compatibility` /
  `TestGateway_ProviderIntegration` failures in `make test-comprehensive`
  step 3.

### Fixed

- **User metadata was silently dropped on PUT / CopyObject / MPU**
  (uncovered by V0.6-QA-4). Four sites in `internal/api/handlers.go`
  (`handlePutObject`, `filterS3Metadata`, `handleCreateMultipartUpload`,
  `handleCopyObject`) compared `k[:11] == "x-amz-meta-"` against keys
  from `r.Header`. Go canonicalises HTTP headers to `X-Amz-Meta-Foo`
  on parse, so the case-sensitive comparison never matched and all
  `x-amz-meta-*` headers were discarded. Replaced with
  `strings.HasPrefix(strings.ToLower(k), "x-amz-meta-")` and
  lowercase the map key for downstream consistency.

- **`DeleteObjects` failed against MinIO and older S3-compatible
  backends** (uncovered by V0.6-QA-4). MinIO
  (pre-`RELEASE.2024-11-07T00-52-20Z` era) and many other backends
  only validate the legacy `Content-MD5` integrity header; AWS SDK
  v2 migrated to `x-amz-checksum-*` and no longer auto-computes
  `Content-MD5`. Added a smithy finalize-stage middleware in
  `internal/s3/client.go` that computes and sets `Content-MD5`
  from the serialised body when not already present. Idempotent
  against AWS (which also accepts the header).

### Added

- **Object Lock / Retention / Legal Hold pass-through** (V0.6-S3-2):
  the six Object-Lock subresource endpoints are now routed
  (`PUT/GET /{bucket}/{key}?retention`, `?legal-hold`, and
  `PUT/GET /{bucket}?object-lock`) with strict XML validation, and
  the three `x-amz-object-lock-*` request headers are now forwarded
  end-to-end on `PutObject`, `CopyObject`, and
  `CompleteMultipartUpload`. `GetObject` / `HeadObject` responses
  surface the backend's `x-amz-object-lock-mode`,
  `x-amz-object-lock-retain-until-date`, and
  `x-amz-object-lock-legal-hold` headers. New ADR 0008 documents
  ciphertext-locking semantics and the interaction with key rotation.

### Changed

- **`x-amz-bypass-governance-retention` is now refused rather than
  silently dropped** (V0.6-S3-2). Any request carrying a truthy value
  for this header on `PutObjectRetention`, `DeleteObject`, or
  `DeleteObjects` now returns `403 AccessDenied` with an audit event
  (`reason=admin_authorization_not_implemented`). The previous
  behaviour (silent drop plus no retention effect) produced a false
  sense of compliance. Admin-gated forwarding lands with V0.6-CFG-1.

- **`Client` interface signatures** for `PutObject`, `CopyObject`,
  and `CompleteMultipartUpload` now take an optional
  `*ObjectLockInput`. Passing `nil` preserves the pre-change
  behaviour.

### Added

- **Admin API for Key Rotation** (V0.6-CFG-1): Separate admin listener with
  bearer-token authentication providing a safe drain-and-cutover key rotation
  workflow. Endpoints: `start`, `status`, `commit`, `abort`. Includes
  `RotatableKeyManager` extension interface for adapters that support runtime
  rotation, a `RotationState` state machine with atomic in-flight wrap
  tracking, and Prometheus metrics (`kms_active_key_version`,
  `kms_rotation_operations_total`, `kms_rotation_duration_seconds`,
  `kms_rotation_in_flight_wraps`, `gateway_admin_api_enabled`).
  Documentation: `docs/ADMIN_API.md`, ADR 0007.

- **Pluggable KeyManager Interface** (V0.6-SEC-1): Refactored to a pluggable
  `KeyManager` interface with adapters for in-memory, Cosmian KMIP, and HSM
  (build-tagged). Conformance test suite shared across all adapters.

- **FIPS-Compliant Crypto Profile** (V0.6-SEC-2): Optional FIPS build profile
  via `-tags=fips`; ChaCha20-Poly1305 excluded, AES-256-GCM only. PBKDF2
  migrated to stdlib. `Dockerfile.fips` and Helm FIPS overlay provided.

- **Multipart Copy Support** (V0.6-S3-1): `UploadPartCopy` handler with
  three source-class strategies (chunked, legacy, plaintext). 5 GiB per-call
  cap, legacy source OOM-defense cap, cross-bucket copy support.

- **Encrypted Multipart Uploads** (V0.6-SEC-3, ADR 0009): Closes the
  plaintext-at-rest gap for multipart uploads. Opt-in per bucket via
  `encrypt_multipart_uploads: true` in policy files. Architecture:
  - Per-upload 32-byte DEK wrapped by the configured `KeyManager`.
  - Per-part, per-chunk AEAD IVs derived via
    `HKDF-Expand(SHA-256, dek, salt=sha256(uploadId), info=ivPrefix||BE32(part)||BE32(chunk))`.
  - Finalization manifest stored as a companion object (`<key>.mpu-manifest`),
    with a metadata pointer on the final object.
  - `UploadPartCopy` into encrypted MPU destinations re-encrypts through
    the destination DEK schedule regardless of source class.
  - Range GETs supported: part-boundary arithmetic translates plaintext
    offsets to backend ciphertext offsets.
  - Tamper detection: AES-GCM tag failure on any chunk returns 500 + audit event.
  - **Requires Valkey** for in-flight state storage (`multipart_state.valkey.addr`).
    Startup fail-closed when Valkey is unreachable and any bucket policy enables
    encrypted MPU. Emergency escape hatch: `server.disable_multipart_uploads: true`.
  - New Prometheus metrics: `gateway_mpu_encrypted_total`,
    `gateway_mpu_parts_total`, `gateway_mpu_state_store_ops_total`,
    `gateway_mpu_state_store_latency_seconds`, `gateway_mpu_valkey_up`,
    `gateway_mpu_valkey_insecure`, `gateway_mpu_manifest_bytes`,
    `gateway_mpu_manifest_storage_total`.
  - New admin endpoints (gated by existing admin bearer auth):
    `POST /admin/mpu/abort/{uploadId}`, `GET /admin/mpu/list`.
  - New audit events: `mpu.create`, `mpu.part`, `mpu.complete`,
    `mpu.abort`, `mpu.tamper_detected`, `mpu.valkey_unavailable`.
  - `/readyz` endpoint extended with per-dependency checks (kms,
    valkey) returning a 503 with a JSON `checks` map when any
    configured dependency is unhealthy. K8s-convention aliases
    `/healthz`, `/readyz`, `/livez` added.
  - Helm chart: optional `valkey` subchart dependency
    (https://valkey.io/valkey-helm/, Apache-2.0, verified
    publisher); `VALKEY_ADDR` auto-wired when
    `valkey.enabled=true`. All Valkey config keys also accept env
    var overrides (`VALKEY_ADDR`, `VALKEY_TLS_ENABLED`, etc.).
  - FIPS-compliant: AES-256-GCM + HKDF-SHA256 primitives only; no
    ChaCha20 dependency. All SEC-3 code passes `go test -tags=fips
    -race` cleanly.
  - Default: `false` in v0.6 for soak. v0.7 flips default to `true`.

- **UploadPartCopy + Encrypted MPU Integration Test Suite** (V0.6-S3-3,
  plan: `docs/plans/V0.6-S3-3-plan.md`): 18 new integration tests closing
  every gap flagged during V0.6-S3-1 and V0.6-SEC-3 delivery:
  - Tests 1–10 (`TestUploadPartCopy_{Chunked,Chunked_WithRange,Legacy,Plaintext,
    LargeSource_MustUseRange,CrossBucket,AbortMidway,MixedWithUploadPart,
    CrossBucket_ReadDenied_Integration,PlaintextSource_EncryptedDestBucket_Refused_Integration}`)
    run against a real MinIO backend.
  - Tests 11–13 (`TestUploadPartCopy_MPU_{PlaintextSource_EncryptedDest,
    ChunkedSource_EncryptedDest_WithRange,LegacySource_EncryptedDest}`)
    close the Phase-E zero-coverage gap: UploadPartCopy into encrypted-MPU
    destinations is now exercised end-to-end against MinIO + Valkey.
  - Tests 14–17 (`TestEncryptedMPU_PasswordKeyManager_{SmallObject,Ranged_GET,
    AtRestCiphertext,AbortDeletesState}`) replace the env-gated
    `test/encrypted_mpu_test.go` smoke test with proper CI-runnable assertions
    including at-rest ciphertext checks and Valkey state-deletion verification.
  - Test 18 (`TestCosmianKMS_EncryptedMPU_RoundTrip`) adds Cosmian-wrapped
    DEK coverage to the encrypted-MPU code path.
  - Test harness extensions: `StartGateway` now accepts variadic
    `TestGatewayOption` values (`WithPolicyManager`, `WithKeyManager`,
    `WithMPUStateStore`, `WithAuditLogger`, `WithHeadObjectOverride`);
    all 16 existing gateway tests compile and pass unchanged.
  - New `test/mpu_fixtures.go` with `NewTestMPUStateStore`,
    `NewTestPasswordKeyManager`, `NewRawBackendS3Client`,
    `NewTestPolicyManager`, `EncryptedMPUPolicy`, `TestBucketPrefix`.
  - `MinIOTestServer.SeedMinIOUser` helper for multi-credential tests
    (skips cleanly if `mc` CLI is absent).

### Fixed

- **`UploadPartCopy` Phase-E silent data loss** (`internal/api/upload_part_copy.go`):
  when `mpuStateStore.AppendPart` fails during an UploadPartCopy into an
  encrypted-MPU destination, the handler previously logged a warning and
  returned 200 OK, leaving the encryption state store inconsistent. The fix
  aligns this path with `handlers.go:2730-2757`: the handler now logs at
  error level, records `RecordS3Error("AppendMPUPartState", "StateUnavailable")`,
  emits a `mpu.valkey_unavailable` audit event, and returns **503
  ServiceUnavailable** so the client retries. A duplicate backend part from
  a retry is discarded by `CompleteMultipartUpload`'s ETag-set reconciliation.
  New unit test: `TestUploadPartCopy_MPU_AppendPartFailure_Returns503`.

### CI & Dependencies

- **Disabled Dependabot Go module updates**: Renovate now handles all Go
  dependency updates; Dependabot configuration removed for Go modules to
  prevent duplicate PRs.

- **Fixed Helm chart release CI pipeline**: resolved failures in the Helm
  release GitHub Actions workflow caused by incompatible action versions.

- **Fixed FIPS coverage gate**: corrected the FIPS-tagged build coverage test
  that was failing due to a test setup issue in the mutation workflow.

- **Fixed mutation testing workflow**: repaired the nightly Gremlins mutation
  CI job that had broken after the coverage gate refactor.

- Updated `github.com/aws/aws-sdk-go-v2/service/s3` to v1.100.0
- Updated `github.com/aws/smithy-go` to v1.25.1
- Updated `github.com/ovh/kmip-go` to v0.8.0
- Updated `actions/checkout` to v6
- Updated `actions/setup-go` to v6
- Updated `actions/setup-python` to v6
- Updated `actions/github-script` to v9
- Updated `actions/upload-artifact` to v7
- Updated `azure/setup-helm` to v5
- Updated Python dependency to 3.14
- Updated Go Docker base image to v1.26

### Documentation

- Migrated password-based key management docs to the KMS-centric model
  (`V0.6-DOC-1`): `docs/` updated throughout to reflect the pluggable
  `KeyManager` interface as the canonical configuration path; the legacy
  single-password stanza is documented as a compatibility alias only.

- Finalised v0.6 issue tracker (`docs/issues/v0.6-issues.md`): all
  planned items marked complete.

---

## [0.5.10] — 2026-04-17

### Security

- **Hardened authentication error handling to prevent information leakage**:
  introduced sentinel error types (`ErrSignatureMismatch`, `ErrUnknownAccessKey`,
  `ErrMissingCredentials`, `ErrSigV4NotSupportedWithPassthrough`) for reliable
  error classification without relying on string matching. Errors are now
  classified via `errors.Is()` rather than brittle message parsing, eliminating
  the risk of leaking computed HMAC signatures into response bodies. Signature
  validation now uses constant-time comparison (`hmac.Equal`) to prevent timing
  side channels. All error diagnostics are logged server-side while opaque
  responses are returned to clients.

- **Fixed possible credential exposure in logs**: sanitised log output paths
  where credential material could appear in structured log fields.

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2/config` to v1.32.15
- Updated `github.com/aws/smithy-go` to v1.25.0

---

## [0.5.9] — 2026-04-15

### Added

- **`HeadBucket` endpoint**: implemented `HEAD /{bucket}` handler with proper
  404/403 responses, closing a compatibility gap with AWS SDKs and tools that
  probe bucket existence before operations.

- **Tightened object route matching**: improved HTTP router regex to prevent
  query-parameter routes from incorrectly shadowing object-key routes.

- **CODEOWNERS file**: added repository ownership configuration.

### Dependencies

- Updated OpenTelemetry Go monorepo to v1.43.0 and v1.42.0
- Updated `golang.org/x/crypto` to v0.50.0
- Updated `golang.org/x/sys` to v0.43.0
- Updated `github.com/aws/smithy-go` to v1.24.3
- Updated AWS SDK Go v2 monorepo (multiple packages)
- Updated `actions/setup-python` to v6
- Updated `actions/github-script` to v9
- Updated `actions/deploy-pages` to v5
- Updated `actions/configure-pages` to v6
- Updated `azure/setup-helm` to v5

---

## [0.5.8] — 2026-03-02

### Dependencies

- Updated `github.com/aws/smithy-go` to v1.24.2, v1.24.1
- Updated AWS SDK Go v2 monorepo (multiple rounds)
- Updated `golang.org/x/crypto` to v0.48.0
- Updated Go Docker base image to v1.26

---

## [0.5.7] — 2026-02-09

### Documentation

- Added AI usage disclaimer document and badge to README.

### Dependencies

- Updated `golang.org/x/sys` to v0.41.0
- Updated OpenTelemetry Go monorepo to v1.40.0
- Updated `github.com/aws/aws-sdk-go-v2/service/s3` to v1.96.0
- Updated `github.com/sirupsen/logrus` to v1.9.4
- Updated `golang.org/x/crypto` to v0.47.0

---

## [0.5.6] — 2026-01-15

### Added

- **Garage S3 server integration tests**: added robust Garage S3-compatible
  server tests with automatic process cleanup for reliable CI execution.

- **Improved test output handling**: redirected comprehensive test suite output
  to log files and clarified load test steps.

- **Garage environment support in load tests**: added environment management
  helpers for Garage in the load test suite.

### Fixed

- Updated Cosmian KMS Docker run commands to use explicit entrypoint for
  compatibility with updated container images.

### Dependencies

- Updated Cosmian KMS Docker image to version 5.14.1 across documentation
  and tests.

---

## [0.5.5] — 2026-01-12

### Added

- **AWS chunked transfer encoding support**: implemented `AwsChunkedReader`
  (`internal/api/aws_chunked_reader.go`) to correctly decode the
  `aws-chunked` transfer encoding used by SDKs for streaming uploads with
  `x-amz-decoded-content-length`. Includes comprehensive unit tests and a
  regression test suite for chunked multipart uploads.

- **Renovate dependency management**: migrated from Dependabot to Renovate
  for automated dependency updates (`renovate.json`).

### Dependencies

- Updated `golang.org/x/sys` to v0.40.0
- Updated AWS SDK Go v2 monorepo (multiple packages)
- Updated `github.com/prometheus/common` to v0.67.5
- Updated `actions/checkout` to v6
- Updated `github.com/ovh/kmip-go` to v0.7.2

---

## [0.5.4] — 2025-12-09

### Dependencies

- Updated `go.opentelemetry.io/otel/exporters/stdout/stdouttrace`
- Updated `github.com/aws/aws-sdk-go-v2/service/s3`
- Updated `golang.org/x/sys` from v0.38.0 to v0.39.0
- Updated `go.opentelemetry.io/otel/sdk` from v1.38.0 to v1.39.0

---

## [0.5.3] — 2025-12-06

### Added

- **Enhanced bucket creation handling**: improved `handleCreateBucket` to
  differentiate between proxied and non-proxied bucket scenarios, returning
  correct `BucketAlreadyExists` or `NotImplemented` errors as appropriate.
  Added comprehensive test coverage for bucket creation paths.

### Dependencies

- Updated `github.com/aws/smithy-go` from v1.23.2 to v1.24.0
- Updated `github.com/aws/aws-sdk-go-v2/service/s3` and `config` (multiple)
- Updated Alpine base image from 3.22 to 3.23

---

## [0.5.2] — 2025-11-24

### Added

- **Improved error handling and bucket creation logic**: added `NoSuchBucket`
  error translation in `TranslateError` for more descriptive S3 error
  responses. Updated route definitions for proper regex matching. Added
  integration tests verifying bucket creation behaviour through the gateway.

### Fixed

- Ensured consistent code formatting across multiple source files.

---

## [0.5.1] — 2025-11-22

### Dependencies

- Updated `golang.org/x/crypto` from v0.44.0 to v0.45.0
- Updated `github.com/aws/aws-sdk-go-v2/service/s3`

---

## [0.5.0] — 2025-11-22

### Added

- **Object tagging support**: implemented `PutObjectTagging`, `GetObjectTagging`,
  and `DeleteObjectTagging` endpoints with full XML validation and pass-through
  to the backend.

- **Presigned URL support**: implemented presigned URL generation and validation,
  allowing time-limited pre-authenticated access to objects through the gateway.

- **Per-bucket policy configuration**: introduced a policy manager enabling
  per-bucket configuration of encryption settings, key management, and
  behavioural overrides from YAML policy files.

- **Parallel chunk encryption/decryption**: implemented concurrent AEAD chunk
  processing to improve throughput on multi-core systems for large object
  transfers.

- **Key rotation policy and metrics**: added key rotation scheduling with
  associated Prometheus metrics tracking active key version and rotation events.

- **Hardware acceleration detection**: added detection and metrics reporting
  for AES-NI and other CPU crypto acceleration features.

- **Enhanced audit logging configuration**: expanded audit log options with
  configurable fields, output formats, and filtering capabilities.

- **Enhanced metrics with context support**: propagated request context through
  metrics recording to enable per-request labelling.

- **Chaos testing for backend resilience**: added chaos test scenarios
  simulating backend failures, network partitions, and latency injection.

- **Fuzz testing for metadata and range calculations**: added Go fuzzing targets
  covering metadata parsing edge cases and range offset arithmetic.

- **External S3 provider integration testing**: extended the integration test
  suite with support for testing against real external S3 providers (AWS,
  Wasabi, Backblaze B2, Hetzner) when credentials are configured.

- **Shared MinIO server for provider tests**: implemented a shared MinIO
  instance for provider-agnostic conformance test execution without per-test
  container startup overhead.

### Changed

- **Enhanced security context and network policies**: tightened Kubernetes
  security contexts and network policy egress/ingress rules in Helm chart.

---

## [0.4.2] — 2025-11-18

### Documentation

- Updated configuration and deployment documentation for improved clarity
  and completeness.

### Dependencies

- Updated `github.com/prometheus/common` from v0.66.1 to v0.67.2

---

## [0.4.1] — 2025-11-17

### Added

- **Backblaze B2 integration tests**: added a comprehensive integration test
  suite for Backblaze B2 S3-compatible storage, covering encryption round-trips,
  multipart uploads, and error handling.

- **Cosmian KMIP integration**: integrated Cosmian KMIP support for enterprise
  key management. Includes Docker-based Cosmian KMS setup for CI and development,
  comprehensive KMIP configuration documentation, and health check functionality
  for KMS connectivity.

- **Debug logging**: added a `debug` log level with structured fields for
  detailed request/response tracing, controllable at runtime without restart.

- **KMS health check**: implemented a readiness check for the configured KMS
  endpoint surfaced on the `/readyz` endpoint.

### Changed

- Enhanced Makefile with additional testing commands and targets for
  comprehensive test execution.

---

## [0.4.0] — 2025-11-16

### Added

- **Range request optimisation for chunked encryption**: implemented efficient
  range GET handling that translates plaintext byte ranges to ciphertext chunk
  boundaries, avoiding full object decryption for partial reads.

- **Metadata compaction policy** (V0.4-SEC-2): implemented a metadata fallback
  storage strategy for backends with strict object metadata size limits (e.g.
  AWS S3's 2 KB limit). Encryption metadata that exceeds the limit is stored
  as a sidecar object, with a pointer in the object's user metadata.

- **Multipart upload stability and interop** (V0.4-S3-2): improved multipart
  upload compatibility across S3-compatible backends. Note: multipart uploads
  in v0.4 are stored without client-side encryption (encryption gap closed in
  v0.6-SEC-3); `server.disable_multipart_uploads: true` can be set to prevent
  unencrypted multipart objects at the cost of large-file support.

- **List operations parity** (V0.4-S3-1): implemented full `ListObjectsV2`
  and `ListObjects` (v1) parity including `delimiter`, `prefix`, `continuation-token`,
  `max-keys`, and `fetch-owner` parameters.

- **Hot-reload of non-crypto configuration** (V0.4-CFG-1): the gateway now
  watches the config file for changes and reloads non-cryptographic settings
  (log level, rate limits, access log format, etc.) without restart using
  `fsnotify`.

- **OpenTelemetry distributed tracing** (V0.4-OBS-1): added OTLP trace export
  for all gateway request handlers with span attributes covering request method,
  bucket, key, response status, and encryption operation type.

- **Access log presets** (V0.4-OBS-2): structured access logging with
  configurable JSON and Common Log Format (CLF) presets. Sensitive headers
  (`Authorization`, `x-amz-security-token`) are redacted automatically.

- **Backpressure and streaming tuning** (V0.4-PERF-2): added configurable
  read/write buffer sizes, connection timeouts, and goroutine pool limits to
  prevent memory spikes under high concurrency.

- **Buffer pooling** (V0.4-PERF-1): implemented `sync.Pool`-backed byte buffer
  pools for AEAD chunk encryption/decryption, reducing GC pressure and
  allocation overhead on hot paths.

- **Enhanced Helm chart with TLS and monitoring** (V0.4-OPS-1): the Helm chart
  now supports TLS termination at the gateway pod via cert-manager certificates,
  Prometheus `ServiceMonitor` and `PodMonitor` resources, and configurable
  resource requests/limits.

- **Additional Helm chart knobs** (V0.4-OPS-2): exposed extra configuration
  values including replica count, HPA parameters, PodDisruptionBudget, topology
  spread constraints, and extra environment variables.

- **Load and regression test suite** (V0.4-QA-2): added a `k6`-based load
  test suite covering range GET, multipart upload, and concurrent PutObject
  scenarios with MinIO as the backend. Baseline results committed to repository.

- **Architecture Decision Records and diagrams** (V0.4-DOC-1): added exported
  architecture diagrams and ADR documents covering chunked encryption design,
  metadata compaction, multipart limitations, and range request handling.

- **Option to disable multipart uploads**: added `server.disable_multipart_uploads`
  config knob to completely block multipart uploads at the gateway layer, useful
  when maximum at-rest security is required and large-file uploads are not needed.

### Fixed

- Fixed `recordLatency` parameter types causing compilation errors.
- Fixed multipart upload route registration to ensure
  `?uploads` query parameter routes are matched before the generic PUT handler.

---

## [0.3.10] — 2025-11-14

### Documentation

- Added Docker Compose setup instructions and example configuration to the
  project documentation for easier local development and evaluation deployments.

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2/config`
- Updated `github.com/aws/aws-sdk-go-v2/service/s3`
- Updated `github.com/aws/aws-sdk-go-v2/credentials`
- Updated `golang.org/x/crypto` from v0.43.0 to v0.44.0

---

## [0.3.9] — 2025-11-08

### Dependencies

- Updated `github.com/aws/aws-sdk-go-v2/config`
- Updated `github.com/aws/aws-sdk-go-v2/credentials`
- Updated `github.com/aws/aws-sdk-go-v2/service/s3`

---

## [0.3.8] — 2025-11-04

### Added

- **Multipart upload content-length optimisation**: improved multipart upload
  handling to compute and forward correct `Content-Length` values to the backend,
  reducing compatibility issues with strict S3 implementations.

---

## [0.3.7] — 2025-11-04

### Fixed

- **Multipart upload route registration**: registered the multipart upload
  initiation route (`PUT /{bucket}/{key}?uploads`) before the generic
  `PUT /{bucket}/{key}` route to ensure correct handler dispatch when both
  routes could match.

---

## [0.3.6] — 2025-11-04

### Added

- **TLS support for Helm Service and ServiceMonitor**: the Helm chart now
  supports configuring TLS for the gateway service endpoint and for
  Prometheus `ServiceMonitor` scrape connections.

---

## [0.3.5] — 2025-11-04

### Added

- **Helm NetworkPolicy egress for S3 backend**: enhanced the generated
  `NetworkPolicy` to include egress rules allowing the gateway pods to reach
  the configured S3 backend endpoint, preventing silent connectivity failures
  in strict network environments.

---

## [0.3.4] — 2025-11-04

### Added

- **Helm NetworkPolicy namespace isolation**: added namespace-scoped ingress
  rules to the generated `NetworkPolicy`, allowing operators to restrict which
  namespaces can reach the gateway.

---

## [0.3.3] — 2025-11-04

### Added

- **Liveness and readiness probe TLS support**: enhanced the Helm chart's
  probe configuration to support TLS-enabled health check endpoints, ensuring
  Kubernetes probes work correctly when the gateway is configured with TLS.

---

## [0.3.2] — 2025-11-04

### Added

- **cert-manager integration in Helm chart**: added optional cert-manager
  `Certificate` resource support for automatic TLS certificate management and
  rotation. Configurable via `tls.certManager.enabled` in Helm values.

- **Issue tracking and implementation guide**: added `docs/issues/` tracking
  documents covering planned milestones v0.4 through v1.0 with detailed
  implementation notes.

### Dependencies

- Updated `github.com/aws/smithy-go` from v1.23.1 to v1.23.2

---

## [0.3.1] — 2025-11-03

### Fixed

- **Signature V4 with client credential passthrough**: fixed a compatibility
  issue where using `use_client_credentials: true` in the backend configuration
  would break AWS Signature V4 request signing. The gateway now correctly
  passes through client-provided credentials for backend requests.

### Documentation

- Enhanced README with improved clarity and completeness.
- Updated roadmap milestone versions in `ROADMAP.md`.

---

## [0.3.0] — 2025-11-02

### Added

- **Client credentials in backend configuration**: added `use_client_credentials`
  configuration option allowing the gateway to forward the connecting client's
  AWS credentials directly to the backend S3 service instead of using a fixed
  service account. Enables transparent credential pass-through for multi-tenant
  deployments.

### Dependencies

- Updated Alpine base image from 3.20 to 3.22

---

## [0.2.0] — 2025-11-02

### Added

- **Chunked encryption for streaming and multipart uploads**: implemented
  AEAD chunked encryption that splits objects into fixed-size chunks (default
  64 KiB), each independently encrypted with AES-256-GCM or ChaCha20-Poly1305.
  Enables efficient range requests without full object decryption.

- **Optimised range requests for chunked encryption**: implemented range GET
  translation that maps plaintext byte ranges to the minimum required set of
  ciphertext chunks, decrypts only those chunks, and returns the requested
  plaintext slice. Documented in `docs/CHUNKED_ENCRYPTION.md`.

- **Optional `Content-Length` on `PutObject`**: the gateway now correctly
  handles `PutObject` requests with or without `Content-Length`, computing
  the encrypted output size when needed.

- **Initial Helm chart**: added a production-ready Helm chart for deploying
  the S3 Encryption Gateway on Kubernetes, including `Deployment`,
  `Service`, `ServiceAccount`, `ConfigMap`, `NetworkPolicy`, and optional
  `Ingress` resources.

- **GitHub Actions CI/CD workflows**: added workflows for Helm chart linting,
  testing (`helm/chart-testing-action`), and release (`helm/chart-releaser-action`).

- **Streaming and reduced buffering**: optimised the request proxy pipeline
  to stream request and response bodies where possible, reducing peak memory
  usage for large objects.

- **AAD binding and key rotation support**: bound Additional Authenticated
  Data (AAD) in AEAD operations to the object path, preventing ciphertext
  transplantation attacks. Added a key resolver interface enabling transparent
  read-side decryption with old keys while encrypting new objects with the
  current key.

- **Service account and network policy in Helm**: added Kubernetes
  `ServiceAccount` with optional IRSA/Workload Identity annotations and a
  `NetworkPolicy` restricting ingress to labeled sources.

### Fixed

- Stripped `x-amz-meta-` prefix before passing user metadata to the AWS
  SDK `PutObject` call to prevent `InvalidArgument` errors from backends
  that do not accept the prefix in the SDK input struct.

- Removed `MetaChunkCount` from the initial metadata write to prevent
  S3 rejection on `CreateMultipartUpload`; chunk count is now written only
  on `CompleteMultipartUpload`.

- Corrected `Range` header handling in `GetObject`, fixed header ordering,
  and returned the real ETag on `CopyObject` responses.

- Resolved a nil pointer panic in integration tests when Docker is
  unavailable.

---

## [0.1.0] — 2025-11-02

### Added

- **Initial release** of S3 Encryption Gateway.

- **Transparent AES-256-GCM encryption proxy**: a Go HTTP reverse proxy that
  encrypts objects on upload and decrypts on download, storing ciphertext on
  any S3-compatible backend without requiring client-side changes beyond
  pointing the S3 endpoint at the gateway.

- **ChaCha20-Poly1305 cipher support**: alternative AEAD cipher selectable
  via configuration for environments where AES-NI hardware acceleration is
  unavailable.

- **Password-based key derivation**: PBKDF2-derived encryption keys from a
  master password, with per-object random IVs stored in object user metadata.

- **Phase 3 S3 API compatibility**: implemented `PutObject`, `GetObject`,
  `HeadObject`, `DeleteObject`, `DeleteObjects`, `CopyObject`,
  `ListObjectsV2`, `CreateMultipartUpload`, `UploadPart`,
  `CompleteMultipartUpload`, `AbortMultipartUpload`, and `ListParts`
  handlers.

- **TLS support and security hardening**: configurable TLS for the gateway
  listener with mutual TLS option; hardened HTTP server timeouts.

- **Configurable S3 provider support**: generic endpoint-based backend
  configuration compatible with AWS S3, MinIO, Garage, and any
  S3-compatible service.

- **Proxied bucket configuration**: per-bucket proxy configuration mapping
  gateway bucket names to backend bucket names with optional path-style
  addressing.

- **Request body size logging**: middleware capturing and logging request
  body sizes for observability.

- **MinIO integration test infrastructure**: test harness for running
  integration tests against a local MinIO instance.

- **MIT License**.
# V1.0 security

- Add strict SigV4 streaming-chain verification, checksum trailers, bounded
  atomic spooling, and fail-closed rejection of malformed or unknown streaming
  payload modes.
