# Roadmap

**Reviewed for `0.13.0` release preparation on December 11, 2026.**

For current behavior, use [S3 compatibility](S3_API_IMPLEMENTATION.md) and the
[changelog](../CHANGELOG.md). An issue, proposal, or implementation branch is not
evidence that a capability has shipped. No delivery dates are committed below.

## Included in 0.13.0

| Work | Tracking | Scope |
|---|---|---|
| Gateway-managed CORS | [#322](https://github.com/cloud37/s3-encryption-gateway/issues/322) | Opt-in; absent from v0.12.3 |
| Presigned POST Object form uploads | [#353](https://github.com/cloud37/s3-encryption-gateway/issues/353) | Bounded provider-dependent subset; browser support depends on gateway-managed CORS |
| Signed zero Content-Length through reverse proxies | [#356](https://github.com/cloud37/s3-encryption-gateway/issues/356) | Included in `0.13.0`; absent from v0.12.3 |
| s3cmd upload ETags | [#454](https://github.com/cloud37/s3-encryption-gateway/issues/454) | Non-FIPS encrypted PUT and multipart part acknowledgments; coordinated multipart rollout required |

See the [S3 reference](S3_API_IMPLEMENTATION.md) for compatibility scope and
provider limitations; an issue or proposal is not evidence of additional support.

## Longer-Term Directions

AWS KMS, Azure Key Vault, GCP Cloud KMS, and a Kubernetes Operator remain possible
future work. OpenBao/HashiCorp Vault Transit and local envelope keys are already
supported; see [key management](KMS_COMPATIBILITY.md).

HTTP/2 backend upload performance investigation ([#462](https://github.com/cloud37/s3-encryption-gateway/issues/462))
is backlog work: measure stream and connection flow control and evaluate bounded
HTTP/2 connection pooling or other changes against representative workloads.
The HTTP/1.1 default is a mitigation, not a substitute for that investigation.

## Historical Planning

Earlier milestone proposals and implementation decisions remain in
[plans](plans/), [issue records](issues/), and [ADRs](adr/). Their relative dates,
unchecked tasks, and historical assumptions are not the current support matrix.
Do not copy those checklists into operational guides. Released changes and upgrade
requirements belong in the changelog and [migration guide](MIGRATION.md).
