# Roadmap

**Reviewed for `0.13.0-rc5` candidate preparation on December 8, 2026.**

For current behavior, use [S3 compatibility](S3_API_IMPLEMENTATION.md) and the
[changelog](../CHANGELOG.md). An issue, proposal, or implementation branch is not
evidence that a capability has shipped. No delivery dates are committed below.

## Included in the 0.13.0-rc5 candidate

| Work | Tracking | Scope |
|---|---|---|
| Gateway-managed CORS | [#322](https://github.com/cloud37/s3-encryption-gateway/issues/322) | Opt-in; absent from v0.12.3 |
| Presigned POST Object form uploads | [#353](https://github.com/cloud37/s3-encryption-gateway/issues/353) | Bounded provider-dependent subset; browser support depends on gateway-managed CORS |
| Signed zero Content-Length through reverse proxies | [#356](https://github.com/cloud37/s3-encryption-gateway/issues/356) | Included in `0.13.0-rc5`; absent from v0.12.3 |
| s3cmd upload ETags | [#454](https://github.com/cloud37/s3-encryption-gateway/issues/454) | Non-FIPS encrypted PUT and multipart part acknowledgments; coordinated multipart rollout required |

See the [S3 reference](S3_API_IMPLEMENTATION.md) for compatibility scope and
provider limitations; an issue or proposal is not evidence of additional support.

## Longer-Term Directions

AWS KMS, Azure Key Vault, GCP Cloud KMS, and a Kubernetes Operator remain possible
future work. OpenBao/HashiCorp Vault Transit and local envelope keys are already
supported; see [key management](KMS_COMPATIBILITY.md).

## Historical Planning

Earlier milestone proposals and implementation decisions remain in
[plans](plans/), [issue records](issues/), and [ADRs](adr/). Their relative dates,
unchecked tasks, and historical assumptions are not the current support matrix.
Do not copy those checklists into operational guides. Released changes and upgrade
requirements belong in the changelog and [migration guide](MIGRATION.md).
