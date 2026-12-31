# radosgw-pod-identity-webhook

A clean-room Kubernetes `MutatingAdmissionWebhook` dedicated to **Ceph RADOS Gateway (RGW) STS WebIdentity** (`AssumeRoleWithWebIdentity`).

It injects projected Kubernetes ServiceAccount OIDC JWT tokens and standard S3/STS SDK environment variables (`AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ENDPOINT_URL`, `AWS_REGION`, optional `AWS_CA_BUNDLE`, etc.) into pods so Kubernetes workloads access Ceph RGW S3 with **zero static credentials**.

Part of the Ceph RadosGW tooling suite alongside:
- [`terraform-provider-radosgw`](https://github.com/fitbeard/terraform-provider-radosgw) — provision RGW OIDC providers, IAM roles, and trust policies
- [`radosgw-assume`](https://github.com/fitbeard/radosgw-assume) — CLI OIDC → RGW STS temporary credentials for humans
- [`radosgw-exporter`](https://github.com/fitbeard/radosgw-exporter) — Prometheus metrics for RGW storage, quotas, and accounts

## Key Features

- **Modern `admission.k8s.io/v1` only** — pure Go (`CGO_ENABLED=0`), zero `aws-sdk-go-v2` dependencies, `log/slog`, distroless non-root image, Pod Security Standards `restricted`.
- **RadosGW-first capabilities:**
  - Full RGW IAM Role ARN validation across all three Ceph forms:
    - Standalone: `arn:aws:iam:::role/<path>/<name>`
    - Account-scoped (Squid 19+): `arn:aws:iam::RGW<17-digits>:role/<path>/<name>`
    - Tenant-scoped: `arn:aws:iam::<tenant>:role/<path>/<name>`
  - Endpoint injection: `AWS_ENDPOINT_URL` plus optional split `AWS_ENDPOINT_URL_STS` and `AWS_ENDPOINT_URL_S3`.
  - On-prem PKI trust: read-only ConfigMap or Secret volume mount + `AWS_CA_BUNDLE`.
  - `AWS_REGION` / `AWS_DEFAULT_REGION` (RGW zonegroup) and optional templated `AWS_ROLE_SESSION_NAME`.
  - Configurable projected JWT audience (defaults to `radosgw-sts` to match RGW OIDC `ClientIDList` and `<issuer>:aud` / `<issuer>:app_id` trust policies) and expiration bounds (`>= 600s` + optional jitter).
- **Flexible identity binding:** ServiceAccount annotations (`radosgw.ceph.io/*`) and/or a live-reloaded ConfigMap SA-to-role map (`--role-map-configmap`).
- **Fail-closed on explicit config errors:** Malformed explicit annotations (e.g. invalid Role ARN or out-of-range expiration) are denied immediately at Pod creation rather than silently failing S3 auth at runtime.
- **Idempotent & safe:** Never overwrites user-defined `AWS_*` env vars or existing volumes/mounts; honors per-pod `radosgw.ceph.io/skip-containers` and `radosgw.ceph.io/inject: "false"`.
- **Production runtime:** Atomic file-based TLS hot-reload (cert-manager friendly, TLS 1.3 default), ServiceAccount informer cache with bounded API fallback, dedicated Prometheus `/metrics`, `/healthz`, `/readyz`, and graceful shutdown.

## Quick Start (Helm)

Prerequisites: Kubernetes 1.28+ with OIDC discovery reachable by Ceph RGW, and `cert-manager` installed (or provide your own TLS Secret + CA bundle).

```bash
helm install radosgw-pod-identity-webhook \
  oci://ghcr.io/fitbeard/charts/radosgw-pod-identity-webhook \
  --namespace radosgw-pod-identity-webhook --create-namespace \
  --set config.endpointUrl=https://s3.ceph.internal \
  --set config.region=default
```

Annotate a workload ServiceAccount:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: my-s3-app
  namespace: default
  annotations:
    radosgw.ceph.io/role-arn: "arn:aws:iam::RGW12345678901234567:role/app-reader"
```

Any newly created Pod using `serviceAccountName: my-s3-app` receives:
- Projected JWT volume `radosgw-sts-token` mounted read-only at `/var/run/secrets/radosgw.ceph.io/serviceaccount/token` (audience `radosgw-sts`)
- `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ENDPOINT_URL`, `AWS_REGION`, `AWS_DEFAULT_REGION` (and `AWS_CA_BUNDLE` / split endpoints / `AWS_ROLE_SESSION_NAME` when configured)

## Documentation

- [Configuration Reference](docs/configuration.md) — CLI flags, annotations, precedence rules, ConfigMap role-map format, and `AWS_CA_BUNDLE` setup.
- [Ceph RadosGW STS & OIDC Setup](docs/radosgw-setup.md) — configuring `rgw_sts_key`, Kubernetes OIDC discovery, and provisioning roles with `terraform-provider-radosgw`.
- [End-to-End Testing](docs/e2e-testing.md) — verifying real projected JWT → RGW `AssumeRoleWithWebIdentity` → S3 access on Kind + local Ceph RGW.

## Development

```bash
make test       # go test -race -count=1 ./...
make vet        # go vet ./...
make lint       # golangci-lint run
make helm-lint  # helm lint charts/radosgw-pod-identity-webhook
make build      # CGO_ENABLED=0 static binary
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
