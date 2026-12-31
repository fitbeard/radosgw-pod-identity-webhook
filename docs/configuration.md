# Configuration Reference

## Resolution Precedence

Settings are resolved per Pod in the following order (highest precedence first):

1. **Pod annotations** (`inject`, `skip-containers`, `token-expiration`)
2. **ServiceAccount annotations** (`radosgw.ceph.io/*`)
3. **ConfigMap role-map entry** (when `--role-map-configmap` is enabled, matched by `<namespace>/<serviceaccount>`)
4. **Webhook CLI defaults**

If neither the ServiceAccount nor the ConfigMap role-map defines a `role-arn`, the Pod is allowed through unmutated. If an explicit annotation is malformed (for example, an invalid RGW Role ARN, invalid endpoint URL, or out-of-range expiration), the webhook denies Pod creation (**fail-closed**) with an HTTP 400 `AdmissionResponse` status message.

---

## Annotations

All keys use `--annotation-prefix` (default: `radosgw.ceph.io`).

### ServiceAccount Annotations

| Annotation | Description |
|---|---|
| `radosgw.ceph.io/role-arn` | Target Ceph RGW IAM Role ARN. Supports standalone (`arn:aws:iam:::role/<name>`), account-scoped (`arn:aws:iam::RGW<17-digits>:role/<name>`), and tenant-scoped (`arn:aws:iam::<tenant>:role/<name>`). |
| `radosgw.ceph.io/audience` | Projected ServiceAccount JWT audience (default: `radosgw-sts`). Must match the RGW OIDC provider `ClientIDList` and `<issuer>:aud` / `<issuer>:app_id` trust policy condition. |
| `radosgw.ceph.io/token-expiration` | Projected token lifetime in seconds (`>= 600`, bounded by `--min-token-expiration` and `--max-token-expiration`). |
| `radosgw.ceph.io/endpoint-url` | Overrides `AWS_ENDPOINT_URL`. |
| `radosgw.ceph.io/endpoint-url-sts` | Overrides `AWS_ENDPOINT_URL_STS` (for split STS/S3 RGW frontends). |
| `radosgw.ceph.io/endpoint-url-s3` | Overrides `AWS_ENDPOINT_URL_S3`. |
| `radosgw.ceph.io/region` | Overrides `AWS_REGION` and `AWS_DEFAULT_REGION` (RGW zonegroup name). |
| `radosgw.ceph.io/ca-bundle-configmap` | ConfigMap name (in the Pod's namespace) containing the custom CA PEM bundle. Clears any inherited Secret CA bundle. Mutually exclusive with `ca-bundle-secret`. |
| `radosgw.ceph.io/ca-bundle-secret` | Secret name (in the Pod's namespace) containing the custom CA PEM bundle. Clears any inherited ConfigMap CA bundle. Mutually exclusive with `ca-bundle-configmap`. |
| `radosgw.ceph.io/ca-bundle-key` | Data key inside the CA ConfigMap/Secret (default: `ca.crt`). |
| `radosgw.ceph.io/role-session-name` | Value or Go template for `AWS_ROLE_SESSION_NAME`. Available template fields: `{{.Namespace}}`, `{{.PodName}}`, `{{.ServiceAccount}}`. Output is sanitized to STS-valid characters (`[A-Za-z0-9_=,.@-]`, 2–64 chars). |

### Pod Annotations

| Annotation | Description |
|---|---|
| `radosgw.ceph.io/inject` | Set to `"false"` to opt out a specific Pod even if its ServiceAccount has a role configured. |
| `radosgw.ceph.io/skip-containers` | Comma-separated list of `containers` or `initContainers` names to leave untouched. |
| `radosgw.ceph.io/token-expiration` | Per-Pod projected JWT expiration override in seconds. |

---

## ConfigMap Role Mapping

When `--role-map-configmap` is set, the webhook watches that single ConfigMap in `--role-map-namespace` (defaulting to `POD_NAMESPACE`) and reloads mappings automatically. Invalid updates are rejected while preserving the last-known-good map and incrementing `radosgw_webhook_rolemap_reload_errors_total`.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: radosgw-pod-identity-webhook-role-map
  namespace: radosgw-pod-identity-webhook
data:
  mappings.yaml: |
    "prod/backup-worker":
      roleArn: "arn:aws:iam::RGW12345678901234567:role/apps/backup-writer"
      audience: "radosgw-sts"
      tokenExpiration: 3600
      endpointUrl: "https://s3.ceph.internal"
      region: "default"
      caBundleConfigMap: "radosgw-ca"
      caBundleKey: "ca.crt"
      roleSessionName: "{{.Namespace}}-{{.PodName}}"
```

---

## Custom CA Trust (`AWS_CA_BUNDLE`) Across Namespaces

Kubernetes Pod volumes can only reference a `ConfigMap` or `Secret` in the **same namespace as the Pod**. When using a cluster-wide `--ca-bundle-configmap=radosgw-ca` default, ensure that ConfigMap is synced into workload namespaces (for example using `cert-manager`'s [`trust-manager`](https://cert-manager.io/docs/trust/trust-manager/) `Bundle` resource or a Kyverno sync policy).

---

## CLI Flags

| Flag | Default | Description |
|---|---|---|
| `--listen-addr` | `:8443` | Webhook HTTPS listen address (`/mutate`) |
| `--metrics-addr` | `:9090` | Observability HTTP listen address (`/metrics`, `/healthz`, `/readyz`) |
| `--tls-cert-file` | `/etc/webhook/certs/tls.crt` | Path to TLS server certificate PEM |
| `--tls-key-file` | `/etc/webhook/certs/tls.key` | Path to TLS server key PEM |
| `--tls-min-version` | `1.3` | Minimum TLS version (`1.2` or `1.3`) |
| `--tls-reload-interval` | `30s` | Interval for checking TLS cert/key file rotations (also reloaded on `SIGHUP`) |
| `--shutdown-timeout` | `15s` | Graceful HTTP shutdown timeout |
| `--kubeconfig` | `""` | Path to kubeconfig (uses in-cluster config when empty) |
| `--annotation-prefix` | `radosgw.ceph.io` | Annotation key prefix |
| `--token-audience` | `radosgw-sts` | Default projected JWT audience |
| `--token-mount-path` | `/var/run/secrets/radosgw.ceph.io/serviceaccount` | Mount path for projected JWT |
| `--token-filename` | `token` | Projected JWT filename |
| `--token-expiration` | `86400` | Default JWT TTL in seconds |
| `--min-token-expiration` | `600` | Minimum allowed JWT TTL in seconds (`>= 600`) |
| `--max-token-expiration` | `86400` | Maximum allowed JWT TTL in seconds |
| `--token-expiration-jitter` | `0` | Optional random jitter (seconds) added up to `--max-token-expiration` |
| `--token-file-mode` | `0444` | Octal file mode for projected token and CA bundle mounts |
| `--endpoint-url` | `""` | Default `AWS_ENDPOINT_URL` |
| `--endpoint-url-sts` | `""` | Default `AWS_ENDPOINT_URL_STS` |
| `--endpoint-url-s3` | `""` | Default `AWS_ENDPOINT_URL_S3` |
| `--region` | `""` | Default `AWS_REGION` / `AWS_DEFAULT_REGION` |
| `--ca-bundle-configmap` | `""` | Default CA bundle ConfigMap name (in Pod namespace) |
| `--ca-bundle-secret` | `""` | Default CA bundle Secret name (in Pod namespace) |
| `--ca-bundle-key` | `ca.crt` | Data key inside CA bundle ConfigMap/Secret |
| `--ca-bundle-mount-path` | `/var/run/secrets/radosgw.ceph.io/ca` | Mount path for CA bundle volume |
| `--role-session-name` | `""` | Default `AWS_ROLE_SESSION_NAME` value or template |
| `--sa-cache-grace-period` | `5s` | Timeout for direct API fallback on SA cache miss (`0` disables fallback) |
| `--role-map-configmap` | `""` | Optional role-map ConfigMap name |
| `--role-map-namespace` | `$POD_NAMESPACE` | Namespace of `--role-map-configmap` |
| `--role-map-key` | `mappings.yaml` | Data key inside `--role-map-configmap` |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |
| `--log-format` | `json` | `json` or `text` |
