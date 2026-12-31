# Ceph RadosGW STS & Kubernetes OIDC Setup

## 1. Enable STS on Ceph RGW

Generate a 32-character hex STS encryption key (`AES-256-CBC`) and enable STS in Ceph config:

```bash
STS_KEY=$(openssl rand -hex 16)
ceph config set client.rgw rgw_s3_auth_use_sts true
ceph config set client.rgw rgw_sts_key "$STS_KEY"
```

Restart the RGW daemons after updating `rgw_sts_key`.

## 2. Expose Kubernetes OIDC Discovery to RGW

Ceph RGW validates projected ServiceAccount JWTs by fetching `/.well-known/openid-configuration` and the JWKS URI from your Kubernetes OIDC issuer URL.

Verify what your cluster's ServiceAccount issuer is:

```bash
kubectl get --raw /.well-known/openid-configuration | jq .
```

Ensure Ceph RGW can reach both the `issuer` discovery document and `jwks_uri` over HTTPS (either via an external OIDC discovery bucket/proxy or an in-cluster/reachable API server endpoint with unauthenticated read access to `/openid/v1/jwks` and `/.well-known/openid-configuration`).

> **Thumbprint note:** Ceph RGW only verifies the OIDC provider thumbprint against certificate chains when the IdP's JWKS exposes `x5c` entries. Standard Kubernetes `jwks_uri` payloads do not include `x5c`, so any 40-hex-char placeholder thumbprint is accepted while JWT signatures are still cryptographically verified against the JWKS public keys. If your OIDC proxy exposes `x5c`, supply the SHA-1 fingerprint(s) of the `x5c` DER certificates.

## 3. Provision RGW OIDC Provider & IAM Role (Terraform)

Using [`terraform-provider-radosgw`](https://github.com/fitbeard/terraform-provider-radosgw):

> **RGW Trust Policy Audience Condition:** Ceph RGW populates **both** `<issuer-without-scheme>:aud` and its documented alias `<issuer-without-scheme>:app_id` from the JWT `aud` claim. Either condition key works in the role trust policy.

```terraform
locals {
  oidc_issuer          = "https://oidc.k8s.example.com"
  oidc_issuer_no_proto = "oidc.k8s.example.com"
  token_audience       = "radosgw-sts"
  k8s_subject          = "system:serviceaccount:default:my-s3-app"
}

resource "radosgw_iam_openid_connect_provider" "k8s" {
  url             = local.oidc_issuer
  client_id_list  = [local.token_audience]
  thumbprint_list = ["0000000000000000000000000000000000000000"]
}

resource "radosgw_iam_role" "my_s3_app" {
  name                 = "my-s3-app-role"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = [radosgw_iam_openid_connect_provider.k8s.arn]
        }
        Action = ["sts:AssumeRoleWithWebIdentity"]
        Condition = {
          StringEquals = {
            "${local.oidc_issuer_no_proto}:aud" = local.token_audience
            "${local.oidc_issuer_no_proto}:sub" = local.k8s_subject
          }
        }
      }
    ]
  })
}

resource "radosgw_iam_role_policy" "my_s3_app_s3" {
  role = radosgw_iam_role.my_s3_app.name
  name = "s3-read-app-bucket"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetObject", "s3:PutObject"]
        Resource = ["arn:aws:s3:::app-data", "arn:aws:s3:::app-data/*"]
      }
    ]
  })
}
```

## 4. Annotate the ServiceAccount

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: my-s3-app
  namespace: default
  annotations:
    radosgw.ceph.io/role-arn: "arn:aws:iam:::role/my-s3-app-role"
    radosgw.ceph.io/audience: "radosgw-sts"
    radosgw.ceph.io/endpoint-url: "https://s3.ceph.internal"
    radosgw.ceph.io/region: "default"
```

Standard AWS SDKs (`aws-sdk-go-v2`, `boto3`, AWS CLI v2, S3 clients supporting WebIdentity) automatically pick up `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ENDPOINT_URL`, `AWS_REGION`, and `AWS_CA_BUNDLE` with zero code changes.
