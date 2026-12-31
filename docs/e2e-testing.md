# End-to-End Testing (Kind + Local Ceph RGW)

This runbook verifies the full mutation and authentication path end to end:

```text
Pod CREATE -> radosgw-pod-identity-webhook (JSON Patch)
           -> Kubelet projected SA JWT
           -> AWS SDK AssumeRoleWithWebIdentity -> Ceph RGW STS
           -> S3 ListObjectsV2 / PutObject
```

## 1. Create a Kind Cluster with Reachable OIDC Discovery

Create a Kind cluster configured with an issuer URL reachable by your Ceph RGW instance (for a local Ceph dev cluster on the host, expose the OIDC discovery + JWKS documents over a local static server or `host.docker.internal`):

```bash
kind create cluster --name rgw-webhook-e2e
```

Install `cert-manager`:

```bash
helm repo add jetstack https://charts.jetstack.io --force-update
helm install cert-manager jetstack/cert-manager \
  --namespace cert-manager --create-namespace \
  --set crds.enabled=true --wait
```

## 2. Build & Load the Webhook Image

```bash
docker build -t ghcr.io/fitbeard/radosgw-pod-identity-webhook:e2e .
kind load docker-image ghcr.io/fitbeard/radosgw-pod-identity-webhook:e2e --name rgw-webhook-e2e
```

## 3. Deploy via Helm

```bash
helm install radosgw-pod-identity-webhook ./charts/radosgw-pod-identity-webhook \
  --namespace radosgw-pod-identity-webhook --create-namespace \
  --set image.tag=e2e \
  --set image.pullPolicy=IfNotPresent \
  --set config.endpointUrl=http://host.docker.internal:7480 \
  --set config.region=default \
  --wait
```

## 4. Verify Mutation & Fail-Closed Validation

1. **Fail-closed check (invalid Role ARN must be denied):**
   ```bash
   kubectl create serviceaccount bad-sa
   kubectl annotate serviceaccount bad-sa radosgw.ceph.io/role-arn=not-a-valid-arn
   kubectl run should-fail --image=busybox --overrides='{"spec":{"serviceAccountName":"bad-sa"}}' -- sleep 5
   # Expected: Error from server (Invalid): admission webhook "pod-identity.radosgw.ceph.io" denied the request
   ```

2. **Valid mutation + real RGW STS exchange:**
   ```bash
   kubectl create serviceaccount rgw-reader
   kubectl annotate serviceaccount rgw-reader \
     radosgw.ceph.io/role-arn=arn:aws:iam:::role/k8s-e2e-reader

   kubectl run s3-check --rm -it --restart=Never \
     --image=amazon/aws-cli:latest \
     --overrides='{"spec":{"serviceAccountName":"rgw-reader"}}' \
     -- s3 ls
   ```

3. **Verify Prometheus metrics & health endpoints:**
   ```bash
   kubectl -n radosgw-pod-identity-webhook port-forward svc/radosgw-pod-identity-webhook 9090:9090 &
   curl -s http://127.0.0.1:9090/healthz
   curl -s http://127.0.0.1:9090/readyz
   curl -s http://127.0.0.1:9090/metrics | grep radosgw_webhook_
   ```
