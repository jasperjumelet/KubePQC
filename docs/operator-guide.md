# KubePQC operator guide

KubePQC runs inside Kubernetes. It checks which TLS endpoints accept hybrid
key exchange and which still let classical clients connect.

- [Install with Helm](#install-with-helm)
- [Dashboard guide](#read-a-scan)
- [Compare TLS findings](#compare-tls-findings)
- [Disable classical fallback](#remediate-and-enforce-hybrid-tls)
- [Helm values](#helm-values)
- [Troubleshoot or uninstall](#operate-and-troubleshoot)

## Install with Helm

Use [Helm 3.8+ and kubectl](#tool-setup) with permission to scan **all
namespaces**. The scanner uses a read-only ClusterRole and ClusterRoleBinding.
Secret inventory, audit writes and [PostgreSQL history](storage.md) are off.
Ingress hosts can resolve outside the cluster.

Choose one method. Both install the dashboard in a dedicated namespace.
If you cannot create namespaces, choose an existing one and omit
`--create-namespace`. To narrow discovery, set
`rbac.clusterWide=false` for the release namespace or specify
`scanner.namespace=payments`.

Both methods use `kubepqc-dashboard` for the Service and Deployment by
default, regardless of the release name. Fresh installs require permission
to register the [policy CRD](namespace-enforcement.md#2-audit-live-paths)
cluster-wide. Helm creates no policies.

### Install from GHCR using OCI

```sh
helm install kubepqc oci://ghcr.io/jasperjumelet/charts/kubepqc --version 0.4.2 --namespace kubepqc-system --create-namespace --wait
kubectl port-forward service/kubepqc-dashboard 8080:8080 -n kubepqc-system
```

### Install from this repository

Run these commands from the [repository root](https://github.com/jasperjumelet/KubePQC).

```sh
helm install kubepqc ./charts/kubepqc --namespace kubepqc-system --create-namespace --wait
kubectl port-forward service/kubepqc-dashboard 8080:8080 -n kubepqc-system
```

### Open the dashboard

Keep the terminal open and visit [the dashboard](http://127.0.0.1:8080/).
There is no login, so keep access private. Open **Scan details** to confirm
the scan scope, then search for a Service and check **TLS inspection**.
In the `default` namespace, try `kubernetes.default.svc`.

[Explore the dashboard](#read-a-scan) or
[check for classical fallback](#remediate-and-enforce-hybrid-tls).
Ctrl+C stops forwarding and leaves the scanner running.

## Tool setup

Install [Helm 3.8 or later](https://helm.sh/docs/intro/install/) and
kubectl for [macOS](https://kubernetes.io/docs/tasks/tools/install-kubectl-macos/),
[Linux](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/) or
[Windows](https://kubernetes.io/docs/tasks/tools/install-kubectl-windows/).

### Check your tools

```sh
helm version --short
kubectl version --client
kubectl config current-context
```

Confirm the current context points to the intended cluster before
[installing KubePQC](#install-with-helm). Helm needs access to `ghcr.io`
to pull the published chart. The cluster needs access to the scanner image.

## Read a scan

### Check scan coverage

On **Cluster overview**, open **Scan details**. Check the scan time and
**Discovery scope**. If a namespace is missing, look for **Coverage gaps**
before drawing conclusions about its workloads.

Close the panel and read **Hybrid KEX readiness** alongside the number of
paths assessed. For example, a score of 100 with 3 of 5 paths assessed
leaves two paths unresolved. **Unassessed** paths do not contribute to
the score.

### Find an endpoint

1. Select **TLS endpoints** in the sidebar. In **Search resources and evidence**,
   enter a Service name or Ingress hostname.
2. Select a row and check **Target** for the host and port. The same Service
   can expose several listeners.
3. Scroll to **TLS inspection**. Compare the inspection handshake with the
   separate probes that test which clients can connect.

### Interpret TLS inspection

Suppose you filter **TLS posture** by **Hybrid-Ready** and open a finding
with these results.

| Dashboard field | Example | What it tells you |
| --- | --- | --- |
| Negotiated group | `X25519MLKEM768` | The scanner used hybrid key exchange on its inspection connection. |
| Hybrid accepted | Yes | A separate hybrid-only offer succeeded. Ordinary clients may negotiate a different group. |
| Classical TLS 1.3 fallback | Yes | A client offering only classical groups also connected. |
| TLS 1.2 fallback | No | The listener rejected the TLS 1.2 offer. |
| Hybrid required in sample | No | The classical TLS 1.3 connection shows that fallback remains available. |

If your goal is hybrid-only TLS, [check client compatibility and restrict the listener](#remediate-and-enforce-hybrid-tls).
After the next scan, reopen the same target. Look for **Yes** on
**Hybrid accepted** and **Hybrid required in sample**, with **No** on both
fallback rows. This describes the tested connections only.

If a result is **Unknown**, check **Inspection error** and **Scanner notes**
when present. A timeout cannot establish that the listener rejected a client.

### Check certificate trust and follow-up

Under **Certificate trust**, read **X.509 path** for the scanner's trust
result. A hybrid connection can still have an untrusted certificate.
Review **Follow-up** for this endpoint, then open **Needs action** in the
sidebar to find other resources with outstanding work.

[Compare three sample results](#compare-tls-findings) or
[watch the dashboard tour](#development-dashboard-preview).

## Compare TLS findings

Two servers can negotiate the same hybrid group and still treat older clients
differently. Explore these sample results without installing anything.

### Before the change

| Service | Reported posture | Negotiated group | Hybrid accepted | Classical TLS 1.3 fallback | TLS 1.2 fallback |
|---|---|---|---|---|---|
| `legacy` | `Quantum-Vulnerable` | `X25519` | No | Yes | Yes |
| `transition` | `Hybrid-Ready` | `X25519MLKEM768` | Yes | Yes | No |
| `strict` | `Hybrid-Required` | `X25519MLKEM768` | Yes | No | No |

Both **transition** and **strict** negotiated hybrid key exchange with the
scanner. Only **transition** also accepted a classical TLS 1.3 client.
Disabling TLS 1.2 alone left that path open.

### After the change

Enable hybrid support on **legacy** first. Then [require hybrid key exchange](#remediate-and-enforce-hybrid-tls)
on **legacy** and **transition**. All three should now accept the hybrid
offer and reject both fallback offers. Their certificate keys, signatures
and trust can still differ.

In the [dashboard](#read-a-scan), compare the same host and port before and
after the rollout. A timeout leaves the result unresolved.

## Remediate and enforce hybrid TLS

Change the listener that terminates TLS for the reported hostname and port.
With TLS passthrough, change the backend. If the proxy opens a second TLS
connection upstream, check that hop separately. KubePQC reports the result.
The listener enforces the policy.

| Finding | Required change |
| --- | --- |
| `tls12Fallback: true` | Set the minimum protocol to TLS 1.3. |
| `classicalKexFallback: true` | Allow only hybrid key exchange groups. A TLS 1.3 cipher suite does not select the group. |

For a strict listener, apply **both** controls. Putting a hybrid group first
still lets a classical client connect if X25519 or P-256 remains on the list.
The examples allow just `X25519MLKEM768`. Clients without that group will
lose access. Test a separate hostname or listener with real clients and
health checks first. Keep the existing certificates and authentication rules.

### Traefik

With [Traefik 3.8.1 or later](https://doc.traefik.io/traefik/migrate/v3/#v381)
and matching CRDs, create this [TLSOption](https://doc.traefik.io/traefik/security/tls-algorithms/)
in the same namespace as the test IngressRoute. If the route already uses
a custom option, copy its other settings, including client authentication.

```yaml
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: hybrid-only
spec:
  minVersion: VersionTLS13
  curvePreferences:
    - X25519MLKEM768
```

Set `spec.tls.options.name` to `hybrid-only` on the existing
[IngressRoute](https://doc.traefik.io/traefik/reference/routing-configuration/kubernetes/crd/http/ingressroute/).
Use the same option on every route for that hostname. Conflicts can
cause Traefik to use its default option.

### HAProxy Kubernetes Ingress Controller

Use a dedicated controller for the trial. These defaults affect **all TLS
binds** that inherit them. Use a build linked to [OpenSSL 3.5+](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
with the group enabled. Merge these lines into the controller's existing
[ConfigMap](https://www.haproxy.com/documentation/kubernetes-ingress/community/configuration-reference/configmap/#global-config-snippet).

```yaml
data:
  global-config-snippet: |
    ssl-default-bind-options ssl-min-ver TLSv1.3
    ssl-default-bind-curves X25519MLKEM768
```

Check the generated [HAProxy configuration](https://docs.haproxy.org/3.2/configuration.html#ssl-default-bind-curves)
for conflicting defaults and explicit `bind` overrides. Confirm the
controller accepted the reload.

### NGINX

Use a dedicated proxy with OpenSSL 3.5+ and the group enabled. For
[F5 NGINX Ingress Controller](https://kubernetes.nginx.org/ingress-nginx-migration.html),
merge these settings into the controller ConfigMap. They apply across the
controller. Preserve any other HTTP snippets.

```yaml
data:
  ssl-protocols: "TLSv1.3"
  http-snippets: |
    ssl_ecdh_curve X25519MLKEM768;
```

For self-managed NGINX, replace the directives in the `http` block of
the mounted `nginx.conf` instead.

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768;
```

Check the [default server](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols)
for the listening address and any [group overrides](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve).
Validate with `nginx -t` in the same image and confirm a successful
reload on each Pod.

### Verify the change

Use [OpenSSL 3.5+](https://docs.openssl.org/3.5/man1/openssl-s_client/) on
a client that can reach the test listener. Replace `app.example.com`
throughout. Use your trusted CA with `-CAfile` for private certificates.
Run one command at a time. Press Ctrl+C after a successful connection.

**Hybrid TLS 1.3** should succeed with a verified certificate.

```sh
openssl s_client -brief -connect app.example.com:443 -servername app.example.com -verify_hostname app.example.com -verify_return_error -tls1_3 -groups X25519MLKEM768
```

**Classical TLS 1.3** should receive a handshake failure alert.

```sh
openssl s_client -brief -connect app.example.com:443 -servername app.example.com -verify_hostname app.example.com -verify_return_error -tls1_3 -groups X25519:P-256
```

**TLS 1.2** should receive a protocol version alert.

```sh
openssl s_client -brief -connect app.example.com:443 -servername app.example.com -verify_hostname app.example.com -verify_return_error -tls1_2
```

A timeout, unsupported client option or certificate failure is inconclusive.
Check each replica and any default listener. Restore the previous settings
if required clients fail. On the next [scan](#read-a-scan), check the new
timestamp and same target for `hybridKexSupported: true`,
`classicalKexFallback: false` and `tls12Fallback: false`. These results
cover the offers tested. Certificate signatures and trust remain separate.

## Helm values

To inspect the [published OCI chart](#install-from-ghcr-using-oci), run

```sh
helm show values oci://ghcr.io/jasperjumelet/charts/kubepqc --version 0.4.2
```

For the [repository chart](../charts/kubepqc/values.yaml) described below,
use `helm show values ./charts/kubepqc` from the repository root. Keep
credentials and private keys out of Helm values.

### Image, identity and scope

| Key | Default | Effect |
| --- | --- | --- |
| `image.repository` | `ghcr.io/jasperjumelet/kubepqc` | Scanner repository, without a tag. |
| `image.tag` | `""` | Empty uses the chart app version. Use a fresh tag for each local rebuild. |
| `image.pullPolicy` | `IfNotPresent` | Use `Never` for a preloaded local image or `Always` for a registry lookup on each start. |
| `image.pullSecrets` | `[]` | Registry Secret references such as `[{name: registry-auth}]` for scanner and bundled database Pods. |
| `replicaCount` | `1` | Each replica scans independently and keeps its own latest result. Use one per scope. |
| `nameOverride` | unset | Use `<release>-<nameOverride>` and replace the app name label. Avoid changing selectors on upgrade. |
| `fullnameOverride` | `""` | Set the exact dashboard name. By default the dashboard uses `kubepqc-dashboard` and bundled PostgreSQL uses `<release>-postgres`. With either naming override, PostgreSQL appends `-postgres` to the dashboard name. |
| `serviceAccount.create` | `true` | Create the scanner identity in the release namespace. |
| `serviceAccount.name` | `""` | Defaults to the full name when creating. Required for an existing account with API credentials. |
| `rbac.create` | `true` | Create the required roles and bindings. If disabled, provide [equivalent permissions](../charts/kubepqc/README.md#rbac). |
| `rbac.clusterWide` | `true` | Scan all namespaces. Set false for the release namespace. |
| `rbac.updatePolicyStatus` | `false` | List audit policies and update their status in scan scope. Requires the CRD. |
| `scanner.namespace` | `""` | A specific existing namespace overrides `rbac.clusterWide`. |
| `scanner.clusterDomain` | `cluster.local` | Kubernetes DNS suffix used to construct the Service address and verify its name. |
| `scanner.includeSecrets` | `false` | Enable TLS Secret inventory. Kubernetes list permission exposes **all Secret contents** in the permitted namespaces. |
| `scanner.secretNamespaces` | `[]` | Restrict Secret reads to distinct existing namespaces during a cluster-wide scan with Secrets enabled. |
| `scanner.allowClusterWideSecrets` | `false` | Explicitly authorize cluster-wide Secret access in place of a namespace list. Requires cluster-wide discovery and Secret inventory. |

With cluster-wide discovery and Secret inventory enabled, choose exactly one
of a namespace list or blanket Secret access. Prefer the list. The standalone
CLI differs from Helm. With `--discover`, it defaults to all namespaces and
Secret inventory on. Specify `--namespace` and `--include-secrets=false`
for an equivalent limited scan.

### Probing and admission

| Key | Default | Effect |
| --- | --- | --- |
| `scanner.scanInterval` | `5m` | Delay after a scan finishes, minimum 1s. |
| `scanner.timeout` | `8s` | Per TLS handshake, positive and at most 1m. A path can need several handshakes. |
| `scanner.maxConcurrency` | `8` | 1–128 network workers. Lower for sensitive workloads. |
| `scanner.retryAttempts` | `1` | 0–5 additional attempts for transient inspection failures. |
| `scanner.includePodEndpoints` | `false` | List EndpointSlices and attempt TCP connections on advertised ports. Review destination scope and traffic first. |
| `scanner.meshEvidenceConfigMap` | `""` | Name of an existing release-namespace ConfigMap. Its `routes.json` key supplies one [mesh route sample](service-mesh.md) or an array. Restrict write access. |
| `scanner.trustedCABundle` | `""` | Additional public PEM roots for all TLS probes. Supply a CA certificate with `--set-file scanner.trustedCABundle=ca.crt`. |
| `scanner.trustClusterCA` | `false` | Add the mounted ServiceAccount CA to all probe roots. Requires the mount. Choose this or a custom bundle. Restart after CA rotation. |
| `admission.policies` | `[]` | Optional list of [Kubernetes admission policies](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/). Requires Kubernetes 1.30+ and cluster-level installer rights. |
| `admission.policies[].namespace` | required per entry | One dedicated namespace per entry. Excludes `default`, `kube-*` and the release namespace. |
| `admission.policies[].images` | required per entry | Allowlist of verified hybrid-only server images pinned by SHA-256 digest. |
| `admission.policies[].args` | `[]` | Exact approved argument sequence for each image. |
| `admission.policies[].tlsSecret` | required per entry | Approved Secret name for the read-only TLS mount. |

### Network, placement and storage

| Key | Default | Effect |
| --- | --- | --- |
| `service.type` | `ClusterIP` | Keep the unauthenticated console internal. |
| `service.port` | `8080` | Service port. The scanner container still listens on TCP 8080. |
| `networkPolicy.enabled` | `true` | Add ingress rules for scanner and bundled PostgreSQL. Requires a CNI enforcing [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/). Other grants are additive. No egress restriction. |
| `networkPolicy.dashboardIngress` | `[]` | Kubernetes ingress rules for authorized proxies or scrapers. Empty grants no direct Pod ingress through this policy. |
| `podAnnotations` | `{}` | Scanner Pod annotations. Reserve `checksum/trusted-ca` for the chart. |
| `resources` | requests `100m/128Mi`, limits `500m/256Mi` | Scanner CPU and memory. Size for peak concurrent probes and report volume. |
| `nodeSelector`, `affinity`, `tolerations` | `{}`, `{}`, `[]` | Scanner scheduling constraints and taint exceptions. |
| `history.enabled` | `false` | Store reports in PostgreSQL. Otherwise only the latest in-memory report is available. |
| `history.existingSecret` | `""` | Required when enabled. Pre-create it in the release namespace with `password` and `postgres-password` for bundled PostgreSQL or `url` for external. |
| `history.external` | `false` | Use external PostgreSQL with `sslmode=verify-full`. The bundled database connection is plaintext and intended for isolated use. |
| `history.scope` | `""` | Defaults to release namespace/name. Use a distinct identifier per installation sharing a database. |
| `history.limit` | `100` | Retain 1–10,000 snapshots per scope. This is a count, not a disk quota. |
| `history.postgres.image` | `postgres:17.12-alpine3.24` | Bundled server and readiness init image. Check UID and storage compatibility before changing. |
| `history.postgres.storageClass` | `""` | Cluster default StorageClass unless specified. |
| `history.postgres.size` | `5Gi` | Initial ReadWriteOnce claim size. Plan volume expansion separately. |
| `history.postgres.resources` | requests `100m/128Mi`, limits `1 CPU/512Mi` | Bundled database CPU and memory. |

## Operate and troubleshoot

### Check the release

Use your actual release namespace in place of `kubepqc-system` throughout.

```sh
helm status kubepqc -n kubepqc-system
kubectl get pods -n kubepqc-system -l app.kubernetes.io/instance=kubepqc
```

The dashboard also serves `/api/report`, `/api/history`, `/api/history/{id}`,
`/metrics`, `/readyz` and `/healthz`. Use an authenticated proxy for shared
access. Anyone with dashboard access can read the entire scan.

- **Artifact Hub tracking warning?** Check that GHCR serves the chart with
  `helm show chart oci://ghcr.io/jasperjumelet/charts/kubepqc`.
  If it returns the chart details, you can [install directly from GHCR](#install-from-ghcr-using-oci).
- **Still starting?** Readiness requires a completed scan.
  Check image pulls, scheduling and access to the selected namespace.
  If the port-forward reported a pending Pod, retry just the port-forward
  once the Pod is running.
- **No findings?** Look for `cluster-discovery` errors. Check the RoleBinding,
  Service DNS, target port and network access.
  Failed Service handshakes can be absent from the report.
- **Untrusted certificate?** Check the hostname, chain and clock. If needed,
  add the issuing CA using [Helm values](#helm-values).
- **Port 8080 busy?** Change the forwarding argument to `8081:8080`
  and open [port 8081](http://127.0.0.1:8081/).

### Upgrade or remove the release

Keep the original release name, namespace and values on upgrade. If you
installed as `scan`, use `scan` in place of `kubepqc`. Review changes to
permissions before upgrading.

Before upgrading, check the following settings.

- **Scan scope.** Review `rbac.clusterWide` and `scanner.namespace`. Check
  Secret access and policy status writes before expanding discovery.
  Changing scope starts a separate history.
- **Audit policies.** Check that the [policy CRD](namespace-enforcement.md#2-audit-live-paths)
  is installed before enabling status reporting.
- **Dashboard access.** Check that port-forwards and proxies point to the
  rendered Service name. Preserve any custom name overrides.
- **Bundled PostgreSQL.** Back up the database and compare the rendered
  StatefulSet name with the running one. A renamed StatefulSet can create
  an empty volume. See [storage and recovery](storage.md#operation).

For an install made with the defaults in this checkout, upgrade from the
repository root with `helm upgrade kubepqc ./charts/kubepqc -n kubepqc-system`. Include your
original values file if you customized the install.

To remove the release, stop forwarding with Ctrl+C and run

```sh
helm uninstall kubepqc -n kubepqc-system
```

Helm removes the dashboard and its permissions. The CRD, audit policies
and bundled database volumes remain by default.

## Development dashboard preview

The screenshots and controls below describe the development build.
Version 0.2.0 displays the negotiated group and supports the documented scan
history options.

### Check coverage first

Start at **Cluster overview** and open **Scan details**. Check **Discovery
scope**, the timestamp, **Objects listed**, **Network tasks** and any
**Coverage gaps**. Missing API permissions can hide targets before the
scanner calculates coverage. This panel always covers the entire report.

![Sample Cluster overview with 24 findings, 86 out of 100 readiness and one unassessed TLS path](assets/dashboard.png)

This illustrative scan includes multiple namespaces and TLS Secrets.
Read the cards in this order.

1. **Hybrid KEX readiness** shows **86/100** for the **13 of 14** eligible
   TLS paths assessed. Nine required hybrid exchange in the sample.
   Investigate the unassessed path separately. Even **100/100** can mean
   one strict path and one timeout if only **1 of 2** was assessed.
   A dash means no score.
2. **Algorithm evidence** counts each finding once per algorithm family.
   Select **ML-KEM** to focus the table and badges on key exchange.
   **ML-DSA** and **SLH-DSA** concern signatures.
3. **Findings** includes 24 entries here. A resource can have several
   paths, and inventory entries do not contribute to the [score](evidence-model.md#hybrid-kex-readiness-score).
   Selecting a namespace updates the cards. Table filters leave them unchanged.

### Investigate a TLS finding

In the sample, clear the search and algorithm filters to see all checks.
Select **Edge & ingress**, then open **checkout** in
`commerce`. Compare **Reported posture** with **TLS inspection**.

![Checkout Ingress showing Hybrid-Ready, negotiated X25519 and a separate successful X25519MLKEM768 probe](assets/finding.png)

| Field | Observation | Meaning |
| --- | --- | --- |
| Negotiated group | `X25519` | The ordinary TLS 1.3 inspection used classical key exchange. |
| Restricted group | `X25519MLKEM768` | A separate hybrid-only offer succeeded. This explains the **Discovered** badge. |
| Classical TLS 1.3 fallback | Yes | A classical-only client could connect. |
| TLS 1.2 fallback | No | The server rejected the TLS 1.2 offer. |

The result is `Hybrid-Ready`. Review the Ingress TLS settings and client
compatibility before [removing classical fallback](#remediate-and-enforce-hybrid-tls).

### Prioritize follow-up

Open **Needs action** to find failed checks, expired certificates and
unexpected fallback. Read **Follow-up**, **Post-quantum checks**,
**Certificate trust** and **Scanner notes** where present. Check **Other
inventory** for skipped Services, Gateway configuration and mesh enrollment.

**Refresh report** retrieves the latest result without starting a new scan.
The latest view also polls every 15 seconds. With [history](storage.md)
enabled, use **Latest scan** to compare saved snapshots. **Export JSON**
includes findings hidden by the current filters. Treat exports as sensitive
inventory.

### Interpret the evidence

| What you see | What to check next |
| --- | --- |
| **Validated** | Identify the check. A group selected by the inspection client and a verified certificate signature make different claims. A self-signature can verify on an untrusted root. |
| **Discovered** | Inspect the identifier or restricted offer. Check whether the normal inspection selected the group and whether a matching issuer was available. |
| **Invalid** | A supplied signature failed its check. Confirm the issuer, replace invalid material and inspect the live path again. |
| **Not observed** | The assessed material yielded no recognized PQC check. Inspect transport and certificate algorithms independently. |
| **Unknown** | Resolve missing information or inconsistent observations before making a decision. |
| **Inventory only** | Verify a live path separately. An open TCP port, a Gateway listener or a sidecar does not establish encryption. |

For example, `negotiatedGroup: X25519MLKEM768` together with
`classicalKexFallback: true` means the inspection used hybrid KEX **and**
a separate classical client succeeded. Expect a validated ML-KEM check
alongside `Hybrid-Ready`. A group only in `hybridProbeGroup` proves
capability. Neither sample describes every application connection.

Check `certTrusted` for the scanner's view of hostname and path trust.
Check the leaf key, each issuer signature and the chosen path separately.
A classical certificate can coexist with strict hybrid KEX. Coordinate
signature migration with the issuer and relying clients. See the
[certificate profiles](evidence-model.md#supported-certificate-identifiers) and
[NIST claim boundaries](nist-alignment.md).

For `Mesh-Observed`, inspect the source. `service-mesh` means an Istio or
Linkerd sidecar was found. `mesh-route` is an imported path sample. Verify
the route, observation time and provenance before acting on the reported
group. An imported ML-KEM group counts as **Discovered**. A new dashboard
scan can still reference an old sample. Repeat the [mesh test](service-mesh.md)
after each change.
