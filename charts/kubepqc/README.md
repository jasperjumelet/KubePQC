# KubePQC Helm chart

This chart runs the TLS scanner and dashboard in one Deployment. By default
it scans all namespaces, waits five minutes between scans and keeps
only the latest report in memory.

[Install the published chart](https://docs.kubepqc.com/#installation) ·
[Helm values](https://docs.kubepqc.com/#helm-values) ·
[Scan history](https://docs.kubepqc.com/#history)

## Install from a checkout

Use Helm 3.8+ and kubectl from the repository root. The installer needs
permission to create the ClusterRole and ClusterRoleBinding and register
the policy type (`create` on `apiextensions.k8s.io/customresourcedefinitions`).
The scanner needs no CRD management permissions. The example creates a
dedicated namespace. For an existing namespace, omit `--create-namespace`
and use that namespace in both commands.

```sh
helm install kubepqc ./charts/kubepqc --namespace kubepqc-system --create-namespace --wait
kubectl port-forward service/kubepqc-dashboard 8080:8080 -n kubepqc-system
```

The Service and Deployment default to `kubepqc-dashboard` even with a
release name like `my-kubepqc`. Give a second release in the same namespace
a unique `fullnameOverride`.

Open [the dashboard](http://127.0.0.1:8080/). Keep it private. The dashboard,
reports and metrics share a Service without authentication. The default
ingress NetworkPolicy requires a network plugin that enforces it.

**Upgrading from 0.2.0 with bundled PostgreSQL?** Back up the database and
[check the upgrade steps](https://docs.kubepqc.com/#troubleshooting-upgrade-or-remove-the-release)
to keep the existing volume.

## RBAC

The scanner gets read-only inventory access via a ClusterRole by default.
Set `rbac.clusterWide=false` for the release namespace or set
`scanner.namespace` for one specific namespace. Both use a Role in the
selected namespace. Check the scope before upgrading an existing release.

| API group | Resource | Verb | Used for |
| --- | --- | --- | --- |
| core | `services` | list | Service TLS targets |
| core | `pods` | list | Istio and Linkerd sidecars |
| `networking.k8s.io` | `ingresses` | list | Ingress TLS targets |
| `gateway.networking.k8s.io` | `gateways` | list | Gateway listeners |
| `cert-manager.io` | `certificates` | list | Certificate metadata |
| core | `secrets` | list | Optional TLS certificate inventory |
| `discovery.k8s.io` | `endpointslices` | list | Optional TCP checks |
| `security.kubepqc.io` | `pqctransportpolicies` | list | Optional policy audits |
| `security.kubepqc.io` | `pqctransportpolicies/status` | update | Optional audit results |

**Secret inventory is off by default.** Enabling `scanner.includeSecrets`
grants access to **all Secret contents** in scope, even with a TLS filter.
For cluster-wide scans, prefer `scanner.secretNamespaces` to grant access
only in named namespaces. An empty list requires explicit
`scanner.allowClusterWideSecrets=true` when Secret inventory is enabled.

## Optional policy audits

Helm registers the `PQCTransportPolicy` CRD on fresh installs. It creates
no policies. On upgrade, ask an administrator to apply the [CRD](crds/security.kubepqc.io_pqctransportpolicies.yaml)
first if missing. To grant status updates across the scan scope, add this
to your Helm values and upgrade the release.

```yaml
rbac:
  updatePolicyStatus: true
```

Apply the [example policy](../../examples/transport-policy.yaml) in each
namespace to audit. Each policy reports on its own namespace. It cannot
block traffic.

[Admission policies](https://docs.kubepqc.com/#policies)
require Kubernetes 1.30+ and cluster-level installer access to
`admissionregistration.k8s.io/v1` ValidatingAdmissionPolicies and their
bindings. They add no scanner permissions.
