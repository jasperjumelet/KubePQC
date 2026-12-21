# Require hybrid TLS in a namespace

To audit an existing namespace, go straight to [audit live paths](#2-audit-live-paths).
To reject classical connections, [configure the TLS listener](operator-guide.md#remediate-and-enforce-hybrid-tls).

Use three controls together. The **server** rejects classical clients during
the handshake. **Pod admission** limits new workloads in a dedicated namespace
to server configurations you have tested. **KubePQC** probes discoverable TLS
paths and reports drift. A successful admission check says nothing about a
live connection.

| Control | Scope | Default |
| --- | --- | --- |
| `PQCTransportPolicy` | Audit of discovered Service and Ingress TLS endpoints in the policy's namespace | Status writes off |
| `admission.policies` | Pod CREATE and UPDATE, including ephemeral containers, in each named namespace | Empty list, no admission resources |
| Server TLS configuration | Connections that actually reach that listener | Determined by the application, gateway or proxy |

For **Istio or Linkerd**, check the [proxy-to-proxy path](service-mesh.md)
separately. This admission profile rejects sidecars, including injected mesh
proxies. Use it only in dedicated single-container TLS server namespaces.
NetworkPolicy can narrow the reachable ports and peers if the CNI supports
it. It cannot require a particular TLS group.

## 1. Test the server and its callers

Apply the [TLS remediation steps](operator-guide.md#remediate-and-enforce-hybrid-tls)
on a canary. For example, the [demo server](../cmd/kubepqc-tls-demo/main.go)
with `--hybrid-required` permits only TLS 1.3 with `X25519MLKEM768`.
That flag belongs to this binary. Use your own application's documented
settings for a real deployment.

Verify **every** binary, platform and listener that will be admitted. Require
a working hybrid client, explicit rejection of both classical TLS 1.3 and
TLS 1.2 offers and a trusted certificate for the expected name. Check all
callers before turning off fallback. Record the reviewed image's registry
digest and exact startup arguments. Approve only servers whose TLS behavior
cannot be changed through other inputs such as dynamic configuration,
administrative endpoints or files in the certificate directory.

## 2. Audit live paths

A fresh Helm install registers the [PQCTransportPolicy CRD](../charts/kubepqc/crds/security.kubepqc.io_pqctransportpolicies.yaml)
cluster-wide and creates no policies. On an existing installation, check
that the CRD is present before enabling status reporting.
[Helm skips CRDs on upgrade](https://helm.sh/docs/topics/charts/#custom-resource-definitions-crds).
If the CRD is missing, have an administrator review the definition in the
chart and apply it once from the repository root.

```sh
kubectl apply -f charts/kubepqc/crds/security.kubepqc.io_pqctransportpolicies.yaml
kubectl wait --for=condition=Established crd/pqctransportpolicies.security.kubepqc.io
```

**Enable status reporting.** Merge the following into your Helm values and
upgrade the release. Use one writer per namespace. This example limits
discovery and status writes to `pqc-enforced`. Omit `scanner.namespace`
to keep an all-namespace scan with status writes across all namespaces.

```yaml
scanner:
  namespace: pqc-enforced
rbac:
  updatePolicyStatus: true
```

**Choose the namespace.** Review the [example policy](../examples/transport-policy.yaml)
and apply it to an existing namespace. It checks hybrid support and both
fallback offers. It reports findings without blocking traffic.

```sh
kubectl -n pqc-enforced apply -f examples/transport-policy.yaml
kubectl -n pqc-enforced get pqctp hybrid-required -o yaml
```

Each boolean defaults to true. A false value relaxes only that audit check.
For example, allowing classical TLS 1.3 during migration leaves the TLS 1.2
check active. Keep all three true to audit a strict rollout. The scanner
needs `list` on `security.kubepqc.io/pqctransportpolicies` and `update` on
their `status` subresource. No admission permissions are granted to it.

Wait for the next scan. Compare `status.observedGeneration` with
`metadata.generation`, check `lastScanTime` against your scan interval and
review `checkedTargets`, `nonCompliantTargets` and `unresolvedTargets`.

| Phase | Meaning and response |
| --- | --- |
| `Compliant` | The assessed paths met the configured KEX checks. Confirm coverage, trust and individual replicas separately. |
| `NonCompliant` | Inspect the listed targets, remove fallback on the responsible listener and rescan. |
| `Unknown` | Discovery was partial or a path lacked conclusive evidence. Fix permissions, routing or handshake failures. Review any known violations too. |
| `NoTargets` | No in-scope TLS path was found. Check Service ports and Ingress hostnames. |
| Missing or stale status | Check the CRD, scanner scope, role, scan issues and schedule. Do not count this as a pass. |

An unmarked HTTP port, skipped headless Service, Gateway inventory, explicit
CLI endpoint or mesh enrollment does not count towards this audit. A Service
probe can hit different replicas on different connections. A compliant
sample cannot certify all namespace traffic, authentication or FIPS status.

## 3. Restrict Pod admission

Use a cluster that supports [ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/).
The Helm installer needs permission to manage cluster-scoped
`validatingadmissionpolicies` and `validatingadmissionpolicybindings` in
`admissionregistration.k8s.io/v1`. Kubernetes matches the
[immutable namespace name](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/#automatic-labelling).
Workloads cannot opt out by changing their labels. The binding will also
match a future namespace created with the same name.

Save the following as `admission.yaml`, **replacing the example image and
digest** with a reviewed image and adjusting the arguments and Secret name.
This example shows the contract for the demo binary. Do not put credentials
or private keys in Helm values.

```yaml
admission:
  policies:
    - namespace: pqc-enforced
      images:
        - ghcr.io/jasperjumelet/kubepqc-tls-demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      args: ["--hybrid-required"]
      tlsSecret: tutorial-tls
```

- Add one entry per protected namespace. The chart rejects duplicate names,
  `default`, `kube-*` and the Helm release namespace. Keep the scanner separate.
- `images` accepts 1–32 exact SHA-256 references. All share the same ordered
  `args` list. Omit `args` only for an image with reviewed hybrid-only defaults.
  The chart rejects variable expansion in arguments.
- The [example Pod](../charts/kubepqc/tests/admission-pod.yaml) shows the
  required shape. Mount only the named Secret read-only at `/etc/tls` without
  key remapping or subpaths. Set `enableServiceLinks` and
  `automountServiceAccountToken` to false. The demo reads `tls.crt` and
  `tls.key`. Admission does not check the Secret contents or existence.
- Do not add a command override, custom working directory, environment,
  lifecycle hooks, exec probes, init containers or extra containers.
  Apply Pod Security Admission's restricted profile separately. Restrict
  access to Pod exec, privileged workloads, Secret writes, routing resources
  such as Services and EndpointSlices, and the admission rules themselves.
  Protect the release and its upgrade credentials.

Apply the admission values to your development release in a test environment
first. Keep all existing settings and a copy of every values file.
Check the policy's `status.typeChecking.expressionWarnings`. After the API
server picks up the binding, run `kubectl -n pqc-enforced create --dry-run=server -f reviewed-pod.yaml` on a Pod manifest using the actual approved digest.
Repeat with changed arguments and require a KubePQC rejection. Dry-running
a Deployment alone does not exercise Pod admission. Controllers can accept
the Deployment and then fail with `FailedCreate` on the ReplicaSet. Check
`kubectl -n pqc-enforced get events --field-selector reason=FailedCreate`.

Pods already running keep their configuration. Replace them in a controlled
rollout, confirm the expected endpoints and repeat the live audit. To roll
between compatible versions, allow both tested digests temporarily, update
the workload, verify traffic, then remove the old digest. Admission does
not inspect outbound traffic, TLS terminated elsewhere or later changes to
mounted Secret contents.

To disable admission for one namespace remove **only its entry** and repeat
the same Helm upgrade with all values files. For the last entry use
`admission: {policies: []}`. This removes the admission documents managed by
the release. It leaves the server's TLS settings and the audit in place.
Uninstalling this Helm release also removes its admission policies. Removing
an audit object alone never relaxes Pod admission.
