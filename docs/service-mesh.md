# Verify pod-to-pod encryption with Istio and Linkerd

**Development preview.** Route import requires the development scanner.

A service mesh can encrypt traffic even when the application listens on
plain HTTP. Probing that HTTP port with a TLS client misses the connection
between the proxies. Use **Other inventory** to find enrolled Pods, then
measure a real request on the route you care about.

## How to read the result

- **Configured** — `source: service-mesh` means a Pod specification has an
  `istio-proxy` or `linkerd-proxy` container or restartable init sidecar.
  Names can be misleading. A proxy may be unhealthy or bypassed.
- **Negotiated** — `source: mesh-route` means a local collector reported a
  successful request, authenticated transport and a selected TLS 1.3 group.
  Check `meshRoute.observedAt`, the Pod pair, `mesh` and `negotiatedGroup`.
  Confidence is medium because the scanner imports the observation. It
  does not authenticate the file, remeasure the session or check peer
  certificates itself.
- Both use `Mesh-Observed`. A recognized ML-KEM group gives a **Discovered**
  check. A recognized classical group yields **Not observed**, an
  unrecognized group **Unknown**. Neither source affects the endpoint score,
  coverage or `PQCTransportPolicy`. Missing route evidence is no assurance.

In the [sample observations](mesh-samples.json), all three routes selected
`X25519MLKEM768`. The control client tested plaintext access. To establish
fallback rejection, test a classical-only TLS client on the same hop.

### Inspect the samples without a cluster

Install [Go 1.27.5 or newer](https://go.dev/doc/install) and run this from
the repository root. The command works unchanged in Bash, zsh and PowerShell.
Go may fetch dependencies on the first run. Reading an existing file
requires neither Kubernetes access nor the PowerShell test runner.

```sh
go run ./cmd/kubepqc --mesh-evidence docs/mesh-samples.json --output text
```

Expect three `Mesh-Observed` rows with `X25519MLKEM768` and `PQC discovered`.
Readiness is **not rated** because these records contain no live endpoint
probes. Omit `--output text` for JSON. To inspect your own saved result,
replace `docs/mesh-samples.json` with its path.

## Supply observations to the scanner

Use the [sample file](mesh-samples.json) as the exact `v1alpha1` contract.
Provide one object or an array of 1–512 records, at most 1 MiB. The collector
must associate a completed application request and proxy mTLS evidence
with the selected ServerHello group. A client offer alone is insufficient.
Use UTC RFC 3339 timestamps. The scanner rejects malformed, incomplete or
out-of-scope files as a whole and records an issue. It allows historical
samples and rejects timestamps more than one minute ahead.

To explore an offline report in the dashboard, run `make web` and then
`go run ./cmd/kubepqc --serve --mesh-evidence docs/mesh-samples.json`
from the repository root. A file alone never enables Kubernetes access.
Use `--mesh-evidence=-` for one-shot stdin.

For Helm, create a ConfigMap in the **release namespace** with a key named
`routes.json`. Set `scanner.meshEvidenceConfigMap` to its name in your
[values file](operator-guide.md#helm-values). The chart mounts the key
read-only and enables both discovery and import. Every record must match
the **scan namespace** unless cluster-wide scanning is already authorized.
Inspect samples from other namespaces offline. Never widen access just to import a file.

Restrict ConfigMap and file writes to trusted collectors. Each scan rereads
the file after discovery. Allow time for Kubernetes to refresh projected
files. An old sample can appear in many [history snapshots](storage.md).
Treat evidence as inventory data and control access to it accordingly.
