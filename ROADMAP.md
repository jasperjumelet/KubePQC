# KubePQC roadmap

The first stable release should let a platform engineer trace cryptographic
evidence to a workload, explain the next action to its owner and verify the
outcome after a rollout. Keep deeper discovery optional so teams can start
without access to nodes, Secrets or external systems.

## What exists in 0.2.0-dev

- Periodic, paged Kubernetes discovery, bounded TLS probes, separate evidence
  for the selected group and restricted capability, and explicit coverage gaps.
- ML-KEM key inventory and hybrid TLS observations. ML-DSA and SLH-DSA
  public-key and signature inventory with per-signature checks where possible.
- A React console with per-namespace findings, follow-up actions, evidence details,
  scoped scores, JSON and optional PostgreSQL snapshots.
- A read-only [certificate worklist](docs/certificate-review.md) with one
  item per fingerprint, renewal and migration steps, shared-key checks and
  filtered CSV export. Priorities span the scan. The namespace filter limits
  visible locations. Open **Certificate sources** for individual findings.
- Same-namespace TLS Secret references from Pod mounts, Ingress, Gateway and
  cert-manager. An exact Ingress host can be checked against the observed
  leaf on port 443. Other references establish configuration only.
- Optional [workload inventory](docs/workloads.md) across templates and Pods,
  including certificate mounts, image identity, mesh policy declarations
  and SSH hints. Separate node inventory accepts reviewed package and SSH
  settings alongside Kubernetes Node status.
- [Offline image scanning](docs/image-scan.md) for selected Linux packages
  and Go dependencies. [Image BOMs](docs/bom-import.md) join by exact
  digest. The [CycloneDX export](docs/cbom.md) links components in the
  selected namespace scope without exporting keys or raw certificates.
- [Scan comparisons](docs/changes.md) for TLS behavior, certificate and
  public key fingerprints, workload image identifiers and configuration
  hints. Choose a saved baseline or use the previous in-memory result.
- A namespace-scoped chart by default. Cluster-wide discovery can be combined
  with TLS Secret inventory in a named subset of namespaces. A separate
  cluster PKI option includes issued CSRs, ClusterTrustBundles, APIService
  and admission webhook CA bundles. Secret access, cluster PKI, TCP endpoint
  inventory, policy status writes and durable storage are opt-in.

The [Minikube verification](docs/review.md#minikube-findings) covers a local
installation, upgrades, isolated history and restarts. A production release
still requires the checks below.

## P0 — release gates

| Order | Work | Evidence required to close |
| --- | --- | --- |
| 1 | Prove clean install, upgrade and rollback | Automate the local Minikube checks for both chart profiles in CI. Rehearse a backup restore and a rollback to the previous chart using the migration notes. Verify retention across scope changes and obsolete scope cleanup. |
| 2 | Protect report access | Exercise port-forward and authenticated proxy access. Deny anonymous reports, history, exports and metrics from another Pod. Verify CNI enforcement and document a separate installation per trust boundary. |
| 3 | Constrain discovery | Test an egress policy with an explicit destination scope for Ingress DNS and managed EndpointSlices. Verify private metadata, unauthorized external names and untrusted slice addresses cannot be reached. Minimize Secret permissions per tenant. |
| 4 | Bound resource use | Measure CPU, peak RSS, request volume, API throttling, scan duration and report size at 100, 1,000 and 10,000 paths with slow and failed targets. Enforce task, response and storage budgets and surface any truncation. |
| 5 | Verify the supply chain | Test the exact linux/amd64 and linux/arm64 images. Publish checksums, image SBOM, dependency reports, signed images, immutable chart references and restore instructions. |

Any gap in those gates blocks a production-ready claim. In particular,
count-based history retention alone cannot bound database disk usage.

## P1 — strengthen rollout verification

Teams running routine certificate renewals need to verify a rollout even
before their issuers support post-quantum signatures. Prioritize checks that
work across Kubernetes distributions and certificate providers.

1. **Regression confidence.** Distinguish recreated resources from an
   in-place rollout using Kubernetes UIDs. Extend the comparison to
   dependency versions, mesh policies and node metadata. Test name reuse,
   partial API access and changed input coverage before declaring a fix.
2. **Trace the serving path.** Extend the existing Secret links to issuers
   and backend Services. Compare configured Gateway certificates with observed
   listener fingerprints. Require explicit ReferenceGrant checks before
   following cross-namespace references. Test rotation, mixed chains, SNI,
   passthrough and missing intermediates.
3. **Per-backend confidence.** Distinguish a sampled Service from every ready
   replica. Provide bounded opt-in per-address TLS checks, explicit DNS/SNI
   assumptions and conflicting-result reporting. Test a rolling deployment
   with one classical and one hybrid replica.
4. **Action ownership.** Accept explicitly supplied ownership labels and
   maintenance deadlines. Attach evidence, due date and acceptance tests to
   each action. Preserve unknown owners and avoid inferring business risk.

## P2 — only after the release gates

- Add per-source budgets, jitter, staleness alerts and incremental watches only
  when measurements justify the additional RBAC and reconciliation complexity.
- Verify producer provenance for image BOMs and test exports with downstream
  asset tools. Track how often runtime image IDs match build digests.
  Evaluate support for additional package formats against coverage data.
- Consider a separately authorized module-validation evidence source with
  provider, version, operating environment, validation identifier, provenance
  and expiry. Until then every module-validation state stays unknown.

## Deferred

Separate proposals are required for host access, control-plane and node
certificate files, vendor-specific PKI integrations, application runtime
instrumentation, active SSH probes, QUIC, service mesh traffic capture,
KMS, identity, signing pipelines and admission enforcement. Each proposal
must name an operator problem, the evidence available, permissions, data
retained and a negative test.
No composite “quantum-safe percentage” is planned.
