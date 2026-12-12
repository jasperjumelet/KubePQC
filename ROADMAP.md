# KubePQC roadmap

The first stable release should let a platform engineer find a TLS owner’s
workload, explain the evidence to that team and verify the outcome after a
rollout. Measure missing evidence per source and keep each additional permission
independent. Inventory size cannot establish a migration outcome.

## What exists in 0.2.0-dev

- Periodic, paged Kubernetes discovery, bounded TLS probes, separate evidence
  for the selected group and restricted capability, and explicit coverage gaps.
- ML-KEM key inventory and hybrid TLS observations. ML-DSA and SLH-DSA
  public-key and signature inventory with per-signature checks where possible.
- A React console with per-namespace findings, follow-up actions, raw evidence,
  scoped scores, JSON and optional PostgreSQL snapshots.
- A namespace-scoped chart by default. Cluster-wide discovery can be combined
  with TLS Secret inventory in a named subset of namespaces. Secret access,
  TCP endpoint inventory, policy status writes and durable storage are opt-in.

- Opt-in control-plane, workload, mesh and PKI inventory, scoped Secret
  and ConfigMap inspection, and a tokenless Linux collector for selected
  public files. Reviewed application files and SBOMs can be associated
  by declared image digest. Runtime operations and traffic are imports.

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

Additional release tests must cover heterogeneous node pools, denied
mounts, missing or forged snapshots, report volume isolation and rotation,
and visibility of incomplete imports. Test primary and sidecar containers
against known image digests, running versions and controlled TLS traffic.
Keep unknowns visible when sources disagree or are absent.

Any gap in those gates blocks a production-ready claim. In particular,
count-based history retention alone cannot bound database disk usage.

## P1 — make a second scan useful

1. **Regression view.** Match by cluster scope, API identity, port and SNI.
   Compare two stored snapshots. Show newly expired signatures, lost hybrid
   negotiation, new fallback and resolved issues. Never label a missing or
   inaccessible namespace as fixed. Test delete/recreate and scope changes.
2. **Trace the serving path.** Relate Ingress/Gateway listeners to Secrets,
   issuers and backend Services. Show intended and actually served certificate
   fingerprints separately. Require explicit ReferenceGrant checks before
   following any cross-namespace reference. Add fixtures for rotation, mixed
   chains, SNI, passthrough and missing intermediates.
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
- Add a versioned CycloneDX cryptography inventory and a redaction profile.
  Validate round trips against fixtures before offering integrations.
- Consider a separately authorized module-validation evidence source with
  provider, version, operating environment, validation identifier, provenance
  and expiry. Until then every module-validation state stays unknown.

## Deferred

Direct runtime collection across every workload, automatic acquisition of
private registry images, provider-specific disk encryption attestations,
SSH negotiation, QUIC, signing pipelines and admission enforcement require
separate designs and permission reviews. Each needs a bounded source, a
retention policy, a negative test and a migration decision it can support.
The score remains scoped to measured key exchange.
