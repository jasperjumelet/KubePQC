# Contributor guide

Welcome. KubePQC is deliberately small today: it is a local, in-cluster TLS
and post-quantum readiness scanner. It is not yet a Kubernetes controller.
This guide explains where changes belong, how to choose a first contribution,
and the boundaries that keep the project trustworthy.

## Start here

1. Read the [evidence model](evidence-model.md) before changing a finding,
   classification, or claim.
2. Read [CONTRIBUTING.md](../CONTRIBUTING.md) for the development and review
   process, including the Minikube-only integration boundary.
3. Run the unit checks locally:

   ```sh
   go test ./...
   go vet ./...
   helm lint charts/kubepqc
   helm template kubepqc charts/kubepqc >/dev/null
   ```

No Kubernetes cluster is required for those checks. Integration validation is
optional and is restricted to the `minikube` context; follow
[AGENTS.md](../AGENTS.md) exactly before running it.

## Repository map

| Area | Responsibility |
| --- | --- |
| `cmd/kubepqc` | CLI entry point, current scan orchestration, dashboard, and report types. |
| `internal/tlsprobe` | Isolated TLS handshake capability probes. |
| `charts/kubepqc` | Helm installation, security context, RBAC, CRD, and configuration. |
| `docs` | Evidence semantics, architecture decisions, publishing, and contributor guidance. |
| `test/integration/minikube` | Explicit Minikube-only end-to-end fixtures and validation. |

## Design guardrails

- All scanning and evidence processing stays inside the user's cluster.
- Never log or export private keys, Secret values, raw traffic, tokens,
  kubeconfig contents, or real customer endpoint details.
- A forced-hybrid handshake proves only that the endpoint accepts hybrid key
  exchange. It does not prove the default connection used it.
- Keep API permissions narrowly scoped and document every added resource and
  verb in the chart's RBAC template and user-facing docs.
- New probe or inventory adapters need unit tests and an explicit statement of
  what they observe versus what they infer.

## First contributions

The best first changes are bounded and independently testable:

1. **Finish namespace-restricted Helm RBAC.** When
   `rbac.clusterWide=false`, render a namespaced `Role` and `RoleBinding`,
   require or default a scan namespace, and add rendered-chart tests. Do not
   grant cluster-wide resources in this mode.
2. **Extract discovery adapters.** Move one discovery concern at a time from
   `cmd/kubepqc/main.go` into an `internal` package with fake-client unit
   tests. Preserve output and evidence wording before making behavioural
   changes.
3. **Add test fixtures.** Cover timeout/error classification, certificate
   trust, and policy status transitions without a live cluster.
4. **Improve charts and docs.** Add example values, explain RBAC trade-offs,
   or improve upgrade/rollback documentation.

Please open an issue before beginning a new evidence claim, CRD field, API
permission, or external integration. State the user problem, the proposed
evidence, privacy impact, RBAC impact, and test plan.

## Target shape, incrementally

Do not start by adopting a large controller framework or moving every file.
The next refactors should make one-way dependencies clear:

```text
cmd/kubepqc
  -> internal/scan        orchestration, limits, cancellation
  -> internal/discovery   Kubernetes resource adapters
  -> internal/tlsprobe    TLS capability evidence
  -> internal/evidence    normalized, versioned non-secret observations
  -> internal/assessment  pure policy-independent interpretation
  -> internal/report      finding model, scoring, API rendering
  -> internal/policy      audit-policy evaluation and status updates
```

`internal/evidence`, `internal/assessment`, and `internal/report` are the
first established boundaries. Keep new work moving dependencies in this
direction; do not add a new discovery domain directly to `cmd/kubepqc`.

Once discovery is independently testable and probe work is bounded and
cancellable, an informer-driven reconciliation loop and a durable report CRD
can replace periodic full-cluster lists. Until then, describe the binary as a
scanner, not as an operator or controller.
