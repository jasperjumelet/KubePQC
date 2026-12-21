# Contributing to KubePQC

Fork the repository and make a focused branch from `main`. Open an issue
first for a new feature, evidence claim, API permission, CRD field or
external integration. Explain who needs it, what access it needs and how
you'll test it. [Report vulnerabilities privately](SECURITY.md).

## Build and preview

Use Go 1.27.5 or later for all TLS features, Node.js 22 and npm.
The minimum supported Go 1.26 patch release is 1.26.12.
Run `make build` from the repository root. To try the dashboard with
sample data, run `npm --prefix web run preview` and open
[localhost:4187](http://127.0.0.1:4187/). Stop it with Ctrl+C.

If you have a local TLS server on port 8443, try the CLI without a cluster.
Add `--ca-file` for a private CA.

```sh
bin/kubepqc --endpoint localhost:8443 --output text
```

Keep `--endpoint` when adding `--serve` for a local dashboard. On its own,
`--serve` enables Kubernetes discovery across all namespaces, including Secrets.

## Where to make changes

- **Scanner** — `cmd/kubepqc` discovers targets and schedules checks.
  `internal/tlsprobe` tests handshakes and `internal/certinventory` checks
  certificates. Keep new discovery adapters separate and independently testable.
- **Reports** — `internal/evidence`, `internal/assessment` and `internal/report`
  turn observations into findings. Read the [evidence model](docs/evidence-model.md)
  and [NIST guidance](docs/nist-alignment.md) before changing a claim or score.
- **Dashboard** — `web/` builds the React assets embedded in the Go binary.
  The API serves the latest complete scan. `internal/history` manages
  optional PostgreSQL snapshots.
- **Helm** — `charts/kubepqc` holds the templates and defaults. Document
  every API group, resource and verb in the [RBAC table](charts/kubepqc/README.md#rbac).

## Update the docs

Edit the guides in [docs/](docs/) or the overview in [site/layout.html](site/layout.html).
Keep section headings in sync with [site/build.py](site/build.py). With Python
3.10+ in a virtual environment, run the following from the repository root.

```sh
python -m pip install -r site/requirements.txt
python site/build.py
python site/build.py --check
```

Preview [docs/index.html](docs/index.html) locally and commit it with the
sources. GitHub Pages serves `docs/` from `main` at [docs.kubepqc.com](https://docs.kubepqc.com/).

## Before opening a pull request

Add tests for changed behavior. Format changed Go files with `gofmt`, then run

```sh
make check-version
make test
go vet ./...
```

For chart changes, also run `make helm-lint` and
`bash charts/kubepqc/tests/render.sh`. Unit tests must work offline without
a cluster. Optional [integration tests](test/integration/minikube/README.md)
are restricted to the `minikube` context. Follow the [cluster safety rules](AGENTS.md#kubernetes-safety-minikube-only).

Use synthetic examples. Never log or share private keys, Secret values,
raw traffic, tokens, kubeconfigs or customer endpoints. Explain what each
new check proves and what remains unknown. A hybrid-only handshake shows
capability. Ordinary clients may negotiate a different group.

## Review and governance

Use a `feat/`, `fix/`, `docs/`, `test/` or `chore/` branch and imperative commit
subjects. Open a pull request against `main` with the outcome, tests and permission
changes. Merge requires passing checks and one maintainer approval.
Maintainers review changes, decide by consensus and [manage releases](docs/publishing-helm-chart.md).
The owner resolves disagreements. Maintainers invite new members based on
sustained contributions.

The [Code of Conduct](CODE_OF_CONDUCT.md) applies throughout the project.
By submitting a pull request you agree to distribute your contribution
under [Apache 2.0](LICENSE).
