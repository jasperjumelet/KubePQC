# Contributing to KubePQC

Thanks for helping improve KubePQC. Contributions are accepted under the
[Apache-2.0 license](LICENSE). By opening a pull request, you agree that your
contribution may be distributed under that license.

## Before you start

- Search existing issues and pull requests before opening a new one.
- For a significant feature or a change to the evidence model, open an issue
  first. Describe the user problem, proposed evidence, privacy impact, and how
  it will be tested.
- Never include private keys, bearer tokens, kubeconfigs, Secret values, raw
  traffic, or real customer endpoints in issues, commits, tests, or logs.
- Report security vulnerabilities under [SECURITY.md](SECURITY.md), not in a
  public issue.

## Development workflow

KubePQC requires Go 1.24 or newer. Make a focused branch, write or update
tests with the behaviour, and run the checks below before opening a pull
request:

```sh
gofmt -w cmd internal
go vet ./...
go test ./...
helm lint charts/kubepqc
helm template kubepqc charts/kubepqc >/dev/null
```

Unit tests must not require a Kubernetes cluster or external network. The
optional integration suite is Minikube-only; read [AGENTS.md](AGENTS.md) and
run it only when `kubectl config current-context` outputs exactly `minikube`:

```sh
bash test/integration/minikube/validate.sh
```

## Pull-request expectations

- Keep each pull request small and explain the user-facing outcome.
- Add tests for changed behaviour and update docs, values, RBAC comments, and
  CRD schemas when applicable.
- Preserve least-privilege RBAC. Document every Kubernetes API resource and
  verb added.
- Explain what evidence a scanner result proves and what it does not prove.
  A forced hybrid handshake demonstrates capability, not the default handshake.
- Do not add external telemetry or network egress without explicit discussion.
- One maintainer approval and passing required checks are needed before merge.

## Commit and review style

Use imperative commit subjects such as `Add Gateway API discovery`. Reviewers
may ask for a test, a narrower permission, or clearer security wording. Please
be respectful and assume good intent; the [Code of Conduct](CODE_OF_CONDUCT.md)
applies to all project spaces.
