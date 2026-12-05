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

If you are new to the project, read the [contributor guide](docs/CONTRIBUTOR-GUIDE.md)
first. It maps the repository and identifies intentionally scoped first
contributions.

## Fork and branch workflow

Contributions are made through pull requests to `main`; do not push directly to
the upstream `main` branch. Fork the repository in GitHub, then create a
focused branch from the current upstream `main` branch:

```sh
git clone https://github.com/YOUR-USERNAME/kubepqc.git
cd kubepqc
git remote add upstream https://github.com/jasperjumelet/kubepqc.git
git fetch upstream
git switch --create feat/short-description upstream/main
```

Use one of these branch prefixes:

- `feat/` for a user-facing capability
- `fix/` for a defect correction
- `docs/` for documentation-only work
- `test/` for test-only work
- `chore/` for maintenance work

Make focused commits with imperative subjects, then push your branch to your
fork:

```sh
git add path/to/changed-file
git commit -m "Add hybrid probe timeout handling"
git push --set-upstream origin feat/short-description
```

Open a GitHub pull request from your fork branch into
`jasperjumelet/kubepqc:main`. Explain the problem, the outcome, the validation
performed, and any privacy or RBAC implications.

Before requesting review, bring a long-lived branch up to date with `main`:

```sh
git fetch upstream
git rebase upstream/main
git push --force-with-lease
```

Use `--force-with-lease` only on your own fork branch; it protects against
overwriting commits that you do not have locally.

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
