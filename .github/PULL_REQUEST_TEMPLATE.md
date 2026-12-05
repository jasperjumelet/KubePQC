## Outcome

Describe the user-visible change in one or two sentences.

## Evidence, privacy, and RBAC

- What does this change measure or prove, and what does it not prove?
- Does it process, log, or export any sensitive data? (It must not.)
- List every Kubernetes API resource and verb added or changed, or write `None`.

## Validation

- [ ] `gofmt -w` run on changed Go files
- [ ] `go vet ./...`
- [ ] `go test ./...`
- [ ] `helm lint charts/kubepqc` and `helm template kubepqc charts/kubepqc >/dev/null` when the chart changed
- [ ] Documentation, values, and RBAC comments updated where applicable

Integration validation, if performed, was explicitly Minikube-only:

```
<commands and result>
```
