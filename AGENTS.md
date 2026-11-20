# KubeLattice agent guidelines

## Purpose

KubeLattice is an in-cluster TLS and post-quantum readiness scanner. Prefer small, auditable Go changes that preserve the product's privacy promise: scanning happens locally and private keys, raw traffic, and certificate private material must never be exported or logged.

## Kubernetes safety: Minikube only

**All Kubernetes commands, tests, deployments, and cleanup actions in this repository must target the `minikube` context only. No other configured kubeconfig context may be read from, selected, modified, or used.**

Before any command that communicates with Kubernetes (including `kubectl`, `helm`, `kustomize`, `minikube`, Go client-go code, port forwarding, log retrieval, or test setup), agents must:

1. Run `kubectl config current-context`.
2. Stop unless its exact output is `minikube`.
3. Invoke the command with `--context=minikube` even after the check.

Examples:

```sh
kubectl config current-context
kubectl --context=minikube get namespaces
helm --kube-context minikube upgrade --install kubelattice ./charts/kubelattice
```

Never use context-changing commands such as `kubectl config use-context`. Never list or inspect other contexts (`kubectl config get-contexts`, kubeconfig parsing that reveals them, or equivalent client-go discovery). Do not set or rely on `KUBECONFIG` paths that might select a different context.

If the current context is not `minikube`, do not attempt to correct it. Tell the user and wait for them to switch it themselves.

## Change standards

- Use Go 1.24 or newer; the scanner relies on Go's `X25519MLKEM768` support.
- Run `gofmt` on changed Go files, then `go vet ./...` and `go test ./...` before reporting completion.
- Keep Kubernetes permissions least-privilege. Document every requested API group, resource, and verb. Default to namespace-scoped roles when possible.
- Never use `--insecure-skip-verify` in manifests or production defaults. It is an explicit diagnostic-only CLI option.
- Do not log secret data, private keys, bearer tokens, full certificate PEM, or kubeconfig contents.
- Treat a successful forced-hybrid handshake as proof of hybrid KEX capability only. Do not claim that the default server handshake negotiated hybrid KEX unless measured directly.
- Keep paid/licensed features isolated from the community scanner and fully functional offline when a license is present.

## Testing and delivery

- Unit tests must not require a Kubernetes cluster or external network.
- Integration tests must be explicitly labeled and must follow the Minikube-only rules above.
- For image builds, use non-root runtime images and avoid embedding credentials or development kubeconfigs.
- Report exactly what was verified and any environment limitation; do not represent scaffolding as a completed operator, admission controller, compliance exporter, or security certification.
