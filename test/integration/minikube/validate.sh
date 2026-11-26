#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
fixture_dir="${root_dir}/test/integration/minikube/fixtures"

kubectl_minikube() {
  if [[ "$(kubectl config current-context)" != "minikube" ]]; then
    echo "Refusing Kubernetes action: current context is not minikube." >&2
    exit 1
  fi
  kubectl --context=minikube "$@"
}

kubectl_minikube get --raw=/readyz >/dev/null
kubectl_minikube apply -f "${fixture_dir}/rbac.yaml"
kubectl_minikube apply -f "${fixture_dir}/scanner-dashboard.yaml"

echo "Minikube scanner fixture deployed. TLS endpoint fixtures require their test-only Secrets before application."
