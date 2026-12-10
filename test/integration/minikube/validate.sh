#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
fixture_dir="${root_dir}/test/integration/minikube/fixtures"
fixture_generator="${root_dir}/test/integration/minikube/certfixtures"
temporary_dir="$(mktemp -d)"

cleanup() {
  rm -rf "${temporary_dir}"
}
trap cleanup EXIT

require_minikube_context() {
  if [[ "$(kubectl config current-context)" != "minikube" ]]; then
    echo "Refusing Kubernetes action: current context is not minikube." >&2
    exit 1
  fi
}

kubectl_minikube() {
  require_minikube_context
  kubectl --context=minikube "$@"
}

kubectl_minikube get --raw=/readyz >/dev/null
kubectl_minikube apply -f "${fixture_dir}/rbac.yaml"
kubectl_minikube apply -f "${fixture_dir}/scanner-dashboard.yaml"

go run "${fixture_generator}" --output-dir "${temporary_dir}"
for fixture in classical-chain pqc-incomplete mixed-chain; do
  kubectl_minikube -n kubepqc-system create secret generic "kubepqc-${fixture}" \
    --from-file=tls.crt="${temporary_dir}/${fixture}.crt" \
    --from-file=tls.key="${temporary_dir}/${fixture}.key" \
    --dry-run=client -o yaml |
    awk '/^metadata:/ { print "type: kubernetes.io/tls" } { print }' |
    kubectl_minikube apply -f - >/dev/null
done

require_minikube_context
go run "${root_dir}/cmd/kubepqc" --discover --namespace kubepqc-system --output json >"${temporary_dir}/report.json"
jq -e '
  ([.findings[] | select(.target == "secret/kubepqc-system/kubepqc-classical-chain") | .certificateChainAssessment.posture] == ["classical"]) and
  ([.findings[] | select(.target == "secret/kubepqc-system/kubepqc-pqc-incomplete") | .certificateChainAssessment.posture] == ["unknown-or-not-assessed"]) and
  ([.findings[] | select(.target == "secret/kubepqc-system/kubepqc-mixed-chain") | .certificateChainAssessment.posture] == ["hybrid-or-mixed"])' \
  "${temporary_dir}/report.json" >/dev/null

echo "Minikube scanner and certificate-chain inventory fixtures validated."
