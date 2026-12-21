#!/usr/bin/env bash
# Integration only. Creates temporary admission resources and two empty
# namespaces. All Pod requests are server-side dry runs.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
guard() {
  local current
  current=$(kubectl config current-context) || return 1
  [[ ${current%$'\r'} == minikube ]] || {
    echo 'Refusing to run outside the minikube context.' >&2
    return 1
  }
}
k() {
  guard || return 1
  kubectl --context=minikube "$@"
}
namespace() {
  printf '%s\n' 'apiVersion: v1' 'kind: Namespace' 'metadata: {generateName: pqc-check-}' |
    k create -f - -o jsonpath='{.metadata.name}'
}
cleanup() {
  local resource
  # Only objects returned by successful creates in this invocation.
  while IFS= read -r resource; do
    if [[ -n "$resource" ]]; then k delete "$resource" --ignore-not-found; fi
  done <<< "${resources:-}"
  if [[ -n ${selected:-} ]]; then k delete namespace "$selected" --wait=false; fi
  if [[ -n ${control:-} ]]; then k delete namespace "$control" --wait=false; fi
}
dry_run() {
  sed -e "s/namespace: pqc-enforced/namespace: $1/" -e "$2" "$here/admission-pod.yaml" | k create -n "$1" --dry-run=server -f -
}
expect_denied() {
  local result
  if result=$(dry_run "$selected" "$1" 2>&1) || [[ $result != *"$2"* ]]; then
    echo "Expected a policy rejection containing '$2', got $result" >&2
    exit 1
  fi
}

trap cleanup EXIT
selected=$(namespace)
control=$(namespace)
for ns in "$selected" "$control"; do
  k wait -n "$ns" --for=create serviceaccount/default --timeout=30s
done
guard
resources=$(sed "s/pqc-enforced/$selected/" "$here/admission-values.yaml" |
  helm template "$selected" "$here/.." --kube-context minikube --kube-version 1.30.0 \
    --namespace inspection --show-only templates/admission.yaml -f - |
  k create -f - -o name | tr -d '\r')

# Admission caches can take a few seconds to pick up a new binding.
bad_args='s/--hybrid-required/--classical-only/'
for ((i=0; i<30; i++)); do
  if ! dry_run "$selected" "$bad_args" >/dev/null 2>&1; then break; fi
  sleep 1
done
dry_run "$selected" ''
dry_run "$selected" 's/sha256:a*/sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/'
dry_run "$control" "$bad_args"
expect_denied "$bad_args" 'KubePQC requires an approved hybrid-only image'
# BSD sed requires a literal newline after the append command.
expect_denied '/args:/a\
      command: ["/other"]' 'KubePQC requires an approved hybrid-only image'
expect_denied '/args:/a\
      env: [{name: PROFILE, value: fallback}]' 'KubePQC forbids environment'
expect_denied '/args:/a\
      envFrom: [{configMapRef: {name: overrides}}]' 'KubePQC forbids environment'
expect_denied '/args:/a\
      lifecycle: {postStart: {exec: {command: ["/other"]}}}' 'KubePQC forbids environment'
expect_denied '/args:/a\
      readinessProbe: {exec: {command: ["/other"]}}' 'KubePQC forbids environment'
expect_denied 's/sha256:aa/sha256:bb/' 'KubePQC requires an approved hybrid-only image'
expect_denied 's/tutorial-tls/other-tls/' 'KubePQC requires only the approved TLS Secret'
expect_denied 's/enableServiceLinks: false/enableServiceLinks: true/' 'KubePQC forbids environment'
echo 'PASS: both rollout digests admitted, nine changes denied, control namespace unaffected.'
