#!/usr/bin/env bash
# Offline CI only. No cluster discovery, server-side dry run or lookup.
set -euo pipefail

chart=$(cd "$(dirname "$0")/.." && pwd)
render() {
  helm template smoke "$chart" --namespace inspection "$@"
}
contains() {
  grep -Fq -- "$1" <<<"$output" || { echo "Missing template marker: $1" >&2; exit 1; }
}
absent() {
  if grep -Fq -- "$1" <<<"$output"; then
    echo "Unexpected template marker: $1" >&2
    exit 1
  fi
}

output=$(render)
contains 'kind: Role'
contains '--namespace=inspection'
contains 'path: /readyz'
contains 'kind: NetworkPolicy'
contains 'gateway.networking.k8s.io'
contains 'resources: ["gateways"]'
absent 'kind: ClusterRole'
absent 'kind: StatefulSet'
absent 'hostPath:'
absent 'kind: DaemonSet'
absent '--include-opaque'
absent 'resources: ["nodes"'
absent '--extended-inventory'
absent 'wait-for-postgres'
absent 'KUBEPQC_HISTORY_'
absent 'endpointslices'
absent 'pqctransportpolicies/status'
absent '"watch"'
absent '--ca-file='
absent 'resources: ["secrets"]'

output=$(render --set scanner.includeSecrets=true,scanner.trustClusterCA=true)
contains '--ca-file=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt'
contains 'resources: ["secrets"]'
absent 'kind: ClusterRole'

scoped='rbac.clusterWide=true,scanner.includeSecrets=true,scanner.secretNamespaces={shop,ops}'
output=$(render --set "$scoped")
contains '--secret-namespaces=shop,ops'
contains 'kind: ClusterRole'
contains 'kind: RoleBinding'
contains 'namespace: "shop"'
contains 'namespace: "ops"'
[[ $(grep -Fc 'resources: ["secrets"]' <<<"$output") -eq 2 ]]
output=$(render --set "$scoped" --show-only templates/rbac.yaml)
absent 'resources: ["secrets"]'
output=$(render --set rbac.clusterWide=true,scanner.includeSecrets=true,scanner.allowClusterWideSecrets=true)
contains 'kind: ClusterRole'
contains 'resources: ["secrets"]'
absent '--secret-namespaces='

output=$(render --set rbac.clusterWide=true,scanner.includeSecrets=false,scanner.includePodEndpoints=true,rbac.updatePolicyStatus=true)
contains 'kind: ClusterRole'
contains 'kind: ClusterRoleBinding'
contains '--include-secrets=false'
contains 'endpointslices'
contains 'pqctransportpolicies/status'
absent 'resources: ["secrets"]'
absent '--namespace='

output=$(render --set history.enabled=true,history.existingSecret=db,scanner.namespace=payments,history.postgres.storageClass=fast)
contains 'kind: StatefulSet'
contains 'name: wait-for-postgres'
contains 'pg_isready -q -h "$PGHOST"'
contains 'name: no-api-token'
contains 'volumeClaimTemplates:'
contains 'storageClassName: "fast"'
contains 'KUBEPQC_POSTGRES_HOST'
contains 'automountServiceAccountToken: false'
contains 'namespace: "payments"'
contains '--namespace=payments'
contains 'key: postgres-password'
absent 'kind: Secret'
absent 'KUBEPQC_DATABASE_URL'

output=$(render --set history.enabled=true,history.external=true,history.existingSecret=db)
contains 'KUBEPQC_DATABASE_URL'
contains 'key: url'
absent 'kind: StatefulSet'
absent 'wait-for-postgres'
absent 'KUBEPQC_POSTGRES_'
absent 'kind: Secret'

output=$(render --set scanner.extendedInventory=true,scanner.includeConfigMaps=true,scanner.includeSecrets=true,scanner.includeOpaque=true)
contains '--include-opaque'
contains '--extended-inventory'
contains 'resources: ["configmaps"]'
contains 'resources: ["deployments"'
absent 'resources: ["nodes"'
absent 'resources: ["persistentvolumes"'
absent 'clusterrolebindings'
absent 'hostPath:'

nodes='rbac.clusterWide=true,scanner.extendedInventory=true,nodeReports.existingClaim=snapshots,nodeReports.collect=true'
output=$(render --set "$nodes,scanner.artifactClaim=inputs")
contains 'kind: DaemonSet'
contains 'resources: ["nodes"'
contains 'resources: ["apiservices"]'
contains 'resources: ["validatingwebhookconfigurations", "mutatingwebhookconfigurations"]'
absent 'resources: ["rolebindings"'
absent 'persistentvolumeclaims'
absent 'clusterrolebindings'
contains '--node-reports=/reports'
contains 'name: KUBEPQC_NODE_FILES'
contains '--artifact-dir=/artifacts'
contains 'path: "/proc/crypto"'
contains 'automountServiceAccountToken: false'
absent 'resources: ["secrets"]'
absent 'privileged: true'
absent 'pods/exec'

output=$(render --set "$nodes,nodeReports.files={etcd-peer.crt,sa.pub},nodeReports.certificateLayout=minikube")
contains 'path: "/var/lib/minikube/certs/etcd/peer.crt"'
contains 'path: "/var/lib/minikube/certs/sa.pub"'
absent '.key"'
digest='a123456789abcdefa123456789abcdefa123456789abcdefa123456789abcdef'
sboms="scanner.sbomConfigMap=reviewed,scanner.sbomDigests={$digest}"
output=$(render --set "rbac.clusterWide=true,$sboms")
contains '--artifact-dir=/artifacts'
contains "subPath: sha256-$digest.sbom.json"
absent 'resources: ["configmaps"]'
absent 'resources: ["secrets"]'
for invalid in "$sboms" "$nodes,scanner.sbomConfigMap=reviewed" "$nodes,scanner.sbomDigests={bad},scanner.sbomConfigMap=reviewed" "$nodes,$sboms,scanner.artifactClaim=inputs" "$nodes,nodeReports.files={kubelet-client-current.pem}" "$nodes,nodeReports.files={sa.key}" scanner.includeOpaque=true nodeReports.collect=true scanner.artifactClaim=inputs \
    "$nodes,nodeReports.files={/etc/shadow}" "$nodes,scanner.artifactClaim=snapshots" \
    scanner.trustClusterCA=true,scanner.trustedCABundle=x history.enabled=true history.limit=0 history.limit=10001 \
    'rbac.clusterWide=true,scanner.includeSecrets=true' \
    'scanner.secretNamespaces={shop}' \
    'rbac.clusterWide=true,scanner.includeSecrets=true,scanner.secretNamespaces={Shop}' \
    'rbac.clusterWide=true,scanner.includeSecrets=true,scanner.secretNamespaces={ops,ops}' \
    "$scoped,scanner.allowClusterWideSecrets=true" "$scoped,scanner.namespace=ops"; do
  if render --set "$invalid" >/dev/null 2>&1; then
    echo "Expected validation to reject $invalid" >&2
    exit 1
  fi
done
