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
absent 'wait-for-postgres'
absent 'KUBEPQC_HISTORY_'
absent 'endpointslices'
absent 'pqctransportpolicies/status'
absent '"watch"'
absent '--ca-file='
absent 'resources: ["secrets"]'
absent 'certificatesigningrequests'
absent '--cluster-certificates'
absent '--workloads'
absent '--mesh-policies'
absent 'resources: ["peerauthentications"]'
absent '--ssh-inventory'
absent '--node-inventory'
absent 'resources: ["nodes"]'
absent 'resources: ["deployments"'
output=$(render --set scanner.workloads=true,scanner.sshInventory=true,scanner.meshPolicies=true,scanner.bomConfigMap=build-reports)
contains '--mesh-policies'
contains 'resources: ["peerauthentications"]'
contains 'resources: ["meshtlsauthentications"]'
contains 'kind: Role'
contains '--workloads'
contains '--ssh-inventory'
contains '--bom-dir=/var/run/inventory/boms'
contains 'resources: ["deployments", "replicasets", "daemonsets", "statefulsets"]'
contains 'resources: ["jobs", "cronjobs"]'
absent 'resources: ["nodes"]'
absent 'resources: ["secrets"]'
absent 'pods/exec'
absent 'hostPath'
output=$(render --set rbac.clusterWide=true,scanner.nodeInventory=true,scanner.nodeConfigMap=nodes,scanner.bomConfigMap=boms,scanner.workloads=true,scanner.trustedCABundle=test)
contains '--node-inventory'
contains '--node-dir=/var/run/inventory/nodes'
contains 'resources: ["nodes"]'
contains 'mountPath: /var/run/kubepqc'
absent 'resources: ["configmaps"]'
absent 'resources: ["secrets"]'
output=$(render --set rbac.clusterWide=true,scanner.clusterCertificates=true)
contains '--cluster-certificates'
contains 'resources: ["certificatesigningrequests", "clustertrustbundles"]'
contains 'resources: ["apiservices"]'
contains 'resources: ["validatingwebhookconfigurations", "mutatingwebhookconfigurations"]'
absent 'resources: ["secrets"]'
absent 'verbs: ["update"]'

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

for invalid in scanner.meshPolicies=true scanner.nodeInventory=true scanner.sshInventory=true scanner.bomConfigMap=test scanner.nodeConfigMap=test \
    scanner.clusterCertificates=true 'rbac.clusterWide=true,scanner.namespace=shop,scanner.clusterCertificates=true' scanner.trustClusterCA=true,scanner.trustedCABundle=x history.enabled=true history.limit=0 history.limit=10001 \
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
