export const families = ['ml-kem', 'ml-dsa', 'slh-dsa']
export const labels = {
  validated: 'Validated', discovered: 'Discovered', invalid: 'Invalid',
  'not-observed': 'Not observed', 'inventory-only': 'Inventory only', unknown: 'Unknown'
}
export const count = n => n.toLocaleString('en-US')
export const plural = (n, term) => count(n) + ' ' + term + (n === 1 ? '' : 's')
export const title = text => text ? text[0].toUpperCase() + text.slice(1) : 'Unknown'
const resourceNames = {
  endpointslice:'EndpointSlice', apiservice:'APIService', configmap:'ConfigMap', serviceaccount:'ServiceAccount',
  daemonset:'DaemonSet', statefulset:'StatefulSet', replicaset:'ReplicaSet', cronjob:'CronJob', sbom:'SBOM',
  clusterissuer:'ClusterIssuer', certificaterequest:'CertificateRequest', certificatesigningrequest:'CertificateSigningRequest',
  validatingwebhookconfiguration:'ValidatingWebhookConfiguration', mutatingwebhookconfiguration:'MutatingWebhookConfiguration',
  backendtlspolicy:'BackendTLSPolicy', httproute:'HTTPRoute', runtime:'Runtime sample'
}
export const kindName = kind => resourceNames[kind] || title(kind)
export const evidenceType = row => row.kind === 'runtime' ? 'Runtime sample' : row.kind === 'flow' ? 'Traffic sample'
  : row.finding.evidence?.[0]?.state || row.finding.inventory?.state
export const hasCertificates = f => !!(f.certificateChain?.length || f.certificatePublicKeyAlgorithm || f.inventory?.certificates?.length)
const controlCert = /^(API server|etcd |Kubelet |Cluster CA |Service account )/

export const timestamp = value => new Date(value).toLocaleString('en-GB', {
  day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit'
})

export function normalize(finding) {
  const {kind = 'endpoint', namespace = '', name} = finding.resource || finding.evidence?.[0]?.asset || {}
  const checks = finding.pqc?.checks || []
  const actions = finding.pqc?.actions || []
  const status = finding.pqc?.status || 'unknown'
  const source = finding.source || ''
  const meta = finding.inventory
  const area = meta?.domain === 'pki' ? 'certs' : meta?.domain ? meta.domain :
    source.startsWith('ingress/') || source === 'explicit-endpoint' ? 'edge'
    : source.startsWith('service/') ? 'internal'
    : ['tls-secret', 'cert-manager'].includes(source) ? 'certs'
    : source === 'service-mesh' || source.startsWith('pod/') || source.startsWith('endpointslice/') ? 'discovery'
    : ['service-inventory', 'ingress-inventory', 'gateway'].includes(source) ? 'discovery' : 'other'
  const algorithms = [...new Set([...(meta?.algorithms || []), finding.certificatePublicKeyAlgorithm,
    finding.certificateSignatureAlgorithm, finding.negotiatedGroup,
    ...(finding.certificateChain || []).flatMap(c => [c.publicKey?.name, c.signature?.name]),
    ...(meta?.certificates || []).flatMap(c => [c.publicKey, c.signature])].filter(Boolean))]
  const search = [kind, ...algorithms, finding.certificateType, finding.certificateClassification,
    ...(meta?.certificates || []).flatMap(c => [c.issuer, c.certificateType, c.classification, c.notAfter]),
    ...(finding.certificateChain || []).flatMap(c => [c.issuer, c.certificateType, c.classification, c.notAfter]),
    ...(finding.tlsSamples || []).flatMap(s => [s.group,s.cipherSuite,s.version]), name, namespace, source, meta?.component, meta?.domain, meta?.state,
    ...(meta?.algorithms || []), ...Object.entries(meta?.properties || {}).flat(), finding.target, finding.classification,
    finding.tlsVersion, finding.cipherSuite, finding.negotiatedGroup, finding.hybridProbeGroup,
    finding.certificateSubject, finding.certificateSignatureOid, finding.certificatePublicKeyOid,
    finding.certificateChainAssessment?.trustValidation, finding.errorCategory, labels[status],
    finding.certificateIssuer, finding.certificateSignatureAlgorithm, finding.certificatePublicKeyAlgorithm,
    ...(finding.reasons || []), ...actions, ...checks.flatMap(c => [c.family, c.algorithm, c.method, c.location]),
    ...(finding.openPorts || [])].join(' ').toLowerCase()
  return { finding, namespace, kind, name: name || finding.target, status, checks, actions, area, algorithms, search }
}

export const inView = (row, view) => view === 'all' || (view === 'actions' && row.actions.length > 0) ||
  (view === 'control-plane' && (row.finding.source === 'service/default/kubernetes' ||
    (row.kind === 'node' && controlCert.test(row.finding.inventory?.component)))) ||
  (view === 'images' && row.area === 'workloads' && !!row.finding.inventory?.properties?.['Container type']) ||
  (view === 'certs' && hasCertificates(row.finding)) ||
  (view === 'network' && ['edge','internal','discovery'].includes(row.area)) ||
  (view === 'flows' && row.kind === 'flow') ||
  (view === 'tls' && ['edge', 'internal'].includes(row.area)) || view === row.area

// Keep the chart, status filter and displayed badge aligned for mixed certificates.
export function primaryCheck(row, family) {
  for (const status of ['invalid', 'validated', 'discovered']) {
    const check = row.checks.find(c => (!family || c.family === family) && c.status === status)
    if (check) return check
  }
}

export const matches = (row, { view, query, kind, family, status, posture, node, state }) => {
  if ((node && (row.finding.inventory?.properties?.Node || (row.kind === 'node' && row.name)) !== node) ||
      (state && evidenceType(row) !== state)) return false
  if (!inView(row, view) || (kind && row.kind !== kind) ||
      (posture && row.finding.classification !== posture) || !row.search.includes(query.trim().toLowerCase())) return false
  if (family) {
    if (family.startsWith('alg:')) return row.algorithms.includes(family.slice(4)) && (!status || row.status === status)
    const check = primaryCheck(row, family)
    return !!check && (!status || check.status === status)
  }
  return !status || row.status === status
}

export function evidenceSummary(rows) {
  // A certificate can name an algorithm in its public key, signature and chain.
  // Show distinct findings per family, preserving an invalid check over a success.
  return families.map(family => {
    const totals = { validated: 0, discovered: 0, invalid: 0, total: 0 }
    for (const row of rows) {
      const check = primaryCheck(row, family)
      if (check) {
        totals[check.status]++
        totals.total++
      }
    }
    return { family, ...totals }
  })
}

export function namespaceCounts(rows) {
  const result = new Map()
  for (const {namespace} of rows) result.set(namespace, (result.get(namespace) || 0) + 1)
  return Array.from(result).sort(([a],[b]) => a.localeCompare(b))
}

export function secretCoverage(scope, namespace) {
  if (!scope?.kubernetes || scope.includeSecrets == null) return ''
  if (!scope.includeSecrets) return 'TLS Secret inventory off'
  const allowed = scope.secretNamespaces
  if (!allowed?.length) return 'TLS Secret inventory on'
  if (namespace === null) return 'TLS Secrets in ' + plural(allowed.length, 'namespace')
  return allowed.includes(namespace) ? 'TLS Secret inventory on' : 'TLS Secrets outside scope'
}

// Keep pods separate from their controller templates. Each measured sample
// counts once. Coverage still concerns the selected part of this scan only.
export function coverageSummary(rows) {
  const c = {nodes:0, snapshots:0, partial:0, containers:0, images:0, events:0, flows:0, certificates:0}
  for (const {kind, finding:f, area} of rows) {
    const inv = f.inventory
    const p = inv?.properties
    if (kind === 'node') {
      if (!inv?.component) c.nodes++
      if (inv?.component === 'Host file coverage') {
        c.snapshots++
        if (p?.rejected || p?.partial) c.partial++
      }
    }
    if (kind === 'pod' && area === 'workloads' && p?.['Container type']) {
      c.containers++
      if (p['Document association'] || p['File association']) c.images++
    }
    if (kind === 'runtime') c.events++
    if (kind === 'flow') c.flows++
    c.certificates += (inv?.certificates?.length || 0) + (f.certificateChain?.length || 0)
  }
  return c
}
