export const families = ['ml-kem', 'ml-dsa', 'slh-dsa']
export const labels = {
  validated: 'Validated', discovered: 'Discovered', invalid: 'Invalid',
  'not-observed': 'Not observed', 'inventory-only': 'Inventory only', unknown: 'Unknown'
}
export const count = n => n.toLocaleString('en-US')
export const plural = (n, term) => count(n) + ' ' + term + (n === 1 ? '' : 's')
export const title = text => text ? text[0].toUpperCase() + text.slice(1) : 'Unknown'
const kinds = {
  deployment:'Deployment', replicaset:'ReplicaSet', statefulset:'StatefulSet', daemonset:'DaemonSet', cronjob:'CronJob',
  endpointslice: 'EndpointSlice', certificatesigningrequest: 'CertificateSigningRequest',
  clustertrustbundle: 'ClusterTrustBundle', apiservice: 'APIService',
  mutatingwebhookconfiguration: 'MutatingWebhookConfiguration', validatingwebhookconfiguration: 'ValidatingWebhookConfiguration'
}
export const kindName = kind => Object.hasOwn(kinds, kind) ? kinds[kind] : title(kind)
export const timestamp = value => new Date(value).toLocaleString('en-GB', {
  day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit'
})

export function normalize(finding) {
  const {kind = 'endpoint', namespace = '', name} = finding.resource || finding.evidence?.[0]?.asset || {}
  const checks = finding.pqc?.checks || []
  const actions = finding.pqc?.actions || []
  const status = finding.pqc?.status || 'unknown'
  const source = finding.source || ''
  const area = source.startsWith('ingress/') || source === 'explicit-endpoint' ? 'edge'
    : source.startsWith('service/') ? 'internal'
    : ['tls-secret', 'cert-manager', 'cluster-pki'].includes(source) ? 'certs'
    : source === 'service-mesh' || source.startsWith('pod/') || source.startsWith('endpointslice/') ? 'discovery'
    : ['service-inventory', 'ingress-inventory', 'gateway'].includes(source) ? 'discovery' : 'other'
  const search = [kind, name, namespace, source, finding.target, finding.classification,
    finding.tlsVersion, finding.cipherSuite, finding.negotiatedGroup, finding.hybridProbeGroup,
    finding.certificateSubject, finding.certificateSignatureOid, finding.certificatePublicKeyOid,
    finding.certificateChainAssessment?.trustValidation, finding.errorCategory, labels[status],
    finding.certificateIssuer, finding.certificateSignatureAlgorithm, finding.certificatePublicKeyAlgorithm,
    ...(finding.reasons || []), ...actions, ...checks.flatMap(c => [c.family, c.algorithm, c.method, c.location]),
    ...(finding.certificateChain || []).flatMap(c => [c.fingerprint, c.spkiSha256, c.classification, c.issuer, c.publicKey?.name, c.signature?.name]),
    ...(finding.certificateUses || []).flatMap(u => [u.kind, u.name, u.host, u.servedFingerprint]),
    ...(finding.openPorts || [])].join(' ').toLowerCase()
  return { finding, namespace, kind, name: name || finding.target, status, checks, actions, area, search }
}

export const inView = (row, view) => view === 'all' || (view === 'actions' && row.actions.length > 0) ||
  (view === 'tls' && ['edge', 'internal'].includes(row.area)) || view === row.area

// Keep the chart, status filter and displayed badge aligned for mixed certificates.
export function primaryCheck(row, family) {
  for (const status of ['invalid', 'validated', 'discovered']) {
    const check = row.checks.find(c => (!family || c.family === family) && c.status === status)
    if (check) return check
  }
}

export const matches = (row, { view, query, kind, family, status, posture }) => {
  if (!inView(row, view) || (kind && row.kind !== kind) ||
      (posture && row.finding.classification !== posture) || !row.search.includes(query.trim().toLowerCase())) return false
  if (family) {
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

export function namespaceCounts(rows, gaps = []) {
  const result = new Map(gaps.map(gap => [gap.namespace, 0]))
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
