import { families, kindName, plural } from './inventory.js'

export const profiles = { classical: 'Classical', 'hybrid-mixed': 'Mixed', pqc: 'PQC identifiers', unknown: 'Unknown' }
export const roles = { ca: 'CA', server: 'Server', client: 'Client', 'server-and-client': 'Server & client', unknown: 'Unspecified' }
export const priorities = { fix: 'Fix now', renew: 'Renew', review: 'Review', plan: 'Plan', monitor: 'Monitor' }
export const served = { match: 'Matches Secret', different: 'Different certificate', unknown: 'No comparable sample' }
export const hasAction = (item, code) => item.actions.some(a => a.code === code)
export const hasPQCKey = c => families.includes(c.publicKey?.family)
export const keyName = c => {
  const name = c.publicKey?.name || 'Unknown'
  return c.publicKeyBits && !hasPQCKey(c) ? name + ' ' + c.publicKeyBits : name
}
export const useName = u => [kindName(u.kind), [u.namespace, u.name].filter(Boolean).join('/'), u.host].filter(Boolean).join(' ')

// Resolve snapshot indexes before applying any namespace or text filters.
// Priorities and key reuse are properties of the full scan. Locations are scoped.
export function certificateScope(report, rows, namespace) {
  const review = report?.certificateReview
  if (review?.version !== 'certificates/v1') return null
  const allowed = row => row && (namespace === null || (row.namespace || '') === namespace)
  const incomplete = (review.incomplete || []).map(i => rows[i]).filter(allowed)
  const gaps = (report.scan?.certificateGaps || []).filter(allowed)
  const items = []
  const counts = new Map()
  let total = 0
  let observations = 0
  for (const item of review.items || []) {
    const locations = []
    const namespaces = new Set()
    for (const {finding, position} of item.locations) {
      const row = rows[finding]
      const cert = row?.finding.certificateChain?.[position]
      if (!cert || cert.fingerprint !== item.fingerprint) continue
      namespaces.add(row.namespace)
      if (allowed(row)) locations.push({ row, position, cert })
    }
    if (namespaces.size) total++
    for (const ns of namespaces) counts.set(ns, (counts.get(ns) || 0) + 1)
    if (!locations.length) continue
    const {cert} = locations[0]
    const search = [item.fingerprint, cert.spkiSha256, keyName(cert), cert.signature?.name, roles[cert.certificateType],
      profiles[cert.classification], ...item.actions.map(a => a.reason),
      ...locations.flatMap(({row, cert}) => [row.kind, row.name, row.namespace, row.finding.target, cert.issuer,
        ...(row.finding.certificateUses || []).map(useName)])].join(' ').toLowerCase()
    observations += locations.length
    items.push({ ...item, totalLocations: item.locations.length, locations, cert, search })
  }
  return { items, incomplete, gaps, observations, counts, total }
}

export function matchesCertificate(item, {priority, focus, profile, role, query}) {
  if (priority && priority !== item.priority || profile && profile !== item.cert.classification ||
      role && role !== item.cert.certificateType || query && !item.search.includes(query.trim().toLowerCase())) return false
  if (focus === 'renewal') return ['renew-30', 'renew-90'].some(code => hasAction(item, code))
  if (focus === 'copies') return item.locations.length > 1
  return !focus || hasAction(item, focus)
}

export function remaining(expiry, generatedAt) {
  const delta = Date.parse(expiry) - Date.parse(generatedAt)
  if (!Number.isFinite(delta)) return 'Unknown'
  if (delta <= 0) return 'Expired'
  if (delta < 86400000) return 'Under 24 hours'
  return plural(Math.floor(delta / 86400000), 'day') + ' left'
}

function csvCell(value) {
  let text = String(value ?? '').replace(/[\r\n\t]/g, ' ')
  // An issuer or a resource name can be interpreted as a spreadsheet formula.
  if (/^[\s\u0000-\u001f]*[=+@\-＝＋＠－]/u.test(text)) text = "'" + text
  return '"' + text.replaceAll('"', '""') + '"'
}

// One row per visible location, never serialize a whole finding into the CSV.
export function certificateCSV(items, generatedAt) {
  const rows = [['Scanned at', 'Priority (scan)', 'Reason (scan)', 'Next steps (scan)', 'Namespace', 'Kind', 'Resource',
    'Target', 'TLS version', 'Negotiated group', 'Chain position', 'Declared references', 'Ingress comparison', 'Role', 'Profile', 'Public key', 'Key bits (PQC encoded)', 'Signature',
    'Issuer', 'Not before', 'Not after', 'Certificate SHA-256', 'SPKI SHA-256', 'Certificates with this key (scan)']]
  for (const item of items) {
    for (const {row, position, cert} of item.locations) {
      const uses = row.finding.certificateUses || []
      rows.push([generatedAt, priorities[item.priority], item.actions.map(a => a.reason).join(' | '),
        item.actions.map(a => a.step).join(' | '), row.namespace, kindName(row.kind), row.name, row.finding.target,
        row.finding.tlsVersion, row.finding.negotiatedGroup, position + 1, uses.map(useName).join(' | '),
        position ? '' : uses.filter(u => u.served).map(u => useName(u) + ' · ' + served[u.served]).join(' | '),
        roles[cert.certificateType], profiles[cert.classification], cert.publicKey?.name, cert.publicKeyBits || '', cert.signature?.name, cert.issuer,
        cert.notBefore, cert.notAfter, cert.fingerprint, cert.spkiSha256, item.sameKeyCount])
    }
  }
  return rows.map(row => row.map(csvCell).join(',')).join('\r\n') + '\r\n'
}
