import { kindName, plural } from './inventory.js'
import { libraryName } from './workloads.js'

// Only the enabled history endpoint supplies IDs. The payload timestamp and
// complete report scope are checked again after loading the chosen snapshot.
export function earlierScans(history, generatedAt, scanId) {
  return (history?.entries || []).filter(e => Number.isSafeInteger(e.id) && e.id > 0 &&
    String(e.id) !== String(scanId) && Date.parse(e.generatedAt) < Date.parse(generatedAt))
    .sort((a,b) => Date.parse(b.generatedAt) - Date.parse(a.generatedAt))
}

function scopeKey(report) {
  // Boolean opt-ins can be omitted from older reports. Keep any future
  // fields in the key so changes in scope fail closed.
  const scope = {
    clusterCertificates: false, meshPolicies: false, workloads: false, sshInventory: false,
    bomInventory: false, nodeInventory: false, nodeEvidence: false, ...report.scope,
    secretNamespaces: [...(report.scope.secretNamespaces || [])].sort()
  }
  const explicit = (report.findings || []).filter(f => f.source === 'explicit-endpoint').map(f => f.target).sort()
  return JSON.stringify([Object.entries(scope).sort(([a],[b]) => a.localeCompare(b)), explicit])
}

const labels = {
  migration: 'Classical key or signature', expired: 'Expired', future: 'Not yet valid',
  'invalid-signature': 'Invalid signature', trust: 'TLS identity check', 'issuer-proof': 'Unverified issuer',
  'issued-only': 'CSR only', 'short-rsa': 'Short RSA key', 'legacy-digest': 'Legacy digest',
  'renew-30': 'Due within 30 days', 'renew-90': 'Due within 90 days', 'shared-key': 'Reused key',
  'different-leaf': 'Ingress differs', 'manager-expiry': 'Expiry mismatch', 'not-ready': 'Not ready',
  'renewal-due': 'Renewal time reached', 'kem-key': 'KEM key', validity: 'Unknown validity', unknown: 'Unknown profile'
}

const sha = value => /^[a-f0-9]{64}$/.test(value || '') ? value : ''
const isTLS = source => source === 'explicit-endpoint' || /^(ingress|service)\//.test(source)
const visible = (ns, selection) => selection === null || (ns || '') === selection
const key = (...parts) => JSON.stringify(parts)
const ordered = values => [...new Set(values)].sort().join(', ')
const groups = {
  X25519MLKEM768: 'X25519MLKEM768', SecP256r1MLKEM768: 'SecP256r1MLKEM768',
  SecP384r1MLKEM1024: 'SecP384r1MLKEM1024', MLKEM1024: 'MLKEM1024',
  X25519: 'X25519', CurveP256: 'P-256', CurveP384: 'P-384', CurveP521: 'P-521'
}
const hybrid = group => /^(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)$/.test(group)
const groupLabel = group => Object.hasOwn(groups, group) ? groups[group] : group ? 'Other group' : ''
const protocol = value => /^(TLS ?1\.[0-3])$/.test(value || '') ? value : ''
const resource = (a, detail = '') => ({
  name: a.name, namespace:a.namespace || '', kind:kindName(a.kind), detail
})

function indexReport(report, namespace) {
  const paths = new Map(), certificates = new Map(), images = new Map(), nodes = new Map()
  const boms = new Map((report.scope.bomInventory && report.workloads?.images || []).map(image => [image.digest, image]))
  let unresolved = 0
  const findings = report.findings || []
  for (const f of findings) {
    const a = f.resource
    if (!a || !visible(a.namespace, namespace)) continue
    const tls = isTLS(f.source)
    if (!tls && f.source !== 'tls-secret' && f.source !== 'cluster-pki') continue
    // A configured CA bundle is unordered. In particular 'CA 1' is not a
    // persistent slot across scans. Group the entire configuration by object.
    const bundle = f.source === 'cluster-pki' && a.kind !== 'certificatesigningrequest'
    const target = bundle ? '' : f.target
    const id = key(a.kind, a.namespace || '', a.name, f.source, target)
    const chain = f.certificateChain || []
    const entry = paths.get(id) || {
      asset:resource(a, tls && a.name !== target ? target : ''), tls, bundle, finding:f, hashes:[], incomplete:false
    }
    entry.hashes.push(...chain.map(c => sha(c.fingerprint)).filter(Boolean))
    entry.incomplete ||= !!f.certificateIncomplete || chain.some(c => !sha(c.fingerprint))
    paths.set(id, entry)
  }

  if (report.certificateReview?.version === 'certificates/v1') {
    for (const item of report.certificateReview.items || []) {
      if (!sha(item.fingerprint)) continue
      const loc = item.locations.find(l => {
        const f = findings[l.finding]
        return f?.resource && visible(f.resource.namespace, namespace) &&
          f.certificateChain?.[l.position]?.fingerprint === item.fingerprint
      })
      if (!loc) continue
      const asset = resource(findings[loc.finding].resource, 'SHA-256 ' + item.fingerprint.slice(0,12))
      const actions = (item.actions || []).map(a => a.code).sort()
      certificates.set(item.fingerprint, {asset, actions, priority:item.priority})
    }
  }

  if (report.workloads?.version === 'workloads/v1') {
    for (const c of report.workloads.containers || []) {
      if (!visible(c.namespace, namespace)) continue
      // Compare replica sets of digests, not ephemeral Pod names or tags.
      const source = c.pod ? 'Pods' : 'template'
      const id = key(c.kind, c.namespace, c.name, c.container, c.role, source)
      const sample = images.get(id) || {
        asset:resource(c, [c.container, c.role, source].join(' · ')), digests:new Set(), config:new Set(), inventory:new Map(), incomplete:false
      }
      if (/^sha256:[a-f0-9]{64}$/.test(c.digest || '')) {
        // A runtime ID may be a configuration digest rather than a manifest.
        const origin = c.digestSource === 'runtime-id' ? 'Runtime ID ' : c.digestSource === 'pinned' ? 'Pinned ' : ''
        sample.digests.add(origin + c.digest)
        if (report.scope.bomInventory) sample.inventory.set(c.digest, boms.get(c.digest))
      } else {
        if (!sample.incomplete) unresolved++
        sample.incomplete = true
      }
      // Only the scanner's projected hints are compared. Omit arbitrary raw fields.
      for (const hint of c.config || []) sample.config.add(hint)
      if (c.mesh) sample.config.add('Proxy ' + c.mesh)
      if (c.ssh) sample.config.add('SSH declaration')
      images.set(id, sample)
    }
  }
  if (!namespace && report.scope.nodeInventory && report.nodes?.version === 'nodes/v1') {
    for (const n of report.nodes.items || []) {
      const ssh = report.scope.nodeEvidence && report.scope.sshInventory ? n.ssh : null
      nodes.set(n.name, {
        asset:{name:n.name, namespace:'', kind:'Node', detail:'Cluster'},
        packages: report.scope.nodeEvidence ? ordered((n.packages || []).map(libraryName)) : '',
        kex:ordered(ssh?.kex || []), host:ordered(ssh?.hostKeyAlgorithms || []), partial:!!ssh?.unknownAlgorithms
      })
    }
  }
  return {paths, certificates, images, nodes, unresolved}
}

// Compare the union across replicas. A missing inventory must not look like
// a library was removed. Never substitute a BOM for an image with another ID.
function compareInventory(a, b, emit) {
  const matched = row => [...row.inventory.values()].filter(Boolean)
  const before = matched(a), after = matched(b)
  if (!before.length && !after.length) return
  const coverage = (items,row) => row.incomplete ? 'Unresolved image ID' : items.length + ' of ' + row.inventory.size + ' image IDs matched'
  if (a.incomplete || b.incomplete || before.length < a.inventory.size || after.length < b.inventory.size) {
    if (coverage(before,a) !== coverage(after,b)) {
      emit(b.incomplete || after.length < b.inventory.size ? 'gap' : 'changed', 'Image BOM coverage',
        coverage(before,a),coverage(after,b),'Collect an inventory for each image ID before comparing dependencies.')
    }
    return
  }
  const components = image => [
    ...(image.libraries || []).map(libraryName), ...(image.algorithms || []), ...(image.protocols || [])
  ]
  const left = ordered(before.flatMap(components)), right = ordered(after.flatMap(components))
  if (left !== right) emit(right ? 'changed' : 'gap', 'Image BOM contents', left, right,
    'Compare the inventories for all rollout replicas. A different build or inventory source can change the listed dependencies. Confirm runtime use separately.')
}

function compareNode(a,b,emit) {
  for (const [field,label] of [['packages','Node packages'],['kex','SSH key exchange'],['host','SSH host key algorithms']]) {
    if (a[field] === b[field]) continue
    const uncertain = !b[field] || (field !== 'packages' && b.partial)
    const lostHybrid = field === 'kex' && a.kex.includes('mlkem768x25519-sha256') && !b.kex.includes('mlkem768x25519-sha256')
    emit(uncertain ? 'gap' : lostHybrid ? 'risk' : 'changed', label, a[field], b[field],
      'Verify the supplied metadata against the current node. Node names can be reused. These settings cannot confirm what an SSH session negotiated.')
  }
  if (a.partial !== b.partial) emit(b.partial ? 'gap' : 'changed', 'Unrecognized SSH algorithms',
    a.partial ? 'Present' : '', b.partial ? 'Present' : '', 'Check input coverage before interpreting the recognized algorithms.')
}

function compareTLS(before, after, emit) {
  if (!before.tlsVersion || !after.tlsVersion) {
    if (before.tlsVersion || after.tlsVersion) {
      emit(after.tlsVersion ? 'changed' : 'gap', 'TLS sample', protocol(before.tlsVersion), protocol(after.tlsVersion),
        'Confirm reachability and client authentication. Only completed samples can be compared.')
    }
    return
  }
  const oldProtocol = protocol(before.tlsVersion), newProtocol = protocol(after.tlsVersion)
  if (oldProtocol !== newProtocol) {
    emit(!newProtocol ? 'gap' : oldProtocol.endsWith('1.3') ? 'risk' : 'changed', 'TLS version', oldProtocol, newProtocol,
      'Check the TLS terminator and client compatibility.')
  }
  const oldGroup = groupLabel(before.negotiatedGroup), newGroup = groupLabel(after.negotiatedGroup)
  if (oldGroup !== newGroup) {
    const lostHybrid = hybrid(oldGroup) && !hybrid(newGroup)
    emit(!newGroup ? 'gap' : lostHybrid ? 'risk' : 'changed', 'Negotiated group', oldGroup, newGroup,
      'Repeat the inspection across replicas. One sample cannot establish ordinary client traffic.')
  }
  for (const [field, label, concerning] of [
    ['hybridKexSupported','Hybrid capability',false],
    ['classicalKexFallback','Classical TLS 1.3 fallback',true],
    ['tls12Fallback','TLS 1.2 fallback',true],
    ['certTrusted','TLS identity verified',false]
  ]) {
    const old = before[field], next = after[field]
    const result = v => typeof v === 'boolean' ? v ? 'Yes' : 'No' : ''
    if (result(old) === result(next)) continue
    emit(!result(next) ? 'gap' : next === concerning ? 'risk' : 'changed', label, result(old), result(next),
      field === 'certTrusted' ? 'Check hostname, issuer and configured trust roots.' :
        'Check the listener policy and repeat the same probe before changing client support.')
  }
}

function compareChain(old, next, emit) {
  if (old.incomplete || next.incomplete) {
    if (old.incomplete !== next.incomplete) {
      emit(next.incomplete ? 'gap' : 'changed', 'Certificate inventory',
        old.incomplete ? 'Partial' : 'Parsed', next.incomplete ? 'Partial' : 'Parsed', 'Verify the supplied chain before comparing fingerprints.')
    }
    return
  }
  if (old.bundle) {
    const a = ordered(old.hashes), b = ordered(next.hashes)
    if (a !== b) emit(b ? 'changed' : 'gap', 'CA bundle membership', a, b,
      'Check the intended trust roots and verify client trust separately.')
    return
  }
  const [a, b] = [old, next].map(p => p.finding.certificateChain?.[0])
  const first = sha(a?.fingerprint), last = sha(b?.fingerprint)
  if (first !== last) {
    const oldKey = sha(a?.spkiSha256), newKey = sha(b?.spkiSha256)
    const known = first && last && oldKey && newKey
    const reused = known && oldKey === newKey
    const label = !known ? 'Certificate fingerprint' : reused ? 'Certificate changed, same key' : 'Certificate and key changed'
    emit(!last ? 'gap' : reused ? 'risk' : 'changed', label, first, last,
      reused ? 'Reissuance can reuse a key. Confirm whether key rotation was also required.' :
        'Verify the expected leaf, expiry and chain at the consuming endpoint.')
  }
  const previous = ordered(old.hashes.slice(1)), current = ordered(next.hashes.slice(1))
  if (previous !== current) emit(current ? 'changed' : 'gap', 'Supplied issuer certificates', previous, current,
    'Confirm the issuer chain with the intended client trust store.')
}

const rank = {risk:0, gap:1, changed:2, added:3}
export function compareScans(previous, current, namespace = null) {
  if (!(Date.parse(previous?.generatedAt) < Date.parse(current?.generatedAt))) {
    return {error:'Choose a scan older than the selected report.'}
  }
  if (!previous.scope || !current.scope || scopeKey(previous) !== scopeKey(current)) {
    return {error:'Scan scopes differ. Select an earlier report with the same discovery options and endpoints.'}
  }
  if (previous.schemaVersion !== current.schemaVersion || previous.evidenceVersion !== current.evidenceVersion) {
    return {error:'Report or evidence versions differ. Choose a compatible scan.'}
  }
  const old = indexReport(previous, namespace), next = indexReport(current, namespace)
  const changes = [], notes = []
  let compared = 0
  const emit = asset => (type, label, before, after, step) => changes.push({id:changes.length, asset, type, label, before, after, step})

  for (const [description, report, data] of [['Earlier',previous,old], ['Selected',current,next]]) {
    const s = report.scan || {}
    const gaps = (s.issues?.length || 0) + (s.unavailable?.length || 0) +
      (s.certificateGaps?.length || 0) + (report.certificateReview?.incomplete?.length || 0)
    if (gaps || s.canceled) notes.push(description + ' scan · ' + plural(gaps, 'coverage gap') +
      (s.canceled ? ' · ' + plural(s.canceled, 'canceled probe') : ''))
    if (data.unresolved) notes.push(description + ' scan · ' + plural(data.unresolved, 'container location') + ' with an unresolved digest')
  }

  function compareIndex(a, b, label, compare) {
    for (const id of new Set([...a.keys(), ...b.keys()])) {
      const earlier = a.get(id), later = b.get(id)
      const add = emit((later || earlier).asset)
      if (!earlier || !later) {
        add(later ? 'added' : 'gap', label, earlier && 'Seen', later && 'Seen',
          later ? 'Check the new observation against deployment and discovery changes.' :
            'Confirm coverage and resource lifecycle. Missing evidence cannot confirm a fix.')
        continue
      }
      compared++
      compare(earlier, later, add)
    }
  }
  compareIndex(old.paths, next.paths, 'TLS or certificate location', (a,b,add) => {
    if (a.tls) compareTLS(a.finding, b.finding, add)
    compareChain(a,b,add)
  })
  if ([current,previous].every(r => r.certificateReview?.version === 'certificates/v1') &&
      previous.assessmentVersion === current.assessmentVersion && previous.nistCatalogVersion === current.nistCatalogVersion) {
    // Match action changes by exact certificate identity across all locations.
    // A disappearing fingerprint is not evidence that an action was resolved.
    const describe = actions => actions.map(code => Object.hasOwn(labels,code) ? labels[code] : 'Other action').join(', ') || 'Monitor'
    for (const [id, b] of next.certificates) {
      const a = old.certificates.get(id)
      if (!a || ordered(a.actions) === ordered(b.actions)) continue
      const expired = b.actions.includes('expired') && !a.actions.includes('expired')
      emit(b.asset)(['fix','renew','review'].includes(b.priority) ? 'risk' : 'changed',
        expired ? 'Certificate expired' : 'Certificate actions', describe(a.actions), describe(b.actions),
        'Review every location in the certificate worklist. Actions consider the entire scan.')
    }
  } else notes.push('Certificate action comparison requires matching review, assessment and catalog versions.')

  if (previous.workloads?.version === 'workloads/v1' && current.workloads?.version === 'workloads/v1') {
    compareIndex(old.images, next.images, 'Workload container', (a,b,add) => {
      const left = ordered(a.digests), right = ordered(b.digests)
      if (left !== right || a.incomplete !== b.incomplete) {
        const summary = (s,partial) => partial ? (s ? s + ', ' : '') + 'Unresolved digest' : s
        add(b.incomplete ? 'gap' : 'changed', 'Image digests', summary(left,a.incomplete), summary(right,b.incomplete),
          'Check the rollout and compare image inventories by digest. Replicas may temporarily differ. A runtime ID can identify the image configuration.')
      }
      compareInventory(a,b,add)
      if (ordered(a.config) !== ordered(b.config)) {
        const concern = ['mTLS disabled','Node.js peer verification disabled'].some(h => b.config.has(h) && !a.config.has(h))
        add(concern ? 'risk' : 'changed', 'Configuration hints', ordered(a.config), ordered(b.config),
          'Check the workload template and running Pods. Configuration and port hints cannot confirm a live connection.')
      }
    })
  } else if (current.workloads || previous.workloads || current.scope.workloads) {
    notes.push('Image comparison requires workload inventory in both reports.')
  }
  if (!namespace && current.scope.nodeInventory && current.scope.nodeEvidence) {
    if (previous.nodes?.version === 'nodes/v1' && current.nodes?.version === 'nodes/v1') {
      compareIndex(old.nodes,next.nodes,'Node metadata',compareNode)
    } else notes.push('Node comparison requires node inventory in both reports.')
  }
  changes.sort((a,b) => rank[a.type] - rank[b.type] || a.asset.namespace.localeCompare(b.asset.namespace) ||
    a.asset.name.localeCompare(b.asset.name) || a.label.localeCompare(b.label))
  return {changes, compared, notes}
}
