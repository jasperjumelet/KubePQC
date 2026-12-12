import { kindName, plural } from './inventory.js'

const unique = values => [...new Set(values.filter(Boolean))]
const summarize = values => unique(values).join(' · ')
const owner = c => [c.namespace,c.kind,c.name].join('/')
export const location = c => [owner(c), c.pod && c.pod !== c.name ? c.pod : '', c.container].filter(Boolean).join('/')
export const libraryName = lib => [lib.name,lib.version].filter(Boolean).join(' ')
export const shortHash = digest => digest?.replace(/^sha256:/,'').slice(0,12)
export const digestLabels = {'runtime-id':'Runtime ID', 'image-id':'Image digest', pinned:'Pinned digest'}

export function workloadCounts(data) {
  const sets = new Map()
  for (const c of data?.containers || []) {
    if (!sets.has(c.namespace)) sets.set(c.namespace,new Set())
    sets.get(c.namespace).add(owner(c))
  }
  for (const p of data?.policies || []) if (!sets.has(p.namespace)) sets.set(p.namespace,new Set())
  const counts = new Map(Array.from(sets, ([ns,set]) => [ns,set.size]))
  return {counts, total:[...counts.values()].reduce((sum,n) => sum + n, 0)}
}

// The overview needs counts only. Avoid expanding each library into all
// related container records until the operator opens Workloads.
export function workloadSummary(data, namespace) {
  const workloads = new Set(), pods = new Set(), images = new Set()
  for (const c of data?.containers || []) {
    if (namespace !== null && c.namespace !== namespace) continue
    workloads.add(owner(c))
    if (c.pod) pods.add(c.namespace + '/' + c.pod)
    if (c.digest) images.add(c.digest)
  }
  const matched = new Set((data?.images || []).filter(i => images.has(i.digest)).map(i => i.digest))
  return {workloads:workloads.size, pods:pods.size, images:images.size, matched:matched.size}
}

export function evidenceFor(containers, report) {
  const boms = new Map((report.workloads?.images || []).map(i => [i.digest,i]))
  const secrets = new Map((report.findings || []).filter(f => f.source === 'tls-secret' && f.resource)
    .map(f => [f.resource.namespace + '/' + f.resource.name,f]))
  const selectors = new Map((report.workloads?.podServices || []).map(p=>[p.namespace+'/'+p.pod,p.services]))
  const samples = new Map()
  for (const f of report.findings || []) {
    if (f.resource?.kind!=='service' || !f.source?.startsWith('service/')) continue
    const id=f.resource.namespace+'/'+f.resource.name
    if (!samples.has(id)) samples.set(id,[])
    samples.get(id).push(f)
  }
  const byID = new Map((report.certificateReview?.items || []).map(item => [item.fingerprint,item]))
  return containers.map(c => {
    const bom = c.digest ? boms.get(c.digest) : undefined
    const mounts = (c.secrets || []).map(name => {
      const file = secrets.get(c.namespace + '/' + name)
      const leaf = file?.certificateChain?.[0]
      return {name, leaf, review:byID.get(leaf?.fingerprint)}
    })
    const services=(selectors.get(c.namespace+'/'+c.pod) || []).map(name=>({name, samples:samples.get(c.namespace+'/'+name) || []}))
    return {c, bom, mounts, services}
  })
}

const guidance = {
  'Peer verification disabled': 'Check the Node.js trust store and restore peer verification. Retest the affected client with its intended CA.',
  'Classical JWT signing': 'Identify the token issuer and relying parties. Test a compatible signature profile and key rotation before retiring the current signing key.',
  'Certificate action': 'Review the mounted TLS Secret and its locations in Certificate worklist. Verify which certificate the application actually serves.',
  'mTLS disabled': 'Confirm the intended trust boundary with the service owner. Check client identity requirements before enabling enforcement.',
  'SSH declaration': 'Verify the effective key exchange and host key settings. A port declaration cannot establish a negotiated session.',
  'Check proxy policy': 'Inspect the applicable peer authentication policy and verify traffic evidence for the specific route.',
  'Classical identifier': 'Confirm the algorithm is used for authentication or key exchange before planning replacement. A BOM alone shows presence.',
  'No matching BOM': 'Attach a CycloneDX inventory for the exact image identifier. Runtime IDs can refer to image configurations.',
  'Digest unavailable': 'Use a pinned digest or wait for a Pod status with an immutable image identifier. A mutable tag cannot identify a build.',
  'Review configuration': 'Check the deployment configuration against runtime evidence. A declared setting alone cannot confirm use.',
  'Review dependencies': 'Confirm which provider is active before planning an upgrade. A dependency can be present without serving traffic.'
}

const classical = /^(RSA(-[0-9]+|-SHA2-(256|512))?|RSASSA-(PKCS1|PSS)|RSAES-(OAEP|PKCS1)|ECDSA|ECDHE?|ECC|DH|DSA|X25519|X448|Ed25519|Ed448|EdDSA|ssh-(rsa|ed25519)|(RS|ES|PS)(256|384|512))$/i
const sshHint = c => c.ssh || c.config?.some(s => s.startsWith('SSH KEX '))

function reasons({c, bom, mounts}) {
  const cfg = c.config || []
  const list = []
  if (cfg.includes('Node.js peer verification disabled')) list.push('Peer verification disabled')
  if (cfg.some(s => /^JWT (RS|ES|PS|EdDSA)/.test(s))) list.push('Classical JWT signing')
  if (mounts.some(m => m.review?.actions?.length)) list.push('Certificate action')
  if (cfg.includes('mTLS disabled')) list.push('mTLS disabled')
  if (sshHint(c)) list.push('SSH declaration')
  if (c.mesh) list.push('Check proxy policy')
  if (bom?.algorithms?.some(a => classical.test(a))) list.push('Classical identifier')
  if (!c.digest) list.push('Digest unavailable')
  else if (!bom) list.push('No matching BOM')
  if (cfg.length) list.push('Review configuration')
  if (bom?.libraries?.length) list.push('Review dependencies')
  return list
}

function group(target, key, props, entry) {
  if (!target.has(key)) target.set(key,{...props,key,entries:[]})
  target.get(key).entries.push(entry)
}

export function workloadData(report, namespace) {
  const inScope = obj => namespace === null || obj.namespace === namespace
  const containers = (report.workloads?.containers || []).filter(inScope)
  const entries = evidenceFor(containers,report)
  const workloads = new Map(), images = new Map(), libraries = new Map(), mesh = new Map()
  const pending = new Set()
  for (const entry of entries) {
    const {c, bom} = entry
    group(workloads, owner(c), {name:c.name, subtitle:kindName(c.kind)},entry)
    if (c.digest) {
      group(images, c.digest, {name:c.image || 'Container image', subtitle:shortHash(c.digest)},entry)
      for (const lib of bom?.libraries || []) group(libraries, libraryName(lib), {name:lib.name, subtitle:lib.version || 'Version unknown'},entry)
    } else if (c.pod) pending.add(location(c))
    if (c.mesh || c.config?.some(s => s.startsWith('mTLS '))) group(mesh,owner(c), {name:c.name,subtitle:kindName(c.kind)},entry)
  }
  const finalize = groups => Array.from(groups.values(),g => {
    const cs = g.entries.map(e => e.c)
    const ns = unique(cs.map(c => c.namespace))
    const digests = unique(cs.map(c => c.digest))
    const matched = unique(g.entries.map(e => e.bom?.digest))
    const pods = unique(cs.map(c => c.pod && c.namespace + '/' + c.pod))
    const signals = unique(cs.flatMap(c => [...(c.config || []), c.mesh, c.ssh && 'SSH']))
    const allReasons = new Set(g.entries.flatMap(reasons))
    // Unpinned templates are normal. Show a gap only if no Pod identified
    // this container or a real Pod itself lacks an image ID.
    if (cs.some(c => c.digest) && !cs.some(c => c.pod && !c.digest)) allReasons.delete('Digest unavailable')
    const steps = Object.keys(guidance).filter(k => allReasons.has(k)).map(reason => [reason,guidance[reason]])
    const configured = cs.some(c => c.state === 'configured')
    const search = [g.name,g.subtitle,...ns,...digests,...signals,...steps.map(s=>s[0]), ...cs.map(location), ...g.entries.flatMap(e=>e.services.map(s=>s.name)),
      ...cs.flatMap(c => [c.role,c.image,...(c.secrets || [])]), ...matched.flatMap(id => {
        const bom = images.get(id).entries[0].bom
        return [...(groups === libraries ? [] : (bom.libraries || []).map(libraryName)),...(bom.algorithms || []),...(bom.protocols || [])]
      })].join(' ').toLowerCase()
    return {...g,ns,pods,digests,matched,signals,steps,configured,search,
      owners:unique(cs.map(owner)),summary:summarize(signals) || plural(pods.length, 'Pod')}
  }).sort((a,b) => a.name.localeCompare(b.name) || a.key.localeCompare(b.key))
  const result = {workloads:finalize(workloads),images:finalize(images),libraries:finalize(libraries),mesh:finalize(mesh)}
  const policies = (report.workloads?.policies || []).filter(inScope)
  return {...result,policies, pending:pending.size, matched:result.images.filter(i=>i.matched.length).length,
    pods:unique(containers.map(c => c.pod && c.namespace + '/' + c.pod)).length}
}

export function workloadMatches(group, query, filter, role) {
  if (query && !group.search.includes(query.trim().toLowerCase())) return false
  return group.entries.some(({c,bom,mounts,services}) => {
    if (role && c.role !== role) return false
    switch (filter) {
      case 'config': return c.state === 'configured'
      case 'bom': return !!bom
      case 'missing': return !!c.digest && !bom
      case 'tls': return mounts.length > 0
      case 'sampled': return services.some(s=>s.samples.some(f=>f.tlsVersion))
      case 'ssh': return !!sshHint(c)
      case 'migration': return mounts.some(m => m.review?.actions?.some(a => a.code === 'migration')) ||
        reasons({c,bom,mounts}).some(r => ['Classical JWT signing','Classical identifier'].includes(r))
      default: return true
    }
  })
}
