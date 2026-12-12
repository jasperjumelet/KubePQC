import assert from 'node:assert/strict'
import test from 'node:test'
import { compareScans, earlierScans } from '../src/changes.js'

const a = 'a'.repeat(64), b = 'b'.repeat(64), c = 'c'.repeat(64)
const from = '2026-03-01T10:00:00Z', to = '2026-03-02T10:00:00Z'
function path(ns = 'shop') {
  return {
    source:'service/' + ns + '/web', target:'web.' + ns + '.svc:443',
    resource:{namespace:ns, kind:'service', name:'web'},
    certificateChain:[{fingerprint:a, spkiSha256:c}], certTrusted:true,
    negotiatedGroup:'X25519MLKEM768', tlsVersion:'TLS 1.3',
    hybridKexSupported:true, classicalKexFallback:false, tls12Fallback:false
  }
}
function samples() {
  const prior = {
    generatedAt:from, findings:[path()], scope:{kubernetes:true,namespace:'',secretNamespaces:['db','shop'],workloads:true},
    certificateReview:{version:'certificates/v1', items:[{fingerprint:a, locations:[{finding:0,position:0}], actions:[], priority:'monitor'}]},
    workloads:{version:'workloads/v1', containers:[]}
  }
  return [prior, {...structuredClone(prior), generatedAt:to}]
}

test('baseline selection only offers earlier entries with safe IDs', () => {
  const entries = [{id:2,generatedAt:to},{id:1,generatedAt:from},{id:'3',generatedAt:from},{id:4,generatedAt:from}]
  assert.deepEqual(earlierScans({entries},to,'4'), [entries[1]])
})

test('incompatible scope, schema and reversed time are blocked', () => {
  const [old, next] = samples()
  next.scope.secretNamespaces.reverse()
  assert.equal(compareScans(old,next).changes.length,0)
  assert.ok(compareScans(next,old).error)
  assert.ok(compareScans(old,{...next,schemaVersion:'future'}).error)
  for (const scope of [{namespace:'other'}, {nodeInventory:true}, {includeSecrets:true}, {secretNamespaces:['db']}]) {
    assert.ok(compareScans(old,{...next,scope:{...next.scope,...scope}}).error)
  }
})

test('a renewed leaf can keep the same key, missing SPKI is inconclusive', () => {
  const [old,next] = samples()
  const leaf = next.findings[0].certificateChain[0]
  leaf.fingerprint = b
  assert.match(compareScans(old,next).changes[0].label,/same key/)
  assert.equal(compareScans(old,next,'').changes.length,0)
  leaf.spkiSha256 = b
  assert.match(compareScans(old,next).changes[0].label,/key changed/)
  delete leaf.spkiSha256
  assert.equal(compareScans(old,next).changes[0].label,'Certificate fingerprint')
})

test('new expiry appears even without a new fingerprint, independent of path order', () => {
  const [old,next] = samples()
  const review = next.certificateReview.items[0]
  review.priority = 'fix'
  review.actions.push({code:'expired',reason:'hidden message'})
  const result = compareScans(old,next)
  assert.equal(result.changes[0].label,'Certificate expired')
  assert.doesNotMatch(JSON.stringify(result),/hidden message/)
  assert.equal(compareScans(old,next,'db').changes.length,0)
})

test('default TLS regression and fallback have separate evidence', () => {
  const [old,next] = samples()
  Object.assign(next.findings[0], {negotiatedGroup:'X25519',tls12Fallback:true,certTrusted:false})
  const result = compareScans(old,next)
  assert.equal(result.changes.length,3)
  assert.ok(result.changes.every(c => c.type === 'risk'))
  assert.ok(result.changes.some(c => c.label === 'Negotiated group'))
  next.findings[0] = {...path(),tlsVersion:undefined,certificateChain:[]}
  assert.ok(compareScans(old,next).changes.every(c => c.type === 'gap'))
})

test('coverage and absent paths never imply resolution', () => {
  const [old,next] = samples()
  next.findings = [path('other')]
  next.scan = {issues:[{reason:'private'}], canceled:2}
  const out = compareScans(old,next,'shop')
  assert.equal(out.changes.length,1)
  assert.equal(out.changes[0].type,'gap')
  assert.equal(out.notes.length,1)
  assert.doesNotMatch(JSON.stringify(out),/private|other/)
})

test('group image digests by controller and container, preserving simultaneous revisions', () => {
  const [old,next] = samples()
  const entry = {kind:'deployment',namespace:'shop',name:'web',pod:'web-123',role:'app',container:'api',digest:'sha256:'+a}
  old.workloads.containers.push(entry)
  next.workloads.containers.push({...entry,pod:'web-789'})
  assert.equal(compareScans(old,next).changes.length,0)
  next.workloads.containers.push({...entry,digest:'sha256:'+b,config:['mTLS disabled']})
  const changes = compareScans(old,next).changes
  assert.equal(changes[0].type,'risk')
  assert.equal(changes[1].label,'Image digests')
  assert.ok(changes[1].after.includes(b))
  next.workloads.containers[1].digest = ''
  assert.ok(compareScans(old,next).changes.some(e => e.type === 'gap'))
  assert.equal(compareScans(old,next,'db').changes.length,0)
})

test('trust bundle ordering has no impact on the comparison', () => {
  const [old,next] = samples()
  old.findings = [a,b].map((fingerprint,i) => ({
    source:'cluster-pki',resource:{kind:'clustertrustbundle',name:'shared'},
    target:'CA '+i,certificateChain:[{fingerprint}]
  }))
  next.findings = old.findings.map((f,i)=>({...f,target:'CA '+(1-i)})).reverse()
  assert.equal(compareScans(old,next,'').changes.length,0)
})

test('BOM updates compare matched dependencies and preserve missing data as a gap', () => {
  const [old,next] = samples()
  const entry = {kind:'deployment',namespace:'shop',name:'web',pod:'web-123',role:'app',container:'api',digest:'sha256:'+a}
  for (const r of [old,next]) {
    r.scope.bomInventory = true
    r.workloads.containers.push({...entry},{...entry,pod:'web-456'})
    r.workloads.images = [{digest:entry.digest, libraries:[{name:'OpenSSL',version:'3.4'}],algorithms:['X25519']}]
  }
  next.workloads.images[0].libraries[0].version = '3.5'
  next.workloads.images[0].algorithms.push('ML-KEM-768')
  next.workloads.images.push({digest:'sha256:'+c,libraries:[{name:'unused'}]})
  const [change] = compareScans(old,next).changes
  assert.equal(change.label,'Image BOM contents')
  assert.match(change.before,/OpenSSL 3.4/)
  assert.match(change.after,/ML-KEM-768, OpenSSL 3.5/)
  assert.doesNotMatch(change.after,/unused/)
  assert.deepEqual(compareScans(old,next,'elsewhere').changes,[])
  next.workloads.images.shift()
  const missing = compareScans(old,next).changes
  assert.equal(missing.length,1)
  assert.equal(missing[0].label,'Image BOM coverage')
  assert.equal(missing[0].type,'gap')
  assert.equal(missing[0].after,'0 of 1 image IDs matched')
})

test('node changes split SSH exchange from host authentication and stay cluster-scoped', () => {
  const [old,next] = samples()
  for (const r of [old,next]) {
    Object.assign(r.scope,{nodeEvidence:true,nodeInventory:true,sshInventory:true})
    r.nodes = {version:'nodes/v1',items:[{name:'worker-1', packages:[{name:'OpenSSH server',version:'9.9p2'}],
      ssh:{kex:['mlkem768x25519-sha256','curve25519-sha256'],hostKeyAlgorithms:['ssh-ed25519']}}]}
  }
  const n = next.nodes.items[0]
  n.ssh.kex.reverse()
  assert.deepEqual(compareScans(old,next).changes,[])
  n.ssh.kex.pop()
  n.ssh.hostKeyAlgorithms = ['rsa-sha2-512']
  n.packages[0].version = '10.0p1'
  const out = compareScans(old,next)
  assert.equal(out.changes.length,3)
  assert.equal(out.changes[0].type,'risk')
  assert.equal(out.changes[0].label,'SSH key exchange')
  assert.deepEqual(compareScans(old,next,'shop').changes,[])
  n.ssh.unknownAlgorithms = true
  assert.ok(compareScans(old,next,'').changes.filter(c=>c.label.startsWith('SSH')).every(c=>c.type==='gap'))
  delete n.ssh
  assert.equal(compareScans(old,next).changes.filter(c=>c.type==='gap').length,2)
  next.scope.sshInventory = old.scope.sshInventory = false
  assert.deepEqual(compareScans(old,next).changes.map(c=>c.label),['Node packages'])
})
