import test from 'node:test'
import assert from 'node:assert/strict'
import { coverageSummary, evidenceSummary, inView, matches, namespaceCounts, normalize, primaryCheck, secretCoverage } from '../src/inventory.js'
import { report } from './sample.mjs'

const rows = report.findings.map(normalize)
const filter = (row, fields) => matches(row, { view:'all', query:'', ...fields })

test('same resource name in two namespaces stays distinct', () => {
  const app = namespace => normalize({ resource: {kind:'service', namespace, name:'web'}, source: 'service/' + namespace + '/web' })
  const inventory = [app('payments'), app('security')]
  assert.deepEqual(namespaceCounts(inventory), [['payments', 1], ['security', 1]])
  assert.equal(inventory.filter(row => filter(row,{ query:'SECURITY' })).length, 1)
})

test('chart counts findings once per family, keeping the strongest observation unless invalid', () => {
  const mixed = normalize({ pqc:{ status:'invalid', checks:[
    { family:'ml-kem', status:'validated' },
    { family:'ml-kem', status:'discovered' },
    { family:'ml-dsa', status:'discovered' },
    { family:'slh-dsa', status:'validated' },
    { family:'slh-dsa', status:'invalid' }
  ]}})
  assert.equal(primaryCheck(mixed).status, 'invalid')
  assert.deepEqual(evidenceSummary([mixed]).map(x => [x.total, x.validated, x.discovered, x.invalid]),
    [[1,1,0,0], [1,0,1,0], [1,0,0,1]])
  assert.equal(filter(mixed,{status:'invalid'}), true)
  assert.equal(filter(mixed,{family:'ml-dsa',status:'validated'}), false)
  assert.equal(filter(mixed,{family:'ml-dsa',status:'discovered'}), true)
  assert.equal(filter(mixed,{family:'ml-kem',status:'discovered'}), false)
  assert.equal(filter(mixed,{family:'ml-kem',status:'validated'}), true)
  assert.equal(filter(mixed,{family:'slh-dsa',status:'invalid'}), true)
})

test('actions are independent from PQC evidence and combinable with filters', () => {
  assert.ok(rows.some(row => filter(row,{kind:'secret',family:'slh-dsa',status:'validated',view:'actions'})))
  assert.ok(rows.some(row => filter(row,{kind:'ingress',family:'ml-kem',status:'discovered',posture:'Hybrid-Ready',query:'checkout'})))
  assert.ok(!rows.some(row => filter(row,{kind:'service',family:'ml-dsa',view:'certs'})))
})

test('inventory stays outside TLS views and exposes separate mesh and port records', () => {
  for (const source of ['gateway','service-inventory','ingress-inventory','service-mesh','endpointslice/ns/example','pod/ns/app']) {
    const row = normalize({ source })
    assert.equal(inView(row,'tls'), false)
    assert.equal(inView(row,'discovery'), true)
  }
  assert.equal(filter(normalize({source:'endpointslice/ns/ports',openPorts:[8443]}),{query:'8443'}), true)
  assert.equal(inView(normalize({source:'cert-manager'}),'certs'), true)
  assert.equal(inView(normalize({source:'ingress/default/gateway'}),'edge'), true)
  assert.equal(inView(normalize({source:'service/default/web'}),'tls'), true)
})

test('old reports preserve observed identifiers and never infer validation', () => {
  const old = normalize({evidence:[{asset:{name:'example',namespace:'ops',kind:'service'}}],
    classification:'Hybrid-Required', hybridKexSupported:true, certTrusted:true})
  assert.equal(old.namespace,'ops')
  assert.equal(old.status,'unknown')
  assert.equal(filter(old,{status:'validated'}),false)
  assert.equal(evidenceSummary([old]).reduce((sum,r) => sum + r.total, 0),0)
})

test('scope distinguishes disabled, selected and excluded Secret namespaces', () => {
  const scope = {kubernetes:true, includeSecrets:true, secretNamespaces:['edge']}
  assert.equal(secretCoverage(scope, null), 'TLS Secrets in 1 namespace')
  assert.equal(secretCoverage(scope, 'edge'), 'TLS Secret inventory on')
  assert.equal(secretCoverage(scope, 'batch'), 'TLS Secrets outside scope')
  assert.equal(secretCoverage({...scope, includeSecrets:false}, null), 'TLS Secret inventory off')
  assert.equal(secretCoverage({}, null), '')
  assert.equal(secretCoverage({kubernetes:false}, null), '')
})

test('workload filtering includes container evidence, node and non-PQC algorithms', () => {
  const row=normalize({source:'inventory/workloads',resource:{kind:'pod',name:'store',namespace:'ops'},
    inventory:{domain:'workloads',component:'sync',properties:{Node:'edge', 'Library markers':'OpenSSL'},algorithms:['AES-256']},
    evidence:[{state:'configured'}]})
  assert.ok(inView(row,'workloads'))
  assert.ok(filter(row,{node:'edge',query:'openssl',state:'configured',family:'alg:AES-256'}))
  assert.ok(!filter(row,{node:'another'}))
  assert.ok(!filter(row,{state:'negotiated'}))
  assert.ok(!filter(row,{family:'ml-kem'}))
  assert.ok(!inView(row,'tls'))
})
test('observed flows and policy metadata stay apart', () => {
  const observed=normalize({source:'inventory/network',resource:{kind:'flow',name:'store'},inventory:{domain:'network'}})
  const policy=normalize({source:'inventory/network',resource:{kind:'peerauthentication',name:'strict'},inventory:{domain:'network'}})
  assert.ok(inView(observed,'flows') && inView(observed,'network') && inView(policy,'network'))
  assert.ok(!inView(policy,'flows') && !inView(observed,'tls'))
})

test('control plane filters include measured API and node certificates without inferring TLS probes', () => {
  const api=normalize({source:'service/default/kubernetes',certificatePublicKeyAlgorithm:'RSA',tlsSamples:[{group:'X25519'}]})
  assert.ok(inView(api,'control-plane') && inView(api,'certs') && inView(api,'network'))
  assert.ok(filter(api,{query:'X25519',family:'alg:RSA'}))
  const node=normalize({resource:{kind:'node'},inventory:{domain:'nodes',component:'etcd peer certificate',certificates:[{publicKey:'ECDSA',classification:'classical'}]}})
  assert.ok(inView(node,'control-plane') && inView(node,'certs') && !inView(node,'tls'))
  assert.ok(filter(node,{query:'classical',family:'alg:ECDSA'}))
})
test('image associations differ from runtime operations', () => {
  const image=normalize({resource:{kind:'pod'},inventory:{domain:'workloads',properties:{'Container type':'init'}}})
  const sample=normalize({resource:{kind:'runtime'},inventory:{domain:'workloads',state:'inventory-only'}})
  assert.ok(inView(image,'images') && !inView(sample,'images'))
  assert.ok(filter(sample,{state:'Runtime sample'}) && !filter(sample,{state:'negotiated'}))
})

test('coverage excludes templates, control-plane duplicates and unmatched images', () => {
  const covered = { 'Container type':'regular','File association':'matches' }
  const container=(kind,domain,properties)=>normalize({resource:{kind},inventory:{domain,properties}})
  const c=coverageSummary([
    container('pod','workloads',covered),container('pod','workloads',{'Container type':'init'}),
    container('deployment','workloads',covered),container('pod','control-plane',covered),
    container('runtime','workloads',{}),container('flow','network',{}),
    normalize({resource:{kind:'node'},inventory:{domain:'nodes'}}),
    normalize({resource:{kind:'node'},inventory:{domain:'nodes',component:'Host file coverage',properties:{rejected:'X'}}})
  ])
  assert.deepEqual(c,{nodes:1,snapshots:1,partial:1,containers:2,images:1,events:1,flows:1,certificates:0})
})
