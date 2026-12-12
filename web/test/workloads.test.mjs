import test from 'node:test'
import assert from 'node:assert/strict'
import { workloadCounts, workloadData, workloadMatches, workloadSummary } from '../src/workloads.js'

const pod={namespace:'orders', kind:'deployment', name:'api', pod:'api-1', role:'app', container:'http', image:'api', digest:'sha256:abc',state:'inventory-only'}
const template={...pod,digest:undefined,pod:undefined}
const inventory={digest:pod.digest, libraries:[{name:'OpenSSL',version:'3.0.1'},{name:'libcrypto',version:'3.0.3'}],algorithms:['X25519MLKEM768']}
const report={workloads:{containers:[template,pod,{...pod,pod:'api-2'},{...pod,namespace:'finance'}],images:[inventory],policies:[{namespace:'mesh'}]}}
const filter = (row,type) => workloadMatches(row,'',type,'')

test('controller, replica, template, namespace and image counts are distinct',()=>{
  assert.deepEqual(workloadSummary(report.workloads,null),{workloads:2,pods:3,images:1,matched:1})
  assert.deepEqual(workloadSummary(report.workloads,'orders'),{workloads:1,pods:2,images:1,matched:1})
  assert.deepEqual(workloadSummary(report.workloads,'mesh'),{workloads:0,pods:0,images:0,matched:0})
  const counts=workloadCounts(report.workloads)
  assert.equal(counts.total,2)
  assert.equal(counts.counts.get('mesh'),0)
  const data=workloadData(report,null)
  assert.equal(data.pods,3)
  assert.equal(data.matched,1)
  assert.equal(data.images[0].owners.length,2)
  assert.equal(data.workloads.length,2)
  const scoped=workloadData(report,'orders')
  assert.equal(scoped.workloads.length,1)
  assert.equal(scoped.workloads[0].entries.length,3)
  assert.equal(scoped.workloads[0].pods.length,2)
  assert.equal(scoped.policies.length,0)
  assert.equal(scoped.workloads[0].steps.some(([k])=>k==='Digest unavailable'),false)
  assert.equal(scoped.libraries.length,2)
  assert.equal(scoped.libraries.filter(g=>workloadMatches(g,'3.0.3','','')).length,1)
  assert.equal(workloadMatches(scoped.images[0],'finance','',''),false)
  assert.equal(filter(scoped.images[0],'migration'),false)
})

test('same name and different or unknown digest never inherit libraries',()=>{
  const data=workloadData({workloads:{...report.workloads,containers:[{...pod,digest:''},{...pod,pod:'api-2',digest:'sha256:other'}]}},null)
  assert.equal(data.libraries.length,0)
  assert.equal(data.images.length,1)
  assert.equal(data.pending,1)
  assert.equal(filter(data.images[0],'missing'),true)
  assert.equal(filter(data.images[0],'bom'),false)
})

test('separate classical identifiers from hybrid or symmetric algorithms',()=>{
  for (const [algorithm,expected] of [['X25519MLKEM768',false],['ML-DSA-65',false],['AES-256',false],['X25519',true],['EdDSA',true],['RS512',true],['RSA-3072',true],['ES384',true]]) {
    const data=workloadData({workloads:{containers:[pod],images:[{...inventory,algorithms:[algorithm]}]}},null)
    assert.equal(filter(data.workloads[0],'migration'),expected,algorithm)
  }
})

test('link certificate actions only by namespace and Secret, retain role and SSH filters',()=>{
  const c={...pod,role:'init',config:['SSH KEX curve25519-sha256'],secrets:['identity'],state:'configured'}
  const source={workloads:{containers:[c]}, findings:['finance','orders'].map(namespace=>({
    source:'tls-secret', resource:{namespace,name:'identity'},certificateChain:[{fingerprint:namespace}]
  })),certificateReview:{items:[{fingerprint:'finance',actions:[{code:'migration'}]},{fingerprint:'orders',actions:[{code:'renew-30'}]}]}}
  const g=workloadData(source,'orders').workloads[0]
  assert.equal(filter(g,'migration'),false)
  assert.equal(filter(g,'ssh'),true)
  assert.equal(workloadMatches(g,'identity','tls','init'),true)
  assert.equal(workloadMatches(g,'identity','tls','app'),false)
  assert.equal(g.entries[0].mounts[0].leaf.fingerprint,'orders')
  source.certificateReview.items[1].actions.push({code:'migration'})
  assert.equal(filter(workloadData(source,'orders').workloads[0],'migration'),true)
})

test('service selector and observations cannot cross namespace boundaries',()=>{
  const data=workloadData({...report, workloads:{...report.workloads,podServices:[{namespace:'orders',pod:'api-1',services:['internal']}]},
    findings:['orders','finance'].map(namespace=>({source:'service/'+namespace+'/internal',resource:{kind:'service',name:'internal',namespace},tlsVersion:'TLS 1.3'}))},'orders')
  const g=data.workloads[0]
  assert.equal(filter(g,'sampled'),true)
  assert.equal(g.entries[0].services.length,0)
  assert.equal(g.entries[1].services[0].samples.length,1)
  assert.equal(g.entries[1].services[0].samples[0].resource.namespace,'orders')
  assert.equal(g.entries[2].services.length,0)
})
