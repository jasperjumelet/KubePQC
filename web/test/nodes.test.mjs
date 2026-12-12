import test from 'node:test'
import assert from 'node:assert/strict'
import { kexEvidence, nodeRows } from '../src/nodes.js'

const hybrid = 'mlkem768x25519-sha256'
const classical = 'curve25519-sha256'
const node = {
  name:'test-node', os:'Linux', packages:[{name:'OpenSSH',version:'9.9'}],
  ssh:{kex:[hybrid, classical], hostKeyAlgorithms:['ssh-ed25519']}
}
const workload = { namespace:'shop', kind:'deployment', name:'api', pod:'app-1', container:'front', ssh:true }
const report = {
  scope:{nodeInventory:true, nodeEvidence:true, sshInventory:true, workloads:true},
  nodes:{items:[node]}, workloads:{containers:[
    workload, {...workload, pod:'app-2', ssh:false},
    {...workload, namespace:'payments', config:['SSH KEX ' + classical, 'JWT RS256']}
  ]}
}

test('node and SSH inventory distinguishes cluster and namespace visibility', () => {
  const all = nodeRows(report, null)
  assert.deepEqual(all.map(r => r.status), ['mlkem', 'port', 'classical'])
  assert.deepEqual(all[0].hostKeys, ['ssh-ed25519'])
  assert.ok(all[0].search.includes('openssh 9.9'))
  assert.deepEqual(all[2].kex,[classical])
  assert.deepEqual(nodeRows(report, '').map(r => r.kind), ['node'])
  assert.deepEqual(nodeRows(report, 'shop').map(r => r.status), ['port'])
  assert.equal(nodeRows(report, 'other').length, 0)
})

test('old reports and disabled sources cannot imply SSH metadata', () => {
  assert.deepEqual(nodeRows({}, null), [])
  const rows = nodeRows({...report, scope:{nodeInventory:true}}, null)
  assert.equal(rows.length, 1)
  assert.equal(rows[0].status, 'off')
  assert.deepEqual(rows[0].packages, [])
  assert.deepEqual(rows[0].kex, [])
  assert.equal(nodeRows({...report, scope:{nodeInventory:true,sshInventory:true}}, null)[0].status, 'unknown')
})

test('key exchange labels concern recognized configuration only', () => {
  assert.equal(kexEvidence([]), 'unknown')
  assert.equal(kexEvidence([classical],true), 'partial')
  assert.equal(kexEvidence(['test-only']), 'partial')
  assert.equal(kexEvidence([classical]), 'classical')
  assert.equal(kexEvidence(['sntrup761x25519-sha512@openssh.com']), 'sntrup')
  assert.equal(kexEvidence([hybrid, classical]), 'mlkem')
})
