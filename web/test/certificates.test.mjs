import test from 'node:test'
import assert from 'node:assert/strict'
import { certificateScope, matchesCertificate, remaining, certificateCSV } from '../src/certificates.js'
import { normalize, namespaceCounts, inView } from '../src/inventory.js'

const generatedAt = '2030-01-01T00:00:00Z'
const cert = {
  fingerprint:'a40d', spkiSha256:'7a41', classification:'classical', certificateType:'server',
  publicKey:{name:'RSA', family:'rsa'}, publicKeyBits:2048, signature:{name:'SHA256-RSA'}, issuer:'\t=2+2,"quoted"\nline'
}
const rows = [
  normalize({source:'cluster-pki', resource:{kind:'apiservice', name:'cluster-public'}, certificateChain:[{...cert, fingerprint:'abc'}]}),
  normalize({source:'tls-secret', target:'secret/shop/web', resource:{kind:'secret', namespace:'shop', name:'web'},
    certificateUses:[{kind:'ingress', namespace:'shop', name:'shop-tls', host:'www.shop.test', served:'match'}], certificateChain:[cert]}),
  normalize({source:'tls-secret', target:'secret/billing/invoice', resource:{kind:'secret', namespace:'billing', name:'invoice'},
    certificateChain:[cert]})
]
const report = {generatedAt, scan:{certificateGaps:[{namespace:'outside', name:'unknown'}]}, certificateReview:{
  version:'certificates/v1', incomplete:[2], items:[
    {fingerprint:'a40d', priority:'renew', sameKeyCount:2,
      actions:[{code:'renew-30', reason:'Expires soon', step:'Check renewal'}, {code:'migration', reason:'Classical', step:'Plan a pilot'}],
      locations:[{finding:1, position:0}, {finding:2, position:0}]},
    {fingerprint:'abc', priority:'review', actions:[], locations:[{finding:0, position:0}]}
  ]
}}

test('resolves indexes before filtering and handles cluster scope and absent reports', () => {
  assert.equal(certificateScope({}, rows, null), null)
  assert.equal(certificateScope({certificateReview:{version:'future'}}, rows, null), null)
  const all = certificateScope(report, rows, null)
  assert.equal(all.items.length, 2)
  assert.equal(all.observations, 3)
  assert.equal(all.incomplete[0].name, 'invoice')
  assert.equal(certificateScope(report, rows, '').items[0].fingerprint, 'abc')
  assert.ok(inView(rows[0], 'certs'))
  assert.equal(certificateScope(report, rows, 'outside').gaps.length, 1)
  assert.equal(new Map(namespaceCounts(rows, all.gaps)).get('outside'), 0)
  const shop = certificateScope(report, rows, 'shop')
  assert.equal(shop.total, 2)
  assert.equal(shop.counts.get('shop'), 1)
  assert.equal(shop.counts.get(''), 1)
  assert.equal(shop.items[0].totalLocations, 2)
  assert.equal(shop.items[0].locations.length, 1)
  assert.equal(shop.incomplete.length, 0)
  assert.equal(shop.gaps.length, 0)
})

test('multiple observations in one namespace count as a single certificate', () => {
  const duplicate = [...rows.slice(0,2), rows[1]]
  const scoped = certificateScope(report, duplicate, 'shop')
  assert.equal(scoped.counts.get('shop'), 1)
  assert.equal(scoped.observations, 2)
  assert.equal(scoped.items.length, 1)
})

test('filters find a migration under a higher priority and never search hidden locations', () => {
  const item = certificateScope(report, rows, 'shop').items[0]
  assert.ok(matchesCertificate(item, {priority:'renew', focus:'migration', query:'WWW.SHOP', role:'server', profile:'classical'}))
  assert.ok(matchesCertificate(item, {focus:'renewal', query:'7a41'}))
  assert.ok(matchesCertificate(item, {query:'RSA 2048'}))
  for (const filters of [{focus:'copies'}, {query:'invoice'}, {role:'ca'}, {priority:'fix'}, {profile:'pqc'}]) {
    assert.equal(matchesCertificate(item, filters), false)
  }
})

test('CSV exports only selected locations and quotes formula prefixes, commas and newlines', () => {
  const text = certificateCSV(certificateScope(report, rows, 'shop').items, generatedAt)
  assert.equal(text.trim().split('\r\n').length, 2)
  assert.doesNotMatch(text, /billing|invoice|cluster-public/)
  assert.match(text, /"secret\/shop\/web"/)
  assert.match(text, /Matches Secret/)
  assert.match(text, /Check renewal \| Plan a pilot/)
  assert.ok(text.includes(`"' =2+2,""quoted"" line"`))
})

test('expiry is evaluated at the snapshot time, including historical reports', () => {
  assert.equal(remaining(generatedAt, generatedAt), 'Expired')
  assert.equal(remaining('2030-01-01T19:00:00Z', generatedAt), 'Under 24 hours')
  assert.equal(remaining('2030-01-02T00:00:00Z', generatedAt), '1 day left')
  assert.equal(remaining(undefined, generatedAt), 'Unknown')
})
