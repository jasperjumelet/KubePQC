import { kindName } from './inventory.js'

export const kexLabels = {
  mlkem: 'ML-KEM listed', sntrup: 'sntrup listed', classical: 'Classical listed',
  partial: 'Partial settings', port: 'Port hint', unknown: 'Unknown', off: 'Off'
}

const classicalKex = new Set([
  'curve25519-sha256', 'curve25519-sha256@libssh.org',
  'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
  'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group14-sha1',
  'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512'
])

export function kexEvidence(algorithms, partial) {
  if (algorithms.includes('mlkem768x25519-sha256')) return 'mlkem'
  if (algorithms.some(a => a === 'sntrup761x25519-sha512' || a === 'sntrup761x25519-sha512@openssh.com')) return 'sntrup'
  if (partial || algorithms.some(a => !classicalKex.has(a))) return 'partial'
  return algorithms.length ? 'classical' : 'unknown'
}

// Keep node settings separate from namespaced Pod declarations. No join
// by image, Pod or node name can establish a negotiated SSH session.
export function nodeRows(report, namespace) {
  const { scope = {} } = report
  const rows = []
  if (scope.nodeInventory && !namespace) {
    for (const n of report.nodes?.items || []) {
      const ssh = scope.sshInventory && scope.nodeEvidence ? n.ssh : null
      const kex = ssh?.kex || []
      const hostKeys = ssh?.hostKeyAlgorithms || []
      const packages = scope.nodeEvidence ? (n.packages || []).map(p => [p.name, p.version].filter(Boolean).join(' ')) : []
      const status = scope.sshInventory ? kexEvidence(kex, ssh?.unknownAlgorithms) : 'off'
      rows.push({
        id: 'node/' + n.name, name: n.name, kind: 'node', node: n, packages, kex, hostKeys,
        status, partial: !!ssh?.unknownAlgorithms, context: 'Node · Cluster',
        search: [n.name, n.os, n.kernel, n.runtime, ...packages, ...kex, ...hostKeys].join(' ').toLowerCase()
      })
    }
  }
  if (scope.sshInventory && scope.workloads && namespace !== '') {
    for (const c of report.workloads?.containers || []) {
      if (!c.ssh || (namespace !== null && c.namespace !== namespace)) continue
      const kex = (c.config || []).filter(s => s.startsWith('SSH KEX ')).map(s => s.slice(8))
      const context = kindName(c.kind) + ' · ' + c.namespace
      rows.push({
        id: [c.namespace, c.kind, c.name, c.pod, c.container].join('/'), name: c.name, context,
        kind: 'workload', container: c, kex, status: kex.length ? kexEvidence(kex) : 'port',
        search: [c.name, context, c.pod, c.container, c.image, ...kex].join(' ').toLowerCase()
      })
    }
  }
  return rows
}
