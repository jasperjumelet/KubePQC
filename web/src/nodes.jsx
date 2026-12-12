import { useMemo, useState } from 'react'
import { Boxes, ChevronRight, Search, Server } from 'lucide-react'
import { Filter, Pagination, pageSize } from './controls.jsx'
import { plural } from './inventory.js'
import { Details, Panel } from './panels.jsx'
import { kexLabels, nodeRows } from './nodes.js'
import './nodes.css'

const guidance = {
  mlkem: 'ML-KEM with X25519 appears in the settings. Verify which group a representative client actually selects and check whether classical fallback is required.',
  sntrup: 'A hybrid sntrup group appears in the settings. Check client compatibility and assess ML-KEM separately if your policy calls for it.',
  classical: 'Check the full effective settings and client support for hybrid key exchange. Test compatibility before changing the allowed groups.',
  partial: 'Some settings could not be classified. Review the effective algorithm lists before making a migration decision.',
  port: 'Confirm the declared port actually serves SSH with the workload owner. Request reviewed algorithm settings if relevant.',
  unknown: 'No recognized key exchange settings are available. Supply reviewed node metadata if you operate this host.',
  off: 'SSH inventory was disabled for this scan.'
}

function NodeDetails({row, close}) {
  const { node, container, kex, hostKeys, packages, status, partial } = row
  return <Panel heading={row.name} close={close}>
    <p>{row.context}</p>
    <Details items={node ? {
      Source: 'Kubernetes Node status', OS: node.os, Kernel: node.kernel, Runtime: node.runtime
    } : {
      Source: container.pod ? 'Pod specification' : 'Controller template', Pod: container.pod,
      Container: container.container, Role: container.role, Image: container.image, Status: container.status
    }}/>
    <h3>SSH key exchange</h3>
    <p>{kexLabels[status]}{!node ? ' · Container declaration' : node.ssh && status !== 'off' ? ' · Operator-supplied settings' : ''}</p>
    {kex.map(alg => <code className="node-alg" key={alg}>{alg}</code>)}
    {partial && <p className="issue">Unrecognized algorithms were omitted. The lists may be incomplete.</p>}
    <p>{guidance[status]}</p>
    {node && <>
      <h3>Host key algorithms</h3>
      {hostKeys.length ? <>
        {hostKeys.map(alg => <code className="node-alg" key={alg}>{alg}</code>)}
        <p>Review host identity and signing key rotation separately. An allowed algorithm cannot establish which host key is installed.</p>
      </> : <p>No host key algorithms reported.</p>}
      <h3>Reported packages</h3>
      {packages.length ? <><p>Confirm which applications load these packages before scheduling upgrades.</p>
        <ul>{packages.map(p => <li key={p}>{p}</li>)}</ul></> : <p>No recognized package metadata supplied.</p>}
    </>}
    <small>No SSH connection or authentication attempt was made.</small>
  </Panel>
}

function NodeRow({row, open}) {
  const {node, container, packages, hostKeys, status} = row
  const Icon = node ? Server : Boxes
  const detail = node ? node.os || 'OS unknown' : container.container
  const tone = ['mlkem','sntrup'].includes(status) ? 'discovered' : ''
  return <tr onClick={open}>
    <td><div className="resource"><Icon/><div>
      <button className="truncate" title={row.name} onClick={e => {e.stopPropagation(); open()}}>{row.name}</button>
      <small className="truncate">{row.context}</small>
    </div></div></td>
    <td className="namespace truncate" title={detail}>{detail}
      <small className="truncate">{node ? node.kernel : container.pod || 'Template'}</small></td>
    <td><span className="truncate" title={node ? node.runtime : container.image}>{node ? node.runtime || 'Unknown' : container.image || 'Unknown'}</span>
      <small>{node ? packages.length ? plural(packages.length,'package') : 'No package data' : container.role}</small></td>
    <td><span className={'badge ' + tone}>{kexLabels[status]}</span></td>
    <td>{hostKeys?.length ? plural(hostKeys.length, 'algorithm') : <span className="muted">—</span>}</td>
    <td><ChevronRight/></td>
  </tr>
}

export function Nodes({report, namespace}) {
  const {scope = {}} = report
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(0)
  const [selected, setSelected] = useState('')
  const all = useMemo(() => nodeRows(report, namespace), [report,namespace])
  const text = query.trim().toLowerCase()
  const rows = all.filter(r => (!kind || r.kind === kind) && (!status || r.status === status) && r.search.includes(text))
  const active = Math.max(0, Math.min(page, Math.ceil(rows.length/pageSize) - 1))
  const offset = active * pageSize
  const chosen = selected && rows.find(row => row.id === selected)
  const clear = () => {setQuery(''); setStatus(''); setKind(''); setPage(0)}
  const enabled = scope.nodeInventory || scope.sshInventory
  return <>
    <section className="panel findings node-list">
      <div className="section-title"><h2>Node inventory and SSH settings</h2>
        <span aria-live="polite">{plural(rows.length, 'record')}</span>
        {(text || kind || status) && <button className="clear" onClick={clear}>Clear filters</button>}
      </div>
      <p className="node-note">Node software comes from Kubernetes status. SSH settings and port hints are passive evidence. No connection was tested.</p>
      {enabled && <div className="filters">
        <label className="search"><Search/><input type="search" aria-label="Search nodes and SSH" placeholder="Node, package, workload or algorithm" value={query} onChange={e => {setQuery(e.target.value); setPage(0)}}/></label>
        <Filter label="All sources" options={[['node','Nodes'],['workload','Workloads']]} value={kind} change={v => {setKind(v); setPage(0)}}/>
        <Filter label="All SSH settings" options={Object.entries(kexLabels)} value={status} change={v => {setStatus(v); setPage(0)}}/>
      </div>}
      {rows.length ? <div className="table-scroll"><table>
        <thead><tr><th>Node / workload</th><th>OS / container</th><th>Runtime / image</th><th>SSH exchange</th><th>Host keys</th><th aria-label="Details"/></tr></thead>
        <tbody>{rows.slice(offset,offset+pageSize).map(row => <NodeRow row={row} open={() => setSelected(row.id)} key={row.id}/>)}</tbody>
      </table></div> : <div className="empty">
        <Server/><h2>{enabled ? 'No matching nodes or SSH declarations' : 'Node and SSH inventory unavailable'}</h2>
        {enabled ? 'Check the filters and scan scope.' : 'Enable node inventory or SSH inventory in the scanner settings.'}
      </div>}
      <Pagination total={rows.length} active={active} setPage={setPage}/>
    </section>
    <div className="node-scope">
      {!!namespace && <span>Cluster nodes are hidden while a namespace is selected.</span>}
      {!scope.nodeInventory && <span>Node inventory off</span>}
      {scope.nodeInventory && !scope.nodeEvidence && !namespace && <span>No node metadata directory configured</span>}
      {!scope.sshInventory && <span>SSH inventory off</span>}
      {scope.sshInventory && !scope.workloads && <span>Workload declarations off</span>}
    </div>
    {chosen && <NodeDetails row={chosen} close={() => setSelected('')}/>}
  </>
}
