import { useState } from 'react'
import { ArrowRight, Boxes, ChevronRight, Container, Library, Network, Search } from 'lucide-react'
import { Filter, Pagination, pageSize } from './controls.jsx'
import { Details, Panel } from './panels.jsx'
import { count, plural, title } from './inventory.js'
import { digestLabels, libraryName, location, shortHash, workloadMatches } from './workloads.js'
import './workloads.css'

const tabs = {workloads:'Workloads',images:'Images',libraries:'Libraries',mesh:'Service mesh'}
const icons = {workloads:Boxes,images:Container,libraries:Library,mesh:Network}
const filters = [['migration','Migration review'],['config','Configuration found'],['bom','Matching BOM'],['missing','No matching BOM'],['tls','TLS mount'],['sampled','Service TLS sample'],['ssh','SSH hint']]
const roles = [['app','App'],['sidecar','Sidecar'],['init','Init'],['ephemeral','Ephemeral']]

export function WorkloadSummary({data,open}) {
  return <section className="panel cert-summary">
    <Boxes/><h2>Workloads</h2><div>
      <span><b>{count(data.workloads)}</b> workloads</span>
      <span><b>{count(data.pods)}</b> Pods</span>
      <span><b>{count(data.matched)} / {count(data.images)}</b> image IDs with a BOM</span>
    </div>
    <button className="text-link" onClick={open}>Inspect workloads <ArrowRight/></button>
  </section>
}

function InventoryDetails({group,close}) {
  const [limit, setLimit] = useState(12)
  const [imageLimit,setImageLimit] = useState(8)
  const images = new Map(group.entries.filter(e=>e.c.digest).map(e=>[e.c.digest,e]))
  const services = new Map(group.entries.flatMap(e=>e.services.map(s=>[e.c.namespace+'/'+s.name,s])))
  return <Panel heading={group.name} close={close}>
    <p>{group.subtitle} · {plural(group.owners.length,'workload')} · {plural(group.ns.length,'namespace')}</p>
    <h3>Next steps</h3>
    {group.steps.map(([reason,step])=><div key={reason} className="check"><strong>{reason}</strong><p>{step}</p></div>)}
    {!group.steps.length && <p>Check runtime evidence and the inventory scope before drawing conclusions.</p>}
    {images.size > 0 && <>
      <h3>Image evidence · {images.size}</h3>
      <small>Matched by exact SHA-256. A library or algorithm in a BOM is evidence of presence only.</small>
      {[...images.values()].slice(0,imageLimit).map(({c,bom})=><section key={c.digest}>
        <h4>{c.image || 'Image'} · {digestLabels[c.digestSource]}</h4>
        <code>{c.digest}</code>
        <Details items={{
          'CycloneDX':bom ? 'Matched' : 'No matching BOM',
          'Libraries':bom?.libraries?.map(libraryName).join(', '),
          'Algorithm identifiers':bom?.algorithms?.join(', '),
          'Protocols':bom?.protocols?.join(', '),
          'Certificate hashes':bom?.certificateDigests?.join(', ')
        }}/>
      </section>)}
      {images.size>imageLimit && <button className="text-link" onClick={()=>setImageLimit(imageLimit+12)}>Show more images</button>}
    </>}
    {services.size>0 && <>
      <h3>Matching Services · {services.size}</h3>
      <small>A Service selector matches the Pod. A TLS sample covers the Service address and cannot identify the serving replica or container.</small>
      {[...services].map(([key,s])=><section key={key}>
        <h4>{key}</h4>
        {!s.samples.length && <small>No Service TLS sample</small>}
        {s.samples.map(f=><Details key={f.target} items={{Target:f.target, Protocol:f.tlsVersion || 'No handshake', 'Negotiated group':f.negotiatedGroup,
          'Leaf SHA-256':f.certificateChain?.[0]?.fingerprint, 'Follow-up':f.pqc?.actions?.join(' · ')}}/>)}
      </section>)}
    </>}
    <h3>Container records · {group.entries.length}</h3>
    <small>Templates describe desired state. Pod status indicates the reported container state at scan time.</small>
    {group.entries.slice(0,limit).map(({c,mounts},i)=><section key={i}>
      <h4>{location(c)}</h4>
      <Details items={{
        'Source':c.pod ? 'Pod' : 'Template', 'Status':title(c.status), 'Role':title(c.role),
        'Image': [c.image,shortHash(c.digest)].filter(Boolean).join(' · ') || 'Unknown',
        'Settings':c.config?.join(', '), 'Proxy hint':c.mesh, 'SSH':c.ssh ? 'Declaration only' : undefined,
        'TLS mounts':mounts.map(m=>m.name).join(', ')
      }}/>
      {mounts.map(({name,leaf,review})=><div className="check" key={name}>
        <strong>{name}</strong>
        <p>{leaf ? [leaf.classification,leaf.publicKey?.name,leaf.signature?.name].join(' · ') : 'Leaf outside scope or unavailable'}</p>
        <code>{leaf?.fingerprint}</code>
        {review?.actions?.map(a=><p key={a.code}>{a.reason} · {a.step}</p>)}
      </div>)}
    </section>)}
    {group.entries.length>limit && <button className="text-link" onClick={()=>setLimit(limit+20)}>Show more containers</button>}
  </Panel>
}

function MeshPolicies({data,report}) {
  const [limit,setLimit] = useState(12)
  const missing = (report.scan?.unavailable || []).filter(key=>/istio|linkerd/.test(key))
  return <section className="panel mesh-policies">
    <h2>Peer authentication · {data.policies.length}</h2>
    <p>{!report.scope?.meshPolicies ? 'Policy collection is off. Enable scanner.meshPolicies to include Istio and Linkerd declarations.'
      : 'Policy declarations and proxy hints cannot establish negotiated mTLS or identify an effective policy for a particular route.'}</p>
    {missing.length>0 && <p>API unavailable · {missing.join(', ')}</p>}
    {data.policies.slice(0,limit).map(p=><div key={[p.namespace,p.kind,p.name].join('/')}>
      <b>{p.namespace}/{p.name}</b><span>{p.kind}</span><span>{p.mode} · {p.selector}</span>
    </div>)}
    {data.policies.length>limit && <button className="text-link" onClick={()=>setLimit(limit+20)}>Show more policies</button>}
  </section>
}

function Row({group:g, tab, open}) {
  const Icon=icons[tab]
  const imageView=tab==='images'
  const libView=tab==='libraries'
  const name=[g.name,g.subtitle].join(' · ')
  const signal=libView ? plural(g.digests.length,'image') : imageView ? plural(g.owners.length,'workload') : g.summary
  const label=g.matched.length ? g.matched.length+' / '+g.digests.length+' matched' : g.digests.length ? 'No match' : 'No digest'
  const detail = imageView ? g.entries[0].bom?.libraries?.map(libraryName).join(', ') : g.steps[0]?.[0]
  return <tr onClick={open}>
    <td><div className="resource"><Icon/><div>
      <button title={name} className="truncate" onClick={e=>{e.stopPropagation();open()}}>{g.name}</button>
      <small className="truncate">{g.subtitle}</small>
    </div></div></td>
    <td className="namespace truncate" title={g.ns.join(', ')}>{g.ns.length>1 ? plural(g.ns.length,'namespace') : g.ns[0]}</td>
    <td><span className="algorithm truncate" title={signal}>{signal}</span>
      <small className="truncate" title={detail}>{detail || (g.pods.length ? 'Check evidence' : 'Template only')}</small></td>
    <td><span className={'badge '+(g.matched.length ? 'discovered' : '')}>{label}</span></td>
    <td>{plural(g.pods.length,'Pod')}<small>{plural(g.entries.length,'record')}</small></td>
    <td><ChevronRight/></td>
  </tr>
}

export function Workloads({data,report}) {
  const [tab,setTab]=useState('workloads')
  const [query,setQuery]=useState('')
  const [focus,setFocus]=useState('')
  const [role,setRole]=useState('')
  const [page,setPage]=useState(0)
  const [selected,open]=useState('')
  const clear=()=>{setQuery('');setFocus('');setRole('');setPage(0)}
  if (!report.workloads) return <div className="panel empty"><Boxes/><h2>Workload inventory is off</h2>
    <p>Enable scanner.workloads in Helm to include workload templates, Pods and image identifiers.</p></div>
  const rows=data[tab].filter(g=>workloadMatches(g,query,focus,role))
  const active=Math.max(0,Math.min(page, Math.ceil(rows.length/pageSize)-1))
  const group=selected && rows.find(g=>g.key===selected)
  const filtered=!!(query||role||focus)
  return <>
    <section className="panel findings supply">
      <div className="cert-priorities" role="group" aria-label="Workload inventory">
        {Object.entries(tabs).map(([id,label])=><button key={id} aria-pressed={tab===id} onClick={()=>{setTab(id);clear()}}>
          {label}<b>{count(data[id].length)}</b>
        </button>)}
      </div>
      <div className="filters">
        <label className="search"><Search/><input value={query} type="search" aria-label="Search workloads" placeholder="Workload, image, library or algorithm" onChange={e=>{setQuery(e.target.value); setPage(0)}}/></label>
        <Filter label="All evidence" options={filters} value={focus} change={v=>{setFocus(v);setPage(0)}}/>
        <Filter label="Container role" options={roles} value={role} change={v=>{setRole(v);setPage(0)}}/>
        {filtered && <button className="text-link" onClick={clear}>Clear filters</button>}
      </div>
      <div className="cert-results"><span aria-live="polite">{plural(rows.length,'result')} · {data.matched} of {data.images.length} image IDs with a BOM</span>
        {data.pending>0 && <span>{plural(data.pending,'Pod container')} without an image ID</span>}
      </div>
      {rows.length ? <div className="table-scroll"><table>
        <thead><tr><th>{{workloads:'Workload',images:'Image / SHA-256',libraries:'Library / version',mesh:'Workload'}[tab]}</th><th>Namespace</th><th>{tab==='images'?'Usage / libraries':'Evidence / review'}</th><th>Image BOM</th><th>Scope</th><th aria-label="Details"/></tr></thead>
        <tbody>{rows.slice(active*pageSize,(active+1)*pageSize).map(g=><Row key={g.key} group={g} tab={tab} open={()=>open(g.key)}/>)}</tbody>
      </table></div> : <div className="empty">
        <h2>{filtered ? 'No matches' : tab==='libraries' ? 'No recognized libraries in matching inventories' : tab==='mesh' ? 'No proxy or mTLS hints' : 'No records in this selection'}</h2>
        {filtered && <button className="text-link" onClick={clear}>Clear filters</button>}
      </div>}
      <Pagination total={rows.length} active={active} setPage={setPage}/>
    </section>
    {tab==='mesh' && <MeshPolicies data={data} report={report}/>}
    <div className="cert-coverage">{!report.scope?.bomInventory ? 'Image BOM import is off. Mount CycloneDX JSON with scanner.bomConfigMap. ' : ''}
      {tab==='images' ? 'Only identified images are grouped. An image ID can be a registry digest, pinned digest or runtime configuration ID.' :
      'Filters select groups. Open a row for all related container records in this namespace selection.'} Presence or configuration alone cannot establish runtime use.</div>
    {group && <InventoryDetails group={group} close={()=>open('')}/>}
  </>
}
