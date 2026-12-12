import { useEffect, useMemo, useState } from 'react'
import { ArrowDownToLine, ChevronRight, FileKey, Search } from 'lucide-react'
import { Filter, Pagination, pageSize } from './controls.jsx'
import { Details, Panel } from './panels.jsx'
import { count, plural, title } from './inventory.js'

const kinds = {'related-crypto-material':'Public key', certificate:'Certificate', application:'Application', algorithm:'Algorithm',
  protocol:'Protocol', container:'Container', device:'Node', library:'Library'}
const kind = c => c.cryptoProperties?.assetType || c.type
const property = (c,key) => c.properties?.find(p=>p.name==='kubepqc:'+key)?.value
const ref = c => c['bom-ref']

function index(document) {
  const assets = new Map(document.components.map(c=>[ref(c),{c,parents:[],children:[]}]))
  for (const edge of document.dependencies) {
    const parent=assets.get(edge.ref)
    for (const id of edge.dependsOn) {
      const child=assets.get(id)
      if (!child || !parent) continue
      child.parents.push(parent)
      parent.children.push(child)
    }
  }
  const rows=[...assets.values()].sort((a,b)=>kind(a.c).localeCompare(kind(b.c)) || a.c.name.localeCompare(b.c.name))
  return {assets,rows}
}

function Related({label,rows,open}) {
  const [limit, setLimit]=useState(15)
  return rows.length>0 && <>
    <h3>{label} · {rows.length}</h3>
    {rows.slice(0,limit).map(({c})=><button className="cbom-ref" key={ref(c)} onClick={()=>open(ref(c))}>
      <span>{c.name}<small>{kinds[kind(c)]} {c.version}</small></span><ChevronRight/>
    </button>)}
    {rows.length>limit && <button className="text-link" onClick={()=>setLimit(limit+25)}>Show more links</button>}
  </>
}

function ComponentDetails({item,open,back,close}) {
  const {c}=item
  const p=c.cryptoProperties
  return <Panel heading={kinds[kind(c)] || 'Component'} close={close}>
    {back && <button className="text-link" onClick={back}>← Previous component</button>}
    <h3>{c.name}</h3>
    <Details items={{Version:c.version, 'SHA-256':c.hashes?.[0]?.content, 'BOM reference':ref(c),
      'Key bits':p?.relatedCryptoMaterialProperties?.size, 'Valid until':p?.certificateProperties?.notValidAfter,
      ...(Object.fromEntries((c.properties || []).filter(v=>v.name!=='kubepqc:configured').map(v=>[title(v.name.replace('kubepqc:','')),v.value]))),
      'Configured':c.properties?.filter(v=>v.name==='kubepqc:configured').map(v=>v.value).join(', ')
    }}/>
    <Related label="Referenced by" rows={item.parents} open={open}/>
    <Related label="References" rows={item.children} open={open}/>
    <small>Links include static dependencies and observed relationships. Follow the links for the original evidence type.</small>
  </Panel>
}

function CBOMTable({document}) {
  const [query,search]=useState('')
  const [type,filter]=useState('')
  const [path,visit]=useState([])
  const [page,setPage]=useState(0)
  const {assets,rows}=useMemo(()=>index(document),[document])
  const selected=assets.get(path.at(-1))
  const matched=rows.filter(({c})=>(!type || kind(c)===type) &&
    [c.name,c.version,ref(c),...((c.properties||[]).map(p=>p.value))].join(' ').toLowerCase().includes(query.trim().toLowerCase()))
  const active=Math.max(0,Math.min(page,Math.ceil(matched.length/pageSize)-1))
  const types=[...new Set(rows.map(({c})=>kind(c)))].map(k=>[k,kinds[k] || title(k)])
  const open=id=>visit(prev=>[...prev,id])
  function download() {
    const link=window.document.createElement('a')
    link.download='kubepqc-'+document.metadata.timestamp.slice(0,10)+'.cdx.json'
    link.href=URL.createObjectURL(new Blob([JSON.stringify(document,null,2)],{type:'application/vnd.cyclonedx+json'}))
    link.click()
    setTimeout(()=>URL.revokeObjectURL(link.href),5000)
  }
  return <>
    <section className="panel findings supply">
      <div className="section-title"><h2>CycloneDX {document.specVersion}</h2><span>{plural(rows.length,'component')}</span>
        <button className="text-link clear" onClick={download}><ArrowDownToLine/> Download CBOM</button>
      </div>
      <div className="filters">
        <label className="search"><Search/><input type="search" aria-label="Search components" value={query} placeholder="Component, SHA-256 or reference" onChange={e=>{search(e.target.value); setPage(0)}}/></label>
        <Filter label="All components" options={types} value={type} change={v=>{filter(v);setPage(0)}}/>
      </div>
      <div className="cert-results">{plural(matched.length,'result')} · Download includes all components in the selected namespace scope.</div>
      {matched.length ? <div className="table-scroll"><table>
        <thead><tr><th>Component</th><th>Type</th><th>Source / evidence</th><th>Referenced by</th><th>References</th><th aria-label="Details"/></tr></thead>
        <tbody>{matched.slice(active*pageSize,(active+1)*pageSize).map(({c,parents,children})=><tr key={ref(c)} onClick={()=>open(ref(c))}>
          <td><div className="resource"><FileKey/><div>
            <button title={c.name} className="truncate" onClick={e=>{e.stopPropagation();open(ref(c))}}>{c.name}</button>
            {c.version && <small>{c.version}</small>}
          </div></div></td>
          <td className="namespace truncate">{kinds[kind(c)]}</td>
          <td><span className="truncate">{property(c,'evidence') || property(c,'profile') || property(c,'source') || 'See linked assets'}</span></td>
          <td>{count(parents.length)} <small>incoming</small></td>
          <td>{count(children.length)} <small>outgoing</small></td>
          <td><ChevronRight/></td>
        </tr>)}</tbody>
      </table></div> : <div className="empty">No matching components</div>}
      <Pagination total={matched.length} active={active} setPage={setPage}/>
    </section>
    {selected && <ComponentDetails key={ref(selected.c)} item={selected} open={open} close={()=>visit([])} back={path.length>1 ? ()=>visit(path.slice(0,-1)) : null}/>}
  </>
}

export function CBOM({report,namespace,scanId}) {
  const params=new URLSearchParams({at:report.generatedAt})
  if(namespace!==null) params.set('namespace',namespace||'_unscoped')
  if(scanId) params.set('id',scanId)
  const url='/api/cbom?'+params
  const [payload,save]=useState(null)
  const [attempt,retry]=useState(0)
  useEffect(()=>{
    const controller=new AbortController()
    const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(30000)])
    fetch(url,{signal,cache:'no-store'}).then(response=>{
      if(!response.ok) throw Error()
      return response.json()
    }).then(data=>{
      if(!signal.aborted) save({url,data})
    }).catch(()=>{if(!controller.signal.aborted)save({url,error:true})})
    return ()=>controller.abort()
  },[url,attempt])
  if(payload?.url!==url) return <p role="status">Preparing the inventory…</p>
  if(payload.error) return <p className="warning">This snapshot could not be exported. Check the scan time.<button onClick={()=>retry(n=>n+1)}>Retry</button></p>
  return <CBOMTable document={payload.data}/>
}
