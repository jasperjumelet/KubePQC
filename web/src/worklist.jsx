import { useMemo, useState } from 'react'
import { ArrowDownToLine, ArrowRight, ChevronRight, FileKey, Search, ShieldQuestion } from 'lucide-react'
import { count, kindName, plural, timestamp } from './inventory.js'
import { Filter, Pagination, pageSize } from './controls.jsx'
import { Details, Panel, References } from './panels.jsx'
import { certificateCSV, hasAction, hasPQCKey, keyName, matchesCertificate, priorities, profiles, remaining, roles, useName } from './certificates.js'
import './worklist.css'

const filters = { priority: '', query: '', focus: '', profile: '', role: '' }
const focusOptions = [
  ['migration', 'PQC migration'], ['expired', 'Expired'], ['renew-30', 'Due within 30 days'],
  ['renewal', 'Due within 90 days'], ['shared-key', 'Reused key'], ['copies', 'Multiple locations'],
  ['manager-expiry', 'Expiry mismatch'], ['different-leaf', 'Ingress differs'], ['trust', 'TLS identity failed'], ['issued-only', 'CSR only'],
  ['renewal-due', 'Renewal time reached'], ['not-ready', 'Certificate not ready'], ['invalid-signature', 'Invalid signature']
]
const tones = {fix:'invalid', renew:'due', review:'due', plan:'discovered', monitor:'neutral'}
const shortDate = new Intl.DateTimeFormat('en-GB', { day:'numeric', month:'short', year:'numeric' })
const gapReasons = {
  'outside-scope': 'Secret inventory outside scope',
  'list-failed': 'Secret listing failed',
  'not-listed': 'Not observed in TLS Secret list'
}
function Priority({value}) {
  return <span className={'badge ' + tones[value]}>{priorities[value]}</span>
}

export function CertificateSummary({review, open}) {
  const {items, gaps, incomplete} = review
  const urgent = items.filter(i => i.priority === 'fix' || i.priority === 'renew').length
  const migration = items.filter(i => hasAction(i, 'migration')).length
  return <section className="panel cert-summary">
    <FileKey/><h2>Certificates</h2>
    <div><span><b>{count(items.length)}</b> unique</span>
      <span className={urgent ? 'attention' : ''}><b>{count(urgent)}</b> fix or renew</span>
      <span><b>{count(migration)}</b> to migrate</span>
      {gaps.length + incomplete.length > 0 && <span className="attention">{plural(gaps.length + incomplete.length, 'gap')}</span>}
    </div>
    <button className="text-link" onClick={open}>Open worklist <ArrowRight/></button>
  </section>
}

function Coverage({review, report, showScan}) {
  const {gaps, incomplete} = review
  const {scope, scan} = report
  const missing = (scan?.unavailable || []).length
  return <div className="cert-coverage">
    <div>{scope?.kubernetes && <span>Public cluster PKI {scope.clusterCertificates ? 'enabled' : 'off'}</span>}
      {missing > 0 && <button className="text-link" onClick={showScan}>{plural(missing, 'unavailable API version')}</button>}
      <span>Priority and key reuse reflect the full scan. Locations follow the namespace filter.</span>
    </div>
    {(gaps.length > 0 || incomplete.length > 0) && <details>
      <summary>{plural(gaps.length, 'unobserved TLS Secret')} · {plural(incomplete.length, 'partial record')}</summary>
      <p>These gaps limit the review. An unobserved Secret may exist outside the scanner’s permissions.</p>
      <ul>{gaps.map((gap,i) => <li key={i}>
        <b>{gap.namespace}/{gap.name}</b> · {gapReasons[gap.reason] || 'Unknown'}
        <small>{gap.uses?.map(useName).join(' · ')}</small>
      </li>)}
      {incomplete.map((row,i) => <li key={'partial' + i}><b>{row.finding.target}</b> · Check the certificate encoding and chain.</li>)}</ul>
    </details>}
  </div>
}

function Location({location}) {
  const {row, position, cert} = location
  const f = row.finding
  const path = f.certificateChainAssessment
  return <section className="cert-location">
    <h4>{kindName(row.kind)} · {[row.namespace, row.name].filter(Boolean).join('/')}</h4>
    <Details items={{
      Target: f.target, Source:f.source, 'Chain position': position + 1,
      'Sampled TLS':f.tlsVersion, 'Negotiated group':f.negotiatedGroup,
      'PQC signature check': cert.signatureVerification?.status?.replaceAll('-', ' ') || 'Unknown',
      'Signature evidence': cert.signatureVerification?.detail,
      'Path trust': path?.trustValidation || (f.certTrusted == null ? 'Not assessed' : f.certTrusted ? 'Validated' : 'Failed'),
      'Inventory': f.certificateIncomplete ? 'Incomplete' : undefined
    }}/>
    <References uses={f.certificateUses} leaf={position === 0}/>
  </section>
}

function CertificatePanel({item, generatedAt, close, findKey}) {
  const {cert, locations} = item
  const [limit, setLimit] = useState(10)
  return <Panel heading="Certificate details" close={close}>
    <p><Priority value={item.priority}/> · {roles[cert.certificateType]} · {profiles[cert.classification]} · {remaining(cert.notAfter, generatedAt)}</p>
    <h3>Recommended actions</h3>
    {item.actions.map(a => <div className="check" key={a.code}>
      <div><strong>{a.reason}</strong><Priority value={a.priority}/></div>
      <p>{a.step}</p>
    </div>)}
    {!item.actions.length && <p>No current actions. Recheck after changes and review coverage.</p>}
    <h3>Certificate identity</h3>
    <Details items={{
      'Public key':cert.publicKey?.name, [hasPQCKey(cert) ? 'Encoded key bits' : 'Key bits']:cert.publicKeyBits || undefined,
      'Issuer signature':cert.signature?.name, Issuer:cert.issuer,
      'Valid from':cert.notBefore && timestamp(cert.notBefore), Expires:cert.notAfter && timestamp(cert.notAfter),
      'SHA-256':<code>{cert.fingerprint}</code>, 'SPKI SHA-256':cert.spkiSha256 && <code>{cert.spkiSha256}</code>,
      'Certificates with key':item.sameKeyCount
    }}/>
    {item.sameKeyCount > 1 && <button className="text-link" onClick={findKey}>Find certificates using this key <ArrowRight/></button>}
    <small>Algorithm identifiers describe this certificate. Check path trust and negotiated TLS independently.</small>
    <h3>Locations in selection · {count(locations.length)}</h3>
    {locations.length < item.totalLocations && <p>{plural(item.totalLocations - locations.length, 'location')} outside this namespace. Actions consider the entire scan.</p>}
    {locations.slice(0,limit).map((loc,i) => <Location key={i} location={loc}/>)}
    {locations.length > limit && <button className="text-link" onClick={() => setLimit(limit + 20)}>Show more locations</button>}
  </Panel>
}

function CertificateRow({item, generatedAt, open}) {
  const {cert, locations, actions} = item
  const {row} = locations[0]
  const reason = actions[0]?.reason || 'No current action'
  const expiry = Date.parse(cert.notAfter)
  return <tr onClick={open}>
    <td><div className="resource"><FileKey/><div>
      <button className="truncate" title={row.name} onClick={e => {e.stopPropagation(); open()}}>{row.name}</button>
      <small className="truncate" title={item.fingerprint}>{row.namespace || kindName(row.kind)} · {item.fingerprint.slice(0,10)}</small>
    </div></div></td>
    <td><span className="algorithm truncate">{keyName(cert)}</span><small>{roles[cert.certificateType]} · {profiles[cert.classification]}</small></td>
    <td><span>{Number.isFinite(expiry) ? shortDate.format(expiry) : 'Unknown'}</span><small>{remaining(cert.notAfter, generatedAt)}</small></td>
    <td><Priority value={item.priority}/><small title={reason}>{reason}</small></td>
    <td>{plural(locations.length, 'location')}{item.sameKeyCount > 1 && <small>Reused key</small>}</td>
    <td><ChevronRight/></td>
  </tr>
}

function downloadCSV(items, generatedAt) {
  const link = document.createElement('a')
  link.download = 'kubepqc-certificates-' + generatedAt.slice(0,10) + '.csv'
  link.href = URL.createObjectURL(new Blob([certificateCSV(items, generatedAt)], {type:'text/csv;charset=utf-8'}))
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 5000)
}

export function Worklist({review, report, page, setPage, showScan}) {
  const [selected, setSelected] = useState('')
  const [criteria, setCriteria] = useState(filters)
  const update = changes => { setCriteria({...criteria, ...changes}); setPage(0) }
  const matched = useMemo(() => review?.items.filter(item => matchesCertificate(item, criteria)) || [], [review, criteria])
  const active = Math.max(0, Math.min(page, Math.ceil(matched.length / pageSize) - 1))
  const offset = active * pageSize
  if (!review) return <div className="panel empty">This report has no supported certificate review. Select a newer scan.</div>
  const item = selected && matched.find(i => i.fingerprint === selected)
  const hasFilters = Object.values(criteria).some(Boolean)
  const tallies = { '': review.items.length }
  for (const i of review.items) tallies[i.priority] = (tallies[i.priority] || 0) + 1
  return <>
    <section className="panel findings cert-list">
      <div className="cert-priorities" role="group" aria-label="Filter by highest priority">
        {Object.entries({'':'All', ...priorities}).map(([value,label]) =>
          <button key={value} aria-pressed={criteria.priority === value} onClick={() => update({priority:value})}>
            {label} <b>{count(tallies[value] || 0)}</b>
          </button>)}
      </div>
      <div className="filters">
        <label className="search"><Search/><input type="search" aria-label="Search certificates" placeholder="Resource, issuer, host or SHA-256" value={criteria.query} onChange={e => update({query:e.target.value})}/></label>
        <Filter label="All actions" value={criteria.focus} options={focusOptions} change={focus => update({focus})}/>
        <Filter label="All profiles" value={criteria.profile} options={Object.entries(profiles)} change={profile => update({profile})}/>
        <Filter label="All roles" value={criteria.role} options={Object.entries(roles)} change={role => update({role})}/>
      </div>
      <div className="cert-results">
        <span aria-live="polite">{plural(matched.length, 'certificate')} · Priority, then expiry</span>
        {hasFilters && <button className="text-link" onClick={() => update(filters)}>Clear filters</button>}
        <button className="text-link" disabled={!matched.length} title="All matching locations across pages" onClick={() => downloadCSV(matched, report.generatedAt)}><ArrowDownToLine/> Export filtered CSV</button>
      </div>
      {matched.length > 0 ? <div className="table-scroll"><table>
        <thead><tr><th>Resource / fingerprint</th><th>Key / profile</th><th>Expires</th><th>Priority / reason</th><th>Seen in</th><th aria-label="Details"/></tr></thead>
        <tbody>{matched.slice(offset,offset+pageSize).map(i => <CertificateRow key={i.fingerprint} item={i} generatedAt={report.generatedAt} open={() => setSelected(i.fingerprint)}/>)}</tbody>
      </table></div> : <div className="empty"><ShieldQuestion/>
        <h2>{hasFilters ? 'No matching certificates' : 'No certificates observed in this scope'}</h2>
        {hasFilters ? <button className="text-link" onClick={() => update(filters)}>Clear filters</button> : <button className="text-link" onClick={showScan}>Review scan coverage</button>}
      </div>}
      <Pagination total={matched.length} active={active} setPage={setPage}/>
    </section>
    <Coverage report={report} review={review} showScan={showScan}/>
    {item && <CertificatePanel item={item} generatedAt={report.generatedAt} close={() => setSelected('')}
      findKey={() => {setSelected(''); update({...filters, query:item.cert.spkiSha256})}}/>}
  </>
}
