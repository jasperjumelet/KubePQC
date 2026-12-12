import { useEffect, useMemo, useState } from 'react'
import { ArrowRight, ChevronDown, History, Search, TriangleAlert } from 'lucide-react'
import { Filter, Pagination, pageSize } from './controls.jsx'
import { plural, timestamp } from './inventory.js'
import { compareScans, earlierScans } from './changes.js'
import './changes.css'

const labels = {risk:'Investigate', gap:'Coverage', changed:'Changed', added:'New'}
const tones = {risk:'invalid', gap:'change-gap', changed:'discovered', added:''}

function useEarlierScan(path, generatedAt) {
  const [snapshot, setSnapshot] = useState()
  const [attempt, setAttempt] = useState(0)
  const key = [path, generatedAt, attempt].join('/')
  useEffect(() => {
    if (!path) return
    const controller = new AbortController()
    async function read() {
      const response = await fetch(path, {
        cache:'no-store', signal:AbortSignal.any([controller.signal, AbortSignal.timeout(20000)])
      })
      if (response.status === 404 && path === '/api/previous') return {empty:true}
      if (!response.ok) throw new Error()
      const report = await response.json()
      if (!report.generatedAt) throw new Error()
      return {report}
    }
    read().catch(() => ({failed:true})).then(value => {
      if (!controller.signal.aborted) setSnapshot({key, ...value})
    })
    return () => controller.abort()
  }, [path, key])
  const result = !path ? {empty:true} : snapshot?.key === key ? snapshot : {loading:true}
  return {...result, retry:() => setAttempt(n => n + 1)}
}

function Change({entry}) {
  const {asset, label, type, before, after, step} = entry
  return <details className="scan-change">
    <summary>
      <span className={'badge ' + tones[type]}>{labels[type]}</span>
      <span><strong>{asset.name}</strong><small>{[asset.kind, asset.namespace, asset.detail].filter(Boolean).join(' · ')}</small></span>
      <span><strong>{label}</strong>
        <span className="compare-values">
          <small className="truncate">{before || 'Not observed'}</small><ArrowRight/><small className="truncate">{after || 'Not observed'}</small>
        </span>
      </span>
      <ChevronDown/>
    </summary>
    <div>
      <dl>
        <div><dt>Earlier</dt><dd>{before || 'Not observed'}</dd></div>
        <div><dt>Selected</dt><dd>{after || 'Not observed'}</dd></div>
      </dl>
      <p>{step}</p>
    </div>
  </details>
}

function Results({result}) {
  const [query, setQuery] = useState('')
  const [type, setType] = useState('')
  const [page, setPage] = useState(0)
  const {changes, compared, notes} = result
  const filter = query.trim().toLowerCase()
  const rows = useMemo(() => changes.filter(c => {
    if (type && c.type !== type) return false
    return !filter || [c.asset.namespace, c.asset.kind, c.asset.name, c.asset.detail, c.label, c.before, c.after]
      .join(' ').toLowerCase().includes(filter)
  }), [changes, filter, type])
  const active = Math.max(0, Math.min(page, Math.ceil(rows.length / pageSize) - 1))
  const offset = active * pageSize
  return <>
    {notes.length > 0 && <div className="warning"><TriangleAlert/><div>{notes.map(note => <p key={note}>{note}</p>)}</div></div>}
    <section className="panel change-list">
      <div className="section-title">
        <h2>{plural(changes.length, 'change')}</h2>
        <span>{plural(compared, 'matched location')}</span>
      </div>
      {changes.length ? <>
        <div className="filters">
          <label className="search"><Search/>
            <input type="search" aria-label="Search changes" placeholder="Resource, change or fingerprint" value={query}
              onChange={e => {setQuery(e.target.value); setPage(0)}}/>
          </label>
          <Filter label="All changes" options={Object.entries(labels)} value={type} change={v => {setType(v); setPage(0)}}/>
          {(query || type) && <button className="clear" onClick={() => {setQuery(''); setType(''); setPage(0)}}>Clear filters</button>}
        </div>
        {rows.slice(offset,offset+pageSize).map(entry => <Change key={entry.id} entry={entry}/>)}
        {!rows.length && <div className="empty" role="status">No changes match these filters.</div>}
        <Pagination total={rows.length} active={active} setPage={setPage}/>
      </> : <div className="empty" role="status">{!compared
        ? 'No matching locations in this selection.'
        : 'No changes detected in the compared observations.'}</div>}
    </section>
    <p className="change-note">Each row compares a recorded observation. A missing location cannot confirm that a problem was fixed. Certificate actions reflect the full scan.</p>
  </>
}

export function Changes({report, namespace, history, scanId}) {
  const [baseline, setBaseline] = useState('')
  const earlier = earlierScans(history, report.generatedAt, scanId)
  const options = earlier.map(e => [String(e.id),timestamp(e.generatedAt)])
  const expired = !!baseline && !options.some(([id]) => id === baseline)
  if (expired) options.push([baseline, 'Unavailable saved scan'])
  const id = baseline || options[0]?.[0]
  const path = expired ? '' : id ? '/api/history/' + id : scanId ? '' : '/api/previous'
  const snapshot = useEarlierScan(path, report.generatedAt)
  const from = snapshot.report
  const result = useMemo(() => from && compareScans(from,report,namespace), [from,report,namespace])
  const retry = <button className="text-link" onClick={snapshot.retry}>Retry</button>
  return <>
    <section className="panel change-range">
      <div className="change-selection">
        <div><small>Earlier scan</small>
          {options.length > 0 || baseline ? <Filter label="Previous saved scan" options={options} value={baseline}
            change={setBaseline} icon={History}/> : <span>{from ? 'Previous in memory' : 'Previous scan'}</span>}
        </div>
        <ArrowRight/>
        <div><small>Selected scan</small><span>{timestamp(report.generatedAt)}</span></div>
      </div>
      {from && !result.error && <p>Comparing {timestamp(from.generatedAt)} with the selected scan. Review changes in TLS, certificates, workloads and node settings.</p>}
      {snapshot.loading && <p role="status">Loading earlier scan…</p>}
      {snapshot.failed && <p role="alert">Could not load the earlier scan. It may have expired. {retry}</p>}
      {result?.error && <p role="alert">{result.error}</p>}
      {expired && <p role="alert">This baseline is no longer listed or is too recent. Choose an earlier scan.</p>}
      {snapshot.empty && !expired && <p role="status">{scanId
        ? 'No earlier saved scan is available. Choose a newer report in Scan history.'
        : 'The first scan sets the baseline. This view updates after the next scan. Enable PostgreSQL history to keep comparisons across restarts.'}</p>}
    </section>
    {result && !result.error && <Results key={[from.generatedAt, report.generatedAt, namespace ?? '*'].join('/')} result={result}/>}
  </>
}
