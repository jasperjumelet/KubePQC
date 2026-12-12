import { useEffect, useRef, useState } from 'react'
import { X } from 'lucide-react'
import { coverageSummary, evidenceType, normalize, kindName, labels, timestamp, title } from './inventory.js'
import './panels.css'

const readable = value => value ? title(value.replaceAll('-', ' ')) : 'Unknown'
const state = value => value == null ? 'Unknown' : value ? 'Yes' : 'No'
const trust = value => value == null ? 'Not assessed' : value ? 'Validated' : 'Failed'
const date = value => value && timestamp(value)

function Panel({ heading, close, children }) {
  const dialog = useRef(null)
  useEffect(() => {
    const node = dialog.current
    node.showModal()
    return () => node.close()
  }, [])
  return <dialog ref={dialog} onCancel={close} aria-labelledby="heading" onClick={e => { if (e.target === e.currentTarget) close() }}>
    <article>
      <div className="section-title"><h2 id="heading">{heading}</h2><button aria-label="Close details" className="icon-btn" onClick={close}><X /></button></div>
      {children}
    </article>
  </dialog>
}

function Details({ items }) {
  return <dl>{Object.entries(items)
    .filter(([,v]) => v != null && v !== '')
    .map(([k,v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
}

export function Guide({close}) {
  return <Panel heading="Evidence guide" close={close}>
    <p>A finding describes one target or inventory entry. A resource with several TLS paths can have several findings.</p>
    <h3>Validated</h3><p>The inspection client negotiated ML-KEM, or the scanner verified an individual certificate signature. Check the finding for the exact method. A self-signature alone cannot establish trust.</p>
    <h3>Discovered</h3><p>Evidence can come from an algorithm identifier, a configuration file, a supplied observation or a restricted hybrid probe. Actual client traffic may use a different group.</p>
    <h3>Invalid</h3><p>A certificate signature failed verification. This takes precedence over a successful check in the same finding.</p>
    <h3>Not observed</h3><p>The inspected material or tested TLS groups did not show a recognized post-quantum algorithm.</p>
    <h3>Unknown and inventory only</h3><p>Unknown means evidence was incomplete. Inventory includes resource metadata, mesh enrollment and reachable ports, which cannot establish negotiated TLS.</p>
    <h3>Needs action</h3><p>A finding can need attention even with a validated check. Trust, expiry and fallback have separate follow-up steps.</p>
    <h3>Algorithm evidence</h3><p>Each finding counts once per family in the selected namespace. An invalid signature takes priority over a validated check, followed by discovery. Bar lengths are relative to the most frequent family. Select a family to filter the table and scope its evidence column to that family.</p>
    <h3>Runtime and package evidence</h3><p>Installed packages, executable markers and template flags can indicate supported algorithms. A runtime or traffic sample is a report by an outside observer about one operation. Only independent scanner checks can validate PQC here.</p>
    <h3>Scope</h3><p>Individual checks cannot establish certification or FIPS module validation. The JSON download includes the full scan, regardless of the filters.</p>
  </Panel>
}

export function ScanPanel({report,history,close}) {
  const { scope = {}, scan = {}, readiness = {} } = report
  const c = coverageSummary((report.findings || []).map(normalize))
  return <Panel heading="Scan details" close={close}>
    <p>{timestamp(report.generatedAt)} · All findings in this scan</p>
    {scan.issues?.length > 0 && <><h3>Coverage gaps</h3>
      {scan.issues.map((issue,i) => <p className="issue" key={i}>{issue.resource} {issue.namespace} · {issue.reason}</p>)}</>}
    <h3>Discovery scope</h3>
    <Details items={{
      'Kubernetes discovery': state(scope.kubernetes),
      'Namespace': scope.kubernetes && !scope.namespace ? 'All namespaces' : scope.namespace,
      'Cluster domain': scope.clusterDomain,
      'TLS Secrets': scope.secretNamespaces?.length ? scope.secretNamespaces.join(', ') : state(scope.includeSecrets),
      'EndpointSlice probes': state(scope.includePodEndpoints),
      'Extended inventory': state(scope.extendedInventory ?? false),
      'Node snapshots': state(scope.nodeSnapshots ?? false),
      'Opaque Secrets': state(scope.includeOpaque ?? false),
      'ConfigMaps': state(scope.includeConfigMaps ?? false),
      'Imported artifacts': state(scope.imports ?? false)
    }}/>
    {scope.extendedInventory && <>
      <h3>Evidence coverage</h3>
      <Details items={{'Node snapshots': c.snapshots + ' of ' + c.nodes, 'Partial node reports': c.partial,
        'Containers with imported image evidence':c.images + ' of ' + c.containers,
        'Reported operations':c.events, 'Reported hops':c.flows, 'Certificate entries': c.certificates}}/>
      <p>Image coverage counts individual Pod containers with a matching document or supplied file. Templates are separate. A certificate may occur in multiple sources.</p>
    </>}
    {scan.listed && <><h3>Objects listed</h3>
      <p>Listing an object does not mean its cryptography was assessed.</p>
      <Details items={Object.fromEntries(Object.entries(scan.listed).map(([k,v]) => [title(k), v]))}/></>}
    {scan.unavailable?.length > 0 && <details><summary>Unavailable API versions ({scan.unavailable.length})</summary>
      {scan.unavailable.map(k => <p key={k}>{k}</p>)}</details>}
    <h3>Network tasks</h3>
    <Details items={{ Scheduled:scan.scheduled, Completed:scan.completed, Deduplicated:scan.deduped, Canceled:scan.canceled }}/>
    <h3>Hybrid KEX readiness</h3>
    <p>Only assessed TLS paths contribute to the scan score. A path scores 100 for required hybrid exchange in the sample, 75 for hybrid with fallback or 0 when hybrid was absent. The score is the rounded-down mean.</p>
    <Details items={{
      Score: report.score == null ? 'Unrated' : report.score + '/100',
      'Eligible paths': readiness.eligiblePaths, 'Assessed paths': readiness.assessedPaths,
      Coverage: readiness.eligiblePaths ? readiness.coveragePercent + '%' : 'No eligible paths',
      'Unassessed paths': readiness.unassessedPaths, 'Hybrid required': readiness.hybridRequiredPaths,
      'Hybrid available': readiness.hybridAvailablePaths, 'Hybrid absent': readiness.hybridNotObservedPaths
    }}/>
    <h3>Report</h3>
    <Details items={{
      History: !history || !history.healthy ? 'Unavailable' : history.enabled ? 'PostgreSQL' : 'Disabled',
      Schema: report.schemaVersion, Evidence:report.evidenceVersion,
      Assessment: report.assessmentVersion, 'NIST catalog': report.nistCatalogVersion
    }}/>
  </Panel>
}

function certificateFacts(c) {
  return {Type: c.certificateType, 'Key and signature': c.classification, 'Key bits': c.publicKeyBits || 'Unknown',
    Issuer: c.issuer, Expires: date(c.notAfter)}
}

function NodeCertificates({entries}) {
  const [query, setQuery] = useState('')
  const visible = entries.filter(c => Object.values(c).join(' ').toLowerCase().includes(query.trim().toLowerCase()))
  return <>
    <h3>Public certificates ({entries.length})</h3>
    <p>Issuer IDs are SHA-256 digests. Trust and signature validation are outside this node snapshot.</p>
    {entries.length > 1 && <label className="search"><input type="search" aria-label="Filter node certificates" placeholder="Filter by issuer, year or algorithm" value={query} onChange={e=>setQuery(e.target.value)}/></label>}
    {!visible.length && <p>No certificates match this filter.</p>}
    {visible.map((c,i) => <details key={c.issuer + i} open={visible.length === 1}>
      <summary>{i+1} · {c.publicKey} · {c.certificateType} · {c.notAfter.slice(0,10)}</summary>
      <Details items={{'Public key':c.publicKey, Signature:c.signature,...certificateFacts(c)}}/>
    </details>)}
  </>
}

function Certificate({ finding: f }) {
  const chain = f.certificateChainAssessment
  const verify = f.certificateSignatureVerification
  return <>
    <h3>First certificate</h3>
    {f.certificateIncomplete && <p className="issue">Incomplete certificate inventory</p>}
    <Details items={{
      Type:f.certificateType, 'Key and signature':f.certificateClassification,
      Subject: f.certificateSubject, Issuer: f.certificateIssuer,
      'Valid from': date(f.certificateNotBefore), Expires: date(f.certificateExpiresAt),
      'Public key': f.certificatePublicKeyAlgorithm, 'Key OID': f.certificatePublicKeyOid,
      'Key bits':f.certificateBits || 'Unknown', Signature:f.certificateSignatureAlgorithm,
      'Signature OID': f.certificateSignatureOid, 'PQC signature check': readable(verify?.status),
      'Verification details': verify?.detail
    }}/>
    <h3>Certificate trust</h3>
    <Details items={{
      'X.509 path': chain ? readable(chain.trustValidation) : trust(f.certTrusted),
      'Path signatures': chain && readable(chain.posture),
      'Path complete': chain && state(chain.complete),
      'Trust source': chain?.trustAnchor?.source, 'Anchor key': chain?.trustAnchor?.publicKey?.name
    }}/>
    {f.certificateChain?.length > 0 && <details>
      <summary>Supplied certificates ({f.certificateChain.length})</summary>
      {f.certificateChain.map((entry,i) => <section key={i}>
        <h4>{i === 0 ? 'First certificate' : 'Certificate ' + (i+1)}</h4>
        <Details items={{
          ...certificateFacts(entry),
          'Public key':entry.publicKey.name, 'Key OID':entry.publicKey.oid, Signature:entry.signature.name,
          'Signature OID':entry.signature.oid, 'PQC signature check':readable(entry.signatureVerification?.status),
          'Verification details':entry.signatureVerification?.detail
        }}/>
      </section>)}
    </details>}
  </>
}

export function EvidencePanel({row,close}) {
  const {finding:f} = row
  return <Panel heading={row.name} close={close}>
    <p>{kindName(row.kind)} · {row.namespace || 'Cluster scope'} · {date(f.evidence?.[0]?.observedAt)}</p>
    <Details items={{Target:f.target, Source:f.source, 'Reported posture':f.classification,
      Severity:title(f.severity), 'Open TCP ports':f.openPorts?.join(', '),
      'cert-manager Ready':f.managedReady, 'Inspection error': f.errorCategory }}/>
    {f.inventory && <>
      <h3>Inventory evidence</h3>
      <Details items={{Domain:f.inventory.domain, Component:f.inventory.component,
        'Evidence type':readable(evidenceType(row)), Algorithms:f.inventory.algorithms?.join(', '),
        ...f.inventory.properties}}/>
      {f.inventory.component === 'Host file coverage' && <p>Supplied inputs are files seen by this collector. The full input list also includes other operating systems and files omitted from this installation.</p>}
      {f.inventory.properties?.['Container type'] && !f.inventory.properties?.['Document association'] && !f.inventory.properties?.['File association'] && <p>No reviewed image evidence is linked. Supply an SBOM or selected files for this digest to check installed libraries.</p>}
      {f.inventory.certificates?.length > 0 && <NodeCertificates entries={f.inventory.certificates}/>}
      {row.kind === 'runtime' && <p>This imported event reports one operation at the indicated time. The scanner did not verify the operation.</p>}
      {row.kind === 'flow' && <p>An imported sample only describes this hop at the reported time.</p>}
    </>}
    <h3>Follow-up</h3>
    {row.actions.length ? <ol>{row.actions.map((action,i) => <li key={i}>{action}</li>)}</ol> : <p>No follow-up recorded for this finding</p>}
    <h3>Post-quantum checks</h3>
    {row.checks.map((check,i) => <div className="check" key={i}>
      <div><strong>{check.algorithm}</strong><span className={'badge ' + check.status}>{labels[check.status]}</span></div>
      <p>{check.method}</p>
      <small>{[check.location, ...(check.nistStandards || []).map(s => s.id)].join(' · ')}</small>
    </div>)}
    {!row.checks.length && <p>{labels[row.status] || 'Unknown'}</p>}
    <p>Module validation · {readable(f.pqc?.moduleValidation)}</p>
    <small>A signature check or negotiated group alone cannot establish trusted post-quantum authentication.</small>
    {['edge','internal'].includes(row.area) && <>
      <h3>TLS inspection</h3>
      <Details items={{
        Protocol:f.tlsVersion || 'Not established', 'Cipher suite':f.cipherSuite,
        'Negotiated group':f.negotiatedGroup || 'Unknown', 'Restricted group':f.hybridProbeGroup || f.pureKemProbeGroup,
        'Hybrid accepted':state(f.hybridKexSupported), 'Classical TLS 1.3 fallback':state(f.classicalKexFallback),
        'TLS 1.2 fallback':state(f.tls12Fallback), 'Hybrid required in sample':state(f.hybridKexRequired)
      }}/>
      {f.tlsSamples?.length > 0 && <>
        <h3>Successful handshakes</h3>
        <p>Each row shows the cipher selected for one client offer. The server may support other suites.</p>
        <Details items={Object.fromEntries(f.tlsSamples.map(s=>[s.offer, [s.version,s.cipherSuite,s.group].filter(Boolean).join(' · ')]))}/>
      </>}
    </>}
    {(f.certificatePublicKeyAlgorithm || f.certificateSignatureAlgorithm || f.certificateIncomplete || f.certificateChainAssessment) && <Certificate finding={f}/>}
    {f.reasons?.length > 0 && <><h3>Scanner notes</h3>{f.reasons.map((r,i) => <p key={i}>{r}</p>)}</>}
    {f.evidence?.length > 0 && <details>
      <summary>Observations ({f.evidence.length})</summary>
      {f.evidence.map((entry,i) => <section key={i}>
        <h4>{readable(entry.state)} · {entry.confidence || 'Unknown'} confidence</h4>
        <p>{entry.description}</p>
      </section>)}
    </details>}
  </Panel>
}
