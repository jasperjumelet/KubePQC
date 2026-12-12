import { useEffect, useRef } from 'react'
import { X } from 'lucide-react'
import { kindName, labels, timestamp, title } from './inventory.js'
import { profiles, roles, served, useName } from './certificates.js'
import './panels.css'

const readable = value => value ? title(value.replaceAll('-', ' ')) : 'Unknown'
const state = value => value == null ? 'Unknown' : value ? 'Yes' : 'No'
const trust = value => value == null ? 'Not assessed' : value ? 'Validated' : 'Failed'
const date = value => value && timestamp(value)

export function Panel({ heading, close, children }) {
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

export function Details({ items }) {
  return <dl>{Object.entries(items)
    .filter(([,v]) => v != null && v !== '')
    .map(([k,v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
}

export function Guide({close}) {
  return <Panel heading="Evidence guide" close={close}>
    <p>A finding describes one target or inventory entry. A resource with several TLS paths can have several findings.</p>
    <h3>Validated</h3><p>The inspection client negotiated ML-KEM, or the scanner verified an individual certificate signature. Check the finding for the exact method. A self-signature alone cannot establish trust.</p>
    <h3>Discovered</h3><p>The scanner recognized a public key or signature, or a restricted hybrid probe succeeded. Actual client traffic may use a different group.</p>
    <h3>Invalid</h3><p>A certificate signature failed verification. This takes precedence over a successful check in the same finding.</p>
    <h3>Not observed</h3><p>The inspected material or tested TLS groups did not show a recognized post-quantum algorithm.</p>
    <h3>Unknown and inventory only</h3><p>Unknown means evidence was incomplete. Inventory includes resource metadata, mesh enrollment and reachable ports, which cannot establish negotiated TLS.</p>
    <h3>Needs action</h3><p>A finding can need attention even with a validated check. Trust, expiry and fallback have separate follow-up steps.</p>
    <h3>Certificate worklist</h3><p>Each distinct certificate appears once, including intermediate and CA certificates. Select a row for actions and affected locations. A mixed profile combines a classical algorithm with a post-quantum identifier. A PQC profile means both identifiers are post-quantum. Check the signature, trust and transport separately.</p>
    <p>Priorities and key reuse cover the whole scan. The CSV includes only locations in your filtered selection. The sidebar counts unique certificates in the worklist and findings elsewhere.</p>
    <h3>Workloads and images</h3><p>Pods and templates are separate records grouped by workload. A matching image inventory shows what its producer reported. A configured algorithm can differ from a negotiated algorithm. Review the source and verify the actual path before changing a service.</p>
    <h3>CBOM</h3><p>Follow references between containers, images, libraries, certificates and algorithms. The CycloneDX download respects the namespace selection. Report JSON always includes the full scan.</p>
    <h3>Algorithm evidence</h3><p>Each finding counts once per family in the selected namespace. An invalid signature takes priority over a validated check, followed by discovery. Bar lengths are relative to the most frequent family. Select a family to filter the table and scope its evidence column to that family.</p>
    <h3>Scope</h3><p>Individual checks cannot establish certification or FIPS module validation. The JSON download includes the full scan, regardless of the filters.</p>
  </Panel>
}

export function ScanPanel({report,history,close}) {
  const { scope = {}, scan = {}, readiness = {} } = report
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
      'Workload inventory':state(scope.workloads ?? false), 'BOM import':state(scope.bomInventory ?? false),
      'Nodes':state(scope.nodeInventory ?? false), 'SSH settings':state(scope.sshInventory ?? false),
      'Node files':state(scope.nodeEvidence ?? false), 'Mesh policies':state(scope.meshPolicies ?? false),
      'Public cluster PKI': scope.kubernetes ? state(scope.clusterCertificates ?? false) : undefined,
      'Unobserved TLS Secrets': report.certificateReview ? scan.certificateGaps?.length || 0 : undefined,
      'Partial certificate records': report.certificateReview?.incomplete?.length ?? (report.certificateReview ? 0 : undefined),
      'EndpointSlice probes': state(scope.includePodEndpoints)
    }}/>
    {scan.unavailable?.length > 0 && <><h3>Unavailable API versions</h3>
      {scan.unavailable.map(name => <p className="issue" key={name}>{name}</p>)}</>}
    {scan.listed && <><h3>Objects listed</h3>
      <p>Listing an object does not mean its cryptography was assessed.</p>
      <Details items={Object.fromEntries(Object.entries(scan.listed).map(([k,v]) => [title(k), v]))}/></>}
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

export function References({uses, leaf = true}) {
  if (!uses?.length) return null
  return <>
    <h4>Declared references</h4>
    <small>Configuration does not prove runtime use. Ingress compares one TLS sample with the Secret leaf.</small>
    {uses.map((u,i) => <section key={i}>
      <h4>{useName(u)}</h4>
      <Details items={{
        'Ingress leaf': leaf && u.served ? served[u.served] : undefined, 'Served SHA-256':leaf ? u.servedFingerprint : undefined,
        'Ready':u.ready, 'Scheduled renewal':date(u.renewalTime), 'Reported expiry':date(u.notAfter)
      }}/>
    </section>)}
  </>
}

function Certificate({ finding: f }) {
  const chain = f.certificateChainAssessment
  const verify = f.certificateSignatureVerification
  return <>
    <h3>{!f.certificateChain?.length ? 'Certificate inventory' : f.certificateChain[0].certificateType === 'ca' ? 'CA certificate' : 'Leaf certificate'}</h3>
    {f.certificateIncomplete && <p className="issue">Incomplete certificate inventory</p>}
    <Details items={{
      Subject: f.certificateSubject, Issuer: f.certificateIssuer,
      'Valid from': date(f.certificateNotBefore), Expires: date(f.certificateExpiresAt),
      'Public key': f.certificatePublicKeyAlgorithm, 'Key OID': f.certificatePublicKeyOid,
      'Key bits':f.certificateBits, Signature:f.certificateSignatureAlgorithm,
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
    <References uses={f.certificateUses}/>
    {f.certificateChain?.length > 0 && <details>
      <summary>Supplied certificates ({f.certificateChain.length})</summary>
      {f.certificateChain.map((entry,i) => <section key={i}>
        <h4>Certificate {i+1} · {roles[entry.certificateType] || 'Unspecified'}</h4>
        <Details items={{
          'Profile': profiles[entry.classification], Issuer:entry.issuer, Expires:date(entry.notAfter),
          'SHA-256':entry.fingerprint, 'Key bits':entry.publicKeyBits || undefined,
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
    <p>{kindName(row.kind)} · {row.namespace || 'Unscoped'} · {date(f.evidence?.[0]?.observedAt)}</p>
    <Details items={{Target:f.target, Source:f.source, 'Reported posture':f.classification,
      Severity:title(f.severity), 'Open TCP ports':f.openPorts?.join(', '),
      'cert-manager Ready':f.managedReady, 'Inspection error': f.errorCategory }}/>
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
