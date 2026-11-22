package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"sync"
	"time"
)

type dashboardConfig struct {
	Kubeconfig          string
	Namespace           string
	CAFile              string
	Listen              string
	Interval            time.Duration
	Timeout             time.Duration
	Insecure            bool
	IncludePodEndpoints bool
}

type dashboardState struct {
	mu     sync.RWMutex
	report report
}

func (s *dashboardState) set(r report) { s.mu.Lock(); defer s.mu.Unlock(); s.report = r }
func (s *dashboardState) get() report  { s.mu.RLock(); defer s.mu.RUnlock(); return s.report }

func runScan(ctx context.Context, cfg dashboardConfig) report {
	_ = loadTrustedRoots(cfg.CAFile)
	findings := []finding{}
	client, err := kubeClient(cfg.Kubeconfig)
	if err != nil {
		findings = append(findings, failedFinding("kubernetes", "cluster-discovery", err))
	} else {
		dynamicClient, _ := kubeDynamicClient(cfg.Kubeconfig)
		found, discoverErr := discoverCluster(ctx, client, dynamicClient, cfg.Namespace, cfg.Timeout, cfg.Insecure, cfg.IncludePodEndpoints)
		findings = append(findings, found...)
		if discoverErr != nil {
			findings = append(findings, failedFinding("kubernetes", "cluster-discovery", discoverErr))
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Target < findings[j].Target })
	return buildReport(findings)
}

func serveDashboard(ctx context.Context, cfg dashboardConfig) error {
	if err := loadTrustedRoots(cfg.CAFile); err != nil {
		return err
	}
	state := &dashboardState{}
	state.set(runScan(ctx, cfg))
	ticker := time.NewTicker(cfg.Interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				state.set(runScan(ctx, cfg))
			}
		}
	}()

	tmpl := template.Must(template.New("dashboard").Parse(dashboardHTML))
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = tmpl.Execute(w, nil)
	})
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(state.get())
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		rep := state.get()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintln(w, "# HELP kubelattice_readiness_score PQC readiness score (0-100)")
		fmt.Fprintln(w, "# TYPE kubelattice_readiness_score gauge")
		fmt.Fprintf(w, "kubelattice_readiness_score %d\n", rep.Score)
		fmt.Fprintln(w, "# HELP kubelattice_findings_total Findings by classification")
		fmt.Fprintln(w, "# TYPE kubelattice_findings_total gauge")
		for _, metric := range []struct {
			name  string
			value int
		}{
			{"PQC-Ready", rep.Summary.PQCReady}, {"Hybrid-Required", rep.Summary.HybridRequired}, {"Hybrid-Ready", rep.Summary.HybridReady}, {"Quantum-Vulnerable", rep.Summary.QuantumVulnerable}, {"Unknown", rep.Summary.Unknown}, {"Managed-Certificate", rep.Summary.ManagedCertificates}, {"Mesh-Observed", rep.Summary.MeshObserved},
		} {
			fmt.Fprintf(w, "kubelattice_findings_total{classification=\"%s\"} %d\n", metric.name, metric.value)
		}
		fmt.Fprintln(w, "# HELP kubelattice_open_port_targets_total Targets with open TCP ports detected")
		fmt.Fprintln(w, "# TYPE kubelattice_open_port_targets_total gauge")
		fmt.Fprintf(w, "kubelattice_open_port_targets_total %d\n", len(rep.PortOverview))
	})

	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}

const dashboardHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>KubeLattice — Cryptographic Posture</title><style>
:root{--bg:#080d18;--surface:#101827;--surface2:#131e31;--line:#25344d;--text:#eef4ff;--muted:#98a8c2;--accent:#6ea8fe;--green:#42d39b;--yellow:#f4c861;--red:#ff847c;--gray:#8190a8}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% -20%,#1c3154 0,transparent 34%),var(--bg);color:var(--text);font:14px/1.45 Inter,ui-sans-serif,system-ui,-apple-system,sans-serif}.shell{max-width:1440px;margin:auto;padding:24px}.top{display:flex;justify-content:space-between;align-items:center;gap:18px;padding:0 0 24px;border-bottom:1px solid var(--line)}.brand{display:flex;align-items:center;gap:12px}.mark{width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,#88b7ff,#6178f5);display:grid;place-items:center;color:#08101d;font-weight:800;font-size:17px}.brand h1{font-size:16px;margin:0;letter-spacing:.1px}.brand p{margin:2px 0 0;color:var(--muted);font-size:12px}.live{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:12px}.dot{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 12px var(--green)}.hero{display:flex;justify-content:space-between;gap:24px;align-items:end;padding:27px 0 20px}.hero h2{font-size:24px;margin:0 0 5px;letter-spacing:-.4px}.hero p{margin:0;color:var(--muted)}.score{min-width:160px;text-align:right}.score b{font-size:32px;letter-spacing:-1px}.score span{color:var(--muted);font-size:14px}.metrics{display:grid;grid-template-columns:repeat(5,minmax(130px,1fr));gap:10px;margin-bottom:20px}.metric{background:linear-gradient(145deg,rgba(22,34,54,.95),rgba(14,23,38,.95));border:1px solid var(--line);border-radius:12px;padding:14px}.metric label{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.6px}.metric strong{display:block;font-size:23px;margin-top:5px}.metric.required strong{color:var(--green)}.metric.ready strong{color:var(--yellow)}.metric.risk strong{color:var(--red)}.metric.mesh strong{color:#b5c7ff}.notice{margin:0 0 20px;padding:11px 13px;border:1px solid #2b4770;background:rgba(55,98,153,.14);border-radius:9px;color:#b9cdf0;font-size:12px}.panel{background:rgba(15,24,39,.92);border:1px solid var(--line);border-radius:12px;margin-bottom:18px;overflow:hidden}.panel-head{display:flex;justify-content:space-between;gap:12px;align-items:center;padding:15px 16px;border-bottom:1px solid var(--line)}.panel-head h3{margin:0;font-size:14px}.panel-head p{margin:2px 0 0;color:var(--muted);font-size:12px}.tabs,.filters{display:flex;gap:6px;flex-wrap:wrap}.tab,.filter{border:1px solid var(--line);background:#111b2c;color:#bac8de;border-radius:7px;padding:6px 9px;font-size:12px;cursor:pointer}.tab.active,.filter.active{border-color:#5787ce;background:#19365c;color:#e9f2ff}.tools{padding:12px 16px;display:flex;justify-content:space-between;gap:12px;align-items:center;border-bottom:1px solid var(--line)}input{background:#0a1220;border:1px solid var(--line);border-radius:7px;padding:7px 10px;color:var(--text);min-width:270px}table{width:100%;border-collapse:collapse;font-size:12px}th{text-align:left;padding:10px 16px;color:var(--muted);font-weight:500;text-transform:uppercase;font-size:10px;letter-spacing:.5px;border-bottom:1px solid var(--line)}td{padding:12px 16px;border-bottom:1px solid rgba(37,52,77,.72);vertical-align:top}.target{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:#d9e7ff}.source{color:var(--muted)}.badge{display:inline-flex;align-items:center;white-space:nowrap;padding:3px 7px;border-radius:99px;font-size:11px;font-weight:600}.b-required,.b-pqc{background:rgba(66,211,155,.14);color:#64e3af}.b-hybrid{background:rgba(244,200,97,.14);color:#f7d979}.b-vuln{background:rgba(255,132,124,.14);color:#ffaaa4}.b-unk{background:rgba(129,144,168,.16);color:#c5cede}.detail{color:var(--muted);max-width:410px}.ports{padding:0 16px 15px;color:var(--muted);font-size:12px}.empty{padding:26px 16px;color:var(--muted);text-align:center}@media(max-width:900px){.metrics{grid-template-columns:repeat(2,1fr)}.hero{align-items:start;flex-direction:column}.score{text-align:left}.table-wrap{overflow:auto}.tools{align-items:stretch;flex-direction:column}input{min-width:0;width:100%}}@media(max-width:520px){.shell{padding:16px}.metrics{grid-template-columns:1fr}.top{align-items:flex-start;flex-direction:column}.live{margin-left:46px}}
</style></head><body><main class="shell"><header class="top"><div class="brand"><div class="mark">K</div><div><h1>KubeLattice</h1><p>Cryptographic posture intelligence</p></div></div><div class="live"><i class="dot"></i><span id="meta">Loading latest inventory…</span></div></header><section class="hero"><div><h2>Cluster cryptographic posture</h2><p>Active TLS evidence, trust validation, and workload mesh signals.</p></div><div class="score"><b id="score">—</b><span> / 100 readiness</span></div></section><section class="metrics"><div class="metric required"><label>Hybrid required</label><strong id="required">0</strong></div><div class="metric ready"><label>Hybrid ready</label><strong id="ready">0</strong></div><div class="metric risk"><label>Needs attention</label><strong id="risk">0</strong></div><div class="metric mesh"><label>Mesh evidence</label><strong id="mesh">0</strong></div><div class="metric"><label>Open targets</label><strong id="ports">0</strong></div></section><p class="notice">Evidence is scoped per hop. Edge TLS does not prove backend encryption; mesh enrollment does not prove strict mTLS without policy evidence.</p><section class="panel"><div class="panel-head"><div><h3>Posture inventory</h3><p id="count">Loading findings…</p></div><div class="tabs"><button class="tab active" data-view="ALL">Overview</button><button class="tab" data-view="EDGE">Edge / Ingress</button><button class="tab" data-view="WORKLOAD">Workload TLS</button><button class="tab" data-view="MESH">Mesh &amp; PKI</button></div></div><div class="tools"><div class="filters"><button class="filter active" data-filter="ALL">All</button><button class="filter" data-filter="Hybrid-Required">Hybrid required</button><button class="filter" data-filter="Hybrid-Ready">Hybrid ready</button><button class="filter" data-filter="Quantum-Vulnerable">Needs attention</button><button class="filter" data-filter="Unknown">Unknown</button></div><input id="search" type="search" placeholder="Search target, source, or evidence"></div><div class="table-wrap"><table><thead><tr><th>Status</th><th>Target</th><th>Evidence</th><th>TLS posture</th><th>Trust</th></tr></thead><tbody id="rows"></tbody></table></div><div class="ports" id="portSummary"></div></section></main><script>
let report={findings:[],portOverview:[]},view='ALL',filter='ALL';const el=id=>document.getElementById(id);function cls(v){if(v==='PQC-Ready'||v==='Hybrid-Required')return'badge b-required';if(v==='Hybrid-Ready')return'badge b-hybrid';if(v==='Quantum-Vulnerable')return'badge b-vuln';return'badge b-unk'}function surface(f){const s=f.source||'';if(s.startsWith('ingress/'))return'EDGE';if(['service-mesh','istio-policy','cert-manager','tls-secret'].includes(s))return'MESH';return'WORKLOAD'}function cell(row,text,kind){const d=document.createElement('td');if(kind==='badge'){const b=document.createElement('span');b.className=cls(text);b.textContent=text;d.append(b)}else{d.textContent=text;d.className=kind||''}row.append(d)}function render(){const q=el('search').value.trim().toLowerCase(),body=el('rows');body.replaceChildren();let shown=0;for(const f of report.findings||[]){if(view!=='ALL'&&surface(f)!==view)continue;if(filter!=='ALL'&&f.classification!==filter)continue;const evidence=(f.reasons||[]).join('; ');if(q&&!((f.target+' '+f.source+' '+evidence).toLowerCase().includes(q)))continue;shown++;const row=document.createElement('tr');cell(row,f.classification||'Unknown','badge');cell(row,f.target||'—','target');cell(row,evidence||'—','detail');const kex=f.hybridKexRequired===true?'Hybrid required':f.hybridKexSupported===true?'Hybrid supported':f.hybridKexSupported===false?'No hybrid evidence':'—';cell(row,[f.tlsVersion,kex].filter(Boolean).join(' · '));cell(row,f.certTrusted===true?'Validated':f.certTrusted===false?'Untrusted / internal':'—');body.append(row)}if(!shown){const row=document.createElement('tr'),d=document.createElement('td');d.colSpan=5;d.className='empty';d.textContent='No findings match this view.';row.append(d);body.append(row)}el('count').textContent=shown+' of '+(report.findings||[]).length+' findings shown';const ports=(report.portOverview||[]);el('portSummary').textContent=ports.length?ports.length+' workload targets reported open TCP ports.':'No workload port telemetry recorded.'}async function refresh(){try{const r=await fetch('/api/report');report=await r.json();el('meta').textContent='Last scan '+new Date(report.generatedAt).toLocaleString();el('score').textContent=(report.score??0);el('required').textContent=report.summary?.hybridRequired??0;el('ready').textContent=report.summary?.hybridReady??0;el('risk').textContent=report.summary?.quantumVulnerable??0;el('mesh').textContent=report.summary?.meshObserved??0;el('ports').textContent=(report.portOverview||[]).length;render()}catch(e){el('meta').textContent='Unable to load live inventory'}}document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));b.classList.add('active');view=b.dataset.view;render()});document.querySelectorAll('.filter').forEach(b=>b.onclick=()=>{document.querySelectorAll('.filter').forEach(x=>x.classList.remove('active'));b.classList.add('active');filter=b.dataset.filter;render()});el('search').oninput=render;refresh();setInterval(refresh,15000);
</script></body></html>`
