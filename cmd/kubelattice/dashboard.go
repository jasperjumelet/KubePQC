package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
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
	mu        sync.RWMutex
	report    report
	lastError string
}

func serveDashboard(ctx context.Context, config dashboardConfig) error {
	if config.Interval <= 0 {
		return fmt.Errorf("scan interval must be greater than zero")
	}
	if err := loadTrustedRoots(config.CAFile); err != nil {
		return err
	}
	client, err := kubeClient(config.Kubeconfig)
	if err != nil {
		return fmt.Errorf("create Kubernetes client: %w", err)
	}
	state := &dashboardState{}
	scan := func() {
		findings, err := discoverCluster(ctx, client, config.Namespace, config.Timeout, config.Insecure, config.IncludePodEndpoints)
		if err != nil {
			findings = append(findings, failedFinding("kubernetes", "cluster-discovery", err))
		}
		sort.Slice(findings, func(i, j int) bool { return findings[i].Target < findings[j].Target })
		state.mu.Lock()
		state.report = buildReport(findings)
		if err != nil {
			state.lastError = err.Error()
		} else {
			state.lastError = ""
		}
		state.mu.Unlock()
	}
	scan()
	go func() {
		ticker := time.NewTicker(config.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				scan()
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, _ *http.Request) {
		state.mu.RLock()
		defer state.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			report
			LastError string `json:"lastError,omitempty"`
		}{report: state.report, LastError: state.lastError})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		state.mu.RLock()
		defer state.mu.RUnlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = fmt.Fprintln(w, "# HELP kubelattice_findings_total Findings in the most recent scan by classification.")
		_, _ = fmt.Fprintln(w, "# TYPE kubelattice_findings_total gauge")
		_, _ = fmt.Fprintf(w, "kubelattice_findings_total{classification=\"PQC-Ready\"} %d\n", state.report.Summary.PQCReady)
		_, _ = fmt.Fprintf(w, "kubelattice_findings_total{classification=\"Hybrid-Ready\"} %d\n", state.report.Summary.HybridReady)
		_, _ = fmt.Fprintf(w, "kubelattice_findings_total{classification=\"Quantum-Vulnerable\"} %d\n", state.report.Summary.QuantumVulnerable)
		_, _ = fmt.Fprintf(w, "kubelattice_findings_total{classification=\"Unknown\"} %d\n", state.report.Summary.Unknown)
		_, _ = fmt.Fprintln(w, "# HELP kubelattice_readiness_score Current readiness score from 0 to 100.")
		_, _ = fmt.Fprintln(w, "# TYPE kubelattice_readiness_score gauge")
		_, _ = fmt.Fprintf(w, "kubelattice_readiness_score %d\n", state.report.Score)
		_, _ = fmt.Fprintln(w, "# HELP kubelattice_last_scan_timestamp_seconds Unix timestamp of the last completed scan.")
		_, _ = fmt.Fprintln(w, "# TYPE kubelattice_last_scan_timestamp_seconds gauge")
		_, _ = fmt.Fprintln(w, "kubelattice_last_scan_timestamp_seconds "+strconv.FormatInt(state.report.GeneratedAt.Unix(), 10))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
	})
	log.Printf("dashboard listening on %s; rescanning every %s", config.Listen, config.Interval)
	return http.ListenAndServe(config.Listen, mux)
}

const dashboardHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>KubeLattice</title><style>
:root{color-scheme:dark light;font-family:ui-sans-serif,system-ui,sans-serif}body{margin:0;background:#10151f;color:#eef3fb}.wrap{max-width:1100px;margin:auto;padding:28px}h1{margin:0}.sub{color:#aeb9c9}.score{font-size:54px;font-weight:700;margin:16px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.card{background:#1b2432;border-radius:10px;padding:16px}.num{font-size:30px;font-weight:700}.hybrid{color:#57d9a3}.vulnerable{color:#ff9c8c}.unknown{color:#f5ce71}table{width:100%;border-collapse:collapse;margin-top:24px;font-size:14px}th,td{text-align:left;padding:11px 8px;border-bottom:1px solid #304053;vertical-align:top}th{color:#aeb9c9}.tag{border-radius:99px;padding:3px 8px;font-size:12px;white-space:nowrap}.tag.Hybrid-Ready{background:#164d3e}.tag.Quantum-Vulnerable{background:#62312b}.tag.Unknown{background:#5c4a19}.notice{background:#26334a;border-left:4px solid #72a8ff;padding:12px 14px;margin:22px 0;border-radius:4px}.error{color:#ffb4a8}@media(max-width:650px){.wrap{padding:18px}table{font-size:12px}.hide-sm{display:none}}</style></head>
<body><main class="wrap"><h1>Post-Quantum TLS posture</h1><p class="sub" id="generated">Loading latest scan…</p><div class="score"><span id="score">–</span><span class="sub">/100</span></div><section class="grid"><div class="card"><div class="sub">Hybrid ready</div><div class="num hybrid" id="hybrid">–</div></div><div class="card"><div class="sub">Quantum vulnerable</div><div class="num vulnerable" id="vulnerable">–</div></div><div class="card"><div class="sub">Unknown / not TLS</div><div class="num unknown" id="unknown">–</div></div><div class="card"><div class="sub">PQC authenticated</div><div class="num" id="pqc">–</div></div></section><div class="notice">Coverage: discovered Ingresses, TLS Secrets, ClusterIP Services, and ready EndpointSlice addresses. This is active endpoint probing—not passive inspection of every packet or a guarantee of quantum-safe authentication.</div><p class="error" id="error"></p><table><thead><tr><th>Status</th><th>Target</th><th>Source</th><th class="hide-sm">TLS</th><th>Evidence</th></tr></thead><tbody id="findings"></tbody></table></main><script>
function value(id,v){document.getElementById(id).textContent=v}function escapeText(v){const n=document.createElement('span');n.textContent=v;return n.innerHTML}function tag(v){return '<span class="tag '+escapeText(v)+'">'+escapeText(v)+'</span>'}async function refresh(){try{const r=await fetch('/api/report');const d=await r.json();value('score',d.score);value('hybrid',d.summary.hybridReady);value('vulnerable',d.summary.quantumVulnerable);value('unknown',d.summary.unknown);value('pqc',d.summary.pqcReady);value('generated','Last scan: '+new Date(d.generatedAt).toLocaleString());value('error',d.lastError||'');document.getElementById('findings').innerHTML=d.findings.map(f=>'<tr><td>'+tag(f.classification)+'</td><td>'+escapeText(f.target)+'</td><td>'+escapeText(f.source)+'</td><td class="hide-sm">'+escapeText(f.tlsVersion||'—')+'</td><td>'+escapeText((f.reasons||[]).join('; '))+'</td></tr>').join('')}catch(e){value('error','Unable to load report: '+e.message)}}refresh();setInterval(refresh,15000);</script></body></html>`
