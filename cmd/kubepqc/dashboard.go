package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"sync"
	"time"
)

//go:embed dashboard.html
var dashboardHTML string

//go:embed kubepqc.png
var dashboardLogoPNG []byte

type dashboardConfig struct {
	Kubeconfig          string
	Namespace           string
	CAFile              string
	Listen              string
	Interval            time.Duration
	Timeout             time.Duration
	Scan                scanConfig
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
	stats := scanStats{}
	client, err := kubeClient(cfg.Kubeconfig)
	if err != nil {
		findings = append(findings, failedFinding("kubernetes", "cluster-discovery", err))
	} else {
		dynamicClient, _ := kubeDynamicClient(cfg.Kubeconfig)
		found, discoveredStats, discoverErr := discoverCluster(ctx, client, dynamicClient, cfg.Namespace, cfg.Timeout, cfg.Insecure, cfg.IncludePodEndpoints, cfg.Scan)
		findings = append(findings, found...)
		stats = discoveredStats
		if discoverErr != nil {
			findings = append(findings, failedFinding("kubernetes", "cluster-discovery", discoverErr))
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Target < findings[j].Target })
	r := buildReport(findings)
	r.Scan = stats
	return r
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
	mux.HandleFunc("/kubepqc.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(dashboardLogoPNG)
	})
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(state.get())
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) { writeMetrics(w, state.get()) })

	server := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	if err := server.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func writeMetrics(w http.ResponseWriter, report report) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "# HELP kubepqc_readiness_score Hybrid KEX readiness score (0-100) for assessed live TLS paths")
	fmt.Fprintln(w, "# TYPE kubepqc_readiness_score gauge")
	if report.Score != nil {
		fmt.Fprintf(w, "kubepqc_readiness_score %d\n", *report.Score)
	}
	fmt.Fprintln(w, "# HELP kubepqc_readiness_eligible_paths Live TLS paths eligible for readiness assessment")
	fmt.Fprintln(w, "# TYPE kubepqc_readiness_eligible_paths gauge")
	fmt.Fprintf(w, "kubepqc_readiness_eligible_paths %d\n", report.Readiness.EligiblePaths)
	fmt.Fprintln(w, "# HELP kubepqc_readiness_assessed_paths Live TLS paths with conclusive KEX evidence")
	fmt.Fprintln(w, "# TYPE kubepqc_readiness_assessed_paths gauge")
	fmt.Fprintf(w, "kubepqc_readiness_assessed_paths %d\n", report.Readiness.AssessedPaths)
	fmt.Fprintln(w, "# HELP kubepqc_findings_total Findings by classification")
	fmt.Fprintln(w, "# TYPE kubepqc_findings_total gauge")
	for _, metric := range []struct {
		name  string
		value int
	}{
		{"PQC-Ready", report.Summary.PQCReady}, {"Hybrid-Required", report.Summary.HybridRequired}, {"Hybrid-Ready", report.Summary.HybridReady}, {"Quantum-Vulnerable", report.Summary.QuantumVulnerable}, {"Unknown", report.Summary.Unknown}, {"Managed-Certificate", report.Summary.ManagedCertificates}, {"Mesh-Observed", report.Summary.MeshObserved},
	} {
		fmt.Fprintf(w, "kubepqc_findings_total{classification=\"%s\"} %d\n", metric.name, metric.value)
	}
	fmt.Fprintln(w, "# HELP kubepqc_open_port_targets_total Targets with open TCP ports detected")
	fmt.Fprintln(w, "# TYPE kubepqc_open_port_targets_total gauge")
	fmt.Fprintf(w, "kubepqc_open_port_targets_total %d\n", len(report.PortOverview))
}
