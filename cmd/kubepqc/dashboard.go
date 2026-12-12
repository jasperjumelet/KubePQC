package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/history"
)

//go:embed ui kubepqc.png
var assets embed.FS

type snapshot struct {
	report   report
	payload  []byte
	saved    bool
	previous []byte
}

type archive interface {
	Save(context.Context, []byte) error
	List(context.Context, int) ([]history.Entry, error)
	Load(context.Context, int64) ([]byte, error)
	Ping(context.Context) error
}

type dashboard struct {
	latest atomic.Pointer[snapshot]
	store  archive
}

func (d *dashboard) publish(ctx context.Context, r report) {
	if ctx.Err() != nil {
		return
	}
	data, err := json.Marshal(r)
	if err != nil {
		log.Print("Could not encode scan report")
		return
	}
	s := &snapshot{report: r, payload: data, saved: true}
	// Retain only the preceding encoded snapshot, never a linked list.
	if last := d.latest.Load(); last != nil {
		s.previous = last.payload
	}
	if d.store != nil {
		s.saved = d.store.Save(ctx, data) == nil
		if !s.saved {
			log.Print("Scan history write failed. The latest report remains in memory")
		}
	}
	if ctx.Err() == nil {
		d.latest.Store(s)
	}
}

// Keep existing history keys for scans with unrestricted Secret access.
// Narrower scopes get bounded keys that cannot be Kubernetes namespaces.
func (cfg dashboardConfig) historyNamespace() string {
	if cfg.Workloads || cfg.NodeInventory {
		material, _ := json.Marshal([]any{cfg.Namespace, cfg.Scan.IncludeSecrets, cfg.SecretNamespaces, cfg.Endpoints, cfg.IncludePodEndpoints,
			cfg.Scan.ClusterDomain, cfg.ClusterCertificates, cfg.Workloads, cfg.MeshPolicies, cfg.SSHInventory, cfg.NodeInventory, cfg.BOMDir, cfg.NodeDir})
		return fmt.Sprintf("workloads-v1=%x", sha256.Sum256(material))
	}
	if cfg.ClusterCertificates {
		material, _ := json.Marshal([]any{cfg.Namespace, cfg.Scan.IncludeSecrets, cfg.SecretNamespaces, cfg.Endpoints, cfg.IncludePodEndpoints, cfg.Scan.ClusterDomain})
		return fmt.Sprintf("cluster-certificates-v1=%x", sha256.Sum256(material))
	}
	if !cfg.Scan.IncludeSecrets {
		return "no-secrets=" + cfg.Namespace
	}
	if len(cfg.SecretNamespaces) == 0 {
		return cfg.Namespace
	}
	return fmt.Sprintf("secrets=%x", sha256.Sum256([]byte(strings.Join(cfg.SecretNamespaces, ","))))
}

// Start the HTTP server before the first scan. A large cluster must not
// cause a liveness restart loop. Never run two scans concurrently.
func serveDashboard(ctx context.Context, cfg dashboardConfig) error {
	if _, err := assets.ReadFile("ui/index.html"); err != nil {
		return errors.New("dashboard assets missing: run npm ci --ignore-scripts and npm run build under web/ before compiling")
	}
	store, err := history.Open(ctx, cfg.historyNamespace())
	if err != nil {
		return err
	}
	d := &dashboard{}
	if store != nil {
		d.store = store
		defer store.Close()
	}
	ctx, cancel := context.WithCancel(ctx)
	server := &http.Server{
		Addr: cfg.Listen, Handler: d.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       60 * time.Second,
		WriteTimeout:      40 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			d.publish(ctx, runScan(ctx, cfg))
			select {
			case <-ctx.Done():
				return
			case <-time.After(cfg.Interval):
			}
		}
	}()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		stopCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = server.Shutdown(stopCtx)
	}()
	err = server.ListenAndServe()
	cancel()
	<-stopped
	<-done
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (d *dashboard) handler() http.Handler {
	mux := http.NewServeMux()
	ui, _ := fs.Sub(assets, "ui")
	mux.Handle("GET /", http.FileServerFS(ui))
	mux.HandleFunc("GET /kubepqc.png", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, assets, "kubepqc.png") })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if d.latest.Load() == nil || (d.store != nil && d.store.Ping(r.Context()) != nil) {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /api/report", func(w http.ResponseWriter, r *http.Request) {
		s := d.latest.Load()
		if s == nil {
			http.Error(w, "scan pending", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.payload)
	})
	mux.HandleFunc("GET /api/previous", func(w http.ResponseWriter, r *http.Request) {
		s := d.latest.Load()
		if s == nil || len(s.previous) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.previous)
	})
	mux.HandleFunc("GET /api/cbom", d.downloadCBOM)
	mux.HandleFunc("GET /api/history", d.listHistory)
	mux.HandleFunc("GET /api/history/{id}", d.loadHistory)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		s := d.latest.Load()
		if s == nil {
			http.Error(w, "scan pending", http.StatusServiceUnavailable)
			return
		}
		writeMetrics(w, s.report)
		fmt.Fprintf(w, "# TYPE kubepqc_scan_issues gauge\nkubepqc_scan_issues %d\n", len(s.report.Scan.Issues))
		if d.store != nil {
			success := 0
			if s.saved {
				success = 1
			}
			fmt.Fprintf(w, "# TYPE kubepqc_history_write_success gauge\nkubepqc_history_write_success %d\n", success)
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (d *dashboard) listHistory(w http.ResponseWriter, r *http.Request) {
	entries := []history.Entry{}
	healthy := true
	if d.store != nil {
		rows, err := d.store.List(r.Context(), 100)
		if err == nil {
			entries = rows
		} else {
			healthy = false
		}
		if s := d.latest.Load(); s != nil && !s.saved {
			healthy = false
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"enabled": d.store != nil, "healthy": healthy, "entries": entries})
}

func (d *dashboard) loadHistory(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 || d.store == nil {
		http.NotFound(w, r)
		return
	}
	data, err := d.store.Load(r.Context(), id)
	if errors.Is(err, history.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "history unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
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
