package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/history"
)

type fakeArchive struct {
	payload []byte
	err     error
}

func (db *fakeArchive) Save(ctx context.Context, data []byte) error { db.payload = data; return db.err }
func (db *fakeArchive) Ping(context.Context) error                  { return db.err }
func (db *fakeArchive) List(context.Context, int) ([]history.Entry, error) {
	return []history.Entry{{ID: 7}}, db.err
}
func (db *fakeArchive) Load(_ context.Context, id int64) ([]byte, error) {
	if id != 7 {
		return nil, history.ErrNotFound
	}
	return db.payload, db.err
}

func TestNoEmptyKeysInEndpointOnlyReports(t *testing.T) {
	r := buildReport([]finding{{Target: "example.test:443", Source: "explicit-endpoint"}})
	if _, ok := r.NamespaceReadiness[""]; ok || r.NamespaceReadiness["_unscoped"].Readiness.EligiblePaths != 1 {
		t.Fatal("unscoped score unavailable to PowerShell JSON readers")
	}
}

func TestDashboardHealthcheck(t *testing.T) {
	server := httptest.NewServer((&dashboard{}).handler())
	defer server.Close()
	if !dashboardHealthy(server.URL) {
		t.Fatal("live dashboard failed healthcheck")
	}
	redirect := httptest.NewServer(http.RedirectHandler(server.URL+"/healthz", http.StatusFound))
	defer redirect.Close()
	if dashboardHealthy(redirect.URL) {
		t.Fatal("followed a healthcheck redirect")
	}
	server.Close()
	if dashboardHealthy(server.URL) {
		t.Fatal("reported a stopped dashboard as healthy")
	}
}

func TestDashboardAPI(t *testing.T) {
	d := &dashboard{}
	handler := d.handler()
	check := func(url string, code int) string {
		t.Helper()
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, url, nil))
		if res.Code != code || res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Content-Security-Policy") == "" || strings.Contains(res.Body.String(), "sensitive") {
			t.Fatalf("unsafe or unexpected %s code %d", url, res.Code)
		}
		return res.Body.String()
	}
	check("/healthz", 200)
	check("/readyz", 503)
	check("/api/report", 503)
	if !strings.Contains(check("/api/history", 200), `"enabled":false`) {
		t.Fatal("history is opt-in")
	}
	db := &fakeArchive{}
	d.store = db
	r := buildReport([]finding{{Target: "secret/team/app", Source: "tls-secret"}})
	r.GeneratedAt = time.Now().UTC()
	d.publish(context.Background(), r)
	check("/readyz", 200)
	payload := check("/api/report", 200)
	if !json.Valid([]byte(payload)) || payload != check("/api/history/7", 200) {
		t.Fatal("snapshot mismatch")
	}
	if !strings.Contains(check("/api/history", 200), `"id":7`) {
		t.Fatal("missing scan")
	}
	for _, path := range []string{"0", "-1", "bad", "8", "9194131124312422222222"} {
		check("/api/history/"+path, 404)
	}
	db.err = errors.New("sensitive database error")
	d.publish(context.Background(), r)
	check("/readyz", 503)
	check("/api/history/7", 503)
	check("/api/report", 200)
	if !strings.Contains(check("/api/history", 200), `"healthy":false`) {
		t.Fatal("failed write hidden")
	}
	if !strings.Contains(check("/metrics", 200), "kubepqc_history_write_success 0") {
		t.Fatal("failed write metric hidden")
	}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, httptest.NewRequest(http.MethodPost, "/api/report", nil))
	if res.Code != 405 {
		t.Fatal("write allowed")
	}
}
