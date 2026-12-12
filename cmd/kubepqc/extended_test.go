package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestInventoryFlagScope(t *testing.T) {
	for _, tc := range []struct {
		discover              bool
		namespace             string
		workloads, ssh, nodes bool
		bomDir, nodeDir       string
		valid                 bool
	}{
		{true, "ops", true, true, false, "images", "", true},
		{true, "", false, true, true, "", "nodes", true},
		{true, "ops", false, false, true, "", "", false},
		{false, "", true, false, false, "", "", false},
		{true, "", false, true, false, "", "", false},
		{true, "", false, false, false, "images", "", false},
		{true, "", true, false, false, "", "nodes", false},
	} {
		if (validateInventoryFlags(tc.discover, tc.namespace, tc.workloads, tc.ssh, tc.nodes, tc.bomDir, tc.nodeDir) == nil) != tc.valid {
			t.Fatal("inventory scope guard failed")
		}
	}
}

func TestInventoryAssembly(t *testing.T) {
	dir := t.TempDir()
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"name":"public","type":"container","hashes":[{"alg":"SHA-256","content":"` + strings.Repeat("a", 64) + `"}]}},"components":[{"name":"openssl","version":"3.5.0","type":"library"}]}`
	if err := os.WriteFile(filepath.Join(dir, "one.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", Labels: map[string]string{"app": "redact-me"}},
		Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "app", Ports: []corev1.ContainerPort{{ContainerPort: 22}}}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "api", ImageID: "sha256:" + strings.Repeat("a", 64)}}}}
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "shop-api", Namespace: "shop"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "redact-me"}}}
	client := fake.NewClientset(pod, svc, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker"}})
	cfg := dashboardConfig{Workloads: true, SSHInventory: true, NodeInventory: true, BOMDir: dir}
	found, stats := discoverCluster(t.Context(), client, nil, cfg)
	w := stats.workloads
	if len(stats.Issues) > 0 || w == nil || len(w.Images) != 1 || len(w.Images[0].Libraries) != 1 || len(w.Containers) != 1 || !w.Containers[0].SSH || len(w.PodServices) != 1 || w.PodServices[0].Services[0] != "shop-api" || stats.nodes == nil || len(stats.nodes.Items) != 1 {
		t.Fatal("incomplete populated inventory")
	}
	r := buildReport(found)
	r.Workloads = w
	r.Nodes = stats.nodes
	encoded, err := json.Marshal(r)
	if err != nil || strings.Contains(string(encoded), "redact-me") || r.Score != nil {
		t.Fatal("metadata leak or score changed")
	}
	graph, _ := json.Marshal(buildCBOM(r, nil))
	if !strings.Contains(string(graph), "service/shop/shop-api") || !strings.Contains(string(graph), "OpenSSL") {
		t.Fatal("missing service/image relationships")
	}
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "secrets" || action.GetVerb() != "list" {
			t.Fatal("excessive access")
		}
	}
}

func TestPreviousReportAndScopeSeparation(t *testing.T) {
	cfg := dashboardConfig{Workloads: true}
	seen := map[string]bool{}
	for _, options := range []dashboardConfig{{}, cfg, {Workloads: true, SSHInventory: true}, {Workloads: true, BOMDir: "a"}, {Workloads: true, NodeInventory: true}, {Workloads: true, MeshPolicies: true}, {NodeInventory: true}} {
		id := options.historyNamespace()
		if seen[id] {
			t.Fatal("history crossed scopes")
		}
		seen[id] = true
	}
	d := &dashboard{}
	handler := d.handler()
	check := func(code int, at time.Time) {
		t.Helper()
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/previous", nil))
		if recorder.Code != code {
			t.Fatal("unexpected previous report status")
		}
		if code != 200 {
			return
		}
		var previous report
		if json.Unmarshal(recorder.Body.Bytes(), &previous) != nil || !previous.GeneratedAt.Equal(at) {
			t.Fatal("incorrect baseline")
		}
	}
	start := time.Now().UTC()
	for i := range 3 {
		r := newReport()
		r.GeneratedAt = start.Add(time.Duration(i) * time.Minute)
		d.publish(context.Background(), r)
		if i == 0 {
			check(404, time.Time{})
		} else {
			check(200, r.GeneratedAt.Add(-time.Minute))
		}
	}
}
