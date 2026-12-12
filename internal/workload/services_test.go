package workload

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func serviceForTest(name string, selector map[string]string) *corev1.Service {
	return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name}, Spec: corev1.ServiceSpec{Selector: selector}}
}

func TestServiceSelectorScopeAndPrivacy(t *testing.T) {
	s := NewServices()
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Labels: map[string]string{"app.kubernetes.io/name": "internal", "tier": "web", "empty": ""}}}
	one := serviceForTest("alpha", map[string]string{"app.kubernetes.io/name": "internal", "tier": "web"})
	s.Add(one)
	s.Add(one)
	one.Spec.Selector["tier"] = "changed"
	s.Add(serviceForTest("beta", map[string]string{"tier": "web", "empty": ""}))
	s.Add(serviceForTest("mismatch", map[string]string{"app.kubernetes.io/name": "internal", "tier": "other"}))
	s.Add(serviceForTest("absent", map[string]string{"app.kubernetes.io/name": "internal", "missing": ""}))
	s.Add(serviceForTest("empty", map[string]string{}))
	s.Add(serviceForTest("none", nil))
	s.Add(serviceForTest("bad name", map[string]string{"tier": "web"}))
	s.Add(nil)
	external := serviceForTest("external", map[string]string{"tier": "web"})
	external.Spec.Type = corev1.ServiceTypeExternalName
	s.Add(external)
	other := serviceForTest("outside", map[string]string{"tier": "web"})
	other.Namespace = "other"
	s.Add(other)
	if got := s.Match(pod); !slices.Equal(got, []string{"alpha", "beta"}) || s.Truncated() {
		t.Fatalf("unexpected services %v", got)
	}
	if data, err := json.Marshal(s); err != nil || string(data) != "{}" {
		t.Fatal("scan-local index exposed")
	}
	if got := s.Match(nil); len(got) != 0 {
		t.Fatal("nil pod matched")
	}
	pod.Namespace = "other"
	if got := s.Match(pod); !slices.Equal(got, []string{"outside"}) {
		t.Fatal("cross-namespace match")
	}
}

func TestServiceSelectorRejectsInvalidLabels(t *testing.T) {
	s := NewServices()
	for _, set := range []map[string]string{{"not valid": "web"}, {"app": "invalid value"}, {"a//b": "x"}} {
		s.Add(serviceForTest("invalid", set))
	}
	if len(s.buckets) != 0 {
		t.Fatal("indexed malformed selector")
	}
	s.Add(serviceForTest("web", map[string]string{"app": "ok"}))
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Labels: map[string]string{"app": "ok", "a": "/"}}}
	if len(s.Match(p)) != 0 {
		t.Fatal("matched malformed labels")
	}
}

func TestServiceSelectorMatchBound(t *testing.T) {
	s := NewServices()
	labels := map[string]string{"app": "web", "tier": "test"}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Labels: labels}}
	var want []string
	for i := 1; i <= 64; i++ {
		name := fmt.Sprintf("api-%02d", i)
		key := "tier"
		if i%2 == 0 {
			key = "app"
		}
		item := serviceForTest(name, map[string]string{key: labels[key]})
		s.Add(item)
		s.Add(item)
		want = append(want, name)
	}
	if !slices.Equal(s.Match(pod), want) || s.Truncated() {
		t.Fatal("duplicates triggered truncation")
	}
	s.Add(serviceForTest("api-00", labels))
	want = append([]string{"api-00"}, want[:63]...)
	for range 5 {
		if got := s.Match(pod); !slices.Equal(got, want) || !s.Truncated() {
			t.Fatal("non-deterministic or unreported service bound")
		}
	}
	pod.Namespace = "other"
	if len(s.Match(pod)) != 0 || !s.Truncated() {
		t.Fatal("lost prior truncation")
	}
}
