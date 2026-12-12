package workload

import (
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/validate/content"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
)

const maxServiceMatches = 64

type selectorPair struct{ namespace, key, value string }
type serviceTarget struct {
	name     string
	selector labels.ValidatedSetSelector
}

// Services is a scan-local index. A matching selector describes declared
// routing only. It cannot identify which backend answered a TLS probe.
type Services struct {
	buckets   map[selectorPair][]serviceTarget
	truncated bool
}

func NewServices() *Services {
	return &Services{buckets: make(map[selectorPair][]serviceTarget)}
}

func validLabels(set map[string]string) bool {
	for k, v := range set {
		if len(content.IsLabelKey(k)) != 0 || len(content.IsLabelValue(v)) != 0 {
			return false
		}
	}
	return true
}

func (s *Services) Add(svc *corev1.Service) {
	if svc == nil || svc.Spec.Type == corev1.ServiceTypeExternalName || len(svc.Spec.Selector) == 0 ||
		len(validation.IsDNS1123Label(svc.Namespace)) > 0 || len(validation.IsDNS1123Label(svc.Name)) > 0 || !validLabels(svc.Spec.Selector) {
		return
	}
	// Index one deterministic pair and verify the full selector on lookup.
	key := ""
	for k := range svc.Spec.Selector {
		if key == "" || k < key {
			key = k
		}
	}
	p := selectorPair{svc.Namespace, key, svc.Spec.Selector[key]}
	s.buckets[p] = append(s.buckets[p], serviceTarget{svc.Name, maps.Clone(svc.Spec.Selector)})
}

// Match returns at most 64 sorted, distinct names. Keep the same subset
// regardless of Kubernetes page order or Go map iteration order.
func (s *Services) Match(pod *corev1.Pod) []string {
	if pod == nil || len(pod.Labels) == 0 || !validLabels(pod.Labels) {
		return nil
	}
	var names []string
	for k, v := range pod.Labels {
		for _, target := range s.buckets[selectorPair{pod.Namespace, k, v}] {
			if !target.selector.Matches(labels.Set(pod.Labels)) {
				continue
			}
			idx, found := slices.BinarySearch(names, target.name)
			if found {
				continue
			}
			if len(names) == maxServiceMatches {
				s.truncated = true
				if idx == maxServiceMatches {
					continue
				}
				names = names[:maxServiceMatches-1]
			}
			names = slices.Insert(names, idx, target.name)
		}
	}
	return names
}

// Truncated reports whether any Pod exceeded the match limit during this scan.
func (s *Services) Truncated() bool { return s.truncated }
