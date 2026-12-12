package main

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/jasperjumelet/kubepqc/internal/workload"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// A stale controller reference after a delete and recreate must never attach
// a Pod to the new workload by name alone. Keys are local to this scan.
type controllerKey struct {
	namespace, kind, name string
	uid                   types.UID
}

func workloadOwner(m *metav1.ObjectMeta) controllerKey {
	owner := metav1.GetControllerOfNoCopy(m)
	if owner == nil || owner.UID == "" {
		return controllerKey{}
	}
	switch owner.Kind {
	case "Deployment", "ReplicaSet", "StatefulSet", "DaemonSet":
		if owner.APIVersion != "apps/v1" {
			return controllerKey{}
		}
	case "Job", "CronJob":
		if owner.APIVersion != "batch/v1" {
			return controllerKey{}
		}
	default:
		return controllerKey{}
	}
	return controllerKey{m.Namespace, strings.ToLower(owner.Kind), owner.Name, owner.UID}
}

type podContainers struct {
	owner      controllerKey
	containers []workload.Container
}

type podServices struct {
	Namespace string   `json:"namespace"`
	Pod       string   `json:"pod"`
	Services  []string `json:"services"`
}

type workloadCollector struct {
	services    *workload.Services
	links       []podServices
	inspector   workload.Inspector
	knownTLS    map[certificateRef]bool
	controllers map[controllerKey]controllerKey
	pods        []podContainers
}

func newWorkloadCollector(ssh bool) *workloadCollector {
	knownTLS := map[certificateRef]bool{}
	return &workloadCollector{
		services:    workload.NewServices(),
		knownTLS:    knownTLS,
		controllers: map[controllerKey]controllerKey{},
		inspector:   workload.Inspector{SSH: ssh, HasTLSSecret: func(ns, name string) bool { return knownTLS[certificateRef{Namespace: ns, Name: name}] }},
	}
}

func (c *workloadCollector) addTLSSecret(namespace, name string) {
	c.knownTLS[certificateRef{Namespace: namespace, Name: name}] = true
}

func (c *workloadCollector) addPod(p *corev1.Pod) {
	if names := c.services.Match(p); len(names) > 0 {
		c.links = append(c.links, podServices{p.Namespace, p.Name, names})
	}
	// Do not keep full Pods alive across API pages.
	c.pods = append(c.pods, podContainers{workloadOwner(&p.ObjectMeta), c.inspector.Pod(p)})
}

func (c *workloadCollector) finish(ctx context.Context, client kubernetes.Interface, ns string, listed map[string]int, record func(string, error)) []workload.Container {
	out := []workload.Container{}
	add := func(kind string, m *metav1.ObjectMeta, spec *corev1.PodSpec) {
		key := controllerKey{m.Namespace, kind, m.Name, m.UID}
		// Read parent controllers first. Preserve standalone ReplicaSets and
		// Jobs when an owner cannot be linked to a listed parent.
		if parent, ok := c.controllers[workloadOwner(m)]; ok &&
			(kind == "replicaset" && parent.kind == "deployment" || kind == "job" && parent.kind == "cronjob") {
			c.controllers[key] = parent
			return
		}
		c.controllers[key] = key
		out = append(out, c.inspector.Template(kind, m.Namespace, m.Name, spec)...)
	}
	apps, batch := client.AppsV1(), client.BatchV1()
	opts := metav1.ListOptions{}
	record("deployments.apps", pages(ctx, opts, apps.Deployments(ns).List, func(p *appsv1.DeploymentList) string {
		listed["deployments"] += len(p.Items)
		for i := range p.Items {
			item := &p.Items[i]
			add("deployment", &item.ObjectMeta, &item.Spec.Template.Spec)
		}
		return p.Continue
	}))
	record("replicasets.apps", pages(ctx, opts, apps.ReplicaSets(ns).List, func(p *appsv1.ReplicaSetList) string {
		listed["replicaSets"] += len(p.Items)
		for i := range p.Items {
			item := &p.Items[i]
			add("replicaset", &item.ObjectMeta, &item.Spec.Template.Spec)
		}
		return p.Continue
	}))
	record("daemonsets.apps", pages(ctx, opts, apps.DaemonSets(ns).List, func(p *appsv1.DaemonSetList) string {
		listed["daemonSets"] += len(p.Items)
		for i := range p.Items {
			item := &p.Items[i]
			add("daemonset", &item.ObjectMeta, &item.Spec.Template.Spec)
		}
		return p.Continue
	}))
	record("statefulsets.apps", pages(ctx, opts, apps.StatefulSets(ns).List, func(p *appsv1.StatefulSetList) string {
		listed["statefulSets"] += len(p.Items)
		for i := range p.Items {
			item := &p.Items[i]
			add("statefulset", &item.ObjectMeta, &item.Spec.Template.Spec)
		}
		return p.Continue
	}))
	record("cronjobs.batch", pages(ctx, opts, batch.CronJobs(ns).List, func(p *batchv1.CronJobList) string {
		listed["cronJobs"] += len(p.Items)
		for i := range p.Items {
			item := &p.Items[i]
			add("cronjob", &item.ObjectMeta, &item.Spec.JobTemplate.Spec.Template.Spec)
		}
		return p.Continue
	}))
	record("jobs.batch", pages(ctx, opts, batch.Jobs(ns).List, func(p *batchv1.JobList) string {
		listed["jobs"] += len(p.Items)
		for i := range p.Items {
			item := &p.Items[i]
			add("job", &item.ObjectMeta, &item.Spec.Template.Spec)
		}
		return p.Continue
	}))
	for _, pod := range c.pods {
		if owner, ok := c.controllers[pod.owner]; ok {
			for i := range pod.containers {
				pod.containers[i].Kind, pod.containers[i].Name = owner.kind, owner.name
			}
		}
		out = append(out, pod.containers...)
	}
	slices.SortFunc(out, func(a, b workload.Container) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Pod, b.Pod), cmp.Compare(a.Role, b.Role), cmp.Compare(a.Container, b.Container))
	})
	return out
}
