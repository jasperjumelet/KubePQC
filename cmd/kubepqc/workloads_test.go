package main

import (
	"errors"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func workloadMeta(name, id string, owners ...metav1.OwnerReference) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: "shop", Name: name, UID: types.UID(id), OwnerReferences: owners}
}

func workloadRef(kind, name, id string) metav1.OwnerReference {
	yes := true
	version := "apps/v1"
	if kind == "CronJob" || kind == "Job" {
		version = "batch/v1"
	}
	return metav1.OwnerReference{Kind: kind, Name: name, UID: types.UID(id), APIVersion: version, Controller: &yes}
}

func TestWorkloadCollectorControllerIdentity(t *testing.T) {
	template := corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "service"}}}}
	dep := workloadRef("Deployment", "app", "d")
	cron := workloadRef("CronJob", "nightly", "c")
	rs := workloadRef("ReplicaSet", "revision", "r")
	job := workloadRef("Job", "run", "j")
	outside := workloadMeta("ignore", "other")
	outside.Namespace = "other"
	client := fake.NewClientset(
		&appsv1.Deployment{ObjectMeta: workloadMeta("app", "d"), Spec: appsv1.DeploymentSpec{Template: template}},
		&appsv1.Deployment{ObjectMeta: outside, Spec: appsv1.DeploymentSpec{Template: template}},
		&appsv1.ReplicaSet{ObjectMeta: workloadMeta("revision", "r", dep), Spec: appsv1.ReplicaSetSpec{Template: template}},
		&appsv1.DaemonSet{ObjectMeta: workloadMeta("agent", "a"), Spec: appsv1.DaemonSetSpec{Template: template}},
		&appsv1.StatefulSet{ObjectMeta: workloadMeta("db", "s"), Spec: appsv1.StatefulSetSpec{Template: template}},
		&batchv1.CronJob{ObjectMeta: workloadMeta("nightly", "c"), Spec: batchv1.CronJobSpec{JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: template}}}},
		&batchv1.Job{ObjectMeta: workloadMeta("run", "j", cron), Spec: batchv1.JobSpec{Template: template}},
		&batchv1.Job{ObjectMeta: workloadMeta("once", "o"), Spec: batchv1.JobSpec{Template: template}},
	)
	collector := newWorkloadCollector(false)
	wrongAPI := rs
	wrongAPI.APIVersion = "other.example/v1"
	noControl := rs
	noControl.Controller = nil
	for _, meta := range []metav1.ObjectMeta{
		workloadMeta("app-1", "1", rs), workloadMeta("nightly-2", "2", job),
		workloadMeta("app-3", "3", workloadRef("ReplicaSet", "revision", "deleted")),
		workloadMeta("app-4", "4", wrongAPI), workloadMeta("app-5", "5", noControl),
		workloadMeta("app-6", "6", workloadRef("ReplicaSet", "different", "r")),
	} {
		collector.addPod(&corev1.Pod{ObjectMeta: meta, Spec: template.Spec})
	}
	listed := map[string]int{}
	out := collector.finish(t.Context(), client, "shop", listed, func(key string, err error) {
		if err != nil {
			t.Fatal(key)
		}
	})
	if listed["deployments"] != 1 || listed["replicaSets"] != 1 || listed["jobs"] != 2 || len(client.Actions()) != 6 {
		t.Fatalf("incorrect list counts %v", listed)
	}
	for _, a := range client.Actions() {
		if a.GetNamespace() != "shop" || a.GetVerb() != "list" {
			t.Fatal("unexpected permission or namespace")
		}
	}
	var names []string
	for _, r := range out {
		if r.Namespace != "shop" || r.Container != "api" {
			t.Fatal("unobserved asset")
		}
		names = append(names, r.Kind+"/"+r.Name+"/"+r.Pod)
	}
	expected := []string{"cronjob/nightly/", "cronjob/nightly/nightly-2", "daemonset/agent/", "deployment/app/", "deployment/app/app-1", "job/once/", "pod/app-3/app-3", "pod/app-4/app-4", "pod/app-5/app-5", "pod/app-6/app-6", "statefulset/db/"}
	if !slices.Equal(names, expected) {
		t.Fatalf("expected top-level templates and exact owners, got %v", names)
	}
}

func TestWorkloadCollectorGapsPreservePodsAndTemplates(t *testing.T) {
	spec := corev1.PodSpec{
		Volumes:    []corev1.Volume{{Name: "tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "app-tls"}}}},
		Containers: []corev1.Container{{Name: "app", Image: "app", VolumeMounts: []corev1.VolumeMount{{Name: "tls"}}}},
	}
	rs := &appsv1.ReplicaSet{ObjectMeta: workloadMeta("revision", "r", workloadRef("Deployment", "app", "d")), Spec: appsv1.ReplicaSetSpec{Template: corev1.PodTemplateSpec{Spec: spec}}}
	client := fake.NewClientset(rs)
	client.PrependReactor("list", "deployments", func(ktest.Action) (bool, runtime.Object, error) { return true, nil, errors.New("denied") })
	collector := newWorkloadCollector(true)
	collector.addTLSSecret("shop", "app-tls")
	collector.addPod(&corev1.Pod{ObjectMeta: workloadMeta("app-1", "1", workloadRef("ReplicaSet", "revision", "r")), Spec: spec})
	other := workloadMeta("other-2", "2", workloadRef("ReplicaSet", "revision", "r"))
	other.Namespace = "other"
	collector.addPod(&corev1.Pod{ObjectMeta: other, Spec: spec})
	var gaps []string
	out := collector.finish(t.Context(), client, "", map[string]int{}, func(resource string, err error) {
		if err != nil {
			gaps = append(gaps, resource)
		}
	})
	if !slices.Equal(gaps, []string{"deployments.apps"}) || len(out) != 3 {
		t.Fatal("partial list erased evidence or coverage gap")
	}
	if out[0].Kind != "pod" || len(out[0].Secrets) != 0 {
		t.Fatal("matched controller or TLS reference across namespaces")
	}
	for _, row := range out[1:] {
		if row.Kind != "replicaset" || row.Name != "revision" || !slices.Equal(row.Secrets, []string{"app-tls"}) {
			t.Fatal("lost known controller or TLS evidence")
		}
	}
}

func TestWorkloadCollectorUsesNoOptionalListsByDefault(t *testing.T) {
	client := fake.NewClientset()
	_, stats := discoverCluster(t.Context(), client, nil, dashboardConfig{Namespace: "shop"})
	if stats.workloads != nil {
		t.Fatal("unexpected workload inventory")
	}
	for _, action := range client.Actions() {
		if group := action.GetResource().Group; group == "apps" || group == "batch" {
			t.Fatal("optional API listed by default")
		}
	}
}
