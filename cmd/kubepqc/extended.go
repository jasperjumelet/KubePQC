package main

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/jasperjumelet/kubepqc/internal/bominput"
	"github.com/jasperjumelet/kubepqc/internal/nodeinventory"
	"github.com/jasperjumelet/kubepqc/internal/workload"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type workloadReview struct {
	PodServices []podServices        `json:"podServices,omitempty"`
	Policies    []meshPolicy         `json:"policies,omitempty"`
	Version     string               `json:"version"`
	Containers  []workload.Container `json:"containers"`
	Images      []bominput.Inventory `json:"images"`
}

type nodeReview struct {
	Version string               `json:"version"`
	Items   []nodeinventory.Node `json:"items"`
}

func validateInventoryFlags(discover bool, ns string, workloads, ssh, nodes bool, bomDir, nodeDir string) error {
	switch {
	case nodes && (!discover || ns != ""):
		return errors.New("--node-inventory requires cluster-wide discovery")
	case workloads && !discover:
		return errors.New("--workloads requires Kubernetes discovery")
	case ssh && !workloads && !nodes:
		return errors.New("--ssh-inventory requires --workloads or --node-inventory")
	case bomDir != "" && !workloads:
		return errors.New("--bom-dir requires --workloads")
	case nodeDir != "" && !nodes:
		return errors.New("--node-dir requires --node-inventory")
	}
	return nil
}

// Store one bounded projection per digest. An image tag cannot identify a BOM.
func enrichWorkloads(containers []workload.Container, cfg dashboardConfig, issues *[]scanIssue) *workloadReview {
	r := &workloadReview{Version: "workloads/v1", Containers: containers, Images: []bominput.Inventory{}}
	if r.Containers == nil {
		r.Containers = []workload.Container{}
	}
	if cfg.BOMDir == "" {
		return r
	}
	allowed := map[string]bool{}
	for _, c := range containers {
		if c.Digest != "" {
			allowed[c.Digest] = true
		}
	}
	images, err := bominput.Load(cfg.BOMDir, allowed)
	if err != nil {
		*issues = append(*issues, scanIssue{"image BOMs", "Some inputs were unreadable, invalid or exceeded the import limits", cfg.Namespace})
	}
	for _, im := range images {
		if allowed[im.Digest] {
			r.Images = append(r.Images, im)
		}
	}
	return r
}

func readNodes(ctx context.Context, client kubernetes.Interface, cfg dashboardConfig, listed map[string]int, record func(string, error)) *nodeReview {
	r := &nodeReview{Version: "nodes/v1", Items: []nodeinventory.Node{}}
	err := pages(ctx, metav1.ListOptions{}, client.CoreV1().Nodes().List, func(p *corev1.NodeList) string {
		listed["nodes"] += len(p.Items)
		for i := range p.Items {
			r.Items = append(r.Items, nodeinventory.Project(&p.Items[i]))
		}
		return p.GetContinue()
	})
	record("nodes", err)
	slices.SortFunc(r.Items, func(a, b nodeinventory.Node) int { return strings.Compare(a.Name, b.Name) })
	if cfg.NodeDir != "" {
		record("node evidence", nodeinventory.Enrich(cfg.NodeDir, r.Items, cfg.SSHInventory))
	}
	return r
}
