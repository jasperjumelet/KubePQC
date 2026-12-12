package main

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/assessment"
	"github.com/jasperjumelet/kubepqc/internal/evidence"
	"github.com/jasperjumelet/kubepqc/internal/publicpki"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var publicCertificateSources = []schema.GroupVersionResource{
	{Group: "certificates.k8s.io", Version: "v1", Resource: "certificatesigningrequests"},
	{Group: "certificates.k8s.io", Version: "v1", Resource: "clustertrustbundles"},
	{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"},
	{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingwebhookconfigurations"},
	{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "mutatingwebhookconfigurations"},
}

func collectPublicPKI(ctx context.Context, dyn dynamic.Interface, found []finding, listed map[string]int, record func(string, error)) ([]finding, []string) {
	var unavailable []string
	if dyn == nil {
		record("cluster-certificates", fmt.Errorf("dynamic API unavailable"))
		return found, nil
	}
	for _, gvr := range publicCertificateSources {
		key := gvr.GroupResource().String()
		err := pages(ctx, metav1.ListOptions{}, dyn.Resource(gvr).List, func(p *unstructured.UnstructuredList) string {
			listed[key] += len(p.Items)
			for i := range p.Items {
				for _, c := range publicpki.Inspect(gvr.Resource, &p.Items[i]) {
					f := finding{
						Source: "cluster-pki", Resource: evidence.Asset{Kind: c.Kind, Name: c.Name},
						Target:   c.Kind + "/" + c.Name + "/" + c.Component,
						Severity: "info", Classification: unknown,
						Reasons: []string{"Configured trust material. Active use and trust are unassessed"},
					}
					if c.Kind == "certificatesigningrequest" {
						f.Reasons = []string{"Issued certificate from CSR status. Deployment is unconfirmed"}
					}
					f.setCertificateInventory(c.Metadata)
					if len(f.CertificateChain) > 0 {
						a := assessment.AssessCertificateChain(assessment.CertificateChainInput{Certificates: f.CertificateChain, TrustValidation: assessment.TrustNotAssessed})
						f.CertificateChainAssessment = &a
					}
					f.markCertificateIssues(c.Incomplete)
					found = append(found, f)
				}
			}
			return p.GetContinue()
		})
		if apierrors.IsNotFound(err) {
			unavailable = append(unavailable, key+"/"+gvr.Version)
		} else {
			record(key, err)
		}
		if ctx.Err() != nil {
			break
		}
	}
	return found, unavailable
}

type certificateLink struct {
	certificateUse
	Served            string `json:"served,omitempty"`
	ServedFingerprint string `json:"servedFingerprint,omitempty"`
}

// Compare at Kubernetes timestamp precision. The two lists are not atomic.
func (u certificateLink) expiryDiffers(actual *time.Time) bool {
	return u.Kind == "certificate" && u.NotAfter != nil && actual != nil && u.NotAfter.Unix() != actual.Unix()
}

type certificateGap struct {
	certificateRef
	Reason string           `json:"reason"`
	Uses   []certificateUse `json:"uses"`
}

// Associate only an existing default inspection handshake for the same
// Ingress and exact TLS host. No new URL, Secret read or network probe.
func linkCertificates(found []finding, refs *certificateRefs, cfg dashboardConfig, issues []scanIssue) []certificateGap {
	type route struct{ source, host string }
	served := map[route]string{}
	for _, f := range found {
		if !strings.HasPrefix(f.Source, "ingress/") || f.TLSVersion == "" || len(f.CertificateChain) == 0 {
			continue
		}
		host, port, err := net.SplitHostPort(f.Target)
		if err == nil && port == "443" && host != "" && !strings.Contains(host, "*") {
			served[route{f.Source, strings.ToLower(host)}] = f.CertificateChain[0].Fingerprint
		}
	}
	observed := map[certificateRef]bool{}
	for i := range found {
		f := &found[i]
		if f.Source != "tls-secret" {
			continue
		}
		asset := kubernetesAsset("secret", f.Target)
		ref := certificateRef{Namespace: asset.Namespace, Name: asset.Name}
		observed[ref] = true
		for _, u := range refs.consumers(ref.Namespace, ref.Name) {
			link := certificateLink{certificateUse: u}
			if u.Kind == "ingress" {
				link.Served = "unknown"
				id := served[route{"ingress/" + u.Namespace + "/" + u.Name, strings.ToLower(u.Host)}]
				if id != "" && len(f.CertificateChain) > 0 && f.CertificateChain[0].Fingerprint != "" {
					link.ServedFingerprint = id
					link.Served = "different"
					if id == f.CertificateChain[0].Fingerprint {
						link.Served = "match"
					}
				}
			}
			f.CertificateUses = append(f.CertificateUses, link)
		}
	}
	var gaps []certificateGap
	for _, ref := range refs.declared() {
		if observed[ref] {
			continue
		}
		reason := "not-listed"
		if !cfg.Scan.IncludeSecrets || len(cfg.SecretNamespaces) > 0 && !slices.Contains(cfg.SecretNamespaces, ref.Namespace) {
			reason = "outside-scope"
		} else {
			for _, issue := range issues {
				if issue.Resource == "secrets" && (issue.Namespace == "" || issue.Namespace == ref.Namespace) {
					reason = "list-failed"
					break
				}
			}
		}
		gaps = append(gaps, certificateGap{certificateRef: ref, Reason: reason, Uses: refs.consumers(ref.Namespace, ref.Name)})
	}
	return gaps
}
