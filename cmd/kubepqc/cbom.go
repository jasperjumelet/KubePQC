package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/bominput"
	"github.com/jasperjumelet/kubepqc/internal/cbom"
	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/workload"
	"k8s.io/apimachinery/pkg/util/validation"
)

func (d *dashboard) downloadCBOM(w http.ResponseWriter, req *http.Request) {
	var ns *string
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid query", http.StatusBadRequest)
		return
	}
	for name, values := range q {
		if len(values) != 1 || name != "namespace" && name != "id" && name != "at" {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
	}
	if q.Has("namespace") {
		name := q.Get("namespace")
		if name != "_unscoped" && len(validation.IsDNS1123Label(name)) != 0 {
			http.Error(w, "invalid namespace", http.StatusBadRequest)
			return
		}
		if name == "_unscoped" {
			name = ""
		}
		ns = &name
	}
	var r report
	if q.Has("id") {
		id, err := strconv.ParseInt(q.Get("id"), 10, 64)
		if err != nil || id < 1 || d.store == nil {
			http.NotFound(w, req)
			return
		}
		raw, err := d.store.Load(req.Context(), id)
		if err != nil || json.Unmarshal(raw, &r) != nil {
			http.NotFound(w, req)
			return
		}
	} else {
		current := d.latest.Load()
		if current == nil {
			http.Error(w, "scan pending", 503)
			return
		}
		r = current.report
	}
	// A background refresh must never substitute a newer scan for a reviewed one.
	if at := q.Get("at"); at != "" && at != r.GeneratedAt.Format(time.RFC3339Nano) {
		http.Error(w, "report changed, refresh and retry", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="kubepqc.cdx.json"`)
	_ = json.NewEncoder(w).Encode(buildCBOM(r, ns))
}

func buildCBOM(r report, namespace *string) cbom.Document {
	g := cbom.New()
	includes := func(ns string) bool { return namespace == nil || ns == *namespace }
	secrets := map[certificateRef]string{}
	services := map[string][]string{}
	partial := len(r.Scan.CertificateGaps) > 0 || len(r.Scan.Issues) > 0 || r.Scan.Canceled > 0 || len(r.Scan.Unavailable) > 0
	for _, f := range r.Findings {
		a := f.Resource
		if !includes(a.Namespace) {
			continue
		}
		if f.CertificateIncomplete || (isEligibleTLSPath(f) && f.TLSVersion == "") {
			partial = true
		}
		if len(f.CertificateChain) == 0 && f.TLSVersion == "" {
			continue
		}
		state := "inventory-only"
		if f.TLSVersion != "" {
			state = "negotiated"
		}
		id := f.Source + "\x00" + f.Target
		asset := g.Add(id, cbom.Component{Type: "application", Name: f.Target, Properties: cbom.Properties("source", f.Source, "namespace", a.Namespace, "kind", a.Kind, "evidence", state)})
		if a.Kind == "service" {
			id := a.Namespace + "/" + a.Name
			services[id] = append(services[id], asset)
		}
		if f.Source == "tls-secret" {
			secrets[certificateRef{Namespace: a.Namespace, Name: a.Name}] = asset
		}
		if f.TLSVersion != "" {
			g.Link(asset, g.Protocol(f.TLSVersion), g.Algorithm(f.NegotiatedGroup, ""), g.Algorithm(f.CipherSuite, ""))
		}
		// An offered chain is evidence of association, not proof of trust.
		for _, c := range f.CertificateChain {
			if c.Fingerprint == "" {
				partial = true
				continue
			}
			g.Link(asset, addCertificate(g, c))
		}
	}
	if r.Workloads != nil {
		for _, policy := range r.Workloads.Policies {
			if !includes(policy.Namespace) {
				continue
			}
			name := policy.Namespace + "/" + policy.Kind + "/" + policy.Name
			g.Add("policy/"+name, cbom.Component{Type: "application", Name: name, Properties: cbom.Properties("evidence", "configured", "namespace", policy.Namespace, "meshPolicy", policy.Kind, "mtlsMode", policy.Mode)})
		}
		images := map[string]bominput.Inventory{}
		for _, im := range r.Workloads.Images {
			images[im.Digest] = im
		}
		selected := map[string][]string{}
		for _, link := range r.Workloads.PodServices {
			if includes(link.Namespace) {
				selected[link.Namespace+"/"+link.Pod] = link.Services
			}
		}
		emitted := map[string]bool{}
		for _, c := range r.Workloads.Containers {
			if !includes(c.Namespace) {
				continue
			}
			ref := addContainer(g, c, secrets)
			for _, name := range selected[c.Namespace+"/"+c.Pod] {
				svc := c.Namespace + "/" + name
				// A selector establishes a possible backend, never the serving replica.
				svcRef := g.Add("service/"+svc, cbom.Component{Type: "application", Name: "service/" + svc, Properties: cbom.Properties("source", "service-selector", "namespace", c.Namespace, "evidence", "configured")})
				g.Link(svcRef, ref)
				for _, path := range services[svc] {
					g.Link(path, svcRef)
				}
			}
			if c.Digest == "" {
				if c.Pod != "" {
					partial = true
				}
				continue
			}
			img := g.Add(c.Digest, cbom.Component{Type: "container", Name: c.Digest, Hashes: cbom.Hashes(c.Digest), Properties: cbom.Properties("evidence", "inventory-only")})
			g.Link(ref, img)
			if emitted[c.Digest] {
				continue
			}
			emitted[c.Digest] = true
			im, ok := images[c.Digest]
			if !ok {
				if r.Scope.BOMInventory {
					partial = true
				}
				continue
			}
			for _, lib := range im.Libraries {
				g.Link(img, g.Library(lib.Name, lib.Version))
			}
			for _, name := range im.Algorithms {
				g.Link(img, g.Algorithm(name, ""))
			}
			for _, name := range im.Protocols {
				g.Link(img, g.Protocol(name))
			}
			for _, h := range im.CertificateDigests {
				hash := strings.TrimPrefix(h, "sha256:")
				if len(cbom.Hashes(hash)) > 0 {
					cert := g.Add("x509/"+hash, cbom.Component{Type: "cryptographic-asset", Name: "X.509 " + hash, Hashes: cbom.Hashes(hash), Crypto: map[string]any{"assetType": "certificate"}})
					g.Link(img, cert)
				}
			}
		}
	}
	if r.Nodes != nil && includes("") {
		for _, n := range r.Nodes.Items {
			ref := g.Add(n.Name, cbom.Component{Type: "device", Name: n.Name, Properties: cbom.Properties("source", "node", "evidence", "inventory-only", "os", n.OS, "runtime", n.Runtime)})
			for _, pkg := range n.Packages {
				g.Link(ref, g.Library(pkg.Name, pkg.Version))
			}
			if n.SSH != nil {
				policy := g.Add("sshd/"+n.Name, cbom.Component{Type: "application", Name: "SSH on " + n.Name, Properties: cbom.Properties("source", "supplied-sshd", "evidence", "configured")})
				g.Link(ref, policy)
				g.Link(policy, g.Protocol("SSH"))
				for _, alg := range n.SSH.KEX {
					g.Link(policy, g.Algorithm(alg, ""))
				}
				for _, alg := range n.SSH.HostKeyAlgorithms {
					g.Link(policy, g.Algorithm(alg, "signature"))
				}
			}
		}
	}
	scope := r.Scope.Namespace
	if namespace != nil {
		scope = *namespace
		if scope == "" {
			scope = "_unscoped"
		}
	}
	return g.Document(r.GeneratedAt, cbom.Properties("export", "cbom/v1", "namespace", scope, "scanHasGaps", strconv.FormatBool(partial),
		"workloads", strconv.FormatBool(r.Workloads != nil), "bomImport", strconv.FormatBool(r.Scope.BOMInventory), "assessment", r.AssessmentVersion,
		"catalog", r.NISTCatalogVersion, "coverage", "Observed metadata only. Dependencies include declarations and inventory. No runtime, trust or completeness guarantee."))
}

func addCertificate(g *cbom.Graph, c certinventory.ChainEntry) string {
	p := map[string]any{"certificateFormat": "X.509"}
	if c.NotBefore != nil {
		p["notValidBefore"] = c.NotBefore
	}
	if c.NotAfter != nil {
		p["notValidAfter"] = c.NotAfter
	}
	sig := g.Algorithm(c.Signature.Name, "signature")
	if sig != "" {
		p["signatureAlgorithmRef"] = sig
	}
	key := ""
	if c.SPKISHA256 != "" {
		alg := g.Algorithm(c.PublicKey.Name, "")
		info := map[string]any{"type": "public-key"}
		if alg != "" {
			info["algorithmRef"] = alg
		}
		if c.PublicKeyBits > 0 {
			info["size"] = c.PublicKeyBits
		}
		key = g.Add("spki/"+c.SPKISHA256, cbom.Component{Type: "cryptographic-asset", Name: "Public key " + c.SPKISHA256, Hashes: cbom.Hashes(c.SPKISHA256), Crypto: map[string]any{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": info}})
		g.Link(key, alg)
		p["subjectPublicKeyRef"] = key
	}
	cert := g.Add("x509/"+c.Fingerprint, cbom.Component{Type: "cryptographic-asset", Name: "X.509 " + c.Fingerprint, Hashes: cbom.Hashes(c.Fingerprint),
		Crypto: map[string]any{"assetType": "certificate", "certificateProperties": p}, Properties: cbom.Properties("profile", c.Classification, "role", c.CertificateType)})
	g.Link(cert, sig, key)
	return cert
}

func addContainer(g *cbom.Graph, c workload.Container, secrets map[certificateRef]string) string {
	group := strings.Join([]string{c.Namespace, c.Kind, c.Name}, "/")
	parent := g.Add("workload/"+group, cbom.Component{Type: "application", Name: group, Properties: cbom.Properties("namespace", c.Namespace, "kind", c.Kind)})
	source := "template"
	if c.Pod != "" {
		source = "pod/" + c.Pod
	}
	name := fmt.Sprintf("%s/%s/%s/%s", group, source, c.Role, c.Container)
	props := cbom.Properties("namespace", c.Namespace, "container", c.Container, "status", c.Status, "image", c.Image, "digestSource", c.DigestSource, "meshHint", c.Mesh, "evidence", string(c.State))
	for _, setting := range c.Config {
		props = append(props, cbom.Properties("configured", setting)...)
	}
	ref := g.Add("container/"+name, cbom.Component{Type: "container", Name: name, Properties: props})
	g.Link(parent, ref)
	for _, secret := range c.Secrets {
		g.Link(ref, secrets[certificateRef{Namespace: c.Namespace, Name: secret}])
	}
	for _, setting := range c.Config {
		switch {
		case strings.HasPrefix(setting, "JWT "):
			g.Link(ref, g.Algorithm(strings.TrimPrefix(setting, "JWT "), ""))
		case strings.HasPrefix(setting, "SSH KEX "):
			g.Link(ref, g.Protocol("SSH"), g.Algorithm(strings.TrimPrefix(setting, "SSH KEX "), ""))
		case strings.HasPrefix(setting, "TLS group "):
			g.Link(ref, g.Protocol("TLS"), g.Algorithm(strings.TrimPrefix(setting, "TLS group "), ""))
		case strings.HasPrefix(setting, "TLS "):
			g.Link(ref, g.Protocol("TLS"))
		}
	}
	return ref
}
