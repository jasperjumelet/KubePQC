package inventory

import (
	"fmt"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
)

// All three registration objects are cluster-scoped. The scanner inspects
// their trust inputs without following webhook URLs or loading Secrets.
func controlPlaneSources() []Source {
	const admission = "admissionregistration.k8s.io"
	return []Source{
		{Group: admission, Version: "v1", Resource: "validatingwebhookconfigurations", Cluster: true, Inspect: admissionHooks("validatingwebhookconfiguration")},
		{Group: admission, Version: "v1", Resource: "mutatingwebhookconfigurations", Cluster: true, Inspect: admissionHooks("mutatingwebhookconfiguration")},
		{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices", Cluster: true, Inspect: apiRegistration},
	}
}

func admissionHooks(kind string) func(*unstructured.Unstructured) []Record {
	return func(u *unstructured.Unstructured) []Record {
		var rows []Record
		hooks := policyFields(u.Object).list("webhooks")
		for i, raw := range hooks {
			p := newPolicyRecord("control-plane", kind, "", u.GetName(), fmt.Sprintf("Webhook #%d", i+1))
			if i >= 256 || len(rows) >= 512 {
				p.Properties["Inspection"] = "Limit reached"
				p.action("Check remaining webhook entries separately because the inspection limit was reached")
				return append(rows, p.Record)
			}
			hook, _ := raw.(map[string]any)
			w := policyFields(hook)
			p.enum("Failure policy", w.text("failurePolicy"), "Fail", "Ignore")
			client := w.object("clientConfig")
			switch {
			case client.object("service") != nil && client.text("url") == "":
				p.note("Webhook target", "Service")
				serviceReference(&p, client.object("service"))
			case client.text("url") != "" && client.object("service") == nil:
				p.note("Webhook target", "URL")
				p.action("Verify the webhook URL certificate and protocol with its operator")
			default:
				p.action("Review the missing or ambiguous admission webhook target")
			}
			rows = append(rows, controlTrust(p, client.text("caBundle"))...)
		}
		if len(rows) == 0 {
			p := newPolicyRecord("control-plane", kind, "", u.GetName(), "Admission registration")
			p.Properties["Webhooks"] = "None"
			return []Record{p.Record}
		}
		return rows
	}
}

func apiRegistration(u *unstructured.Unstructured) []Record {
	o := policyFields(u.Object)
	p := newPolicyRecord("control-plane", "apiservice", "", u.GetName(), "API aggregation")
	o.each("status.conditions", func(c policyFields) {
		if c.text("type") == "Available" {
			p.enum("Reported availability", c.text("status"), "True", "False", "Unknown")
		}
	})
	if o.at("spec.service") == nil {
		p.note("Route", "Local API server")
		return []Record{p.Record}
	}
	p.note("Route", "Aggregated Service")
	serviceReference(&p, o.object("spec.service"))
	p.flag("Skip TLS verification", o.at("spec.insecureSkipTLSVerify"))
	if p.Properties["Skip TLS verification"] == "true" {
		p.action("Restore peer verification for the aggregated API with an appropriate trusted CA")
	}
	return controlTrust(p, o.text("spec.caBundle"))
}

// Record a complete, validated Service reference or none at all. The
// configured port defaults to 443. Do not retain URL paths or authorities.
func serviceReference(p *policyRecord, service policyFields) {
	name, ns := service.text("name"), service.text("namespace")
	port := int64(443)
	switch value := service.at("port").(type) {
	case nil:
	case int64:
		port = value
	case int32:
		port = int64(value)
	case float64:
		port = int64(value)
		if float64(port) != value {
			port = 0
		}
	default:
		port = 0
	}
	if len(validation.IsDNS1123Label(ns)) != 0 || len(validation.IsDNS1123Label(name)) != 0 || port < 1 || port > 65535 {
		p.action("Check the namespace, name and port of the configured Service")
		return
	}
	p.note("Service namespace", ns)
	p.note("Service name", name)
	p.note("Service port", strconv.FormatInt(port, 10))
}

func controlTrust(p policyRecord, encoded string) []Record {
	p.Properties["Live TLS"] = "Not assessed by this registration"
	if encoded == "" {
		p.Properties["CA bundle"] = "No custom CA supplied"
		return []Record{p.Record}
	}
	p.note("CA bundle", "Supplied")
	b := publicBundles{base: p.Record}
	b.addEncoded(encoded)
	return withControlCertificates(p.Record, &b)
}

// Preserve the parent row, even when a bundle is malformed. A bundle only
// describes trust inputs, never the identity actually served by the peer.
func withControlCertificates(parent Record, b *publicBundles) []Record {
	rows := []Record{parent}
	for _, r := range b.records() {
		r.Component = parent.Component + " / " + r.Component
		rows = append(rows, r)
	}
	return rows
}

// The well-known ConfigMap exposes authentication delegation trust anchors.
// Restrict these records to their canonical namespace and key names.
func extensionTrustRecords(cm *corev1.ConfigMap) []Record {
	if cm.Namespace != "kube-system" || cm.Name != "extension-apiserver-authentication" {
		return nil
	}
	var rows []Record
	for _, item := range []struct{ name, label string }{
		{"client-ca-file", "API client authentication CA"},
		{"requestheader-client-ca-file", "API front proxy CA"},
	} {
		if raw := cm.Data[item.name]; raw != "" {
			p := newPolicyRecord("control-plane", "configmap", cm.Namespace, cm.Name, item.label)
			p.note("CA bundle", "Supplied")
			b := publicBundles{base: p.Record}
			b.addRequired([]byte(raw))
			rows = append(rows, withControlCertificates(p.Record, &b)...)
		}
	}
	return rows
}
