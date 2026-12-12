package inventory

import (
	"strconv"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// IdentitySources never reads a token or calls a provider. SPIRE and
// cert-manager APIs are optional. The caller handles missing API groups.
func IdentitySources() []Source {
	const cm = "cert-manager.io"
	const certificates = "certificates.k8s.io"
	const spire = "spire.spiffe.io"
	return []Source{
		{Version: "v1", Resource: "serviceaccounts", Inspect: serviceAccountRecords},
		{Group: cm, Version: "v1", Resource: "issuers", Inspect: func(u *unstructured.Unstructured) []Record { return issuerRecords(u, "issuer") }},
		{Group: cm, Version: "v1", Resource: "clusterissuers", Cluster: true, Inspect: func(u *unstructured.Unstructured) []Record { return issuerRecords(u, "clusterissuer") }},
		{Group: cm, Version: "v1", Resource: "certificaterequests", Inspect: func(u *unstructured.Unstructured) []Record { return requestRecords(u, "certificaterequest") }},
		{Group: certificates, Version: "v1", Resource: "podcertificaterequests", Inspect: func(u *unstructured.Unstructured) []Record { return requestRecords(u, "podcertificaterequest") }},
		{Group: certificates, Version: "v1", Resource: "certificatesigningrequests", Cluster: true, Inspect: func(u *unstructured.Unstructured) []Record { return requestRecords(u, "certificatesigningrequest") }},
		{Group: certificates, Version: "v1", Resource: "clustertrustbundles", Cluster: true, Inspect: trustRecords},
		{Group: spire, Version: "v1alpha1", Resource: "clusterspiffeids", Cluster: true, Inspect: spiffeRecords},
		{Group: spire, Version: "v1alpha1", Resource: "clusterfederatedtrustdomains", Cluster: true, Inspect: federationRecords},
	}
}

func serviceAccountRecords(u *unstructured.Unstructured) []Record {
	r := objectRecord("pki", "serviceaccount", u.GetNamespace(), u.GetName())
	r.Properties["Automount preference"] = "Unspecified"
	if mount, found, _ := unstructured.NestedBool(u.Object, "automountServiceAccountToken"); found {
		r.Properties["Automount preference"] = strconv.FormatBool(mount)
	}
	r.Properties["Certificate association"] = "Check PodCertificateRequests"
	return []Record{r}
}

func spiffeRecords(u *unstructured.Unstructured) []Record {
	r := objectRecord("pki", "clusterspiffeid", "", u.GetName())
	r.State = "configured"
	r.Properties["Identity provider"] = "SPIRE"
	r.Properties["SVID issuance"] = "Unverified"
	for _, key := range []string{"ttl", "jwtTtl"} {
		if _, ok, _ := unstructured.NestedFieldNoCopy(u.Object, "spec", key); ok {
			label := "X.509"
			if key == "jwtTtl" {
				label = "JWT"
			}
			r.Properties[label+" SVID lifetime"] = "Configured"
		}
	}
	return []Record{r}
}

func federationRecords(u *unstructured.Unstructured) []Record {
	r := objectRecord("pki", "clusterfederatedtrustdomain", "", u.GetName())
	r.State = "configured"
	r.Properties["Identity provider"] = "SPIRE"
	if profile := fieldText(u, "spec", "bundleEndpointProfile", "type"); profile == "https_web" || profile == "https_spiffe" {
		r.Properties["Bundle profile"] = profile
	}
	if fieldText(u, "spec", "trustDomainBundle") != "" {
		r.Properties["Federated bundle"] = "Referenced"
	}
	return []Record{r}
}
