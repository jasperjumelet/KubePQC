// Package workload projects Pod specs and status onto non-secret, local
// evidence. It has no client, filesystem or registry access.
package workload

import (
	"regexp"
	"slices"
	"strings"

	"github.com/jasperjumelet/kubepqc/internal/evidence"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Container is a single Pod container or a declared template, never a guess
// that the template is running. The enclosing report supplies the scan time.
type Container struct {
	Namespace    string         `json:"namespace"`
	Kind         string         `json:"kind"`
	Name         string         `json:"name"`
	Pod          string         `json:"pod,omitempty"`
	Container    string         `json:"container"`
	Role         string         `json:"role"`
	Status       string         `json:"status"`
	Image        string         `json:"image,omitempty"`
	Digest       string         `json:"digest,omitempty"`
	DigestSource string         `json:"digestSource,omitempty"`
	Mesh         string         `json:"mesh,omitempty"`
	SSH          bool           `json:"ssh,omitempty"`
	Secrets      []string       `json:"secrets,omitempty"`
	Config       []string       `json:"config,omitempty"`
	State        evidence.State `json:"state"`
}

type Inspector struct {
	SSH bool
	// HasTLSSecret looks up only TLS Secrets already listed for this scan.
	HasTLSSecret func(namespace, name string) bool
}

func (in Inspector) Pod(p *corev1.Pod) []Container {
	base := Container{Kind: "pod", Namespace: p.Namespace, Name: p.Name, Pod: p.Name, Status: "unknown"}
	return in.inspect(base, &p.Spec, &p.Status)
}

func (in Inspector) Template(kind, namespace, name string, spec *corev1.PodSpec) []Container {
	return in.inspect(Container{Kind: kind, Namespace: namespace, Name: name, Status: "template"}, spec, nil)
}

func (in Inspector) inspect(base Container, spec *corev1.PodSpec, status *corev1.PodStatus) []Container {
	mounts := in.volumeIndex(base.Namespace, spec.Volumes)
	rows := make([]Container, 0, len(spec.Containers)+len(spec.InitContainers)+len(spec.EphemeralContainers))
	// A stale status entry in a different role must not supply a digest.
	statuses := map[string]*corev1.ContainerStatus{}
	add := func(c *corev1.Container, role string) {
		row := base
		row.Container, row.Role = c.Name, role
		var id string
		if s := statuses[c.Name]; s != nil {
			id = s.ImageID
			switch {
			case s.State.Running != nil:
				row.Status = "running"
			case s.State.Waiting != nil:
				row.Status = "waiting"
			case s.State.Terminated != nil:
				row.Status = "terminated"
			}
		}
		row.Image, row.Digest, row.DigestSource = image(c.Image, id)
		row.Mesh = meshProxy(c.Name, row.Image)
		row.Config, row.Secrets = in.configuration(c, mounts)
		if in.SSH {
			row.SSH = slices.ContainsFunc(row.Config, func(hint string) bool { return strings.HasPrefix(hint, "SSH KEX ") })
			for _, port := range c.Ports {
				if (port.Protocol == "" || port.Protocol == corev1.ProtocolTCP) && (port.ContainerPort == 22 || port.Name == "ssh" || port.Name == "sshd" || port.Name == "sftp") {
					row.SSH = true
				}
			}
		}
		row.State = evidence.InventoryOnly
		if len(row.Config) > 0 || len(row.Secrets) > 0 {
			row.State = evidence.Configured
		}
		rows = append(rows, row)
	}
	collectStatus := func(entries []corev1.ContainerStatus) {
		clear(statuses)
		for i := range entries {
			statuses[entries[i].Name] = &entries[i]
		}
	}
	if status != nil {
		collectStatus(status.ContainerStatuses)
	}
	for i := range spec.Containers {
		add(&spec.Containers[i], "app")
	}
	if status != nil {
		collectStatus(status.InitContainerStatuses)
	}
	for i := range spec.InitContainers {
		c := &spec.InitContainers[i]
		role := "init"
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			role = "sidecar"
		}
		add(c, role)
	}
	if status != nil {
		collectStatus(status.EphemeralContainerStatuses)
	}
	for i := range spec.EphemeralContainers {
		add((*corev1.Container)(&spec.EphemeralContainers[i].EphemeralContainerCommon), "ephemeral")
	}
	return rows
}

func meshProxy(name, image string) string {
	for _, hint := range []string{name, image} {
		switch hint {
		case "istio-proxy", "proxyv2":
			return "Istio"
		case "linkerd-proxy":
			return "Linkerd"
		case "envoy", "envoyproxy":
			return "Envoy"
		case "kuma-dp":
			return "Kuma"
		case "consul-dataplane":
			return "Consul"
		}
	}
	return ""
}

var (
	digestPattern = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	// Drop untrusted registry data, URL-like references, arbitrary tags and paths.
	refPattern = regexp.MustCompile(`^(?:[a-zA-Z0-9._-]+(?::[0-9]{1,5})?/)*(?:[a-z0-9][a-z0-9._-]{0,127})(?::[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127})?$`)
)

func imageRef(ref string) (leaf, digest string) {
	if len(ref) > 1024 {
		return "", ""
	}
	name, hash, hasHash := strings.Cut(ref, "@")
	if !refPattern.MatchString(name) || hasHash && !digestPattern.MatchString(hash) {
		return "", ""
	}
	leaf, _, _ = strings.Cut(name[strings.LastIndexByte(name, '/')+1:], ":")
	return leaf, hash
}

func image(ref, id string) (name, digest, source string) {
	name, pin := imageRef(ref)
	// A runtime ID can denote the image configuration rather than the
	// manifest. Prefer an explicit runtime repo digest, then a spec pin.
	for _, scheme := range []string{"docker-pullable://", "docker://", "containerd://", "cri-o://"} {
		if after, ok := strings.CutPrefix(id, scheme); ok {
			id = after
			break
		}
	}
	if _, hash := imageRef(id); hash != "" {
		return name, hash, "image-id"
	}
	if pin != "" {
		return name, pin, "pinned"
	}
	if digestPattern.MatchString(id) {
		return name, id, "runtime-id"
	}
	return name, "", ""
}

type certificateMount struct {
	secret string
	path   string
}

type volume struct {
	certs []certificateMount
	hints []string
}

func (in Inspector) volumeIndex(ns string, volumes []corev1.Volume) map[string]volume {
	index := map[string]volume{}
	for _, v := range volumes {
		var item volume
		addSecret := func(name string, items []corev1.KeyToPath) {
			if len(validation.IsDNS1123Subdomain(name)) != 0 {
				return
			}
			if len(items) == 0 && in.HasTLSSecret != nil && in.HasTLSSecret(ns, name) {
				item.certs = append(item.certs, certificateMount{name, corev1.TLSCertKey})
			}
			for _, key := range items {
				if key.Key == corev1.TLSCertKey {
					item.certs = append(item.certs, certificateMount{name, key.Path})
				}
			}
		}
		if v.Secret != nil {
			addSecret(v.Secret.SecretName, v.Secret.Items)
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				switch {
				case src.Secret != nil:
					addSecret(src.Secret.Name, src.Secret.Items)
				case src.ClusterTrustBundle != nil:
					item.hints = append(item.hints, "Projected cluster trust bundle")
				case src.PodCertificate != nil:
					item.hints = append(item.hints, "Projected Pod certificate")
				}
			}
		}
		if v.CSI != nil {
			switch v.CSI.Driver {
			case "csi.spiffe.io", "csi-driver-spiffe", "spiffe.csi.cert-manager.io":
				item.hints = append(item.hints, "SPIFFE CSI volume")
			case "secrets-store.csi.k8s.io":
				item.hints = append(item.hints, "Secrets Store CSI volume")
			}
		}
		if len(item.certs) > 0 || len(item.hints) > 0 {
			index[v.Name] = item
		}
	}
	return index
}
