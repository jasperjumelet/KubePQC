package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// Local import is for a dedicated reviewed folder, never a container socket,
// private registry or remote checkout. Ignore symlinks, device files, credentials
// and private repository state. Both bytes and output cardinality are bounded.
func Artifacts(ctx context.Context, dir string) (records []Record, inspected, skipped int) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, 0, 1
	}
	defer root.Close()
	const maxFile = 16 << 20
	const maxTotal = 128 << 20
	const maxOutput = 5000
	visited, total := 0, 0
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, walkErr error) error {
		visited++
		if ctx.Err() != nil || visited > 20000 || total >= maxTotal || len(records) >= maxOutput {
			skipped++
			return fs.SkipAll
		}
		if walkErr != nil {
			skipped++
			return nil
		}
		if name == "." {
			return nil
		}
		base := strings.ToLower(path.Base(name))
		if d.IsDir() {
			if strings.Count(name, "/") > 15 {
				skipped++
				return fs.SkipDir
			}
			if strings.HasPrefix(base, ".") || base == "node_modules" || base == "vendor" || base == "secrets" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasPrefix(base, ".env") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") || base == "kubeconfig" || base == "id_rsa" || base == "id_ed25519" {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFile {
			skipped++
			return nil
		}
		if total+int(info.Size()) > maxTotal {
			skipped++
			return fs.SkipAll
		}
		file, err := root.Open(name)
		if err != nil {
			skipped++
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
		file.Close()
		total += len(data)
		if err != nil || len(data) > maxFile {
			skipped++
			return nil
		}
		items, ok, err := readArtifact(name, data)
		if err != nil {
			skipped++
			return nil
		}
		if ok {
			inspected++
			if len(records)+len(items) > maxOutput {
				skipped++
				return fs.SkipAll
			}
			records = append(records, items...)
		}
		return nil
	})
	if err != nil {
		skipped++
	}
	return
}

func readArtifact(name string, data []byte) ([]Record, bool, error) {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".flow.json") {
		r, err := readFlow(data, time.Now().UTC())
		if err != nil {
			return nil, true, err
		}
		return []Record{r}, true, nil
	}
	if strings.HasSuffix(lower, ".usage.json") {
		r, err := readUsage(data, time.Now().UTC())
		if err != nil {
			return nil, true, err
		}
		return []Record{r}, true, nil
	}
	rows, ok, err := SupplyRecords(name, data)
	// Only bind files explicitly placed under a top-level image digest.
	// A dependency name, tag, repository or observed pod name is insufficient.
	if match := imageDir.FindStringSubmatch(name); match != nil {
		for _, row := range rows {
			if row.Kind != "sbom" {
				row.Properties["Declared image digest"] = "sha256:" + match[1]
			}
		}
	}
	return rows, ok, err
}

var imageDir = regexp.MustCompile("^sha256-([a-f0-9]{64})/")
var errDocument = errors.New("invalid or unsupported evidence document")

// A flow is a single observer-reported hop. It never sets a TLS readiness
// flag, asserts a handshake by this scanner or generalizes to a mesh.
type flow struct {
	Version                                              string
	Hop                                                  string
	Namespace, Source, Destination, DestinationNamespace string
	ObservedAt                                           time.Time
	TLS, Group, Observer                                 string
	MutualTLS, PeerVerified                              *bool
}

func readFlow(data []byte, now time.Time) (Record, error) {
	var f flow
	if decodeObservation(data, &f) != nil || f.Version != "kubepqc.flow/v1" || f.ObservedAt.IsZero() || now.Sub(f.ObservedAt) > 24*time.Hour || f.ObservedAt.After(now.Add(time.Minute)) {
		return Record{}, errDocument
	}
	for _, v := range []string{f.Namespace, f.DestinationNamespace} {
		if v != "" && len(validation.IsDNS1123Label(v)) != 0 {
			return Record{}, errDocument
		}
	}
	for _, v := range []string{f.Source, f.Destination} {
		if len(validation.IsDNS1123Subdomain(v)) != 0 {
			return Record{}, errDocument
		}
	}
	switch f.Hop {
	case "pod-to-pod", "pod-to-service", "service-to-service", "ingress-to-pod", "external-to-ingress", "apiserver-to-kubelet", "apiserver-to-etcd", "mesh", "egress":
	default:
		return Record{}, errDocument
	}
	switch f.Observer {
	case "envoy", "istio", "linkerd", "cilium", "opentelemetry", "application", "gateway", "other":
	default:
		return Record{}, errDocument
	}
	r := objectRecord("network", "flow", f.Namespace, f.Source)
	r.Component = f.Destination
	if f.DestinationNamespace != "" {
		r.Component = f.DestinationNamespace + "/" + f.Destination
	}
	r.Properties = map[string]string{"Hop": f.Hop, "Destination": r.Component, "Observer": f.Observer, "Observed at": f.ObservedAt.UTC().Format(time.RFC3339), "Evidence": "Imported observation of one hop"}
	switch f.TLS {
	case "TLS 1.2", "TLS 1.3", "plaintext", "unknown":
	default:
		return Record{}, errDocument
	}
	if (f.TLS == "plaintext" || f.TLS == "unknown") && (f.Group != "" || f.MutualTLS != nil && *f.MutualTLS || f.PeerVerified != nil && *f.PeerVerified) {
		return Record{}, errDocument
	}
	r.Properties["Reported transport"] = f.TLS
	posture := "Unknown"
	switch f.Group {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		if f.TLS != "TLS 1.3" {
			return Record{}, errDocument
		}
		posture = "Hybrid"
	case "MLKEM1024":
		if f.TLS != "TLS 1.3" {
			return Record{}, errDocument
		}
		posture = "Post-quantum"
	case "X25519", "P-256", "P-384", "P-521", "ECDHE", "DHE", "RSA":
		posture = "Classical"
	case "":
	default:
		return Record{}, errDocument
	}
	if f.Group != "" {
		r.Algorithms = []string{f.Group}
	}
	r.Properties["Reported key exchange"] = posture
	if f.TLS == "plaintext" {
		r.Actions = append(r.Actions, "Review the unencrypted hop and its data protection policy")
	} else if posture == "Classical" {
		r.Actions = append(r.Actions, "Check hybrid support at both ends of this hop")
	} else if posture == "Unknown" {
		r.Actions = append(r.Actions, "Collect the selected key exchange group for this hop")
	}
	for key, v := range map[string]*bool{"mTLS": f.MutualTLS, "Peer verified": f.PeerVerified} {
		r.Properties[key] = "Unknown"
		if v != nil {
			r.Properties[key] = fmt.Sprint(*v)
		}
	}
	if f.PeerVerified != nil && !*f.PeerVerified {
		r.Actions = append(r.Actions, "Review peer identity verification on this connection")
	}
	return r, nil
}

func decodeObservation(data []byte, v any) error {
	if len(data) > 4096 {
		return errDocument
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return errDocument
	}
	return nil
}

// Operator-supplied runtime observations are independent of probes and
// installed library evidence. Record exactly one operation per sample.
type usage struct {
	Version, Namespace, Pod, Container, Operation, Algorithm, Observer string
	ObservedAt                                                         time.Time
}

func readUsage(data []byte, now time.Time) (Record, error) {
	var u usage
	if decodeObservation(data, &u) != nil || u.Version != "kubepqc.usage/v1" || u.ObservedAt.IsZero() || now.Sub(u.ObservedAt) > 24*time.Hour || u.ObservedAt.After(now.Add(time.Minute)) || len(validation.IsDNS1123Label(u.Namespace)) != 0 || len(validation.IsDNS1123Label(u.Container)) != 0 || len(validation.IsDNS1123Subdomain(u.Pod)) != 0 {
		return Record{}, errDocument
	}
	switch u.Operation {
	case "encrypt", "decrypt", "sign", "verify", "key-exchange", "digest", "derive":
	default:
		return Record{}, errDocument
	}
	switch u.Observer {
	case "opentelemetry", "application", "provider":
	default:
		return Record{}, errDocument
	}
	a := Algorithms(u.Algorithm)
	if len(a) != 1 || a[0] != u.Algorithm {
		return Record{}, errDocument
	}
	r := objectRecord("workloads", "runtime", u.Namespace, u.Pod)
	r.Component = u.Container
	r.Algorithms = a
	r.Properties = map[string]string{"Operation": u.Operation, "Observer": u.Observer, "Observed at": u.ObservedAt.UTC().Format(time.RFC3339), "Evidence": "Imported runtime observation"}
	return r, nil
}
