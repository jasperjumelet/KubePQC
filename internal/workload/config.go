package workload

import (
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// Only exact, known configuration tokens are retained. Nothing dereferences
// environment sources, expands variables or interprets shell command strings.
func (in Inspector) configuration(c *corev1.Container, volumes map[string]volume) (config, secrets []string) {
	labels := map[string]bool{}
	names := map[string]bool{}
	for _, mount := range c.VolumeMounts {
		v, ok := volumes[mount.Name]
		if !ok || mount.SubPathExpr != "" {
			continue
		}
		for _, cert := range v.certs {
			if mount.SubPath == "" || cert.path == mount.SubPath || strings.HasPrefix(cert.path, mount.SubPath+"/") {
				names[cert.secret] = true
			}
		}
		for _, hint := range v.hints {
			labels[hint] = true
		}
	}
	for _, p := range []*corev1.Probe{c.ReadinessProbe, c.LivenessProbe, c.StartupProbe} {
		if p != nil && p.HTTPGet != nil && p.HTTPGet.Scheme == corev1.URISchemeHTTPS {
			labels["HTTPS health check"] = true
		}
	}
	record := func(name, value string) {
		if len(value) == 0 || len(value) > 512 {
			return
		}
		switch name {
		case "JWT_ALGORITHM", "JWT_ALG", "JWT_SIGNING_ALG", "JWT_SIGNING_ALGORITHM", "--jwt-algorithm", "--jwt-signing-algorithm", "--oidc-signing-algs":
			for token := range strings.SplitSeq(value, ",") {
				alg := strings.ToUpper(strings.TrimSpace(token))
				switch alg {
				case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "HS256", "HS384", "HS512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
					labels["JWT "+alg] = true
				case "EDDSA":
					labels["JWT EdDSA"] = true
				}
			}
		case "TLS_MIN_VERSION", "TLS_MAX_VERSION", "TLS_VERSION", "--tls-min-version", "--tls-max-version":
			which := ""
			switch name {
			case "TLS_MIN_VERSION", "--tls-min-version":
				which = " minimum"
			case "TLS_MAX_VERSION", "--tls-max-version":
				which = " maximum"
			}
			if version := tlsVersion(value); version != "" {
				labels["TLS "+version+which] = true
			}
		case "MTLS_MODE", "--mtls-mode":
			switch strings.ToLower(value) {
			case "required", "strict":
				labels["mTLS required"] = true
			case "optional", "permissive":
				labels["mTLS optional"] = true
			case "disabled", "disable":
				labels["mTLS disabled"] = true
			}
		case "TLS_CURVES", "--tls-curves", "--tls-curve-preferences":
			for token := range strings.SplitSeq(value, ",") {
				switch curve := strings.TrimSpace(token); curve {
				case "X25519", "P256", "P384", "P521", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024":
					labels["TLS group "+curve] = true
				}
			}
		case "NODE_TLS_REJECT_UNAUTHORIZED":
			if value == "0" {
				labels["Node.js peer verification disabled"] = true
			}
		case "SSH_KEX_ALGORITHMS", "SSH_KEXALGORITHMS", "--ssh-kex-algorithms":
			if !in.SSH {
				return
			}
			for token := range strings.SplitSeq(value, ",") {
				switch alg := strings.TrimSpace(token); alg {
				case "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512":
					labels["SSH KEX "+alg] = true
				}
			}
		}
	}
	for _, env := range c.Env {
		if env.ValueFrom == nil && !strings.HasPrefix(env.Name, "--") {
			record(env.Name, env.Value)
		}
	}
flags:
	for _, tokens := range [][]string{c.Command, c.Args} {
		for i, tok := range tokens {
			if tok == "--" {
				break flags
			}
			if !strings.HasPrefix(tok, "--") {
				continue
			}
			name, value, ok := strings.Cut(tok, "=")
			if !ok && i+1 < len(tokens) {
				value = tokens[i+1]
			}
			record(name, value)
		}
	}
	return slices.Sorted(maps.Keys(labels)), slices.Sorted(maps.Keys(names))
}

func tlsVersion(value string) string {
	switch strings.ToLower(value) {
	case "1.0", "tls1.0", "tlsv1.0", "versiontls10":
		return "1.0"
	case "1.1", "tls1.1", "tlsv1.1", "versiontls11":
		return "1.1"
	case "1.2", "tls1.2", "tlsv1.2", "versiontls12":
		return "1.2"
	case "1.3", "tls1.3", "tlsv1.3", "versiontls13":
		return "1.3"
	}
	return ""
}
