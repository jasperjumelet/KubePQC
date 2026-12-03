package main

import (
	"strings"
	"time"
)

type classification string

const (
	quantumVulnerable        classification = "Quantum-Vulnerable"
	hybridReady              classification = "Hybrid-Ready"
	hybridRequired           classification = "Hybrid-Required"
	pqcReady                 classification = "PQC-Ready"
	unknown                  classification = "Unknown"
	managedCertificate       classification = "Managed-Certificate"
	meshObserved             classification = "Mesh-Observed"
	nodeTransportClassical   classification = "Node-Transport-Classical"
	nodeTransportNotDetected classification = "Node-Transport-Not-Detected"
	workloadMutualAuth       classification = "Workload-Mutual-Auth-Observed"
)

type finding struct {
	Target               string         `json:"target"`
	Source               string         `json:"source"`
	Classification       classification `json:"classification"`
	TLSVersion           string         `json:"tlsVersion,omitempty"`
	CipherSuite          string         `json:"cipherSuite,omitempty"`
	CertificateAlgorithm string         `json:"certificateAlgorithm,omitempty"`
	CertificateBits      int            `json:"certificateBits,omitempty"`
	CertificateExpiresAt *time.Time     `json:"certificateExpiresAt,omitempty"`
	CertTrusted          *bool          `json:"certTrusted,omitempty"`
	HybridKEXSupported   *bool          `json:"hybridKexSupported,omitempty"`
	ClassicalKEXFallback *bool          `json:"classicalKexFallback,omitempty"`
	TLS12Fallback        *bool          `json:"tls12Fallback,omitempty"`
	HybridKEXRequired    *bool          `json:"hybridKexRequired,omitempty"`
	OpenPorts            []int          `json:"openPorts,omitempty"`
	HasPort443           bool           `json:"hasPort443,omitempty"`
	Severity             string         `json:"severity"`
	Reasons              []string       `json:"reasons"`
}

type podPortSummary struct {
	Target     string `json:"target"`
	Source     string `json:"source"`
	OpenPorts  []int  `json:"openPorts"`
	HasPort443 bool   `json:"hasPort443"`
}

type report struct {
	GeneratedAt   time.Time        `json:"generatedAt"`
	Score         int              `json:"score"`
	Summary       summary          `json:"summary"`
	PortOverview  []podPortSummary `json:"portOverview,omitempty"`
	Pod443Targets []podPortSummary `json:"pod443Targets,omitempty"`
	Findings      []finding        `json:"findings"`
}

type summary struct {
	PQCReady                 int `json:"pqcReady"`
	HybridReady              int `json:"hybridReady"`
	HybridRequired           int `json:"hybridRequired"`
	QuantumVulnerable        int `json:"quantumVulnerable"`
	Unknown                  int `json:"unknown"`
	ManagedCertificates      int `json:"managedCertificates"`
	MeshObserved             int `json:"meshObserved"`
	NodeTransportClassical   int `json:"nodeTransportClassical"`
	NodeTransportNotDetected int `json:"nodeTransportNotDetected"`
	WorkloadMutualAuth       int `json:"workloadMutualAuth"`
}

type endpointList []string

func (e *endpointList) String() string { return strings.Join(*e, ",") }
func (e *endpointList) Set(value string) error {
	*e = append(*e, value)
	return nil
}
