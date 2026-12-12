package main

import (
	"strings"
	"time"

	"github.com/jasperjumelet/kubepqc/internal/assessment"
	"github.com/jasperjumelet/kubepqc/internal/certinventory"
	"github.com/jasperjumelet/kubepqc/internal/evidence"
	"github.com/jasperjumelet/kubepqc/internal/inventory"
	reportcontract "github.com/jasperjumelet/kubepqc/internal/report"
	"github.com/jasperjumelet/kubepqc/internal/standards"
	"github.com/jasperjumelet/kubepqc/internal/tlsprobe"
)

type classification string

const (
	quantumVulnerable  classification = "Quantum-Vulnerable"
	hybridReady        classification = "Hybrid-Ready"
	hybridRequired     classification = "Hybrid-Required"
	pqcReady           classification = "PQC-Ready"
	unknown            classification = "Unknown"
	managedCertificate classification = "Managed-Certificate"
	meshObserved       classification = "Mesh-Observed"
)

// inventoryDetails is additive. TLS fields retain their original semantics.
type inventoryDetails struct {
	Version      string                      `json:"version"`
	Domain       string                      `json:"domain"`
	Component    string                      `json:"component,omitempty"`
	State        string                      `json:"state"`
	Properties   map[string]string           `json:"properties,omitempty"`
	Algorithms   []string                    `json:"algorithms,omitempty"`
	Certificates []inventory.NodeCertificate `json:"certificates,omitempty"`
	actions      []string
}

type finding struct {
	TLSSamples                []tlsprobe.Sample `json:"tlsSamples,omitempty"`
	CertificateType           string            `json:"certificateType,omitempty"`
	CertificateClassification string            `json:"certificateClassification,omitempty"`
	Inventory                 *inventoryDetails `json:"inventory,omitempty"`
	Resource                  evidence.Asset    `json:"resource"`
	PQC                       pqcAssessment     `json:"pqc"`
	NegotiatedGroup           string            `json:"negotiatedGroup,omitempty"`
	PureKEMProbeGroup         string            `json:"pureKemProbeGroup,omitempty"`
	HybridProbeGroup          string            `json:"hybridProbeGroup,omitempty"`
	CertificateIncomplete     bool              `json:"certificateIncomplete,omitempty"`
	ManagedReady              string            `json:"managedReady,omitempty"`
	Target                    string            `json:"target"`
	Source                    string            `json:"source"`
	Classification            classification    `json:"classification"`
	TLSVersion                string            `json:"tlsVersion,omitempty"`
	CipherSuite               string            `json:"cipherSuite,omitempty"`
	// CertificateAlgorithm and CertificateBits are retained for report-schema
	// compatibility. New consumers should use the independent public-key and
	// signature inventory fields below.
	CertificateAlgorithm              string                                 `json:"certificateAlgorithm,omitempty"`
	CertificateBits                   int                                    `json:"certificateBits,omitempty"`
	CertificatePublicKeyAlgorithm     string                                 `json:"certificatePublicKeyAlgorithm,omitempty"`
	CertificatePublicKeyOID           string                                 `json:"certificatePublicKeyOid,omitempty"`
	CertificatePublicKeyFamily        string                                 `json:"certificatePublicKeyFamily,omitempty"`
	CertificatePublicKeyStatus        certinventory.Status                   `json:"certificatePublicKeyStatus,omitempty"`
	CertificatePublicKeyRecognition   certinventory.Recognition              `json:"certificatePublicKeyRecognition,omitempty"`
	CertificatePublicKeyX509Support   certinventory.X509ValidationSupport    `json:"certificatePublicKeyX509ValidationSupport,omitempty"`
	CertificatePublicKeyNISTStandards []standards.Reference                  `json:"certificatePublicKeyNistStandards,omitempty"`
	CertificateSignatureAlgorithm     string                                 `json:"certificateSignatureAlgorithm,omitempty"`
	CertificateSignatureOID           string                                 `json:"certificateSignatureOid,omitempty"`
	CertificateSignatureFamily        string                                 `json:"certificateSignatureFamily,omitempty"`
	CertificateSignatureStatus        certinventory.Status                   `json:"certificateSignatureStatus,omitempty"`
	CertificateSignatureRecognition   certinventory.Recognition              `json:"certificateSignatureRecognition,omitempty"`
	CertificateSignatureX509Support   certinventory.X509ValidationSupport    `json:"certificateSignatureX509ValidationSupport,omitempty"`
	CertificateSignatureNISTStandards []standards.Reference                  `json:"certificateSignatureNistStandards,omitempty"`
	CertificateSignatureVerification  certinventory.Verification             `json:"certificateSignatureVerification,omitempty"`
	CertificateChain                  []certinventory.ChainEntry             `json:"certificateChain,omitempty"`
	CertificateChainAssessment        *assessment.CertificateChainAssessment `json:"certificateChainAssessment,omitempty"`
	CertificateIssuer                 string                                 `json:"certificateIssuer,omitempty"`
	CertificateSubject                string                                 `json:"certificateSubject,omitempty"`
	CertificateNotBefore              *time.Time                             `json:"certificateNotBefore,omitempty"`
	CertificateExpiresAt              *time.Time                             `json:"certificateExpiresAt,omitempty"`
	CertTrusted                       *bool                                  `json:"certTrusted,omitempty"`
	HybridKEXSupported                *bool                                  `json:"hybridKexSupported,omitempty"`
	HybridKEXNISTStandards            []standards.Reference                  `json:"hybridKexNistStandards,omitempty"`
	ClassicalKEXFallback              *bool                                  `json:"classicalKexFallback,omitempty"`
	TLS12Fallback                     *bool                                  `json:"tls12Fallback,omitempty"`
	HybridKEXRequired                 *bool                                  `json:"hybridKexRequired,omitempty"`
	OpenPorts                         []int                                  `json:"openPorts,omitempty"`
	HasPort443                        bool                                   `json:"hasPort443,omitempty"`
	Severity                          string                                 `json:"severity"`
	ErrorCategory                     string                                 `json:"errorCategory,omitempty"`
	Reasons                           []string                               `json:"reasons"`
	// Evidence holds the normalized raw observations behind this legacy finding.
	// The existing fields remain for report compatibility while consumers migrate
	// to the versioned evidence contract.
	Evidence []evidence.Observation `json:"evidence,omitempty"`
}

// setCertificateInventory centralizes the report schema mapping so TLS probes
// and TLS Secret inspection describe certificate algorithms identically.
func (f *finding) setCertificateInventory(metadata certinventory.Metadata) {
	f.CertificateType = metadata.CertificateType
	f.CertificateClassification = metadata.Classification
	f.CertificateAlgorithm = metadata.Signature.Name
	f.CertificateBits = metadata.PublicKeyBits
	f.CertificatePublicKeyAlgorithm = metadata.PublicKey.Name
	f.CertificatePublicKeyOID = metadata.PublicKey.OID
	f.CertificatePublicKeyFamily = metadata.PublicKey.Family
	f.CertificatePublicKeyStatus = metadata.PublicKey.Status
	f.CertificatePublicKeyRecognition = metadata.PublicKey.Recognition
	f.CertificatePublicKeyX509Support = metadata.PublicKey.X509ValidationSupport
	f.CertificatePublicKeyNISTStandards = metadata.PublicKey.NISTStandards
	f.CertificateSignatureAlgorithm = metadata.Signature.Name
	f.CertificateSignatureOID = metadata.Signature.OID
	f.CertificateSignatureFamily = metadata.Signature.Family
	f.CertificateSignatureStatus = metadata.Signature.Status
	f.CertificateSignatureRecognition = metadata.Signature.Recognition
	f.CertificateSignatureX509Support = metadata.Signature.X509ValidationSupport
	f.CertificateSignatureNISTStandards = metadata.Signature.NISTStandards
	f.CertificateSignatureVerification = metadata.SignatureVerification
	f.CertificateChain = metadata.Chain
	f.CertificateIssuer = metadata.Issuer
	f.CertificateSubject = metadata.Subject
	if !metadata.NotBefore.IsZero() {
		notBefore := metadata.NotBefore
		f.CertificateNotBefore = &notBefore
	}
	if !metadata.NotAfter.IsZero() {
		notAfter := metadata.NotAfter
		f.CertificateExpiresAt = &notAfter
	}
}

type podPortSummary struct {
	Target     string `json:"target"`
	Source     string `json:"source"`
	OpenPorts  []int  `json:"openPorts"`
	HasPort443 bool   `json:"hasPort443"`
}

type scanScope struct {
	ExtendedInventory   bool     `json:"extendedInventory,omitempty"`
	IncludeConfigMaps   bool     `json:"includeConfigMaps,omitempty"`
	IncludeOpaque       bool     `json:"includeOpaque,omitempty"`
	Imports             bool     `json:"imports,omitempty"`
	NodeSnapshots       bool     `json:"nodeSnapshots,omitempty"`
	Namespace           string   `json:"namespace"`
	IncludeSecrets      bool     `json:"includeSecrets"`
	SecretNamespaces    []string `json:"secretNamespaces,omitempty"`
	IncludePodEndpoints bool     `json:"includePodEndpoints"`
	Kubernetes          bool     `json:"kubernetes"`
	ClusterDomain       string   `json:"clusterDomain,omitempty"`
}

type namespaceScore struct {
	Score     *int      `json:"score"`
	Readiness readiness `json:"readiness"`
}
type report struct {
	NamespaceReadiness map[string]namespaceScore `json:"namespaceReadiness"`
	Scope              scanScope                 `json:"scope"`
	AssessmentVersion  string                    `json:"assessmentVersion"`
	SchemaVersion      string                    `json:"schemaVersion"`
	EvidenceVersion    string                    `json:"evidenceVersion"`
	GeneratedAt        time.Time                 `json:"generatedAt"`
	NISTCatalogVersion string                    `json:"nistCatalogVersion"`
	// Score is the Hybrid KEX readiness score for assessed, live TLS paths.
	// It is nil when no such path was assessed; zero would incorrectly imply
	// that a cluster with no TLS targets is known to be unready.
	Score         *int             `json:"score"`
	Readiness     readiness        `json:"readiness"`
	Summary       summary          `json:"summary"`
	PortOverview  []podPortSummary `json:"portOverview,omitempty"`
	Pod443Targets []podPortSummary `json:"pod443Targets,omitempty"`
	Findings      []finding        `json:"findings"`
	Scan          scanStats        `json:"scan"`
}

func newReport() report {
	return report{
		SchemaVersion:   reportcontract.SchemaVersion,
		EvidenceVersion: evidence.ContractVersion,
	}
}

// readiness makes the scope and completeness of Score explicit. Inventory
// records (Secrets, cert-manager, mesh enrollment, and open ports) are never
// included in this calculation.
type readiness struct {
	EligiblePaths          int `json:"eligiblePaths"`
	AssessedPaths          int `json:"assessedPaths"`
	UnassessedPaths        int `json:"unassessedPaths"`
	CoveragePercent        int `json:"coveragePercent"`
	HybridRequiredPaths    int `json:"hybridRequiredPaths"`
	HybridAvailablePaths   int `json:"hybridAvailablePaths"`
	HybridNotObservedPaths int `json:"hybridNotObservedPaths"`
}

type summary struct {
	PQCReady            int `json:"pqcReady"`
	HybridReady         int `json:"hybridReady"`
	HybridRequired      int `json:"hybridRequired"`
	QuantumVulnerable   int `json:"quantumVulnerable"`
	Unknown             int `json:"unknown"`
	ManagedCertificates int `json:"managedCertificates"`
	MeshObserved        int `json:"meshObserved"`
}

type endpointList []string

func (e *endpointList) String() string { return strings.Join(*e, ",") }
func (e *endpointList) Set(value string) error {
	*e = append(*e, value)
	return nil
}
