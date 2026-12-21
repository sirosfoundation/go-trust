package static

import (
	"context"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/sirosfoundation/go-trust/pkg/registry/revocationtest"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
)

// revocationOff is for tests about other things than revocation: their
// certificates name no CRL or OCSP responder, which the default refuses.
var revocationOff = registry.RevocationSettings{Mode: rpcert.RevocationOff}

// revocationSettings checks in mode against p's endpoints.
func revocationSettings(p *revocationtest.PKI, mode string) registry.RevocationSettings {
	return registry.RevocationSettings{
		Mode: rpcert.RevocationMode(mode),
		Checker: registry.NewX509RevocationChecker(registry.X509RevocationCheckerConfig{
			AllowPrivateIPs: true,
			Now:             func() time.Time { return p.Now },
		}),
	}
}

// staticLeaf issues a verifier certificate from p for the static registries.
func staticLeaf(t *testing.T, p *revocationtest.PKI) func(cn string, crl bool) *x509.Certificate {
	return func(cn string, crl bool) *x509.Certificate {
		tmpl := &x509.Certificate{
			Subject:     pkix.Name{CommonName: cn},
			DNSNames:    []string{"verifier.example.com"},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		if crl {
			tmpl.CRLDistributionPoints = []string{p.CRLURL()}
		}
		return p.Issue(tmpl, revocationtest.Key(t), p.CA, p.CAKey)
	}
}

// staticRequest asks whether leaf may act as the whitelisted verifier.
func staticRequest(leaf *x509.Certificate) *authzen.EvaluationRequest {
	return &authzen.EvaluationRequest{
		Subject:  authzen.Subject{ID: "x509_san_dns:verifier.example.com"},
		Action:   &authzen.Action{Name: "credential-verifier"},
		Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(leaf.Raw)}},
	}
}

// newRevocationWhitelist is a whitelist registry that trusts p's CA.
func newRevocationWhitelist(p *revocationtest.PKI, mode string) *WhitelistRegistry {
	reg := NewWhitelistRegistry(WithWhitelistRevocation(revocationSettings(p, mode)), WithWhitelistConfig(WhitelistConfig{
		Lists:                  map[string][]string{"verifiers": {"x509_san_dns:verifier.example.com"}},
		Actions:                map[string]string{"credential-verifier": "verifiers"},
		TrustX509ViaSystemCA:   true,
		AdditionalTrustedRoots: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CA.Raw}))},
	}))
	_ = reg.Refresh(context.Background())
	return reg
}

// newRevocationSystemCertPool is a system cert pool registry over p's CA.
func newRevocationSystemCertPool(t *testing.T, p *revocationtest.PKI, mode string) *SystemCertPoolRegistry {
	reg, err := NewSystemCertPoolRegistry(SystemCertPoolConfig{Revocation: revocationSettings(p, mode)})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(p.CA)
	reg.certPool = pool
	return reg
}

func TestEvaluate_Revocation(t *testing.T) {
	p := revocationtest.New(t)
	newLeaf := staticLeaf(t, p)
	request := staticRequest

	t.Run("whitelist", func(t *testing.T) {
		revocationtest.RunRegistryCases(t, p, newLeaf, func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse {
			reg := newRevocationWhitelist(p, mode)
			resp, err := reg.Evaluate(context.Background(), request(leaf))
			if err != nil {
				t.Fatal(err)
			}
			return resp
		})
	})

	t.Run("systemcertpool", func(t *testing.T) {
		revocationtest.RunRegistryCases(t, p, newLeaf, func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse {
			reg := newRevocationSystemCertPool(t, p, mode)
			resp, err := reg.Evaluate(context.Background(), request(leaf))
			if err != nil {
				t.Fatal(err)
			}
			return resp
		})
	})
}

func TestEvaluate_RevocationReleasesTheLock(t *testing.T) {
	evaluator := func(t *testing.T, reg registry.TrustRegistry) func(*x509.Certificate) *authzen.EvaluationResponse {
		return func(leaf *x509.Certificate) *authzen.EvaluationResponse {
			resp, err := reg.Evaluate(context.Background(), staticRequest(leaf))
			if err != nil {
				t.Error(err)
			}
			return resp
		}
	}
	t.Run("whitelist", func(t *testing.T) {
		p := revocationtest.New(t)
		revocationtest.RunLockReleasedCase(t, p, staticLeaf(t, p), func(t *testing.T) (func(*x509.Certificate) *authzen.EvaluationResponse, *sync.RWMutex) {
			reg := newRevocationWhitelist(p, "warn")
			return evaluator(t, reg), &reg.mu
		})
	})
	t.Run("systemcertpool", func(t *testing.T) {
		p := revocationtest.New(t)
		revocationtest.RunLockReleasedCase(t, p, staticLeaf(t, p), func(t *testing.T) (func(*x509.Certificate) *authzen.EvaluationResponse, *sync.RWMutex) {
			reg := newRevocationSystemCertPool(t, p, "warn")
			return evaluator(t, reg), &reg.mu
		})
	})
}
