package static

import (
	"context"
	"crypto/x509"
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

func TestEvaluate_Revocation(t *testing.T) {
	p := revocationtest.New(t)
	newLeaf := func(cn string, crl bool) *x509.Certificate {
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
	request := func(leaf *x509.Certificate) *authzen.EvaluationRequest {
		return &authzen.EvaluationRequest{
			Subject:  authzen.Subject{ID: "x509_san_dns:verifier.example.com"},
			Action:   &authzen.Action{Name: "credential-verifier"},
			Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(leaf.Raw)}},
		}
	}

	t.Run("whitelist", func(t *testing.T) {
		revocationtest.RunRegistryCases(t, p, newLeaf, func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse {
			reg := NewWhitelistRegistry(WithWhitelistRevocation(revocationSettings(p, mode)), WithWhitelistConfig(WhitelistConfig{
				Lists:                  map[string][]string{"verifiers": {"x509_san_dns:verifier.example.com"}},
				Actions:                map[string]string{"credential-verifier": "verifiers"},
				TrustX509ViaSystemCA:   true,
				AdditionalTrustedRoots: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CA.Raw}))},
			}))
			_ = reg.Refresh(context.Background())
			resp, err := reg.Evaluate(context.Background(), request(leaf))
			if err != nil {
				t.Fatal(err)
			}
			return resp
		})
	})

	t.Run("systemcertpool", func(t *testing.T) {
		revocationtest.RunRegistryCases(t, p, newLeaf, func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse {
			reg, err := NewSystemCertPoolRegistry(SystemCertPoolConfig{Revocation: revocationSettings(p, mode)})
			if err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			pool.AddCert(p.CA)
			reg.certPool = pool
			resp, err := reg.Evaluate(context.Background(), request(leaf))
			if err != nil {
				t.Fatal(err)
			}
			return resp
		})
	})
}
