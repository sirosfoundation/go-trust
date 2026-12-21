package etsi

import (
	"context"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	"encoding/base64"
	"encoding/pem"
	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/sirosfoundation/go-trust/pkg/registry/revocationtest"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
	"os"
	"path/filepath"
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
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CA.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	revocationtest.RunRegistryCases(t, p, nil, func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse {
		reg, err := NewTSLRegistry(TSLConfig{Name: "revocation-test", CertBundle: bundle, Revocation: revocationSettings(p, mode)})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
			Subject:  authzen.Subject{Type: "key", ID: "https://rp.example.com"},
			Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(leaf.Raw)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	})
}

func TestEvaluate_RevocationReleasesTheLock(t *testing.T) {
	p := revocationtest.New(t)
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CA.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	revocationtest.RunLockReleasedCase(t, p, nil, func(t *testing.T) (func(*x509.Certificate) *authzen.EvaluationResponse, *sync.RWMutex) {
		reg, err := NewTSLRegistry(TSLConfig{Name: "revocation-test", CertBundle: bundle, Revocation: revocationSettings(p, "warn")})
		if err != nil {
			t.Fatal(err)
		}
		return func(leaf *x509.Certificate) *authzen.EvaluationResponse {
			resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
				Subject:  authzen.Subject{Type: "key", ID: "https://rp.example.com"},
				Resource: authzen.Resource{Type: "x5c", Key: []interface{}{base64.StdEncoding.EncodeToString(leaf.Raw)}},
			})
			if err != nil {
				t.Error(err)
			}
			return resp
		}, &reg.mu
	})
}
