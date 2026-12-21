package lote

import (
	"context"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	"encoding/base64"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/sirosfoundation/go-trust/pkg/registry/revocationtest"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
)

// revocationOff is for tests about other things than revocation: their
// certificates name no CRL or OCSP responder, which the default reports.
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
	path := writeLoTE(t, t.TempDir(), "lote.json", minimalLoTE("SE", x509Entity("https://ca.example.com", p.CA)))
	key := func(leaf *x509.Certificate) []interface{} {
		return []interface{}{base64.StdEncoding.EncodeToString(leaf.Raw), base64.StdEncoding.EncodeToString(p.CA.Raw)}
	}
	for _, subject := range []string{"https://ca.example.com", "https://unlisted.example.com"} {
		t.Run(subject, func(t *testing.T) {
			revocationtest.RunRegistryCases(t, p, nil, func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse {
				reg, err := New(Config{Sources: []string{path}, Revocation: revocationSettings(p, mode)})
				if err != nil {
					t.Fatal(err)
				}
				resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
					Subject:  authzen.Subject{Type: "key", ID: subject},
					Resource: authzen.Resource{Type: "x5c", ID: subject, Key: key(leaf)},
				})
				if err != nil {
					t.Fatal(err)
				}
				return resp
			})
		})
	}
}

func TestEvaluate_RevocationReleasesTheLock(t *testing.T) {
	for _, subject := range []string{"https://ca.example.com", "https://unlisted.example.com"} {
		t.Run(subject, func(t *testing.T) {
			p := revocationtest.New(t)
			path := writeLoTE(t, t.TempDir(), "lote.json", minimalLoTE("SE", x509Entity("https://ca.example.com", p.CA)))
			revocationtest.RunLockReleasedCase(t, p, nil, func(t *testing.T) (func(*x509.Certificate) *authzen.EvaluationResponse, *sync.RWMutex) {
				reg, err := New(Config{Sources: []string{path}, Revocation: revocationSettings(p, "warn")})
				if err != nil {
					t.Fatal(err)
				}
				return func(leaf *x509.Certificate) *authzen.EvaluationResponse {
					resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
						Subject: authzen.Subject{Type: "key", ID: subject},
						Resource: authzen.Resource{Type: "x5c", ID: subject, Key: []interface{}{
							base64.StdEncoding.EncodeToString(leaf.Raw), base64.StdEncoding.EncodeToString(p.CA.Raw),
						}},
					})
					if err != nil {
						t.Error(err)
					}
					return resp
				}, &reg.mu
			})
		})
	}
}
