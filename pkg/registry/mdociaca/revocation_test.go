package mdociaca

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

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
	mock := newMockIssuerServer(t, []*x509.Certificate{p.CA})
	t.Cleanup(mock.Close)
	revocationtest.RunRegistryCases(t, p, nil, func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse {
		reg, err := New(&Config{Revocation: revocationSettings(p, mode), AllowPrivateIPs: true, AllowHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
			Subject:  authzen.Subject{Type: "key", ID: mock.URL()},
			Resource: authzen.Resource{Type: "x5c", Key: []interface{}{certToBase64(leaf)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	})
}
