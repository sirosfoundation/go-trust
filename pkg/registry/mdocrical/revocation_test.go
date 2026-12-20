package mdocrical

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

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
	root, rootKey := generateCA(t, "Test RICAL Root")
	signer, signerKey := generateLeaf(t, root, rootKey, "Test RICAL Signer", 2)
	mock := newMockRicalServer(t, buildSignedRical(t, &RICAL{
		Version:          "1.0",
		Provider:         "test-provider",
		Date:             time.Now().UTC().Format(time.RFC3339),
		Type:             "org.iso.18013.5.1.reader_authentication",
		CertificateInfos: []RICALCertificateInfo{{Certificate: p.CA.Raw, SerialNumber: p.CA.SerialNumber, SKI: p.CA.SubjectKeyId, IsTrustAnchor: true}},
	}, signer, signerKey))
	t.Cleanup(mock.Close)
	revocationtest.RunRegistryCases(t, p, nil, func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse {
		reg, err := New(&Config{Revocation: revocationSettings(p, mode), RicalProviderURL: mock.URL(), RicalRootCertificatePEM: certPEM(root), AllowHTTP: true, AllowPrivateIPs: true})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
			Resource: authzen.Resource{Type: "x5c", Key: []interface{}{certBase64(leaf), certBase64(p.CA)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	})
}

// With a cross-signed intermediate the chain verifies along two paths;
// revocation is checked only on the path whose entry governs the trust
// constraints.
func TestResolveCertificateInfo_OnePathForRevocation(t *testing.T) {
	p := revocationtest.New(t)
	other := revocationtest.New(t)
	interKey := revocationtest.Key(t)
	interTmpl := func() *x509.Certificate {
		return &x509.Certificate{
			Subject:               pkix.Name{CommonName: "Reader Intermediate"},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
	}
	viaP := p.Issue(interTmpl(), interKey, p.CA, p.CAKey)
	viaOther := p.Issue(interTmpl(), interKey, other.CA, other.CAKey)
	leaf := p.Issue(&x509.Certificate{Subject: pkix.Name{CommonName: "Reader"}, KeyUsage: x509.KeyUsageDigitalSignature}, revocationtest.Key(t), viaP, interKey)

	infos := []RICALCertificateInfo{
		{Certificate: p.CA.Raw, IsTrustAnchor: true},
		{Certificate: other.CA.Raw, IsTrustAnchor: true},
	}
	_, _, _, paths, err := resolveCertificateInfo([]*x509.Certificate{leaf, viaP, viaOther}, infos, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 {
		t.Fatalf("got %d paths, want the governing one", len(paths))
	}
}
