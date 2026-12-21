package vical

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

// evaluateWithRevocation evaluates leaf, issued by the test CA listed in
// the VICAL.
func evaluateWithRevocation(t *testing.T, p *revocationtest.PKI, s registry.RevocationSettings, leaf *x509.Certificate) *authzen.EvaluationResponse {
	t.Helper()
	root, rootKey := generateCA(t, "Test VICAL Root")
	signer, signerKey := generateLeaf(t, root, rootKey, "Test VICAL Signer", 2)
	body := buildSignedVical(t, &VICAL{
		Version:          "1.0",
		VicalProvider:    "test-provider",
		Date:             time.Now().UTC().Format(time.RFC3339),
		CertificateInfos: []CertificateInfo{{Certificate: p.CA.Raw, SerialNumber: p.CA.SerialNumber, SKI: p.CA.SubjectKeyId, DocType: []string{"org.iso.18013.5.1.mDL"}}},
	}, signer, signerKey)
	mock := newMockVicalServer(t, body)
	t.Cleanup(mock.Close)
	reg, err := New(&Config{Revocation: s, VicalProviderURL: mock.URL(), VicalRootCertificatePEM: certPEM(root), AllowHTTP: true, AllowPrivateIPs: true})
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
}

func TestEvaluate_Revocation(t *testing.T) {
	p := revocationtest.New(t)
	good := p.Leaf("Good", true, false)
	revoked := p.Leaf("Revoked", true, false)
	p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{revoked}})
	checker := registry.NewX509RevocationChecker(registry.X509RevocationCheckerConfig{
		AllowPrivateIPs: true,
		Now:             func() time.Time { return p.Now },
	})
	settings := func(mode rpcert.RevocationMode) registry.RevocationSettings {
		return registry.RevocationSettings{Mode: mode, Checker: checker}
	}

	tests := []struct {
		name     string
		mode     rpcert.RevocationMode
		leaf     *x509.Certificate
		allowed  bool
		code     string
		noAnswer bool
		state    string
	}{
		{name: "absent setting, good", leaf: good, allowed: true, state: "good"},
		{name: "absent setting, revoked", leaf: revoked, allowed: true, state: "revoked"},
		{name: "absent setting, no revocation pointer", leaf: p.Leaf("Unpointed", false, false), allowed: true, state: "undetermined"},
		{name: "fail, no revocation pointer", mode: rpcert.RevocationFail, leaf: p.Leaf("Unpointed2", false, false), code: registry.DenyCodeRevocationUndetermined, noAnswer: true},
		{name: "fail, revoked", mode: rpcert.RevocationFail, leaf: revoked, code: registry.DenyCodeCertificateRevoked},
		{name: "warn, revoked", mode: rpcert.RevocationWarn, leaf: revoked, allowed: true, state: "revoked"},
		{name: "off, revoked", mode: rpcert.RevocationOff, leaf: revoked, allowed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := evaluateWithRevocation(t, p, settings(tt.mode), tt.leaf)
			if resp.Decision != tt.allowed {
				t.Fatalf("decision = %v, want %v: %+v", resp.Decision, tt.allowed, resp.Context)
			}
			reason := map[string]interface{}{}
			if resp.Context != nil && resp.Context.Reason != nil {
				reason = resp.Context.Reason
			}
			if tt.code != "" && reason["code"] != tt.code {
				t.Errorf("code = %v, want %s", reason["code"], tt.code)
			}
			if resp.CouldNotEvaluate() != tt.noAnswer {
				t.Errorf("CouldNotEvaluate = %v, want %v", resp.CouldNotEvaluate(), tt.noAnswer)
			}
			rev, _ := reason["revocation"].(map[string]interface{})
			switch {
			case tt.state != "" && (rev == nil || rev["state"] != tt.state):
				t.Errorf("reason.revocation = %v, want state %s", rev, tt.state)
			case tt.mode == rpcert.RevocationOff && rev != nil:
				t.Errorf("off reports reason.revocation = %v", rev)
			}
		})
	}
}

// With a cross-signed intermediate the chain verifies to two VICAL entries.
// The entry that authorises the docType is the trust point: a revoked
// intermediate on its path is not rescued by a good path to an entry for
// another docType.
func TestEvaluate_RevocationOnTheMatchedEntrysPath(t *testing.T) {
	p := revocationtest.New(t)
	other := revocationtest.New(t)
	leafCRL := revocationtest.New(t)
	interKey := revocationtest.Key(t)
	inter := func(dp string) *x509.Certificate {
		return &x509.Certificate{
			Subject:               pkix.Name{CommonName: "IACA Intermediate"},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			CRLDistributionPoints: []string{dp},
		}
	}
	viaP := p.Issue(inter(p.CRLURL()), interKey, p.CA, p.CAKey)
	viaOther := other.Issue(inter(other.CRLURL()), interKey, other.CA, other.CAKey)
	leaf := p.Issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "DS"},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		CRLDistributionPoints: []string{leafCRL.CRLURL()},
	}, revocationtest.Key(t), viaP, interKey)
	p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{viaP}})
	other.Publish(revocationtest.CRL{})
	leafCRL.Publish(revocationtest.CRL{Issuer: viaP, Signer: interKey})

	root, rootKey := generateCA(t, "Test VICAL Root")
	signer, signerKey := generateLeaf(t, root, rootKey, "Test VICAL Signer", 2)
	body := buildSignedVical(t, &VICAL{
		Version:       "1.0",
		VicalProvider: "test-provider",
		Date:          time.Now().UTC().Format(time.RFC3339),
		CertificateInfos: []CertificateInfo{
			{Certificate: p.CA.Raw, SerialNumber: p.CA.SerialNumber, DocType: []string{"org.iso.18013.5.1.mDL"}},
			{Certificate: other.CA.Raw, SerialNumber: other.CA.SerialNumber, DocType: []string{"org.example.other"}},
		},
	}, signer, signerKey)
	mock := newMockVicalServer(t, body)
	t.Cleanup(mock.Close)
	checker := registry.NewX509RevocationChecker(registry.X509RevocationCheckerConfig{
		AllowPrivateIPs: true,
		Now:             func() time.Time { return p.Now },
	})
	reg, err := New(&Config{
		Revocation:       registry.RevocationSettings{Mode: rpcert.RevocationFail, Checker: checker},
		VicalProviderURL: mock.URL(), VicalRootCertificatePEM: certPEM(root), AllowHTTP: true, AllowPrivateIPs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
		Resource: authzen.Resource{Type: "x5c", Key: []interface{}{certBase64(leaf), certBase64(viaP), certBase64(viaOther), certBase64(p.CA)}},
		Context:  map[string]interface{}{"doc_type": "org.iso.18013.5.1.mDL"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision {
		t.Fatalf("allowed through the other entry's path: %v", resp.Context.Reason)
	}
	if code := resp.Context.Reason["code"]; code != registry.DenyCodeCertificateRevoked {
		t.Fatalf("code = %v, want %s (%v)", code, registry.DenyCodeCertificateRevoked, resp.Context.Reason)
	}
}
