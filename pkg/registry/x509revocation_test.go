package registry

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry/revocationtest"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

func newRevPKI(t *testing.T) *revocationtest.PKI { return revocationtest.New(t) }

func checkerFor(p *revocationtest.PKI) *X509RevocationChecker {
	return NewX509RevocationChecker(X509RevocationCheckerConfig{
		AllowPrivateIPs: true,
		Now:             func() time.Time { return p.Now },
	})
}

func TestParseRevocationMode(t *testing.T) {
	m, err := ParseRevocationMode("")
	require.NoError(t, err)
	assert.Equal(t, rpcert.RevocationWarn, m, "an absent setting is warn")
	for _, s := range []string{"off", "warn", "fail"} {
		m, err := ParseRevocationMode(s)
		require.NoError(t, err)
		assert.Equal(t, rpcert.RevocationMode(s), m)
	}
	for _, s := range []string{"Fail", "deny", "best-effort", " "} {
		_, err := ParseRevocationMode(s)
		assert.Error(t, err, s)
	}
	assert.Equal(t, rpcert.RevocationWarn, RevocationSettings{}.mode())
	assert.Equal(t, rpcert.RevocationFail, RevocationSettings{Mode: "bogus"}.mode())
}

func TestCheckCRL(t *testing.T) {
	ctx := context.Background()
	t.Run("good", func(t *testing.T) {
		p := newRevPKI(t)
		leaf := p.Leaf("DS", true, false)
		p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{p.Leaf("DS", true, false)}})
		r := checkerFor(p).Check(ctx, leaf, p.CA)
		assert.Equal(t, rpcert.RevocationGood, r.State, r.Detail)
		assert.Equal(t, "crl", r.Source)
	})
	t.Run("revoked", func(t *testing.T) {
		p := newRevPKI(t)
		leaf := p.Leaf("DS", true, false)
		p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{leaf}})
		r := checkerFor(p).Check(ctx, leaf, p.CA)
		assert.Equal(t, rpcert.RevocationRevoked, r.State)
	})
	t.Run("revoked on an out-of-date CRL", func(t *testing.T) {
		p := newRevPKI(t)
		leaf := p.Leaf("DS", true, false)
		p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{leaf}, ThisUpdate: p.Now.Add(-3 * time.Hour), NextUpdate: p.Now.Add(-2 * time.Hour)})
		assert.Equal(t, rpcert.RevocationRevoked, checkerFor(p).Check(ctx, leaf, p.CA).State)
	})

	// A certificate whose issuer named no revocation source has nothing to
	// be revoked through: good, with source "none".
	t.Run("no distribution point or responder", func(t *testing.T) {
		p := newRevPKI(t)
		r := checkerFor(p).Check(ctx, p.Leaf("DS", false, false), p.CA)
		assert.Equal(t, rpcert.RevocationGood, r.State)
		assert.Equal(t, RevocationSourceNone, r.Source)
		assert.NotEmpty(t, r.Detail)
	})

	// A source this checker cannot fetch is still a source: the certificate
	// may be revoked there, so it is undetermined, not good (#314 review).
	t.Run("only sources this checker cannot fetch", func(t *testing.T) {
		p := newRevPKI(t)
		// A distribution point that gives only a cRLIssuer, which the parser
		// skips: DistributionPoint { cRLIssuer [2] { [6] URI } }.
		uri, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte("http://ca.example/")})
		require.NoError(t, err)
		issuerNames, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: uri})
		require.NoError(t, err)
		dp, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: issuerNames})
		require.NoError(t, err)
		dps, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: dp})
		require.NoError(t, err)

		for name, tmpl := range map[string]*x509.Certificate{
			"ldap CRL distribution point":       {CRLDistributionPoints: []string{"ldap://ldap.example/cn=CA?certificateRevocationList"}},
			"ldap OCSP responder":               {OCSPServer: []string{"ldap://ocsp.example/"}},
			"cRLIssuer-only distribution point": {ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: dps}}},
		} {
			tmpl.Subject = pkix.Name{CommonName: "DS"}
			tmpl.KeyUsage = x509.KeyUsageDigitalSignature
			leaf := p.Issue(tmpl, revocationtest.Key(t), p.CA, p.CAKey)
			require.Empty(t, rpcert.CRLDistributionPoints(leaf), name)
			require.Empty(t, rpcert.OCSPResponders(leaf), name)
			r := checkerFor(p).Check(ctx, leaf, p.CA)
			assert.Equal(t, rpcert.RevocationUndetermined, r.State, name)
			assert.Empty(t, r.Source, name)
		}
	})

	undetermined := map[string]func(t *testing.T, p *revocationtest.PKI) *x509.Certificate{
		"unreachable": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			p.Publish(revocationtest.CRL{})
			p.SetCRLStatus(http.StatusServiceUnavailable)
			return p.Leaf("DS", true, false)
		},
		"out of date": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			p.Publish(revocationtest.CRL{ThisUpdate: p.Now.Add(-3 * time.Hour), NextUpdate: p.Now.Add(-2 * time.Hour)})
			return p.Leaf("DS", true, false)
		},
		"thisUpdate in the future": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			p.Publish(revocationtest.CRL{ThisUpdate: p.Now.Add(time.Hour), NextUpdate: p.Now.Add(2 * time.Hour)})
			return p.Leaf("DS", true, false)
		},
		"signed by another key": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			leaf := p.Leaf("DS", true, false)
			p.Publish(revocationtest.CRL{Signer: revocationtest.Key(t)})
			return leaf
		},
		"issued under another name with the same key": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			other := p.Issue(&x509.Certificate{
				Subject:               pkix.Name{CommonName: "Another CA Name"},
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, p.CAKey, nil, nil)
			p.Publish(revocationtest.CRL{Issuer: other})
			return p.Leaf("DS", true, false)
		},
		"delta CRL": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			v, _ := asn1.Marshal(1)
			p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{{Id: oidExtDeltaCRLIndicator, Critical: true, Value: v}}})
			return p.Leaf("DS", true, false)
		},
		"unknown critical extension": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}})
			return p.Leaf("DS", true, false)
		},
		"CA-only scope for a leaf": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{idpExt(t, p.CRLURL(), 2)}})
			return p.Leaf("DS", true, false)
		},
		"published for another distribution point": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{idpExt(t, "http://elsewhere.example/x.crl", -1)}})
			return p.Leaf("DS", true, false)
		},
		"partitioned by reason": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{idpExt(t, p.CRLURL(), 3)}})
			return p.Leaf("DS", true, false)
		},
		"indirect": func(t *testing.T, p *revocationtest.PKI) *x509.Certificate {
			p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{idpExt(t, p.CRLURL(), 4)}})
			return p.Leaf("DS", true, false)
		},
	}
	for name, setup := range undetermined {
		t.Run(name, func(t *testing.T) {
			p := newRevPKI(t)
			leaf := setup(t, p)
			r := checkerFor(p).Check(ctx, leaf, p.CA)
			assert.Equal(t, rpcert.RevocationUndetermined, r.State)
			assert.NotEmpty(t, r.Detail)
		})
	}

	t.Run("matching distribution point", func(t *testing.T) {
		p := newRevPKI(t)
		p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{idpExt(t, p.CRLURL(), 1)}})
		r := checkerFor(p).Check(ctx, p.Leaf("DS", true, false), p.CA)
		assert.Equal(t, rpcert.RevocationGood, r.State, r.Detail)
	})
	t.Run("cached", func(t *testing.T) {
		p := newRevPKI(t)
		p.Publish(revocationtest.CRL{})
		c := checkerFor(p)
		for range 3 {
			assert.Equal(t, rpcert.RevocationGood, c.Check(ctx, p.Leaf("DS", true, false), p.CA).State)
		}
		assert.Equal(t, int32(1), p.CRLFetches.Load())
	})
}

// idpExt builds an issuingDistributionPoint naming uri (when not empty),
// with the boolean or reasons field at tag set (when tag >= 0).
func idpExt(t *testing.T, uri string, tag int) pkix.Extension {
	t.Helper()
	type dpName struct {
		FullName []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type idp struct {
		DistributionPoint dpName         `asn1:"optional,tag:0"`
		OnlyUser          bool           `asn1:"optional,tag:1"`
		OnlyCA            bool           `asn1:"optional,tag:2"`
		SomeReasons       asn1.BitString `asn1:"optional,tag:3"`
		Indirect          bool           `asn1:"optional,tag:4"`
	}
	v := idp{DistributionPoint: dpName{FullName: []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)}}}}
	switch tag {
	case 1:
		v.OnlyUser = true
	case 2:
		v.OnlyCA = true
	case 3:
		v.SomeReasons = asn1.BitString{Bytes: []byte{0x40}, BitLength: 2}
	case 4:
		v.Indirect = true
	}
	der, err := asn1.Marshal(v)
	require.NoError(t, err)
	return pkix.Extension{Id: oidExtIssuingDistributionPoint, Critical: true, Value: der}
}

func TestCheckOCSP(t *testing.T) {
	ctx := context.Background()
	p := newRevPKI(t)
	leaf := p.Leaf("DS", false, true)
	r := checkerFor(p).Check(ctx, leaf, p.CA)
	assert.Equal(t, rpcert.RevocationGood, r.State, r.Detail)
	assert.Equal(t, "ocsp", r.Source)

	// The answer is reused until it is out of date.
	c := checkerFor(p)
	for range 3 {
		assert.Equal(t, rpcert.RevocationGood, c.Check(ctx, leaf, p.CA).State)
	}
	assert.Equal(t, int32(2), p.OCSPRequests.Load(), "one request before, one for the three checks")

	p.SetOCSPStatus(ocsp.Revoked)
	assert.Equal(t, rpcert.RevocationRevoked, checkerFor(p).Check(ctx, leaf, p.CA).State)

	p.SetOCSPStatus(ocsp.Unknown)
	assert.Equal(t, rpcert.RevocationUndetermined, checkerFor(p).Check(ctx, leaf, p.CA).State)

	// OCSP answers when the CRL gives no answer.
	p.SetOCSPStatus(ocsp.Good)
	p.SetCRLStatus(http.StatusServiceUnavailable)
	both := p.Leaf("DS", true, true)
	r = checkerFor(p).Check(ctx, both, p.CA)
	assert.Equal(t, rpcert.RevocationGood, r.State, r.Detail)
	assert.Equal(t, "ocsp", r.Source)

	// A response signed by another key is no answer.
	other := newRevPKI(t)
	assert.Equal(t, rpcert.RevocationUndetermined, checkerFor(p).Check(ctx, p.Leaf("DS", false, true), other.CA).State)
}

func TestCheckPathRevocation(t *testing.T) {
	ctx := context.Background()
	p := newRevPKI(t)
	good := p.Leaf("DS", true, false)
	revoked := p.Leaf("DS", true, false)
	p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{revoked}})
	// unanswered names only an OCSP responder, which does not answer.
	unanswered := p.Leaf("DS", false, true)
	p.SetOCSPHTTPStatus(http.StatusServiceUnavailable)
	s := RevocationSettings{Checker: checkerFor(p)}

	r := CheckPathRevocation(ctx, s, [][]*x509.Certificate{{good, p.CA}})
	assert.Equal(t, rpcert.RevocationGood, r.State)
	require.Len(t, r.Certificates, 1, "the trust anchor is not checked")

	r = CheckPathRevocation(ctx, s, [][]*x509.Certificate{{revoked, p.CA}})
	assert.Equal(t, rpcert.RevocationRevoked, r.State)

	r = CheckPathRevocation(ctx, s, [][]*x509.Certificate{{unanswered, p.CA}})
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)

	// The first good path decides.
	r = CheckPathRevocation(ctx, s, [][]*x509.Certificate{{unanswered, p.CA}, {good, p.CA}})
	assert.Equal(t, rpcert.RevocationGood, r.State)

	// A revoked path outranks an undetermined one.
	r = CheckPathRevocation(ctx, s, [][]*x509.Certificate{{unanswered, p.CA}, {revoked, p.CA}})
	assert.Equal(t, rpcert.RevocationRevoked, r.State)

	// A path whose certificates name no revocation source is good, and
	// fail mode allows it; one naming a source that does not answer is not.
	s.Mode = rpcert.RevocationFail
	allow := &authzen.EvaluationResponse{Decision: true}
	r = CheckPathRevocation(ctx, s, [][]*x509.Certificate{{p.Leaf("DS", false, false), p.CA}})
	assert.Equal(t, rpcert.RevocationGood, r.State)
	assert.True(t, ApplyRevocation(allow, "test", r).Decision)
	r = CheckPathRevocation(ctx, s, [][]*x509.Certificate{{unanswered, p.CA}})
	assert.False(t, ApplyRevocation(allow, "test", r).Decision)

	r = CheckPathRevocation(ctx, s, nil)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State, "no path is undetermined")

	// A path that is only a trust anchor has nothing to check.
	r = CheckPathRevocation(ctx, s, [][]*x509.Certificate{{p.CA}})
	assert.Equal(t, rpcert.RevocationGood, r.State)

	hits := p.CRLFetches.Load()
	r = CheckPathRevocation(ctx, RevocationSettings{Mode: rpcert.RevocationOff, Checker: s.Checker}, [][]*x509.Certificate{{revoked, p.CA}})
	assert.Equal(t, rpcert.RevocationGood, r.State)
	assert.Equal(t, hits, p.CRLFetches.Load(), "off fetches nothing")
}

func TestApplyRevocation(t *testing.T) {
	allow := &authzen.EvaluationResponse{Decision: true, Context: &authzen.EvaluationResponseContext{Reason: map[string]interface{}{"trust_anchor": "x"}}}
	finding := func(mode rpcert.RevocationMode, state rpcert.RevocationState) PathRevocation {
		return PathRevocation{Mode: mode, State: state, CheckedAt: time.Now(), Certificates: []CertRevocation{{Subject: "CN=DS", State: state, Detail: "because"}}}
	}

	r := ApplyRevocation(allow, "reg", finding(rpcert.RevocationFail, rpcert.RevocationGood))
	assert.True(t, r.Decision)
	assert.Equal(t, "x", r.Context.Reason["trust_anchor"])
	assert.Equal(t, "good", r.Context.Reason["revocation"].(map[string]interface{})["state"])
	assert.NotContains(t, allow.Context.Reason, "revocation", "the registry's response is not modified")

	r = ApplyRevocation(allow, "reg", finding(rpcert.RevocationFail, rpcert.RevocationRevoked))
	assert.False(t, r.Decision)
	assert.Equal(t, DenyCodeCertificateRevoked, r.Context.Reason["code"])
	assert.False(t, r.CouldNotEvaluate(), "revoked is a verdict")

	r = ApplyRevocation(allow, "reg", finding(rpcert.RevocationFail, rpcert.RevocationUndetermined))
	assert.False(t, r.Decision)
	assert.Equal(t, DenyCodeRevocationUndetermined, r.Context.Reason["code"])
	assert.True(t, r.CouldNotEvaluate(), "undetermined is a failure to evaluate")
	assert.Equal(t, true, r.Context.Reason["incomplete"])
	assert.Contains(t, r.Context.Reason["error"], "because")

	r = ApplyRevocation(allow, "reg", finding(rpcert.RevocationWarn, rpcert.RevocationRevoked))
	assert.True(t, r.Decision)
	assert.Contains(t, r.Context.Reason["revocation"].(map[string]interface{})["warning"], "revoked")

	r = ApplyRevocation(allow, "reg", finding(rpcert.RevocationOff, rpcert.RevocationGood))
	assert.Same(t, allow, r)

	deny := &authzen.EvaluationResponse{Decision: false}
	assert.Same(t, deny, ApplyRevocation(deny, "reg", finding(rpcert.RevocationFail, rpcert.RevocationRevoked)))
}

func TestCheckOCSP_CacheKeepsExpiry(t *testing.T) {
	ctx := context.Background()
	p := newRevPKI(t)
	p.OCSPValidity = 72 * time.Hour
	leaf := p.Leaf("DS", false, true)
	c := checkerFor(p)
	start := p.Now
	for _, after := range []time.Duration{0, 50 * time.Minute, 100 * time.Minute} {
		p.Now = start.Add(after)
		require.Equal(t, rpcert.RevocationGood, c.Check(ctx, leaf, p.CA).State)
	}
	assert.Equal(t, int32(2), p.OCSPRequests.Load(), "a cache hit at 50 minutes must not extend the hour")
}

func TestCheckOCSP_FailureCached(t *testing.T) {
	ctx := context.Background()
	p := newRevPKI(t)
	p.SetOCSPHTTPStatus(http.StatusInternalServerError)
	leaf := p.Leaf("DS", false, true)
	c := checkerFor(p)
	for range 3 {
		assert.Equal(t, rpcert.RevocationUndetermined, c.Check(ctx, leaf, p.CA).State)
	}
	assert.Equal(t, int32(1), p.OCSPRequests.Load())
	p.Now = p.Now.Add(2 * failedRevocationCacheTTL)
	c.Check(ctx, leaf, p.CA)
	assert.Equal(t, int32(2), p.OCSPRequests.Load(), "a failure is retried after its TTL")
}

func TestCheckOCSP_DelegatedResponder(t *testing.T) {
	ctx := context.Background()
	p := newRevPKI(t)
	leaf := p.Leaf("DS", false, true)
	p.DelegateOCSP(p.Now.Add(-time.Hour), p.Now.Add(time.Hour))
	r := checkerFor(p).Check(ctx, leaf, p.CA)
	assert.Equal(t, rpcert.RevocationGood, r.State, r.Detail)

	p.DelegateOCSP(p.Now.Add(-2*time.Hour), p.Now.Add(-time.Hour))
	r = checkerFor(p).Check(ctx, leaf, p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
	assert.Contains(t, r.Detail, "delegated responder")
}

func TestCheck_StopsWhenCancelled(t *testing.T) {
	p := newRevPKI(t)
	p.Publish(revocationtest.CRL{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := checkerFor(p).Check(ctx, p.Leaf("DS", true, true), p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
	assert.Contains(t, r.Detail, "stopped")
	assert.NotContains(t, r.Detail, p.CRLURL(), "no distribution point is tried once cancelled")
	assert.NotContains(t, r.Detail, p.OCSPURL(), "no responder is tried once cancelled")
}

func TestApplyRevocation_NamesTheRevokedCertificate(t *testing.T) {
	allow := &authzen.EvaluationResponse{Decision: true}
	p := PathRevocation{Mode: rpcert.RevocationFail, State: rpcert.RevocationRevoked, Certificates: []CertRevocation{
		{Subject: "CN=Leaf", State: rpcert.RevocationUndetermined},
		{Subject: "CN=Intermediate", State: rpcert.RevocationRevoked},
	}}
	r := ApplyRevocation(allow, "reg", p)
	assert.Contains(t, r.Context.Reason["error"], "CN=Intermediate")
	assert.NotContains(t, r.Context.Reason["error"], "CN=Leaf")
}

func TestCheckCRL_MoreCases(t *testing.T) {
	ctx := context.Background()
	t.Run("PEM-encoded CRL", func(t *testing.T) {
		p := newRevPKI(t)
		p.ServeCRLAsPEM()
		leaf := p.Leaf("DS", true, false)
		p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{leaf}})
		assert.Equal(t, rpcert.RevocationRevoked, checkerFor(p).Check(ctx, leaf, p.CA).State)
	})
	t.Run("issuer key without cRLSign", func(t *testing.T) {
		p := newRevPKI(t)
		p.Publish(revocationtest.CRL{})
		issuer := *p.CA
		issuer.KeyUsage = x509.KeyUsageCertSign
		r := checkerFor(p).Check(ctx, p.Leaf("DS", true, false), &issuer)
		assert.Equal(t, rpcert.RevocationUndetermined, r.State)
		assert.Contains(t, r.Detail, "cRLSign")
	})
	t.Run("malformed issuingDistributionPoint", func(t *testing.T) {
		p := newRevPKI(t)
		p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{{Id: oidExtIssuingDistributionPoint, Critical: true, Value: []byte{0x04, 0x00}}}})
		assert.Equal(t, rpcert.RevocationUndetermined, checkerFor(p).Check(ctx, p.Leaf("DS", true, false), p.CA).State)
	})
	t.Run("issuingDistributionPoint relative to the issuer", func(t *testing.T) {
		p := newRevPKI(t)
		// distributionPoint [0] { nameRelativeToCRLIssuer [1] { SET {} } }
		idp := []byte{0x30, 0x06, 0xa0, 0x04, 0xa1, 0x02, 0x31, 0x00}
		p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{{Id: oidExtIssuingDistributionPoint, Critical: true, Value: idp}}})
		r := checkerFor(p).Check(ctx, p.Leaf("DS", true, false), p.CA)
		assert.Equal(t, rpcert.RevocationUndetermined, r.State)
		assert.Contains(t, r.Detail, "relative")
	})
	t.Run("attribute-certificate scope", func(t *testing.T) {
		p := newRevPKI(t)
		p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{{Id: oidExtIssuingDistributionPoint, Critical: true, Value: []byte{0x30, 0x03, 0x85, 0x01, 0xff}}}})
		assert.Equal(t, rpcert.RevocationUndetermined, checkerFor(p).Check(ctx, p.Leaf("DS", true, false), p.CA).State)
	})
	t.Run("end-entity scope for a CA", func(t *testing.T) {
		p := newRevPKI(t)
		p.Publish(revocationtest.CRL{Extensions: []pkix.Extension{idpExt(t, p.CRLURL(), 1)}})
		ca := p.Issue(&x509.Certificate{
			Subject:               pkix.Name{CommonName: "Sub CA"},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
			CRLDistributionPoints: []string{p.CRLURL()},
		}, revocationtest.Key(t), p.CA, p.CAKey)
		assert.Equal(t, rpcert.RevocationUndetermined, checkerFor(p).Check(ctx, ca, p.CA).State)
	})
	t.Run("weak signature algorithm", func(t *testing.T) {
		c := NewX509RevocationChecker(X509RevocationCheckerConfig{})
		err := c.checkCRLSignature(&x509.RevocationList{SignatureAlgorithm: x509.SHA1WithRSA}, &x509.Certificate{})
		assert.ErrorContains(t, err, "not accepted")
	})
}

func TestRevocationCacheEviction(t *testing.T) {
	now := time.Now()
	newChecker := func() *X509RevocationChecker {
		return NewX509RevocationChecker(X509RevocationCheckerConfig{Now: func() time.Time { return now }})
	}
	t.Run("entry limit, expired first", func(t *testing.T) {
		c := newChecker()
		for i := range maxRevocationCacheEntries {
			expires := now.Add(time.Hour)
			if i%2 == 0 {
				expires = now.Add(-time.Minute)
			}
			c.storeCRL(fmt.Sprint(i), &cachedCRL{expires: expires})
		}
		c.storeCRL("new", &cachedCRL{expires: now.Add(time.Hour)})
		assert.LessOrEqual(t, len(c.crls), maxRevocationCacheEntries)
		for _, e := range c.crls {
			assert.True(t, now.Before(e.expires), "expired entries go first")
		}
	})
	t.Run("byte budget across both caches", func(t *testing.T) {
		c := newChecker()
		big := int64(maxCRLBytes)
		for i := range 8 {
			c.storeCRL(fmt.Sprint(i), &cachedCRL{expires: now.Add(time.Hour), size: big})
			c.storeOCSP(fmt.Sprint(i), &cachedOCSP{expires: now.Add(time.Hour), size: 1 << 20})
		}
		assert.LessOrEqual(t, c.cached, int64(maxRevocationCacheBytes))
		var sum int64
		for _, e := range c.crls {
			sum += e.size
		}
		for _, e := range c.ocsps {
			sum += e.size
		}
		assert.Equal(t, sum, c.cached, "the running total matches the entries")
		assert.Contains(t, c.crls, "7", "the newest entry is kept")
	})
	t.Run("replacing an entry does not count it twice", func(t *testing.T) {
		c := newChecker()
		c.storeOCSP("k", &cachedOCSP{expires: now.Add(time.Hour), size: 100})
		c.storeOCSP("k", &cachedOCSP{expires: now.Add(time.Hour), size: 50})
		assert.Equal(t, entrySize("k", 50, nil), c.cached)
	})
	t.Run("an entry larger than the budget is not cached", func(t *testing.T) {
		c := newChecker()
		c.storeOCSP("small", &cachedOCSP{expires: now.Add(time.Hour), size: 10})
		before := c.cached
		c.storeCRL("huge", &cachedCRL{expires: now.Add(time.Hour), size: maxRevocationCacheBytes})
		assert.NotContains(t, c.crls, "huge")
		assert.Contains(t, c.ocsps, "small", "nothing is evicted for it")
		assert.Equal(t, before, c.cached)
	})
	t.Run("key and error count", func(t *testing.T) {
		c := newChecker()
		key := strings.Repeat("u", 1000)
		err := errors.New(strings.Repeat("e", 500))
		c.storeCRL(key, &cachedCRL{expires: now.Add(time.Hour), err: err})
		assert.Equal(t, int64(1000+500+cacheEntryOverhead), c.cached)
	})
}

func TestRevocationFetchLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 64))
	}))
	t.Cleanup(srv.Close)
	c := NewX509RevocationChecker(X509RevocationCheckerConfig{AllowPrivateIPs: true})
	_, err := c.get(context.Background(), srv.URL, 16)
	assert.ErrorContains(t, err, "larger than")
	body, err := c.get(context.Background(), srv.URL, 64)
	require.NoError(t, err)
	assert.Len(t, body, 64)
}

func TestRevocationSettings_DefaultCheckerIsShared(t *testing.T) {
	a := RevocationSettings{}.checker()
	require.NotNil(t, a)
	assert.Same(t, a, RevocationSettings{Mode: rpcert.RevocationWarn}.checker())
	own := NewX509RevocationChecker(X509RevocationCheckerConfig{})
	assert.Same(t, own, RevocationSettings{Checker: own}.checker())
}

// A certificate the issuer signed without id-kp-OCSPSigning may not answer
// for its siblings (RFC 6960 4.2.2.2).
func TestCheckOCSP_UnauthorisedResponder(t *testing.T) {
	p := newRevPKI(t)
	leaf := p.Leaf("DS", false, true)
	key := revocationtest.Key(t)
	sibling := p.Issue(&x509.Certificate{Subject: pkix.Name{CommonName: "Sibling DS"}, KeyUsage: x509.KeyUsageDigitalSignature}, key, p.CA, p.CAKey)
	p.DelegateOCSPTo(sibling, key)
	r := checkerFor(p).Check(context.Background(), leaf, p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
	assert.Contains(t, r.Detail, "not authorised for OCSP signing")
}

// warn reports every certificate on the path; fail stops at the first
// revoked one.
func TestCheckPathRevocation_WarnChecksTheWholePath(t *testing.T) {
	p := newRevPKI(t)
	revoked := p.Leaf("DS", true, false)
	p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{revoked}})
	path := [][]*x509.Certificate{{revoked, p.CA, p.CA}}
	c := checkerFor(p)
	r := CheckPathRevocation(context.Background(), RevocationSettings{Mode: rpcert.RevocationWarn, Checker: c}, path)
	assert.Equal(t, rpcert.RevocationRevoked, r.State)
	assert.Len(t, r.Certificates, 2)
	r = CheckPathRevocation(context.Background(), RevocationSettings{Mode: rpcert.RevocationFail, Checker: c}, path)
	assert.Len(t, r.Certificates, 1)
}

// The issuer may embed its own certificate in a response it signs: it needs
// no OCSP-signing authorisation.
func TestCheckOCSP_IssuerEmbedsItsCertificate(t *testing.T) {
	p := newRevPKI(t)
	leaf := p.Leaf("DS", false, true)
	p.DelegateOCSPTo(p.CA, p.CAKey)
	r := checkerFor(p).Check(context.Background(), leaf, p.CA)
	assert.Equal(t, rpcert.RevocationGood, r.State, r.Detail)
}

// A critical entry extension (a certificate issuer, making the CRL
// indirect) refuses the whole list, including for a certificate it does not
// list.
func TestCheckCRL_CriticalEntryExtension(t *testing.T) {
	p := newRevPKI(t)
	listed := p.Leaf("Listed", true, false)
	other := p.Leaf("Other", true, false)
	p.Publish(revocationtest.CRL{
		Revoked:         []*x509.Certificate{listed},
		EntryExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: []byte{0x30, 0x00}}},
	})
	c := checkerFor(p)
	r := c.Check(context.Background(), other, p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
	assert.Contains(t, r.Detail, "critical CRL entry extension")
}

// A shared responder's answer for another issuer's certificate with the
// same serial is not an answer for this one, even when signed by this
// issuer.
func TestCheckOCSP_CertIDNamesAnotherIssuer(t *testing.T) {
	p := newRevPKI(t)
	leaf := p.Leaf("DS", false, true)
	p.OCSPCertIDIssuer = revocationtest.New(t).CA
	r := checkerFor(p).Check(context.Background(), leaf, p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
	assert.Contains(t, r.Detail, "another issuer")
}

// An intermediate (not self-signed) that signs its own OCSP responses and
// embeds its certificate is answering for itself.
func TestCheckOCSP_IntermediateEmbedsItsCertificate(t *testing.T) {
	p := newRevPKI(t)
	interKey := revocationtest.Key(t)
	inter := p.Issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "Intermediate"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, interKey, p.CA, p.CAKey)
	leaf := p.Issue(&x509.Certificate{
		Subject:    pkix.Name{CommonName: "DS"},
		KeyUsage:   x509.KeyUsageDigitalSignature,
		OCSPServer: []string{p.OCSPURL()},
	}, revocationtest.Key(t), inter, interKey)
	p.OCSPCertIDIssuer = inter
	p.DelegateOCSPTo(inter, interKey)
	r := checkerFor(p).Check(context.Background(), leaf, inter)
	assert.Equal(t, rpcert.RevocationGood, r.State, r.Detail)

	// The same response does not answer for a certificate of another issuer.
	r = checkerFor(p).Check(context.Background(), leaf, p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
}

// A responder certificate the issuer did not sign is refused even with the
// OCSP-signing usage.
func TestCheckOCSP_ResponderNotSignedByTheIssuer(t *testing.T) {
	p := newRevPKI(t)
	other := revocationtest.New(t)
	leaf := p.Leaf("DS", false, true)
	key := revocationtest.Key(t)
	stranger := other.Issue(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "Stranger Responder"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
	}, key, other.CA, other.CAKey)
	p.DelegateOCSPTo(stranger, key)
	r := checkerFor(p).Check(context.Background(), leaf, p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
	assert.Contains(t, r.Detail, "not signed by the issuer")
}

// A response with no embedded certificate must be signed by the issuer.
func TestCheckOCSP_UnembeddedSignerMustBeTheIssuer(t *testing.T) {
	p := newRevPKI(t)
	leaf := p.Leaf("DS", false, true)
	key := revocationtest.Key(t)
	stranger := revocationtest.New(t).Issue(&x509.Certificate{Subject: pkix.Name{CommonName: "Stranger"}}, key, nil, nil)
	p.DelegateOCSPTo(stranger, key)
	p.OCSPOmitResponderCert = true
	r := checkerFor(p).Check(context.Background(), leaf, p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
	assert.Contains(t, r.Detail, "not signed by the issuer")
}

// Both issuer hashes must match: an answer naming another CA that shares
// this issuer's key is about that CA's certificates.
func TestCheckOCSP_CertIDNamesAnotherIssuerWithTheSameKey(t *testing.T) {
	p := newRevPKI(t)
	leaf := p.Leaf("DS", false, true)
	p.OCSPCertIDIssuer = p.Issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "Renamed CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, p.CAKey, nil, nil)
	r := checkerFor(p).Check(context.Background(), leaf, p.CA)
	assert.Equal(t, rpcert.RevocationUndetermined, r.State)
	assert.Contains(t, r.Detail, "another issuer")
}

// The fetches in flight are bounded.
func TestRevocationFetchesBounded(t *testing.T) {
	var inFlight, peak atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := inFlight.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		<-release
		inFlight.Add(-1)
	}))
	t.Cleanup(srv.Close)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock) // runs before srv.Close, which waits for the handlers
	c := NewX509RevocationChecker(X509RevocationCheckerConfig{AllowPrivateIPs: true})
	var wg sync.WaitGroup
	for i := range 3 * maxConcurrentRevocationFetches {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.get(context.Background(), fmt.Sprintf("%s/%d", srv.URL, i), 16)
		}()
	}
	require.Eventually(t, func() bool { return inFlight.Load() == maxConcurrentRevocationFetches }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	unblock()
	wg.Wait()
	assert.Equal(t, int32(maxConcurrentRevocationFetches), peak.Load())
}

func TestCheckOCSP_DelegatedResponderRestrictions(t *testing.T) {
	for name, tmpl := range map[string]*x509.Certificate{
		"key usage without digitalSignature": {
			Subject:     pkix.Name{CommonName: "Responder"},
			KeyUsage:    x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		},
		"unsupported critical extension": {
			Subject:         pkix.Name{CommonName: "Responder"},
			KeyUsage:        x509.KeyUsageDigitalSignature,
			ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{0x05, 0x00}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newRevPKI(t)
			leaf := p.Leaf("DS", false, true)
			key := revocationtest.Key(t)
			p.DelegateOCSPTo(p.Issue(tmpl, key, p.CA, p.CAKey), key)
			r := checkerFor(p).Check(context.Background(), leaf, p.CA)
			assert.Equal(t, rpcert.RevocationUndetermined, r.State)
			assert.Contains(t, r.Detail, "delegated responder certificate")
		})
	}
}

// A delegated responder without id-pkix-ocsp-nocheck is checked on the
// issuer's CRL; its answers count only while it is not revoked.
func TestCheckOCSP_DelegatedResponderRevocation(t *testing.T) {
	issueResponder := func(p *revocationtest.PKI, crl bool) {
		t.Helper()
		key := revocationtest.Key(t)
		tmpl := &x509.Certificate{
			Subject:     pkix.Name{CommonName: "Responder"},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		}
		if crl {
			tmpl.CRLDistributionPoints = []string{p.CRLURL()}
		}
		p.DelegateOCSPTo(p.Issue(tmpl, key, p.CA, p.CAKey), key)
	}
	t.Run("not on the CRL", func(t *testing.T) {
		p := newRevPKI(t)
		leaf := p.Leaf("DS", false, true)
		issueResponder(p, true)
		p.Publish(revocationtest.CRL{})
		r := checkerFor(p).Check(context.Background(), leaf, p.CA)
		assert.Equal(t, rpcert.RevocationGood, r.State, r.Detail)
	})
	t.Run("revoked", func(t *testing.T) {
		p := newRevPKI(t)
		leaf := p.Leaf("DS", false, true)
		key := revocationtest.Key(t)
		resp := p.Issue(&x509.Certificate{
			Subject:               pkix.Name{CommonName: "Responder"},
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
			CRLDistributionPoints: []string{p.CRLURL()},
		}, key, p.CA, p.CAKey)
		p.DelegateOCSPTo(resp, key)
		p.Publish(revocationtest.CRL{Revoked: []*x509.Certificate{resp}})
		r := checkerFor(p).Check(context.Background(), leaf, p.CA)
		assert.Equal(t, rpcert.RevocationUndetermined, r.State)
		assert.Contains(t, r.Detail, "responder certificate is revoked")
	})
	t.Run("CRL unavailable", func(t *testing.T) {
		p := newRevPKI(t)
		leaf := p.Leaf("DS", false, true)
		issueResponder(p, true)
		r := checkerFor(p).Check(context.Background(), leaf, p.CA)
		assert.Equal(t, rpcert.RevocationUndetermined, r.State)
		assert.Contains(t, r.Detail, "revocation is undetermined")
	})
	t.Run("no CRL and no nocheck", func(t *testing.T) {
		p := newRevPKI(t)
		leaf := p.Leaf("DS", false, true)
		issueResponder(p, false)
		r := checkerFor(p).Check(context.Background(), leaf, p.CA)
		assert.Equal(t, rpcert.RevocationUndetermined, r.State)
		assert.Contains(t, r.Detail, "neither id-pkix-ocsp-nocheck")
	})
}
