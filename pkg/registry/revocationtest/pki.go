// Package revocationtest provides a test CA that publishes a CRL and
// answers OCSP over HTTP, for tests of X.509 revocation checking.
package revocationtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"golang.org/x/crypto/ocsp"
)

// PKI is a CA with a CRL distribution point and an OCSP responder served
// from a local test server. Its server is closed when the test ends.
type PKI struct {
	t   testing.TB
	srv *httptest.Server

	// Now is the time certificates, CRLs and OCSP responses are made at.
	Now   time.Time
	CA    *x509.Certificate
	CAKey *ecdsa.PrivateKey

	mu             sync.Mutex
	crl            []byte
	crlPEM         bool
	crlStatus      int
	ocspStatus     int
	ocspHTTPStatus int
	responder      *x509.Certificate
	responderKey   *ecdsa.PrivateKey
	crlGate        chan struct{}
	crlEntered     chan struct{}

	// OCSPCertIDIssuer is the issuer the OCSP responder's answers name
	// (the CA when nil).
	OCSPCertIDIssuer *x509.Certificate

	// OCSPOmitResponderCert leaves the responder's certificate out of its
	// answers.
	OCSPOmitResponderCert bool

	// OCSPValidity is how long after Now an OCSP response's nextUpdate is
	// (an hour when zero).
	OCSPValidity time.Duration

	// CRLFetches and OCSPRequests count the requests served.
	CRLFetches   atomic.Int32
	OCSPRequests atomic.Int32
}

var serials atomic.Int64

// New returns a PKI with a self-signed CA. It publishes no CRL until
// Publish is called, and its OCSP responder answers good.
func New(t testing.TB) *PKI {
	t.Helper()
	p := &PKI{t: t, Now: time.Now(), crlStatus: http.StatusOK, ocspStatus: ocsp.Good, ocspHTTPStatus: http.StatusOK}
	p.srv = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.srv.Close)
	p.CAKey = Key(t)
	p.CA = p.Issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "Revocation Test CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, p.CAKey, nil, nil)
	return p
}

// Key returns a new P-256 key.
func Key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Issue signs tmpl for key under parent with parentKey, or self-signs it
// when parent is nil. Serial number and validity are filled in.
func (p *PKI) Issue(tmpl *x509.Certificate, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	p.t.Helper()
	tmpl.SerialNumber = big.NewInt(1000 + serials.Add(1))
	tmpl.NotBefore = p.Now.Add(-time.Hour)
	tmpl.NotAfter = p.Now.Add(24 * time.Hour)
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		p.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		p.t.Fatal(err)
	}
	return c
}

// CRLURL is the CA's CRL distribution point.
func (p *PKI) CRLURL() string { return p.srv.URL + "/ca.crl" }

// OCSPURL is the CA's OCSP responder.
func (p *PKI) OCSPURL() string { return p.srv.URL + "/ocsp" }

// Leaf issues an end-entity certificate named cn, naming the CRL
// distribution point and the OCSP responder as asked.
func (p *PKI) Leaf(cn string, crl, ocspResponder bool) *x509.Certificate {
	p.t.Helper()
	tmpl := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, KeyUsage: x509.KeyUsageDigitalSignature}
	if crl {
		tmpl.CRLDistributionPoints = []string{p.CRLURL()}
	}
	if ocspResponder {
		tmpl.OCSPServer = []string{p.OCSPURL()}
	}
	return p.Issue(tmpl, Key(p.t), p.CA, p.CAKey)
}

// CRL describes a CRL to publish. Zero values are a current CRL (issued
// an hour ago, next update in an hour) signed by the CA.
type CRL struct {
	Revoked    []*x509.Certificate
	ThisUpdate time.Time
	NextUpdate time.Time
	Signer     *ecdsa.PrivateKey
	// Issuer is the certificate the CRL is issued under (the CA when nil).
	Issuer     *x509.Certificate
	Extensions []pkix.Extension
	// EntryExtensions are added to every revoked entry.
	EntryExtensions []pkix.Extension
}

// Publish makes the distribution point serve c.
func (p *PKI) Publish(c CRL) {
	p.t.Helper()
	if c.ThisUpdate.IsZero() {
		c.ThisUpdate = p.Now.Add(-time.Hour)
	}
	if c.NextUpdate.IsZero() {
		c.NextUpdate = p.Now.Add(time.Hour)
	}
	if c.Signer == nil {
		c.Signer = p.CAKey
	}
	if c.Issuer == nil {
		c.Issuer = p.CA
	}
	var entries []x509.RevocationListEntry
	for _, r := range c.Revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: r.SerialNumber, RevocationTime: p.Now.Add(-time.Minute), ExtraExtensions: c.EntryExtensions})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(serials.Add(1)),
		ThisUpdate:                c.ThisUpdate,
		NextUpdate:                c.NextUpdate,
		RevokedCertificateEntries: entries,
		ExtraExtensions:           c.Extensions,
	}, c.Issuer, c.Signer)
	if err != nil {
		p.t.Fatal(err)
	}
	p.mu.Lock()
	p.crl = der
	p.mu.Unlock()
}

// SetCRLStatus makes the distribution point answer with status instead of
// the CRL (when not 200).
func (p *PKI) SetCRLStatus(status int) {
	p.mu.Lock()
	p.crlStatus = status
	p.mu.Unlock()
}

// HoldCRL makes the next CRL fetches wait until release is called. entered
// is closed when the first held fetch arrives. release may be called more
// than once.
func (p *PKI) HoldCRL() (entered <-chan struct{}, release func()) {
	gate, in := make(chan struct{}), make(chan struct{})
	p.mu.Lock()
	p.crlGate, p.crlEntered = gate, in
	p.mu.Unlock()
	var once sync.Once
	return in, func() { once.Do(func() { close(gate) }) }
}

// SetOCSPHTTPStatus makes the responder answer with status instead of an
// OCSP response (when not 200).
func (p *PKI) SetOCSPHTTPStatus(status int) {
	p.mu.Lock()
	p.ocspHTTPStatus = status
	p.mu.Unlock()
}

// ServeCRLAsPEM makes the distribution point serve the CRL PEM-encoded.
func (p *PKI) ServeCRLAsPEM() {
	p.mu.Lock()
	p.crlPEM = true
	p.mu.Unlock()
}

// OCSPNoCheck is the id-pkix-ocsp-nocheck extension of a delegated OCSP
// responder whose revocation is not to be checked.
var OCSPNoCheck = pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{0x05, 0x00}}

// DelegateOCSP makes the responder sign with a delegated responder
// certificate the CA issues, valid from notBefore to notAfter.
func (p *PKI) DelegateOCSP(notBefore, notAfter time.Time) {
	p.t.Helper()
	key := Key(p.t)
	cert := p.Issue(&x509.Certificate{
		Subject:         pkix.Name{CommonName: "OCSP Responder"},
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		ExtraExtensions: []pkix.Extension{OCSPNoCheck},
	}, key, p.CA, p.CAKey)
	// Issue sets a validity around Now; replace it as asked.
	tmpl := *cert
	tmpl.NotBefore, tmpl.NotAfter = notBefore, notAfter
	tmpl.ExtraExtensions = []pkix.Extension{OCSPNoCheck}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, p.CA, &key.PublicKey, p.CAKey)
	if err != nil {
		p.t.Fatal(err)
	}
	if cert, err = x509.ParseCertificate(der); err != nil {
		p.t.Fatal(err)
	}
	p.DelegateOCSPTo(cert, key)
}

// DelegateOCSPTo makes the responder sign with cert and key, whatever cert
// is authorised for.
func (p *PKI) DelegateOCSPTo(cert *x509.Certificate, key *ecdsa.PrivateKey) {
	p.mu.Lock()
	p.responder, p.responderKey = cert, key
	p.mu.Unlock()
}

// SetOCSPStatus sets what the responder answers for every certificate:
// ocsp.Good, ocsp.Revoked or ocsp.Unknown.
func (p *PKI) SetOCSPStatus(status int) {
	p.mu.Lock()
	p.ocspStatus = status
	p.mu.Unlock()
}

func (p *PKI) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	crlStatus, crl, crlPEM, ocspStatus, ocspHTTP := p.crlStatus, p.crl, p.crlPEM, p.ocspStatus, p.ocspHTTPStatus
	responder, responderKey := p.responder, p.responderKey
	p.mu.Unlock()
	switch r.URL.Path {
	case "/ca.crl":
		p.CRLFetches.Add(1)
		p.mu.Lock()
		gate, in := p.crlGate, p.crlEntered
		p.crlEntered = nil
		p.mu.Unlock()
		if in != nil {
			close(in)
		}
		if gate != nil {
			<-gate
		}
		if crlStatus != http.StatusOK || crl == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if crlPEM {
			crl = pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl})
		}
		_, _ = w.Write(crl)
	case "/ocsp":
		p.OCSPRequests.Add(1)
		if ocspHTTP != http.StatusOK {
			w.WriteHeader(ocspHTTP)
			return
		}
		body, _ := io.ReadAll(r.Body)
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tmpl := ocsp.Response{
			Status:       ocspStatus,
			SerialNumber: req.SerialNumber,
			ThisUpdate:   p.Now.Add(-time.Minute),
			NextUpdate:   p.Now.Add(time.Hour),
		}
		if p.OCSPValidity != 0 {
			tmpl.NextUpdate = p.Now.Add(p.OCSPValidity)
		}
		if ocspStatus == ocsp.Revoked {
			tmpl.RevokedAt = p.Now.Add(-time.Minute)
		}
		signer, signerKey := p.CA, p.CAKey
		if responder != nil {
			signer, signerKey = responder, responderKey
			if !p.OCSPOmitResponderCert {
				tmpl.Certificate = responder
			}
		}
		certIDIssuer := p.CA
		if p.OCSPCertIDIssuer != nil {
			certIDIssuer = p.OCSPCertIDIssuer
		}
		der, err := ocsp.CreateResponse(certIDIssuer, signer, tmpl, signerKey)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(der)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// Evaluator evaluates leaf, issued by the PKI's CA, with a registry whose
// revocation_mode is mode ("" when absent) and which reaches the PKI's
// endpoints. It returns the registry's response.
type Evaluator func(t *testing.T, mode string, leaf *x509.Certificate) *authzen.EvaluationResponse

// RunRegistryCases runs the revocation cases every chain-validating registry
// must pass. newLeaf issues a leaf the registry accepts, naming the CRL
// distribution point when crl is set; nil means p.Leaf.
func RunRegistryCases(t *testing.T, p *PKI, newLeaf func(cn string, crl bool) *x509.Certificate, eval Evaluator) {
	t.Helper()
	if newLeaf == nil {
		newLeaf = func(cn string, crl bool) *x509.Certificate { return p.Leaf(cn, crl, false) }
	}
	good := newLeaf("Good", true)
	revoked := newLeaf("Revoked", true)
	unpointed := newLeaf("Unpointed", false)
	p.Publish(CRL{Revoked: []*x509.Certificate{revoked}})

	tests := []struct {
		name     string
		mode     string
		leaf     *x509.Certificate
		allowed  bool
		code     string
		noAnswer bool
		state    string
		// source is the leaf's reason.revocation.certificates[0].source.
		source string
		// unreachable makes the CRL distribution point answer 503.
		unreachable bool
	}{
		{name: "absent setting, good", leaf: good, allowed: true, state: "good"},
		{name: "absent setting, revoked", leaf: revoked, allowed: true, state: "revoked"},
		// A certificate naming no revocation source has nothing to be
		// revoked through: good in every mode.
		{name: "absent setting, no revocation pointer", leaf: unpointed, allowed: true, state: "good", source: "none"},
		{name: "fail, no revocation pointer", mode: "fail", leaf: unpointed, allowed: true, state: "good", source: "none"},
		{name: "absent setting, unreachable CRL", leaf: good, allowed: true, state: "undetermined", unreachable: true},
		{name: "fail, unreachable CRL", mode: "fail", leaf: good, code: "revocation_undetermined", noAnswer: true, unreachable: true},
		{name: "fail, revoked", mode: "fail", leaf: revoked, code: "certificate_revoked"},
		{name: "warn, revoked", mode: "warn", leaf: revoked, allowed: true, state: "revoked"},
		{name: "off, revoked", mode: "off", leaf: revoked, allowed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.unreachable {
				p.SetCRLStatus(http.StatusServiceUnavailable)
				defer p.SetCRLStatus(http.StatusOK)
			}
			resp := eval(t, tt.mode, tt.leaf)
			if resp == nil {
				t.Fatal("no response")
			}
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
			case tt.mode == "off" && rev != nil:
				t.Errorf("off reports reason.revocation = %v", rev)
			}
			if tt.source != "" {
				certs, _ := rev["certificates"].([]map[string]interface{})
				if len(certs) == 0 || certs[0]["source"] != tt.source {
					t.Errorf("reason.revocation.certificates = %v, want the leaf's source %s", rev["certificates"], tt.source)
				}
			}
		})
	}
}

// RunLockReleasedCase checks that a registry does not hold its lock while it
// fetches revocation data: with a CRL fetch held open mid-evaluation, the
// registry's write lock (taken by a refresh) must still be available. setup
// builds a registry in warn mode against p and returns its evaluation of a
// leaf and its lock. newLeaf is as for RunRegistryCases.
func RunLockReleasedCase(t *testing.T, p *PKI, newLeaf func(cn string, crl bool) *x509.Certificate, setup func(t *testing.T) (evaluate func(*x509.Certificate) *authzen.EvaluationResponse, mu *sync.RWMutex)) {
	t.Helper()
	if newLeaf == nil {
		newLeaf = func(cn string, crl bool) *x509.Certificate { return p.Leaf(cn, crl, false) }
	}
	leaf := newLeaf("Slow", true)
	p.Publish(CRL{})
	evaluate, mu := setup(t)
	entered, release := p.HoldCRL()
	t.Cleanup(release)

	done := make(chan *authzen.EvaluationResponse, 1)
	go func() { done <- evaluate(leaf) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the registry did not fetch the CRL")
	}

	locked := make(chan struct{})
	go func() {
		mu.Lock()
		close(locked)
	}()
	select {
	case <-locked:
		mu.Unlock()
	case <-time.After(2 * time.Second):
		release()
		<-locked
		mu.Unlock()
		t.Fatal("the registry holds its lock while it fetches revocation data")
	}
	release()
	select {
	case resp := <-done:
		if resp == nil || !resp.Decision {
			t.Fatalf("evaluation after the held fetch: %+v", resp)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the evaluation did not finish")
	}
}
