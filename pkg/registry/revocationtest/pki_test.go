package revocationtest

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func get(t *testing.T, url string) (int, []byte) {
	t.Helper()
	resp, err := http.Get(url) //nolint:gosec,noctx // local test server
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func TestPKI(t *testing.T) {
	p := New(t)
	leaf := p.Leaf("Leaf", true, true)
	if err := leaf.CheckSignatureFrom(p.CA); err != nil {
		t.Fatal(err)
	}

	if status, _ := get(t, p.CRLURL()); status != http.StatusServiceUnavailable {
		t.Errorf("no CRL published: status %d", status)
	}
	p.Publish(CRL{Revoked: []*x509.Certificate{leaf}})
	_, body := get(t, p.CRLURL())
	crl, err := x509.ParseRevocationList(body)
	if err != nil || len(crl.RevokedCertificateEntries) != 1 {
		t.Fatalf("CRL: %v", err)
	}
	p.ServeCRLAsPEM()
	if _, body := get(t, p.CRLURL()); !bytes.HasPrefix(body, []byte("-----BEGIN X509 CRL")) {
		t.Error("CRL not PEM-encoded")
	} else if block, _ := pem.Decode(body); block == nil {
		t.Error("PEM does not decode")
	}
	p.SetCRLStatus(http.StatusNotFound)
	if status, _ := get(t, p.CRLURL()); status != http.StatusServiceUnavailable {
		t.Errorf("CRL status %d", status)
	}
	if status, _ := get(t, p.srv.URL+"/other"); status != http.StatusNotFound {
		t.Errorf("unknown path status %d", status)
	}

	ask := func() (int, *ocsp.Response) {
		t.Helper()
		req, err := ocsp.CreateRequest(leaf, p.CA, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Post(p.OCSPURL(), "application/ocsp-request", bytes.NewReader(req)) //nolint:gosec,noctx // local test server
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, nil
		}
		r, err := ocsp.ParseResponseForCert(body, leaf, p.CA)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, r
	}
	if _, r := ask(); r.Status != ocsp.Good {
		t.Errorf("OCSP status %d", r.Status)
	}
	p.SetOCSPStatus(ocsp.Revoked)
	p.OCSPValidity = 2 * time.Hour
	p.DelegateOCSP(p.Now.Add(-time.Hour), p.Now.Add(time.Hour))
	if _, r := ask(); r.Status != ocsp.Revoked || r.Certificate == nil || r.NextUpdate.Sub(p.Now) <= time.Hour {
		t.Errorf("OCSP: %+v", r)
	}
	p.SetOCSPHTTPStatus(http.StatusInternalServerError)
	if status, _ := ask(); status != http.StatusInternalServerError {
		t.Errorf("OCSP HTTP status %d", status)
	}
	if p.CRLFetches.Load() == 0 || p.OCSPRequests.Load() == 0 {
		t.Error("requests not counted")
	}
	if status, _ := get(t, p.OCSPURL()); status != http.StatusInternalServerError {
		t.Errorf("OCSP GET status %d", status)
	}
}
