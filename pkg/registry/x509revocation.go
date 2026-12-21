package registry

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sirosfoundation/go-cryptoutil"
	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry/rpcert"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/sync/singleflight"
)

// X.509 revocation of the certificates on a validated path.
//
// A registry that validates a certificate chain calls CheckPathRevocation
// with the path it built and applies the result to its allow decision with
// ApplyRevocation. The mode is the registry's revocation_mode setting:
//
//   - warn (the default, also when the setting is absent or empty): every
//     outcome is allowed; anything other than good is reported in
//     reason.revocation.
//   - fail: a revoked certificate is denied, and so is one whose status
//     could not be determined. An undetermined status is reported as a
//     failure to evaluate (evaluation_status "error"), not as a trust
//     verdict.
//   - off: no check.
//
// A certificate that names no CRL distribution point and no OCSP responder
// is good, with source "none": its issuer signed it without a revocation
// channel, so there is nothing it can be revoked through. The extensions are
// under the issuer's signature, so a holder cannot remove them to reach this
// case.
//
// Undetermined covers an unreachable or malformed CRL or OCSP response, one whose
// signature does not verify against the issuer, a CRL out of date, and a
// CRL whose scope this checker does not handle (delta, indirect, or
// partitioned by reason).

const (
	// maxCRLBytes bounds a fetched CRL. Large CAs publish CRLs of several
	// megabytes; this allows for that without unbounded allocation.
	maxCRLBytes = 32 << 20
	// maxOCSPResponseBytes bounds a fetched OCSP response.
	maxOCSPResponseBytes = 1 << 20
	// maxRevocationCacheTTL caps how long a fetched CRL or OCSP response is
	// reused, whatever its nextUpdate says: a stale list is how a revoked
	// certificate keeps being accepted.
	maxRevocationCacheTTL = time.Hour
	// failedRevocationCacheTTL is how long an answer that is already out of
	// date (or carries no nextUpdate) is reused, so a responder serving one
	// is not asked again on every evaluation.
	failedRevocationCacheTTL = time.Minute
	// maxRevocationCacheEntries bounds each cache.
	maxRevocationCacheEntries = 1024
	// maxRevocationCacheBytes bounds the memory both caches hold together,
	// estimated from the fetched bytes and the revoked entries indexed.
	maxRevocationCacheBytes = 128 << 20
	// maxConcurrentRevocationFetches bounds the fetches in flight, and so
	// the response bodies being read and parsed at once.
	maxConcurrentRevocationFetches = 4
	// crlEntryOverhead estimates the memory a parsed and indexed revoked
	// entry takes beyond its encoding.
	crlEntryOverhead = 160
	// revocationClockSkew is tolerated between thisUpdate and our clock.
	revocationClockSkew = 5 * time.Minute
	// maxPathsChecked bounds how many of the paths a verification returned
	// are checked, each costing network round trips.
	maxPathsChecked = 4
)

var (
	oidExtIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidExtDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidExtCRLNumber                = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidExtAuthorityKeyID           = asn1.ObjectIdentifier{2, 5, 29, 35}
	// oidOCSPNoCheck is id-pkix-ocsp-nocheck (RFC 6960 4.2.2.2.1): the
	// issuer vouches for a delegated responder for its lifetime.
	oidOCSPNoCheck = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
)

// ParseRevocationMode reads a revocation_mode setting. An absent or empty
// value is RevocationWarn, so that enabling the check does not change any
// decision a deployment already gets. Any other value than off, warn or fail
// is an error, which a deployment reports at startup instead of running with
// a guessed mode.
func ParseRevocationMode(s string) (rpcert.RevocationMode, error) {
	if s == "" {
		return rpcert.RevocationWarn, nil
	}
	m := rpcert.RevocationMode(s)
	if !m.Valid() {
		return "", fmt.Errorf("revocation_mode must be %q, %q or %q, got %q",
			rpcert.RevocationFail, rpcert.RevocationWarn, rpcert.RevocationOff, s)
	}
	return m, nil
}

// RevocationSettings is how a chain-validating registry checks revocation.
// The zero value checks in warn mode through a checker built on first use
// with default network settings.
type RevocationSettings struct {
	// Mode is the registry's revocation_mode. Empty means warn.
	Mode rpcert.RevocationMode
	// Checker answers for each certificate. Nil means a checker over the
	// SSRF-safe HTTP client, created on first use.
	Checker *X509RevocationChecker
}

// mode returns the effective mode: empty is warn, an unknown value is fail.
// Configuration is validated at startup, so an unknown value only reaches
// here from a caller that builds the settings by hand.
func (s RevocationSettings) mode() rpcert.RevocationMode {
	if s.Mode == "" {
		return rpcert.RevocationWarn
	}
	if !s.Mode.Valid() {
		return rpcert.RevocationFail
	}
	return s.Mode
}

var (
	defaultCheckerOnce sync.Once
	defaultChecker     *X509RevocationChecker
)

func (s RevocationSettings) checker() *X509RevocationChecker {
	if s.Checker != nil {
		return s.Checker
	}
	defaultCheckerOnce.Do(func() {
		defaultChecker = NewX509RevocationChecker(X509RevocationCheckerConfig{})
	})
	return defaultChecker
}

// X509RevocationCheckerConfig configures an X509RevocationChecker.
type X509RevocationCheckerConfig struct {
	// Timeout bounds each CRL or OCSP request (30 seconds when zero).
	Timeout time.Duration
	// AllowPrivateIPs lets the checker reach CRL distribution points and
	// OCSP responders on private networks. For tests and internal PKIs.
	AllowPrivateIPs bool
	// CryptoExt verifies CRL signatures by algorithms the standard library
	// does not support (brainpool). Optional.
	CryptoExt *cryptoutil.Extensions
	// HTTPClient replaces the SSRF-safe client. For tests.
	HTTPClient HTTPClientInterface
	// Now replaces time.Now. For tests.
	Now func() time.Time
}

// X509RevocationChecker determines the revocation state of a certificate
// from its issuer's CRL, falling back to OCSP. Fetched CRLs and OCSP
// responses are cached until their nextUpdate, never longer than an hour;
// a cached CRL's signature is checked again for every issuer it is used for.
type X509RevocationChecker struct {
	client HTTPClientInterface
	ext    *cryptoutil.Extensions
	now    func() time.Time

	mu    sync.Mutex
	crls  map[string]*cachedCRL
	ocsps map[string]*cachedOCSP
	// cached is the estimated size of every entry in crls and ocsps.
	cached int64
	group  singleflight.Group
	// fetches holds a slot for each fetch in flight.
	fetches chan struct{}
}

type cachedCRL struct {
	list    *x509.RevocationList
	revoked map[string]struct{}
	// entriesErr refuses the whole list for an entry extension this checker
	// does not handle; it is found once, when the list is fetched.
	entriesErr error
	err        error
	size       int64
	expires    time.Time
	// verifiedFor records the issuers (by SHA-256 of the certificate) whose
	// key verified the list's signature.
	verifiedFor map[[32]byte]bool
}

type cachedOCSP struct {
	der     []byte
	err     error
	expires time.Time
	size    int64
}

// NewX509RevocationChecker returns a checker. CRLs are fetched over http
// and https (a CRL is signed, and most distribution points are plain http)
// through the SSRF-safe client.
func NewX509RevocationChecker(cfg X509RevocationCheckerConfig) *X509RevocationChecker {
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(SafeClientConfig{
			Timeout:         timeout,
			AllowHTTP:       true,
			AllowPrivateIPs: cfg.AllowPrivateIPs,
		})
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &X509RevocationChecker{
		client:  client,
		ext:     cfg.CryptoExt,
		now:     now,
		crls:    make(map[string]*cachedCRL),
		ocsps:   make(map[string]*cachedOCSP),
		fetches: make(chan struct{}, maxConcurrentRevocationFetches),
	}
}

// RevocationSourceNone is CertRevocation.Source for a certificate that names
// no CRL distribution point and no OCSP responder.
const RevocationSourceNone = "none"

// CertRevocation is the finding for one certificate on a path.
type CertRevocation struct {
	Subject string
	Serial  string
	State   rpcert.RevocationState
	// Source is "crl" or "ocsp" for a definite answer, "none" for a good
	// certificate that names no revocation source, empty otherwise.
	Source string
	// Detail explains a Revoked or Undetermined state, or a good one with
	// source "none".
	Detail string
}

func (c CertRevocation) toMap() map[string]interface{} {
	m := map[string]interface{}{
		"subject": c.Subject,
		"serial":  c.Serial,
		"state":   string(c.State),
	}
	if c.Source != "" {
		m["source"] = c.Source
	}
	if c.Detail != "" {
		m["detail"] = c.Detail
	}
	return m
}

// PathRevocation is the finding for a validated path.
type PathRevocation struct {
	Mode  rpcert.RevocationMode
	State rpcert.RevocationState
	// Certificates holds one entry per certificate checked, leaf first. The
	// trust anchor that ends the path is not checked: it is trusted
	// directly, and removing it from the trusted list is how it is revoked.
	Certificates []CertRevocation
	CheckedAt    time.Time
}

// CheckPathRevocation determines the revocation state of the certificates
// on the paths a chain verification returned, each path leaf first and
// ending with its trust anchor. The first path whose certificates are all
// good makes the result good; otherwise a path with a revoked certificate
// makes it revoked, and otherwise it is undetermined. No paths is
// undetermined. Under RevocationOff nothing is fetched.
func CheckPathRevocation(ctx context.Context, s RevocationSettings, paths [][]*x509.Certificate) PathRevocation {
	mode := s.mode()
	c := s.checker()
	out := PathRevocation{Mode: mode, State: rpcert.RevocationUndetermined, CheckedAt: c.now()}
	if mode == rpcert.RevocationOff {
		out.State = rpcert.RevocationGood
		return out
	}
	if len(paths) > maxPathsChecked {
		paths = paths[:maxPathsChecked]
	}
	var revoked, undetermined *PathRevocation
	for _, path := range paths {
		if len(path) == 0 {
			continue
		}
		p := PathRevocation{Mode: mode, State: rpcert.RevocationGood, CheckedAt: out.CheckedAt}
		for i := 0; i+1 < len(path); i++ {
			cr := c.Check(ctx, path[i], path[i+1])
			p.Certificates = append(p.Certificates, cr)
			switch cr.State {
			case rpcert.RevocationRevoked:
				p.State = rpcert.RevocationRevoked
			case rpcert.RevocationGood:
			default:
				if p.State == rpcert.RevocationGood {
					p.State = rpcert.RevocationUndetermined
				}
			}
			// Failing the evaluation needs no more checks; a warning
			// reports every certificate on the path.
			if p.State == rpcert.RevocationRevoked && mode != rpcert.RevocationWarn {
				break
			}
		}
		switch p.State {
		case rpcert.RevocationGood:
			return p
		case rpcert.RevocationRevoked:
			if revoked == nil {
				revoked = &p
			}
		default:
			if undetermined == nil {
				undetermined = &p
			}
		}
	}
	if revoked != nil {
		return *revoked
	}
	if undetermined != nil {
		return *undetermined
	}
	return out
}

// Details returns the reason.revocation member describing the finding.
func (p PathRevocation) Details() map[string]interface{} {
	certs := make([]map[string]interface{}, 0, len(p.Certificates))
	for _, c := range p.Certificates {
		certs = append(certs, c.toMap())
	}
	return map[string]interface{}{
		"mode":         string(p.Mode),
		"state":        string(p.State),
		"checked_at":   p.CheckedAt.UTC().Format(time.RFC3339),
		"certificates": certs,
	}
}

// firstProblem returns the certificate the path's state is about: the first
// revoked one when the path is revoked, otherwise the first that is not good.
func (p PathRevocation) firstProblem() (CertRevocation, bool) {
	for _, c := range p.Certificates {
		if c.State == rpcert.RevocationRevoked {
			return c, true
		}
	}
	for _, c := range p.Certificates {
		if c.State != rpcert.RevocationGood {
			return c, true
		}
	}
	return CertRevocation{}, false
}

// Deny codes in reason.code for a revocation denial.
const (
	DenyCodeCertificateRevoked     = "certificate_revoked"
	DenyCodeRevocationUndetermined = "revocation_undetermined"
)

// ApplyRevocation applies a finding to the allow response a registry built
// for the path, and returns the response to send. Under RevocationOff the
// response is returned unchanged. Otherwise an allowed response carries
// reason.revocation; a denial replaces it when the mode refuses the state.
// A denial for an undetermined state is marked as a failure to evaluate
// (evaluation_status "error", reason.incomplete), so a caller can tell "the
// decision could not be made" from "not trusted".
func ApplyRevocation(allow *authzen.EvaluationResponse, registryName string, p PathRevocation) *authzen.EvaluationResponse {
	if p.Mode == rpcert.RevocationOff || allow == nil || !allow.Decision {
		return allow
	}
	subject := "certificate"
	problem, hasProblem := p.firstProblem()
	if hasProblem && problem.Subject != "" {
		subject = fmt.Sprintf("certificate %q", problem.Subject)
	}
	d := p.Mode.Evaluate(p.State, subject)
	if p.State == rpcert.RevocationUndetermined && hasProblem && problem.Detail != "" {
		d.Reason += ": " + problem.Detail
	}
	if d.Allowed {
		out := *allow
		var rc authzen.EvaluationResponseContext
		if allow.Context != nil {
			rc = *allow.Context
		}
		reason := make(map[string]interface{}, len(rc.Reason)+1)
		for k, v := range rc.Reason {
			reason[k] = v
		}
		details := p.Details()
		if d.Reason != "" {
			details["warning"] = d.Reason
		}
		reason["revocation"] = details
		rc.Reason = reason
		out.Context = &rc
		return &out
	}
	reason := map[string]interface{}{
		"error":      d.Reason,
		"revocation": p.Details(),
	}
	if p.State == rpcert.RevocationRevoked {
		reason["code"] = DenyCodeCertificateRevoked
	} else {
		reason["code"] = DenyCodeRevocationUndetermined
		reason["incomplete"] = true
		reason[authzen.ReasonKeyEvaluationStatus] = authzen.EvaluationStatusError
		reason[authzen.ReasonKeyEvaluationErrors] = []map[string]interface{}{
			{"registry": registryName, "error": d.Reason},
		}
	}
	return &authzen.EvaluationResponse{
		Decision: false,
		Context:  &authzen.EvaluationResponseContext{Reason: reason},
	}
}

// Check determines the revocation state of cert, issued by issuer. The
// certificate's CRL distribution points are tried first, in order; when
// none gives an answer, its OCSP responders are.
func (c *X509RevocationChecker) Check(ctx context.Context, cert, issuer *x509.Certificate) CertRevocation {
	out := CertRevocation{
		Subject: cert.Subject.String(),
		Serial:  fmt.Sprintf("%X", cert.SerialNumber),
		State:   rpcert.RevocationUndetermined,
	}
	dps := rpcert.CRLDistributionPoints(cert)
	responders := rpcert.OCSPResponders(cert)
	if len(dps) == 0 && len(responders) == 0 {
		if namesRevocationSource(cert) {
			// The issuer named a channel this checker cannot use (an
			// ldap: URL, a distribution point given as a relative name):
			// the certificate may be revoked there.
			out.Detail = "the certificate names only CRL distribution points or OCSP responders this checker cannot fetch (http and https only)"
			return out
		}
		// The issuer names no revocation channel: nothing it issued can be
		// revoked, so the certificate is good.
		out.State, out.Source = rpcert.RevocationGood, RevocationSourceNone
		out.Detail = "the certificate names no CRL distribution point or OCSP responder"
		return out
	}
	var problems []string
	for _, dp := range dps {
		if ctx.Err() != nil {
			break
		}
		state, err := c.checkCRL(ctx, dp, cert, issuer)
		if err != nil {
			problems = append(problems, fmt.Sprintf("CRL %s: %v", dp, err))
			continue
		}
		out.State, out.Source = state, "crl"
		if state == rpcert.RevocationRevoked {
			out.Detail = "listed on CRL " + dp
		}
		return out
	}
	for _, uri := range responders {
		if ctx.Err() != nil {
			break
		}
		state, err := c.checkOCSP(ctx, uri, cert, issuer)
		if err != nil {
			problems = append(problems, fmt.Sprintf("OCSP %s: %v", uri, err))
			continue
		}
		out.State, out.Source = state, "ocsp"
		if state == rpcert.RevocationRevoked {
			out.Detail = "reported revoked by OCSP responder " + uri
		}
		return out
	}
	if err := ctx.Err(); err != nil {
		problems = append(problems, "stopped: "+err.Error())
	}
	out.Detail = strings.Join(problems, "; ")
	return out
}

// checkCRL returns Good or Revoked from a verified CRL at dp, or an error
// when the CRL gives no usable answer for cert.
func (c *X509RevocationChecker) checkCRL(ctx context.Context, dp string, cert, issuer *x509.Certificate) (rpcert.RevocationState, error) {
	entry, err := c.crl(ctx, dp)
	if err != nil {
		return "", err
	}
	list := entry.list
	if !bytes.Equal(list.RawIssuer, issuer.RawSubject) {
		return "", errors.New("issued under a different name than the certificate's issuer")
	}
	if err := c.verifyCRL(entry, issuer); err != nil {
		return "", err
	}
	if err := crlScopeCovers(list, dp, cert); err != nil {
		return "", err
	}
	if entry.entriesErr != nil {
		return "", entry.entriesErr
	}
	// A verified listing counts even on an out-of-date CRL: staleness never
	// un-revokes a certificate.
	if _, listed := entry.revoked[string(cert.SerialNumber.Bytes())]; listed && cert.SerialNumber.Sign() >= 0 {
		return rpcert.RevocationRevoked, nil
	}
	now := c.now()
	if list.ThisUpdate.After(now.Add(revocationClockSkew)) {
		return "", fmt.Errorf("thisUpdate %s is in the future", list.ThisUpdate.UTC().Format(time.RFC3339))
	}
	if list.NextUpdate.IsZero() {
		return "", errors.New("the CRL has no nextUpdate")
	}
	if !now.Before(list.NextUpdate) {
		return "", fmt.Errorf("out of date since %s", list.NextUpdate.UTC().Format(time.RFC3339))
	}
	return rpcert.RevocationGood, nil
}

// verifyCRL checks the list's signature under issuer's key, once per issuer.
func (c *X509RevocationChecker) verifyCRL(entry *cachedCRL, issuer *x509.Certificate) error {
	key := sha256.Sum256(issuer.Raw)
	c.mu.Lock()
	ok, seen := entry.verifiedFor[key]
	c.mu.Unlock()
	if seen {
		if !ok {
			return errors.New("signature does not verify under the issuer's key")
		}
		return nil
	}
	err := c.checkCRLSignature(entry.list, issuer)
	c.mu.Lock()
	entry.verifiedFor[key] = err == nil
	c.mu.Unlock()
	if err != nil {
		return fmt.Errorf("signature does not verify under the issuer's key: %w", err)
	}
	return nil
}

func (c *X509RevocationChecker) checkCRLSignature(list *x509.RevocationList, issuer *x509.Certificate) error {
	switch list.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1, x509.UnknownSignatureAlgorithm:
		if c.ext == nil || list.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
			return fmt.Errorf("signature algorithm %v is not accepted", list.SignatureAlgorithm)
		}
	}
	if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("the issuer's key usage does not include cRLSign")
	}
	if c.ext != nil {
		return c.ext.CheckSignature(issuer, list.SignatureAlgorithm, list.RawTBSRevocationList, list.Signature)
	}
	return list.CheckSignatureFrom(issuer)
}

// crlScopeCovers refuses a CRL that is not a complete list for cert: a
// delta CRL, one with a critical extension this checker does not handle,
// an indirect CRL, one partitioned by reason, one restricted to another
// kind of certificate, or one published for another distribution point.
// Entry extensions are checked once per list by crlEntriesSupported.
func crlScopeCovers(list *x509.RevocationList, dp string, cert *x509.Certificate) error {
	for _, ext := range list.Extensions {
		switch {
		case ext.Id.Equal(oidExtDeltaCRLIndicator):
			return errors.New("a delta CRL is not a complete list")
		case ext.Id.Equal(oidExtIssuingDistributionPoint):
			if err := idpCovers(ext.Value, dp, cert); err != nil {
				return err
			}
		case ext.Id.Equal(oidExtCRLNumber), ext.Id.Equal(oidExtAuthorityKeyID):
		default:
			if ext.Critical {
				return fmt.Errorf("unsupported critical CRL extension %v", ext.Id)
			}
		}
	}
	return nil
}

// crlEntriesSupported refuses a list with a critical entry extension: a
// certificate issuer (an indirect CRL) or another extension that changes
// whom the entry is about.
func crlEntriesSupported(list *x509.RevocationList) error {
	for _, e := range list.RevokedCertificateEntries {
		for _, ext := range e.Extensions {
			if ext.Critical {
				return fmt.Errorf("unsupported critical CRL entry extension %v", ext.Id)
			}
		}
	}
	return nil
}

// idpCovers parses an issuingDistributionPoint (RFC 5280 5.2.5) and refuses
// a scope that does not cover cert as fetched from dp.
func idpCovers(der []byte, dp string, cert *x509.Certificate) error {
	in := cryptobyte.String(der)
	var seq cryptobyte.String
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !in.Empty() {
		return errors.New("malformed issuingDistributionPoint")
	}
	var (
		names                                    []string
		hasName, onlyUser, onlyCA, onlyAttr, ind bool
		someReasons                              bool
	)
	readBool := func(tag cbasn1.Tag) (bool, error) {
		var v cryptobyte.String
		var present bool
		if !seq.ReadOptionalASN1(&v, &present, tag) {
			return false, errors.New("malformed issuingDistributionPoint")
		}
		if !present {
			return false, nil
		}
		if len(v) != 1 {
			return false, errors.New("malformed issuingDistributionPoint")
		}
		return v[0] != 0, nil
	}
	var dpn cryptobyte.String
	if !seq.ReadOptionalASN1(&dpn, &hasName, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return errors.New("malformed issuingDistributionPoint")
	}
	if hasName {
		var full cryptobyte.String
		var isFull bool
		if !dpn.ReadOptionalASN1(&full, &isFull, cbasn1.Tag(0).ContextSpecific().Constructed()) {
			return errors.New("malformed issuingDistributionPoint")
		}
		if !isFull {
			return errors.New("issuingDistributionPoint names its scope relative to the issuer, which is not supported")
		}
		for !full.Empty() {
			var gn cryptobyte.String
			var tag cbasn1.Tag
			if !full.ReadAnyASN1(&gn, &tag) {
				return errors.New("malformed issuingDistributionPoint")
			}
			if tag == cbasn1.Tag(6).ContextSpecific() {
				names = append(names, string(gn))
			}
		}
	}
	var err error
	if onlyUser, err = readBool(cbasn1.Tag(1).ContextSpecific()); err != nil {
		return err
	}
	if onlyCA, err = readBool(cbasn1.Tag(2).ContextSpecific()); err != nil {
		return err
	}
	var reasons cryptobyte.String
	if !seq.ReadOptionalASN1(&reasons, &someReasons, cbasn1.Tag(3).ContextSpecific()) {
		return errors.New("malformed issuingDistributionPoint")
	}
	if ind, err = readBool(cbasn1.Tag(4).ContextSpecific()); err != nil {
		return err
	}
	if onlyAttr, err = readBool(cbasn1.Tag(5).ContextSpecific()); err != nil {
		return err
	}
	if !seq.Empty() {
		return errors.New("malformed issuingDistributionPoint")
	}
	switch {
	case ind:
		return errors.New("an indirect CRL is not supported")
	case someReasons:
		return errors.New("a CRL partitioned by revocation reason is not a complete list")
	case onlyAttr:
		return errors.New("the CRL covers attribute certificates only")
	case onlyUser && cert.IsCA:
		return errors.New("the CRL covers end-entity certificates only")
	case onlyCA && !cert.IsCA:
		return errors.New("the CRL covers CA certificates only")
	}
	if hasName && !slices.Contains(names, dp) {
		return fmt.Errorf("the CRL is published for another distribution point than %s", dp)
	}
	return nil
}

// crl returns the parsed CRL at uri, from the cache or fetched.
func (c *X509RevocationChecker) crl(ctx context.Context, uri string) (*cachedCRL, error) {
	now := c.now()
	c.mu.Lock()
	if e, ok := c.crls[uri]; ok && now.Before(e.expires) {
		c.mu.Unlock()
		return e, e.err
	}
	c.mu.Unlock()

	ch := c.group.DoChan("crl "+uri, func() (interface{}, error) {
		e := c.fetchCRL(context.WithoutCancel(ctx), uri)
		c.mu.Lock()
		c.storeCRL(uri, e)
		c.mu.Unlock()
		return e, nil
	})
	select {
	case res := <-ch:
		e := res.Val.(*cachedCRL)
		return e, e.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// cacheEntryOverhead estimates what an entry costs besides its key,
// content and error: the map slot and the entry itself.
const cacheEntryOverhead = 256

// entrySize adds an entry's key, error and fixed cost to its content size.
func entrySize(key string, content int64, err error) int64 {
	n := content + int64(len(key)) + cacheEntryOverhead
	if err != nil {
		n += int64(len(err.Error()))
	}
	return n
}

// storeCRL and storeOCSP cache an entry within the entry and byte limits;
// one larger than the whole budget is not cached, and the caller still
// uses it. They are called with c.mu held.
func (c *X509RevocationChecker) storeCRL(key string, e *cachedCRL) {
	if old, ok := c.crls[key]; ok {
		c.dropCRL(key, old)
	}
	e.size = entrySize(key, e.size, e.err)
	if e.size > maxRevocationCacheBytes {
		return
	}
	c.makeRoom(e.size, func() bool { return len(c.crls) >= maxRevocationCacheEntries })
	c.crls[key] = e
	c.cached += e.size
}

func (c *X509RevocationChecker) storeOCSP(key string, e *cachedOCSP) {
	if old, ok := c.ocsps[key]; ok {
		c.dropOCSP(key, old)
	}
	e.size = entrySize(key, e.size, e.err)
	if e.size > maxRevocationCacheBytes {
		return
	}
	c.makeRoom(e.size, func() bool { return len(c.ocsps) >= maxRevocationCacheEntries })
	c.ocsps[key] = e
	c.cached += e.size
}

func (c *X509RevocationChecker) dropCRL(key string, e *cachedCRL) {
	delete(c.crls, key)
	c.cached -= e.size
}

func (c *X509RevocationChecker) dropOCSP(key string, e *cachedOCSP) {
	delete(c.ocsps, key)
	c.cached -= e.size
}

// makeRoom evicts until an entry of size bytes fits and kindFull (the
// entry limit of its cache) no longer holds: expired entries first, then
// any.
func (c *X509RevocationChecker) makeRoom(size int64, kindFull func() bool) {
	full := func() bool { return c.cached+size > maxRevocationCacheBytes || kindFull() }
	if !full() {
		return
	}
	now := c.now()
	for k, e := range c.crls {
		if !now.Before(e.expires) {
			c.dropCRL(k, e)
		}
	}
	for k, e := range c.ocsps {
		if !now.Before(e.expires) {
			c.dropOCSP(k, e)
		}
	}
	for k, e := range c.crls {
		if !full() {
			return
		}
		c.dropCRL(k, e)
	}
	for k, e := range c.ocsps {
		if !full() {
			return
		}
		c.dropOCSP(k, e)
	}
}

// fetchCRL fetches and parses a CRL. A failure is cached briefly too, so an
// unreachable distribution point is not asked again on every evaluation.
func (c *X509RevocationChecker) fetchCRL(ctx context.Context, uri string) *cachedCRL {
	now := c.now()
	fail := func(err error) *cachedCRL {
		return &cachedCRL{err: err, expires: now.Add(failedRevocationCacheTTL)}
	}
	body, err := c.get(ctx, uri, maxCRLBytes)
	if err != nil {
		return fail(err)
	}
	if block, _ := pem.Decode(body); block != nil && block.Type == "X509 CRL" {
		body = block.Bytes
	}
	list, err := x509.ParseRevocationList(body)
	if err != nil {
		return fail(fmt.Errorf("parse: %w", err))
	}
	revoked := make(map[string]struct{}, len(list.RevokedCertificateEntries))
	for _, e := range list.RevokedCertificateEntries {
		if e.SerialNumber != nil && e.SerialNumber.Sign() >= 0 {
			revoked[string(e.SerialNumber.Bytes())] = struct{}{}
		}
	}
	expires := now.Add(maxRevocationCacheTTL)
	if list.NextUpdate.Before(expires) {
		expires = list.NextUpdate
	}
	if !expires.After(now) {
		expires = now.Add(failedRevocationCacheTTL)
	}
	return &cachedCRL{
		list: list, revoked: revoked, entriesErr: crlEntriesSupported(list), expires: expires, verifiedFor: map[[32]byte]bool{},
		size: int64(len(body)) + int64(len(list.RevokedCertificateEntries))*crlEntryOverhead,
	}
}

// checkOCSP asks the responder at uri about cert. The response must be
// signed by the issuer or by a responder the issuer delegated to. A good
// answer must be current; a revoked one counts whenever it was signed, as a
// verified CRL listing does: revocation is not undone by time.
func (c *X509RevocationChecker) checkOCSP(ctx context.Context, uri string, cert, issuer *x509.Certificate) (rpcert.RevocationState, error) {
	reqDER, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	der, err := c.ocspResponse(ctx, uri, reqDER)
	if err != nil {
		return "", err
	}
	now := c.now()
	// With no issuer, x/crypto selects the single response by serial and,
	// when a certificate is embedded, verifies the response under its key;
	// the issuer checks are done here. (Given the issuer it requires an
	// embedded issuer certificate to verify under its own key, which only
	// a self-signed one does.)
	resp, err := ocsp.ParseResponseForCert(der, cert, nil)
	if err != nil {
		return "", fmt.Errorf("response: %w", err)
	}
	if err := ocspCertIDMatches(der, cert, issuer, resp.IssuerHash); err != nil {
		return "", err
	}
	switch {
	case resp.Certificate == nil:
		if err := resp.CheckSignatureFrom(issuer); err != nil {
			return "", fmt.Errorf("response: not signed by the issuer: %w", err)
		}
	case resp.Certificate.Equal(issuer):
		// Signed by the issuer, which embedded its own certificate.
	default:
		// RFC 6960 4.2.2.2: a delegated responder is a certificate the
		// issuer signed with id-kp-OCSPSigning; any other certificate the
		// issuer signed may not answer for its siblings.
		if err := issuer.CheckSignature(resp.Certificate.SignatureAlgorithm, resp.Certificate.RawTBSCertificate, resp.Certificate.Signature); err != nil {
			return "", fmt.Errorf("the responder certificate is not signed by the issuer: %w", err)
		}
		if !hasExtKeyUsage(resp.Certificate, x509.ExtKeyUsageOCSPSigning) {
			return "", errors.New("the delegated responder certificate is not authorised for OCSP signing")
		}
		if resp.Certificate.KeyUsage != 0 && resp.Certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return "", errors.New("the delegated responder certificate's key usage does not include digitalSignature")
		}
		if len(resp.Certificate.UnhandledCriticalExtensions) > 0 {
			return "", fmt.Errorf("the delegated responder certificate has an unsupported critical extension %v", resp.Certificate.UnhandledCriticalExtensions[0])
		}
		if now.Before(resp.Certificate.NotBefore) || now.After(resp.Certificate.NotAfter) {
			return "", errors.New("the delegated responder certificate is not valid now")
		}
		if err := c.responderNotRevoked(ctx, resp.Certificate, issuer); err != nil {
			return "", err
		}
	}
	switch {
	case resp.Status == ocsp.Revoked:
		return rpcert.RevocationRevoked, nil
	case resp.ThisUpdate.After(now.Add(revocationClockSkew)):
		return "", errors.New("thisUpdate is in the future")
	case resp.NextUpdate.IsZero() || !now.Before(resp.NextUpdate):
		return "", errors.New("the response is not current")
	case resp.Status == ocsp.Good:
		return rpcert.RevocationGood, nil
	default:
		return "", errors.New("the responder does not know the certificate")
	}
}

// responderNotRevoked checks a delegated responder's certificate (RFC 6960
// 4.2.2.2.1): one with id-pkix-ocsp-nocheck is trusted for its lifetime,
// any other must be on a current CRL of the issuer that does not list it.
// Only CRLs are used, so checking a responder never asks a responder.
func (c *X509RevocationChecker) responderNotRevoked(ctx context.Context, responder, issuer *x509.Certificate) error {
	for _, ext := range responder.Extensions {
		if ext.Id.Equal(oidOCSPNoCheck) {
			return nil
		}
	}
	var problems []string
	for _, dp := range rpcert.CRLDistributionPoints(responder) {
		state, err := c.checkCRL(ctx, dp, responder, issuer)
		switch {
		case state == rpcert.RevocationRevoked:
			return errors.New("the delegated responder certificate is revoked")
		case err == nil:
			return nil
		default:
			problems = append(problems, dp+": "+err.Error())
		}
	}
	if len(problems) == 0 {
		return errors.New("the delegated responder certificate has neither id-pkix-ocsp-nocheck nor a CRL distribution point")
	}
	return fmt.Errorf("the delegated responder certificate's revocation is undetermined: %s", strings.Join(problems, "; "))
}

// The ASN.1 of an OCSP response down to the CertIDs (RFC 6960 4.2.1), for
// ocspCertIDMatches: x/crypto does not expose a response's issuer hashes.
// encoding/asn1 ignores the trailing members of a SEQUENCE these leave out.
type ocspCertID struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	IssuerKeyHash []byte
	SerialNumber  *big.Int
}

type ocspSingleResponse struct {
	CertID ocspCertID
}

type ocspResponseData struct {
	Raw            asn1.RawContent
	Version        int `asn1:"optional,default:0,explicit,tag:0"`
	RawResponderID asn1.RawValue
	ProducedAt     time.Time `asn1:"generalized"`
	Responses      []ocspSingleResponse
}

type ocspBasicResponse struct {
	TBSResponseData ocspResponseData
}

type ocspResponseASN1 struct {
	Status   asn1.Enumerated
	Response struct {
		ResponseType asn1.ObjectIdentifier
		Response     []byte
	} `asn1:"explicit,tag:0,optional"`
}

// ocspCertIDMatches checks that the single response x/crypto selected for
// cert (the first with cert's serial) names issuer: x/crypto matches on the
// serial alone, so a responder shared by several CAs could otherwise answer
// for another issuer's certificate with the same serial.
func ocspCertIDMatches(der []byte, cert, issuer *x509.Certificate, hash crypto.Hash) error {
	var outer ocspResponseASN1
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return fmt.Errorf("response: %w", err)
	}
	var basic ocspBasicResponse
	if _, err := asn1.Unmarshal(outer.Response.Response, &basic); err != nil {
		return fmt.Errorf("response: %w", err)
	}
	want, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: hash})
	if err != nil {
		return fmt.Errorf("response: issuer hash: %w", err)
	}
	expected, err := ocsp.ParseRequest(want)
	if err != nil {
		return fmt.Errorf("response: issuer hash: %w", err)
	}
	for _, r := range basic.TBSResponseData.Responses {
		if r.CertID.SerialNumber == nil || r.CertID.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		if !bytes.Equal(r.CertID.NameHash, expected.IssuerNameHash) || !bytes.Equal(r.CertID.IssuerKeyHash, expected.IssuerKeyHash) {
			return errors.New("the response is about another issuer's certificate")
		}
		return nil
	}
	return errors.New("the response does not name the certificate")
}

func hasExtKeyUsage(cert *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, u := range cert.ExtKeyUsage {
		if u == want {
			return true
		}
	}
	return false
}

// ocspResponse returns the responder's answer to reqDER, from the cache or
// fetched. A fetched answer is cached until its nextUpdate (an hour at
// most); a failed fetch or an answer that does not parse, for a minute. A
// cache hit keeps the entry's expiry.
func (c *X509RevocationChecker) ocspResponse(ctx context.Context, uri string, reqDER []byte) ([]byte, error) {
	key := uri + " " + string(reqDER)
	now := c.now()
	c.mu.Lock()
	cached, ok := c.ocsps[key]
	c.mu.Unlock()
	if ok && now.Before(cached.expires) {
		return cached.der, cached.err
	}
	ch := c.group.DoChan("ocsp "+key, func() (interface{}, error) {
		der, err := c.post(context.WithoutCancel(ctx), uri, reqDER)
		e := &cachedOCSP{der: der, err: err, expires: now.Add(failedRevocationCacheTTL), size: int64(len(der))}
		if err == nil {
			if r, perr := ocsp.ParseResponse(der, nil); perr == nil && r.NextUpdate.After(now) {
				e.expires = now.Add(maxRevocationCacheTTL)
				if r.NextUpdate.Before(e.expires) {
					e.expires = r.NextUpdate
				}
			}
		}
		c.mu.Lock()
		c.storeOCSP(key, e)
		c.mu.Unlock()
		return e, nil
	})
	select {
	case res := <-ch:
		e := res.Val.(*cachedOCSP)
		return e.der, e.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *X509RevocationChecker) get(ctx context.Context, uri string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	return c.do(req, limit)
}

func (c *X509RevocationChecker) post(ctx context.Context, uri string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")
	return c.do(req, maxOCSPResponseBytes)
}

func (c *X509RevocationChecker) do(req *http.Request, limit int64) ([]byte, error) {
	select {
	case c.fetches <- struct{}{}:
		defer func() { <-c.fetches }()
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return body, nil
}

var (
	oidExtCRLDistributionPoints = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidExtAuthorityInfoAccess   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidAccessMethodOCSP         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}
)

// namesRevocationSource reports whether cert names any revocation source,
// usable here or not: a CRL distribution points extension, or an authority
// information access extension with an OCSP access method. It reads the raw
// extensions, since the parsed fields keep only URIs, and an extension it
// cannot read counts as naming one.
func namesRevocationSource(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(oidExtCRLDistributionPoints):
			return true
		case ext.Id.Equal(oidExtAuthorityInfoAccess):
			var aia []struct {
				Method   asn1.ObjectIdentifier
				Location asn1.RawValue
			}
			if rest, err := asn1.Unmarshal(ext.Value, &aia); err != nil || len(rest) > 0 {
				return true
			}
			for _, ad := range aia {
				if ad.Method.Equal(oidAccessMethodOCSP) {
					return true
				}
			}
		}
	}
	return false
}
