// Package config provides configuration management for the Go-Trust application.
// It supports loading configuration from YAML files and environment variables.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sirosfoundation/g119612/pkg/validation"
	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/sirosfoundation/go-trust/pkg/registry/emrtd"
	"github.com/sirosfoundation/go-trust/pkg/registry/static"
	"gopkg.in/yaml.v3"
)

// Config represents the application configuration structure.
// It includes settings for the server, logging, registries, and security.
type Config struct {
	Server     ServerConfig     `yaml:"server"`
	Logging    LoggingConfig    `yaml:"logging"`
	Security   SecurityConfig   `yaml:"security"`
	Registries RegistriesConfig `yaml:"registries"`
	Policies   PoliciesConfig   `yaml:"policies,omitempty"`

	// unknownKeys records keys present in the config file that no struct
	// field claims. Unexported, so neither the YAML decoder nor the
	// documentation generator sees it. Read it with UnknownKeys.
	unknownKeys []UnknownKey
}

// UnknownKey is one config-file key that no struct field claims.
type UnknownKey struct {
	// Line is the 1-based line in the config file the key appears on.
	Line int
	// Field is the key as written in the file, e.g. "did_local".
	Field string
	// Type is the Go type that was being decoded, e.g. "config.RegistriesConfig".
	Type string
}

// String renders an unknown key for a log line.
func (u UnknownKey) String() string {
	return fmt.Sprintf("%s (line %d, in %s)", u.Field, u.Line, u.Type)
}

// UnknownKeys returns the config-file keys that no struct field claims, in
// file order.
//
// Decoding is deliberately non-strict, so an unknown key is discarded rather
// than rejected. That is what makes a typo and a real-but-unwired key
// indistinguishable at runtime: both look exactly like a key that worked. A
// renamed key (did_local -> didlocal) simply stops taking effect, and the
// failure surfaces far from the config file — as an unresolvable DID, or a
// policy control that silently never applies.
//
// Callers should warn about anything returned here. From v0.24.0 an unknown
// key is intended to be a startup error, most likely behind a config gate so
// operators can adopt it on their own schedule.
func (c *Config) UnknownKeys() []UnknownKey {
	return c.unknownKeys
}

// unknownFieldRE matches yaml.v3's KnownFields error text, e.g.
// "line 42: field did_local not found in type config.RegistriesConfig".
var unknownFieldRE = regexp.MustCompile(`^line (\d+): field (\S+) not found in type (\S+)$`)

// findUnknownKeys re-decodes data with KnownFields(true) purely to collect the
// keys the authoritative decode threw away.
//
// Only "field X not found" errors are collected. A strict decode also reports
// type mismatches, but the non-strict decode in LoadConfig has already
// succeeded by the time this runs, so any such error describes a value yaml
// coerced rather than a key that went missing, and is not this function's
// business to report.
func findUnknownKeys(data []byte) []UnknownKey {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var probe Config
	err := dec.Decode(&probe)
	if err == nil {
		return nil
	}
	var typeErr *yaml.TypeError
	if !errors.As(err, &typeErr) {
		return nil
	}

	var keys []UnknownKey
	for _, msg := range typeErr.Errors {
		m := unknownFieldRE.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		line, convErr := strconv.Atoi(m[1])
		if convErr != nil {
			continue
		}
		keys = append(keys, UnknownKey{Line: line, Field: m[2], Type: m[3]})
	}
	return keys
}

// RegistriesConfig contains configuration for all trust registries.
type RegistriesConfig struct {
	ETSI      *ETSIRegistryConfig      `yaml:"etsi,omitempty"`
	Whitelist *WhitelistRegistryConfig `yaml:"whitelist,omitempty"`
	// OpenID Federation registry
	OIDFed *OIDFedRegistryConfig `yaml:"oidfed,omitempty"`
	// Self-contained DID methods (did:key, did:jwk), resolved locally
	DIDLocal *DIDLocalRegistryConfig `yaml:"didlocal,omitempty"`
	// DID method registries
	DIDWeb   *DIDWebRegistryConfig   `yaml:"didweb,omitempty"`
	DIDWebVH *DIDWebVHRegistryConfig `yaml:"didwebvh,omitempty"`
	DIDJWKS  *DIDJWKSRegistryConfig  `yaml:"didjwks,omitempty"`
	// ETSI TS 119 602 LoTE registry
	LoTE *LoTERegistryConfig `yaml:"lote,omitempty"`
	// mDOC IACA registry
	MDOCIACA *MDOCIACARegistryConfig `yaml:"mdociaca,omitempty"`
	// mDOC RICAL registry (reader authentication trust)
	MDOCRICAL *MDOCRICALRegistryConfig `yaml:"mdocrical,omitempty"`
	// VICAL registry (issuer authentication trust)
	VICAL *VICALRegistryConfig `yaml:"vical,omitempty"`
	// FIDO Alliance MDS3 registry (FIDO2/CTAP2 hardware-key attestation trust)
	FIDOMDS3 *FIDOMDS3RegistryConfig `yaml:"fidomds3,omitempty"`
	// eMRTD (ICAO 9303) CSCA trust anchors for document signer certificates
	EMRTD *EMRTDRegistryConfig `yaml:"emrtd,omitempty"`
	// System X.509 certificate pool (the host trust store)
	SystemCertPool *SystemCertPoolRegistryConfig `yaml:"systemcertpool,omitempty"`
	// Static test registries
	AlwaysTrusted *StaticRegistryConfig `yaml:"always_trusted,omitempty"`
	NeverTrusted  *StaticRegistryConfig `yaml:"never_trusted,omitempty"`
	// Strategy selects how the registry manager combines registries:
	// "first_match" (default), "all", "best_match" or "sequential".
	Strategy string `yaml:"strategy,omitempty"`
	// Composite combines already-configured registries with boolean logic.
	// A registry named as a child is evaluated only through its composite,
	// not also on its own.
	Composite []CompositeRegistryConfig `yaml:"composite,omitempty"`
}

// SystemCertPoolRegistryConfig configures the registry that validates X.509
// chains against the host's own trust store.
type SystemCertPoolRegistryConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Name        string `yaml:"name,omitempty"`
	Description string `yaml:"description,omitempty"`
	// RevocationMode is how the certificates on a validated path are
	// checked for revocation, through their CRL distribution points and
	// OCSP responders: "warn" (the default, also when absent) allows a
	// revoked certificate and one whose status cannot be determined and
	// reports them, "fail" denies both, "off" does not check.
	RevocationMode string `yaml:"revocation_mode,omitempty"`
}

// CompositeRegistryConfig combines other configured registries with boolean
// logic, so a trust decision can require agreement between them.
type CompositeRegistryConfig struct {
	// Name identifies the composite, and is what a policy's `registries`
	// list refers to.
	Name string `yaml:"name"`
	// Description provides human-readable documentation.
	Description string `yaml:"description,omitempty"`
	// Operator is how child results combine: "AND", "OR", "MAJORITY" or
	// "QUORUM". QUORUM requires Threshold children to agree.
	Operator string `yaml:"operator"`
	// Threshold is the number of children that must return decision=true.
	// QUORUM only; ignored by the other operators.
	Threshold int `yaml:"threshold,omitempty"`
	// Timeout bounds the whole composite evaluation, as a duration string
	// (e.g. "5s"). Empty uses the CompositeRegistry default.
	Timeout string `yaml:"timeout,omitempty"`
	// Registries names the child registries, which must already be
	// configured elsewhere under `registries`.
	Registries []string `yaml:"registries"`
}

// ETSIRegistryConfig contains ETSI TSL registry configuration.
type ETSIRegistryConfig struct {
	Enabled            bool     `yaml:"enabled"`
	Name               string   `yaml:"name"`
	Description        string   `yaml:"description"`
	CertBundle         string   `yaml:"cert_bundle,omitempty"`
	TSLFiles           []string `yaml:"tsl_files,omitempty"`
	TSLURLs            []string `yaml:"tsl_urls,omitempty"`
	FollowRefs         bool     `yaml:"follow_refs"`
	MaxRefDepth        int      `yaml:"max_ref_depth"`
	AllowNetworkAccess bool     `yaml:"allow_network_access"`
	FetchTimeout       string   `yaml:"fetch_timeout"`
	UserAgent          string   `yaml:"user_agent"`
	// LOTLSignerBundle is the path to a PEM file containing trusted LOTL signer certificates.
	// These certificates are used to validate signatures on the List of Trusted Lists (LOTL).
	LOTLSignerBundle string `yaml:"lotl_signer_bundle,omitempty"`
	// RequireSignature controls whether TSLs must have valid signatures.
	// When true, LOTLSignerBundle must also be configured.
	RequireSignature bool `yaml:"require_signature"`
	// FollowPivots enables ETSI TS 119 615 pivot LOTL processing for signer certificate rollover.
	// When true, the registry will fetch pivot LOTLs to discover new signer certificates.
	FollowPivots bool `yaml:"follow_pivots"`
	// AllowStale accepts TSLs whose NextUpdate has passed. By default a stale
	// TSL fails the load (a stale TSL reached only through a reference is dropped).
	AllowStale bool `yaml:"allow_stale,omitempty"`
	// RefreshInterval is how often to re-fetch TSL data in the background,
	// as a duration string (e.g. "6h"). Empty or zero disables background
	// refresh, leaving the registry on whatever it loaded at startup.
	RefreshInterval string `yaml:"refresh_interval,omitempty"`
	// WRPRCServiceTypes lists the TSL service types whose services' certificates
	// may anchor a WRPRC registrar chain (the national registrars). The WRPRC
	// evaluation's trust anchors are exactly those services' certificates —
	// never the unfiltered pool, which mixes Access CAs and every other role:
	// an ordinary access-certificate holder must not be able to self-sign
	// registration claims. Empty means no registrar anchors are configured,
	// and a presented WRPRC fails closed.
	WRPRCServiceTypes []string `yaml:"wrprc_service_types,omitempty"`
	// WRPRCServiceStatuses restricts the WRPRC registrar services further by
	// status. Empty means granted-status services only (the policy default).
	WRPRCServiceStatuses []string `yaml:"wrprc_service_statuses,omitempty"`
	// WRPRCStatusUndetermined is what happens to a WRPRC that references a
	// status list whose status cannot be determined (unreachable,
	// unverifiable or unreadable list): "deny" (the default) or "warn"
	// (accept, with a wrprc_status_warning in the response). A revoked or
	// suspended WRPRC is refused either way.
	WRPRCStatusUndetermined string `yaml:"wrprc_status_undetermined,omitempty"`
	// RevocationMode is how the certificates on a validated path are
	// checked for revocation, through their CRL distribution points and
	// OCSP responders: "warn" (the default, also when absent) allows a
	// revoked certificate and one whose status cannot be determined and
	// reports them, "fail" denies both, "off" does not check.
	RevocationMode string `yaml:"revocation_mode,omitempty"`
}

// WhitelistRegistryConfig contains whitelist registry configuration.
type WhitelistRegistryConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	// RevocationMode is how the certificates on a validated path are
	// checked for revocation, through their CRL distribution points and
	// OCSP responders: "warn" (the default, also when absent) allows a
	// revoked certificate and one whose status cannot be determined and
	// reports them, "fail" denies both, "off" does not check.
	RevocationMode string `yaml:"revocation_mode,omitempty"`
	ConfigFile     string `yaml:"config_file,omitempty"`
	WatchFile      bool   `yaml:"watch_file"`
	// Named lists (new format)
	Lists   map[string][]string `yaml:"lists,omitempty"`
	Actions map[string]string   `yaml:"actions,omitempty"`
	// Legacy fields (backward compatible)
	Issuers         []string `yaml:"issuers,omitempty"`
	Verifiers       []string `yaml:"verifiers,omitempty"`
	TrustedSubjects []string `yaml:"trusted_subjects,omitempty"`
	// AllowHTTP permits JWKS auto-discovery over plain HTTP instead of
	// requiring HTTPS. Testing only - see pkg/registry/static.WhitelistConfig.
	AllowHTTP bool `yaml:"allow_http,omitempty"`
	// TrustX509ViaSystemCA enables the system-CA-pool fallback for whitelisted
	// entities with no JWKS endpoint (e.g. OpenID4VP x509_san_dns or x509_hash
	// client_id_scheme verifiers) - see
	// pkg/registry/static.WhitelistConfig.TrustX509ViaSystemCA.
	TrustX509ViaSystemCA bool `yaml:"trust_x509_via_system_ca,omitempty"`
	// AdditionalTrustedRoots is a list of PEM-encoded CA certificates merged
	// into TrustX509ViaSystemCA's chain-validation pool - see
	// pkg/registry/static.WhitelistConfig.AdditionalTrustedRoots.
	AdditionalTrustedRoots []string `yaml:"additional_trusted_roots,omitempty"`
	// JWKSURIs maps a list entry, exact or prefix, to the JWKS URL its keys
	// come from - see pkg/registry/static.WhitelistConfig.JWKSURIs.
	JWKSURIs map[string]string `yaml:"jwks_uris,omitempty"`
}

// StaticRegistryConfig contains static (always/never trusted) registry configuration.
type StaticRegistryConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
}

// OIDFedRegistryConfig contains OpenID Federation registry configuration.
type OIDFedRegistryConfig struct {
	Enabled            bool                      `yaml:"enabled"`
	Name               string                    `yaml:"name,omitempty"`
	Description        string                    `yaml:"description,omitempty"`
	TrustAnchors       []OIDFedTrustAnchorConfig `yaml:"trust_anchors"`
	RequiredTrustMarks []string                  `yaml:"required_trust_marks,omitempty"`
	EntityTypes        []string                  `yaml:"entity_types,omitempty"`
	CacheTTL           string                    `yaml:"cache_ttl,omitempty"`
	MaxCacheSize       int                       `yaml:"max_cache_size,omitempty"`
	MaxChainDepth      int                       `yaml:"max_chain_depth,omitempty"`
}

// OIDFedTrustAnchorConfig defines a trust anchor for OpenID Federation.
type OIDFedTrustAnchorConfig struct {
	EntityID string `yaml:"entity_id"`
	// JWKS is optional explicit JWKS for the trust anchor (JSON string)
	// If not provided, JWKS will be fetched from the entity configuration
	JWKS string `yaml:"jwks,omitempty"`
}

// DIDWebRegistryConfig contains did:web registry configuration.
type DIDWebRegistryConfig struct {
	Enabled            bool   `yaml:"enabled"`
	Name               string `yaml:"name,omitempty"`
	Description        string `yaml:"description,omitempty"`
	Timeout            string `yaml:"timeout,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
	AllowHTTP          bool   `yaml:"allow_http,omitempty"`
}

// DIDWebVHRegistryConfig contains did:webvh registry configuration.
type DIDWebVHRegistryConfig struct {
	Enabled            bool   `yaml:"enabled"`
	Name               string `yaml:"name,omitempty"`
	Description        string `yaml:"description,omitempty"`
	Timeout            string `yaml:"timeout,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
	AllowHTTP          bool   `yaml:"allow_http,omitempty"`
}

// DIDLocalRegistryConfig contains configuration for the registry that resolves
// the self-contained DID methods -- those that encode their key in the
// identifier itself and so need no network access.
//
// The key is `didlocal` rather than `did` because this is one registry among
// several DID ones, not DID configuration in general: `policy.did` already
// means the latter. It is not named after a method either, unlike `didweb` or
// `didjwks`, because the `methods` list is the point -- the next
// self-contained method should need no new config block. The unpunctuated
// spelling matches its neighbours.
//
// did:web and did:webvh are configured separately, under `didweb` and
// `didwebvh`, because they fetch and cache documents.
type DIDLocalRegistryConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Description string `yaml:"description,omitempty"`
	// Methods lists the DID methods to resolve, e.g. ["key", "jwk"].
	// Empty enables every self-contained method. An unrecognised method is a
	// startup error rather than a warning.
	Methods []string `yaml:"methods,omitempty"`
}

// DIDJWKSRegistryConfig contains did:jwks registry configuration.
type DIDJWKSRegistryConfig struct {
	Enabled              bool   `yaml:"enabled"`
	Name                 string `yaml:"name,omitempty"`
	Description          string `yaml:"description,omitempty"`
	Timeout              string `yaml:"timeout,omitempty"`
	InsecureSkipVerify   bool   `yaml:"insecure_skip_verify,omitempty"`
	AllowHTTP            bool   `yaml:"allow_http,omitempty"`
	DisableOIDCDiscovery bool   `yaml:"disable_oidc_discovery,omitempty"`
}

// MDOCIACARegistryConfig contains mDOC IACA registry configuration.
type MDOCIACARegistryConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Name            string   `yaml:"name,omitempty"`
	Description     string   `yaml:"description,omitempty"`
	IssuerAllowlist []string `yaml:"issuer_allowlist,omitempty"`
	CacheTTL        string   `yaml:"cache_ttl,omitempty"`
	HTTPTimeout     string   `yaml:"http_timeout,omitempty"`
	// RevocationMode is how the certificates on a validated path are
	// checked for revocation, through their CRL distribution points and
	// OCSP responders: "warn" (the default, also when absent) allows a
	// revoked certificate and one whose status cannot be determined and
	// reports them, "fail" denies both, "off" does not check.
	RevocationMode string `yaml:"revocation_mode,omitempty"`
}

// EMRTDRegistryConfig contains eMRTD registry configuration. The registry
// decides whether a Document Signer Certificate (DSC) from an electronic
// passport chains to a reviewed Country Signing CA (CSCA) of the claimed
// issuing state, evaluated at the document signing time.
type EMRTDRegistryConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Name        string `yaml:"name,omitempty"`
	Description string `yaml:"description,omitempty"`
	// AnchorsDir holds CSCA and link certificates as <ALPHA3>/*.pem, where
	// the directory is the ISO 3166-1 alpha-3 issuing state. Point it at the
	// anchors/ tree only, never at candidates/.
	AnchorsDir string `yaml:"anchors_dir,omitempty"`
	// CRLsDir optionally holds <ALPHA3>/*.crl (DER or PEM) for revocation checks.
	CRLsDir string `yaml:"crls_dir,omitempty"`
	// Watch reloads anchors and CRLs when files change.
	Watch bool `yaml:"watch,omitempty"`
}

// MDOCRICALRegistryConfig contains mDOC RICAL (Reader Identity Certificate
// Authority List) registry configuration - authenticates mdoc readers per
// ISO/IEC 18013-5 second-edition Annex F, the reader-side mirror of
// MDOCIACARegistryConfig's issuer trust.
type MDOCRICALRegistryConfig struct {
	Enabled                 bool   `yaml:"enabled"`
	Name                    string `yaml:"name,omitempty"`
	Description             string `yaml:"description,omitempty"`
	RicalProviderURL        string `yaml:"rical_provider_url,omitempty"`
	RicalRootCertificatePEM string `yaml:"rical_root_certificate_pem,omitempty"`
	CacheTTL                string `yaml:"cache_ttl,omitempty"`
	HTTPTimeout             string `yaml:"http_timeout,omitempty"`
	// IgnoreTrustConstraints treats any present RICAL trust constraint as
	// satisfied (the behaviour before they were enforced). Not compliant with
	// ISO/IEC 18013-5 F.3.2.6; off by default.
	IgnoreTrustConstraints bool `yaml:"ignore_trust_constraints,omitempty"`
	// RevocationMode is how the certificates on a validated path are
	// checked for revocation, through their CRL distribution points and
	// OCSP responders: "warn" (the default, also when absent) allows a
	// revoked certificate and one whose status cannot be determined and
	// reports them, "fail" denies both, "off" does not check.
	RevocationMode string `yaml:"revocation_mode,omitempty"`
}

// VICALRegistryConfig contains VICAL (Verified Issuer Certificate Authority
// List) registry configuration - authenticates mdoc issuers per ISO/IEC
// 18013-5 Annex C, the issuer-trust counterpart to MDOCRICALRegistryConfig's
// reader trust.
type VICALRegistryConfig struct {
	Enabled                 bool   `yaml:"enabled"`
	Name                    string `yaml:"name,omitempty"`
	Description             string `yaml:"description,omitempty"`
	VicalProviderURL        string `yaml:"vical_provider_url,omitempty"`
	VicalRootCertificatePEM string `yaml:"vical_root_certificate_pem,omitempty"`
	CacheTTL                string `yaml:"cache_ttl,omitempty"`
	HTTPTimeout             string `yaml:"http_timeout,omitempty"`
	// RevocationMode is how the certificates on a validated path are
	// checked for revocation, through their CRL distribution points and
	// OCSP responders: "warn" (the default, also when absent) allows a
	// revoked certificate and one whose status cannot be determined and
	// reports them, "fail" denies both, "off" does not check.
	RevocationMode string `yaml:"revocation_mode,omitempty"`
}

// FIDOMDS3RegistryConfig contains FIDO Alliance Metadata Service v3
// registry configuration.
type FIDOMDS3RegistryConfig struct {
	Enabled            bool   `yaml:"enabled"`
	Name               string `yaml:"name,omitempty"`
	Description        string `yaml:"description,omitempty"`
	URL                string `yaml:"url,omitempty"`
	FetchTimeout       string `yaml:"fetch_timeout,omitempty"`
	RefreshInterval    string `yaml:"refresh_interval,omitempty"`
	RootCertificatePEM string `yaml:"root_certificate_pem,omitempty"`
	// CachePath persists the raw MDS3 blob to disk so a restart doesn't
	// have to block on (or fail because of) a live fetch - see
	// fidomds3.Config.CachePath's doc for the load/refresh semantics.
	CachePath string `yaml:"cache_path,omitempty"`
}

// LoTERegistryConfig contains ETSI TS 119 602 LoTE registry configuration.
type LoTERegistryConfig struct {
	Enabled             bool     `yaml:"enabled"`
	Name                string   `yaml:"name,omitempty"`
	Description         string   `yaml:"description,omitempty"`
	Sources             []string `yaml:"sources"`
	LoTLSources         []string `yaml:"lotl_sources,omitempty"`
	MaxDereferenceDepth int      `yaml:"max_dereference_depth,omitempty"`
	VerifyJWS           bool     `yaml:"verify_jws,omitempty"`
	// AllowStale accepts lists whose NextUpdate has passed. By default a stale
	// list is refused (direct source) or skipped (LoTL pointer target).
	AllowStale bool `yaml:"allow_stale,omitempty"`
	// RoleSchemeTypes maps an AuthZEN action name to the LoTE types whose
	// entities may act in that role. An action name that is itself a LoTE type
	// URI needs no entry.
	RoleSchemeTypes map[string][]string `yaml:"role_scheme_types,omitempty"`
	// WRPRCSchemeTypes lists the LoTE types whose listed entities may issue
	// WRPRCs (the national registrars). The WRPRC evaluation's trust anchors
	// are exactly the certificates of entities listed under these types —
	// never the global pool, which also holds Access CAs and every other
	// role: an ordinary access-certificate holder must not be able to
	// self-sign registration claims. Empty means no registrar anchors are
	// configured, and a presented WRPRC fails closed.
	WRPRCSchemeTypes []string `yaml:"wrprc_scheme_types,omitempty"`
	// WRPRCStatusUndetermined is what happens to a WRPRC that references a
	// status list whose status cannot be determined (unreachable,
	// unverifiable or unreadable list): "deny" (the default) or "warn"
	// (accept, with a wrprc_status_warning in the response). A revoked or
	// suspended WRPRC is refused either way.
	WRPRCStatusUndetermined string `yaml:"wrprc_status_undetermined,omitempty"`
	// RevocationMode is how the certificates on a validated path are
	// checked for revocation, through their CRL distribution points and
	// OCSP responders: "warn" (the default, also when absent) allows a
	// revoked certificate and one whose status cannot be determined and
	// reports them, "fail" denies both, "off" does not check.
	RevocationMode string `yaml:"revocation_mode,omitempty"`
	// RequireRole denies requests, for directly listed entities as well as
	// CA-anchored chains, without a role that resolves to LoTE types.
	RequireRole bool `yaml:"require_role,omitempty"`
	// TrustAnchorBundle is the path to a PEM file of CA certificates that anchor
	// the x5c chain of the JWS signer of every JSON LoTE and LoTL (compact,
	// flattened or embedded-signature serialisation), and the XMLDSig signer
	// certificate chain of every XML LoTE and every classic TS 119 612 TSL.
	// Required when
	// verify_jws is true (startup is refused without it). When set, signatures
	// are verified even if verify_jws is false: configured anchors are never
	// silently ignored.
	TrustAnchorBundle string `yaml:"trust_anchor_bundle,omitempty"`
	FetchTimeout      string `yaml:"fetch_timeout,omitempty"`
	RefreshInterval   string `yaml:"refresh_interval,omitempty"`
}

// =============================================================================
// Policy Configuration
// =============================================================================

// PoliciesConfig contains trust policy configuration.
// Policies map action.name values to specific trust constraints.
type PoliciesConfig struct {
	// DefaultPolicy is the name of the policy to use when action.name is not specified
	DefaultPolicy string `yaml:"default_policy,omitempty"`

	// FailClosedOnUnknownAction denies requests whose action.name has no
	// matching policy instead of judging them by default_policy. Unknown
	// names are logged once per name either way (at most 256 distinct names are
	// tracked; later new names are denied or defaulted without a log line).
	//
	// Unset means true: once any policy is configured, an action with no
	// policy of its own is a configuration error, and judging it by
	// default_policy applies constraints the operator never chose for it.
	// Set it to false explicitly to restore the fallback.
	//
	// It only takes effect when the policy layer is active at all - that is,
	// when policies are configured, or when this is explicitly true. A config
	// with no policies has not opted into action routing and is unaffected.
	FailClosedOnUnknownAction *bool `yaml:"fail_closed_on_unknown_action,omitempty"`

	// Policies is a map of policy name to policy configuration. Example for the
	// signer of a Token Status List (action.name "status-list-signer"):
	// status-list-signer: {constraints: {require_key_binding: true, allowed_key_types: [x5c, jwk]}, registries: [status-signer-anchors]}
	Policies map[string]*PolicyConfig `yaml:"policies,omitempty"`
}

// FailClosedOnUnknownActionEffective reports the setting actually in force:
// true unless a config explicitly set it to false. See the field's own
// documentation for why the default is fail-closed.
func (p PoliciesConfig) FailClosedOnUnknownActionEffective() bool {
	return p.FailClosedOnUnknownAction == nil || *p.FailClosedOnUnknownAction
}

// ExplicitlyFailClosed reports whether a config set fail_closed_on_unknown_action
// to true itself, rather than inheriting the default. Only an explicit true
// turns the policy layer on for a config that defines no policies; the default
// must not, or a config with no policies would deny every request.
func (p PoliciesConfig) ExplicitlyFailClosed() bool {
	return p.FailClosedOnUnknownAction != nil && *p.FailClosedOnUnknownAction
}

// PolicyConfig defines a trust evaluation policy.
type PolicyConfig struct {
	// Description provides human-readable documentation
	Description string `yaml:"description,omitempty"`

	// Action is the action.name this policy answers for. Empty means the
	// policy's own name (its key under policies.policies), which is how every
	// policy was matched before this setting existed.
	Action string `yaml:"action,omitempty"`

	// CredentialTypes are the credential types (SD-JWT VC vct values and mdoc
	// doctypes) this policy covers for its action. A request naming one of
	// them in action.parameters credential_types or doc_type is judged by
	// this policy. Empty makes the policy the catch-all for its action. When
	// an action has typed policies and no catch-all, a request whose types
	// none of them covers is denied. Two policies may not cover the same type
	// for the same action, and an action may have only one catch-all.
	CredentialTypes []string `yaml:"credential_types,omitempty"`

	// Registries limits evaluation to specific registry names.
	// If empty, all registries are considered.
	Registries []string `yaml:"registries,omitempty"`

	// Constraints contains registry-agnostic constraints
	Constraints *PolicyConstraintsConfig `yaml:"constraints,omitempty"`

	// OIDFed contains OpenID Federation-specific constraints
	OIDFed *OIDFedPolicyConfig `yaml:"oidfed,omitempty"`

	// ETSI contains ETSI TSL-specific constraints
	ETSI *ETSIPolicyConfig `yaml:"etsi,omitempty"`

	// DID contains DID method-specific constraints (did:web, did:webvh)
	DID *DIDPolicyConfig `yaml:"did,omitempty"`

	// MDOCIACA contains mDOC IACA-specific constraints
	MDOCIACA *MDOCIACAPolicyConfig `yaml:"mdociaca,omitempty"`

	// FIDOMDS3 contains FIDO Alliance MDS3-specific constraints
	FIDOMDS3 *FIDOMDS3PolicyConfig `yaml:"fidomds3,omitempty"`

	// EMRTD contains eMRTD document-signer constraints
	EMRTD *EMRTDPolicyConfig `yaml:"emrtd,omitempty"`

	// LoTE scopes the LoTE registry for requests this policy judges.
	LoTE *LoTEPolicyConfig `yaml:"lote,omitempty"`

	// Whitelist scopes the whitelist registry for requests this policy judges.
	Whitelist *WhitelistPolicyConfig `yaml:"whitelist,omitempty"`
}

// LoTEPolicyConfig scopes the LoTE registry for one policy.
type LoTEPolicyConfig struct {
	// SchemeTypes are the LoTE types whose entities may act for requests this
	// policy judges. When set, they replace registries.lote.role_scheme_types
	// for those requests and count as a role for require_role.
	SchemeTypes []string `yaml:"scheme_types,omitempty"`
}

// WhitelistPolicyConfig scopes the whitelist registry for one policy.
type WhitelistPolicyConfig struct {
	// Lists are the whitelist lists a subject must be on for requests this
	// policy judges. When set, they replace the whitelist's actions mapping
	// for those requests, and trusted_subjects counts only if it is named.
	Lists []string `yaml:"lists,omitempty"`
}

// PolicyConstraintsConfig contains registry-agnostic trust constraints.
type PolicyConstraintsConfig struct {
	// RequireKeyBinding requires that a key be provided and validated.
	RequireKeyBinding bool `yaml:"require_key_binding,omitempty"`

	// AllowedKeyTypes restricts accepted key types (e.g., ["x5c", "jwk"])
	AllowedKeyTypes []string `yaml:"allowed_key_types,omitempty"`

	// ReturnVerifierIDs lists the verifier identifier types to return in the
	// evaluation response context member verifier_ids. Supported types:
	// semantic, x509_san_dns, x509_san_uri, decentralized_identifier, openid_federation. Empty (default) returns none.
	// Unknown names are rejected at startup.
	ReturnVerifierIDs []string `yaml:"return_verifier_ids,omitempty"`

	// ReturnTrustAnchors lists the trust anchor list types to return in the
	// evaluation response context member trust_anchors, for offline (proximity)
	// validation. Supported types: vical, rical. Empty (default) returns none.
	// Unknown names are rejected at startup.
	ReturnTrustAnchors []string `yaml:"return_trust_anchors,omitempty"`
}

// OIDFedPolicyConfig contains OpenID Federation-specific policy constraints.
type OIDFedPolicyConfig struct {
	// RequiredTrustMarks specifies trust mark types that MUST be present
	RequiredTrustMarks []string `yaml:"required_trust_marks,omitempty"`

	// EntityTypes filters by OpenID Federation entity types
	EntityTypes []string `yaml:"entity_types,omitempty"`

	// MaxChainDepth limits trust chain resolution depth
	MaxChainDepth int `yaml:"max_chain_depth,omitempty"`

	// CredentialTypeTrustMarks maps credential type identifiers (VCT) to the
	// trust marks required for that type. When a request carries
	// credential_types, the matching trust marks are added to the required set.
	// Example: {"eu.europa.ec.eudi.pid.1": ["https://trust.eu/wallet/pid-issuer"]}
	CredentialTypeTrustMarks map[string][]string `yaml:"credential_type_trust_marks,omitempty"`
}

// ETSIPolicyConfig contains ETSI TSL-specific policy constraints.
// Every field here maps 1:1 onto registry.ETSIPolicyConstraints; keep the two
// in step, because a constraint with no field on this side is not rejected by
// the YAML decoder, it is silently discarded (see TestPolicyConfigCoversEveryConstraint).
type ETSIPolicyConfig struct {
	// ServiceTypes filters by ETSI service type URIs
	ServiceTypes []string `yaml:"service_types,omitempty"`

	// ServiceStatuses filters by ETSI service status URIs
	ServiceStatuses []string `yaml:"service_statuses,omitempty"`

	// Countries filters by country codes (e.g., ["DE", "FR"])
	Countries []string `yaml:"countries,omitempty"`

	// CredentialTypes specifies credential type identifiers (e.g., SD-JWT VCT
	// values) that the policy scopes the evaluation to.
	CredentialTypes []string `yaml:"credential_types,omitempty"`

	// RequiredCertPolicyOIDs specifies certificate policy OIDs that MUST appear
	// in the leaf certificate's Certificate Policies extension, used to
	// distinguish access certificates (ETSI TS 119 411-8) from generic TLS
	// certificates.
	RequiredCertPolicyOIDs []string `yaml:"required_cert_policy_oids,omitempty"`

	// ExtractRPIdentity controls whether RP identity information (Subject DN,
	// SANs, serial number) is extracted from the leaf certificate and returned
	// in the response trust metadata.
	ExtractRPIdentity bool `yaml:"extract_rp_identity,omitempty"`

	// AllowedAttributes lists the attribute names the RP is entitled to
	// request. Over-request detection per TS 119 475 does not run at all
	// unless this is set.
	AllowedAttributes []string `yaml:"allowed_attributes,omitempty"`

	// StrictEntitlementCheck rejects over-requesting RPs instead of returning
	// warnings alongside an allow decision.
	StrictEntitlementCheck bool `yaml:"strict_entitlement_check,omitempty"`

	// AllowIntermediaries accepts intermediary/broker presentation requests
	// and surfaces intermediary metadata. For a request carrying a WRPRC
	// (request context wrprc — the ETSI TS 119 472-2 s6.3.2.2
	// registration_cert member's content), this flag gates intermediated
	// presentations: a WRPRC naming an acting intermediary (ETSI TS 119 475
	// Table 10 act) is denied unless this is true, and when true the
	// presenting WRPAC must bind to the recorded intermediary. Defaults to
	// false.
	AllowIntermediaries bool `yaml:"allow_intermediaries,omitempty"`
}

// DIDPolicyConfig contains DID method-specific policy constraints.
type DIDPolicyConfig struct {
	// AllowedDomains restricts DIDs to specific domains.
	// Supports wildcards: "*.example.com" matches "sub.example.com"
	AllowedDomains []string `yaml:"allowed_domains,omitempty"`

	// RequiredVerificationMethods requires the DID document to contain every listed verification method type (exact, case-sensitive match on verificationMethod[].type).
	RequiredVerificationMethods []string `yaml:"required_verification_methods,omitempty"`

	// RequiredServices requires specific service types in the DID document.
	RequiredServices []string `yaml:"required_services,omitempty"`

	// RequireVerifiableHistory (did:webvh only) requires valid verifiable history.
	RequireVerifiableHistory bool `yaml:"require_verifiable_history,omitempty"`
}

// MDOCIACAPolicyConfig contains mDOC IACA-specific policy constraints.
type MDOCIACAPolicyConfig struct {
	// IssuerAllowlist restricts to specific credential issuers.
	IssuerAllowlist []string `yaml:"issuer_allowlist,omitempty"`

	// RequireIACAEndpoint requires the issuer to publish mdoc_iacas_uri.
	RequireIACAEndpoint bool `yaml:"require_iaca_endpoint,omitempty"`
}

// EMRTDPolicyConfig contains eMRTD document-signer policy constraints.
//
// By default the emrtd registry ignores the basicConstraints
// pathLenConstraint of anchors and link certificates, because real CSCAs often
// carry pathLen=0 yet sign link certificates for their successors. These keys
// opt in to enforcing it. Clients cannot set them.
type EMRTDPolicyConfig struct {
	// PathLenMode is "ignore" (default) or "enforce". With "enforce",
	// pathLenConstraint is applied per RFC 5280 6.1.4 to the issuers on the
	// path DSC -> [link certificates] -> CSCA: it limits the number of
	// non-self-issued intermediate CAs below the issuer (self-issued link
	// certificates do not count), a certificate without one is unlimited.
	// Violations are denied as chain_invalid. Any other value fails config
	// validation.
	PathLenMode string `yaml:"path_len_mode,omitempty"`

	// PathLenOverride, when set, is used instead of a certificate's own
	// pathLenConstraint for every CSCA and link certificate acting as an
	// issuer in the chain (including certificates that have none), and
	// implies "enforce". Must be >= 0; conflicts with path_len_mode "ignore".
	PathLenOverride *int `yaml:"path_len_override,omitempty"`

	// CRLMode is "best-effort" (default) or "require-current". With
	// "require-current", every issuing CA on the path needs a verified CRL
	// that is current, otherwise the document signer is denied as
	// crl_unavailable (no verified CRL) or crl_stale (only stale ones). Best
	// effort keeps today's behaviour: a missing or stale CRL means not
	// revoked. Any other value fails config validation.
	CRLMode string `yaml:"crl_mode,omitempty"`

	// CRLMaxAge is a Go duration (for example 168h). With "require-current",
	// a CRL whose thisUpdate is older than this is not current, in addition
	// to the rule that a CRL past nextUpdate is never current. Empty means
	// only nextUpdate applies.
	CRLMaxAge string `yaml:"crl_max_age,omitempty"`

	// CRLCountries limits "require-current" to these issuing states
	// (ISO 3166-1 alpha-3, upper case). Empty means every state.
	CRLCountries []string `yaml:"crl_countries,omitempty"`

	// CRLExemptCountries are states for which "require-current" is not
	// applied, for example states that publish no CRL. Must not overlap
	// crl_countries.
	CRLExemptCountries []string `yaml:"crl_exempt_countries,omitempty"`
}

// CRLMaxAgeDuration parses CRLMaxAge; an empty value is zero.
func (e *EMRTDPolicyConfig) CRLMaxAgeDuration() (time.Duration, error) {
	if e == nil || e.CRLMaxAge == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(e.CRLMaxAge)
	if err != nil {
		return 0, fmt.Errorf("emrtd.crl_max_age %q is not a duration: %w", e.CRLMaxAge, err)
	}
	return d, nil
}

// FIDOMDS3PolicyConfig contains FIDO Alliance MDS3-specific policy constraints.
type FIDOMDS3PolicyConfig struct {
	// AllowedAAGUIDs restricts trust to specific AAGUIDs, regardless of MDS3
	// certification status.
	AllowedAAGUIDs []string `yaml:"allowed_aaguids,omitempty"`

	// BlockedAAGUIDs denies specific AAGUIDs even if MDS3 certifies them.
	// Only applied when AllowedAAGUIDs is empty.
	BlockedAAGUIDs []string `yaml:"blocked_aaguids,omitempty"`
}

// ServerConfig contains HTTP server configuration settings.
type ServerConfig struct {
	Host        string    `yaml:"host"`
	Port        string    `yaml:"port"`
	ExternalURL string    `yaml:"external_url"` // External URL for PDP discovery (e.g., https://pdp.example.com)
	TLS         TLSConfig `yaml:"tls"`
	// MaxBatchEvaluations bounds the number of items in one POST /evaluations
	// request. 0 selects the default (50).
	MaxBatchEvaluations int `yaml:"max_batch_evaluations"`
}

// TLSConfig contains TLS/HTTPS server configuration settings.
type TLSConfig struct {
	Enabled  bool   `yaml:"enabled"`   // Enable TLS/HTTPS
	CertFile string `yaml:"cert_file"` // Path to TLS certificate file
	KeyFile  string `yaml:"key_file"`  // Path to TLS private key file
}

// LoggingConfig contains logging configuration settings.
type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
	Output string `yaml:"output"`
}

// SecurityConfig contains security-related configuration settings.
type SecurityConfig struct {
	RateLimitRPS         int      `yaml:"rate_limit_rps"`
	EnableCORS           bool     `yaml:"enable_cors"`
	AllowedOrigins       []string `yaml:"allowed_origins"`
	MaxResponseBodyBytes int      `yaml:"max_response_body_bytes,omitempty"` // Max HTTP response body size in bytes (default: 10MB)
	// TrustedProxies lists the CIDRs whose X-Forwarded-For and X-Real-IP
	// headers may be believed when determining a client's address. Empty
	// (the default) trusts none of them, so the peer address is used.
	//
	// This matters because rate limiting keys on the client address: if a
	// directly reachable client's forwarded headers were trusted, it could
	// rotate X-Forwarded-For and get a fresh bucket on every request.
	// Deployments behind a load balancer must list it here for per-client
	// limiting to work at all.
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`
}

// DefaultConfig returns a Config with sensible default values.
func DefaultConfig() *Config {
	return &Config{
		Server: ServerConfig{
			Host: "127.0.0.1",
			Port: "6001",
			TLS: TLSConfig{
				Enabled:  false,
				CertFile: "",
				KeyFile:  "",
			},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "text",
			Output: "stdout",
		},
		Security: SecurityConfig{
			RateLimitRPS:         100,
			EnableCORS:           false,
			AllowedOrigins:       []string{},
			MaxResponseBodyBytes: 10 * 1024 * 1024, // 10 MB
		},
	}
}

// LoadConfig loads configuration from a YAML file and applies environment variable overrides.
// It returns the merged configuration or an error if loading fails.
//
// Environment variables override configuration file values using the GT_ prefix:
//   - GT_HOST, GT_PORT for server settings
//   - GT_LOG_LEVEL, GT_LOG_FORMAT, GT_LOG_OUTPUT for logging
//   - GT_RATE_LIMIT_RPS for security settings
//
// If configPath is empty, only default values and environment variables are used.
func LoadConfig(configPath string) (*Config, error) {
	// Start with defaults
	cfg := DefaultConfig()

	// Load from file if path provided
	if configPath != "" {
		// Validate config path before loading
		if err := validation.ValidateConfigPath(configPath); err != nil {
			return nil, fmt.Errorf("invalid config path: %w", err)
		}

		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read config file: %w", err)
		}

		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("failed to parse config file: %w", err)
		}

		cfg.unknownKeys = findUnknownKeys(data)
	}

	// Apply environment variable overrides
	applyEnvOverrides(cfg)

	return cfg, nil
}

// applyEnvOverrides applies environment variable overrides to the configuration.
// Environment variables take precedence over config file values.
func applyEnvOverrides(cfg *Config) {
	// Server configuration
	if v := os.Getenv("GT_HOST"); v != "" {
		cfg.Server.Host = v
	}
	if v := os.Getenv("GT_PORT"); v != "" {
		cfg.Server.Port = v
	}
	if v := os.Getenv("GT_EXTERNAL_URL"); v != "" {
		cfg.Server.ExternalURL = v
	}

	// TLS configuration
	if v := os.Getenv("GT_TLS_ENABLED"); v != "" {
		cfg.Server.TLS.Enabled = strings.ToLower(v) == "true" || v == "1"
	}
	if v := os.Getenv("GT_TLS_CERT_FILE"); v != "" {
		cfg.Server.TLS.CertFile = v
	}
	if v := os.Getenv("GT_TLS_KEY_FILE"); v != "" {
		cfg.Server.TLS.KeyFile = v
	}

	// Logging configuration
	if v := os.Getenv("GT_LOG_LEVEL"); v != "" {
		cfg.Logging.Level = v
	}
	if v := os.Getenv("GT_LOG_FORMAT"); v != "" {
		cfg.Logging.Format = v
	}
	if v := os.Getenv("GT_LOG_OUTPUT"); v != "" {
		cfg.Logging.Output = v
	}

	// Security configuration
	if v := os.Getenv("GT_RATE_LIMIT_RPS"); v != "" {
		if rps, err := strconv.Atoi(v); err == nil {
			cfg.Security.RateLimitRPS = rps
		}
	}
	if v := os.Getenv("GT_ENABLE_CORS"); v != "" {
		cfg.Security.EnableCORS = strings.ToLower(v) == "true" || v == "1"
	}
	if v := os.Getenv("GT_ALLOWED_ORIGINS"); v != "" {
		cfg.Security.AllowedOrigins = strings.Split(v, ",")
	}
	if v := os.Getenv("GT_MAX_RESPONSE_BODY_BYTES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Security.MaxResponseBodyBytes = n
		}
	}
}

// Validate checks if the configuration is valid.
// It returns an error if any configuration value is invalid.
func (c *Config) Validate() error {
	// Validate server configuration
	if c.Server.Port == "" {
		return fmt.Errorf("server port cannot be empty")
	}
	if c.Server.MaxBatchEvaluations < 0 {
		return fmt.Errorf("server.max_batch_evaluations must not be negative")
	}

	// Validate TLS configuration
	if c.Server.TLS.Enabled {
		if c.Server.TLS.CertFile == "" {
			return fmt.Errorf("TLS certificate file is required when TLS is enabled")
		}
		if c.Server.TLS.KeyFile == "" {
			return fmt.Errorf("TLS key file is required when TLS is enabled")
		}
		// Check if certificate and key files exist
		if err := validation.ValidateFilePath(c.Server.TLS.CertFile); err != nil {
			return fmt.Errorf("invalid TLS certificate file: %w", err)
		}
		if err := validation.ValidateFilePath(c.Server.TLS.KeyFile); err != nil {
			return fmt.Errorf("invalid TLS key file: %w", err)
		}
	}

	// Validate logging configuration
	validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true, "fatal": true}
	if !validLevels[strings.ToLower(c.Logging.Level)] {
		return fmt.Errorf("invalid log level: %s", c.Logging.Level)
	}

	validFormats := map[string]bool{"text": true, "json": true}
	if !validFormats[strings.ToLower(c.Logging.Format)] {
		return fmt.Errorf("invalid log format: %s", c.Logging.Format)
	}

	// Validate security configuration
	if c.Security.RateLimitRPS < 0 {
		return fmt.Errorf("rate limit RPS must not be negative (0 disables rate limiting)")
	}

	// Validate ETSI registry configuration
	if c.Registries.ETSI != nil && c.Registries.ETSI.Enabled {
		if c.Registries.ETSI.RequireSignature && c.Registries.ETSI.LOTLSignerBundle == "" {
			return fmt.Errorf("ETSI registry: lotl_signer_bundle is required when require_signature is true")
		}
		if err := validateWRPRCStatusUndetermined(c.Registries.ETSI.WRPRCStatusUndetermined); err != nil {
			return fmt.Errorf("ETSI registry: %w", err)
		}
	}

	// Validate LoTE registry configuration: signature verification without
	// trust anchors would verify nothing, so it is refused (issue #200).
	if l := c.Registries.LoTE; l != nil && l.Enabled {
		if l.VerifyJWS && l.TrustAnchorBundle == "" {
			return fmt.Errorf("LoTE registry: trust_anchor_bundle is required when verify_jws is true")
		}
		if err := validateWRPRCStatusUndetermined(l.WRPRCStatusUndetermined); err != nil {
			return fmt.Errorf("LoTE registry: %w", err)
		}
	}

	// Validate revocation modes; an unknown value stops startup instead of
	// running with a weaker check than the operator meant.
	if r := c.Registries.MDOCIACA; r != nil && r.Enabled {
		if _, err := registry.ParseRevocationMode(r.RevocationMode); err != nil {
			return fmt.Errorf("mdociaca registry: %w", err)
		}
	}
	if r := c.Registries.MDOCRICAL; r != nil && r.Enabled {
		if _, err := registry.ParseRevocationMode(r.RevocationMode); err != nil {
			return fmt.Errorf("mdocrical registry: %w", err)
		}
	}
	if r := c.Registries.VICAL; r != nil && r.Enabled {
		if _, err := registry.ParseRevocationMode(r.RevocationMode); err != nil {
			return fmt.Errorf("vical registry: %w", err)
		}
	}
	if r := c.Registries.ETSI; r != nil && r.Enabled {
		if _, err := registry.ParseRevocationMode(r.RevocationMode); err != nil {
			return fmt.Errorf("etsi registry: %w", err)
		}
	}
	if r := c.Registries.LoTE; r != nil && r.Enabled {
		if _, err := registry.ParseRevocationMode(r.RevocationMode); err != nil {
			return fmt.Errorf("lote registry: %w", err)
		}
	}
	if r := c.Registries.Whitelist; r != nil && r.Enabled {
		if _, err := registry.ParseRevocationMode(r.RevocationMode); err != nil {
			return fmt.Errorf("whitelist registry: %w", err)
		}
	}
	if r := c.Registries.SystemCertPool; r != nil && r.Enabled {
		if _, err := registry.ParseRevocationMode(r.RevocationMode); err != nil {
			return fmt.Errorf("systemcertpool registry: %w", err)
		}
	}

	// Validate policy constraints; unknown values fail closed at startup.
	for name, p := range c.Policies.Policies {
		if p != nil {
			if err := p.EMRTD.validate(); err != nil {
				return fmt.Errorf("policy %q: %w", name, err)
			}
			if err := p.Constraints.validate(); err != nil {
				return fmt.Errorf("policy %q: %w", name, err)
			}
			if err := registry.ValidatePolicyCredentialTypes(p.CredentialTypes); err != nil {
				return fmt.Errorf("policy %q: %w", name, err)
			}
			if p.LoTE != nil {
				if err := nonEmptyEntries("lote.scheme_types", p.LoTE.SchemeTypes); err != nil {
					return fmt.Errorf("policy %q: %w", name, err)
				}
			}
			if p.Whitelist != nil {
				if err := nonEmptyEntries("whitelist.lists", p.Whitelist.Lists); err != nil {
					return fmt.Errorf("policy %q: %w", name, err)
				}
			}
		}
	}
	if err := c.validatePolicySelection(); err != nil {
		return err
	}

	if err := c.validateDefaultPolicyConstraints(); err != nil {
		return err
	}
	if err := c.validateMappedActionsHavePolicies(); err != nil {
		return err
	}

	return nil
}

// nonEmptyEntries refuses an empty list or an empty entry in a setting that,
// when present, must name something.
func nonEmptyEntries(setting string, entries []string) error {
	if len(entries) == 0 {
		return fmt.Errorf("%s is empty; remove it or name at least one", setting)
	}
	for _, e := range entries {
		if strings.TrimSpace(e) == "" {
			return fmt.Errorf("%s has an empty entry", setting)
		}
	}
	return nil
}

// PolicyAction returns the action.name the policy named name answers for.
func (p *PolicyConfig) PolicyAction(name string) string {
	if p != nil && p.Action != "" {
		return p.Action
	}
	return name
}

// DeclaredActions returns the action names the configured policies answer
// for.
func (p PoliciesConfig) DeclaredActions() map[string]bool {
	out := make(map[string]bool, len(p.Policies))
	for name, pc := range p.Policies {
		if pc != nil {
			out[pc.PolicyAction(name)] = true
		}
	}
	return out
}

// validatePolicySelection refuses policies that would make the policy for a
// request ambiguous: two covering the same credential type for one action,
// or two catch-alls (no credential_types) for one action. Only the action and
// credential_types settings can produce either, so a config that does not
// use them is unaffected.
func (c *Config) validatePolicySelection() error {
	names := make([]string, 0, len(c.Policies.Policies))
	for name, p := range c.Policies.Policies {
		if p != nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	catchAll := map[string]string{}
	byType := map[string]map[string]string{}
	for _, name := range names {
		p := c.Policies.Policies[name]
		action := p.PolicyAction(name)
		if len(p.CredentialTypes) == 0 {
			if other, ok := catchAll[action]; ok {
				return fmt.Errorf("policies %q and %q both answer for action %q without credential_types; "+
					"at most one policy per action may leave credential_types empty", other, name, action)
			}
			catchAll[action] = name
			continue
		}
		if byType[action] == nil {
			byType[action] = map[string]string{}
		}
		for _, t := range p.CredentialTypes {
			if other, ok := byType[action][t]; ok {
				return fmt.Errorf("policies %q and %q both cover credential type %q for action %q", other, name, t, action)
			}
			byType[action][t] = name
		}
	}
	return nil
}

// validateDefaultPolicyConstraints refuses a default_policy that carries no
// constraints block. Such a policy requires neither key binding nor any
// particular key type, and because it is what every unmatched action falls
// back to, it is the weakest setting in the deployment - chosen by writing
// nothing. Silence must not mean "require nothing".
func (c *Config) validateDefaultPolicyConstraints() error {
	name := c.Policies.DefaultPolicy
	if name == "" {
		return nil
	}
	p, ok := c.Policies.Policies[name]
	if !ok || p == nil {
		// Startup only warns about this and then installs no default policy at
		// all, so a request with no action.name - and, with the fallback
		// enabled, every unmatched action - would run with no constraints. A
		// default_policy naming something that does not exist is a typo, not a
		// way to ask for that.
		return fmt.Errorf(
			"policies.default_policy is %q, but no policy of that name is defined under policies.policies; "+
				"define it, or remove default_policy", name)
	}
	if p.Constraints == nil {
		return fmt.Errorf(
			"policies.default_policy %q has no constraints block, so it requires neither key binding nor an allowed key type, "+
				"and it is what every action without its own policy falls back to; "+
				"set policies.policies.%s.constraints.require_key_binding explicitly",
			name, name)
	}
	return nil
}

// validateMappedActionsHavePolicies reports actions that a registry routes but
// that have no policy of their own.
//
// A registry's actions map and policies.policies are independent, and in a
// rendered config they look alike - both are "<action>: <name>" pairs under a
// nested key - so a mapped action reads as though a policy covered it. With
// fail-closed in force every such action is denied at request time, which is a
// slow and confusing way to find a config error. Report it at startup instead,
// naming every affected action at once.
func (c *Config) validateMappedActionsHavePolicies() error {
	w := c.Registries.Whitelist
	// A disabled registry is never installed (see cmd/gt: the whitelist is
	// registered only when Enabled), so a stale mapping in it routes nothing
	// and must not keep an otherwise usable deployment from starting.
	if w == nil || !w.Enabled || len(c.Policies.Policies) == 0 {
		return nil
	}
	if !c.Policies.FailClosedOnUnknownActionEffective() {
		return nil // the fallback is deliberate; these actions take default_policy
	}

	// With config_file set, the mappings in force come from that file and the
	// inline map is usually empty. Checking only the inline map would pass
	// silently in exactly the case this check exists for.
	// The legacy issuers and verifiers lists map actions too, so check the
	// mappings the registry resolves, not only the explicit ones.
	wc := static.WhitelistConfig{Actions: w.Actions, Issuers: w.Issuers, Verifiers: w.Verifiers}
	if w.ConfigFile != "" {
		loaded, err := static.LoadWhitelistConfig(w.ConfigFile)
		if err != nil {
			return fmt.Errorf("registries.whitelist.config_file %q could not be read to check its action mappings: %w", w.ConfigFile, err)
		}
		wc = loaded
	}
	actions := wc.ResolvedActions()
	if len(actions) == 0 {
		return nil
	}

	// A null entry (credential-issuer: ~) defines no policy, and a policy
	// answers for its action setting, or for its name without one.
	declared := c.Policies.DeclaredActions()
	hasPolicy := func(action string) bool { return declared[action] }
	// Policies are looked up by the exact action name, so each explicit
	// spelling needs a policy of its own. ResolvedActions lower-cases
	// explicit actions; what it adds beyond them are the legacy defaults,
	// checked separately.
	explicit := map[string]bool{}
	var missing []string
	for action := range wc.Actions {
		explicit[strings.ToLower(action)] = true
		if !hasPolicy(action) {
			missing = append(missing, action)
		}
	}
	for action := range actions {
		if !explicit[action] && !hasPolicy(action) {
			missing = append(missing, action)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf(
		"registries.whitelist maps action(s) %s, but no policy of that name is defined under policies.policies, "+
			"so every request naming one is denied; define a policy for each, or set policies.fail_closed_on_unknown_action: false "+
			"to judge them by default_policy instead",
		strings.Join(quoteAll(missing), ", "))
}

// quoteAll renders names as a readable quoted list for an error message.
func quoteAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = fmt.Sprintf("%q", n)
	}
	return out
}

// validateWRPRCStatusUndetermined accepts "", "deny" and "warn".
func validateWRPRCStatusUndetermined(v string) error {
	switch v {
	case "", "deny", "warn":
		return nil
	}
	return fmt.Errorf("wrprc_status_undetermined %q is invalid: must be \"deny\" or \"warn\"", v)
}

// validate rejects an unknown path_len_mode, a negative path_len_override, and
// an explicit "ignore" combined with an override (contradictory).
func (e *EMRTDPolicyConfig) validate() error {
	if e == nil {
		return nil
	}
	switch e.PathLenMode {
	case "", "ignore", "enforce":
	default:
		return fmt.Errorf("emrtd.path_len_mode %q is invalid: must be \"ignore\" or \"enforce\"", e.PathLenMode)
	}
	if e.PathLenOverride != nil {
		if *e.PathLenOverride < 0 {
			return fmt.Errorf("emrtd.path_len_override must be >= 0, got %d", *e.PathLenOverride)
		}
		if e.PathLenMode == "ignore" {
			return fmt.Errorf("emrtd.path_len_override implies enforcement and conflicts with path_len_mode \"ignore\"")
		}
	}
	maxAge, err := e.CRLMaxAgeDuration()
	if err != nil {
		return err
	}
	if err := registry.ValidateEMRTDCRL(e.CRLMode, maxAge, e.CRLCountries, e.CRLExemptCountries); err != nil {
		return err
	}
	for _, c := range append(append([]string(nil), e.CRLCountries...), e.CRLExemptCountries...) {
		if !emrtd.IsAlpha3(c) {
			return fmt.Errorf("emrtd.crl_countries / crl_exempt_countries: %q is not a known ISO 3166-1 alpha-3 code", c)
		}
	}
	return nil
}

// validate rejects unknown return_verifier_ids type names, so a typo fails at
// startup rather than silently returning nothing.
func (c *PolicyConstraintsConfig) validate() error {
	if c == nil {
		return nil
	}
	for _, t := range c.ReturnVerifierIDs {
		if !authzen.IsSupportedVerifierIDType(t) {
			return fmt.Errorf("constraints.return_verifier_ids: unknown verifier id type %q (supported: %s)",
				t, strings.Join(authzen.SupportedVerifierIDTypes(), ", "))
		}
	}
	for _, t := range c.ReturnTrustAnchors {
		if !authzen.IsSupportedTrustAnchorType(t) {
			return fmt.Errorf("constraints.return_trust_anchors: unknown trust anchor type %q (supported: %s)",
				t, strings.Join(authzen.SupportedTrustAnchorTypes(), ", "))
		}
	}
	return nil
}
