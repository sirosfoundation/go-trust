// Core WRPRC types: the entitlement model, the subject shape, and the
// format-agnostic validator interfaces.
//
// See doc.go for the package overview and the three-step model.

package rpcert

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// WRPRCSubject represents the structured `sub` object in a WRPRC JWT payload
// per TS 119 475 v1.1.1 Table 7. For legal persons, LegalName and ID are set.
// For natural persons, GivenName, FamilyName and ID are set.
type WRPRCSubject struct {
	// LegalName is the trade/legal name of the WRP (legal person).
	// Mapped from `sub.legal_name` (Table 7).
	LegalName string `json:"legal_name,omitempty"`

	// GivenName is the given name (natural person only).
	// Mapped from `sub.given_name` (Table 3).
	GivenName string `json:"given_name,omitempty"`

	// FamilyName is the family name (natural person only).
	// Mapped from `sub.family_name` (Table 3).
	FamilyName string `json:"family_name,omitempty"`

	// ID is the semantic identifier per TS 119 475 clause 5.1.
	// Format: "<scheme>:<country>-<value>", e.g. "LEIXG-529900T8BM49AURSDO55"
	// or "NTRDEX-HRB123456B". Mapped from `sub.id` (Table 7).
	// Must match the organization_identifier in the corresponding WRPAC.
	ID string `json:"id,omitempty"`
}

// MultiLangString is a localised string entry as used in WRPRC `purpose`,
// `service`, etc. fields (TS 119 475 class B.2.6 MultiLangString).
type MultiLangString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// RPEntitlements represents the entitlements and registration data extracted
// from a Relying Party Registration Certificate (WRPRC JWT) or National
// Register lookup. The field names follow the WRPRC JWT payload claim names
// defined in TS 119 475 v1.1.1 Tables 7–10.
type RPEntitlements struct {
	// Subject holds the structured `sub` claim from the WRPRC JWT.
	// For backwards compatibility RPIdentifier is derived from Subject.ID.
	Subject WRPRCSubject `json:"sub"`

	// RPIdentifier is the primary RP identifier derived from Subject.ID.
	// Kept for use by the trust registry matching logic.
	RPIdentifier string `json:"rp_identifier"`

	// TradeName is the `name` claim — the WRP's user-facing trade name
	// (Table 7, tradeName field). This is what wallets display to users.
	TradeName string `json:"name,omitempty"`

	// Country is the two-letter ISO 3166-1 country code where the WRP is
	// established (Table 7, `country` field).
	Country string `json:"country,omitempty"`

	// EntitlementURIs lists the role entitlement URIs from the `entitlements`
	// claim (Table 7, GEN-5.2.4-03). At least one is required. Values are
	// from the Annex A set, e.g. EntitlementNonQEAAProvider.
	EntitlementURIs []string `json:"entitlements,omitempty"`

	// AllowedAttributes lists the top-level claim names extracted from the
	// DCQL `credentials[].claims[].path[0]` entries in the WRPRC payload.
	// Used for over-request detection. Distinct from EntitlementURIs.
	AllowedAttributes []string `json:"allowed_attributes,omitempty"`

	// AllowedClaimPaths holds the registrar's credential query claim paths
	// at their NATIVE granularity, each under its credential format. The
	// flat AllowedAttributes (path[0] of each) remains for display, but
	// authorization decisions must compare these exact paths: flattening
	// [namespace, age_over_18] to namespace would let a grant for one
	// element authorize every element of the namespace.
	AllowedClaimPaths []ClaimPathGrant `json:"allowed_claim_paths,omitempty"`

	// Purpose contains the multi-language purpose descriptions from the
	// `purpose` claim (Table 9). Preserves all language variants.
	Purpose []MultiLangString `json:"purpose,omitempty"`

	// PrivacyPolicyURI is the URL to the WRP's privacy policy (`privacy_policy`).
	PrivacyPolicyURI string `json:"privacy_policy,omitempty"`

	// InfoURI is the general-purpose web address of the WRP (`info_uri`).
	InfoURI string `json:"info_uri,omitempty"`

	// SupportURI is the WRP's user-support address (`support_uri`, Table 10).
	SupportURI string `json:"support_uri,omitempty"`

	// ServiceDescriptions holds the multi-language descriptions of the
	// service the WRP offers, from the `srv_description` claim (v1.2.1) or
	// its former name `service` (v1.1.1). Displayed to users alongside
	// Purpose.
	ServiceDescriptions []MultiLangString `json:"srv_description,omitempty"`

	// RegistryURI is the URL to the national registry entry for this WRP
	// (`registry_uri`, Table 7). Used to resolve registration data.
	RegistryURI string `json:"registry_uri,omitempty"`

	// ServiceIdentifier is a URI that identifies the specific service instance
	// this registration is valid for. Carried in the WRPRC JWT as the
	// "service_identifier" claim (Stefan Santesson's de-facto convention,
	// not yet in ETSI TS 119 475 v1.1.1).
	//
	// When the corresponding WRPAC also carries the same URI under Subject
	// attribute OIDWRPACServiceIdentifier (0.4.0.19475.99.1), the values
	// MUST match — enforced by CheckWRPACWRPRCServiceBinding.
	//
	// TODO(etsi): standardise the WRPRC claim name once ETSI TS 119 475 is updated.
	ServiceIdentifier string `json:"service_identifier,omitempty"`

	// PolicyIDs contains the WRPRC certificate policy identifiers from the
	// `policy_id` claim (OVR-6.1.3-01). The standard WRPRC OID is
	// OIDWRPRCPolicy ("0.4.0.19475.3.1").
	PolicyIDs []string `json:"policy_id,omitempty"`

	// ProvidedAttestations is populated for WRPs with EAA entitlements
	// (QEAA_Provider, Non_Q_EAA_Provider, PUB_EAA_Provider). Contains the
	// `provided_attestations` claim (Table 8, GEN-5.2.4-05).
	ProvidedAttestations []CredentialQuery `json:"provided_attestations,omitempty"`

	// IsPublicBody reflects the `public_body` boolean claim (Table 10).
	IsPublicBody bool `json:"public_body,omitempty"`

	// ActingIntermediary is the identifier of the intermediary presenting this
	// WRPRC on behalf of the RP. Populated from the `act.sub` claim when
	// present (Table 10, GEN-5.2.4-09). The `sub` claim always identifies
	// the final RP, never the intermediary.
	ActingIntermediary string `json:"acting_intermediary,omitempty"`

	// StatusListURI is the URI of the status list for WRPRC revocation
	// checking (`status.status_list.uri`, Table 7).
	StatusListURI string `json:"status_list_uri,omitempty"`

	// StatusListIndex is the index within the status list for this WRPRC
	// (`status.status_list.idx`, Table 7).
	StatusListIndex int `json:"status_list_idx,omitempty"`

	// RegistrationStatus indicates the RP's current registration status.
	// Values: "registered", "suspended", "revoked", "not_found".
	RegistrationStatus RegistrationStatus `json:"registration_status"`

	// ValidFrom is when the registration/entitlements become valid (from `iat`).
	ValidFrom *time.Time `json:"valid_from,omitempty"`

	// ValidUntil is when the registration/entitlements expire (from `exp`,
	// GEN-5.2.4-08: must be within 12 months of iat).
	ValidUntil *time.Time `json:"valid_until,omitempty"`

	// Raw contains the raw registration certificate data for downstream consumers.
	// Excluded from JSON serialization to avoid leaking certificate material.
	Raw interface{} `json:"-"`
}

// RegistrationStatus represents the registration state of an RP.
type RegistrationStatus string

const (
	StatusRegistered RegistrationStatus = "registered"
	StatusSuspended  RegistrationStatus = "suspended"
	StatusRevoked    RegistrationStatus = "revoked"
	StatusNotFound   RegistrationStatus = "not_found"
	StatusUnknown    RegistrationStatus = "unknown"
)

// IsValid returns true if the RP's registration status allows presentations.
func (e *RPEntitlements) IsValid() bool {
	if e.RegistrationStatus != StatusRegistered {
		return false
	}
	now := time.Now()
	if e.ValidFrom != nil && now.Before(*e.ValidFrom) {
		return false
	}
	if e.ValidUntil != nil && now.After(*e.ValidUntil) {
		return false
	}
	return true
}

// RegistrationCertValidator validates a Relying Party Registration Certificate
// and extracts entitlements from it. Implementations handle specific WRPRC formats
// (X.509, SD-JWT, CBOR, etc.).
type RegistrationCertValidator interface {
	// Validate parses and validates the registration certificate data,
	// returning the extracted entitlements. The certData format depends
	// on the implementation (PEM-encoded X.509, SD-JWT string, CBOR bytes, etc.).
	Validate(ctx context.Context, certData []byte) (*RPEntitlements, error)

	// Format returns the certificate format this validator handles
	// (e.g., "x509", "sd-jwt", "cbor").
	Format() string
}

// NationalRegisterClient queries the National Register API (TS5/TS6) to look up
// RP registration data when no WRPRC is provided by the RP.
type NationalRegisterClient interface {
	// LookupRP queries the register for an RP's registration status and entitlements.
	LookupRP(ctx context.Context, rpIdentifier string) (*RPEntitlements, error)

	// Healthy returns true if the register API is reachable.
	Healthy() bool
}

// OverRequestResult contains the result of comparing requested attributes
// against RP entitlements.
type OverRequestResult struct {
	// Allowed lists attributes the RP is entitled to request.
	Allowed []string `json:"allowed"`

	// Requested lists all attributes the RP is requesting.
	Requested []string `json:"requested"`

	// OverRequested lists attributes requested but not in the RP's entitlements.
	OverRequested []string `json:"over_requested,omitempty"`

	// IsOverRequest is true if the RP is requesting attributes beyond their entitlements.
	IsOverRequest bool `json:"is_over_request"`
}

// DetectOverRequest compares the requested attributes against the RP's
// entitled attributes (from the WRPRC `credentials[].claims[]` DCQL paths)
// and returns details about any over-request.
// Note: EntitlementURIs (RP role) and AllowedAttributes (DCQL claim paths)
// are distinct — this function operates on AllowedAttributes only.
func DetectOverRequest(entitlements *RPEntitlements, requestedAttributes []string) *OverRequestResult {
	if entitlements == nil || len(entitlements.AllowedAttributes) == 0 {
		// No entitlement data available — cannot determine over-request
		return &OverRequestResult{
			Requested:     requestedAttributes,
			IsOverRequest: false,
		}
	}

	allowed := make(map[string]bool, len(entitlements.AllowedAttributes))
	for _, attr := range entitlements.AllowedAttributes {
		allowed[attr] = true
	}

	var overRequested []string
	for _, attr := range requestedAttributes {
		if !allowed[attr] {
			overRequested = append(overRequested, attr)
		}
	}

	return &OverRequestResult{
		Allowed:       entitlements.AllowedAttributes,
		Requested:     requestedAttributes,
		OverRequested: overRequested,
		IsOverRequest: len(overRequested) > 0,
	}
}

// Config configures the RP certificate validation pipeline.
type Config struct {
	// CertFormat specifies the expected WRPRC format ("x509", "sd-jwt", "cbor").
	// Determines which RegistrationCertValidator implementation is used.
	CertFormat string `json:"cert_format,omitempty" yaml:"cert_format,omitempty"`

	// RegisterURL is the base URL for the National Register API (TS5/TS6).
	// Used as fallback when no WRPRC is provided by the RP.
	RegisterURL string `json:"register_url,omitempty" yaml:"register_url,omitempty"`

	// StrictEntitlementCheck controls whether over-request results in rejection (true)
	// or just a warning in the response (false). Defaults to false (warn-only).
	StrictEntitlementCheck bool `json:"strict_entitlement_check,omitempty" yaml:"strict_entitlement_check,omitempty"`

	// AllowWithoutWRPRC controls whether presentations are allowed when no WRPRC
	// is available and the National Register lookup fails. Defaults to true.
	AllowWithoutWRPRC bool `json:"allow_without_wrprc,omitempty" yaml:"allow_without_wrprc,omitempty"`

	// Timeout for National Register API calls.
	Timeout time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		CertFormat:             "jwt",
		StrictEntitlementCheck: false,
		AllowWithoutWRPRC:      true,
		Timeout:                10 * time.Second,
	}
}

// ValidatorRegistry maps certificate formats to their validators.
// This allows runtime selection of the appropriate validator based on config.
type ValidatorRegistry struct {
	validators map[string]RegistrationCertValidator
}

// NewValidatorRegistry creates a new ValidatorRegistry.
func NewValidatorRegistry() *ValidatorRegistry {
	return &ValidatorRegistry{
		validators: make(map[string]RegistrationCertValidator),
	}
}

// Register adds a validator for the given format.
func (r *ValidatorRegistry) Register(format string, v RegistrationCertValidator) {
	r.validators[format] = v
}

// Get returns the validator for the given format, or an error if not registered
// or if a nil validator was registered.
func (r *ValidatorRegistry) Get(format string) (RegistrationCertValidator, error) {
	v, ok := r.validators[format]
	if !ok {
		return nil, fmt.Errorf("no registration certificate validator registered for format %q", format)
	}
	if v == nil {
		return nil, fmt.Errorf("registration certificate validator for format %q is nil", format)
	}
	return v, nil
}

// Formats returns the list of registered validator formats.
func (r *ValidatorRegistry) Formats() []string {
	formats := make([]string, 0, len(r.validators))
	for f := range r.validators {
		formats = append(formats, f)
	}
	return formats
}

// ClaimPathGrant is one registrar-granted claim path under its credential
// format — the grant at its native granularity.
type ClaimPathGrant struct {
	// Format is the credential format the grant's query names (e.g.
	// "dc+sd-jwt", "mso_mdoc"). Empty for a format-less representation such
	// as a flat requested_attributes entry.
	Format string `json:"format,omitempty"`

	// Path is the full claim path (e.g. ["given_name"] or
	// ["org.iso.18013.5.1", "age_over_18"]).
	Path []string `json:"path"`

	// Types are the credential types the query names in its meta — the
	// vct_values of an SD-JWT VC query, the doctype_value of an mdoc
	// query (see CredentialTypes). Empty when the query names none, and
	// for a flat requested_attributes entry.
	Types []string `json:"types,omitempty"`

	// Flat marks a requested claim from a flat requested_attributes entry,
	// which names no credential and matches by path alone. A requested claim
	// from a DCQL query is never flat, even when its format is missing.
	Flat bool `json:"-"`
}

// claimPathGrants extracts the grant paths from the WRPRC's credential
// queries, each under its query's format.
func claimPathGrants(creds []wrprcCredential) []ClaimPathGrant {
	var grants []ClaimPathGrant
	for _, cred := range creds {
		// One type list per credential, shared by its claims' grants.
		types := CredentialTypes(cred.Format, cred.Meta)
		for _, claim := range cred.entries() {
			if len(claim.Path) > 0 {
				grants = append(grants, ClaimPathGrant{Format: cred.Format, Path: claim.Path, Types: types})
			}
		}
	}
	return grants
}

// EqualClaimPath reports whether two claim paths are element-wise equal.
func EqualClaimPath(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// DetectOverRequestPaths compares the requested claims against the
// registrar's granted claim paths at their native granularity. A requested
// claim is allowed only when grants carry the exact same path — with the
// credential format matched whenever both sides name one — and cover every
// credential type the request names:
//
//   - A request entry from a DCQL query (Format set) is scoped by the types
//     its query names. Each one must be covered by a matching grant: a typed
//     grant covers its own types, an untyped grant (a WRPRC query without
//     meta) covers any type. A DCQL entry naming no type matches only an
//     untyped grant, so a query that leaves its type open cannot use a grant
//     scoped to one type.
//   - A flat requested_attributes entry (Flat) names no credential and
//     matches by path alone.
//   - A DCQL entry without a format is malformed (format is required) and
//     matches nothing.
//
// Every unmatched requested claim is an over-request. An empty grant set is
// an authoritative empty grant: every requested claim is an over-request.
func DetectOverRequestPaths(entitlements *RPEntitlements, requested []ClaimPathGrant) *OverRequestResult {
	if entitlements == nil {
		return &OverRequestResult{Requested: claimPathNames(requested)}
	}
	var allowed, over []string
	cov := grantCoverage{grants: entitlements.AllowedClaimPaths}
	for _, req := range requested {
		if cov.granted(req) {
			allowed = append(allowed, strings.Join(req.Path, "."))
		} else {
			over = append(over, strings.Join(req.Path, "."))
		}
	}
	return &OverRequestResult{
		Requested:     claimPathNames(requested),
		Allowed:       allowed,
		OverRequested: over,
		IsOverRequest: len(over) > 0,
	}
}

// grantCoverage answers whether the grants allow a requested claim. The
// grants matching one format and path are collected once per evaluation,
// and each credential's type list becomes one membership set shared by all
// of its paths, so neither many types per request nor many paths per
// credential multiply the work or the memory.
type grantCoverage struct {
	grants   []ClaimPathGrant
	memo     map[string]*pathCoverage
	sets     map[typeListID]map[string]bool
	combined map[string]map[string]bool // union sets, by the lists they join
	unionLen int                        // entries materialised in combined
	probes   int                        // list-set probes made so far
}

// maxListProbes bounds the list-set probes of one evaluation. Past it a
// claim that would need more probing is not granted: an over-request, never
// a widened grant.
const maxListProbes = 1 << 20

// maxUnionEntries bounds the entries all union sets of one evaluation may
// hold. Past it a multi-type request on a path with several grant lists is
// not granted: an over-request, never a widened grant.
const maxUnionEntries = 1 << 18

// typeListID identifies a Types slice: the grants of one credential share it.
type typeListID struct {
	first *string
	n     int
}

// pathCoverage is what the grants for one (format, path) allow. It keeps
// the type lists by reference; their sets are built on first typed use.
type pathCoverage struct {
	matched bool            // some grant has this path (and a compatible format)
	anyType bool            // one of them is untyped and so covers any type
	lists   [][]string      // the type lists of the typed ones
	cover   map[string]bool // their union, built on first typed use
}

// granted reports whether the grants allow one requested claim - see
// DetectOverRequestPaths for the type rules.
func (c *grantCoverage) granted(req ClaimPathGrant) bool {
	if !req.Flat && req.Format == "" {
		return false
	}
	pc := c.coverage(req.Format, req.Path)
	if !pc.matched {
		return false
	}
	// A flat entry names no credential; an untyped grant covers any type.
	if req.Flat || pc.anyType {
		return true
	}
	if len(req.Types) == 0 {
		return false
	}
	// A union built for an earlier request answers each type in one lookup.
	if pc.cover != nil {
		for _, t := range req.Types {
			if !pc.cover[t] {
				return false
			}
		}
		return true
	}
	// One requested type: probe each list's shared set; no union is built.
	if len(req.Types) == 1 || len(pc.lists) == 1 {
		for _, t := range req.Types {
			if !c.listsCover(pc.lists, t) {
				return false
			}
		}
		return true
	}
	cover := c.union(pc)
	if cover == nil {
		return false // over the union budget: fail closed
	}
	for _, t := range req.Types {
		if !cover[t] {
			return false
		}
	}
	return true
}

func (c *grantCoverage) listsCover(lists [][]string, t string) bool {
	for _, l := range lists {
		if c.probes >= maxListProbes {
			return false // over the probe budget: fail closed
		}
		c.probes++
		if c.set(l)[t] {
			return true
		}
	}
	return false
}

// union returns the types a path's grants cover, for a request naming
// several types. One list is its own set; several are joined once per
// distinct collection of lists and shared by every path with the same
// grants, so a type is one lookup however many grants name the path. It
// returns nil once the evaluation's unions would exceed maxUnionEntries.
func (c *grantCoverage) union(pc *pathCoverage) map[string]bool {
	if pc.cover != nil {
		return pc.cover
	}
	if len(pc.lists) == 1 {
		pc.cover = c.set(pc.lists[0])
		return pc.cover
	}
	var key strings.Builder
	for _, l := range pc.lists {
		fmt.Fprintf(&key, "%p:%d;", &l[0], len(l))
	}
	k := key.String()
	if u, ok := c.combined[k]; ok {
		pc.cover = u
		return u
	}
	size := 0
	for _, l := range pc.lists {
		size += len(l)
	}
	if c.unionLen+size > maxUnionEntries {
		return nil
	}
	c.unionLen += size
	u := make(map[string]bool, size)
	for _, l := range pc.lists {
		for _, t := range l {
			u[t] = true
		}
	}
	if c.combined == nil {
		c.combined = make(map[string]map[string]bool)
	}
	c.combined[k] = u
	pc.cover = u
	return u
}

// set returns the membership set of one type list, built once per list.
func (c *grantCoverage) set(list []string) map[string]bool {
	id := typeListID{&list[0], len(list)}
	if s, ok := c.sets[id]; ok {
		return s
	}
	s := make(map[string]bool, len(list))
	for _, t := range list {
		s[t] = true
	}
	if c.sets == nil {
		c.sets = make(map[typeListID]map[string]bool)
	}
	c.sets[id] = s
	return s
}

func (c *grantCoverage) coverage(format string, path []string) *pathCoverage {
	var key strings.Builder
	key.WriteString(strconv.Itoa(len(format)))
	key.WriteByte(':')
	key.WriteString(format)
	for _, e := range path {
		key.WriteString(strconv.Itoa(len(e)))
		key.WriteByte(':')
		key.WriteString(e)
	}
	k := key.String()
	if pc, ok := c.memo[k]; ok {
		return pc
	}
	pc := &pathCoverage{}
	seen := map[typeListID]bool{}
	for _, grant := range c.grants {
		if (grant.Format != "" && format != "" && grant.Format != format) ||
			!EqualClaimPath(grant.Path, path) {
			continue
		}
		pc.matched = true
		if len(grant.Types) == 0 {
			pc.anyType = true
			continue
		}
		id := typeListID{&grant.Types[0], len(grant.Types)}
		if !seen[id] {
			seen[id] = true
			pc.lists = append(pc.lists, grant.Types)
		}
	}
	if c.memo == nil {
		c.memo = make(map[string]*pathCoverage)
	}
	c.memo[k] = pc
	return pc
}

// claimPathNames renders the paths as dotted display names.
func claimPathNames(grants []ClaimPathGrant) []string {
	names := make([]string, 0, len(grants))
	for _, g := range grants {
		names = append(names, strings.Join(g.Path, "."))
	}
	return names
}
