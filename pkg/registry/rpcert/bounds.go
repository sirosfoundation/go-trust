package rpcert

import "fmt"

// Hard bounds on the inputs of claim-grant checking. Real WRPRCs and
// presentation requests stay far below them; anything above is refused
// (fail closed) rather than evaluated, which caps the work of every
// grant-coverage computation by input size.
const (
	// MaxCredentials bounds the credential queries of a WRPRC and of a DCQL
	// query.
	MaxCredentials = 64
	// MaxClaims bounds the claim entries of a WRPRC (its grants) and of a
	// request (DCQL claims plus flat requested_attributes).
	MaxClaims = 1024
	// MaxTypesPerCredential bounds the credential types one credential
	// query names (vct_values).
	MaxTypesPerCredential = 256
	// MaxFormatLength bounds a credential query's format identifier
	// ("dc+sd-jwt", "mso_mdoc"), which keys per-claim lookups.
	MaxFormatLength = 64
)

// checkWRPRCBounds refuses a WRPRC whose credentials exceed the bounds.
func checkWRPRCBounds(creds []wrprcCredential) error {
	if len(creds) > MaxCredentials {
		return fmt.Errorf("wrprc: %d credentials exceed the limit of %d", len(creds), MaxCredentials)
	}
	claims := 0
	for i, c := range creds {
		if len(c.Format) > MaxFormatLength {
			return fmt.Errorf("wrprc: credentials[%d] format is %d bytes, over the limit of %d", i, len(c.Format), MaxFormatLength)
		}
		if n := len(CredentialTypes(c.Format, c.Meta)); n > MaxTypesPerCredential {
			return fmt.Errorf("wrprc: credentials[%d] names %d credential types, over the limit of %d", i, n, MaxTypesPerCredential)
		}
		claims += len(c.entries())
		if claims > MaxClaims {
			return fmt.Errorf("wrprc: more than %d claim grants", MaxClaims)
		}
	}
	return nil
}

// CheckDCQLBounds refuses a DCQL query whose credentials, claims or types
// exceed the bounds. A nil query is within them.
func CheckDCQLBounds(q *DCQLQuery) error {
	if q == nil {
		return nil
	}
	if len(q.Credentials) > MaxCredentials {
		return fmt.Errorf("DCQL query has %d credential queries, over the limit of %d", len(q.Credentials), MaxCredentials)
	}
	claims := 0
	for i, c := range q.Credentials {
		if len(c.Format) > MaxFormatLength {
			return fmt.Errorf("DCQL credential query %d has a %d-byte format, over the limit of %d", i, len(c.Format), MaxFormatLength)
		}
		if n := len(CredentialTypes(c.Format, c.Meta)); n > MaxTypesPerCredential {
			return fmt.Errorf("DCQL credential query %d names %d credential types, over the limit of %d", i, n, MaxTypesPerCredential)
		}
		claims += len(c.Claims)
		if claims > MaxClaims {
			return fmt.Errorf("DCQL query has more than %d claims", MaxClaims)
		}
	}
	return nil
}
