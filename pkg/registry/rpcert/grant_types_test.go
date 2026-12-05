package rpcert

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pidVCT   = "urn:eudi:pid:1"
	otherVCT = "urn:example:other:1"
)

func TestCredentialTypes(t *testing.T) {
	const doctype = "eu.europa.ec.eudi.pid.1"
	assert.Equal(t, []string{pidVCT, otherVCT},
		CredentialTypes("dc+sd-jwt", map[string]interface{}{"vct_values": []interface{}{pidVCT, 7, otherVCT}}))
	assert.Equal(t, []string{pidVCT}, CredentialTypes("vc+sd-jwt", map[string]interface{}{"vct_values": []string{pidVCT, ""}}))
	assert.Equal(t, []string{doctype}, CredentialTypes("mso_mdoc", map[string]interface{}{"doctype_value": doctype}))
	assert.Empty(t, CredentialTypes("dc+sd-jwt", nil))
	assert.Empty(t, CredentialTypes("dc+sd-jwt", map[string]interface{}{"type_values": []interface{}{"x"}}))

	// A member of another format names no type.
	assert.Empty(t, CredentialTypes("dc+sd-jwt", map[string]interface{}{"doctype_value": pidVCT}))
	assert.Empty(t, CredentialTypes("mso_mdoc", map[string]interface{}{"vct_values": []interface{}{doctype}}))
	// An unknown format reads both.
	assert.Equal(t, []string{pidVCT, doctype},
		CredentialTypes("", map[string]interface{}{"vct_values": []interface{}{pidVCT}, "doctype_value": doctype}))
}

func TestDetectOverRequestPaths_ScopedByCredentialType(t *testing.T) {
	grantPID := ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"age_equal_or_over", "18"}, Types: []string{pidVCT}}
	path := []string{"age_equal_or_over", "18"}
	cases := []struct {
		name    string
		grants  []ClaimPathGrant
		req     ClaimPathGrant
		granted bool
	}{
		{"the granted type", []ClaimPathGrant{grantPID}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{pidVCT}}, true},
		{"another type", []ClaimPathGrant{grantPID}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{otherVCT}}, false},
		{"the granted type and another", []ClaimPathGrant{grantPID}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{pidVCT, otherVCT}}, false},
		{"a DCQL query naming no type", []ClaimPathGrant{grantPID}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path}, false},
		{"a flat requested attribute", []ClaimPathGrant{grantPID}, ClaimPathGrant{Path: path, Flat: true}, true},
		{"a DCQL query without a format", []ClaimPathGrant{grantPID}, ClaimPathGrant{Path: path, Types: []string{pidVCT}}, false},
		{"a DCQL query without a format, untyped grant", []ClaimPathGrant{{Path: path}}, ClaimPathGrant{Path: path}, false},
		{"an untyped grant covers any type", []ClaimPathGrant{{Format: "dc+sd-jwt", Path: path}}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{otherVCT}}, true},
		{
			"types covered by two grants together",
			[]ClaimPathGrant{grantPID, {Format: "dc+sd-jwt", Path: path, Types: []string{otherVCT}}},
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{pidVCT, otherVCT}},
			true,
		},
		{
			"a type granted for another path only",
			[]ClaimPathGrant{grantPID, {Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{otherVCT}}},
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{otherVCT}},
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := DetectOverRequestPaths(&RPEntitlements{AllowedClaimPaths: c.grants}, []ClaimPathGrant{c.req})
			assert.Equal(t, !c.granted, r.IsOverRequest, "over-requested: %v", r.OverRequested)
		})
	}
}

func TestParseWRPRCClaims_GrantsCarryTheCredentialTypes(t *testing.T) {
	payload := []byte(`{
		"sub": "LEIXG-529900T8BM49AURSDO55",
		"entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
		"credentials": [
			{"format": "dc+sd-jwt", "meta": {"vct_values": ["` + pidVCT + `"]}, "claim": [{"path": ["given_name"]}]},
			{"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claim": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}]}
		]
	}`)
	ent, err := ParseWRPRCClaims(payload)
	require.NoError(t, err)
	require.Len(t, ent.AllowedClaimPaths, 2)
	assert.Equal(t, []string{pidVCT}, ent.AllowedClaimPaths[0].Types)
	assert.Equal(t, []string{"eu.europa.ec.eudi.pid.1"}, ent.AllowedClaimPaths[1].Types)
}

// A grant with a malformed type constraint would otherwise count as untyped
// and cover every credential type.
func TestParseWRPRCClaims_RefusesMalformedGrantTypes(t *testing.T) {
	for name, cred := range map[string]string{
		"empty vct_values":         `{"format": "dc+sd-jwt", "meta": {"vct_values": []}, "claim": [{"path": ["given_name"]}]}`,
		"string vct_values":        `{"format": "dc+sd-jwt", "meta": {"vct_values": "` + pidVCT + `"}, "claim": [{"path": ["given_name"]}]}`,
		"non-string entry":         `{"format": "dc+sd-jwt", "meta": {"vct_values": [1]}, "claim": [{"path": ["given_name"]}]}`,
		"empty entry":              `{"format": "dc+sd-jwt", "meta": {"vct_values": [""]}, "claim": [{"path": ["given_name"]}]}`,
		"empty doctype":            `{"format": "mso_mdoc", "meta": {"doctype_value": ""}, "claim": [{"path": ["ns", "x"]}]}`,
		"list doctype":             `{"format": "mso_mdoc", "meta": {"doctype_value": ["eu.europa.ec.eudi.pid.1"]}, "claim": [{"path": ["ns", "x"]}]}`,
		"doctype on an SD-JWT":     `{"format": "dc+sd-jwt", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claim": [{"path": ["given_name"]}]}`,
		"vct on an mdoc":           `{"format": "mso_mdoc", "meta": {"vct_values": ["` + pidVCT + `"]}, "claim": [{"path": ["ns", "x"]}]}`,
		"doctype_values (no DCQL)": `{"format": "mso_mdoc", "meta": {"doctype_values": ["eu.europa.ec.eudi.pid.1"]}, "claim": [{"path": ["ns", "x"]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			payload := []byte(`{"sub": "LEIXG-529900T8BM49AURSDO55",
				"entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
				"credentials": [` + cred + `]}`)
			_, err := ParseWRPRCClaims(payload)
			assert.Error(t, err)
		})
	}
}

func TestParseWRPRCClaims_GrantWithoutTypeMetaStaysUntyped(t *testing.T) {
	payload := []byte(`{"sub": "LEIXG-529900T8BM49AURSDO55",
		"entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
		"credentials": [{"format": "dc+sd-jwt", "meta": {"other": 1}, "claim": [{"path": ["given_name"]}]}]}`)
	ent, err := ParseWRPRCClaims(payload)
	require.NoError(t, err)
	require.Len(t, ent.AllowedClaimPaths, 1)
	assert.Empty(t, ent.AllowedClaimPaths[0].Types)
}

// One grant listing N types and N single-type requests for its claim cost
// one pass over the grants, not one type set per request (N^2).
func TestDetectOverRequestPaths_CoverageIsBuiltOncePerClaim(t *testing.T) {
	const n = 2000
	types := make([]string, n)
	requested := make([]ClaimPathGrant, n)
	for i := range types {
		types[i] = fmt.Sprintf("urn:example:type:%06d", i)
		requested[i] = ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{types[i]}}
	}
	ent := &RPEntitlements{AllowedClaimPaths: []ClaimPathGrant{{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: types}}}
	var res *OverRequestResult
	allocs := testing.AllocsPerRun(3, func() { res = DetectOverRequestPaths(ent, requested) })
	require.False(t, res.IsOverRequest)
	assert.Less(t, allocs, float64(20*n), "coverage rebuilt per request")
}
