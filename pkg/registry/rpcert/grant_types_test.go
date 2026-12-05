package rpcert

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pidVCT   = "urn:eudi:pid:1"
	otherVCT = "urn:example:other:1"
)

func TestCredentialTypes(t *testing.T) {
	assert.Equal(t, []string{pidVCT, otherVCT},
		CredentialTypes(map[string]interface{}{"vct_values": []interface{}{pidVCT, 7, otherVCT}}))
	assert.Equal(t, []string{pidVCT}, CredentialTypes(map[string]interface{}{"vct_values": []string{pidVCT, ""}}))
	assert.Equal(t, []string{"eu.europa.ec.eudi.pid.1"},
		CredentialTypes(map[string]interface{}{"doctype_value": "eu.europa.ec.eudi.pid.1"}))
	assert.Empty(t, CredentialTypes(nil))
	assert.Empty(t, CredentialTypes(map[string]interface{}{"type_values": []interface{}{"x"}}))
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
		{"a flat requested attribute", []ClaimPathGrant{grantPID}, ClaimPathGrant{Path: path}, true},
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
