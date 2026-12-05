package rpcert

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func wrprcWithCredentials(t *testing.T, creds []map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"sub":          "LEIXG-529900T8BM49AURSDO55",
		"entitlements": []string{"https://uri.etsi.org/19475/Entitlement/Service_Provider"},
		"credentials":  creds,
	})
	require.NoError(t, err)
	return b
}

func sdjwtCred(types, claims int) map[string]any {
	vcts := make([]string, types)
	for i := range vcts {
		vcts[i] = fmt.Sprintf("urn:t:%d", i)
	}
	cl := make([]map[string]any, claims)
	for i := range cl {
		cl[i] = map[string]any{"path": []string{fmt.Sprintf("c%d", i)}}
	}
	return map[string]any{"format": "dc+sd-jwt", "meta": map[string]any{"vct_values": vcts}, "claims": cl}
}

func TestParseWRPRCClaims_CredentialBound(t *testing.T) {
	creds := make([]map[string]any, MaxCredentials)
	for i := range creds {
		creds[i] = sdjwtCred(1, 1)
	}
	_, err := ParseWRPRCClaims(wrprcWithCredentials(t, creds))
	require.NoError(t, err, "at the limit")
	_, err = ParseWRPRCClaims(wrprcWithCredentials(t, append(creds, sdjwtCred(1, 1))))
	assert.ErrorContains(t, err, "credentials exceed the limit")
}

func TestParseWRPRCClaims_ClaimBound(t *testing.T) {
	_, err := ParseWRPRCClaims(wrprcWithCredentials(t, []map[string]any{sdjwtCred(1, MaxClaims)}))
	require.NoError(t, err, "at the limit")
	_, err = ParseWRPRCClaims(wrprcWithCredentials(t, []map[string]any{sdjwtCred(1, MaxClaims), sdjwtCred(1, 1)}))
	assert.ErrorContains(t, err, "claim grants")
}

func TestParseWRPRCClaims_TypeBound(t *testing.T) {
	_, err := ParseWRPRCClaims(wrprcWithCredentials(t, []map[string]any{sdjwtCred(MaxTypesPerCredential, 1)}))
	require.NoError(t, err, "at the limit")
	_, err = ParseWRPRCClaims(wrprcWithCredentials(t, []map[string]any{sdjwtCred(MaxTypesPerCredential+1, 1)}))
	assert.ErrorContains(t, err, "credential types")
}

func dcqlWith(creds ...map[string]any) *DCQLQuery {
	list := make([]interface{}, len(creds))
	for i, c := range creds {
		b, _ := json.Marshal(c)
		var m map[string]interface{}
		_ = json.Unmarshal(b, &m)
		list[i] = m
	}
	return ParseDCQLQuery(map[string]interface{}{"credentials": list})
}

func TestCheckDCQLBounds_Credentials(t *testing.T) {
	creds := make([]map[string]any, MaxCredentials)
	for i := range creds {
		creds[i] = sdjwtCred(1, 1)
	}
	require.NoError(t, CheckDCQLBounds(dcqlWith(creds...)))
	assert.ErrorContains(t, CheckDCQLBounds(dcqlWith(append(creds, sdjwtCred(1, 1))...)), "credential queries")
}

func TestCheckDCQLBounds_Claims(t *testing.T) {
	require.NoError(t, CheckDCQLBounds(dcqlWith(sdjwtCred(1, MaxClaims))))
	assert.ErrorContains(t, CheckDCQLBounds(dcqlWith(sdjwtCred(1, MaxClaims), sdjwtCred(1, 1))), "claims")
}

func TestCheckDCQLBounds_Types(t *testing.T) {
	require.NoError(t, CheckDCQLBounds(dcqlWith(sdjwtCred(MaxTypesPerCredential, 1))))
	assert.ErrorContains(t, CheckDCQLBounds(dcqlWith(sdjwtCred(MaxTypesPerCredential+1, 1))), "credential types")
}

func TestParseWRPRCClaims_FormatBound(t *testing.T) {
	c := sdjwtCred(1, 1)
	c["format"] = strings.Repeat("f", MaxFormatLength)
	_, err := ParseWRPRCClaims(wrprcWithCredentials(t, []map[string]any{c}))
	require.NoError(t, err, "at the limit")
	c["format"] = strings.Repeat("f", MaxFormatLength+1)
	_, err = ParseWRPRCClaims(wrprcWithCredentials(t, []map[string]any{c}))
	assert.ErrorContains(t, err, "format")
}

func TestCheckDCQLBounds_Format(t *testing.T) {
	c := sdjwtCred(1, 1)
	c["format"] = strings.Repeat("f", MaxFormatLength)
	require.NoError(t, CheckDCQLBounds(dcqlWith(c)))
	c["format"] = strings.Repeat("f", MaxFormatLength+1)
	assert.ErrorContains(t, CheckDCQLBounds(dcqlWith(c)), "format")
}
