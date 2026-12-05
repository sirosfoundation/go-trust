package rpcert

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseWRPRCClaims_StatusClaim(t *testing.T) {
	payload := func(status string) []byte {
		p := `{"sub":"LEIXG-X","entitlements":["urn:e"]`
		if status != "" {
			p += `,"status":` + status
		}
		return []byte(p + `}`)
	}

	ent, err := ParseWRPRCClaims(payload(""))
	require.NoError(t, err)
	_, ok := ent.StatusReference()
	assert.False(t, ok, "no status claim, no reference")

	ent, err = ParseWRPRCClaims(payload(`{"status_list":{"idx":7,"uri":"https://r.example/sl"}}`))
	require.NoError(t, err)
	ref, ok := ent.StatusReference()
	require.True(t, ok)
	assert.Equal(t, StatusReference{URI: "https://r.example/sl", Index: 7}, ref)

	for status, want := range map[string]string{
		`null`:                               "status is null",
		`{}`:                                 "no status_list",
		`{"status_list":null}`:               "no status_list",
		`{"status_list":{"idx":0}}`:          "no uri",
		`{"status_list":{"idx":0,"uri":""}}`: "no uri",
		`{"status_list":{"uri":"https://r.example"}}`:            "no idx",
		`{"status_list":{"idx":null,"uri":"https://r.example"}}`: "no idx",
		`{"status_list":{"idx":-1,"uri":"https://r.example"}}`:   "negative",
		`{"status_list":{"idx":1.5,"uri":"https://r.example"}}`:  "parsing status",
		`"revoked"`: "parsing status",
	} {
		_, err := ParseWRPRCClaims(payload(status))
		assert.ErrorContainsf(t, err, want, "status %s", status)
	}
}
