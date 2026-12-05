package etsi

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubStatusFetcher struct{}

func (stubStatusFetcher) FetchStatusList(context.Context, string) ([]byte, error) { return nil, nil }

func TestNewTSLRegistry_WRPRCStatusFetcher(t *testing.T) {
	pemPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemPath, exportTestPEM(t), 0o600))
	cfg := func(network bool, fetcher registry.StatusListFetcher, mode string) TSLConfig {
		return TSLConfig{CertBundle: pemPath, AllowNetworkAccess: network, WRPRCStatusFetcher: fetcher, WRPRCStatusUndetermined: mode}
	}

	// Local-only: no default fetcher, so a status list is never fetched.
	r, err := NewTSLRegistry(cfg(false, nil, ""))
	require.NoError(t, err)
	assert.Nil(t, r.wrprcStatus.Fetcher)
	assert.False(t, r.wrprcStatus.UndeterminedWarn)

	r, err = NewTSLRegistry(cfg(true, nil, "warn"))
	require.NoError(t, err)
	assert.IsType(t, &registry.HTTPStatusListFetcher{}, r.wrprcStatus.Fetcher)
	assert.True(t, r.wrprcStatus.UndeterminedWarn)

	// An explicit fetcher is used whatever the network setting.
	r, err = NewTSLRegistry(cfg(false, stubStatusFetcher{}, "deny"))
	require.NoError(t, err)
	assert.Equal(t, stubStatusFetcher{}, r.wrprcStatus.Fetcher)

	_, err = NewTSLRegistry(cfg(false, nil, "maybe"))
	require.ErrorContains(t, err, "wrprc_status_undetermined")
}
