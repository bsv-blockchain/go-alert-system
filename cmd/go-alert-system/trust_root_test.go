package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-alert-system/app/config"
	"github.com/bsv-blockchain/go-alert-system/app/config/mocks"
	"github.com/bsv-blockchain/go-alert-system/app/models"
	"github.com/bsv-blockchain/go-alert-system/app/models/model"
)

var errNodeDown = errors.New("connection refused")

// newCheck returns a trust root check against a mock node on the given chain, counting chain lookups
func newCheck(chain string, err error) (*trustRootCheck, *int) {
	calls := 0
	return &trustRootCheck{node: &mocks.Node{ChainFunc: func(context.Context) (string, error) {
		calls++
		return chain, err
	}}}, &calls
}

// TestTrustRootCheck covers the startup trust root check
func TestTrustRootCheck(t *testing.T) {
	ctx := context.Background()
	local, err := config.NetworkDefaults(config.EnvironmentLocal)
	require.NoError(t, err)
	mainnet, err := config.NetworkDefaults(config.EnvironmentMainnet)
	require.NoError(t, err)

	t.Run("development keys on main are refused", func(t *testing.T) {
		check, _ := newCheck("main", nil)
		require.ErrorIs(t, check.verify(ctx, local.GenesisKeys, true), config.ErrDevelopmentKeysOnPublicChain)
	})

	t.Run("development keys on main are refused with rpc verification disabled", func(t *testing.T) {
		check, calls := newCheck("main", nil)
		require.ErrorIs(t, check.verify(ctx, local.GenesisKeys, false), config.ErrDevelopmentKeysOnPublicChain)
		require.Equal(t, 1, *calls)
	})

	t.Run("development keys with an unreachable node are refused", func(t *testing.T) {
		check, _ := newCheck("", errNodeDown)
		require.ErrorIs(t, check.verify(ctx, local.GenesisKeys, false), errNodeDown)
	})

	t.Run("development keys on regtest are allowed", func(t *testing.T) {
		check, _ := newCheck(config.ChainRegtest, nil)
		require.NoError(t, check.verify(ctx, local.GenesisKeys, false))
	})

	t.Run("public network keys skip the node when rpc verification is disabled", func(t *testing.T) {
		check, calls := newCheck("", errNodeDown)
		require.NoError(t, check.verify(ctx, mainnet.GenesisKeys, false))
		require.Equal(t, 0, *calls)
	})

	t.Run("public network keys still verify the rpc connection", func(t *testing.T) {
		check, _ := newCheck("", errNodeDown)
		require.ErrorIs(t, check.verify(ctx, mainnet.GenesisKeys, true), errNodeDown)
	})

	t.Run("active keys from a persisted datastore are checked after the config keys", func(t *testing.T) {
		check, calls := newCheck("main", nil)
		require.NoError(t, check.verify(ctx, mainnet.GenesisKeys, true))
		require.ErrorIs(t, check.verify(ctx, local.GenesisKeys[:3], false), config.ErrDevelopmentKeysOnPublicChain)
		require.Equal(t, 1, *calls, "the chain is looked up once")
	})
}

// loadTestDependencies loads the test environment (an empty datastore) with a mock node
func loadTestDependencies(t *testing.T) *config.Config {
	t.Helper()
	t.Setenv(config.EnvironmentKey, config.EnvironmentTest)
	ctx := t.Context()
	deps, err := config.LoadDependencies(ctx, models.BaseModels, true)
	require.NoError(t, err)
	t.Cleanup(func() { deps.CloseAll(context.WithoutCancel(ctx)) })
	return deps
}

// TestCheckTrustRoot covers the startup sequence: the configured keys and the datastore's active keys
func TestCheckTrustRoot(t *testing.T) {
	mainnet, err := config.NetworkDefaults(config.EnvironmentMainnet)
	require.NoError(t, err)

	t.Run("configured development keys on main are refused before they are stored", func(t *testing.T) {
		deps := loadTestDependencies(t)
		check, _ := newCheck("main", nil)
		require.ErrorIs(t, checkTrustRoot(t.Context(), deps, check), config.ErrDevelopmentKeysOnPublicChain)

		active, err := models.GetActivePublicKey(t.Context(), nil, model.WithAllDependencies(deps))
		require.NoError(t, err)
		require.Empty(t, active)
	})

	t.Run("configured development keys on regtest are stored", func(t *testing.T) {
		deps := loadTestDependencies(t)
		check, _ := newCheck(config.ChainRegtest, nil)
		require.NoError(t, checkTrustRoot(t.Context(), deps, check))

		active, err := models.GetActivePublicKey(t.Context(), nil, model.WithAllDependencies(deps))
		require.NoError(t, err)
		require.Len(t, active, len(deps.GenesisKeys))
	})

	t.Run("public network keys on main are allowed", func(t *testing.T) {
		deps := loadTestDependencies(t)
		deps.GenesisKeys = mainnet.GenesisKeys
		check, _ := newCheck("main", nil)
		require.NoError(t, checkTrustRoot(t.Context(), deps, check))
	})

	t.Run("development keys persisted in the datastore are refused under a public config", func(t *testing.T) {
		deps := loadTestDependencies(t)

		// A run on regtest stores the development keys as the active key set
		regtest, _ := newCheck(config.ChainRegtest, nil)
		require.NoError(t, checkTrustRoot(t.Context(), deps, regtest))

		// The same datastore, restarted with mainnet keys against main
		deps.GenesisKeys = mainnet.GenesisKeys
		check, _ := newCheck("main", nil)
		err := checkTrustRoot(t.Context(), deps, check)
		require.ErrorIs(t, err, config.ErrDevelopmentKeysOnPublicChain)
		require.ErrorContains(t, err, "active key set in the datastore")
	})
}
