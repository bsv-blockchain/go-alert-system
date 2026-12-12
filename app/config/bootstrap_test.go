package config

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestP2PConfig_AllBootstrapPeers(t *testing.T) {
	t.Run("none configured", func(t *testing.T) {
		require.Empty(t, P2PConfig{}.AllBootstrapPeers())
	})
	t.Run("single legacy peer", func(t *testing.T) {
		require.Equal(t, []string{"/dns4/a/tcp/1/p2p/x"}, P2PConfig{BootstrapPeer: "/dns4/a/tcp/1/p2p/x"}.AllBootstrapPeers())
	})
	t.Run("merged, trimmed and de-duplicated in order", func(t *testing.T) {
		p := P2PConfig{
			BootstrapPeer:  "/dns4/a/tcp/1/p2p/x",
			BootstrapPeers: []string{" /dns4/b/tcp/1/p2p/y ", "", "/dns4/a/tcp/1/p2p/x", "/dns4/c/tcp/1/p2p/z"},
		}
		require.Equal(t, []string{"/dns4/a/tcp/1/p2p/x", "/dns4/b/tcp/1/p2p/y", "/dns4/c/tcp/1/p2p/z"}, p.AllBootstrapPeers())
	})
}

// TestLoadConfigFile_BootstrapPeersEnvOverride confirms that a comma-separated
// ALERT_SYSTEM_P2P__BOOTSTRAP_PEERS environment variable overrides the embedded
// test env config with both entries. Viper's AutomaticEnv only applies an override
// to keys already present in the loaded config file, so this also guards against
// bootstrap_peers being dropped from an env JSON file.
func TestLoadConfigFile_BootstrapPeersEnvOverride(t *testing.T) {
	t.Setenv(EnvironmentKey, EnvironmentTest)
	t.Setenv("ALERT_SYSTEM_P2P__BOOTSTRAP_PEERS", "/dns4/a/tcp/1/p2p/x,/dns4/b/tcp/1/p2p/y")

	ac, err := LoadConfigFile()
	require.NoError(t, err)
	require.NotNil(t, ac)
	t.Cleanup(func() { ac.CloseAll(context.Background()) })

	require.Equal(t, []string{"/dns4/a/tcp/1/p2p/x", "/dns4/b/tcp/1/p2p/y"}, ac.P2P.BootstrapPeers)
}
