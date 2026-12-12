package config

import (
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
