package p2p

import (
	"context"
	"testing"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-alert-system/app/models"
	"github.com/bsv-blockchain/go-alert-system/app/models/model"
)

// serveSync makes h answer alert system sync streams from s, as Server.Start does
func serveSync(ctx context.Context, h host.Host, s *Server) {
	h.SetStreamHandler(protocol.ID(s.config.P2P.AlertSystemProtocolID), func(stream network.Stream) {
		t := StreamThread{stream: stream, config: s.config, ctx: ctx, peer: stream.Conn().RemotePeer()}
		_ = t.ProcessSyncMessage(ctx)
		_ = stream.Close()
	})
}

// p2pAddr returns h's first listen address with its peer ID appended
func p2pAddr(t *testing.T, h host.Host) string {
	t.Helper()
	require.NotEmpty(t, h.Addrs())
	return h.Addrs()[0].String() + "/p2p/" + h.ID().String()
}

func TestServer_syncBootstrapPeers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mn, err := mocknet.FullMeshLinked(2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hostA, hostB := mn.Hosts()[0], mn.Hosts()[1]

	b := newTestServer(t)
	b.host = hostB
	storeAlert(t, b.config, signedAlertBytes(t, b.config, models.AlertTypeInformational, 1))
	serveSync(ctx, hostB, b)

	a := newTestServer(t)
	a.host = hostA

	t.Run("no bootstrap peers syncs nothing", func(t *testing.T) {
		require.Equal(t, 0, a.syncBootstrapPeers(ctx))
	})

	t.Run("a reachable bootstrap peer counts and its alerts are synced", func(t *testing.T) {
		a.config.P2P.BootstrapPeers = []string{p2pAddr(t, hostB)}
		require.Equal(t, 1, a.syncBootstrapPeers(ctx))

		got, getErr := models.GetLatestAlert(ctx, nil, model.WithAllDependencies(a.config))
		require.NoError(t, getErr)
		require.Equal(t, uint32(1), got.SequenceNumber, "the bootstrap peer's alert should have been synced")
	})

	t.Run("invalid, self and duplicate entries are skipped", func(t *testing.T) {
		a.config.P2P.BootstrapPeer = p2pAddr(t, hostB)
		a.config.P2P.BootstrapPeers = []string{"not-a-multiaddr", p2pAddr(t, hostA), p2pAddr(t, hostB)}
		require.Equal(t, 1, a.syncBootstrapPeers(ctx))
	})
}
