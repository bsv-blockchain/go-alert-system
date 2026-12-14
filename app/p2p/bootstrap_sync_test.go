package p2p

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-alert-system/app/config"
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

	t.Run("the same peer given as two different addresses counts once", func(t *testing.T) {
		a.config.P2P.BootstrapPeer = ""
		// Same peer ID as hostB: once via its real, reachable address, and once via an
		// unrelated address that merely carries the same /p2p/<id> suffix. Without
		// peer-ID de-duplication, the second entry would still "connect" (the host is
		// already connected to hostB by ID) and sync again, double-counting one peer.
		a.config.P2P.BootstrapPeers = []string{
			p2pAddr(t, hostB),
			"/ip4/203.0.113.1/tcp/4321/p2p/" + hostB.ID().String(),
		}
		require.Equal(t, 1, a.syncBootstrapPeers(ctx))
	})
}

// TestServer_discoverPeers_bootstrapOnly proves a node whose only reachable peers are its
// two configured bootstrap peers still finishes discovery through them alone. Passing a nil
// routing discovery is safe: connected reaches 2 from the bootstrap sync before the loop body
// ever runs, so the "else { break OUTER }" path is taken and FindPeers is never called.
func TestServer_discoverPeers_bootstrapOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mn, err := mocknet.FullMeshLinked(3)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hostA, hostB, hostC := mn.Hosts()[0], mn.Hosts()[1], mn.Hosts()[2]

	b := newTestServer(t)
	b.host = hostB
	serveSync(ctx, hostB, b)

	c := newTestServer(t)
	c.host = hostC
	serveSync(ctx, hostC, c)

	a := newTestServer(t)
	a.host = hostA
	a.quitPeerDiscoveryChannel = make(chan bool, 1)
	a.config.P2P.BootstrapPeers = []string{p2pAddr(t, hostB), p2pAddr(t, hostC)}

	require.NoError(t, a.discoverPeers(ctx, nil))
	require.True(t, a.connected)
	require.Equal(t, 2, a.activePeers)
}

// loadTestDependenciesNoGenesis is like loadTestDependencies but skips creating the genesis
// alert, so GetLatestAlert fails and StreamThread.Sync returns before registering its own
// deferred stream close.
func loadTestDependenciesNoGenesis(t *testing.T) *config.Config {
	t.Helper()
	ctx := context.Background()
	t.Setenv(config.EnvironmentKey, config.EnvironmentTest)

	deps, err := config.LoadDependencies(ctx, models.BaseModels, true)
	require.NoError(t, err)
	t.Cleanup(func() { deps.CloseAll(ctx) })

	sqlDB, err := deps.Services.Datastore.Raw("SELECT 1").DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)

	return deps
}

// TestServer_syncWithPeer_closesStreamOnSyncError proves a sync that fails before
// StreamThread.Sync registers its own deferred close (the GetLatestAlert early return, hit
// here because the local node has no genesis alert) does not leak the underlying stream.
func TestServer_syncWithPeer_closesStreamOnSyncError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mn, err := mocknet.FullMeshLinked(2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hostA, hostB := mn.Hosts()[0], mn.Hosts()[1]

	b := newTestServer(t)
	b.host = hostB
	serveSync(ctx, hostB, b)

	a := &Server{config: loadTestDependenciesNoGenesis(t), host: hostA}

	require.False(t, a.syncWithPeer(ctx, peer.AddrInfo{ID: hostB.ID(), Addrs: hostB.Addrs()}))

	conns := hostA.Network().ConnsToPeer(hostB.ID())
	require.Len(t, conns, 1)
	require.Empty(t, conns[0].GetStreams(), "the stream to the peer must not be left open after a failed sync")
}

// TestServer_discoverPeers_retriesBootstrapPeer proves a bootstrap peer that can't be synced
// when a run starts (restarting, say) is retried during the run and synced once it is back,
// and that a run reaching only that one peer still ends, by the discovery interval, connected.
// Before, the bootstrap peers were tried once per run and a run short of 2 peers never ended,
// which left a NAT'd node with no connection, no sync and no gossip until it was restarted.
func TestServer_discoverPeers_retriesBootstrapPeer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mn, err := mocknet.FullMeshLinked(2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hostA, hostB := mn.Hosts()[0], mn.Hosts()[1]

	b := newTestServer(t)
	b.host = hostB
	storeAlert(t, b.config, signedAlertBytes(t, b.config, models.AlertTypeInformational, 1))

	a := newTestServer(t)
	a.host = hostA
	a.quitPeerDiscoveryChannel = make(chan bool, 1)
	a.config.P2P.PeerDiscoveryInterval = 4 * time.Second
	a.config.P2P.BootstrapPeers = []string{p2pAddr(t, hostB)}

	// hostB starts answering sync streams only after the run has started.
	go func() {
		time.Sleep(1500 * time.Millisecond)
		serveSync(ctx, hostB, b)
	}()

	start := time.Now()
	require.NoError(t, a.discoverPeers(ctx, nil))
	require.Less(t, time.Since(start), 10*time.Second, "the run must end by the discovery interval")
	require.True(t, a.connected, "one synced bootstrap peer is enough to count as connected")
	require.Equal(t, 1, a.activePeers)

	got, getErr := models.GetLatestAlert(ctx, nil, model.WithAllDependencies(a.config))
	require.NoError(t, getErr)
	require.Equal(t, uint32(1), got.SequenceNumber, "the retried bootstrap peer's alert should have been synced")
}

// TestServer_discoverPeers_noPeersEndsUnconnected proves a run that can reach nobody still
// ends by the discovery interval, leaving the node unconnected for the next run to retry.
func TestServer_discoverPeers_noPeersEndsUnconnected(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mn, err := mocknet.FullMeshLinked(1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })

	a := newTestServer(t)
	a.host = mn.Hosts()[0]
	a.quitPeerDiscoveryChannel = make(chan bool, 1)
	a.config.P2P.PeerDiscoveryInterval = 2 * time.Second

	start := time.Now()
	require.NoError(t, a.discoverPeers(ctx, nil))
	require.Less(t, time.Since(start), 6*time.Second)
	require.False(t, a.connected)
	require.Equal(t, 0, a.activePeers)
}

// TestServer_peerSyncTimeout proves one peer attempt is given at least the configured sync
// timeout, so a sync still within that limit isn't cancelled partway through storing alerts.
func TestServer_peerSyncTimeout(t *testing.T) {
	s := newTestServer(t)

	s.config.P2P.SyncTimeout = 5 * time.Minute
	require.Equal(t, peerConnectTimeout+5*time.Minute, s.peerSyncTimeout())

	s.config.P2P.SyncTimeout = 0
	require.Equal(t, peerConnectTimeout+config.DefaultSyncTimeout, s.peerSyncTimeout())
}
