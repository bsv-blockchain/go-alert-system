package p2p

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/discovery"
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
	h.SetStreamHandler(protocol.ID(s.config.P2P.AlertSystemProtocolID), syncHandler(ctx, s))
}

// syncHandler answers an alert system sync stream from s, as Server.Start does
func syncHandler(ctx context.Context, s *Server) network.StreamHandler {
	return func(stream network.Stream) {
		t := StreamThread{stream: stream, config: s.config, ctx: ctx, peer: stream.Conn().RemotePeer()}
		_ = t.ProcessSyncMessage(ctx)
		_ = stream.Close()
	}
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
	require.True(t, a.connected.Load())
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
	require.True(t, a.connected.Load(), "one synced bootstrap peer is enough to count as connected")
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
	require.False(t, a.connected.Load())
	require.Equal(t, 0, a.activePeers)
}

// deadlineHost records the deadlines syncWithPeer gives one peer attempt: the one on the
// context it opens the stream with, and the one it sets on the stream for the exchange
type deadlineHost struct {
	host.Host

	openDeadline time.Time
	openedAt     time.Time
	ioDeadline   time.Time
}

func (h *deadlineHost) NewStream(ctx context.Context, p peer.ID, pids ...protocol.ID) (network.Stream, error) {
	stream, err := h.Host.NewStream(ctx, p, pids...)
	if err != nil {
		return nil, err
	}
	h.openDeadline, _ = ctx.Deadline()
	h.openedAt = time.Now()
	return &deadlineStream{Stream: stream, host: h}, nil
}

// deadlineStream records the deadline set on it into its deadlineHost
type deadlineStream struct {
	network.Stream

	host *deadlineHost
}

func (s *deadlineStream) SetDeadline(t time.Time) error {
	s.host.ioDeadline = t
	return s.Stream.SetDeadline(t)
}

// stallSync makes h accept alert system sync streams and never answer them
func stallSync(h host.Host, protocolID string) {
	h.SetStreamHandler(protocol.ID(protocolID), func(stream network.Stream) {
		_, _ = io.Copy(io.Discard, stream)
		_ = stream.Close()
	})
}

// TestServerSyncWithPeerDeadlines proves connecting and opening the stream get their own
// peerConnectTimeout, the exchange then gets the full sync timeout from that point, and both
// are capped by the caller's deadline (the discovery run's), so a peer attempt can neither
// lose its exchange time to a slow connect nor outlive the run.
func TestServerSyncWithPeerDeadlines(t *testing.T) {
	mn, err := mocknet.FullMeshLinked(2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hostA, hostB := mn.Hosts()[0], mn.Hosts()[1]

	b := newTestServer(t)
	b.host = hostB
	serveSync(t.Context(), hostB, b)

	a := newTestServer(t)
	a.config.P2P.SyncTimeout = 5 * time.Minute
	target := peer.AddrInfo{ID: hostB.ID(), Addrs: hostB.Addrs()}

	t.Run("the exchange gets the sync timeout once the stream is open", func(t *testing.T) {
		h := &deadlineHost{Host: hostA}
		a.host = h

		before := time.Now()
		require.True(t, a.syncWithPeer(t.Context(), target))
		after := time.Now()

		require.False(t, h.openDeadline.Before(before.Add(peerConnectTimeout)))
		require.False(t, h.openDeadline.After(after.Add(peerConnectTimeout)))
		require.False(t, h.ioDeadline.Before(h.openedAt.Add(5*time.Minute)), "the exchange must get the whole sync timeout")
		require.False(t, h.ioDeadline.After(after.Add(5*time.Minute)), "the exchange must not also get the connect time")
	})

	t.Run("both are capped by the caller's deadline", func(t *testing.T) {
		h := &deadlineHost{Host: hostA}
		a.host = h

		runDeadline := time.Now().Add(3 * time.Second)
		ctx, cancel := context.WithDeadline(t.Context(), runDeadline)
		defer cancel()

		require.True(t, a.syncWithPeer(ctx, target))
		require.True(t, h.openDeadline.Equal(runDeadline))
		require.True(t, h.ioDeadline.Equal(runDeadline))
	})
}

// TestServerDiscoverPeersStalledPeerEndsByRunDeadline proves a peer that accepts the sync
// stream and never answers can't hold a run past its deadline, even when the sync timeout is
// longer, so the next run starts on time.
func TestServerDiscoverPeersStalledPeerEndsByRunDeadline(t *testing.T) {
	mn, err := mocknet.FullMeshLinked(2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hostA, hostB := mn.Hosts()[0], mn.Hosts()[1]

	a := newTestServer(t)
	a.host = hostA
	a.quitPeerDiscoveryChannel = make(chan bool, 1)
	a.config.P2P.PeerDiscoveryInterval = 2 * time.Second
	a.config.P2P.SyncTimeout = time.Hour
	a.config.P2P.BootstrapPeers = []string{p2pAddr(t, hostB)}
	stallSync(hostB, a.config.P2P.AlertSystemProtocolID)

	done := make(chan error, 1)
	go func() { done <- a.discoverPeers(t.Context(), nil) }()

	select {
	case err = <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "a stalled peer held the discovery run past its deadline")
	}
	require.False(t, a.connected.Load())
	require.Equal(t, 0, a.activePeers)
}

// TestServerDiscoverPeersRotatesFirstBootstrapPeer proves a stalled bootstrap peer can't use
// up every run's time by always being tried first: the next run starts with the peer after
// it, which syncs.
func TestServerDiscoverPeersRotatesFirstBootstrapPeer(t *testing.T) {
	mn, err := mocknet.FullMeshLinked(3)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hostA, hostB, hostC := mn.Hosts()[0], mn.Hosts()[1], mn.Hosts()[2]

	c := newTestServer(t)
	c.host = hostC
	storeAlert(t, c.config, signedAlertBytes(t, c.config, models.AlertTypeInformational, 1))
	serveSync(t.Context(), hostC, c)

	a := newTestServer(t)
	a.host = hostA
	a.quitPeerDiscoveryChannel = make(chan bool, 1)
	a.config.P2P.PeerDiscoveryInterval = 2 * time.Second
	a.config.P2P.SyncTimeout = time.Hour
	a.config.P2P.BootstrapPeers = []string{p2pAddr(t, hostB), p2pAddr(t, hostC)}
	stallSync(hostB, a.config.P2P.AlertSystemProtocolID)

	// The first run starts with the stalled peer, which holds it to its deadline
	require.NoError(t, a.discoverPeers(t.Context(), nil))
	require.False(t, a.connected.Load())

	require.NoError(t, a.discoverPeers(t.Context(), nil))
	require.True(t, a.connected.Load(), "the second run must start with the other bootstrap peer")
	require.Equal(t, 1, a.activePeers)

	got, getErr := models.GetLatestAlert(t.Context(), nil, model.WithAllDependencies(a.config))
	require.NoError(t, getErr)
	require.Equal(t, uint32(1), got.SequenceNumber)
}

// TestServerDiscoverPeersHangUpIsNotSynced proves a peer that hangs up before replying
// doesn't count as synced, so it is retried in the same run (and synced once it answers),
// rather than counting toward the threshold with nothing synced from it.
func TestServerDiscoverPeersHangUpIsNotSynced(t *testing.T) {
	mn, err := mocknet.FullMeshLinked(2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hostA, hostB := mn.Hosts()[0], mn.Hosts()[1]

	b := newTestServer(t)
	b.host = hostB
	storeAlert(t, b.config, signedAlertBytes(t, b.config, models.AlertTypeInformational, 1))

	// hostB hangs up on its first sync stream, then answers
	var attempts atomic.Int32
	serve := syncHandler(t.Context(), b)
	hostB.SetStreamHandler(protocol.ID(b.config.P2P.AlertSystemProtocolID), func(stream network.Stream) {
		if attempts.Add(1) == 1 {
			_ = stream.Close()
			return
		}
		serve(stream)
	})

	a := newTestServer(t)
	a.host = hostA
	target := peer.AddrInfo{ID: hostB.ID(), Addrs: hostB.Addrs()}

	t.Run("the hang-up is not a sync", func(t *testing.T) {
		require.False(t, a.syncWithPeer(t.Context(), target))
	})

	t.Run("the peer is retried in the run and synced", func(t *testing.T) {
		attempts.Store(0)
		a.quitPeerDiscoveryChannel = make(chan bool, 1)
		a.config.P2P.PeerDiscoveryInterval = 3 * time.Second
		a.config.P2P.BootstrapPeers = []string{p2pAddr(t, hostB)}

		require.NoError(t, a.discoverPeers(t.Context(), nil))
		require.True(t, a.connected.Load())
		require.Equal(t, 1, a.activePeers)
		require.GreaterOrEqual(t, attempts.Load(), int32(2), "the peer must have been retried")

		got, getErr := models.GetLatestAlert(t.Context(), nil, model.WithAllDependencies(a.config))
		require.NoError(t, getErr)
		require.Equal(t, uint32(1), got.SequenceNumber)
	})
}

// staticDiscoverer finds the same peers, in order, on every lookup
type staticDiscoverer []peer.AddrInfo

func (d staticDiscoverer) FindPeers(_ context.Context, _ string, _ ...discovery.Option) (<-chan peer.AddrInfo, error) {
	ch := make(chan peer.AddrInfo, len(d))
	for _, info := range d {
		ch <- info
	}
	close(ch)
	return ch, nil
}

// TestServerDiscoverPeersTriesEveryPeerFound proves a run doesn't stop at the first 2 peers
// found on the DHT that sync: those 2 can be at our sequence while a later one holds an
// alert we missed. Each peer found is still tried only once per run.
func TestServerDiscoverPeersTriesEveryPeerFound(t *testing.T) {
	mn, err := mocknet.FullMeshLinked(4)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hosts := mn.Hosts()
	hostA := hosts[0]

	t.Run("a later peer's alert is synced", func(t *testing.T) {
		// hostB and hostC are at our sequence; only hostD has alert 1
		found := make(staticDiscoverer, 0, len(hosts)-1)
		for i, h := range hosts[1:] {
			peerServer := newTestServer(t)
			peerServer.host = h
			if i == 2 {
				storeAlert(t, peerServer.config, signedAlertBytes(t, peerServer.config, models.AlertTypeInformational, 1))
			}
			serveSync(t.Context(), h, peerServer)
			found = append(found, peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()})
		}

		a := newTestServer(t)
		a.host = hostA
		a.topicNames = []string{"alerts"}
		a.quitPeerDiscoveryChannel = make(chan bool, 1)
		a.config.P2P.PeerDiscoveryInterval = 5 * time.Second

		require.NoError(t, a.discoverPeers(t.Context(), found))
		require.True(t, a.connected.Load())
		require.Equal(t, 3, a.activePeers)

		got, getErr := models.GetLatestAlert(t.Context(), nil, model.WithAllDependencies(a.config))
		require.NoError(t, getErr)
		require.Equal(t, uint32(1), got.SequenceNumber, "the alert held by the third peer found should have been synced")
	})

	t.Run("a peer found is tried once per run", func(t *testing.T) {
		hostB := hosts[1]
		var attempts atomic.Int32
		hostB.SetStreamHandler(protocol.ID(newTestServer(t).config.P2P.AlertSystemProtocolID), func(stream network.Stream) {
			attempts.Add(1)
			_ = stream.Close()
		})

		a := newTestServer(t)
		a.host = hostA
		a.topicNames = []string{"alerts"}
		a.quitPeerDiscoveryChannel = make(chan bool, 1)
		a.config.P2P.PeerDiscoveryInterval = 3 * time.Second

		// Found twice per lookup, and looked up on every pass of the run
		found := staticDiscoverer{{ID: hostB.ID(), Addrs: hostB.Addrs()}, {ID: hostB.ID(), Addrs: hostB.Addrs()}}
		require.NoError(t, a.discoverPeers(t.Context(), found))
		require.False(t, a.connected.Load())
		require.Equal(t, int32(1), attempts.Load())
	})
}

// TestServerDiscoverPeersConnectedOnceTwoSync proves a run marks the node connected as soon
// as 2 peers have synced, while it goes on trying the other peers found, so subscribing to the
// alert topics doesn't wait for the rest of the lookup (or for a stalled peer in it).
func TestServerDiscoverPeersConnectedOnceTwoSync(t *testing.T) {
	mn, err := mocknet.FullMeshLinked(4)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mn.Close() })
	hosts := mn.Hosts()
	hostA, hostD := hosts[0], hosts[3]

	// hostB and hostC sync; hostD, found last, accepts the stream and never answers
	found := make(staticDiscoverer, 0, len(hosts)-1)
	for _, h := range hosts[1:3] {
		peerServer := newTestServer(t)
		peerServer.host = h
		serveSync(t.Context(), h, peerServer)
		found = append(found, peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()})
	}
	found = append(found, peer.AddrInfo{ID: hostD.ID(), Addrs: hostD.Addrs()})

	a := newTestServer(t)
	a.host = hostA
	a.topicNames = []string{"alerts"}
	a.quitPeerDiscoveryChannel = make(chan bool, 1)
	a.config.P2P.PeerDiscoveryInterval = 3 * time.Second
	a.config.P2P.SyncTimeout = time.Hour

	reachedD := make(chan struct{})
	hostD.SetStreamHandler(protocol.ID(a.config.P2P.AlertSystemProtocolID), func(stream network.Stream) {
		close(reachedD)
		_, _ = io.Copy(io.Discard, stream)
		_ = stream.Close()
	})

	done := make(chan error, 1)
	go func() { done <- a.discoverPeers(t.Context(), found) }()

	select {
	case <-reachedD:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the run never tried the third peer found")
	}
	require.True(t, a.connected.Load(), "the node must be connected once 2 peers synced, before the run ends")

	select {
	case err = <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the stalled peer held the discovery run past its deadline")
	}
	require.Equal(t, 2, a.activePeers)
}
