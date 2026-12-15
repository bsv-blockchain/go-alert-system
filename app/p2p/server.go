package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/discovery"
	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	drouting "github.com/libp2p/go-libp2p/p2p/discovery/routing"
	dutil "github.com/libp2p/go-libp2p/p2p/discovery/util"
	"github.com/libp2p/go-libp2p/p2p/net/conngater"
	maddr "github.com/multiformats/go-multiaddr"

	"github.com/bsv-blockchain/go-alert-system/app/config"
	"github.com/bsv-blockchain/go-alert-system/app/models"
	"github.com/bsv-blockchain/go-alert-system/app/models/model"
	"github.com/bsv-blockchain/go-alert-system/app/webhook"
)

// Define an interface to handle topic notifications
// TODO Likely need to come up with a more standard way to support this with
// multiple topics. But this allows an external service to use this package and
// handle subscription events

// ServerOptions are the options for the server
type ServerOptions struct {
	Config     *config.Config
	TopicNames []string

	// publicIPFetch overrides the public IP lookup (tests only; GetPublicIP when nil)
	publicIPFetch func(ctx context.Context) (string, error)
}

// Server is the P2P server
type Server struct {
	// alertKeyTopicName string
	connected                     atomic.Bool // set by peer discovery, read by Start and Connected from other goroutines
	config                        *config.Config
	host                          host.Host
	privateKey                    *crypto.PrivKey
	reachabilitySub               event.Subscription
	publicIP                      *publicIPCache
	subscriptions                 map[string]*pubsub.Subscription
	topicNames                    []string
	topics                        map[string]*pubsub.Topic
	dht                           *dht.IpfsDHT
	quitAlertProcessingChannel    chan bool
	quitPeerDiscoveryChannel      chan bool
	quitPeerInitializationChannel chan bool
	activePeers                   int
	discoveryRuns                 int // discovery runs started, to rotate which bootstrap peer goes first
	// peers         []peer.AddrInfo
}

// NewServer will create a new server
// Instantiate a new server instance, optionally include a subscriber
// if `subscriber` is nil, we won't process the subscription events
func NewServer(o ServerOptions) (*Server, error) {
	o.Config.Services.Log.Debug("creating P2P service")
	var pk *crypto.PrivKey
	var err error

	// If privatekey is defined in config, skip reading from a file
	if o.Config.P2P.PrivateKey != "" {
		pk, err = readPrivateKey(o.Config.P2P.PrivateKey)
		if err != nil {
			return nil, err
		}
	} else {
		// Load the private key from the file, generating one only if the file doesn't exist yet
		pk, err = loadOrCreatePrivateKeyFile(o.Config.P2P.PrivateKeyPath)
		if err != nil {
			return nil, err
		}
	}

	var extMultiAddr maddr.Multiaddr
	if o.Config.P2P.BroadcastIP != "" {
		extMultiAddr, err = maddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%s", o.Config.P2P.BroadcastIP, o.Config.P2P.Port))
		if err != nil {
			return nil, err
		}
	}

	// The public IP fallback is resolved in the background and cached, never on the address factory's hot path
	publicIP := newPublicIPCache(o.publicIPFetch)

	// Latest AutoNAT reachability, updated from the host event bus once the host is created
	reachability := new(atomic.Int32)

	// define address factory to remove all private IPs from being broadcasted
	addressFactory := newAddressFactory(o.Config.P2P.Port, o.Config.P2P.AllowPrivateIPs, extMultiAddr, publicIP, reachability)

	// Create an IP filter to block private network ranges from being dialed
	ipFilter, err := conngater.NewBasicConnectionGater(nil)
	if err != nil {
		return nil, err
	}

	// By default, filter private IPs
	if !o.Config.P2P.AllowPrivateIPs {
		// Add private IP blocks to be filtered out
		for _, cidr := range []string{
			"10.0.0.0/8",     // Private network 10.0.0.0 to 10.255.255.255
			"172.16.0.0/12",  // Private network 172.16.0.0 to 172.31.255.255
			"192.168.0.0/16", // Private network 192.168.0.0 to 192.168.255.255
			"127.0.0.0/16",   // Local network
			"100.64.0.0/10",  // Shared Address Space
			"169.254.0.0/16", // Link-local addresses
		} {
			var ipnet *net.IPNet
			_, ipnet, err = net.ParseCIDR(cidr)
			if err != nil {
				return nil, err
			}
			err = ipFilter.BlockSubnet(ipnet)
			if err != nil {
				continue
			}
		}
	}

	// Create a new host
	var h host.Host
	if h, err = libp2p.New(
		libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/%s/tcp/%s", o.Config.P2P.IP, o.Config.P2P.Port)),
		libp2p.Identity(*pk),
		libp2p.EnableHolePunching(),
		libp2p.AddrsFactory(addressFactory),
		libp2p.ConnectionGater(ipFilter),
	); err != nil {
		publicIP.close()
		return nil, err
	}

	// Track reachability so the address factory stops advertising a guessed IP once we're known to be private.
	// Reachability comes from the AutoNAT v1 client, which relies on dial-back probes from peers running the
	// AutoNAT service. Publicly reachable Kubo nodes on the IPFS DHT we join (see initDHT) provide this by
	// default, so alert nodes don't run the service themselves. With no such peer connected, the client can't probe
	// and reachability keeps its last value: Unknown on a fresh node (the cached guessed IP is advertised), or
	// whatever was last observed. Kubo plans to remove AutoNAT v1, at which point this should move to v2.
	reachabilitySub, err := h.EventBus().Subscribe(new(event.EvtLocalReachabilityChanged))
	if err != nil {
		publicIP.close()
		_ = h.Close()
		return nil, err
	}
	go func() {
		for e := range reachabilitySub.Out() {
			if evt, ok := e.(event.EvtLocalReachabilityChanged); ok {
				reachability.Store(int32(evt.Reachability)) //nolint:gosec // small enum value
				o.Config.Services.Log.Debugf("p2p reachability changed: %s", evt.Reachability)
			}
		}
	}()

	// Print out the peer ID and addresses
	o.Config.Services.Log.Debugf("peer ID: %s", h.ID().String())
	o.Config.Services.Log.Infof("connect to me on:")
	for _, addr := range h.Addrs() {
		o.Config.Services.Log.Infof(" %s/p2p/%s", addr, h.ID().String())
	}

	// Return the server
	return &Server{
		host:                          h,
		topicNames:                    o.TopicNames,
		privateKey:                    pk,
		reachabilitySub:               reachabilitySub,
		publicIP:                      publicIP,
		config:                        o.Config,
		quitPeerInitializationChannel: make(chan bool, 1),
	}, nil
}

// newAddressFactory builds the libp2p address factory: it drops private addresses (unless allowed),
// appends the configured broadcast address, and as a last resort advertises the cached public IP
func newAddressFactory(port string, allowPrivateIPs bool, extMultiAddr maddr.Multiaddr,
	publicIP *publicIPCache, reachability *atomic.Int32,
) func([]maddr.Multiaddr) []maddr.Multiaddr {
	return func(addrs []maddr.Multiaddr) []maddr.Multiaddr {
		var publicAddrs []maddr.Multiaddr
		for _, addr := range addrs {
			// if IP is not private, add it to the list
			if !isPrivateIP(addr) || allowPrivateIPs {
				publicAddrs = append(publicAddrs, addr)
			}
		}
		// If a user specified a broadcast IP append it here
		if extMultiAddr != nil {
			// here we're appending the external facing multiaddr we created above to the addressFactory so it will be broadcast out when I connect to a bootstrap node.
			publicAddrs = append(publicAddrs, extMultiAddr)
		}

		// If we still don't have any advertisable addresses (observed addresses from identify are
		// already included in addrs), fall back to the cached `https://ifconfig.me/ip` lookup.
		// Skip it entirely once AutoNAT has determined we can't accept inbound connections.
		if len(publicAddrs) == 0 && network.Reachability(reachability.Load()) != network.ReachabilityPrivate {
			if ip := publicIP.get(); ip != "" {
				addr, _ := maddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%s", ip, port))
				if addr != nil {
					publicAddrs = append(publicAddrs, addr)
				}
			}
		}
		return publicAddrs
	}
}

// Function to check if an IP address is private
func isPrivateIP(addr maddr.Multiaddr) bool {
	ipStr, err := extractIPFromMultiaddr(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() == nil {
		return false
	}

	// Define private IPv4 ranges
	privateRanges := []*net.IPNet{
		{IP: net.ParseIP("10.0.0.0"), Mask: net.CIDRMask(8, 32)},
		{IP: net.ParseIP("172.16.0.0"), Mask: net.CIDRMask(12, 32)},
		{IP: net.ParseIP("192.168.0.0"), Mask: net.CIDRMask(16, 32)},
		{IP: net.ParseIP("127.0.0.0"), Mask: net.CIDRMask(8, 32)},
	}

	// Check if the IP falls into any of the private ranges
	for _, r := range privateRanges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// Function to extract IP information from a Multiaddr
func extractIPFromMultiaddr(addr maddr.Multiaddr) (string, error) {
	return addr.ValueForProtocol(maddr.P_IP4)
}

// Start the server and subscribe to all topics
func (s *Server) Start(ctx context.Context) error {
	s.config.Services.Log.Infof("p2p service initializing & starting")
	// Initialize the DHT
	kademliaDHT, err := s.initDHT(ctx)
	if err != nil {
		return err
	}
	s.dht = kademliaDHT

	// Advertise our existence so that other peers can find us
	routingDiscovery := drouting.NewRoutingDiscovery(kademliaDHT)
	for _, topicName := range s.topicNames {
		dutil.Advertise(ctx, routingDiscovery, topicName)
	}

	// initialize the channel before use in discoverPeers is called
	s.RunPeerDiscovery(ctx, routingDiscovery)
	s.quitAlertProcessingChannel = s.RunAlertProcessingCron(ctx)

	ps, err := pubsub.NewGossipSub(ctx, s.host, pubsub.WithDiscovery(routingDiscovery))
	if err != nil {
		return err
	}
	topics := map[string]*pubsub.Topic{}
	subscriptions := map[string]*pubsub.Subscription{}

	s.host.SetStreamHandler(protocol.ID(s.config.P2P.AlertSystemProtocolID), func(stream network.Stream) {
		s.config.Services.Log.Infof("received stream %v", stream.ID())
		t := StreamThread{
			stream: stream,
			config: s.config,
			ctx:    ctx,
			peer:   stream.Conn().RemotePeer(),
		}

		if err = t.ProcessSyncMessage(ctx); err != nil {
			s.config.Services.Log.Errorf("failed to process sync message: %v", err.Error())
			//_ = stream.Reset()
		} else {
			s.config.Services.Log.Debugf("closing stream %v for peer %v", stream.ID(), t.peer.String())
			//_ = stream.Close()
		}
		_ = stream.Close()
	})

	s.config.Services.Log.Debugf("stream handler set")

OUTER:
	for {
		select {
		// If the context is done, stop the service
		case <-ctx.Done():
			s.config.Services.Log.Infof("stopping p2p service")
			return nil
		default:
			if !s.connected.Load() {
				time.Sleep(5 * time.Second)
			} else {
				break OUTER
			}
		}
	}

	for _, topicName := range s.topicNames {
		var topic *pubsub.Topic
		if topic, err = ps.Join(topicName); err != nil {
			return err
		}
		topics[topicName] = topic

		var sub *pubsub.Subscription
		if sub, err = topic.Subscribe(); err != nil {
			return err
		}
		subscriptions[topicName] = sub

		// Sync the subscriber
		go s.Subscribe(ctx, sub, s.host.ID())
	}
	s.topics = topics
	s.subscriptions = subscriptions
	s.config.Services.Log.Infof("P2P server successfully started")
	go func() {
		for {
			select {
			case <-s.quitPeerDiscoveryChannel:
				s.config.Services.Log.Infof("p2p service force shut down")
			case <-ctx.Done():
				s.config.Services.Log.Info("p2p service shutting down")
				return
			}
		}
	}()
	return nil
}

// Connected returns true if the server is connected
func (s *Server) Connected() bool {
	return s.connected.Load()
}

// Stop the server
func (s *Server) Stop(_ context.Context) error {
	// todo there needs to be a way to stop the server
	s.config.Services.Log.Infof("stopping the p2p server")
	s.config.Services.Log.Debugf("sending signals to persistent processes...")
	s.quitPeerDiscoveryChannel <- true
	s.quitAlertProcessingChannel <- true
	s.quitPeerInitializationChannel <- true

	s.config.Services.Log.Debugf("removing stream handler to stop allowing connections")
	s.host.RemoveStreamHandler(protocol.ID(s.config.P2P.AlertSystemProtocolID))
	s.config.Services.Log.Debugf("shutting down libp2p host")
	if err := s.closeHostResources(); err != nil {
		return err
	}
	s.config.Services.Log.Debugf("shutting down dht") // this is maybe redundant
	return s.dht.Close()
}

// ActivePeers returns the number of active peers
func (s *Server) ActivePeers() int {
	return s.activePeers
}

// RunAlertProcessingCron starts a cron job to attempt to retry unprocessed alerts
func (s *Server) RunAlertProcessingCron(ctx context.Context) chan bool {
	ticker := time.NewTicker(s.config.AlertProcessingInterval)
	quit := make(chan bool, 1)
	go func() {
		for {
			select {
			case <-ticker.C:
				err := s.processAlerts(ctx)
				if err != nil {
					s.config.Services.Log.Errorf("error processing alerts: %v", err.Error())
				}
			case <-quit:
				s.config.Services.Log.Infof("stopping alert processing process")
				ticker.Stop()
				return
			}
		}
	}()
	return quit
}

// RunPeerDiscovery starts a cron job to resync peers and updates routable peers
func (s *Server) RunPeerDiscovery(ctx context.Context, routingDiscovery discovery.Discoverer) {
	ticker := time.NewTicker(s.config.P2P.PeerDiscoveryInterval)

	// assign a quit channel before any go routines are started
	s.quitPeerDiscoveryChannel = make(chan bool, 1)
	go func() {
		err := s.discoverPeers(ctx, routingDiscovery)
		if err != nil {
			s.config.Services.Log.Errorf("error discovering peers: %v", err.Error())
		}
		for {
			select {
			case <-ctx.Done():
				s.config.Services.Log.Infof("stopping peer discovery process")
				ticker.Stop()
				return
			case <-ticker.C:
				err := s.discoverPeers(ctx, routingDiscovery)
				if err != nil {
					s.config.Services.Log.Errorf("error discovering peers: %v", err.Error())
				}
			case <-s.quitPeerDiscoveryChannel:
				s.config.Services.Log.Infof("stopping peer discovery process")
				ticker.Stop()
				return
			}
		}
	}()
}

// generatePrivateKey generates a private key and stores it in `private_key` file
func generatePrivateKey(filePath string) (*crypto.PrivKey, error) {
	// Generate a new key pair
	privateKey, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}

	// Convert private key to bytes
	var privateBytes []byte
	if privateBytes, err = crypto.MarshalPrivateKey(privateKey); err != nil {
		return nil, err
	}

	// Save private key to a file
	if err = os.WriteFile(filePath, privateBytes, 0o600); err != nil {
		return nil, fmt.Errorf("failed to write p2p private key file %s: %w", filePath, err)
	}

	return &privateKey, nil
}

// loadOrCreatePrivateKeyFile loads the private key stored at `private_key_path`.
// A new key is generated and written only when the file doesn't exist (or is an empty
// placeholder); any other read or parse failure is returned so an existing identity is
// never silently overwritten.
func loadOrCreatePrivateKeyFile(filePath string) (*crypto.PrivKey, error) {
	data, err := os.ReadFile(filePath) //nolint:gosec // path comes from operator configuration
	switch {
	case errors.Is(err, os.ErrNotExist):
		return generatePrivateKey(filePath)
	case err != nil:
		return nil, fmt.Errorf("failed to read p2p private key file %s: %w", filePath, err)
	case len(bytes.TrimSpace(data)) == 0:
		return generatePrivateKey(filePath)
	}

	pk, err := parsePrivateKeyFile(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, filePath)
	}
	return pk, nil
}

// parsePrivateKeyFile parses the contents of a private key file. It accepts the
// libp2p protobuf encoding written by generatePrivateKey, or hex text containing either
// that encoding or a raw Ed25519 key (the same format as `private_key`)
func parsePrivateKeyFile(data []byte) (*crypto.PrivKey, error) {
	if raw, err := hex.DecodeString(string(bytes.TrimSpace(data))); err == nil {
		if privateKey, err := crypto.UnmarshalPrivateKey(raw); err == nil {
			return &privateKey, nil
		}
		if privateKey, err := crypto.UnmarshalEd25519PrivateKey(raw); err == nil {
			return &privateKey, nil
		}
		return nil, ErrInvalidPrivateKeyFile
	}

	privateKey, err := crypto.UnmarshalPrivateKey(data)
	if err != nil {
		return nil, ErrInvalidPrivateKeyFile
	}
	return &privateKey, nil
}

// readPrivateKey reads a private key from `private_key` hex encoded string
func readPrivateKey(privKeyHex string) (*crypto.PrivKey, error) {
	// Read private key from a file
	privateBytes, err := hex.DecodeString(privKeyHex)
	if err != nil {
		return nil, err
	}

	var privateKey crypto.PrivKey
	// Unmarshal the private key bytes into a key
	privateKey, err = crypto.UnmarshalEd25519PrivateKey(privateBytes)
	if err != nil {
		return nil, err
	}

	return &privateKey, nil
}

// Subscriptions lists all current subscriptions
func (s *Server) Subscriptions() map[string]*pubsub.Subscription {
	return s.subscriptions
}

// Topics lists all topics
func (s *Server) Topics() map[string]*pubsub.Topic {
	return s.topics
}

// Subscribe will subscribe to the topic and handle every alert delivered by other peers
func (s *Server) Subscribe(ctx context.Context, subscriber *pubsub.Subscription, hostID peer.ID) {
	s.config.Services.Log.Infof("subscribed to %s topic", subscriber.Topic())
	for {
		msg, err := subscriber.Next(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.config.Services.Log.Infof("error subscribing via next: %s", err.Error())
			continue
		}

		// only consider messages delivered by other peers
		if msg.ReceivedFrom == hostID {
			continue
		}

		if err = s.handleAlert(ctx, subscriber.Topic(), msg.Data, msg.ReceivedFrom); err != nil {
			// TODO save rejected messages and ban the peer?
			s.config.Services.Log.Errorf(
				"[%s] rejected alert from %s: %s", subscriber.Topic(), msg.ReceivedFrom.String(), err.Error(),
			)
		}
	}
}

// closeHostResources releases everything NewServer created: the public IP lookup, the reachability
// subscription (host.Close doesn't close event bus subscriptions) and the libp2p host
func (s *Server) closeHostResources() error {
	if s.publicIP != nil {
		s.publicIP.close()
	}
	if s.reachabilitySub != nil {
		_ = s.reachabilitySub.Close()
	}
	return s.host.Close()
}

// handleAlert validates an alert received over pubsub, then stores and executes it.
// It returns an error when the alert is rejected and nil once the alert has been stored.
func (s *Server) handleAlert(ctx context.Context, topic string, data []byte, from peer.ID) error {
	// Read the alert
	ak, err := models.NewAlertFromBytes(data, model.WithAllDependencies(s.config))
	if err != nil {
		return err
	}

	// Set the hash
	ak.SerializeData()

	// Ensure signatures are valid
	var valid bool
	if valid, err = ak.AreSignaturesValid(ctx); err != nil {
		return err
	} else if !valid {
		return ErrInvalidAlerts
	}

	// Ensure the prior sequence is stored (sequence 0 underflows, so genesis can never be replaced)
	if _, err = models.GetAlertMessageBySequenceNumber(
		ctx, ak.SequenceNumber-1, model.WithAllDependencies(s.config),
	); err != nil {
		return fmt.Errorf("%w: sequence %d: %s", ErrPriorAlertMissing, ak.SequenceNumber-1, err.Error())
	}

	// Ensure this sequence is not stored yet
	var dup *models.AlertMessage
	if dup, err = models.GetAlertMessageBySequenceNumber(
		ctx, ak.SequenceNumber, model.WithAllDependencies(s.config),
	); err == nil && dup != nil && len(dup.Hash) > 0 {
		return fmt.Errorf("%w: sequence %d is alert %s", ErrDuplicateAlert, ak.SequenceNumber, dup.Hash)
	} else if err != nil && !errors.Is(err, models.ErrAlertNotFound) {
		return err
	}

	// Execute the alert. An alert with valid signatures is authentic even when this
	// build cannot handle it, so it is stored unprocessed for the retry cron and the
	// chain advances rather than stalling at this sequence.
	ak.Processed = true
	if err = ak.Execute(ctx); err != nil {
		s.config.Services.Log.Errorf("failed to process alert %d; err: %v", ak.SequenceNumber, err.Error())
		ak.Processed = false
	}

	// Save the alert message
	if err = ak.Save(ctx); err != nil {
		return err
	}

	s.config.Services.Log.Infof("[%s] got alert type: %d, from: %s", topic, ak.GetAlertType(), from.String())

	// Send the webhook
	if len(s.config.AlertWebhookURL) > 0 {
		if err = webhook.PostAlert(ctx, s.config.Services.HTTPClient, s.config.AlertWebhookURL, ak); err != nil {
			s.config.Services.Log.Errorf("error processing webhook request: %s", err.Error())
		}
	}
	return nil
}

// processAlerts retries every stored alert that has not been processed yet.
// One alert that still cannot be processed must not stop the others from being retried.
func (s *Server) processAlerts(ctx context.Context) error {
	alerts, err := models.GetAllUnprocessedAlerts(ctx, nil, model.WithAllDependencies(s.config))
	if err != nil {
		return err
	}
	s.config.Services.Log.Infof("Attempting to process %d failed alerts", len(alerts))
	success := 0
	for _, alert := range alerts {
		alert.SetOptions(model.WithAllDependencies(s.config))

		// Parse the stored raw alert and recompute the hash
		if err = alert.ReadRaw(); err != nil {
			s.config.Services.Log.Errorf("failed to read stored alert %d; err: %v", alert.SequenceNumber, err.Error())
			continue
		}
		alert.SerializeData()

		// Process the alert
		s.config.Services.Log.Debugf("attempting to process alert %d of type %d", alert.SequenceNumber, alert.GetAlertType())
		if err = alert.Execute(ctx); err != nil {
			s.config.Services.Log.Errorf("failed to process alert %d; err: %v", alert.SequenceNumber, err.Error())
			continue
		}

		// Save the alert
		alert.Processed = true
		success++
		if err = alert.Save(ctx); err != nil {
			return err
		}
	}
	s.config.Services.Log.Infof("Processed %d failed alerts", success)
	return nil
}

// peerConnectTimeout bounds connecting to a peer and opening the alert system stream. The
// sync exchange that follows gets its own budget, the configured sync timeout.
const peerConnectTimeout = 30 * time.Second

// discoverPeers syncs with peers until at least 2 have synced or the run's time is up. Each
// pass retries the configured bootstrap peers that haven't synced yet, then looks for peers
// advertising the alert topics and tries each one found that this run hasn't tried yet.
// Bootstrap peers count toward the total, so a node whose only reachable peers are its
// bootstrap peers (for example one behind NAT that can only dial public addresses) still
// finishes.
//
// A run is bounded by the peer discovery interval. Without that bound, a node that can reach
// fewer than 2 peers (a bootstrap peer restarting is enough) would search forever, never retry
// its bootstrap peers and block every later run, so it would stop syncing and, with its only
// connection gone, stop receiving gossip. When the time is up, a run that synced at least one
// peer still counts as connected; one that synced none leaves the next run to try again.
func (s *Server) discoverPeers(ctx context.Context, routingDiscovery discovery.Discoverer) error {
	s.config.Services.Log.Infof("Running peer discovery at %s", time.Now().String())

	runCtx, cancel := context.WithTimeout(ctx, s.discoveryRunTimeout())
	defer cancel()

	// Each run, and each pass within it, starts with a different bootstrap peer
	first := s.discoveryRuns
	s.discoveryRuns++

	synced := make(map[peer.ID]struct{})
	tried := make(map[peer.ID]struct{}) // peers found on the DHT, tried this run
	for ; len(synced) < 2; first++ {
		select {
		case <-s.quitPeerDiscoveryChannel:
			s.config.Services.Log.Infof("stopping peer discovery process from channel")
			return nil
		case <-ctx.Done():
			s.config.Services.Log.Infof("stopping peer discovery process from context")
			return nil
		case <-runCtx.Done():
			s.finishDiscovery(synced, true)
			return nil
		default:
		}

		// Retried on every pass: a bootstrap peer that was restarting a moment ago may be back.
		s.syncBootstrapPeersInto(runCtx, synced, first)
		if len(synced) >= 2 {
			break
		}
		if routingDiscovery == nil {
			// No DHT to search: wait, then try the bootstrap peers again.
			s.pause(runCtx, time.Second)
			continue
		}

		for _, topicName := range s.topicNames {
			s.config.Services.Log.Debugf("searching for peers for topic %s..\n", topicName)

			peerChan, err := routingDiscovery.FindPeers(runCtx, topicName, discovery.TTL(1*time.Minute))
			if err != nil {
				if runCtx.Err() != nil {
					break
				}
				return err
			}

			// Try every peer found, not just until 2 have synced: those 2 may well be at our
			// sequence while a later one holds an alert we missed. Each one is tried once per
			// run, and the run's deadline bounds the lot.
			for foundPeer := range peerChan {
				if _, done := synced[foundPeer.ID]; done {
					continue
				}
				if _, done := tried[foundPeer.ID]; done {
					continue
				}
				tried[foundPeer.ID] = struct{}{}
				if s.syncWithPeer(runCtx, foundPeer) {
					synced[foundPeer.ID] = struct{}{}
					if len(synced) >= 2 {
						// Enough to subscribe to the alert topics now, rather than once the
						// rest of the peers found have been tried
						s.connected.Store(true)
					}
				}
			}
		}
		s.pause(runCtx, time.Second)
	}
	s.finishDiscovery(synced, false)
	return nil
}

// finishDiscovery records the result of a discovery run
func (s *Server) finishDiscovery(synced map[peer.ID]struct{}, timedOut bool) {
	connected := len(synced)
	s.config.Services.Log.Debugf("peer discovery complete")
	s.config.Services.Log.Debugf("connected to %d peers\n", len(s.host.Network().Peers()))
	s.config.Services.Log.Debugf("peerstore has %d peers\n", len(s.host.Peerstore().Peers()))
	if timedOut && connected < 2 {
		s.config.Services.Log.Warnf("peer discovery ran out of time with %d synced peers (wanted 2) at %s", connected, time.Now().String())
	} else {
		s.config.Services.Log.Infof("Successfully discovered %d active peers at %s", connected, time.Now().String())
	}
	s.activePeers = connected
	if connected > 0 {
		s.connected.Store(true)
	}
}

// discoveryRunTimeout is how long one discovery run may take: the discovery interval, so a
// run always ends before the next one is due
func (s *Server) discoveryRunTimeout() time.Duration {
	if d := s.config.P2P.PeerDiscoveryInterval; d > 0 {
		return d
	}
	return config.DefaultPeerDiscoveryInterval
}

// pause waits for d, or until ctx ends
func (s *Server) pause(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// syncBootstrapPeers syncs with every configured bootstrap peer and returns how many synced.
func (s *Server) syncBootstrapPeers(ctx context.Context) int {
	synced := make(map[peer.ID]struct{})
	s.syncBootstrapPeersInto(ctx, synced, 0)
	return len(synced)
}

// syncBootstrapPeersInto syncs with each configured bootstrap peer not already in synced and
// adds the ones that sync. Each sync is bounded (see syncWithPeer), so one unreachable or hung
// bootstrap peer cannot stall the rest. They are tried starting from the one at index first
// (wrapping around), which the caller rotates: with a fixed order, a stalled first peer could
// use up the run's time on every run, so the peers after it would never be tried.
func (s *Server) syncBootstrapPeersInto(ctx context.Context, synced map[peer.ID]struct{}, first int) {
	infos := s.bootstrapPeerInfos()
	if len(infos) == 0 {
		return
	}
	start := first % len(infos)
	for i := range infos {
		info := infos[(start+i)%len(infos)]
		if _, done := synced[info.ID]; done {
			continue
		}
		if s.syncWithPeer(ctx, info) {
			synced[info.ID] = struct{}{}
		}
	}
}

// bootstrapPeerInfos resolves the configured bootstrap peers, skipping invalid entries. Each
// entry is resolved to a peer ID, and a peer ID already seen is skipped, so the same peer
// reachable under two different addresses only counts once.
func (s *Server) bootstrapPeerInfos() []peer.AddrInfo {
	var infos []peer.AddrInfo
	seen := make(map[peer.ID]struct{})
	for _, addr := range s.config.P2P.AllBootstrapPeers() {
		ma, err := maddr.NewMultiaddr(addr)
		if err != nil {
			s.config.Services.Log.Errorf("invalid bootstrap peer %q: %s", addr, err.Error())
			continue
		}
		var info *peer.AddrInfo
		if info, err = peer.AddrInfoFromP2pAddr(ma); err != nil {
			s.config.Services.Log.Errorf("invalid bootstrap peer %q: %s", addr, err.Error())
			continue
		}
		if _, dup := seen[info.ID]; dup {
			continue
		}
		seen[info.ID] = struct{}{}
		infos = append(infos, *info)
	}
	return infos
}

// syncTimeout is the budget for one sync exchange with a peer: the configured sync timeout
func (s *Server) syncTimeout() time.Duration {
	if d := s.config.P2P.SyncTimeout; d > 0 {
		return d
	}
	return config.DefaultSyncTimeout
}

// syncWithPeer connects to a peer, opens an alert system stream and syncs alerts from it.
// It reports whether the sync succeeded; failures are logged at debug level, because most
// peers found on the DHT are not reachable.
//
// Connecting and opening the stream get peerConnectTimeout, then the exchange gets the sync
// timeout from that point, so a slow connect can't eat the time meant for the exchange. Both
// are capped by ctx: a peer attempt never outlives the discovery run that made it, which
// would delay the next run.
func (s *Server) syncWithPeer(ctx context.Context, info peer.AddrInfo) bool {
	// Don't connect to ourselves
	if info.ID == s.host.ID() {
		return false
	}

	stream, ok := s.openSyncStream(ctx, info)
	if !ok {
		return false
	}

	syncCtx, cancel := context.WithTimeout(ctx, s.syncTimeout())
	defer cancel()

	// Stream reads and writes observe the same deadline, so I/O stuck on a stalled peer
	// can't outlast it either
	if deadline, hasDeadline := syncCtx.Deadline(); hasDeadline {
		_ = stream.SetDeadline(deadline)
	}

	t := StreamThread{
		config:      s.config,
		ctx:         syncCtx,
		peer:        info.ID,
		stream:      stream,
		quitChannel: s.quitPeerDiscoveryChannel,
	}
	if err := t.Sync(syncCtx); err != nil {
		s.config.Services.Log.Debugf("failed to start stream thread to %s error: %s", info.ID.String(), err.Error())
		// Sync only registers its own deferred close after its first couple of early-return
		// checks (e.g. when it can't load our own latest alert); closing here as well covers
		// that path. Close is idempotent, so this is a no-op on the paths where Sync already
		// closed the stream itself.
		_ = stream.Close()
		return false
	}

	s.config.Services.Log.Infof("successfully synced up to %d from peer %s", t.LatestSequence(), info.ID.String())
	return true
}

// openSyncStream connects to a peer and opens an alert system stream to it, within
// peerConnectTimeout (capped by ctx)
func (s *Server) openSyncStream(ctx context.Context, info peer.AddrInfo) (network.Stream, bool) {
	connectCtx, cancel := context.WithTimeout(ctx, peerConnectTimeout)
	defer cancel()

	s.config.Services.Log.Debugf("attempting connection to %s", info.ID.String())
	if err := s.host.Connect(connectCtx, info); err != nil {
		s.config.Services.Log.Debugf("failed connecting to %s, error: %s", info.ID.String(), err.Error())
		return nil, false
	}
	s.config.Services.Log.Infof("connected to: %s", info.ID.String())

	stream, err := s.host.NewStream(connectCtx, info.ID, protocol.ID(s.config.P2P.AlertSystemProtocolID))
	if err != nil {
		s.config.Services.Log.Debugf("failed new stream to %s error: %s", info.ID.String(), err.Error())
		return nil, false
	}
	return stream, true
}
