package config

import "strings"

// AllBootstrapPeers returns BootstrapPeer followed by BootstrapPeers, trimmed, without
// empty entries or duplicates, in their configured order.
func (p P2PConfig) AllBootstrapPeers() []string {
	seen := make(map[string]struct{}, len(p.BootstrapPeers)+1)
	out := make([]string, 0, len(p.BootstrapPeers)+1)
	for _, addr := range append([]string{p.BootstrapPeer}, p.BootstrapPeers...) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}
