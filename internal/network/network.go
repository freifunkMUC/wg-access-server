package network

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/coreos/go-iptables/iptables"
	"github.com/sirupsen/logrus"
)

// ServerVPNIPs returns two netip.Prefix objects (for IPv4 + IPv6)
// with the Addr set to the server's IP addresses
// in these subnets, i.e. the first usable address
// The return values are the zero prefixes if the corresponding input is an empty string
func ServerVPNIPs(cidr, cidr6 string) (ipv4, ipv6 netip.Prefix, err error) {
	if cidr != "" {
		vpnprefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return netip.Prefix{}, netip.Prefix{}, err
		}
		addr := vpnprefix.Masked().Addr().Next()
		ipv4 = netip.PrefixFrom(addr, vpnprefix.Bits())
	}
	if cidr6 != "" {
		vpnprefix, err := netip.ParsePrefix(cidr6)
		if err != nil {
			return netip.Prefix{}, netip.Prefix{}, err
		}
		addr := vpnprefix.Masked().Addr().Next()
		ipv6 = netip.PrefixFrom(addr, vpnprefix.Bits())
	}
	return ipv4, ipv6, nil
}

// StringJoinIPNets joins the string representations of a and b using ", "
func StringJoinIPNets(a, b netip.Prefix) string {
	if a.IsValid() && b.IsValid() {
		return strings.Join([]string{a.String(), b.String()}, ", ")
	} else if a.IsValid() {
		return a.String()
	} else if b.IsValid() {
		return b.String()
	}
	return ""
}

// StringJoinIPs joins the string representations of the IPs of a and b using ", "
func StringJoinIPs(a, b netip.Prefix) string {
	if a.IsValid() && b.IsValid() {
		return strings.Join([]string{a.Addr().String(), b.Addr().String()}, ", ")
	} else if a.IsValid() {
		return a.Addr().String()
	} else if b.IsValid() {
		return b.Addr().String()
	}
	return ""
}

// ParseAddresses parses the comma-separated addresses stored for a device.
// An entry is accepted both as a prefix ("10.44.0.2/32") and as a bare
// address ("10.44.0.2"), because rows written by an older version, by the
// migrate command or by hand may hold either. Entries that are neither are
// returned as the second result, so a single unusable row makes the caller
// report it instead of failing for every device.
func ParseAddresses(addresses string) ([]netip.Addr, []string) {
	split := SplitAddresses(addresses)
	parsed := make([]netip.Addr, 0, len(split))
	var unusable []string
	for _, addr := range split {
		if prefix, err := netip.ParsePrefix(addr); err == nil {
			parsed = append(parsed, prefix.Addr())
			continue
		}
		if ip, err := netip.ParseAddr(addr); err == nil {
			parsed = append(parsed, ip)
			continue
		}
		unusable = append(unusable, addr)
	}
	return parsed, unusable
}

// SplitAddresses splits multiple comma-separated addresses into a slice of address strings
func SplitAddresses(addresses string) []string {
	split := strings.Split(addresses, ",")
	for i, addr := range split {
		split[i] = strings.TrimSpace(addr)
	}
	return split
}

// ForwardingOptions contains all options used for configuring the firewall rules
type ForwardingOptions struct {
	GatewayIface    string
	CIDR, CIDRv6    string
	NAT44, NAT66    bool
	ClientIsolation bool
	AllowedIPs      []string
	allowedIPv4s    []string
	allowedIPv6s    []string
	// Routed are the networks behind devices. Every client may reach them,
	// on top of AllowedIPs. Traffic from them is the traffic of the device
	// they are behind: client isolation, the device's policy or AllowedIPs,
	// and the final reject apply to it as to the device's own address.
	Routed      []string
	routedIPv4s []string
	routedIPv6s []string
	// Policies restrict what the devices of the people in them may reach,
	// instead of AllowedIPs. A device whose owner is in no policy keeps
	// AllowedIPs. Only the nftables backend has them.
	Policies []Policy
	// ServerAddresses are the addresses of the WireGuard interface itself.
	// Every client reaches them whatever a policy says: that is where the
	// embedded DNS proxy answers, and a policy that cut it off would leave
	// its members without name resolution.
	ServerAddresses []string
	// MTU is the MTU of the tunnel. The internet sizes its segments by the
	// MSS a client advertises, and a client's MTU may exceed this one - so
	// the clients' SYNs are rewritten to what the tunnel holds. Zero means
	// the tunnel MTU is unknown, and the MSS is left alone.
	MTU int
	// Firewall is the backend that sets up the rules: FirewallIPTables,
	// FirewallNftables or FirewallNone.
	Firewall string
}

// Policy is what one access policy allows, and whose devices it applies to.
type Policy struct {
	// Name is what the configuration calls it. It ends up in the name of an
	// nftables set, so it is restricted to what an identifier may hold - see
	// ValidPolicyName.
	Name string
	// AllowedIPs are the networks the members may reach.
	AllowedIPs []string
	// Members are the addresses of the devices of the people in the policy.
	Members []string
}

// policyNamePattern is what a policy may be called: the name becomes part of
// an nftables set name, and nothing else may end up in the ruleset.
var policyNamePattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)

// ValidPolicyName reports whether a policy may be called that.
func ValidPolicyName(name string) bool {
	return policyNamePattern.MatchString(name)
}

// The chains wg-access-server owns in the iptables backend. The forward chain
// sends whatever comes from a client - from the VPN network or from a network
// behind a device - to the clients chain, which says where it may go.
const (
	forwardChain     = "WG_ACCESS_SERVER_FORWARD"
	clientsChain     = "WG_ACCESS_SERVER_CLIENTS"
	postroutingChain = "WG_ACCESS_SERVER_POSTROUTING"
	mssChain         = "WG_ACCESS_SERVER_MSS"
)

// The firewall backends.
const (
	FirewallIPTables = "iptables"
	FirewallNftables = "nftables"
	FirewallNone     = "none"
)

// ResolveFirewall picks the firewall backend from the configuration. An
// empty choice keeps what older versions did: iptables, unless the
// deprecated disableIPTables turned it off.
func ResolveFirewall(firewall string, disableIPTables bool) (string, error) {
	switch firewall {
	case "":
		if disableIPTables {
			logrus.Warn("vpn.disableIPTables is deprecated - use vpn.firewall: none")
			return FirewallNone, nil
		}
		return FirewallIPTables, nil
	case FirewallIPTables, FirewallNftables, FirewallNone:
		if disableIPTables && firewall != FirewallNone {
			return "", fmt.Errorf("vpn.disableIPTables and vpn.firewall: %s contradict each other - set only vpn.firewall", firewall)
		}
		return firewall, nil
	}
	return "", fmt.Errorf("unknown firewall %q: use iptables, nftables or none", firewall)
}

// ConfigureForwarding sets up the rules that send the clients' traffic to
// the allowed networks and nowhere else.
func ConfigureForwarding(options ForwardingOptions) error {
	if options.Firewall == FirewallNone {
		return nil
	}

	options, err := splitByFamily(options)
	if err != nil {
		return err
	}

	// Rules of the other backend from an earlier start would keep applying
	// next to the new ones - an old reject could block what is allowed now.
	if options.Firewall == FirewallNftables {
		removeIPTables()
		return configureNftables(options)
	}
	removeNftables()
	return configureIPTables(options)
}

// RemoveForwarding takes away the rules ConfigureForwarding set up with the
// given backend, for a shutdown. The caller has to have removed the WireGuard
// interface first: the rules are what restricts its peers.
func RemoveForwarding(firewall string) {
	switch firewall {
	case FirewallNftables:
		removeNftables()
	case FirewallIPTables:
		removeIPTables()
	}
}

// family is one address family with the settings that apply to it. Both
// firewall backends work through these, so that IPv4 and IPv6 cannot drift
// apart.
type family struct {
	protocol iptables.Protocol
	// nftables keyword for this family
	keyword string
	cidr    string
	allowed []string
	routed  []string
	nat     bool
}

// sources are the networks a client's traffic comes from: the VPN network
// and the networks behind the devices.
func (f family) sources() []string {
	return append([]string{f.cidr}, f.routed...)
}

// destinations are the networks every client may reach unless a policy says
// otherwise: the allowed ones and the ones behind the devices.
func (f family) destinations() []string {
	return append(append([]string{}, f.allowed...), f.routed...)
}

// families returns the address families the server hands out addresses in.
func (options ForwardingOptions) families() []family {
	all := []family{
		{iptables.ProtocolIPv4, "ip", options.CIDR, options.allowedIPv4s, options.routedIPv4s, options.NAT44},
		{iptables.ProtocolIPv6, "ip6", options.CIDRv6, options.allowedIPv6s, options.routedIPv6s, options.NAT66},
	}
	configured := make([]family, 0, len(all))
	for _, f := range all {
		if f.cidr != "" {
			configured = append(configured, f)
		}
	}
	return configured
}

const (
	// The fixed headers of a segment: all RFC 6691 subtracts for an MSS.
	// Options are the sender's business, not subtracted here.
	tcpHeaderLen  = 20
	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
	// ipv6MinMTU is the smallest MTU of an IPv6 link unless the layer
	// below fragments (RFC 8200, section 5), which a tunnel here does not.
	ipv6MinMTU = 1280
	// The largest MSS an ordinary packet of the family carries: the IPv4
	// total length of 65535 counts both headers, the IPv6 payload length
	// only the TCP one. 65535 in IPv6 would mean jumbograms (RFC 2675).
	maxMSSv4 = 65495
	maxMSSv6 = 65515
	// The smallest MSS TCPMSS is documented for, and the smallest a stack has
	// to accept (RFC 9293, section 3.7.1). Below it there is nothing to clamp
	// to: such a tunnel cannot carry a connection at all.
	minMSS = 536
)

// MaxTunnelMTU is the largest MTU an ordinary IP packet allows. The kernel's
// WireGuard interface checks almost nothing - it takes 70000 alike - so the
// configuration has to check it itself; the userspace device refuses it anyway.
const MaxTunnelMTU = 65535

// minimumMTU is the smallest MTU the family requires of a link, zero for
// none. IPv4 has none: the 576 of RFC 1122 is what a path must carry, not a
// floor for an interface, and a smaller tunnel merely works inefficiently.
func (f family) minimumMTU() int {
	if f.protocol == iptables.ProtocolIPv6 {
		return ipv6MinMTU
	}
	return 0
}

// mssFor is the MSS a client may advertise so that its segments fit the
// tunnel: the MTU minus the fixed headers (RFC 6691). A tunnel that cannot
// carry the smallest MSS yields nothing: such an MTU is broken, and clamping
// below 536 is neither documented for TCPMSS nor accepted by any stack. One
// too large for an ordinary packet is capped at what it holds.
func (f family) mssFor(tunnelMTU int) (int, bool) {
	if tunnelMTU <= 0 {
		return 0, false
	}
	ipHeaderLen := ipv4HeaderLen
	if f.protocol == iptables.ProtocolIPv6 {
		ipHeaderLen = ipv6HeaderLen
	}
	mss := tunnelMTU - ipHeaderLen - tcpHeaderLen
	if mss < minMSS {
		return 0, false
	}
	if limit := f.maxMSS(); mss > limit {
		mss = limit
	}
	return mss, true
}

// maxMSS is the largest MSS an ordinary packet of the family carries.
func (f family) maxMSS() int {
	if f.protocol == iptables.ProtocolIPv6 {
		return maxMSSv6
	}
	return maxMSSv4
}

// MTUWarnings says what the tunnel MTU cannot carry, for the families the
// server hands out addresses in only. It is for the operator to read once at
// startup, which is why ConfigureForwarding does not log it: that runs again
// on every rebuild, and the MTU does not change with them.
func (options ForwardingOptions) MTUWarnings() []string {
	if options.MTU <= 0 {
		return nil
	}
	var warnings []string
	for _, f := range options.families() {
		if minimum := f.minimumMTU(); minimum > 0 && options.MTU < minimum {
			warnings = append(warnings, fmt.Sprintf(
				"the tunnel MTU of %d is below the %d an IPv6 link requires unless the layer below fragments and reassembles (RFC 8200, section 5); the MSS clamp helps TCP only - UDP and the other IPv6 protocols keep the MTU they get",
				options.MTU, minimum))
		}
		if _, ok := f.mssFor(options.MTU); !ok {
			warnings = append(warnings, fmt.Sprintf(
				"not clamping the %s MSS: a tunnel MTU of %d cannot carry the %d that is the smallest MSS a stack accepts",
				f.keyword, options.MTU, minMSS))
		}
	}
	return warnings
}

func configureIPTables(options ForwardingOptions) error {
	for _, f := range options.families() {
		if err := configureIPTablesFamily(options, f); err != nil {
			return err
		}
	}
	return nil
}

func configureIPTablesFamily(options ForwardingOptions, f family) error {
	ipt, err := iptables.NewWithProtocol(f.protocol)
	if err != nil {
		return fmt.Errorf("failed to init iptables: %w", err)
	}

	var forward, clients [][]string
	// Answers from a network behind a device to a client that reached into
	// it. Everything else from there is a client's own traffic, below.
	for _, routed := range f.routed {
		forward = append(forward, []string{"-s", routed, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"})
	}
	// Whatever a client sends - from its VPN address or from a network
	// behind its device - goes through the same rules
	for _, source := range f.sources() {
		forward = append(forward, []string{"-s", source, "-j", clientsChain})
	}
	// Accept return traffic when NAT is disabled
	if !f.nat {
		for _, allowedCIDR := range f.allowed {
			for _, client := range f.sources() {
				forward = append(forward, []string{"-s", allowedCIDR, "-d", client, "-j", "ACCEPT"})
			}
		}
	}

	if options.ClientIsolation {
		// Reject inter-device traffic
		clients = append(clients, []string{"-d", f.cidr, "-j", "REJECT"})
	}
	// Accept client traffic for given allowed ips
	for _, destination := range f.destinations() {
		clients = append(clients, []string{"-d", destination, "-j", "ACCEPT"})
	}
	// And reject everything else
	clients = append(clients, []string{"-j", "REJECT"})

	var postrouting [][]string
	if options.GatewayIface != "" && f.nat {
		postrouting = append(postrouting, []string{"-s", f.cidr, "-o", options.GatewayIface, "-j", "MASQUERADE"})
	}

	// The clients' SYNs decide how large the answers come back, so this is
	// the direction that matters. In mangle: a filter rule would only see
	// what its own chain lets through.
	var mss [][]string
	if value, ok := f.mssFor(options.MTU); ok {
		for _, source := range f.sources() {
			mss = append(mss, []string{"-s", source, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", strconv.Itoa(value)})
		}
	}

	// Both chains are replaced in one iptables-restore: each table is
	// swapped at once, and a rebuild that fails leaves the previous rules in
	// place. Flushing the chain and adding the rules one by one left it
	// without its rejects for a moment on every rebuild, and open for good
	// if one of the additions failed.
	chains := []chainRules{
		{"filter", clientsChain, clients},
		{"filter", forwardChain, forward},
		{"nat", postroutingChain, postrouting},
	}
	if err := restoreChains(ipt.Proto(), chains); err != nil {
		return err
	}

	if err := ipt.AppendUnique("filter", "FORWARD", "-j", forwardChain); err != nil {
		return fmt.Errorf("failed to append FORWARD rule to filter chain: %w", err)
	}
	if err := ipt.AppendUnique("nat", "POSTROUTING", "-j", postroutingChain); err != nil {
		return fmt.Errorf("failed to append POSTROUTING rule to nat chain: %w", err)
	}
	if len(mss) == 0 {
		return removeMSSChain(ipt)
	}
	// Apart from the chains above: the clamp only helps clients with a
	// larger MTU, and a kernel without the TCPMSS target must not keep the
	// server from starting.
	if err := setMSSChain(ipt, mss); err != nil {
		clampWarning.Do(func() {
			logrus.WithError(err).Warn("not clamping the MSS: connections of clients with a larger MTU may stall; the iptables backend needs the xt_TCPMSS kernel module")
		})
	}
	return nil
}

// clampWarning says once that the clamp does not work: the rules are rebuilt
// on every change, and the kernel stays the same.
var clampWarning sync.Once

// setMSSChain fills the chain of the clamp and sends the forwarded traffic
// through it.
func setMSSChain(ipt *iptables.IPTables, mss [][]string) error {
	if err := restoreChains(ipt.Proto(), []chainRules{{"mangle", mssChain, mss}}); err != nil {
		return err
	}
	if err := ipt.AppendUnique("mangle", "FORWARD", "-j", mssChain); err != nil {
		return fmt.Errorf("failed to append FORWARD rule to mangle chain: %w", err)
	}
	return nil
}

// chainManager is the part of iptables the clamp is removed with, as an
// interface so that a test can make it fail.
type chainManager interface {
	ChainExists(table, chain string) (bool, error)
	DeleteIfExists(table, chain string, rulespec ...string) error
	ClearAndDeleteChain(table, chain string) error
}

// removeMSSChain takes the clamp away when a rebuild no longer yields a value,
// so that the previous rule does not outlive the configuration that asked.
func removeMSSChain(ipt chainManager) error {
	// A missing chain comes back as (false, nil); anything else is a real
	// failure that must not pass for "nothing to remove".
	exists, err := ipt.ChainExists("mangle", mssChain)
	if err != nil {
		return fmt.Errorf("failed to look for %s: %w", mssChain, err)
	}
	if !exists {
		// No jump either: iptables refuses a rule that names a chain
		// that does not exist, so the jump went with the chain.
		return nil
	}
	if err := ipt.DeleteIfExists("mangle", "FORWARD", "-j", mssChain); err != nil {
		return fmt.Errorf("failed to remove the jump to %s: %w", mssChain, err)
	}
	if err := ipt.ClearAndDeleteChain("mangle", mssChain); err != nil {
		return fmt.Errorf("failed to remove %s: %w", mssChain, err)
	}
	return nil
}

// chainRules is the whole content of one of our chains.
type chainRules struct {
	table, chain string
	rules        [][]string
}

// restoreChains replaces the content of the given chains, creating the ones
// that do not exist yet. With --noflush, iptables-restore leaves everything
// else alone and empties only the chains it declares.
func restoreChains(protocol iptables.Protocol, chains []chainRules) error {
	input, err := restoreInput(chains)
	if err != nil {
		return err
	}

	command := "iptables-restore"
	if protocol == iptables.ProtocolIPv6 {
		command = "ip6tables-restore"
	}
	path, err := exec.LookPath(command)
	if err != nil {
		return fmt.Errorf("failed to find %s: %w", command, err)
	}
	cmd := exec.Command(path, "--noflush", "--wait")
	cmd.Stdin = strings.NewReader(input)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to set the iptables rules with %s: %w: %s", command, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// restoreInput writes the chains in the format of iptables-restore, the
// chains of one table in one commit: a chain and the rules that jump to it
// arrive together. A rule that is already there is left out, as AppendUnique
// did.
func restoreInput(chains []chainRules) (string, error) {
	var tables []string
	byTable := map[string][]chainRules{}
	for _, c := range chains {
		if _, ok := byTable[c.table]; !ok {
			tables = append(tables, c.table)
		}
		byTable[c.table] = append(byTable[c.table], c)
	}

	var b strings.Builder
	for _, table := range tables {
		fmt.Fprintf(&b, "*%s\n", table)
		for _, c := range byTable[table] {
			fmt.Fprintf(&b, ":%s - [0:0]\n", c.chain)
		}
		for _, c := range byTable[table] {
			seen := make(map[string]bool, len(c.rules))
			for _, rule := range c.rules {
				for _, arg := range rule {
					// one line per rule: an argument must not start another one
					if arg == "" || strings.ContainsAny(arg, " \t\r\n\"'") {
						return "", fmt.Errorf("invalid argument %q for an iptables rule", arg)
					}
				}
				line := "-A " + c.chain + " " + strings.Join(rule, " ")
				if seen[line] {
					continue
				}
				seen[line] = true
				b.WriteString(line + "\n")
			}
		}
		b.WriteString("COMMIT\n")
	}
	return b.String(), nil
}

// splitByFamily sorts the allowed and the routed networks into IPv4 and IPv6
// ones.
func splitByFamily(options ForwardingOptions) (ForwardingOptions, error) {
	var err error
	options.allowedIPv4s, options.allowedIPv6s, err = splitNetworks(options.AllowedIPs)
	if err != nil {
		return options, fmt.Errorf("invalid cidr in AllowedIPs: %w", err)
	}
	options.routedIPv4s, options.routedIPv6s, err = splitNetworks(options.Routed)
	if err != nil {
		return options, fmt.Errorf("invalid routed network: %w", err)
	}
	return options, nil
}

// splitNetworks sorts networks into IPv4 and IPv6 ones.
func splitNetworks(networks []string) (ipv4s, ipv6s []string, err error) {
	ipv4s = make([]string, 0, len(networks))
	ipv6s = make([]string, 0, len(networks))
	for _, cidr := range networks {
		parsedAddress, parsedNetwork, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, nil, err
		}
		if as4 := parsedAddress.To4(); as4 != nil {
			// Handle IPv4-mapped IPv6 addresses, if they go into ip6tables they don't get hit
			// and go-iptables can't convert them (whereas commandline iptables can).
			parsedNetwork.IP = as4
			ipv4s = append(ipv4s, parsedNetwork.String())
		} else {
			ipv6s = append(ipv6s, parsedNetwork.String())
		}
	}
	return ipv4s, ipv6s, nil
}

// removeIPTables takes out the chains a start with the iptables backend left
// behind. Best effort: without iptables there is nothing to remove.
func removeIPTables() {
	for _, protocol := range []iptables.Protocol{iptables.ProtocolIPv4, iptables.ProtocolIPv6} {
		ipt, err := iptables.NewWithProtocol(protocol)
		if err != nil {
			continue
		}
		// The forward chain before the clients chain: it holds the jumps to it.
		for _, chain := range []struct{ table, parent, name string }{
			{"filter", "FORWARD", forwardChain},
			{"filter", "", clientsChain},
			{"nat", "POSTROUTING", postroutingChain},
			// The clamp lives in mangle and goes with the rest.
			{"mangle", "FORWARD", mssChain},
		} {
			exists, err := ipt.ChainExists(chain.table, chain.name)
			if err != nil || !exists {
				continue
			}
			if chain.parent != "" {
				if err := ipt.DeleteIfExists(chain.table, chain.parent, "-j", chain.name); err != nil {
					logrus.Warn(fmt.Errorf("failed to remove the jump to %s: %w", chain.name, err))
					continue
				}
			}
			if err := ipt.ClearAndDeleteChain(chain.table, chain.name); err != nil {
				logrus.Warn(fmt.Errorf("failed to remove %s: %w", chain.name, err))
			}
		}
	}
}
