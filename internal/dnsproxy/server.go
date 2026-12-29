package dnsproxy

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

type DNSServerOpts struct {
	Domain     string
	ListenAddr []string
	Upstream   []string
	// CacheSize is how many responses are kept in the cache. Zero or less
	// turns caching off.
	CacheSize int
}

type DNSServer struct {
	servers []*dns.Server
	proxy   *DNSProxy
	auth    *DNSAuth
	// zoneEnabled says whether the names of the devices are served
	zoneEnabled bool
}

// serveDNS hands a query to the zone of the devices or to the proxy.
//
// By the name alone, and not with a ServeMux: that one sends a DS query to
// the handler of the parent zone - right between name servers, but here the
// parent is the proxy, and every DS query for a device's name would tell
// the upstream resolver the names of the devices and their owners. Only the
// DS record of the domain itself is the parent's to answer.
func (d *DNSServer) serveDNS(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) != 1 {
		HandleFailed(w, r)
		return
	}
	question := r.Question[0]
	if d.zoneEnabled && dns.IsSubDomain(d.auth.Domain, question.Name) {
		atDomain := dns.CountLabel(question.Name) == dns.CountLabel(d.auth.Domain)
		if question.Qtype != dns.TypeDS || !atDomain {
			d.auth.ServeDNS(w, r)
			return
		}
	}
	d.proxy.ServeDNS(w, r)
}

// New returns a pointer to a DNSServer configured using opts DNSServerOpts.
// The returned server needs to be started using DNSServer.ListenAndServe()
func New(opts DNSServerOpts) (*DNSServer, error) {
	if len(opts.Upstream) == 0 {
		return nil, errors.New("at least 1 upstream dns server is required for the dns proxy server to function")
	}

	var cache *responseCache
	if opts.CacheSize > 0 {
		var err error
		cache, err = newResponseCache(opts.CacheSize)
		if err != nil {
			return nil, fmt.Errorf("failed to create the dns response cache: %w", err)
		}
	} else {
		logrus.Info("DNS response caching is disabled")
	}

	dnsServer := &DNSServer{
		servers: []*dns.Server{},
		proxy: &DNSProxy{
			// SingleInflight is intentionally unset
			udpClient: &dns.Client{
				Timeout: 5 * time.Second,
			},
			tcpClient: &dns.Client{
				Net:     "tcp",
				Timeout: 5 * time.Second,
			},
			cache:      cache,
			upstream:   opts.Upstream,
			limiter:    newQueryLimiter(maxQueriesInFlight, maxQueriesInFlightPerSource),
			tcpRetries: make(chan struct{}, maxTCPRetriesInFlight),
		},
		auth: &DNSAuth{
			Domain:   dns.Fqdn(opts.Domain),
			zoneLock: new(sync.RWMutex),
		},
	}

	// Send queries for VPN search domain to the authoritative server and everything else to the proxy
	dnsServer.zoneEnabled = opts.Domain != ""
	serveMux := dns.HandlerFunc(dnsServer.serveDNS)

	// Create one UDP and one TCP server per listen address
	for _, addr := range opts.ListenAddr {
		udpServer := &dns.Server{
			Addr: addr,
			Net:  "udp",
			// https://dnsflagday.net/2020/
			UDPSize: 1232,
			Handler: serveMux,
		}
		tcpServer := &dns.Server{
			Addr:    addr,
			Net:     "tcp",
			Handler: serveMux,
		}
		dnsServer.servers = append(dnsServer.servers, udpServer)
		dnsServer.servers = append(dnsServer.servers, tcpServer)
	}

	return dnsServer, nil
}

// ListenAndServe starts the DNSServer and waits until all listeners are up.
func (d *DNSServer) ListenAndServe() {
	var sb strings.Builder
	for i, s := range d.servers {
		sb.WriteString(s.Addr)
		sb.WriteString("/")
		sb.WriteString(s.Net)
		if i < len(d.servers)-1 {
			sb.WriteString(", ")
		}
	}

	logrus.Infof("Starting DNS server on %s with upstreams: %s", sb.String(), strings.Join(d.proxy.upstream, ", "))

	var wg sync.WaitGroup

	for _, server := range d.servers {
		wg.Add(1)
		server.NotifyStartedFunc = func() {
			wg.Done()
		}
		go func(server *dns.Server) {
			if err := server.ListenAndServe(); err != nil {
				logrus.Error(fmt.Errorf("failed to start DNS server on %s/%s: %w", server.Addr, server.Net, err))
				wg.Done()
			}
		}(server)
	}

	wg.Wait()
}

func (d *DNSServer) Close() error {
	var firstErr error
	for _, server := range d.servers {
		err := server.Shutdown()
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return fmt.Errorf("DNS server shutdown failed: %w", firstErr)
	}
	return nil
}

func (d *DNSServer) PushAuthZone(zone Zone) {
	d.auth.PushZone(zone)
}

// HandleFailed is a HandlerFunc that returns SERVFAIL for every request it gets.
func HandleFailed(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeServerFailure)
	// does not matter if this write fails
	_ = w.WriteMsg(m)
}

func makekey(m *dns.Msg) string {
	q := m.Question[0]
	// Definitely not standard compliant, but better than nothing
	// A proper security-aware caching stub resolver always sets the DO bit to upstream
	// and customizes the client response based on the query, leaving out DNSSEC RRs if DO wasn't set
	var flags uint8
	if m.AuthenticatedData {
		flags |= 1 << 0
	}
	if m.CheckingDisabled {
		flags |= 1 << 1
	}
	if opt := m.IsEdns0(); opt != nil && opt.Do() {
		flags |= 1 << 2
	}
	return fmt.Sprintf("%s:%d:%d:%d", q.Name, q.Qtype, q.Qclass, flags)
}

func prettyPrintMsg(m *dns.Msg) string {
	if len(m.Question) > 0 {
		return fmt.Sprintf("DNS query for: %s", makekey(m))
	}
	return m.String()
}
