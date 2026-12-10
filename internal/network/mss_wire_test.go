//go:build linux

package network

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The other tests read the rules back as text. This one sends a SYN through
// them and reads the MSS option out of the packet that arrives on the far
// side, which is the only direct way to see what the kernel did with it: the
// failure the clamp exists for leaves no trace in any rule list, and no socket
// option tells either - TCP_MAXSEG reports a socket's own setting, not what
// the peer's SYN carried.
//
// Three namespaces, as in production: the client, this one - the VPN server,
// which forwards - and a peer standing for the internet. The SYN crosses the
// server's FORWARD chain, where the clamp sits. The test binary plays every
// part itself, started again inside the other namespaces as netnsTest does,
// so nothing beyond the standard library and iproute2 is needed.

// The roles the test binary is started again for.
const (
	mssClientEnv = "WG_TEST_MSS_CLIENT"
	mssPeerEnv   = "WG_TEST_MSS_PEER"
)

// tcpFlagSyn is the SYN bit of a TCP header's flags byte.
const tcpFlagSyn = 0x02

// synMSS is the MSS option of a TCP SYN, and whether the option was there.
func synMSS(ipPacket []byte) (mss int, present bool, err error) {
	if len(ipPacket) < 20 || ipPacket[0]>>4 != 4 {
		return 0, false, errors.New("not an IPv4 packet")
	}
	headerLen := int(ipPacket[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(ipPacket[2:4]))
	if len(ipPacket) < total || total-headerLen < 20 {
		return 0, false, errors.New("truncated packet")
	}
	tcp := ipPacket[headerLen:total]
	if tcp[13]&tcpFlagSyn == 0 {
		return 0, false, errors.New("not a SYN")
	}
	optionsEnd := int(tcp[12]>>4) * 4
	for option := 20; option+1 < optionsEnd; {
		kind, length := tcp[option], int(tcp[option+1])
		switch kind {
		case 0: // end of option list
			return 0, false, nil
		case 1: // no operation, one byte
			option++
		case 2: // maximum segment size
			if length != 4 || option+4 > optionsEnd {
				return 0, false, errors.New("malformed MSS option")
			}
			return int(binary.BigEndian.Uint16(tcp[option+2 : option+4])), true, nil
		default:
			if length < 2 {
				return 0, false, errors.New("malformed TCP option")
			}
			option += length
		}
	}
	return 0, false, nil
}

// captureSYN receives the first TCP SYN to arrive on device for port and reads
// its MSS. Called in the peer namespace, it sees the SYN after the server's
// FORWARD chain: what the option says there is what the clamp left.
func captureSYN(device string, port int) (int, bool, error) {
	// A raw socket only listens here: it receives, and never sends.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, false, err
	}
	defer syscall.Close(fd)
	if err := syscall.BindToDevice(fd, device); err != nil {
		return 0, false, err
	}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 20})
	buffer := make([]byte, 1500)
	for {
		n, err := syscall.Read(fd, buffer)
		if err != nil {
			return 0, false, err
		}
		packet := buffer[:n]
		// After the IPv4 header: the TCP source and destination ports.
		if len(packet) < 40 || binary.BigEndian.Uint16(packet[22:24]) != uint16(port) {
			continue
		}
		return synMSS(packet)
	}
}

// mssTopology builds the three namespaces and their links, the client's with
// the given MTU.
func mssTopology(t *testing.T, clientMTU int) {
	t.Helper()
	sh(t, `
		for dev in m0 p0; do ip link del $dev 2>/dev/null; done
		for ns in mss-client mss-peer; do ip netns del $ns 2>/dev/null; done
		iptables -t mangle -F FORWARD 2>/dev/null
		iptables -t mangle -F WG_ACCESS_SERVER_MSS 2>/dev/null
		iptables -F FORWARD 2>/dev/null
		iptables -F WG_ACCESS_SERVER_FORWARD 2>/dev/null
		iptables -F WG_ACCESS_SERVER_CLIENTS 2>/dev/null
		nft delete table inet wg_access_server 2>/dev/null
		true
	`)
	sh(t, fmt.Sprintf(`
		set -e
		[ -e /run/wg-access-server-test ] || { mount -t tmpfs none /run && mkdir /run/netns && touch /run/wg-access-server-test; }
		ip link set lo up
		sysctl -qw net.ipv4.ip_forward=1
		ip netns add mss-client
		ip link add m0 type veth peer name m1 netns mss-client
		ip link set m0 mtu 1500 up
		ip addr add 10.44.0.1/24 dev m0
		ip -n mss-client link set lo up
		ip -n mss-client link set m1 mtu %d up
		ip -n mss-client addr add 10.44.0.2/24 dev m1
		ip -n mss-client route add default via 10.44.0.1
		ip netns add mss-peer
		ip link add p0 type veth peer name p1 netns mss-peer
		ip link set p0 mtu 1500 up
		ip addr add 10.99.0.1/24 dev p0
		ip -n mss-peer link set lo up
		ip -n mss-peer link set p1 mtu 1500 up
		ip -n mss-peer addr add 10.99.0.2/24 dev p1
		ip -n mss-peer route add default via 10.99.0.1
	`, clientMTU))
}

// runInNamespace starts the test binary again in a namespace, in one of the
// roles, and returns its stdout once it exits. It goes through "sh -c":
// "ip netns exec" takes the first word after the namespace as the program and
// would read the binary's -test flags as its own.
func runInNamespace(namespace, role string, env map[string]string) *exec.Cmd {
	cmd := exec.Command("ip", "netns", "exec", namespace, "sh", "-c", `exec "$WG_TEST_MSS_BINARY" -test.run '^TestMSSClampOnTheWire$'`)
	cmd.Env = append(os.Environ(), role, "WG_TEST_MSS_BINARY="+os.Args[0])
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	return cmd
}

// peerRole is the peer's part, run in the peer namespace: wait for the SYN on
// its side of the link, read the MSS out of it, and say what it was. The
// connection itself is left unanswered - the SYN is all the test needs.
func peerRole() {
	port, _ := strconv.Atoi(os.Getenv("WG_TEST_MSS_PORT"))
	mss, present, err := captureSYN("p1", port)
	switch {
	case err != nil:
		fmt.Printf("error %v\n", err)
	case present:
		fmt.Printf("mss %d\n", mss)
	default:
		fmt.Println("nomss")
	}
	os.Exit(0)
}

// clientRole is the client's part, run in the client namespace: one SYN. The
// connection is never answered, so the dial fails - that is expected.
func clientRole() {
	conn, err := net.DialTimeout("tcp4", os.Getenv("WG_TEST_MSS_SERVER"), 5*time.Second)
	if err == nil {
		_ = conn.Close()
	}
	os.Exit(0)
}

// TestMSSClampOnTheWire sends real SYNs through the installed rules and reads
// the MSS that arrives: one from a client advertising more than the clamp,
// which must be lowered, and one from a client advertising less, which must
// arrive exactly as it was sent.
func TestMSSClampOnTheWire(t *testing.T) {
	switch {
	case os.Getenv(mssPeerEnv) != "":
		peerRole()
	case os.Getenv(mssClientEnv) != "":
		clientRole()
	}
	if !netnsTest(t, "iptables", "ip", "unshare") {
		return
	}

	// A Linux client advertises its link MTU minus the IPv4 and TCP headers
	// in the SYN option - 1460 on a 1500 link, 1280 on a 1320 one. The
	// timestamps it also sends are paid for out of the payload later, not
	// out of the option.
	for _, tc := range []struct {
		name      string
		clientMTU int
		tunnelMTU int
		want      int
	}{
		{"above the clamp is lowered", 1500, 1250, 1210},
		// A client on a smaller link than the tunnel advertises less than the
		// clamp: that must arrive untouched, not be raised to the clamp.
		{"below the clamp is left alone", 1320, 1420, 1280},
	} {
		for _, backend := range []string{FirewallIPTables, FirewallNftables} {
			t.Run(tc.name+"/"+backend, func(t *testing.T) {
				mssTopology(t, tc.clientMTU)
				require.NoError(t, ConfigureForwarding(ForwardingOptions{
					Firewall: backend, CIDR: "10.44.0.0/24", AllowedIPs: []string{"0.0.0.0/0"}, MTU: tc.tunnelMTU,
				}))

				// The peer listens on a port it picks itself; a free one
				// here is free there too, the namespaces have separate stacks.
				probe, err := net.Listen("tcp4", "127.0.0.1:0")
				require.NoError(t, err)
				_, port, err := net.SplitHostPort(probe.Addr().String())
				require.NoError(t, err)
				require.NoError(t, probe.Close())

				// The peer's raw socket has to be open before the SYN crosses
				// the link: a raw socket sees only what arrives after it.
				peer := runInNamespace("mss-peer", mssPeerEnv+"=1", map[string]string{"WG_TEST_MSS_PORT": port})
				peerOut, err := peer.StdoutPipe()
				require.NoError(t, err)
				require.NoError(t, peer.Start())
				t.Cleanup(func() { _ = peer.Process.Kill() })
				time.Sleep(500 * time.Millisecond)

				client := runInNamespace("mss-client", mssClientEnv+"=1", map[string]string{"WG_TEST_MSS_SERVER": "10.99.0.2:" + port})
				go func() { _ = client.Run() }()

				// The peer prints one verdict line and exits.
				scanner := bufio.NewReader(peerOut)
				var verdict string
				for {
					line, err := scanner.ReadString('\n')
					if err != nil {
						break
					}
					if strings.HasPrefix(line, "mss ") || strings.HasPrefix(line, "error ") || line == "nomss\n" {
						verdict = line
					}
				}
				_ = peer.Wait()
				require.NotEmpty(t, verdict, "the peer said nothing: the SYN never reached it")
				mss, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSuffix(verdict, "\n"), "mss "))
				require.NoError(t, err, "the peer's verdict is %q", verdict)
				assert.Equal(t, tc.want, mss, "the MSS in the SYN that arrived at the peer")
			})
		}
	}
}
