// Package wol wakes devices with Wake-on-LAN magic packets and learns their
// MAC addresses from the host's ARP table.
//
// The panel runs in the host network namespace next to hbbs, so the kernel's
// neighbour table holds the MAC address of every LAN client that just sent it
// a request (a heartbeat): replying needed that address. Only IPv4 networks
// are supported; Wake-on-LAN is a layer 2 broadcast.
package wol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Port is the UDP port magic packets are sent to (discard; port 7 is the
// other common choice and is not needed by current NICs).
const Port = 9

// ARPPath is the Linux neighbour table read by LookupMAC.
var ARPPath = "/proc/net/arp"

// RoutePath is the Linux IPv4 routing table read by IsGateway.
var RoutePath = "/proc/net/route"

// ErrNotFound is returned by LookupMAC when the table has no complete entry.
var ErrNotFound = errors.New("wol: no ARP entry")

// ParseMAC parses a 6-byte MAC address in any form net.ParseMAC accepts and
// rejects the all-zero and broadcast/multicast addresses.
func ParseMAC(s string) (net.HardwareAddr, error) {
	mac, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(mac) != 6 {
		return nil, fmt.Errorf("wol: %q is not a 6-byte MAC address", s)
	}
	if bytes.Equal(mac, make(net.HardwareAddr, 6)) || mac[0]&1 == 1 {
		return nil, fmt.Errorf("wol: %q is not a unicast MAC address", s)
	}
	return mac, nil
}

// MagicPacket returns the 102-byte payload: six 0xFF bytes and sixteen copies
// of mac.
func MagicPacket(mac net.HardwareAddr) []byte {
	p := make([]byte, 0, 6+16*len(mac))
	p = append(p, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)
	for i := 0; i < 16; i++ {
		p = append(p, mac...)
	}
	return p
}

// Networks is the list of IPv4 networks treated as the LAN.
type Networks []*net.IPNet

// ParseNetworks parses CIDRs separated by commas, spaces or newlines. A bare
// address counts as a /32. IPv6 networks are rejected.
func ParseNetworks(s string) (Networks, error) {
	var out Networks
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';' }) {
		if !strings.Contains(f, "/") {
			f += "/32"
		}
		_, n, err := net.ParseCIDR(f)
		if err != nil {
			return nil, fmt.Errorf("wol: %q: %w", f, err)
		}
		if n.IP.To4() == nil {
			return nil, fmt.Errorf("wol: %q is not an IPv4 network", f)
		}
		n.IP = n.IP.To4()
		out = append(out, n)
	}
	return out, nil
}

// Find returns the first network that contains ip, or nil.
func (ns Networks) Find(ip net.IP) *net.IPNet {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil
	}
	for _, n := range ns {
		if n.Contains(ip4) {
			return n
		}
	}
	return nil
}

// Broadcast returns the directed broadcast address of n (192.168.3.255 for
// 192.168.3.0/24). For /31 and /32 it returns the limited broadcast
// 255.255.255.255.
func Broadcast(n *net.IPNet) net.IP {
	ones, bits := n.Mask.Size()
	if bits != 32 || ones >= 31 {
		return net.IPv4bcast.To4()
	}
	ip := n.IP.To4()
	out := make(net.IP, 4)
	for i := range out {
		out[i] = ip[i] | ^n.Mask[i]
	}
	return out
}

// ParseARP reads a /proc/net/arp table and returns the complete entries
// (flag ATF_COM set, MAC not all-zero) keyed by IPv4 address.
func ParseARP(r io.Reader) map[string]net.HardwareAddr {
	out := map[string]net.HardwareAddr{}
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		// IP address, HW type, Flags, HW address, Mask, Device
		if len(f) < 4 {
			continue
		}
		var flags int
		if _, err := fmt.Sscanf(f[2], "0x%x", &flags); err != nil || flags&0x2 == 0 {
			continue
		}
		mac, err := ParseMAC(f[3])
		if err != nil {
			continue
		}
		out[f[0]] = mac
	}
	return out
}

// LookupMAC returns the MAC address the host's ARP table holds for ip.
func LookupMAC(ip string) (net.HardwareAddr, error) {
	f, err := os.Open(ARPPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if mac, ok := ParseARP(f)[ip]; ok {
		return mac, nil
	}
	return nil, ErrNotFound
}

// ParseRoutes reads a /proc/net/route table and returns the gateways of its
// default routes (destination and mask 0.0.0.0, flags RTF_UP|RTF_GATEWAY).
func ParseRoutes(r io.Reader) []net.IP {
	var out []net.IP
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		// Iface, Destination, Gateway, Flags, RefCnt, Use, Metric, Mask, ...
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 16)
		if err != nil || flags&0x3 != 0x3 {
			continue
		}
		if gw := parseRouteAddr(f[2]); gw != nil {
			out = append(out, gw)
		}
	}
	return out
}

// parseRouteAddr decodes an address of /proc/net/route: the kernel prints the
// network-order bytes as one hex number in host byte order.
func parseRouteAddr(s string) net.IP {
	if len(s) != 8 {
		return nil
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return nil
	}
	ip := make(net.IP, 4)
	binary.NativeEndian.PutUint32(ip, uint32(v))
	return ip
}

// IsGateway reports whether ip is the gateway of one of the host's default
// routes. A request from that address was forwarded by the router itself
// (hairpin NAT), so the ARP entry for it is the router's, not the client's.
// It returns false when the routing table cannot be read.
func IsGateway(ip net.IP) bool {
	f, err := os.Open(RoutePath)
	if err != nil {
		return false
	}
	defer f.Close()
	for _, gw := range ParseRoutes(f) {
		if gw.Equal(ip) {
			return true
		}
	}
	return false
}

// ValidTarget reports whether s is a valid IPv4 address or DNS hostname for
// directed/WAN Wake-on-LAN (no scheme, port, path or whitespace).
func ValidTarget(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 253 {
		return false
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.To4() != nil
	}
	if strings.Contains(s, ":") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// Send sends one magic packet for mac to the broadcast address bcast on Port.
// Go sets SO_BROADCAST on UDP sockets, so a directed broadcast works without
// extra socket options.
func Send(ctx context.Context, mac net.HardwareAddr, bcast net.IP) error {
	return SendTo(ctx, mac, bcast.String(), Port)
}

// SendTo sends one magic packet for mac to host (an IPv4 address or DNS
// hostname) on UDP port (Port when <= 0).
func SendTo(ctx context.Context, mac net.HardwareAddr, host string, port int) error {
	if port <= 0 {
		port = Port
	}
	ip := net.ParseIP(host)
	if ip != nil {
		ip = ip.To4()
		if ip == nil {
			return fmt.Errorf("wol: %q is not an IPv4 address", host)
		}
	} else {
		resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupIP(resolveCtx, "ip4", host)
		if err != nil {
			return fmt.Errorf("wol: resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return fmt.Errorf("wol: %q has no IPv4 address", host)
		}
		ip = ips[0].To4()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(MagicPacket(mac))
	return err
}
