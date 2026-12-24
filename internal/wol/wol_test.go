package wol

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMAC(t *testing.T) {
	for _, s := range []string{"aa:bb:cc:dd:ee:f0", "AA-BB-CC-DD-EE-F0", " aa:bb:cc:dd:ee:f0 "} {
		mac, err := ParseMAC(s)
		if err != nil || mac.String() != "aa:bb:cc:dd:ee:f0" {
			t.Errorf("ParseMAC(%q) = %v, %v", s, mac, err)
		}
	}
	for _, s := range []string{"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "aa:bb:cc", "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01"} {
		if _, err := ParseMAC(s); err == nil {
			t.Errorf("ParseMAC(%q) accepted", s)
		}
	}
}

func TestMagicPacket(t *testing.T) {
	mac, _ := ParseMAC("aa:bb:cc:dd:ee:f0")
	p := MagicPacket(mac)
	if len(p) != 102 || !bytes.Equal(p[:6], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}) {
		t.Fatalf("header: % x", p[:6])
	}
	for i := 0; i < 16; i++ {
		if !bytes.Equal(p[6+6*i:12+6*i], mac) {
			t.Fatalf("copy %d: % x", i, p[6+6*i:12+6*i])
		}
	}
}

func TestNetworksAndBroadcast(t *testing.T) {
	ns, err := ParseNetworks("192.168.3.0/24, 10.0.0.0/8\n172.16.5.9")
	if err != nil || len(ns) != 3 {
		t.Fatalf("ParseNetworks: %v %v", ns, err)
	}
	cases := []struct{ ip, bcast string }{
		{"192.168.3.42", "192.168.3.255"},
		{"10.20.30.40", "10.255.255.255"},
		{"172.16.5.9", "255.255.255.255"},
	}
	for _, c := range cases {
		n := ns.Find(net.ParseIP(c.ip))
		if n == nil {
			t.Fatalf("%s not found", c.ip)
		}
		if got := Broadcast(n).String(); got != c.bcast {
			t.Errorf("Broadcast for %s = %s, want %s", c.ip, got, c.bcast)
		}
	}
	if ns.Find(net.ParseIP("192.168.4.1")) != nil || ns.Find(net.ParseIP("::1")) != nil {
		t.Error("found an address outside the networks")
	}
	if _, err := ParseNetworks("fd00::/8"); err == nil {
		t.Error("IPv6 accepted")
	}
	if _, err := ParseNetworks("192.168.3.0/33"); err == nil {
		t.Error("bad prefix accepted")
	}
	if ns, err := ParseNetworks("  "); err != nil || len(ns) != 0 {
		t.Errorf("empty: %v %v", ns, err)
	}
}

const arpTable = `IP address       HW type     Flags       HW address            Mask     Device
192.168.3.42     0x1         0x2         aa:bb:cc:dd:ee:f0     *        eth0
192.168.3.43     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.3.44     0x1         0x6         AA:BB:CC:DD:EE:F1     *        eth0
192.168.3.45     0x1         0x2         00:00:00:00:00:00     *        eth0
`

func TestParseARPAndLookup(t *testing.T) {
	m := ParseARP(strings.NewReader(arpTable))
	if len(m) != 2 || m["192.168.3.42"].String() != "aa:bb:cc:dd:ee:f0" || m["192.168.3.44"].String() != "aa:bb:cc:dd:ee:f1" {
		t.Fatalf("ParseARP = %v", m)
	}
	path := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(path, []byte(arpTable), 0o600); err != nil {
		t.Fatal(err)
	}
	old := ARPPath
	ARPPath = path
	defer func() { ARPPath = old }()
	if mac, err := LookupMAC("192.168.3.42"); err != nil || mac.String() != "aa:bb:cc:dd:ee:f0" {
		t.Errorf("LookupMAC = %v, %v", mac, err)
	}
	if _, err := LookupMAC("192.168.3.43"); err != ErrNotFound {
		t.Errorf("incomplete entry: %v", err)
	}
}

// 192.168.3.0/24 on eth0 with the default route via 192.168.3.1, plus a
// default route that is down (flags 0x0002) via 192.168.3.254.
const routeTable = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
	"eth0\t00000000\t0103A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
	"eth0\t0003A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
	"eth1\t00000000\tFE03A8C0\t0002\t0\t0\t0\t00000000\t0\t0\t0\n"

func TestParseRoutesAndIsGateway(t *testing.T) {
	gws := ParseRoutes(strings.NewReader(routeTable))
	if len(gws) != 1 || gws[0].String() != "192.168.3.1" {
		t.Fatalf("ParseRoutes = %v", gws)
	}
	path := filepath.Join(t.TempDir(), "route")
	if err := os.WriteFile(path, []byte(routeTable), 0o600); err != nil {
		t.Fatal(err)
	}
	old := RoutePath
	RoutePath = path
	defer func() { RoutePath = old }()
	if !IsGateway(net.ParseIP("192.168.3.1")) {
		t.Error("192.168.3.1 is the gateway")
	}
	for _, ip := range []string{"192.168.3.42", "192.168.3.254"} {
		if IsGateway(net.ParseIP(ip)) {
			t.Errorf("%s is not a gateway", ip)
		}
	}
	RoutePath = filepath.Join(t.TempDir(), "missing")
	if IsGateway(net.ParseIP("192.168.3.1")) {
		t.Error("unreadable table must not match")
	}
}

func TestValidTarget(t *testing.T) {
	for _, s := range []string{"192.0.2.10", "203.0.113.5", "home.example.com", "wol-gw.sub.example.org"} {
		if !ValidTarget(s) {
			t.Errorf("ValidTarget(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "https://example.com", "home.example.com:9", "fd00::1", "-bad.example.com", "bad host", "a..b"} {
		if ValidTarget(s) {
			t.Errorf("ValidTarget(%q) = true, want false", s)
		}
	}
}
