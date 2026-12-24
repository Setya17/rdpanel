package clientapi

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bropines/rdpanel/internal/runtimecfg"
	"github.com/bropines/rdpanel/internal/wol"
)

func TestHeartbeatLearnsWOL(t *testing.T) {
	arp := filepath.Join(t.TempDir(), "arp")
	table := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.0.2.10       0x1         0x2         aa:bb:cc:dd:ee:f0     *        eth0\n"
	if err := os.WriteFile(arp, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	route := filepath.Join(t.TempDir(), "route")
	if err := os.WriteFile(route, []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldARP, oldRoute := wol.ARPPath, wol.RoutePath
	wol.ARPPath, wol.RoutePath = arp, route
	t.Cleanup(func() { wol.ARPPath, wol.RoutePath = oldARP, oldRoute })

	e := newEnv(t)
	ctx := context.Background()
	d := e.device("123456789", "dXVpZA==")
	beat := func() {
		e.clk.advance(time.Minute) // past the heartbeat write throttle
		e.mustDo("POST", "/api/heartbeat", `{"id":"123456789","uuid":"dXVpZA==","modified_at":1700000000}`, "", 200)
	}
	mac := func() string {
		got, err := e.st.Devices.Get(ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.WOLMAC
	}

	// Off: nothing learned.
	beat()
	if m := mac(); m != "" {
		t.Fatalf("learned while off: %q", m)
	}
	// On, but the client address is outside the LAN networks.
	_ = e.st.Settings.Set(ctx, runtimecfg.KeyWOLEnabled, true, nil)
	_ = e.st.Settings.Set(ctx, runtimecfg.KeyWOLNetworks, "10.0.0.0/8", nil)
	beat()
	if m := mac(); m != "" {
		t.Fatalf("learned outside the LAN: %q", m)
	}
	// On and inside the LAN, but the address is the default gateway
	// (hairpin NAT): the ARP entry would be the router's.
	_ = e.st.Settings.Set(ctx, runtimecfg.KeyWOLNetworks, "192.0.2.0/24", nil)
	gw := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0A0200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" // 192.0.2.10
	if err := os.WriteFile(route, []byte(gw), 0o600); err != nil {
		t.Fatal(err)
	}
	beat()
	if m := mac(); m != "" {
		t.Fatalf("learned from the gateway: %q", m)
	}
	// On and inside the LAN.
	if err := os.WriteFile(route, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	beat()
	got, _ := e.st.Devices.Get(ctx, d.ID)
	if got.WOLMAC != "aa:bb:cc:dd:ee:f0" || got.WOLIP != "192.0.2.10" || got.WOLSeenAt == nil {
		t.Fatalf("wol: %+v", got)
	}
}
