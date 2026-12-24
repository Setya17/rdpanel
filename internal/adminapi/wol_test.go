package adminapi

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/bropines/rdpanel/internal/store"
)

type sentPacket struct {
	mac, bcast string
	port       int
}

// fakeWake replaces the magic packet sender for the test.
func fakeWake(t *testing.T) func() []sentPacket {
	t.Helper()
	var (
		mu   sync.Mutex
		sent []sentPacket
	)
	old := sendMagicPacket
	sendMagicPacket = func(_ context.Context, mac net.HardwareAddr, host string, port int) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, sentPacket{mac.String(), host, port})
		return nil
	}
	t.Cleanup(func() { sendMagicPacket = old })
	return func() []sentPacket {
		mu.Lock()
		defer mu.Unlock()
		return append([]sentPacket(nil), sent...)
	}
}

func TestWakeDevice(t *testing.T) {
	sent := fakeWake(t)
	e := newREnv(t, false)
	bobC, bob := e.login("bob", store.RoleUser)
	now := e.clk.now()
	lan := func(d *store.Device, mac, ip string) *store.Device {
		if err := e.st.Devices.SetWOL(context.Background(), d.ID, mac, ip, time.Minute); err != nil {
			t.Fatal(err)
		}
		return d
	}
	off := lan(e.device("101", func(d *store.Device) { d.OwnerUserID = &bob.ID }), "aa:bb:cc:dd:ee:f0", "192.168.3.42")
	on := lan(e.device("102", func(d *store.Device) { d.LastHeartbeatAt = &now }), "aa:bb:cc:dd:ee:f1", "192.168.3.43")
	noMAC := e.device("103", nil)
	remote := lan(e.device("104", nil), "aa:bb:cc:dd:ee:f2", "10.0.0.5")
	wake := func(c *client, d *store.Device) (int, string) {
		code, m, _ := c.do("POST", fmt.Sprintf("/devices/%d/wake", d.ID), nil)
		return code, errCode(m)
	}
	reason := func(d *store.Device) (bool, string) {
		_, m, _ := e.admin.do("GET", fmt.Sprintf("/devices/%d", d.ID), nil)
		w, _ := m["wol"].(map[string]any)
		r, _ := w["reason"].(string)
		return w["wakeable"] == true, r
	}

	// Off by default.
	if code, ec := wake(e.admin, off); code != 409 || ec != "wol_disabled" {
		t.Fatalf("disabled: %d %s", code, ec)
	}
	if code, m, _ := bobC.do("POST", "/devices/wake", map[string]any{"device_ids": []int64{off.ID}}); code != 409 || errCode(m) != "wol_disabled" {
		t.Fatalf("bulk disabled: %d %v", code, m)
	}
	if _, m, _ := bobC.do("GET", "/auth/me", nil); m["wol_enabled"] != false {
		t.Fatalf("me wol_enabled off: %v", m["wol_enabled"])
	}
	if ok, r := reason(off); ok || r != "disabled" {
		t.Fatalf("disabled detail: %v %s", ok, r)
	}
	if code, m, _ := e.admin.do("PATCH", "/settings", map[string]any{"wol": map[string]any{"networks": "192.168.3.0/33"}}); code != 400 {
		t.Fatalf("bad networks: %d %v", code, m)
	}
	if code, m, _ := e.admin.do("PATCH", "/settings", map[string]any{"wol": map[string]any{"enabled": true, "networks": "192.168.3.0/24"}}); code != 200 {
		t.Fatalf("enable: %d %v", code, m)
	}
	if _, m, _ := e.admin.do("GET", "/settings", nil); m["wol"].(map[string]any)["networks"] != "192.168.3.0/24" {
		t.Fatalf("settings: %v", m["wol"])
	}
	if _, m, _ := bobC.do("GET", "/auth/me", nil); m["wol_enabled"] != true {
		t.Fatalf("me wol_enabled on: %v", m["wol_enabled"])
	}

	// Reasons.
	for _, c := range []struct {
		d    *store.Device
		want string
	}{{on, "online"}, {noMAC, "no_mac"}, {remote, "not_lan"}} {
		if ok, r := reason(c.d); ok || r != c.want {
			t.Errorf("%s detail: %v %s", c.d.RustdeskID, ok, r)
		}
		if code, ec := wake(e.admin, c.d); code != 409 || ec != "wol_"+c.want {
			t.Errorf("%s wake: %d %s", c.d.RustdeskID, code, ec)
		}
	}
	if len(sent()) != 0 {
		t.Fatalf("sent while refusing: %v", sent())
	}

	// Admin and owner wake; another user's device is not found.
	if ok, r := reason(off); !ok || r != "" {
		t.Fatalf("wakeable detail: %v %s", ok, r)
	}
	if code, ec := wake(e.admin, off); code != 202 {
		t.Fatalf("admin wake: %d %s", code, ec)
	}
	if code, ec := wake(bobC, off); code != 202 {
		t.Fatalf("owner wake: %d %s", code, ec)
	}
	if code, _ := wake(bobC, remote); code != 404 {
		t.Fatalf("other device: %d", code)
	}
	want := sentPacket{"aa:bb:cc:dd:ee:f0", "192.168.3.255", 9}
	if got := sent(); len(got) != 2 || got[0] != want || got[1] != want {
		t.Fatalf("sent: %v", got)
	}
	if e.auditCount("device.wake") != 2 {
		t.Fatalf("audit device.wake: %d", e.auditCount("device.wake"))
	}

	// Bulk: users wake their own devices (others are not found), unwakeable
	// devices are skipped; the bulk endpoint no longer knows "wake".
	ids := []int64{off.ID, on.ID, noMAC.ID, remote.ID}
	if code, m, _ := e.admin.do("POST", "/devices/bulk", map[string]any{"action": "wake", "device_ids": ids}); code != 400 {
		t.Fatalf("bulk action wake: %d %v", code, m)
	}
	if code, m, _ := e.admin.do("POST", "/devices/wake", map[string]any{"device_ids": []int64{}}); code != 400 {
		t.Fatalf("empty wake: %d %v", code, m)
	}
	code, m, _ := bobC.do("POST", "/devices/wake", map[string]any{"device_ids": ids})
	if code != 200 || num(m["affected"]) != 1 || num(m["skipped"]) != 0 {
		t.Fatalf("user bulk: %d %v", code, m)
	}
	if errs, _ := m["errors"].([]any); len(errs) != 3 || errs[0].(map[string]any)["code"] != "not_found" {
		t.Fatalf("user bulk errors: %v", m["errors"])
	}
	code, m, _ = e.admin.do("POST", "/devices/wake", map[string]any{"device_ids": ids})
	if code != 200 || num(m["affected"]) != 1 || num(m["skipped"]) != 3 {
		t.Fatalf("admin bulk: %d %v", code, m)
	}
	if got := sent(); len(got) != 4 || got[2] != want || got[3] != want {
		t.Fatalf("bulk sent: %v", got)
	}
	if e.auditCount("device.bulk_wake") != 2 {
		t.Fatalf("audit device.bulk_wake: %d", e.auditCount("device.bulk_wake"))
	}

	// Manual Wake-on-WAN override (non-LAN device with manual MAC, target host & port).
	if code, m, _ := e.admin.do("PATCH", fmt.Sprintf("/devices/%d", remote.ID), map[string]any{"wol_mac": "bad-mac"}); code != 400 {
		t.Fatalf("bad mac: %d %v", code, m)
	}
	if code, m, _ := e.admin.do("PATCH", fmt.Sprintf("/devices/%d", remote.ID), map[string]any{"wol_target": "https://example.com"}); code != 400 {
		t.Fatalf("bad target: %d %v", code, m)
	}
	if code, m, _ := e.admin.do("PATCH", fmt.Sprintf("/devices/%d", remote.ID), map[string]any{"wol_port": 70000}); code != 400 {
		t.Fatalf("bad port: %d %v", code, m)
	}
	if code, m, _ := e.admin.do("PATCH", fmt.Sprintf("/devices/%d", remote.ID), map[string]any{
		"wol_mac":    "AA-BB-CC-DD-EE-99",
		"wol_target": "home.example.com",
		"wol_port":   9009,
	}); code != 200 {
		t.Fatalf("manual wol patch: %d %v", code, m)
	}
	if ok, r := reason(remote); !ok || r != "" {
		t.Fatalf("manual remote should be wakeable: %v %s", ok, r)
	}
	// ARP learning must not overwrite a manual MAC.
	if err := e.st.Devices.SetWOL(context.Background(), remote.ID, "11:22:33:44:55:66", "192.168.3.99", 0); err != nil {
		t.Fatal(err)
	}
	if code, ec := wake(e.admin, remote); code != 202 {
		t.Fatalf("manual wake: %d %s", code, ec)
	}
	wantWAN := sentPacket{"aa:bb:cc:dd:ee:99", "home.example.com", 9009}
	if got := sent(); got[len(got)-1] != wantWAN {
		t.Fatalf("manual wake sent: %v, want %v", got[len(got)-1], wantWAN)
	}
	// Clearing manual overrides reverts the device to automatic LAN mode.
	if code, m, _ := e.admin.do("PATCH", fmt.Sprintf("/devices/%d", remote.ID), map[string]any{
		"wol_mac":    nil,
		"wol_target": nil,
		"wol_port":   nil,
	}); code != 200 {
		t.Fatalf("clear wol patch: %d %v", code, m)
	}
	if ok, r := reason(remote); ok || r != "no_mac" {
		t.Fatalf("cleared remote should be no_mac: %v %s", ok, r)
	}
}
