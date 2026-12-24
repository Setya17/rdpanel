package adminapi

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/bropines/rdpanel/internal/httpx"
	"github.com/bropines/rdpanel/internal/store"
	"github.com/bropines/rdpanel/internal/wol"
)

// Reasons a device cannot be woken now (DeviceWOL.reason, and the error code
// "wol_<reason>" of a single wake request).
const (
	wolReasonDisabled = "disabled" // Wake-on-LAN is off in the settings
	wolReasonOnline   = "online"   // the device is online
	wolReasonNoMAC    = "no_mac"   // no MAC address learned yet
	wolReasonNotLAN   = "not_lan"  // its learned address is outside the LAN networks
)

var wolReasonMessages = map[string]string{
	wolReasonDisabled: "Wake-on-LAN is turned off",
	wolReasonOnline:   "the device is online",
	wolReasonNoMAC:    "no MAC address is known for this device",
	wolReasonNotLAN:   "the device was last seen outside the LAN networks",
}

// wolBulkPause separates the magic packets of a bulk wake, so a room of
// machines does not power up in the same instant.
const wolBulkPause = 50 * time.Millisecond

// deviceWOLDTO is components.schemas.DeviceWOL.
type deviceWOLDTO struct {
	MAC      *string    `json:"mac"`
	IP       *string    `json:"ip"`
	SeenAt   *time.Time `json:"seen_at"`
	Target   *string    `json:"target"`
	Port     *int       `json:"port"`
	Manual   bool       `json:"manual"`
	Wakeable bool       `json:"wakeable"`
	Reason   *string    `json:"reason"`
}

// wakeTarget is what a wake request sends for one device.
type wakeTarget struct {
	mac    net.HardwareAddr
	host   string
	port   int
	manual bool
}

// wolConfig reads the Wake-on-LAN settings once per request.
func (a *resources) wolConfig(ctx context.Context) (bool, wol.Networks) {
	rt := a.d.rt()
	if !rt.WOLEnabled(ctx) {
		return false, nil
	}
	return true, rt.WOLNetworks(ctx)
}

// wolStatus reports whether d can be woken now and, if so, where the magic
// packet goes: either the configured target (Wake-on-WAN host/IPv4) or the
// directed broadcast of the LAN network its learned address is in.
func wolStatus(d *store.Device, online, enabled bool, nets wol.Networks) (deviceWOLDTO, *wakeTarget) {
	var portPtr *int
	if d.WOLPort > 0 {
		p := d.WOLPort
		portPtr = &p
	}
	out := deviceWOLDTO{
		MAC:    strPtr(d.WOLMAC),
		IP:     strPtr(d.WOLIP),
		SeenAt: d.WOLSeenAt,
		Target: strPtr(d.WOLTarget),
		Port:   portPtr,
		Manual: d.WOLManual,
	}
	no := func(reason string) (deviceWOLDTO, *wakeTarget) {
		out.Reason = &reason
		return out, nil
	}
	if !enabled {
		return no(wolReasonDisabled)
	}
	if online {
		return no(wolReasonOnline)
	}
	mac, err := wol.ParseMAC(d.WOLMAC)
	if d.WOLMAC == "" || err != nil {
		return no(wolReasonNoMAC)
	}
	port := d.WOLPort
	if port <= 0 {
		port = wol.Port
	}
	if d.WOLTarget != "" {
		out.Wakeable = true
		return out, &wakeTarget{mac: mac, host: d.WOLTarget, port: port, manual: true}
	}
	n := nets.Find(net.ParseIP(d.WOLIP))
	if n == nil {
		return no(wolReasonNotLAN)
	}
	out.Wakeable = true
	return out, &wakeTarget{mac: mac, host: wol.Broadcast(n).String(), port: port, manual: d.WOLManual}
}

// sendMagicPacket sends one magic packet (replaced in tests).
var sendMagicPacket = wol.SendTo

func (a *resources) sendWake(ctx context.Context, t *wakeTarget) error {
	return sendMagicPacket(ctx, t.mac, t.host, t.port)
}

// handleWakeDevice sends a Wake-on-LAN magic packet to an offline device on
// the LAN. Admins may wake any device, users their own (loadDevice).
func (a *resources) handleWakeDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := a.loadDevice(w, r)
	if d == nil {
		return
	}
	enabled, nets := a.wolConfig(ctx)
	online, _ := a.presenceOf(d, a.d.Store.Now())
	st, t := wolStatus(d, online, enabled, nets)
	if t == nil {
		conflict(w, "wol_"+*st.Reason, wolReasonMessages[*st.Reason])
		return
	}
	if err := a.sendWake(ctx, t); err != nil {
		a.d.Log.WarnContext(ctx, "wake device", slog.String("device", d.RustdeskID), slog.Any("err", err))
		httpx.WriteError(w, http.StatusBadGateway, "wol_send_failed", "the magic packet could not be sent")
		return
	}
	a.audit(ctx, r, "device.wake", "device", idStr(d.ID), map[string]any{"rustdesk_id": d.RustdeskID,
		"mac": t.mac.String(), "broadcast": t.host, "port": t.port, "manual": t.manual})
	w.WriteHeader(http.StatusAccepted)
}

// deviceWakeRequest is components.schemas.DeviceWakeRequest.
type deviceWakeRequest struct {
	DeviceIDs []int64 `json:"device_ids"`
}

// handleWakeDevices wakes several devices at once. The same rule as for one
// device applies to each: admins may wake any device, users their own; other
// ids are reported as not found. Devices that cannot be woken now (online, no
// MAC address, outside the LAN) are skipped. The packets are sent
// wolBulkPause apart.
func (a *resources) handleWakeDevices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in deviceWakeRequest
	if !decodeJSON(w, r, &in) {
		return
	}
	if len(in.DeviceIDs) == 0 || len(in.DeviceIDs) > 1000 {
		validationFailed(w, "invalid wake request", map[string]string{"device_ids": "must contain 1 to 1000 ids"})
		return
	}
	enabled, nets := a.wolConfig(ctx)
	if !enabled {
		conflict(w, "wol_"+wolReasonDisabled, wolReasonMessages[wolReasonDisabled])
		return
	}
	u := CurrentUser(ctx)
	res := bulkResultDTO{}
	var (
		wakes []*wakeTarget
		woken []int64
	)
	for _, id := range slices.Compact(slices.Sorted(slices.Values(in.DeviceIDs))) {
		d, err := a.d.Store.Devices.Get(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			a.fail500(w, r, "wake devices", err)
			return
		}
		if d == nil || (!u.IsAdmin() && (d.OwnerUserID == nil || *d.OwnerUserID != u.ID)) {
			res.Errors = append(res.Errors, bulkErrorDTO{ID: id, Code: "not_found", Message: "device not found"})
			continue
		}
		online, _ := a.presenceOf(d, a.d.Store.Now())
		if _, t := wolStatus(d, online, true, nets); t != nil {
			wakes, woken = append(wakes, t), append(woken, d.ID)
		} else {
			res.Skipped++
		}
	}
	var sent []int64
sendLoop:
	for i, t := range wakes {
		if i > 0 {
			timer := time.NewTimer(wolBulkPause)
			select {
			case <-ctx.Done():
				timer.Stop()
				for _, id := range woken[i:] {
					res.Errors = append(res.Errors, bulkErrorDTO{ID: id, Code: "canceled", Message: "request canceled"})
				}
				break sendLoop
			case <-timer.C:
			}
		}
		if err := a.sendWake(ctx, t); err != nil {
			a.d.Log.WarnContext(ctx, "wake devices", slog.Int64("device_id", woken[i]), slog.Any("err", err))
			res.Errors = append(res.Errors, bulkErrorDTO{ID: woken[i], Code: "wol_send_failed",
				Message: "the magic packet could not be sent"})
			continue
		}
		sent = append(sent, woken[i])
	}
	res.Affected = len(sent)
	if res.Affected > 0 {
		a.audit(ctx, r, "device.bulk_wake", "device", "", map[string]any{"count": res.Affected,
			"device_ids": firstN(sent, 100)})
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
