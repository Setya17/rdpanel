package adminapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bropines/rdpanel/internal/httpx"
	"github.com/bropines/rdpanel/internal/mailauth"
	"github.com/bropines/rdpanel/internal/runtimecfg"
	"github.com/bropines/rdpanel/internal/store"
)

const backupBundleVersion = 1

// safeBackupSettings lists the non-secret settings keys that may be exported
// and imported via /backup/export and /backup/import.
var safeBackupSettings = map[string]bool{
	store.SettingBrandingTitle:            true,
	store.SettingBrandingWelcome:          true,
	store.SettingBrandingWebClientURL:     true,
	store.SettingBrandingTheme:            true,
	store.SettingBrandingOnboarding:       true,
	SettingInstallPublicScript:            true,
	SettingMCPMode:                        true,
	runtimecfg.KeyAPIDocs:                 true,
	runtimecfg.KeyUpdateCheck:             true,
	runtimecfg.KeyWebClientEnabled:        true,
	runtimecfg.KeyWebClientAdminOnly:      true,
	runtimecfg.KeyClientDownloads:         true,
	runtimecfg.KeyClientDownloadVersion:   true,
	runtimecfg.KeyClientIDServer:          true,
	runtimecfg.KeyClientRelayServer:       true,
	runtimecfg.KeyMetricsPerDevice:        true,
	runtimecfg.KeySysinfoPresets:          true,
	runtimecfg.KeyLogLevel:                true,
	runtimecfg.KeyAgentWindowsEnforce:     true,
	runtimecfg.KeyPersonalShareAPITokens:  true,
	runtimecfg.KeyAgentWindowDefault:      true,
	runtimecfg.KeyAgentWindowMax:          true,
	runtimecfg.KeyWOLEnabled:              true,
	runtimecfg.KeyWOLNetworks:             true,
	SettingShareLinksEnabled:              true,
	SettingSharePageTitle:                 true,
	SettingShareDescription:               true,
	store.SettingPasswordLoginEnabled:     true,
	store.SettingRequireAdmin2FA:          true,
	store.SettingSessionIdleHours:         true,
	store.SettingSessionAbsoluteDays:      true,
	store.SettingClientTokenLifetimeH:     true,
	mailauth.SettingRequireEmail2FA:       true,
	SettingTelegramLoginEnabled:           true,
	SettingTelegramOIDCEnabled:            true,
	"retention.login_events_days":         true,
	"retention.connection_audits_days":    true,
	"retention.file_transfer_audits_days": true,
	"retention.alarm_audits_days":         true,
	"retention.admin_audit_days":          true,
	"retention.punch_requests_days":       true,
	"retention.agent_audit_days":          true,
	"acl.policy":                          true,
}

type backupControlRole struct {
	Name               string `json:"name"`
	Note               string `json:"note"`
	AllowKeyboardMouse bool   `json:"allow_keyboard_mouse"`
	AllowClipboard     bool   `json:"allow_clipboard"`
	AllowFileTransfer  bool   `json:"allow_file_transfer"`
	AllowAudio         bool   `json:"allow_audio"`
	AllowTCPTunneling  bool   `json:"allow_tcp_tunneling"`
	AllowTerminal      bool   `json:"allow_terminal"`
	AllowRestart       bool   `json:"allow_restart"`
	IsDefault          bool   `json:"is_default"`
}

type backupACLRule struct {
	Name            string          `json:"name"`
	Note            string          `json:"note"`
	UserID          *int64          `json:"user_id,omitempty"`
	UserGroupID     *int64          `json:"user_group_id,omitempty"`
	DeviceID        *int64          `json:"device_id,omitempty"`
	DeviceGroupID   *int64          `json:"device_group_id,omitempty"`
	ControlRoleID   *int64          `json:"control_role_id,omitempty"`
	ControlRoleName string          `json:"control_role_name,omitempty"`
	Action          store.ACLAction `json:"action"`
	Priority        int             `json:"priority"`
	Enabled         bool            `json:"enabled"`
}

type backupStrategy struct {
	Name          string            `json:"name"`
	Note          string            `json:"note"`
	ConfigOptions map[string]string `json:"config_options"`
	IsDefault     bool              `json:"is_default"`
}

type backupBundle struct {
	Version          int                        `json:"version"`
	ExportedAt       *time.Time                 `json:"exported_at,omitempty"`
	ControlRoles     []backupControlRole        `json:"control_roles"`
	ACLRules         []backupACLRule            `json:"acl_rules"`
	ClientStrategies []backupStrategy           `json:"client_strategies"`
	Settings         map[string]json.RawMessage `json:"settings"`
}

type backupImportResultDTO struct {
	Imported backupImportCounts `json:"imported"`
}

type backupImportCounts struct {
	ControlRoles     int `json:"control_roles"`
	ACLRules         int `json:"acl_rules"`
	ClientStrategies int `json:"client_strategies"`
	Settings         int `json:"settings"`
}

func (a *resources) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := a.d.Store.Now().UTC()

	roles, err := a.d.Store.ControlRoles.List(ctx)
	if err != nil {
		a.fail500(w, r, "backup export roles", err)
		return
	}
	acls, err := a.d.Store.ConnectionACLs.List(ctx)
	if err != nil {
		a.fail500(w, r, "backup export acls", err)
		return
	}
	strats, err := a.d.Store.ClientStrategies.List(ctx)
	if err != nil {
		a.fail500(w, r, "backup export strategies", err)
		return
	}
	allSettings, err := a.d.Store.Settings.All(ctx)
	if err != nil {
		a.fail500(w, r, "backup export settings", err)
		return
	}

	out := backupBundle{
		Version:          backupBundleVersion,
		ExportedAt:       &now,
		ControlRoles:     make([]backupControlRole, 0, len(roles)),
		ACLRules:         make([]backupACLRule, 0, len(acls)),
		ClientStrategies: make([]backupStrategy, 0, len(strats)),
		Settings:         make(map[string]json.RawMessage),
	}

	for _, cr := range roles {
		out.ControlRoles = append(out.ControlRoles, backupControlRole{
			Name:               cr.Name,
			Note:               cr.Note,
			AllowKeyboardMouse: cr.AllowKeyboardMouse,
			AllowClipboard:     cr.AllowClipboard,
			AllowFileTransfer:  cr.AllowFileTransfer,
			AllowAudio:         cr.AllowAudio,
			AllowTCPTunneling:  cr.AllowTCPTunneling,
			AllowTerminal:      cr.AllowTerminal,
			AllowRestart:       cr.AllowRestart,
			IsDefault:          cr.IsDefault,
		})
	}
	for _, acl := range acls {
		out.ACLRules = append(out.ACLRules, backupACLRule{
			Name:            acl.Name,
			Note:            acl.Note,
			UserID:          acl.UserID,
			UserGroupID:     acl.UserGroupID,
			DeviceID:        acl.DeviceID,
			DeviceGroupID:   acl.DeviceGroupID,
			ControlRoleID:   acl.ControlRoleID,
			ControlRoleName: acl.ControlRoleName,
			Action:          acl.Action,
			Priority:        acl.Priority,
			Enabled:         acl.Enabled,
		})
	}
	for _, s := range strats {
		opts := s.ConfigOptions
		if opts == nil {
			opts = map[string]string{}
		}
		out.ClientStrategies = append(out.ClientStrategies, backupStrategy{
			Name:          s.Name,
			Note:          s.Note,
			ConfigOptions: opts,
			IsDefault:     s.IsDefault,
		})
	}
	for k, v := range allSettings {
		if safeBackupSettings[k] {
			out.Settings[k] = v
		}
	}

	httpx.WriteJSON(w, http.StatusOK, out)
}

func validateBackupBundle(b *backupBundle) map[string]string {
	f := map[string]string{}
	if b.Version != backupBundleVersion {
		f["version"] = fmt.Sprintf("must be %d", backupBundleVersion)
	}
	seenRoles := map[string]bool{}
	for i := range b.ControlRoles {
		r := &b.ControlRoles[i]
		r.Name = strings.TrimSpace(r.Name)
		if r.Name == "" || runes(r.Name) > 64 {
			f[fmt.Sprintf("control_roles[%d].name", i)] = "must be 1-64 characters"
		} else if seenRoles[strings.ToLower(r.Name)] {
			f[fmt.Sprintf("control_roles[%d].name", i)] = "duplicate control role name"
		} else {
			seenRoles[strings.ToLower(r.Name)] = true
		}
		if runes(r.Note) > 4096 {
			f[fmt.Sprintf("control_roles[%d].note", i)] = "must be at most 4096 characters"
		}
	}
	seenStrats := map[string]bool{}
	for i := range b.ClientStrategies {
		s := &b.ClientStrategies[i]
		s.Name = strings.TrimSpace(s.Name)
		if s.Name == "" || runes(s.Name) > 64 {
			f[fmt.Sprintf("client_strategies[%d].name", i)] = "must be 1-64 characters"
		} else if seenStrats[strings.ToLower(s.Name)] {
			f[fmt.Sprintf("client_strategies[%d].name", i)] = "duplicate strategy name"
		} else {
			seenStrats[strings.ToLower(s.Name)] = true
		}
		if runes(s.Note) > 4096 {
			f[fmt.Sprintf("client_strategies[%d].note", i)] = "must be at most 4096 characters"
		}
		if s.ConfigOptions == nil {
			s.ConfigOptions = map[string]string{}
		}
	}
	for i := range b.ACLRules {
		rule := &b.ACLRules[i]
		rule.Name = strings.TrimSpace(rule.Name)
		if rule.Name == "" || runes(rule.Name) > 64 {
			f[fmt.Sprintf("acl_rules[%d].name", i)] = "must be 1-64 characters"
		}
		if runes(rule.Note) > 4096 {
			f[fmt.Sprintf("acl_rules[%d].note", i)] = "must be at most 4096 characters"
		}
		if rule.Action != store.ACLActionAllow && rule.Action != store.ACLActionDeny {
			f[fmt.Sprintf("acl_rules[%d].action", i)] = "must be 'allow' or 'deny'"
		}
		if rule.Priority < 1 || rule.Priority > 1000000 {
			f[fmt.Sprintf("acl_rules[%d].priority", i)] = "must be between 1 and 1000000"
		}
		if rule.UserID != nil && rule.UserGroupID != nil {
			f[fmt.Sprintf("acl_rules[%d].user_id", i)] = "cannot specify both user_id and user_group_id"
		}
		if rule.DeviceID != nil && rule.DeviceGroupID != nil {
			f[fmt.Sprintf("acl_rules[%d].device_id", i)] = "cannot specify both device_id and device_group_id"
		}
	}
	for k, v := range b.Settings {
		if !safeBackupSettings[k] {
			f["settings."+k] = "setting is not allowed in backup import"
			continue
		}
		if !json.Valid(v) {
			f["settings."+k] = "must be valid JSON"
		}
	}
	return f
}

func (a *resources) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var bundle backupBundle
	if !decodeJSON(w, r, &bundle) {
		return
	}
	if f := validateBackupBundle(&bundle); len(f) > 0 {
		validationFailed(w, "invalid backup bundle", f)
		return
	}

	actor := CurrentUser(ctx).ID
	var counts backupImportCounts

	err := a.d.Store.Tx(ctx, func(tx *store.Store) error {
		roleIDByName := map[string]int64{}
		for _, crIn := range bundle.ControlRoles {
			existing, err := tx.ControlRoles.GetByName(ctx, crIn.Name)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if existing != nil {
				existing.Note = crIn.Note
				existing.AllowKeyboardMouse = crIn.AllowKeyboardMouse
				existing.AllowClipboard = crIn.AllowClipboard
				existing.AllowFileTransfer = crIn.AllowFileTransfer
				existing.AllowAudio = crIn.AllowAudio
				existing.AllowTCPTunneling = crIn.AllowTCPTunneling
				existing.AllowTerminal = crIn.AllowTerminal
				existing.AllowRestart = crIn.AllowRestart
				existing.IsDefault = crIn.IsDefault
				if err := tx.ControlRoles.Update(ctx, existing); err != nil {
					return err
				}
				roleIDByName[crIn.Name] = existing.ID
			} else {
				cr := &store.ControlRole{
					Name:               crIn.Name,
					Note:               crIn.Note,
					AllowKeyboardMouse: crIn.AllowKeyboardMouse,
					AllowClipboard:     crIn.AllowClipboard,
					AllowFileTransfer:  crIn.AllowFileTransfer,
					AllowAudio:         crIn.AllowAudio,
					AllowTCPTunneling:  crIn.AllowTCPTunneling,
					AllowTerminal:      crIn.AllowTerminal,
					AllowRestart:       crIn.AllowRestart,
					IsDefault:          crIn.IsDefault,
				}
				if err := tx.ControlRoles.Create(ctx, cr); err != nil {
					return err
				}
				roleIDByName[cr.Name] = cr.ID
			}
			counts.ControlRoles++
		}

		for _, sIn := range bundle.ClientStrategies {
			existing, err := tx.ClientStrategies.GetByName(ctx, sIn.Name)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if existing != nil {
				existing.Note = sIn.Note
				existing.ConfigOptions = sIn.ConfigOptions
				existing.IsDefault = sIn.IsDefault
				if err := tx.ClientStrategies.Update(ctx, existing); err != nil {
					return err
				}
			} else {
				s := &store.ClientStrategy{
					Name:          sIn.Name,
					Note:          sIn.Note,
					ConfigOptions: sIn.ConfigOptions,
					IsDefault:     sIn.IsDefault,
				}
				if err := tx.ClientStrategies.Create(ctx, s); err != nil {
					return err
				}
			}
			counts.ClientStrategies++
		}

		existingACLs, err := tx.ConnectionACLs.List(ctx)
		if err != nil {
			return err
		}
		aclByName := map[string]*store.ConnectionACL{}
		for _, a := range existingACLs {
			aclByName[a.Name] = a
		}
		for _, rIn := range bundle.ACLRules {
			roleID := rIn.ControlRoleID
			if rIn.ControlRoleName != "" {
				if id, ok := roleIDByName[rIn.ControlRoleName]; ok {
					roleID = &id
				} else if cr, err := tx.ControlRoles.GetByName(ctx, rIn.ControlRoleName); err == nil {
					roleID = &cr.ID
				}
			}
			if existing, ok := aclByName[rIn.Name]; ok {
				existing.Note = rIn.Note
				existing.UserID = rIn.UserID
				existing.UserGroupID = rIn.UserGroupID
				existing.DeviceID = rIn.DeviceID
				existing.DeviceGroupID = rIn.DeviceGroupID
				existing.ControlRoleID = roleID
				existing.Action = rIn.Action
				existing.Priority = rIn.Priority
				existing.Enabled = rIn.Enabled
				if err := tx.ConnectionACLs.Update(ctx, existing); err != nil {
					return err
				}
			} else {
				acl := &store.ConnectionACL{
					Name:          rIn.Name,
					Note:          rIn.Note,
					UserID:        rIn.UserID,
					UserGroupID:   rIn.UserGroupID,
					DeviceID:      rIn.DeviceID,
					DeviceGroupID: rIn.DeviceGroupID,
					ControlRoleID: roleID,
					Action:        rIn.Action,
					Priority:      rIn.Priority,
					Enabled:       rIn.Enabled,
				}
				if err := tx.ConnectionACLs.Create(ctx, acl); err != nil {
					return err
				}
				aclByName[acl.Name] = acl
			}
			counts.ACLRules++
		}

		for k, v := range bundle.Settings {
			if err := tx.Settings.Set(ctx, k, v, &actor); err != nil {
				return err
			}
			counts.Settings++
		}
		return nil
	})
	if err != nil {
		a.writeStoreErr(w, r, "backup import", err)
		return
	}

	a.audit(ctx, r, "backup.import", "backup", "", map[string]any{
		"control_roles":     counts.ControlRoles,
		"acl_rules":         counts.ACLRules,
		"client_strategies": counts.ClientStrategies,
		"settings":          counts.Settings,
	})
	httpx.WriteJSON(w, http.StatusOK, backupImportResultDTO{Imported: counts})
}
