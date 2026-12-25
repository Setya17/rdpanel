package adminapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	_ "image/jpeg" // logo validation
	_ "image/png"  // logo validation
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bropines/rdpanel/internal/auth"
	"github.com/bropines/rdpanel/internal/config"
	"github.com/bropines/rdpanel/internal/httpx"
	"github.com/bropines/rdpanel/internal/mailauth"
	"github.com/bropines/rdpanel/internal/runtimecfg"
	"github.com/bropines/rdpanel/internal/store"
	"github.com/bropines/rdpanel/internal/telegram"
	"github.com/bropines/rdpanel/internal/webhook"
)

// DefaultBrandingTitle is the panel title when none is configured.
const DefaultBrandingTitle = "RD Panel"

// LogoPath is the public URL of the branding logo (relative to the site root).
const LogoPath = "/api/v1/admin/branding/logo"

// BackgroundPath is the public URL of the branding background image (relative to the site root).
const BackgroundPath = "/api/v1/admin/branding/background"

// maxLogoPixels bounds the decoded logo/background dimensions (PNG/JPEG).
const maxLogoPixels = 4096

// brandingDTO is components.schemas.Branding.
type brandingDTO struct {
	Title             string   `json:"title"`
	LogoURL           *string  `json:"logo_url"`
	BackgroundURL     *string  `json:"background_url"`
	WelcomeMarkdown   string   `json:"welcome_markdown"`
	WebClientURL      *string  `json:"web_client_url"`
	Theme             themeDTO `json:"theme"`
	OnboardingEnabled bool     `json:"onboarding_enabled"`
}

type brandingSettings struct {
	Title             string   `json:"title"`
	WelcomeMarkdown   string   `json:"welcome_markdown"`
	HasLogo           bool     `json:"has_logo"`
	HasBackground     bool     `json:"has_background"`
	WebClientURL      *string  `json:"web_client_url"`
	Theme             themeDTO `json:"theme"`
	OnboardingEnabled bool     `json:"onboarding_enabled"`
}

// Theme presets (components.schemas.Theme.preset).
const (
	ThemePresetRustDesk = "rustdesk"
	ThemePresetShadcn   = "shadcn"
)

// themeDTO is components.schemas.Theme: a colour preset and optional
// #RRGGBB overrides of the accent and of the page background per mode.
type themeDTO struct {
	Preset          string  `json:"preset"`
	Accent          *string `json:"accent"`
	BackgroundLight *string `json:"background_light"`
	BackgroundDark  *string `json:"background_dark"`
}

func defaultTheme() themeDTO { return themeDTO{Preset: ThemePresetRustDesk} }

// normalize lower-cases colours, maps "" to nil and returns the first
// invalid field (relative to "theme.") with its message.
func (t *themeDTO) normalize() (field, msg string) {
	switch t.Preset {
	case "":
		t.Preset = ThemePresetRustDesk
	case ThemePresetRustDesk, ThemePresetShadcn:
	default:
		return "preset", "must be rustdesk or shadcn"
	}
	for _, c := range []struct {
		name string
		v    **string
	}{{"accent", &t.Accent}, {"background_light", &t.BackgroundLight}, {"background_dark", &t.BackgroundDark}} {
		if *c.v == nil {
			continue
		}
		v := strings.ToLower(strings.TrimSpace(**c.v))
		if v == "" {
			*c.v = nil
			continue
		}
		if !isHexColor(v) {
			return c.name, "must be a #RRGGBB colour"
		}
		*c.v = &v
	}
	return "", ""
}

func isHexColor(s string) bool {
	if len(s) != 7 || s[0] != '#' {
		return false
	}
	_, err := hex.DecodeString(s[1:])
	return err == nil
}

// loadTheme reads branding.theme; a damaged value falls back to the default.
func loadTheme(ctx context.Context, st *store.Settings) (themeDTO, error) {
	t, err := store.GetOr(ctx, st, store.SettingBrandingTheme, defaultTheme())
	if err != nil {
		return defaultTheme(), err
	}
	if f, _ := t.normalize(); f != "" {
		return defaultTheme(), nil
	}
	return t, nil
}

// shareLinksSettings is PanelSettings.share_links: the switch (read-only,
// RDPANEL_SHARE_LINKS_ENABLED) and the public page's plain-text branding.
type shareLinksSettings struct {
	Enabled     bool   `json:"enabled"`
	PageTitle   string `json:"page_title"`
	Description string `json:"description"`
}

// mcpSettings is PanelSettings.mcp: the panel-hosted MCP endpoint.
type mcpSettings struct {
	Mode string `json:"mode"`
}

// The settings below have an RDPANEL_* variable as their default
// (runtimecfg): saving them here overrides it at runtime.

type apiDocsSettings struct {
	Mode string `json:"mode"`
}

type updateCheckSettings struct {
	Enabled bool `json:"enabled"`
}

type webClientSettings struct {
	Enabled   bool `json:"enabled"`
	AdminOnly bool `json:"admin_only"`
}

type clientDownloadsSettings struct {
	Enabled bool   `json:"enabled"`
	Version string `json:"version"`
}

// clientServersSettings is PanelSettings.client_servers: the panel overrides
// ("" = automatic) and what clients get while they are empty.
type clientServersSettings struct {
	IDServer        string `json:"id_server"`
	RelayServer     string `json:"relay_server"`
	AutoIDServer    string `json:"auto_id_server"`
	AutoRelayServer string `json:"auto_relay_server"`
}

// webhookSettings never carries the secret, only whether one is set.
type webhookSettings struct {
	URL       string `json:"url"`
	HasSecret bool   `json:"has_secret"`
}

// SettingTelegramLoginEnabled enables Telegram Login Widget sign-in.
const SettingTelegramLoginEnabled = "telegram.login_enabled"

// SettingTelegramOIDCEnabled enables Telegram OpenID Connect (oauth.telegram.org) sign-in.
const SettingTelegramOIDCEnabled = "telegram.oidc_enabled"

// telegramSettings never carries the bot token or OIDC secret, only whether one is set.
type telegramSettings struct {
	ChatID        string `json:"chat_id"`
	ThreadID      string `json:"thread_id"`
	HasToken      bool   `json:"has_token"`
	LoginEnabled  bool   `json:"login_enabled"`
	ProxyURL      string `json:"proxy_url"`
	OIDCEnabled   bool   `json:"oidc_enabled"`
	OIDCClientID  string `json:"oidc_client_id"`
	OIDCHasSecret bool   `json:"oidc_has_secret"`
}

type monitoringSettings struct {
	MetricsPerDevice bool `json:"metrics_per_device"`
}

// wolSettings is PanelSettings.wol: Networks is the panel override ("" =
// AutoNetworks, from RDPANEL_WOL_NETWORKS or MASK).
type wolSettings struct {
	Enabled      bool   `json:"enabled"`
	Networks     string `json:"networks"`
	AutoNetworks string `json:"auto_networks"`
}

type agentsSettings struct {
	AccessWindowsEnforce   bool `json:"access_windows_enforce"`
	PersonalShareAPITokens bool `json:"personal_share_api_tokens"`
	WindowDefaultMinutes   int  `json:"access_window_default_minutes"`
	WindowMaxMinutes       int  `json:"access_window_max_minutes"`
}

type clientsSettings struct {
	SysinfoPresets bool `json:"sysinfo_presets"`
}

type loggingSettings struct {
	Level string `json:"level"`
}

// installSettings is PanelSettings.install.
type installSettings struct {
	PublicScript bool `json:"public_script"`
}

type authSettings struct {
	PasswordLoginEnabled     bool `json:"password_login_enabled"`
	RequireAdmin2FA          bool `json:"require_admin_2fa"`
	RequireEmail2FA          bool `json:"require_email_2fa"`
	SessionIdleHours         int  `json:"session_idle_hours"`
	SessionAbsoluteDays      int  `json:"session_absolute_days"`
	ClientTokenLifetimeHours int  `json:"client_token_lifetime_hours"`
}

type retentionSettings struct {
	LoginEventsDays        int `json:"login_events_days"`
	ConnectionAuditsDays   int `json:"connection_audits_days"`
	FileTransferAuditsDays int `json:"file_transfer_audits_days"`
	AlarmAuditsDays        int `json:"alarm_audits_days"`
	AdminAuditDays         int `json:"admin_audit_days"`
	PunchRequestsDays      int `json:"punch_requests_days"`
	AgentAuditDays         int `json:"agent_audit_days"`
}

// rateLimitInfo is the effective (read-only) rate limiting: exponential
// backoff of failed logins (panel and client, per IP and per username) and the
// token bucket of the unauthenticated device endpoints (per IP).
type rateLimitInfo struct {
	LoginFreeAttempts       int     `json:"login_free_attempts"`
	LoginBaseDelaySeconds   int     `json:"login_base_delay_seconds"`
	LoginMaxDelaySeconds    int     `json:"login_max_delay_seconds"`
	DeviceRequestsPerSecond float64 `json:"device_requests_per_second"`
	DeviceBurst             int     `json:"device_burst"`
}

// panelSettingsDTO is components.schemas.PanelSettings. public_url,
// admin_url, trusted_proxies and rate_limits are read-only effective values
// of the process configuration (environment / config file).
type panelSettingsDTO struct {
	PublicURL      string                  `json:"public_url"`
	AdminURL       string                  `json:"admin_url"`
	Branding       brandingSettings        `json:"branding"`
	ShareLinks     shareLinksSettings      `json:"share_links"`
	Install        installSettings         `json:"install"`
	MCP            mcpSettings             `json:"mcp"`
	APIDocs        apiDocsSettings         `json:"api_docs"`
	UpdateCheck    updateCheckSettings     `json:"update_check"`
	WebClient      webClientSettings       `json:"web_client"`
	ClientDownload clientDownloadsSettings `json:"client_downloads"`
	ClientServers  clientServersSettings   `json:"client_servers"`
	Webhook        webhookSettings         `json:"webhook"`
	Telegram       telegramSettings        `json:"telegram"`
	Monitoring     monitoringSettings      `json:"monitoring"`
	Clients        clientsSettings         `json:"clients"`
	Agents         agentsSettings          `json:"agents"`
	WOL            wolSettings             `json:"wol"`
	Logging        loggingSettings         `json:"logging"`
	Auth           authSettings            `json:"auth"`
	Retention      retentionSettings       `json:"retention"`
	RateLimits     rateLimitInfo           `json:"rate_limits"`
	TrustedProxies []string                `json:"trusted_proxies"`
}

// intSetting describes one integer setting: key, JSON path, bounds and the
// field it maps to.
type intSetting struct {
	key, path string
	min, max  int
	field     func(*panelSettingsDTO) *int
}

func intSettings(cfg *config.Config) ([]intSetting, map[string]int) {
	defs := map[string]int{
		store.SettingSessionIdleHours: 12, store.SettingSessionAbsoluteDays: 7, store.SettingClientTokenLifetimeH: 4380,
	}
	for c, d := range store.RetentionDefaults {
		defs[store.RetentionSettingKey(c)] = d
	}
	if cfg != nil {
		if h := int(cfg.Auth.SessionIdle / time.Hour); h >= 1 {
			defs[store.SettingSessionIdleHours] = min(h, 720)
		}
		if d := int(cfg.Auth.SessionAbsolute / (24 * time.Hour)); d >= 1 {
			defs[store.SettingSessionAbsoluteDays] = min(d, 365)
		}
		if h := int(cfg.Auth.TokenLifetime / time.Hour); h >= 1 {
			defs[store.SettingClientTokenLifetimeH] = min(h, 87600)
		}
	}
	const forever = 36500
	return []intSetting{
		{store.SettingSessionIdleHours, "auth.session_idle_hours", 1, 720, func(s *panelSettingsDTO) *int { return &s.Auth.SessionIdleHours }},
		{store.SettingSessionAbsoluteDays, "auth.session_absolute_days", 1, 365, func(s *panelSettingsDTO) *int { return &s.Auth.SessionAbsoluteDays }},
		{store.SettingClientTokenLifetimeH, "auth.client_token_lifetime_hours", 1, 87600, func(s *panelSettingsDTO) *int { return &s.Auth.ClientTokenLifetimeHours }},
		{store.SettingRetentionLoginEvents, "retention.login_events_days", 0, forever, func(s *panelSettingsDTO) *int { return &s.Retention.LoginEventsDays }},
		{store.SettingRetentionConnections, "retention.connection_audits_days", 0, forever, func(s *panelSettingsDTO) *int { return &s.Retention.ConnectionAuditsDays }},
		{store.SettingRetentionFileTransfers, "retention.file_transfer_audits_days", 0, forever, func(s *panelSettingsDTO) *int { return &s.Retention.FileTransferAuditsDays }},
		{store.SettingRetentionAlarms, "retention.alarm_audits_days", 0, forever, func(s *panelSettingsDTO) *int { return &s.Retention.AlarmAuditsDays }},
		{store.SettingRetentionAdminAudit, "retention.admin_audit_days", 0, forever, func(s *panelSettingsDTO) *int { return &s.Retention.AdminAuditDays }},
		{store.SettingRetentionPunchRequests, "retention.punch_requests_days", 0, forever, func(s *panelSettingsDTO) *int { return &s.Retention.PunchRequestsDays }},
		{store.SettingRetentionAgentAudit, "retention.agent_audit_days", 0, forever, func(s *panelSettingsDTO) *int { return &s.Retention.AgentAuditDays }},
	}, defs
}

// loadSettings reads the panel settings, falling back to the configuration
// and built-in defaults for unset keys.
func (a *resources) loadSettings(ctx context.Context) (panelSettingsDTO, error) {
	st := a.d.Store.Settings
	var (
		s   panelSettingsDTO
		err error
	)
	errs := func(e error) {
		if err == nil {
			err = e
		}
	}
	if a.d.Config != nil {
		s.PublicURL, s.AdminURL = a.d.Config.PublicURL, a.d.Config.AdminURL
		if s.AdminURL == "" {
			s.AdminURL = s.PublicURL
		}
		s.TrustedProxies = append([]string{}, a.d.Config.HTTP.TrustedProxies...)
	}
	bo := auth.DefaultBackoffConfig
	s.RateLimits = rateLimitInfo{LoginFreeAttempts: bo.Free, LoginBaseDelaySeconds: int(bo.Base / time.Second),
		LoginMaxDelaySeconds: int(bo.Max / time.Second), DeviceRequestsPerSecond: a.d.DeviceRate.Rate,
		DeviceBurst: a.d.DeviceRate.Burst}
	var e error
	s.Branding.Title, e = store.GetOr(ctx, st, store.SettingBrandingTitle, DefaultBrandingTitle)
	errs(e)
	s.Branding.WelcomeMarkdown, e = store.GetOr(ctx, st, store.SettingBrandingWelcome, "")
	errs(e)
	s.Branding.WebClientURL, e = store.GetOr[*string](ctx, st, store.SettingBrandingWebClientURL, nil)
	errs(e)
	s.Branding.HasLogo, _, e = a.d.Store.Assets().Exists(ctx, store.AssetLogo)
	errs(e)
	s.Branding.HasBackground, _, e = a.d.Store.Assets().Exists(ctx, store.AssetBackground)
	errs(e)
	s.Branding.Theme, e = loadTheme(ctx, st)
	errs(e)
	s.Branding.OnboardingEnabled, e = store.GetOr(ctx, st, store.SettingBrandingOnboarding, true)
	errs(e)
	s.ShareLinks.Enabled = shareLinksEnabled(ctx, a.d)
	s.MCP.Mode = MCPMode(ctx, a.d)
	rt := a.d.rt()
	s.APIDocs.Mode = rt.APIDocs(ctx)
	s.UpdateCheck.Enabled = rt.UpdateCheck(ctx)
	s.WebClient.Enabled, s.WebClient.AdminOnly = rt.WebClient(ctx)
	s.ClientDownload.Enabled, s.ClientDownload.Version = rt.ClientDownloads(ctx)
	s.ClientServers.IDServer, e = store.GetOr(ctx, st, runtimecfg.KeyClientIDServer, "")
	errs(e)
	s.ClientServers.RelayServer, e = store.GetOr(ctx, st, runtimecfg.KeyClientRelayServer, "")
	errs(e)
	whURL, whSecret := rt.Webhook(ctx)
	s.Webhook = webhookSettings{URL: whURL, HasSecret: whSecret != ""}
	tgToken, tgChat, tgThread := rt.Telegram(ctx)
	tgLoginEnabled, e := store.GetOr(ctx, st, SettingTelegramLoginEnabled, false)
	errs(e)
	tgOIDCEnabled, e := store.GetOr(ctx, st, SettingTelegramOIDCEnabled, false)
	errs(e)
	tgOIDCClientID, tgOIDCSecret := rt.TelegramOIDC(ctx)
	tgProxy := telegram.MaskProxyURL(rt.TelegramProxy(ctx))
	s.Telegram = telegramSettings{
		ChatID:        tgChat,
		ThreadID:      tgThread,
		HasToken:      tgToken != "",
		LoginEnabled:  tgLoginEnabled,
		ProxyURL:      tgProxy,
		OIDCEnabled:   tgOIDCEnabled,
		OIDCClientID:  tgOIDCClientID,
		OIDCHasSecret: tgOIDCSecret != "",
	}
	s.Monitoring.MetricsPerDevice = rt.MetricsPerDevice(ctx)
	s.Clients.SysinfoPresets = rt.SysinfoPresets(ctx)
	s.Agents.AccessWindowsEnforce = rt.AgentWindowsEnforced(ctx)
	s.Agents.PersonalShareAPITokens = rt.PersonalShareAPITokens(ctx)
	s.Agents.WindowDefaultMinutes, s.Agents.WindowMaxMinutes = rt.AgentWindowMinutes(ctx)
	s.WOL = wolSettings{Enabled: rt.WOLEnabled(ctx), Networks: rt.WOLNetworksSetting(ctx),
		AutoNetworks: rt.Config().HBBS.WOLNetworks}
	s.Logging.Level = rt.LogLevel(ctx)
	s.Install.PublicScript, e = store.GetOr(ctx, st, SettingInstallPublicScript, false)
	errs(e)
	s.ShareLinks.PageTitle, e = store.GetOr(ctx, st, SettingSharePageTitle, "")
	errs(e)
	s.ShareLinks.Description, e = store.GetOr(ctx, st, SettingShareDescription, "")
	errs(e)
	s.Auth.PasswordLoginEnabled, e = store.GetOr(ctx, st, store.SettingPasswordLoginEnabled, true)
	errs(e)
	s.Auth.RequireAdmin2FA, e = store.GetOr(ctx, st, store.SettingRequireAdmin2FA, false)
	errs(e)
	s.Auth.RequireEmail2FA, e = store.GetOr(ctx, st, mailauth.SettingRequireEmail2FA, false)
	errs(e)
	ints, defs := intSettings(a.d.Config)
	for _, is := range ints {
		*is.field(&s), e = store.GetOr(ctx, st, is.key, defs[is.key])
		errs(e)
	}
	if s.TrustedProxies == nil {
		s.TrustedProxies = []string{}
	}
	return s, err
}

func (a *resources) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	s, err := a.loadSettings(r.Context())
	if err != nil {
		a.fail500(w, r, "load settings", err)
		return
	}
	// The relay clients get while relay_server is empty follows the ID server
	// they get, panel setting included.
	auto := autoClientServers(a.d.Config, r)
	id, _ := a.d.rt().ClientServers(r.Context())
	envRelay := ""
	if cfg := a.d.Config; cfg != nil && config.ValidHostPort(cfg.HBBS.ClientRelayServer) {
		envRelay = cfg.HBBS.ClientRelayServer
	}
	s.ClientServers.AutoIDServer = auto.Host
	s.ClientServers.AutoRelayServer = deriveClientServers(a.d.Config, r, id, envRelay).Relay
	httpx.WriteJSON(w, http.StatusOK, s)
}

// panelSettingsPatch is components.schemas.PanelSettingsPatch.
type panelSettingsPatch struct {
	// Read-only (configuration): present = 400 with a pointer to the env var.
	PublicURL      json.RawMessage `json:"public_url"`
	AdminURL       json.RawMessage `json:"admin_url"`
	RateLimits     json.RawMessage `json:"rate_limits"`
	TrustedProxies json.RawMessage `json:"trusted_proxies"`
	Branding       *struct {
		Title             *string     `json:"title"`
		WelcomeMarkdown   *string     `json:"welcome_markdown"`
		WebClientURL      opt[string] `json:"web_client_url"`
		Theme             *themeDTO   `json:"theme"`
		OnboardingEnabled *bool       `json:"onboarding_enabled"`
	} `json:"branding"`
	Install *struct {
		PublicScript *bool `json:"public_script"`
	} `json:"install"`
	MCP *struct {
		Mode *string `json:"mode"`
	} `json:"mcp"`
	APIDocs *struct {
		Mode *string `json:"mode"`
	} `json:"api_docs"`
	UpdateCheck *struct {
		Enabled *bool `json:"enabled"`
	} `json:"update_check"`
	WebClient *struct {
		Enabled   *bool `json:"enabled"`
		AdminOnly *bool `json:"admin_only"`
	} `json:"web_client"`
	ClientDownload *struct {
		Enabled *bool   `json:"enabled"`
		Version *string `json:"version"`
	} `json:"client_downloads"`
	ClientServers *struct {
		IDServer    *string `json:"id_server"`
		RelayServer *string `json:"relay_server"`
	} `json:"client_servers"`
	Webhook *struct {
		URL    *string     `json:"url"`
		Secret opt[string] `json:"secret"`
	} `json:"webhook"`
	Telegram *struct {
		ChatID           *string     `json:"chat_id"`
		ThreadID         *string     `json:"thread_id"`
		BotToken         opt[string] `json:"bot_token"`
		LoginEnabled     *bool       `json:"login_enabled"`
		ProxyURL         opt[string] `json:"proxy_url"`
		OIDCEnabled      *bool       `json:"oidc_enabled"`
		OIDCClientID     *string     `json:"oidc_client_id"`
		OIDCClientSecret opt[string] `json:"oidc_client_secret"`
	} `json:"telegram"`
	Monitoring *struct {
		MetricsPerDevice *bool `json:"metrics_per_device"`
	} `json:"monitoring"`
	Clients *struct {
		SysinfoPresets *bool `json:"sysinfo_presets"`
	} `json:"clients"`
	Agents *struct {
		AccessWindowsEnforce   *bool `json:"access_windows_enforce"`
		PersonalShareAPITokens *bool `json:"personal_share_api_tokens"`
		WindowDefaultMinutes   *int  `json:"access_window_default_minutes"`
		WindowMaxMinutes       *int  `json:"access_window_max_minutes"`
	} `json:"agents"`
	WOL *struct {
		Enabled  *bool   `json:"enabled"`
		Networks *string `json:"networks"`
	} `json:"wol"`
	Logging *struct {
		Level *string `json:"level"`
	} `json:"logging"`
	ShareLinks *struct {
		Enabled     *bool   `json:"enabled"`
		PageTitle   *string `json:"page_title"`
		Description *string `json:"description"`
	} `json:"share_links"`
	Auth *struct {
		PasswordLoginEnabled     *bool `json:"password_login_enabled"`
		RequireAdmin2FA          *bool `json:"require_admin_2fa"`
		RequireEmail2FA          *bool `json:"require_email_2fa"`
		SessionIdleHours         *int  `json:"session_idle_hours"`
		SessionAbsoluteDays      *int  `json:"session_absolute_days"`
		ClientTokenLifetimeHours *int  `json:"client_token_lifetime_hours"`
	} `json:"auth"`
	Retention *struct {
		LoginEventsDays        *int `json:"login_events_days"`
		ConnectionAuditsDays   *int `json:"connection_audits_days"`
		FileTransferAuditsDays *int `json:"file_transfer_audits_days"`
		AlarmAuditsDays        *int `json:"alarm_audits_days"`
		AdminAuditDays         *int `json:"admin_audit_days"`
		PunchRequestsDays      *int `json:"punch_requests_days"`
		AgentAuditDays         *int `json:"agent_audit_days"`
	} `json:"retention"`
}

// intPatches maps the setting keys to the patched values (nil = unchanged).
func (p *panelSettingsPatch) intPatches() map[string]*int {
	m := map[string]*int{}
	if a := p.Auth; a != nil {
		m[store.SettingSessionIdleHours], m[store.SettingSessionAbsoluteDays] = a.SessionIdleHours, a.SessionAbsoluteDays
		m[store.SettingClientTokenLifetimeH] = a.ClientTokenLifetimeHours
	}
	if r := p.Retention; r != nil {
		m[store.SettingRetentionLoginEvents], m[store.SettingRetentionConnections] = r.LoginEventsDays, r.ConnectionAuditsDays
		m[store.SettingRetentionFileTransfers], m[store.SettingRetentionAlarms] = r.FileTransferAuditsDays, r.AlarmAuditsDays
		m[store.SettingRetentionAdminAudit], m[store.SettingRetentionPunchRequests] = r.AdminAuditDays, r.PunchRequestsDays
		m[store.SettingRetentionAgentAudit] = r.AgentAuditDays
	}
	return m
}

// validHTTPURL accepts absolute http(s) URLs without credentials or fragment
// (and, when noQuery, without a query).
func validHTTPURL(s string, noQuery bool) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil &&
		u.Fragment == "" && (!noQuery || u.RawQuery == "") && len(s) <= 2048
}

func (a *resources) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in panelSettingsPatch
	if !decodeJSON(w, r, &in) {
		return
	}
	f := map[string]string{}
	set := map[string]any{} // key -> new value
	var del []string        // keys to delete (reset to default)
	for _, ro := range []struct {
		field string
		raw   json.RawMessage
		env   string
	}{{"public_url", in.PublicURL, "RDPANEL_PUBLIC_URL"}, {"admin_url", in.AdminURL, "RDPANEL_ADMIN_URL"},
		{"trusted_proxies", in.TrustedProxies, "RDPANEL_TRUSTED_PROXIES"},
		{"rate_limits", in.RateLimits, "the server configuration"}} {
		if ro.raw != nil {
			f[ro.field] = "read-only: set via " + ro.env
		}
	}
	if b := in.Branding; b != nil {
		if b.Title != nil {
			t := strings.TrimSpace(*b.Title)
			if runes(t) > 64 {
				f["branding.title"] = "must be at most 64 characters"
			}
			set[store.SettingBrandingTitle] = t
		}
		if b.WelcomeMarkdown != nil {
			if runes(*b.WelcomeMarkdown) > 20000 {
				f["branding.welcome_markdown"] = "must be at most 20000 characters"
			}
			set[store.SettingBrandingWelcome] = *b.WelcomeMarkdown // stored raw; the UI sanitizes
		}
		if b.WebClientURL.Set {
			if b.WebClientURL.Null || strings.TrimSpace(b.WebClientURL.V) == "" {
				del = append(del, store.SettingBrandingWebClientURL)
			} else {
				u := strings.TrimSpace(b.WebClientURL.V)
				if !validHTTPURL(u, false) {
					f["branding.web_client_url"] = "must be an absolute http(s) URL"
				}
				set[store.SettingBrandingWebClientURL] = u
			}
		}
		if b.Theme != nil {
			th := *b.Theme
			if fld, msg := th.normalize(); fld != "" {
				f["branding.theme."+fld] = msg
			}
			set[store.SettingBrandingTheme] = th
		}
		if b.OnboardingEnabled != nil {
			set[store.SettingBrandingOnboarding] = *b.OnboardingEnabled
		}
	}
	if in.Install != nil && in.Install.PublicScript != nil {
		set[SettingInstallPublicScript] = *in.Install.PublicScript
	}
	if in.MCP != nil && in.MCP.Mode != nil {
		m := strings.ToLower(strings.TrimSpace(*in.MCP.Mode))
		if !validMCPMode(m) {
			f["mcp.mode"] = "must be off, read, write or dangerous"
		}
		set[SettingMCPMode] = m
	}
	if p := in.APIDocs; p != nil && p.Mode != nil {
		m := strings.ToLower(strings.TrimSpace(*p.Mode))
		if !runtimecfg.ValidAPIDocs(m) {
			f["api_docs.mode"] = "must be auth, public or off"
		}
		set[runtimecfg.KeyAPIDocs] = m
	}
	if p := in.UpdateCheck; p != nil && p.Enabled != nil {
		set[runtimecfg.KeyUpdateCheck] = *p.Enabled
	}
	if p := in.WebClient; p != nil {
		if p.Enabled != nil {
			set[runtimecfg.KeyWebClientEnabled] = *p.Enabled
		}
		if p.AdminOnly != nil {
			set[runtimecfg.KeyWebClientAdminOnly] = *p.AdminOnly
		}
	}
	if p := in.ClientDownload; p != nil {
		if p.Enabled != nil {
			set[runtimecfg.KeyClientDownloads] = *p.Enabled
		}
		if p.Version != nil {
			v := strings.TrimSpace(*p.Version)
			if !runtimecfg.ValidClientVersion(v) {
				f["client_downloads.version"] = "must be empty (latest) or a release tag such as 1.4.6"
			}
			set[runtimecfg.KeyClientDownloadVersion] = v
		}
	}
	if p := in.ClientServers; p != nil {
		for _, c := range []struct {
			v         *string
			key, path string
		}{
			{p.IDServer, runtimecfg.KeyClientIDServer, "client_servers.id_server"},
			{p.RelayServer, runtimecfg.KeyClientRelayServer, "client_servers.relay_server"},
		} {
			if c.v == nil {
				continue
			}
			v := strings.TrimSpace(*c.v)
			if !runtimecfg.ValidClientServer(v) {
				f[c.path] = "must be empty (automatic) or host[:port], without a scheme"
			}
			set[c.key] = v
		}
	}
	var webhookSecrets []string // to hide in the logs once saved
	if p := in.Webhook; p != nil && (p.URL != nil || p.Secret.Set) {
		curURL, curSecret := a.d.rt().Webhook(ctx)
		wh := runtimecfg.Webhook{URL: curURL}
		if p.URL != nil {
			wh.URL = strings.TrimSpace(*p.URL)
			if wh.URL != "" && !validHTTPURL(wh.URL, false) {
				f["webhook.url"] = "must be empty (off) or an absolute http(s) URL"
			}
		}
		secret := curSecret
		if p.Secret.Set {
			secret = ""
			if !p.Secret.Null {
				secret = strings.TrimSpace(p.Secret.V)
			}
			if len(secret) > 256 {
				f["webhook.secret"] = "must be at most 256 characters"
			}
		}
		if secret != "" && len(f) == 0 {
			enc, err := a.d.rt().SealWebhookSecret(secret)
			if err != nil {
				a.fail500(w, r, "update settings", err)
				return
			}
			wh.SecretEnc = enc
		}
		set[runtimecfg.KeyWebhook] = wh
		webhookSecrets = append(webhook.URLSecrets(wh.URL), secret)
	}
	if p := in.Telegram; p != nil {
		if p.LoginEnabled != nil {
			set[SettingTelegramLoginEnabled] = *p.LoginEnabled
		}
		if p.OIDCEnabled != nil {
			set[SettingTelegramOIDCEnabled] = *p.OIDCEnabled
		}
		if p.OIDCClientID != nil || p.OIDCClientSecret.Set {
			curCID, curSecret := a.d.rt().TelegramOIDC(ctx)
			oidcCfg := runtimecfg.TelegramOIDC{ClientID: curCID}
			if p.OIDCClientID != nil {
				oidcCfg.ClientID = strings.TrimSpace(*p.OIDCClientID)
				if len(oidcCfg.ClientID) > 64 {
					f["telegram.oidc_client_id"] = "must be at most 64 characters"
				}
			}
			secret := curSecret
			if p.OIDCClientSecret.Set {
				secret = ""
				if !p.OIDCClientSecret.Null {
					secret = strings.TrimSpace(p.OIDCClientSecret.V)
				}
			}
			if secret != "" && len(f) == 0 {
				enc, err := a.d.rt().SealTelegramOIDCSecret(secret)
				if err != nil {
					a.fail500(w, r, "update settings", err)
					return
				}
				oidcCfg.SecretEnc = enc
				webhookSecrets = append(webhookSecrets, secret)
			}
			set[runtimecfg.KeyTelegramOIDC] = oidcCfg
		}
		if p.ProxyURL.Set {
			proxy := ""
			if !p.ProxyURL.Null {
				proxy = strings.TrimSpace(p.ProxyURL.V)
			}
			if !telegram.ValidProxyURL(proxy) {
				f["telegram.proxy_url"] = "must be an http, https, socks5 or socks5h URL"
			} else if proxy == "" {
				del = append(del, runtimecfg.KeyTelegramProxy)
			} else {
				set[runtimecfg.KeyTelegramProxy] = proxy
				webhookSecrets = append(webhookSecrets, proxy)
			}
		}
		if p.ChatID != nil || p.ThreadID != nil || p.BotToken.Set {
			curToken, curChat, curThread := a.d.rt().Telegram(ctx)
			tg := runtimecfg.Telegram{ChatID: curChat, ThreadID: curThread}
			if p.ChatID != nil {
				tg.ChatID = strings.TrimSpace(*p.ChatID)
				if tg.ChatID != "" && !config.TelegramChatIDRe.MatchString(tg.ChatID) {
					f["telegram.chat_id"] = "must be a numeric chat id (negative for groups) or @channel"
				}
			}
			if p.ThreadID != nil {
				tg.ThreadID = strings.TrimSpace(*p.ThreadID)
				if tg.ThreadID != "" && !config.TelegramThreadIDRe.MatchString(tg.ThreadID) {
					f["telegram.thread_id"] = "must be a numeric topic id"
				}
			}
			token := curToken
			if p.BotToken.Set {
				token = ""
				if !p.BotToken.Null {
					token = strings.TrimSpace(p.BotToken.V)
				}
				if token != "" && !config.TelegramBotTokenRe.MatchString(token) {
					f["telegram.bot_token"] = "not a bot token (123456:ABC... from @BotFather)"
				}
			}
			if token != "" && len(f) == 0 {
				enc, err := a.d.rt().SealTelegramToken(token)
				if err != nil {
					a.fail500(w, r, "update settings", err)
					return
				}
				tg.TokenEnc = enc
			}
			set[runtimecfg.KeyTelegram] = tg
			if token != "" {
				webhookSecrets = append(webhookSecrets, token)
			}
		}
	}
	if p := in.Monitoring; p != nil && p.MetricsPerDevice != nil {
		set[runtimecfg.KeyMetricsPerDevice] = *p.MetricsPerDevice
	}
	if p := in.Clients; p != nil && p.SysinfoPresets != nil {
		set[runtimecfg.KeySysinfoPresets] = *p.SysinfoPresets
	}
	if p := in.Agents; p != nil && p.AccessWindowsEnforce != nil {
		set[runtimecfg.KeyAgentWindowsEnforce] = *p.AccessWindowsEnforce
	}
	if p := in.Agents; p != nil && p.PersonalShareAPITokens != nil {
		set[runtimecfg.KeyPersonalShareAPITokens] = *p.PersonalShareAPITokens
	}
	if p := in.WOL; p != nil && p.Enabled != nil {
		set[runtimecfg.KeyWOLEnabled] = *p.Enabled
	}
	if p := in.WOL; p != nil && p.Networks != nil {
		v := strings.Join(strings.Fields(strings.ReplaceAll(*p.Networks, ",", " ")), ", ")
		if !runtimecfg.ValidWOLNetworks(v) {
			f["wol.networks"] = "must be empty (automatic) or IPv4 networks such as 192.168.1.0/24, comma separated"
		}
		set[runtimecfg.KeyWOLNetworks] = v
	}
	if p := in.Agents; p != nil && (p.WindowDefaultMinutes != nil || p.WindowMaxMinutes != nil) {
		def, mx := a.d.rt().AgentWindowMinutes(ctx)
		bad := "must be between " + strconv.Itoa(runtimecfg.WindowMinutesMin) + " and " + strconv.Itoa(runtimecfg.WindowMinutesMax)
		if v := p.WindowDefaultMinutes; v != nil {
			if def = *v; !runtimecfg.ValidWindowMinutes(def) {
				f["agents.access_window_default_minutes"] = bad
			}
			set[runtimecfg.KeyAgentWindowDefault] = def
		}
		if v := p.WindowMaxMinutes; v != nil {
			if mx = *v; !runtimecfg.ValidWindowMinutes(mx) {
				f["agents.access_window_max_minutes"] = bad
			}
			set[runtimecfg.KeyAgentWindowMax] = mx
		}
		if def > mx && f["agents.access_window_default_minutes"] == "" {
			f["agents.access_window_default_minutes"] = "must not exceed the longest window"
		}
	}
	if p := in.Logging; p != nil && p.Level != nil {
		l := strings.ToLower(strings.TrimSpace(*p.Level))
		if !runtimecfg.ValidLogLevel(l) {
			f["logging.level"] = "must be debug, info, warn or error"
		}
		set[runtimecfg.KeyLogLevel] = l
	}
	if sl := in.ShareLinks; sl != nil {
		if sl.Enabled != nil {
			set[SettingShareLinksEnabled] = *sl.Enabled
		}
		if sl.PageTitle != nil {
			t := strings.TrimSpace(*sl.PageTitle)
			if runes(t) > maxSharePageTitle || !validLabel(t) {
				f["share_links.page_title"] = "must be at most 80 characters of text"
			}
			set[SettingSharePageTitle] = t
		}
		if sl.Description != nil {
			d := strings.TrimSpace(strings.ReplaceAll(*sl.Description, "\r\n", "\n"))
			if runes(d) > maxShareDescription || !validLabel(strings.ReplaceAll(d, "\n", " ")) {
				f["share_links.description"] = "must be at most 500 characters of text"
			}
			set[SettingShareDescription] = d
		}
	}
	if au := in.Auth; au != nil {
		if au.PasswordLoginEnabled != nil {
			set[store.SettingPasswordLoginEnabled] = *au.PasswordLoginEnabled
		}
		if au.RequireAdmin2FA != nil {
			set[store.SettingRequireAdmin2FA] = *au.RequireAdmin2FA
		}
		if au.RequireEmail2FA != nil {
			set[mailauth.SettingRequireEmail2FA] = *au.RequireEmail2FA
		}
	}
	ints, _ := intSettings(a.d.Config)
	patches := in.intPatches()
	for _, is := range ints {
		v := patches[is.key]
		if v == nil {
			continue
		}
		if *v < is.min || *v > is.max {
			f[is.path] = "must be between " + strconv.Itoa(is.min) + " and " + strconv.Itoa(is.max)
		}
		set[is.key] = *v
	}
	if idle, abs := patches[store.SettingSessionIdleHours], patches[store.SettingSessionAbsoluteDays]; idle != nil || abs != nil {
		cur, err := a.loadSettings(ctx)
		if err != nil {
			a.fail500(w, r, "update settings", err)
			return
		}
		i, d := cur.Auth.SessionIdleHours, cur.Auth.SessionAbsoluteDays
		if idle != nil {
			i = *idle
		}
		if abs != nil {
			d = *abs
		}
		if i > d*24 {
			f["auth.session_idle_hours"] = "must not exceed the absolute session lifetime"
		}
	}
	if len(f) > 0 {
		validationFailed(w, "invalid settings", f)
		return
	}
	actor := CurrentUser(ctx).ID
	changes := diff{}
	err := a.d.Store.Tx(ctx, func(tx *store.Store) error {
		for k, v := range set {
			old, err := tx.Settings.GetRaw(ctx, k)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if err := tx.Settings.Set(ctx, k, v, &actor); err != nil {
				return err
			}
			if k == store.SettingBrandingWelcome || k == runtimecfg.KeyWebhook || k == runtimecfg.KeyTelegram || k == runtimecfg.KeyTelegramProxy || k == runtimecfg.KeyTelegramOIDC {
				changes[k] = "changed"
			} else {
				changes[k] = []any{rawOrNil(old), v}
			}
		}
		for _, k := range del {
			if err := tx.Settings.Delete(ctx, k); err != nil {
				return err
			}
			changes[k] = "cleared"
		}
		return nil
	})
	if err != nil {
		a.fail500(w, r, "update settings", err)
		return
	}
	if len(changes) > 0 {
		a.audit(ctx, r, "settings.update", "settings", "", map[string]any{"changes": changes})
	}
	if a.d.Logs != nil && len(webhookSecrets) > 0 {
		a.d.Logs.AddSecrets(webhookSecrets...)
	}
	if _, ok := set[runtimecfg.KeyLogLevel]; ok && a.d.ApplyLogLevel != nil {
		a.d.ApplyLogLevel(a.d.rt().LogLevel(ctx))
	}
	a.handleGetSettings(w, r)
}

func rawOrNil(b []byte) any {
	if b == nil {
		return nil
	}
	return string(b)
}

// ---- branding & logo ----

func (a *resources) branding(ctx context.Context) (brandingDTO, error) {
	st := a.d.Store.Settings
	title, err := store.GetOr(ctx, st, store.SettingBrandingTitle, DefaultBrandingTitle)
	if err != nil {
		return brandingDTO{}, err
	}
	if strings.TrimSpace(title) == "" {
		title = DefaultBrandingTitle
	}
	welcome, err := store.GetOr(ctx, st, store.SettingBrandingWelcome, "")
	if err != nil {
		return brandingDTO{}, err
	}
	web, err := store.GetOr[*string](ctx, st, store.SettingBrandingWebClientURL, nil)
	if err != nil {
		return brandingDTO{}, err
	}
	theme, err := loadTheme(ctx, st)
	if err != nil {
		return brandingDTO{}, err
	}
	onboarding, err := store.GetOr(ctx, st, store.SettingBrandingOnboarding, true)
	if err != nil {
		return brandingDTO{}, err
	}
	out := brandingDTO{Title: title, WelcomeMarkdown: welcome, WebClientURL: web, Theme: theme, OnboardingEnabled: onboarding}
	ok, sum, err := a.d.Store.Assets().Exists(ctx, store.AssetLogo)
	if err != nil {
		return brandingDTO{}, err
	}
	if ok {
		u := LogoPath + "?v=" + hex.EncodeToString(sum[:6])
		out.LogoURL = &u
	}
	okBg, sumBg, err := a.d.Store.Assets().Exists(ctx, store.AssetBackground)
	if err != nil {
		return brandingDTO{}, err
	}
	if okBg {
		u := BackgroundPath + "?v=" + hex.EncodeToString(sumBg[:6])
		out.BackgroundURL = &u
	}
	return out, nil
}

func (a *resources) handleBranding(w http.ResponseWriter, r *http.Request) {
	b, err := a.branding(r.Context())
	if err != nil {
		a.fail500(w, r, "branding", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, b)
}

func (a *resources) handleBrandingLogo(w http.ResponseWriter, r *http.Request) {
	a.serveBrandAsset(w, r, store.AssetLogo, "branding logo")
}

func (a *resources) handleBrandingBackground(w http.ResponseWriter, r *http.Request) {
	a.serveBrandAsset(w, r, store.AssetBackground, "branding background")
}

func (a *resources) serveBrandAsset(w http.ResponseWriter, r *http.Request, assetName, label string) {
	asset, err := a.d.Store.Assets().Get(r.Context(), assetName)
	if errors.Is(err, store.ErrNotFound) {
		httpx.NotFound(w, r)
		return
	}
	if err != nil {
		a.fail500(w, r, label, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", asset.ContentType)
	h.Set("Content-Length", strconv.Itoa(len(asset.Data)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Content-Disposition", "inline")
	h.Set("Cache-Control", "public, max-age=86400")
	h.Set("ETag", `"`+hex.EncodeToString(asset.SHA256[:12])+`"`)
	if match := r.Header.Get("If-None-Match"); match != "" && match == h.Get("ETag") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(asset.Data)
}

// sniffLogo returns the image type of data when it is a PNG, JPEG or WebP.
func sniffLogo(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return "image/png"
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		return "image/jpeg"
	case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return "image/webp"
	}
	return ""
}

func (a *resources) handleUploadLogo(w http.ResponseWriter, r *http.Request) {
	a.uploadBrandAsset(w, r, store.AssetLogo, "logo", "settings.logo_upload")
}

func (a *resources) handleUploadBackground(w http.ResponseWriter, r *http.Request) {
	a.uploadBrandAsset(w, r, store.AssetBackground, "background", "settings.background_upload")
}

func (a *resources) uploadBrandAsset(w http.ResponseWriter, r *http.Request, assetName, kind, auditAction string) {
	ctx := r.Context()
	declared, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		declared = ""
	}
	switch declared {
	case "image/png", "image/jpeg", "image/webp":
	case "image/svg+xml":
		validationFailed(w, "SVG images are not accepted", map[string]string{"content_type": "use PNG, JPEG or WebP"})
		return
	default:
		validationFailed(w, "unsupported "+kind+" type", map[string]string{"content_type": "must be image/png, image/jpeg or image/webp"})
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, store.MaxAssetBytes+1))
	if err != nil {
		badRequest(w, "could not read the upload")
		return
	}
	if len(data) == 0 || len(data) > store.MaxAssetBytes {
		validationFailed(w, kind+" must be 1 byte to 256 KiB", map[string]string{"body": "must be at most 256 KiB"})
		return
	}
	if got := sniffLogo(data); got != declared {
		validationFailed(w, "file content does not match the declared image type", map[string]string{"body": "not a valid " + declared})
		return
	}
	if declared != "image/webp" { // stdlib has no WebP decoder; the signature check above applies
		cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxLogoPixels || cfg.Height > maxLogoPixels {
			validationFailed(w, "invalid image", map[string]string{"body": "image is corrupt or larger than 4096x4096"})
			return
		}
	}
	actor := CurrentUser(ctx).ID
	asset := &store.Asset{Name: assetName, ContentType: declared, Data: data}
	if err := a.d.Store.Assets().Put(ctx, asset, &actor); err != nil {
		a.fail500(w, r, "upload "+kind, err)
		return
	}
	a.audit(ctx, r, auditAction, "settings", "", map[string]any{"content_type": declared, "bytes": len(data),
		"sha256": hex.EncodeToString(asset.SHA256)})
	a.handleBranding(w, r)
}

func (a *resources) handleDeleteLogo(w http.ResponseWriter, r *http.Request) {
	a.deleteBrandAsset(w, r, store.AssetLogo, "logo", "settings.logo_delete")
}

func (a *resources) handleDeleteBackground(w http.ResponseWriter, r *http.Request) {
	a.deleteBrandAsset(w, r, store.AssetBackground, "background", "settings.background_delete")
}

func (a *resources) deleteBrandAsset(w http.ResponseWriter, r *http.Request, assetName, kind, auditAction string) {
	ctx := r.Context()
	existed, err := a.d.Store.Assets().Delete(ctx, assetName)
	if err != nil {
		a.fail500(w, r, "delete "+kind, err)
		return
	}
	if existed {
		a.audit(ctx, r, auditAction, "settings", "", nil)
	}
	w.WriteHeader(http.StatusNoContent)
}

// TelegramSender sends one Telegram message (telegram.Service).
type TelegramSender interface {
	Send(ctx context.Context, token, chatID, threadID, text string) error
}

// handleTestTelegram sends a test message with the saved bot token and chat.
func (a *resources) handleTestTelegram(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if a.d.Telegram == nil {
		httpx.WriteError(w, http.StatusServiceUnavailable, "telegram_unavailable", "Telegram notifications are not available")
		return
	}
	rt := a.d.rt()
	token, chat, thread := rt.Telegram(ctx)
	if token == "" || chat == "" {
		conflict(w, "telegram_not_configured", "save a bot token and a chat id first")
		return
	}
	if err := a.d.Telegram.Send(ctx, token, chat, thread, telegram.TestMessage(rt.Config().Telegram.Locale)); err != nil {
		httpx.WriteError(w, http.StatusBadGateway, "telegram_failed", err.Error())
		return
	}
	a.audit(ctx, r, "settings.telegram_test", "settings", "", nil)
	w.WriteHeader(http.StatusNoContent)
}
