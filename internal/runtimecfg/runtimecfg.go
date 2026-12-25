// Package runtimecfg resolves the settings an admin can change in the panel
// while it runs. Each one has an RDPANEL_* variable (config.Config) that is
// only the default: once an admin saves the setting in the panel, the stored
// value wins. Values are read on every use, so a change takes effect without
// a restart. A store that cannot be read, or a stored value that is no longer
// valid, leaves the configured value in charge (never opening a feature the
// configuration keeps closed because of a database error).
package runtimecfg

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/bropines/rdpanel/internal/config"
	"github.com/bropines/rdpanel/internal/crypto"
	"github.com/bropines/rdpanel/internal/store"
	"github.com/bropines/rdpanel/internal/wol"
)

// Panel setting keys.
const (
	KeyAPIDocs               = "api_docs.mode"
	KeyUpdateCheck           = "update_check.enabled"
	KeyWebClientEnabled      = "web_client.enabled"
	KeyWebClientAdminOnly    = "web_client.admin_only"
	KeyClientDownloads       = "client_downloads.enabled"
	KeyClientDownloadVersion = "client_downloads.version"
	KeyWebhook               = "webhook"
	KeyTelegram              = "telegram"
	KeyTelegramProxy         = "telegram.proxy_url"
	KeyTelegramOIDC          = "telegram.oidc"
	KeyMetricsPerDevice      = "metrics.per_device"
	KeySysinfoPresets        = "clients.sysinfo_presets"
	KeyLogLevel              = "log.level"
	// KeyAgentWindowsEnforce turns agent access windows on for the service
	// accounts that have access_windows set (default off, no env).
	KeyAgentWindowsEnforce = "agents.access_windows_enforce"
	// KeyPersonalShareAPITokens lets the owner's write API token share the
	// owner's personal address book without a step-up (default off, no env).
	KeyPersonalShareAPITokens = "agents.personal_share_api_tokens"
	// KeyAgentWindowDefault / KeyAgentWindowMax: the access window length an
	// approval gets when it asks for none, and the longest it may ask for
	// (minutes, 1-1440; default 15 and 60, no env).
	KeyAgentWindowDefault = "agents.access_window_default_minutes"
	KeyAgentWindowMax     = "agents.access_window_max_minutes"
	// KeyClientIDServer / KeyClientRelayServer: the ID server and relay
	// (host[:port]) handed to RustDesk clients; "" falls back to
	// RDPANEL_CLIENT_ID_SERVER / RDPANEL_CLIENT_RELAY_SERVER, then to the
	// address derived from RDPANEL_PUBLIC_URL.
	KeyClientIDServer    = "client_servers.id_server"
	KeyClientRelayServer = "client_servers.relay_server"
	// KeyWOLEnabled turns Wake-on-LAN on (default off, no env); KeyWOLNetworks
	// are the LAN networks, "" falls back to RDPANEL_WOL_NETWORKS, then MASK.
	KeyWOLEnabled  = "wol.enabled"
	KeyWOLNetworks = "wol.networks"
)

// Webhook is the stored webhook setting. SecretEnc is sealed with
// crypto.WebhookSecretAD.
type Webhook struct {
	URL       string `json:"url"`
	SecretEnc []byte `json:"secret_enc,omitempty"`
}

// Telegram is the stored Telegram setting. TokenEnc is sealed with
// crypto.TelegramTokenAD.
type Telegram struct {
	ChatID   string `json:"chat_id"`
	ThreadID string `json:"thread_id,omitempty"`
	TokenEnc []byte `json:"token_enc,omitempty"`
}

// Runtime reads the runtime settings. A nil *Runtime, or one without a
// store, returns the configured values.
type Runtime struct {
	st   *store.Settings
	cfg  *config.Config
	aead *crypto.AEAD
}

// New returns a Runtime over the panel settings st with defaults from cfg;
// aead opens the stored webhook secret.
func New(st *store.Settings, cfg *config.Config, aead *crypto.AEAD) *Runtime {
	if cfg == nil {
		cfg = &config.Config{}
	}
	return &Runtime{st: st, cfg: cfg, aead: aead}
}

// Config is the process configuration (the defaults).
func (r *Runtime) Config() *config.Config {
	if r == nil || r.cfg == nil {
		return &config.Config{}
	}
	return r.cfg
}

func get[T any](ctx context.Context, r *Runtime, key string, def T, valid func(T) bool) T {
	if r == nil || r.st == nil {
		return def
	}
	v, err := store.GetOr(ctx, r.st, key, def)
	if err != nil || (valid != nil && !valid(v)) {
		return def
	}
	return v
}

// ValidAPIDocs reports whether m is an API docs mode.
func ValidAPIDocs(m string) bool {
	return m == config.APIDocsAuth || m == config.APIDocsPublic || m == config.APIDocsOff
}

// APIDocs is the interactive API docs mode: auth, public or off.
func (r *Runtime) APIDocs(ctx context.Context) string {
	def := r.Config().APIDocs
	if !ValidAPIDocs(def) {
		def = config.APIDocsAuth
	}
	return get(ctx, r, KeyAPIDocs, def, ValidAPIDocs)
}

// UpdateCheck reports whether the panel looks up new releases on GitHub.
func (r *Runtime) UpdateCheck(ctx context.Context) bool {
	return get(ctx, r, KeyUpdateCheck, r.Config().UpdateCheck, nil)
}

// WebClient reports whether the browser client is on and whether it is
// limited to admins.
func (r *Runtime) WebClient(ctx context.Context) (enabled, adminOnly bool) {
	c := r.Config().WebClient
	return get(ctx, r, KeyWebClientEnabled, c.Enabled, nil), get(ctx, r, KeyWebClientAdminOnly, c.AdminOnly, nil)
}

// WebClientAllowed reports whether a user (admin or not) may use the browser
// client.
func (r *Runtime) WebClientAllowed(ctx context.Context, admin bool) bool {
	on, adminOnly := r.WebClient(ctx)
	return on && (!adminOnly || admin)
}

// clientVersionRe matches RustDesk release tags (as config.clientVersionRe).
var clientVersionRe = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}$`)

// ValidClientVersion reports whether v is "" (latest) or a RustDesk release tag.
func ValidClientVersion(v string) bool { return v == "" || clientVersionRe.MatchString(v) }

// ClientDownloads reports whether the panel serves RustDesk installers and
// which release it pins ("" = the latest).
func (r *Runtime) ClientDownloads(ctx context.Context) (enabled bool, version string) {
	c := r.Config().ClientDownloads
	def := c.Version
	if !ValidClientVersion(def) {
		def = ""
	}
	return get(ctx, r, KeyClientDownloads, c.Enabled, nil), get(ctx, r, KeyClientDownloadVersion, def, ValidClientVersion)
}

// AgentWindowsEnforced reports whether agent access windows apply.
func (r *Runtime) AgentWindowsEnforced(ctx context.Context) bool {
	return get(ctx, r, KeyAgentWindowsEnforce, false, nil)
}

// PersonalShareAPITokens reports whether a write API token of the owner may
// share the owner's personal address book without a step-up confirmation.
func (r *Runtime) PersonalShareAPITokens(ctx context.Context) bool {
	return get(ctx, r, KeyPersonalShareAPITokens, false, nil)
}

// Access window lengths in minutes (agents.access_window_*_minutes).
const (
	WindowMinutesMin     = 1
	WindowMinutesMax     = 1440
	WindowDefaultMinutes = 15
	WindowMaxMinutes     = 60
)

// ValidWindowMinutes reports whether m is an allowed window length.
func ValidWindowMinutes(m int) bool { return m >= WindowMinutesMin && m <= WindowMinutesMax }

// AgentWindowMinutes returns the default and the longest access window, in
// minutes; the default never exceeds the longest.
func (r *Runtime) AgentWindowMinutes(ctx context.Context) (def, max int) {
	def = get(ctx, r, KeyAgentWindowDefault, WindowDefaultMinutes, ValidWindowMinutes)
	max = get(ctx, r, KeyAgentWindowMax, WindowMaxMinutes, ValidWindowMinutes)
	return min(def, max), max
}

// MetricsPerDevice reports whether /metrics exports one series per device.
func (r *Runtime) MetricsPerDevice(ctx context.Context) bool {
	return get(ctx, r, KeyMetricsPerDevice, r.Config().HTTP.MetricsPerDevice, nil)
}

// SysinfoPresets reports whether preset-* keys in client sysinfo assign
// devices.
func (r *Runtime) SysinfoPresets(ctx context.Context) bool {
	return get(ctx, r, KeySysinfoPresets, r.Config().Clients.SysinfoPresets, nil)
}

// ValidLogLevel reports whether l is a log level.
func ValidLogLevel(l string) bool { return l == "debug" || l == "info" || l == "warn" || l == "error" }

// LogLevel is the process log level: debug, info, warn or error.
func (r *Runtime) LogLevel(ctx context.Context) string {
	def := r.Config().Log.Level
	if !ValidLogLevel(def) {
		def = "info"
	}
	return get(ctx, r, KeyLogLevel, def, ValidLogLevel)
}

// WebhookFromConfig reports whether the webhook comes from RDPANEL_WEBHOOK_*
// (no panel setting saved yet).
func (r *Runtime) WebhookFromConfig(ctx context.Context) bool {
	if r == nil || r.st == nil {
		return true
	}
	_, err := r.st.GetRaw(ctx, KeyWebhook)
	return errors.Is(err, store.ErrNotFound)
}

// Webhook is the webhook URL ("" = off) and signing secret.
func (r *Runtime) Webhook(ctx context.Context) (url, secret string) {
	c := r.Config().Webhook
	if r.WebhookFromConfig(ctx) {
		return c.URL, c.Secret.Reveal()
	}
	w := get(ctx, r, KeyWebhook, Webhook{URL: c.URL}, nil)
	if len(w.SecretEnc) > 0 && r.aead != nil {
		if s, err := r.aead.OpenString(w.SecretEnc, crypto.WebhookSecretAD()); err == nil {
			secret = s
		}
	}
	return w.URL, secret
}

// SealWebhookSecret seals secret for Webhook.SecretEnc.
func (r *Runtime) SealWebhookSecret(secret string) ([]byte, error) {
	if r == nil || r.aead == nil {
		return nil, errors.New("runtimecfg: no AEAD key for the webhook secret")
	}
	return r.aead.SealString(secret, crypto.WebhookSecretAD())
}

// TelegramFromConfig reports whether Telegram comes from RDPANEL_TELEGRAM_*
// (no panel setting saved yet).
func (r *Runtime) TelegramFromConfig(ctx context.Context) bool {
	if r == nil || r.st == nil {
		return true
	}
	_, err := r.st.GetRaw(ctx, KeyTelegram)
	return errors.Is(err, store.ErrNotFound)
}

// Telegram is the bot token and chat id (either "" = off) and the topic of
// a forum group ("" = none).
func (r *Runtime) Telegram(ctx context.Context) (token, chatID, threadID string) {
	c := r.Config().Telegram
	if r.TelegramFromConfig(ctx) {
		return c.BotToken.Reveal(), c.ChatID, c.ThreadID
	}
	t := get(ctx, r, KeyTelegram, Telegram{ChatID: c.ChatID, ThreadID: c.ThreadID}, nil)
	if len(t.TokenEnc) > 0 && r.aead != nil {
		if s, err := r.aead.OpenString(t.TokenEnc, crypto.TelegramTokenAD()); err == nil {
			token = s
		}
	}
	return token, t.ChatID, t.ThreadID
}

// SealTelegramToken seals token for Telegram.TokenEnc.
func (r *Runtime) SealTelegramToken(token string) ([]byte, error) {
	if r == nil || r.aead == nil {
		return nil, errors.New("runtimecfg: no AEAD key for the Telegram bot token")
	}
	return r.aead.SealString(token, crypto.TelegramTokenAD())
}

// TelegramOIDC is the stored Telegram OpenID Connect configuration
// (https://oauth.telegram.org). SecretEnc is sealed with the AEAD key.
type TelegramOIDC struct {
	ClientID  string `json:"client_id,omitempty"`
	SecretEnc []byte `json:"secret_enc,omitempty"`
}

// TelegramOIDC returns the configured Telegram OIDC client ID ("" = derive from
// bot_token) and client secret.
func (r *Runtime) TelegramOIDC(ctx context.Context) (clientID, clientSecret string) {
	if r == nil || r.st == nil {
		return "", ""
	}
	t := get(ctx, r, KeyTelegramOIDC, TelegramOIDC{}, nil)
	if len(t.SecretEnc) > 0 && r.aead != nil {
		if s, err := r.aead.OpenString(t.SecretEnc, crypto.TelegramTokenAD()); err == nil {
			clientSecret = s
		}
	}
	return strings.TrimSpace(t.ClientID), clientSecret
}

// SealTelegramOIDCSecret seals secret for TelegramOIDC.SecretEnc.
func (r *Runtime) SealTelegramOIDCSecret(secret string) ([]byte, error) {
	if r == nil || r.aead == nil {
		return nil, errors.New("runtimecfg: no AEAD key for the Telegram OIDC client secret")
	}
	return r.aead.SealString(secret, crypto.TelegramTokenAD())
}

// TelegramProxy returns the configured Telegram proxy URL (panel setting, else
// RDPANEL_TELEGRAM_PROXY; "" = direct).
func (r *Runtime) TelegramProxy(ctx context.Context) string {
	c := r.Config().Telegram.Proxy.Reveal()
	if r == nil || r.st == nil {
		return c
	}
	v, err := store.GetOr(ctx, r.st, KeyTelegramProxy, c)
	if err != nil {
		return c
	}
	return v
}

// ValidClientServer reports whether s is "" (automatic) or host[:port].
func ValidClientServer(s string) bool { return s == "" || config.ValidHostPort(s) }

// ClientServers returns the ID server and relay overrides handed to RustDesk
// clients: the panel setting, else the configuration; "" means derived.
func (r *Runtime) ClientServers(ctx context.Context) (id, relay string) {
	c := r.Config().HBBS
	id = get(ctx, r, KeyClientIDServer, "", ValidClientServer)
	if id == "" && config.ValidHostPort(c.ClientIDServer) {
		id = c.ClientIDServer
	}
	relay = get(ctx, r, KeyClientRelayServer, "", ValidClientServer)
	if relay == "" && config.ValidHostPort(c.ClientRelayServer) {
		relay = c.ClientRelayServer
	}
	return id, relay
}

// WOLEnabled reports whether Wake-on-LAN is on.
func (r *Runtime) WOLEnabled(ctx context.Context) bool {
	return get(ctx, r, KeyWOLEnabled, false, nil)
}

// ValidWOLNetworks reports whether s is "" (configured default) or a list of
// IPv4 CIDRs.
func ValidWOLNetworks(s string) bool {
	_, err := wol.ParseNetworks(s)
	return err == nil
}

// WOLNetworksSetting returns the stored override ("" = the configured value).
func (r *Runtime) WOLNetworksSetting(ctx context.Context) string {
	return get(ctx, r, KeyWOLNetworks, "", ValidWOLNetworks)
}

// WOLNetworks returns the LAN networks for Wake-on-LAN: the panel setting,
// else the configuration (RDPANEL_WOL_NETWORKS, then MASK). Nil means none.
func (r *Runtime) WOLNetworks(ctx context.Context) wol.Networks {
	s := r.WOLNetworksSetting(ctx)
	if s == "" {
		s = r.Config().HBBS.WOLNetworks
	}
	ns, err := wol.ParseNetworks(s)
	if err != nil {
		return nil
	}
	return ns
}
