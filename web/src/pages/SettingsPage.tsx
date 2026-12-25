import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bell,
  Clock,
  DatabaseBackup,
  Download,
  FolderTree,
  GraduationCap,
  ImageUp,
  Lock,
  Mail,
  Palette,
  RotateCcw,
  Save,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Controller, useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { z } from "zod";

import { saveBlob } from "@/api/client";
import { aboutQuery, backupApi, dashboardApi, settingsApi, type BackupBundle, type PanelSettings, type PanelSettingsPatch } from "@/api/system";
import { ConfirmDialog, CopyButton, ErrorState, Field, Markdown, PageHeader, useToastError } from "@/components";
import { TelegramIcon } from "@/components/TelegramIcon";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Segmented, Skeleton, Switch, Tabs, TabsContent, TabsList, TabsTrigger, Textarea } from "@/components/ui/misc";
import { KIT_ACCENTS, KIT_PALETTES, type BrandTheme } from "@/lib/brand-theme";
import { startOnboarding } from "@/lib/onboarding";
import { displayName, meQuery, useMe } from "@/lib/session";
import { cn } from "@/lib/utils";
import { isHostPort, isIPv4Cidr } from "@/lib/validate";
import { EmailSettingsCard } from "@/pages/EmailSettingsCard";
import { LDAPSettingsCard } from "@/pages/LDAPSettingsCard";

const int = (min: number, max = Number.MAX_SAFE_INTEGER) =>
  z
    .string()
    .trim()
    .superRefine((v, ctx) => {
      if (!/^\d+$/.test(v)) ctx.addIssue({ code: "custom", message: "validation.integer" });
      else if (Number(v) < min || Number(v) > max) ctx.addIssue({ code: "custom", message: "validation.range" });
    });

const httpUrl = z
  .string()
  .trim()
  .refine((v) => {
    if (!v) return true;
    try {
      const u = new URL(v);
      return (u.protocol === "https:" || u.protocol === "http:") && !u.search && !u.hash;
    } catch {
      return false;
    }
  }, "settings.urlInvalid");

const webhookUrl = z
  .string()
  .trim()
  .refine((v) => {
    if (!v) return true;
    try {
      const u = new URL(v);
      return u.protocol === "https:" || u.protocol === "http:";
    } catch {
      return false;
    }
  }, "settings.urlInvalid");

/** Telegram chat: a numeric id (negative for groups) or @channel. Exported for tests. */
export const TELEGRAM_CHAT_RE = /^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$/;
/** Telegram topic of a forum group (message_thread_id). Exported for tests. */
export const TELEGRAM_THREAD_RE = /^[1-9][0-9]{0,9}$/;
/** A bot token from @BotFather. */
export const TELEGRAM_TOKEN_RE = /^[0-9]{3,20}:[A-Za-z0-9_-]{30,64}$/;

const telegramProxyUrl = z
  .string()
  .trim()
  .refine((v) => {
    if (!v) return true;
    try {
      const u = new URL(v);
      return ["http:", "https:", "socks5:", "socks5h:"].includes(u.protocol) && !!u.hostname;
    } catch {
      return false;
    }
  }, "settings.rt.telegramProxyInvalid");

const hexColor = z
  .string()
  .trim()
  .refine((v) => v === "" || /^#[0-9a-fA-F]{6}$/.test(v), "settings.theme.colorInvalid");

export const settingsSchema = z.object({
  theme_preset: z.enum(["rustdesk", "shadcn"]),
  theme_accent: hexColor,
  theme_background_light: hexColor,
  theme_background_dark: hexColor,
  onboarding_enabled: z.boolean(),
  web_client_url: httpUrl,
  title: z.string().trim().min(1, "validation.required").max(64, "validation.tooLong"),
  welcome_markdown: z.string().max(20000, "validation.tooLong"),
  share_links_enabled: z.boolean(),
  install_public_script: z.boolean(),
  mcp_mode: z.enum(["off", "read", "write", "dangerous"]),
  api_docs_mode: z.enum(["auth", "public", "off"]),
  update_check: z.boolean(),
  web_client_enabled: z.boolean(),
  web_client_admin_only: z.boolean(),
  client_id_server: z.string().trim().refine((v) => !v || isHostPort(v), "settings.clientServers.invalid"),
  client_relay_server: z.string().trim().refine((v) => !v || isHostPort(v), "settings.clientServers.invalid"),
  client_downloads_enabled: z.boolean(),
  client_downloads_version: z
    .string()
    .trim()
    .refine((v) => v === "" || /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(v), "settings.rt.versionInvalid"),
  sysinfo_presets: z.boolean(),
  access_windows_enforce: z.boolean(),
  personal_share_api_tokens: z.boolean(),
  access_window_default_minutes: int(1, 1440),
  access_window_max_minutes: int(1, 1440),
  wol_enabled: z.boolean(),
  wol_networks: z
    .string()
    .trim()
    .refine((v) => v === "" || v.split(/[\s,;]+/).filter(Boolean).every(isIPv4Cidr), "settings.wol.networksInvalid"),
  metrics_per_device: z.boolean(),
  log_level: z.enum(["debug", "info", "warn", "error"]),
  webhook_url: webhookUrl,
  webhook_secret: z.string().max(256, "validation.tooLong"),
  webhook_secret_clear: z.boolean(),
  telegram_chat_id: z.string().trim().refine((v) => !v || TELEGRAM_CHAT_RE.test(v), "settings.rt.telegramChatInvalid"),
  telegram_thread_id: z.string().trim().refine((v) => !v || TELEGRAM_THREAD_RE.test(v), "settings.rt.telegramThreadInvalid"),
  telegram_token: z.string().trim().refine((v) => !v || TELEGRAM_TOKEN_RE.test(v), "settings.rt.telegramTokenInvalid"),
  telegram_token_clear: z.boolean(),
  telegram_login_enabled: z.boolean(),
  telegram_proxy_url: telegramProxyUrl,
  telegram_proxy_url_clear: z.boolean(),
  telegram_oidc_enabled: z.boolean(),
  telegram_oidc_client_id: z.string().trim().max(64),
  telegram_oidc_client_secret: z.string().trim(),
  telegram_oidc_client_secret_clear: z.boolean(),
  share_page_title: z.string().trim().max(80, "validation.tooLong"),
  share_description: z.string().max(500, "validation.tooLong"),
  password_login_enabled: z.boolean(),
  require_admin_2fa: z.boolean(),
  require_email_2fa: z.boolean(),
  session_idle_hours: int(1, 720),
  session_absolute_days: int(1, 365),
  client_token_lifetime_hours: int(1, 87600),
  login_events_days: int(0),
  connection_audits_days: int(0),
  file_transfer_audits_days: int(0),
  alarm_audits_days: int(0),
  admin_audit_days: int(0),
  punch_requests_days: int(0),
  agent_audit_days: int(0),
}).superRefine((v, ctx) => {
  const def = Number(v.access_window_default_minutes);
  const max = Number(v.access_window_max_minutes);
  if (def > 0 && max > 0 && def > max) {
    ctx.addIssue({ code: "custom", path: ["access_window_default_minutes"], message: "settings.rt.windowDefaultTooLong" });
  }
});
export type SettingsValues = z.infer<typeof settingsSchema>;

const RETENTION = [
  "login_events_days",
  "connection_audits_days",
  "file_transfer_audits_days",
  "alarm_audits_days",
  "admin_audit_days",
  "punch_requests_days",
  "agent_audit_days",
] as const;

function toValues(s: PanelSettings): SettingsValues {
  return {
    theme_preset: s.branding.theme.preset,
    theme_accent: s.branding.theme.accent ?? "",
    theme_background_light: s.branding.theme.background_light ?? "",
    theme_background_dark: s.branding.theme.background_dark ?? "",
    onboarding_enabled: s.branding.onboarding_enabled,
    web_client_url: s.branding.web_client_url ?? "",
    title: s.branding.title,
    welcome_markdown: s.branding.welcome_markdown,
    share_links_enabled: s.share_links.enabled,
    install_public_script: s.install.public_script,
    mcp_mode: s.mcp.mode,
    api_docs_mode: s.api_docs.mode,
    update_check: s.update_check.enabled,
    web_client_enabled: s.web_client.enabled,
    web_client_admin_only: s.web_client.admin_only,
    client_id_server: s.client_servers.id_server,
    client_relay_server: s.client_servers.relay_server,
    client_downloads_enabled: s.client_downloads.enabled,
    client_downloads_version: s.client_downloads.version,
    sysinfo_presets: s.clients.sysinfo_presets,
    access_windows_enforce: s.agents.access_windows_enforce,
    personal_share_api_tokens: s.agents.personal_share_api_tokens,
    access_window_default_minutes: String(s.agents.access_window_default_minutes),
    access_window_max_minutes: String(s.agents.access_window_max_minutes),
    wol_enabled: s.wol.enabled,
    wol_networks: s.wol.networks,
    metrics_per_device: s.monitoring.metrics_per_device,
    log_level: s.logging.level,
    webhook_url: s.webhook.url,
    webhook_secret: "",
    webhook_secret_clear: false,
    telegram_chat_id: s.telegram.chat_id,
    telegram_thread_id: s.telegram.thread_id,
    telegram_token: "",
    telegram_token_clear: false,
    telegram_login_enabled: s.telegram.login_enabled,
    telegram_proxy_url: "",
    telegram_proxy_url_clear: false,
    telegram_oidc_enabled: s.telegram.oidc_enabled,
    telegram_oidc_client_id: s.telegram.oidc_client_id,
    telegram_oidc_client_secret: "",
    telegram_oidc_client_secret_clear: false,
    share_page_title: s.share_links.page_title,
    share_description: s.share_links.description,
    password_login_enabled: s.auth.password_login_enabled,
    require_admin_2fa: s.auth.require_admin_2fa,
    require_email_2fa: s.auth.require_email_2fa,
    session_idle_hours: String(s.auth.session_idle_hours),
    session_absolute_days: String(s.auth.session_absolute_days),
    client_token_lifetime_hours: String(s.auth.client_token_lifetime_hours),
    ...Object.fromEntries(RETENTION.map((k) => [k, String(s.retention[k])])),
  } as SettingsValues;
}

/**
 * Form values → PATCH body. public_url, admin_url, trusted_proxies and rate
 * limits are configuration (environment) values and never sent. Exported for tests.
 */
export function toPatch(v: SettingsValues): PanelSettingsPatch {
  return {
    branding: {
      title: v.title.trim(),
      welcome_markdown: v.welcome_markdown,
      web_client_url: v.web_client_url.trim() || null,
      theme: themeOf(v),
      onboarding_enabled: v.onboarding_enabled,
    },
    install: { public_script: v.install_public_script },
    mcp: { mode: v.mcp_mode },
    api_docs: { mode: v.api_docs_mode },
    update_check: { enabled: v.update_check },
    web_client: { enabled: v.web_client_enabled, admin_only: v.web_client_admin_only },
    client_downloads: { enabled: v.client_downloads_enabled, version: v.client_downloads_version.trim() },
    client_servers: { id_server: v.client_id_server.trim(), relay_server: v.client_relay_server.trim() },
    clients: { sysinfo_presets: v.sysinfo_presets },
    agents: {
      access_windows_enforce: v.access_windows_enforce,
      personal_share_api_tokens: v.personal_share_api_tokens,
      access_window_default_minutes: Number(v.access_window_default_minutes),
      access_window_max_minutes: Number(v.access_window_max_minutes),
    },
    wol: { enabled: v.wol_enabled, networks: v.wol_networks.trim() },
    monitoring: { metrics_per_device: v.metrics_per_device },
    logging: { level: v.log_level },
    // The secret is write-only: sent only when typed in or removed.
    webhook: {
      url: v.webhook_url.trim(),
      ...(v.webhook_secret_clear ? { secret: null } : v.webhook_secret.trim() ? { secret: v.webhook_secret.trim() } : {}),
    },
    telegram: {
      chat_id: v.telegram_chat_id.trim(),
      thread_id: v.telegram_thread_id.trim(),
      login_enabled: v.telegram_login_enabled,
      oidc_enabled: v.telegram_oidc_enabled,
      oidc_client_id: v.telegram_oidc_client_id.trim(),
      ...(v.telegram_token_clear ? { bot_token: null } : v.telegram_token.trim() ? { bot_token: v.telegram_token.trim() } : {}),
      ...(v.telegram_proxy_url_clear ? { proxy_url: null } : v.telegram_proxy_url.trim() ? { proxy_url: v.telegram_proxy_url.trim() } : {}),
      ...(v.telegram_oidc_client_secret_clear
        ? { oidc_client_secret: null }
        : v.telegram_oidc_client_secret.trim()
          ? { oidc_client_secret: v.telegram_oidc_client_secret.trim() }
          : {}),
    },
    share_links: { enabled: v.share_links_enabled, page_title: v.share_page_title.trim(), description: v.share_description.trim() },
    auth: {
      password_login_enabled: v.password_login_enabled,
      require_admin_2fa: v.require_admin_2fa,
      require_email_2fa: v.require_email_2fa,
      session_idle_hours: Number(v.session_idle_hours),
      session_absolute_days: Number(v.session_absolute_days),
      client_token_lifetime_hours: Number(v.client_token_lifetime_hours),
    },
    retention: Object.fromEntries(RETENTION.map((k) => [k, Number(v[k])])),
  };
}

/** The theme part of the form as the API shape. Exported for tests. */
export function themeOf(v: Pick<SettingsValues, "theme_preset" | "theme_accent" | "theme_background_light" | "theme_background_dark">): BrandTheme {
  const c = (x: string | undefined) => (x?.trim() ? x.trim().toLowerCase() : null);
  return { preset: v.theme_preset, accent: c(v.theme_accent), background_light: c(v.theme_background_light), background_dark: c(v.theme_background_dark) };
}

const PRESET_SWATCHES: Record<BrandTheme["preset"], { light: string[]; dark: string[] }> = {
  rustdesk: { light: ["#ffffff", "#efeff2", "#0071ff"], dark: ["#18191e", "#24252b", "#0071ff"] },
  shadcn: { light: ["#ffffff", "#f4f4f5", "#2563eb"], dark: ["#09090b", "#27272a", "#3b82f6"] },
};

function Swatches({ colors }: { colors: string[] }) {
  return (
    <span className="inline-flex overflow-hidden rounded-sm ring-1 ring-black/10 dark:ring-white/15" aria-hidden>
      {colors.map((c) => (
        <span key={c} className="h-3.5 w-2.5" style={{ background: c }} />
      ))}
    </span>
  );
}

/** A colour picker with a hex field; empty = the preset's colour. */
function ColorField({
  id,
  label,
  value,
  onChange,
  placeholder,
  error,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  error?: string;
}) {
  const { t } = useTranslation();
  const valid = /^#[0-9a-fA-F]{6}$/.test(value);
  return (
    <Field label={label} htmlFor={id} error={error}>
      <div className="flex items-center gap-2">
        <label
          className={cn("relative h-9 w-9 shrink-0 cursor-pointer overflow-hidden rounded-md border shadow-sm", !valid && "border-dashed")}
          style={{ background: valid ? value : placeholder }}
          title={t("settings.theme.pick")}
        >
          <input
            type="color"
            className="absolute inset-0 cursor-pointer opacity-0"
            value={valid ? value.toLowerCase() : placeholder}
            onChange={(e) => onChange(e.target.value)}
            aria-label={label}
          />
        </label>
        <Input id={id} className="max-w-[9rem] font-mono" placeholder={placeholder} value={value} maxLength={7} onChange={(e) => onChange(e.target.value)} />
        {value && (
          <Button type="button" variant="ghost" size="icon" className="h-8 w-8" onClick={() => onChange("")} aria-label={t("settings.theme.reset")} title={t("settings.theme.reset")}>
            <X />
          </Button>
        )}
      </div>
    </Field>
  );
}

/** Host name of a URL ("" when it is not one). */
function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

function Section({ title, description, children }: { title: string; description?: string; children: ReactNode }) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base">{title}</CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent className="space-y-4">{children}</CardContent>
    </Card>
  );
}

function SwitchRow({ id, label, hint, control }: { id: string; label: string; hint?: string; control: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 rounded-md border px-3 py-2.5">
      <div>
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
      </div>
      {control}
    </div>
  );
}

/** A value that comes from the server configuration (read-only in the UI). */
function ConfigValue({ label, env, children }: { label: string; env: string; children: ReactNode }) {
  const { t } = useTranslation();
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
        {label}
        <Badge variant="outline" className="gap-1 font-normal text-muted-foreground">
          <Lock className="h-3 w-3" />
          {t("settings.fromConfig", { env })}
        </Badge>
      </div>
      <div className="rounded-md border bg-muted/40 px-3 py-2 font-mono text-sm">{children}</div>
    </div>
  );
}

function BrandAssetUploader({ kind, hasAsset }: { kind: "logo" | "background"; hasAsset: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toastError = useToastError();
  const input = useRef<HTMLInputElement>(null);
  const branding = useQuery({ queryKey: ["branding"], queryFn: dashboardApi.branding });
  const isBg = kind === "background";
  const previewUrl = isBg ? branding.data?.background_url : branding.data?.logo_url;
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["branding"] });
    void qc.invalidateQueries({ queryKey: ["settings"] });
  };
  const upload = useMutation({
    mutationFn: (f: File) => (isBg ? settingsApi.uploadBackground(f) : settingsApi.uploadLogo(f)),
    onSuccess: () => {
      toast.success(t(isBg ? "settings.backgroundUploaded" : "settings.logoUploaded"));
      refresh();
    },
    onError: toastError,
  });
  const remove = useMutation({
    mutationFn: () => (isBg ? settingsApi.deleteBackground() : settingsApi.deleteLogo()),
    onSuccess: refresh,
    onError: toastError,
  });
  return (
    <div className="flex flex-wrap items-center gap-3">
      <div
        className={cn(
          "flex items-center justify-center overflow-hidden rounded-md border bg-muted",
          isBg ? "h-14 w-24" : "h-14 w-14",
        )}
      >
        {previewUrl ? (
          <img src={previewUrl} alt="" className={cn("h-full w-full", isBg ? "object-cover" : "object-contain")} />
        ) : (
          <ImageUp className="h-5 w-5 text-muted-foreground" />
        )}
      </div>
      <input
        ref={input}
        type="file"
        accept="image/png,image/jpeg,image/webp"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = "";
          if (!f) return;
          if (f.size > 256 * 1024) return void toast.error(t("settings.logoTooBig"));
          if (!["image/png", "image/jpeg", "image/webp"].includes(f.type)) return void toast.error(t("settings.logoType"));
          upload.mutate(f);
        }}
      />
      <Button type="button" variant="outline" size="sm" onClick={() => input.current?.click()} disabled={upload.isPending}>
        <ImageUp />
        {t(isBg ? "settings.uploadBackground" : "settings.uploadLogo")}
      </Button>
      {hasAsset && (
        <Button type="button" variant="ghost" size="sm" onClick={() => remove.mutate()} disabled={remove.isPending}>
          <Trash2 />
          {t(isBg ? "settings.removeBackground" : "settings.removeLogo")}
        </Button>
      )}
      <p className="w-full text-xs text-muted-foreground">{t(isBg ? "settings.backgroundHint" : "settings.logoHint")}</p>
    </div>
  );
}

/** Settings → Telegram: bot credentials/proxy, alert chat + test message, and Telegram Login Widget. */
function TelegramFields({ form, settings }: { form: ReturnType<typeof useForm<SettingsValues>>; settings: PanelSettings }) {
  const { t } = useTranslation();
  const toastError = useToastError();
  const errors = form.formState.errors;
  const msg = (k: "telegram_chat_id" | "telegram_thread_id" | "telegram_token" | "telegram_proxy_url") =>
    errors[k]?.message ? t(errors[k]!.message!) : undefined;
  const test = useMutation({
    mutationFn: settingsApi.testTelegram,
    onSuccess: () => toast.success(t("settings.rt.telegramTestSent")),
    onError: toastError,
  });
  const saved = settings.telegram;
  const dirty =
    !!form.formState.dirtyFields.telegram_chat_id ||
    !!form.formState.dirtyFields.telegram_thread_id ||
    !!form.watch("telegram_token") ||
    form.watch("telegram_token_clear") ||
    !!form.watch("telegram_proxy_url") ||
    form.watch("telegram_proxy_url_clear");
  const testDisabledReason = !saved.has_token
    ? t("settings.rt.telegramNeedToken")
    : !saved.chat_id
      ? t("settings.rt.telegramNeedChat")
      : dirty
        ? t("settings.rt.telegramSaveFirst")
        : undefined;
  const domain = typeof window !== "undefined" ? window.location.host : "";
  const callbackUrl =
    typeof window !== "undefined"
      ? `${window.location.origin}/api/v1/admin/auth/telegram/oidc/callback`
      : "/api/v1/admin/auth/telegram/oidc/callback";

  return (
    <Section title={t("settings.rt.telegramSection")} description={t("settings.rt.telegramSectionHint")}>
      <div className="space-y-3 rounded-lg bg-muted/35 p-4">
        <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{t("settings.rt.telegramBotGroup")}</p>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={t("settings.rt.telegramToken")} htmlFor="s-telegram_token" error={msg("telegram_token")} hint={t("settings.rt.telegramTokenHint")}>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                id="s-telegram_token"
                type="password"
                autoComplete="off"
                className="max-w-72"
                placeholder={saved.has_token && !form.watch("telegram_token_clear") ? t("settings.rt.webhookSecretSet") : "123456:ABC..."}
                disabled={form.watch("telegram_token_clear")}
                {...form.register("telegram_token")}
              />
              {saved.has_token && (
                <Controller
                  control={form.control}
                  name="telegram_token_clear"
                  render={({ field }) => (
                    <label className="flex items-center gap-2 text-xs text-muted-foreground">
                      <Switch checked={field.value} onCheckedChange={field.onChange} />
                      {t("settings.rt.webhookSecretClear")}
                    </label>
                  )}
                />
              )}
            </div>
          </Field>
          <Field label={t("settings.rt.telegramProxy")} htmlFor="s-telegram_proxy_url" error={msg("telegram_proxy_url")} hint={t("settings.rt.telegramProxyHint")}>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                id="s-telegram_proxy_url"
                autoComplete="off"
                spellCheck={false}
                className="max-w-80 font-mono text-xs"
                placeholder={saved.proxy_url && !form.watch("telegram_proxy_url_clear") ? saved.proxy_url : "socks5://127.0.0.1:1080"}
                disabled={form.watch("telegram_proxy_url_clear")}
                {...form.register("telegram_proxy_url")}
              />
              {saved.proxy_url && (
                <Controller
                  control={form.control}
                  name="telegram_proxy_url_clear"
                  render={({ field }) => (
                    <label className="flex items-center gap-2 text-xs text-muted-foreground">
                      <Switch checked={field.value} onCheckedChange={field.onChange} />
                      {t("settings.rt.webhookSecretClear")}
                    </label>
                  )}
                />
              )}
            </div>
          </Field>
        </div>
      </div>

      <div className="space-y-3 rounded-lg bg-muted/35 p-4">
        <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{t("settings.rt.telegramAlertsGroup")}</p>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={t("settings.rt.telegramChat")} htmlFor="s-telegram_chat_id" error={msg("telegram_chat_id")} hint={t("settings.rt.telegramChatHint")}>
            <div className="flex flex-wrap items-center gap-2">
              <Input id="s-telegram_chat_id" className="max-w-72" placeholder="-1001234567890" {...form.register("telegram_chat_id")} />
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={!!testDisabledReason || test.isPending}
                title={testDisabledReason}
                onClick={() => test.mutate()}
              >
                {t("settings.rt.telegramTest")}
              </Button>
              {testDisabledReason && <span className="text-xs text-muted-foreground">{testDisabledReason}</span>}
            </div>
          </Field>
          <Field
            label={t("settings.rt.telegramThread")}
            htmlFor="s-telegram_thread_id"
            error={msg("telegram_thread_id")}
            hint={t("settings.rt.telegramThreadHint")}
          >
            <Input id="s-telegram_thread_id" className="max-w-72" inputMode="numeric" placeholder="42" {...form.register("telegram_thread_id")} />
          </Field>
        </div>
      </div>

      <div className="space-y-3 rounded-lg bg-muted/35 p-4">
        <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{t("settings.rt.telegramLoginGroup")}</p>
        <SwitchRow
          id="s-telegram_login_enabled"
          label={t("settings.rt.telegramLoginEnabled")}
          hint={t("settings.rt.telegramLoginEnabledHint")}
          control={
            <Controller
              control={form.control}
              name="telegram_login_enabled"
              render={({ field }) => <Switch id="s-telegram_login_enabled" checked={field.value} onCheckedChange={field.onChange} />}
            />
          }
        />
        {domain && <p className="text-xs text-muted-foreground">{t("settings.rt.telegramLoginDomainHint", { domain })}</p>}
      </div>

      <div className="space-y-3 rounded-lg bg-muted/35 p-4">
        <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{t("settings.rt.telegramOidcGroup")}</p>
        <SwitchRow
          id="s-telegram_oidc_enabled"
          label={t("settings.rt.telegramOidcEnabled")}
          hint={t("settings.rt.telegramOidcEnabledHint")}
          control={
            <Controller
              control={form.control}
              name="telegram_oidc_enabled"
              render={({ field }) => <Switch id="s-telegram_oidc_enabled" checked={field.value} onCheckedChange={field.onChange} />}
            />
          }
        />
        <div className="grid gap-4 md:grid-cols-2">
          <Field
            label={t("settings.rt.telegramOidcClientId")}
            htmlFor="s-telegram_oidc_client_id"
            hint={t("settings.rt.telegramOidcClientIdHint")}
          >
            <Input
              id="s-telegram_oidc_client_id"
              className="max-w-72 font-mono text-xs"
              placeholder={t("settings.rt.telegramOidcClientIdAuto")}
              {...form.register("telegram_oidc_client_id")}
            />
          </Field>
          <Field
            label={t("settings.rt.telegramOidcSecret")}
            htmlFor="s-telegram_oidc_client_secret"
            hint={t("settings.rt.telegramOidcSecretHint")}
          >
            <div className="flex flex-wrap items-center gap-2">
              <Input
                id="s-telegram_oidc_client_secret"
                type="password"
                autoComplete="off"
                className="max-w-72"
                placeholder={saved.oidc_has_secret && !form.watch("telegram_oidc_client_secret_clear") ? t("settings.rt.webhookSecretSet") : ""}
                disabled={form.watch("telegram_oidc_client_secret_clear")}
                {...form.register("telegram_oidc_client_secret")}
              />
              {saved.oidc_has_secret && (
                <Controller
                  control={form.control}
                  name="telegram_oidc_client_secret_clear"
                  render={({ field }) => (
                    <label className="flex items-center gap-2 text-xs text-muted-foreground">
                      <Switch checked={field.value} onCheckedChange={field.onChange} />
                      {t("settings.rt.webhookSecretClear")}
                    </label>
                  )}
                />
              )}
            </div>
          </Field>
        </div>
        <Field label={t("settings.rt.telegramOidcCallback")} hint={t("settings.rt.telegramOidcCallbackHint")}>
          <div className="flex items-center gap-2">
            <Input readOnly value={callbackUrl} className="max-w-lg font-mono text-xs" />
            <CopyButton value={callbackUrl} />
          </div>
        </Field>
      </div>
    </Section>
  );
}

function BackupRestoreSection() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toastError = useToastError();
  const fileInput = useRef<HTMLInputElement>(null);
  const [pendingBundle, setPendingBundle] = useState<BackupBundle | null>(null);

  const exportBackup = useMutation({
    mutationFn: () => backupApi.export(),
    onSuccess: (bundle) => {
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      saveBlob(blob, `rdpanel-backup-${new Date().toISOString().slice(0, 10)}.json`);
      toast.success(t("settings.backup.exported"));
    },
    onError: toastError,
  });

  const importBackup = useMutation({
    mutationFn: (bundle: BackupBundle) => backupApi.import(bundle),
    onSuccess: (res) => {
      setPendingBundle(null);
      toast.success(
        t("settings.backup.imported", {
          roles: res.imported.control_roles,
          rules: res.imported.acl_rules,
          strategies: res.imported.client_strategies,
          settings: res.imported.settings,
        }),
      );
      void qc.invalidateQueries({ queryKey: ["settings"] });
      void qc.invalidateQueries({ queryKey: ["branding"] });
      void qc.invalidateQueries({ queryKey: ["acl"] });
      void qc.invalidateQueries({ queryKey: ["strategies"] });
    },
    onError: toastError,
  });

  return (
    <Section title={t("settings.backup.title")} description={t("settings.backup.description")}>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" size="sm" disabled={exportBackup.isPending} onClick={() => exportBackup.mutate()}>
          <Download />
          {t("settings.backup.export")}
        </Button>
        <input
          ref={fileInput}
          type="file"
          accept="application/json,.json"
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (!file) return;
            void file.text().then((text) => {
              try {
                const parsed = JSON.parse(text) as BackupBundle;
                if (!parsed || typeof parsed !== "object" || parsed.version !== 1) {
                  toast.error(t("settings.backup.invalidFile"));
                  return;
                }
                setPendingBundle(parsed);
              } catch {
                toast.error(t("settings.backup.invalidFile"));
              }
            });
          }}
        />
        <Button type="button" variant="outline" size="sm" disabled={importBackup.isPending} onClick={() => fileInput.current?.click()}>
          <Upload />
          {t("settings.backup.import")}
        </Button>
      </div>
      <ConfirmDialog
        open={pendingBundle !== null}
        onOpenChange={(o) => !o && setPendingBundle(null)}
        title={t("settings.backup.confirmTitle")}
        description={t("settings.backup.confirmDescription")}
        confirmLabel={t("settings.backup.import")}
        destructive
        pending={importBackup.isPending}
        onConfirm={() => pendingBundle && importBackup.mutate(pendingBundle)}
      />
    </Section>
  );
}

export function SettingsPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const me = useMe();
  const toastError = useToastError();
  const q = useQuery({ queryKey: ["settings"], queryFn: settingsApi.get });
  const about = useQuery(aboutQuery);
  const form = useForm<SettingsValues>({ resolver: zodResolver(settingsSchema) });
  const [tab, setTab] = useState("general");
  useEffect(() => {
    if (q.data) form.reset(toValues(q.data));
  }, [q.data, form]);
  const [preset, accent, bgLight, bgDark] = form.watch(["theme_preset", "theme_accent", "theme_background_light", "theme_background_dark"]);

  const save = useMutation({
    mutationFn: (v: SettingsValues) => settingsApi.update(toPatch(v)),
    onSuccess: (s) => {
      qc.setQueryData(["settings"], s);
      void qc.invalidateQueries({ queryKey: ["branding"] });
      void qc.invalidateQueries({ queryKey: aboutQuery.queryKey });
      // The web client and installer downloads follow these settings.
      void qc.invalidateQueries({ queryKey: ["webclient"] });
      void qc.invalidateQueries({ queryKey: ["clients"] });
      void qc.invalidateQueries({ queryKey: ["server", "client-config"] });
      // The wake actions follow Me.wol_enabled.
      void qc.invalidateQueries({ queryKey: meQuery.queryKey });
      form.reset(toValues(s));
      toast.success(t("common.saved"));
    },
    onError: toastError,
  });

  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!q.data) return <Skeleton className="h-[60vh]" />;

  const errors = form.formState.errors as Record<string, { message?: string } | undefined>;
  const err = (k: keyof SettingsValues) => (errors[k]?.message ? t(errors[k]!.message!) : undefined);
  const num = (k: keyof SettingsValues, label: string, hint?: string) => (
    <Field key={k} label={label} htmlFor={`s-${k}`} error={err(k)} hint={hint}>
      <Input id={`s-${k}`} inputMode="numeric" className="max-w-[10rem]" {...form.register(k)} />
    </Field>
  );
  const welcome = form.watch("welcome_markdown") ?? "";

  return (
    <form
      onSubmit={form.handleSubmit(
        (v) => save.mutate(v),
        (errs) => toast.error(t("settings.fixErrors", { count: Object.keys(errs).length })),
      )}
      noValidate
      className="pb-20"
    >
      <PageHeader title={t("nav.settings")} description={t("settings.description")} />
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="flex-wrap">
          <TabsTrigger value="general"><SlidersHorizontal />{t("settings.tabs.general")}</TabsTrigger>
          <TabsTrigger value="alerts"><Bell />{t("settings.tabs.alerts")}</TabsTrigger>
          <TabsTrigger value="telegram"><TelegramIcon />{t("settings.tabs.telegram")}</TabsTrigger>
          <TabsTrigger value="branding"><Palette />{t("settings.tabs.branding")}</TabsTrigger>
          <TabsTrigger value="security"><ShieldCheck />{t("settings.tabs.security")}</TabsTrigger>
          <TabsTrigger value="ldap"><FolderTree />{t("settings.tabs.ldap")}</TabsTrigger>
          <TabsTrigger value="email"><Mail />{t("settings.tabs.email")}</TabsTrigger>
          <TabsTrigger value="retention"><Clock />{t("settings.tabs.retention")}</TabsTrigger>
          <TabsTrigger value="backup"><DatabaseBackup />{t("settings.tabs.backup")}</TabsTrigger>
        </TabsList>
        <p className="mt-2 text-xs text-muted-foreground">{t(`settings.tabHints.${tab}`)}</p>

        <TabsContent value="general" className="grid grid-cols-1 gap-4 lg:grid-cols-2 lg:items-start">
          <div className="space-y-4">
            <Section title={t("settings.addresses")} description={t("settings.addressesHint")}>
              <ConfigValue label={t("settings.publicUrl")} env="RDPANEL_PUBLIC_URL">
                {q.data.public_url || <span className="text-muted-foreground">{t("settings.notSet")}</span>}
              </ConfigValue>
              <ConfigValue label={t("settings.adminUrl")} env="RDPANEL_ADMIN_URL">
                {q.data.admin_url || <span className="text-muted-foreground">{t("settings.notSet")}</span>}
              </ConfigValue>
              <ConfigValue label={t("settings.trustedProxies")} env="RDPANEL_TRUSTED_PROXIES">
                {q.data.trusted_proxies.length ? q.data.trusted_proxies.join(", ") : <span className="text-muted-foreground">{t("settings.notSet")}</span>}
              </ConfigValue>
              <Field label={t("settings.mcp")} hint={t("settings.mcpHint")}>
                <Controller
                  control={form.control}
                  name="mcp_mode"
                  render={({ field }) => (
                    <Segmented
                      aria-label={t("settings.mcp")}
                      size="sm"
                      className="flex-wrap"
                      value={field.value}
                      onChange={field.onChange}
                      options={(["off", "read", "write", "dangerous"] as const).map((m) => ({ value: m, label: t(`mcpConnect.modes.${m}`) }))}
                    />
                  )}
                />
                {about.data?.mcp.url && <p className="break-all text-xs text-muted-foreground">{about.data.mcp.url}</p>}
              </Field>
              <Field label={t("settings.webClientUrl")} htmlFor="s-web_client_url" error={err("web_client_url")} hint={t("settings.webClientUrlHint")}>
                <Input id="s-web_client_url" placeholder="https://web.example.com" {...form.register("web_client_url")} />
              </Field>
            </Section>
            <Section title={t("settings.rt.apiTitle")} description={t("settings.rt.note")}>
              <Field label={t("settings.rt.apiDocs")}>
                <Controller
                  control={form.control}
                  name="api_docs_mode"
                  render={({ field }) => (
                    <Segmented
                      aria-label={t("settings.rt.apiDocs")}
                      size="sm"
                      className="flex-wrap"
                      value={field.value}
                      onChange={field.onChange}
                      options={(["auth", "public", "off"] as const).map((m) => ({ value: m, label: t(`settings.rt.apiDocsModes.${m}`) }))}
                    />
                  )}
                />
              </Field>
            </Section>
            <Section title={t("settings.wol.title")} description={t("settings.wol.hint")}>
              <SwitchRow
                id="s-wol_enabled"
                label={t("settings.wol.enabled")}
                hint={t("settings.wol.enabledHint")}
                control={
                  <Controller
                    control={form.control}
                    name="wol_enabled"
                    render={({ field }) => <Switch id="s-wol_enabled" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
              <Field
                label={t("settings.wol.networks")}
                htmlFor="s-wol_networks"
                error={err("wol_networks")}
                hint={
                  q.data?.wol.auto_networks
                    ? t("settings.wol.networksHint", { value: q.data.wol.auto_networks })
                    : t("settings.wol.networksHintNone")
                }
              >
                <Input
                  id="s-wol_networks"
                  className="max-w-80 font-mono"
                  placeholder={q.data?.wol.auto_networks || "192.168.1.0/24"}
                  {...form.register("wol_networks")}
                />
              </Field>
            </Section>
          </div>
          <div className="space-y-4">
            <Section title={t("settings.clientServers.title")} description={t("settings.clientServers.hint")}>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field
                  label={t("settings.clientServers.idServer")}
                  htmlFor="s-client_id_server"
                  error={err("client_id_server")}
                  hint={t("settings.clientServers.auto", { value: q.data.client_servers.auto_id_server })}
                >
                  <Input
                    id="s-client_id_server"
                    placeholder={q.data.client_servers.auto_id_server}
                    spellCheck={false}
                    autoCapitalize="off"
                    {...form.register("client_id_server")}
                  />
                </Field>
                <Field
                  label={t("settings.clientServers.relayServer")}
                  htmlFor="s-client_relay_server"
                  error={err("client_relay_server")}
                  hint={t("settings.clientServers.auto", { value: q.data.client_servers.auto_relay_server })}
                >
                  <Input
                    id="s-client_relay_server"
                    placeholder={q.data.client_servers.auto_relay_server}
                    spellCheck={false}
                    autoCapitalize="off"
                    {...form.register("client_relay_server")}
                  />
                </Field>
              </div>
              <p className="text-xs text-muted-foreground">
                {t("settings.clientServers.env")} <span className="font-mono">RDPANEL_CLIENT_ID_SERVER</span>, <span className="font-mono">RDPANEL_CLIENT_RELAY_SERVER</span>
              </p>
            </Section>
            <Section title={t("settings.rt.clientsTitle")} description={t("settings.rt.note")}>
              <SwitchRow
                id="s-web_client_enabled"
                label={t("settings.rt.webClient")}
                hint={t("settings.rt.webClientHint")}
                control={
                  <Controller
                    control={form.control}
                    name="web_client_enabled"
                    render={({ field }) => <Switch id="s-web_client_enabled" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
              {form.watch("web_client_enabled") && (
                <SwitchRow
                  id="s-web_client_admin_only"
                  label={t("settings.rt.webClientAdminOnly")}
                  hint={t("settings.rt.webClientAdminOnlyHint")}
                  control={
                    <Controller
                      control={form.control}
                      name="web_client_admin_only"
                      render={({ field }) => <Switch id="s-web_client_admin_only" checked={field.value} onCheckedChange={field.onChange} />}
                    />
                  }
                />
              )}
              <SwitchRow
                id="s-client_downloads_enabled"
                label={t("settings.rt.downloads")}
                hint={t("settings.rt.downloadsHint")}
                control={
                  <Controller
                    control={form.control}
                    name="client_downloads_enabled"
                    render={({ field }) => <Switch id="s-client_downloads_enabled" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
              {form.watch("client_downloads_enabled") && (
                <Field
                  label={t("settings.rt.downloadsVersion")}
                  htmlFor="s-client_downloads_version"
                  error={err("client_downloads_version")}
                  hint={t("settings.rt.downloadsVersionHint")}
                >
                  <Input id="s-client_downloads_version" className="max-w-40" placeholder="1.4.6" {...form.register("client_downloads_version")} />
                </Field>
              )}
              <SwitchRow
                id="s-sysinfo_presets"
                label={t("settings.rt.sysinfoPresets")}
                hint={t("settings.rt.sysinfoPresetsHint")}
                control={
                  <Controller
                    control={form.control}
                    name="sysinfo_presets"
                    render={({ field }) => <Switch id="s-sysinfo_presets" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
              <SwitchRow
                id="s-access_windows_enforce"
                label={t("settings.rt.accessWindows")}
                hint={t("settings.rt.accessWindowsHint")}
                control={
                  <Controller
                    control={form.control}
                    name="access_windows_enforce"
                    render={({ field }) => <Switch id="s-access_windows_enforce" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
              <div className="grid gap-4 sm:grid-cols-2">
                {num("access_window_default_minutes", t("settings.rt.windowDefault"), t("settings.rt.windowDefaultHint"))}
                {num("access_window_max_minutes", t("settings.rt.windowMax"), t("settings.rt.windowMaxHint"))}
              </div>
              <SwitchRow
                id="s-personal_share_api_tokens"
                label={t("settings.rt.personalShareTokens")}
                hint={t("settings.rt.personalShareTokensHint")}
                control={
                  <Controller
                    control={form.control}
                    name="personal_share_api_tokens"
                    render={({ field }) => <Switch id="s-personal_share_api_tokens" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
            </Section>
          </div>
        </TabsContent>

        <TabsContent value="alerts" className="grid grid-cols-1 gap-4 lg:grid-cols-2 lg:items-start">
          <Section title={t("settings.rt.monitoringTitle")} description={t("settings.rt.note")}>
            <SwitchRow
              id="s-update_check"
              label={t("settings.rt.updateCheck")}
              hint={t("settings.rt.updateCheckHint")}
              control={
                <Controller
                  control={form.control}
                  name="update_check"
                  render={({ field }) => <Switch id="s-update_check" checked={field.value} onCheckedChange={field.onChange} />}
                />
              }
            />
            <SwitchRow
              id="s-metrics_per_device"
              label={t("settings.rt.metricsPerDevice")}
              hint={t("settings.rt.metricsPerDeviceHint")}
              control={
                <Controller
                  control={form.control}
                  name="metrics_per_device"
                  render={({ field }) => <Switch id="s-metrics_per_device" checked={field.value} onCheckedChange={field.onChange} />}
                />
              }
            />
            <Field label={t("settings.rt.logLevel")}>
              <Controller
                control={form.control}
                name="log_level"
                render={({ field }) => (
                  <Segmented
                    aria-label={t("settings.rt.logLevel")}
                    size="sm"
                    className="flex-wrap"
                    value={field.value}
                    onChange={field.onChange}
                    options={(["debug", "info", "warn", "error"] as const).map((m) => ({ value: m, label: t(`server.logs.levels.${m}`) }))}
                  />
                )}
              />
            </Field>
            <Field label={t("settings.rt.webhookUrl")} htmlFor="s-webhook_url" error={err("webhook_url")} hint={t("settings.rt.webhookUrlHint")}>
              <Input id="s-webhook_url" placeholder="https://hooks.example.com/rdpanel" {...form.register("webhook_url")} />
            </Field>
            {!!form.watch("webhook_url")?.trim() && (
              <Field label={t("settings.rt.webhookSecret")} htmlFor="s-webhook_secret" error={err("webhook_secret")} hint={t("settings.rt.webhookSecretHint")}>
                <div className="flex flex-wrap items-center gap-2">
                  <Input
                    id="s-webhook_secret"
                    type="password"
                    autoComplete="new-password"
                    className="max-w-72"
                    placeholder={q.data.webhook.has_secret && !form.watch("webhook_secret_clear") ? t("settings.rt.webhookSecretSet") : ""}
                    disabled={form.watch("webhook_secret_clear")}
                    {...form.register("webhook_secret")}
                  />
                  {q.data.webhook.has_secret && (
                    <Controller
                      control={form.control}
                      name="webhook_secret_clear"
                      render={({ field }) => (
                        <label className="flex items-center gap-2 text-xs text-muted-foreground">
                          <Switch checked={field.value} onCheckedChange={field.onChange} />
                          {t("settings.rt.webhookSecretClear")}
                        </label>
                      )}
                    />
                  )}
                </div>
              </Field>
            )}
          </Section>
        </TabsContent>

        <TabsContent value="telegram" className="space-y-4">
          <TelegramFields form={form} settings={q.data} />
        </TabsContent>

        <TabsContent value="branding" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 lg:items-start">
            <Section title={t("settings.branding")}>
              <Field label={t("settings.title")} htmlFor="s-title" error={err("title")}>
                <Input id="s-title" maxLength={64} {...form.register("title")} />
              </Field>
              <Field label={t("settings.logo")}>
                <BrandAssetUploader kind="logo" hasAsset={q.data.branding.has_logo} />
              </Field>
              <Field label={t("settings.background")}>
                <BrandAssetUploader kind="background" hasAsset={q.data.branding.has_background} />
              </Field>
            </Section>
            <Section title={t("settings.onboarding.title")} description={t("settings.onboarding.hint")}>
              <SwitchRow
                id="s-onboarding_enabled"
                label={t("settings.onboarding.enabled")}
                hint={t("settings.onboarding.enabledHint")}
                control={
                  <Controller
                    control={form.control}
                    name="onboarding_enabled"
                    render={({ field }) => <Switch id="s-onboarding_enabled" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
              <Button type="button" variant="outline" size="sm" onClick={() => startOnboarding()}>
                <GraduationCap />
                {t("settings.onboarding.showNow")}
              </Button>
            </Section>
          </div>
          <Section title={t("settings.theme.title")} description={t("settings.theme.hint")}>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {(
                [
                  {
                    label: t("theme.light"),
                    bg: bgLight || PRESET_SWATCHES[preset ?? "rustdesk"].light[0],
                    card: PRESET_SWATCHES[preset ?? "rustdesk"].light[1],
                    fg: "#18181b",
                    acc: accent || PRESET_SWATCHES[preset ?? "rustdesk"].light[2],
                  },
                  {
                    label: t("theme.dark"),
                    bg: bgDark || PRESET_SWATCHES[preset ?? "rustdesk"].dark[0],
                    card: PRESET_SWATCHES[preset ?? "rustdesk"].dark[1],
                    fg: "#fafafa",
                    acc: accent || PRESET_SWATCHES[preset ?? "rustdesk"].dark[2],
                  },
                ] as const
              ).map((pv) => (
                <div
                  key={pv.label}
                  className="flex items-center justify-between gap-3 rounded-lg border border-border/60 p-3"
                  style={{ backgroundColor: pv.bg, color: pv.fg }}
                >
                  <div className="min-w-0 space-y-1">
                    <div className="text-xs font-semibold">{pv.label}</div>
                    <div className="inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px]" style={{ backgroundColor: pv.card }}>
                      <span>{form.watch("title") || t("app.title")}</span>
                    </div>
                  </div>
                  <span className="rounded-md px-2.5 py-1 text-xs font-medium text-white shadow-sm" style={{ backgroundColor: pv.acc }}>
                    {t("common.save")}
                  </span>
                </div>
              ))}
            </div>
            <Field label={t("settings.theme.preset")} className="flex flex-col items-start">
              <Controller
                control={form.control}
                name="theme_preset"
                render={({ field }) => (
                  <Segmented
                    aria-label={t("settings.theme.preset")}
                    value={field.value}
                    onChange={field.onChange}
                    options={(["rustdesk", "shadcn"] as const).map((p) => ({
                      value: p,
                      label: (
                        <>
                          <Swatches colors={PRESET_SWATCHES[p].dark} />
                          {t(`settings.theme.presets.${p}`)}
                        </>
                      ),
                    }))}
                  />
                )}
              />
            </Field>
            <div className="space-y-3 rounded-lg bg-muted/35 p-3">
              <p className="text-xs font-medium text-muted-foreground">{t("appearance.paletteLabel")}</p>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 md:grid-cols-6">
                {KIT_PALETTES.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      form.setValue("theme_accent", p.accent, { shouldDirty: true });
                      form.setValue(p.dark ? "theme_background_dark" : "theme_background_light", p.bg, { shouldDirty: true });
                    }}
                    className="flex flex-col items-start gap-1.5 rounded-lg border border-border/60 bg-background/50 p-2 text-left text-muted-foreground transition-all hover:border-primary hover:text-foreground"
                  >
                    <span className="flex h-7 w-full overflow-hidden rounded border border-border/70">
                      <span className="h-full w-2/5" style={{ backgroundColor: p.bg }} />
                      <span className="h-full w-2/5" style={{ backgroundColor: p.surface }} />
                      <span className="h-full w-1/5" style={{ backgroundColor: p.accent }} />
                    </span>
                    <span className="w-full truncate text-xs font-medium">{p.label}</span>
                  </button>
                ))}
              </div>
              <p className="pt-1 text-xs font-medium text-muted-foreground">{t("appearance.accentLabel")}</p>
              <div className="grid grid-cols-3 gap-2 sm:grid-cols-5 md:grid-cols-10">
                {KIT_ACCENTS.map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    aria-label={a.id}
                    title={a.id}
                    onClick={() => form.setValue("theme_accent", a.hex, { shouldDirty: true })}
                    className="flex flex-col items-center gap-1 rounded-lg border border-border/60 bg-background/50 p-2 text-muted-foreground transition-all hover:border-primary hover:text-foreground"
                  >
                    <span className="h-5 w-5 rounded-full border border-foreground/15" style={{ backgroundColor: a.hex }} />
                    <span className="w-full truncate text-center text-[11px]">{t(`appearance.accents.${a.id}`)}</span>
                  </button>
                ))}
              </div>
            </div>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              {(
                [
                  ["theme_accent", "accent", PRESET_SWATCHES[preset ?? "rustdesk"].light[2]],
                  ["theme_background_light", "backgroundLight", PRESET_SWATCHES[preset ?? "rustdesk"].light[0]],
                  ["theme_background_dark", "backgroundDark", PRESET_SWATCHES[preset ?? "rustdesk"].dark[0]],
                ] as const
              ).map(([name, key, ph]) => (
                <Controller
                  key={name}
                  control={form.control}
                  name={name}
                  render={({ field }) => (
                    <ColorField id={`s-${name}`} label={t(`settings.theme.${key}`)} value={field.value ?? ""} onChange={field.onChange} placeholder={ph ?? ""} error={err(name)} />
                  )}
                />
              ))}
            </div>
            <p className="text-xs text-muted-foreground">{t("settings.theme.previewNote")}</p>
          </Section>
          <Section title={t("settings.welcome")} description={t("settings.welcomeHint", { username: "{{username}}" })}>
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <Field label={t("settings.markdown")} htmlFor="s-welcome" error={err("welcome_markdown")}>
                <Textarea id="s-welcome" rows={12} className="font-mono text-xs" {...form.register("welcome_markdown")} />
              </Field>
              <div className="space-y-1.5">
                <div className="text-sm font-medium">{t("settings.preview")}</div>
                <div className="min-h-[12rem] rounded-md border bg-muted/30 p-3">
                  {welcome.trim() ? <Markdown source={welcome} vars={{ username: displayName(me) }} /> : <p className="text-sm text-muted-foreground">{t("dashboard.welcomeEmpty")}</p>}
                </div>
              </div>
            </div>
          </Section>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 lg:items-start">
            <Section title={t("install.oneLine.settingsTitle")} description={t("install.oneLine.settingsHint", { host: q.data.public_url || "https://desk.example.com" })}>
              <SwitchRow
                id="s-install_public_script"
                label={t("install.oneLine.settingsSwitch")}
                hint={t("install.oneLine.settingsSwitchHint")}
                control={
                  <Controller
                    control={form.control}
                    name="install_public_script"
                    render={({ field }) => <Switch id="s-install_public_script" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
            </Section>
            <Section title={t("share.settings.title")} description={t("share.settings.hint")}>
              <SwitchRow
                id="s-share_links_enabled"
                label={t("share.settings.enabled")}
                hint={t("share.settings.enabledHint")}
                control={
                  <Controller
                    control={form.control}
                    name="share_links_enabled"
                    render={({ field }) => <Switch id="s-share_links_enabled" checked={field.value} onCheckedChange={field.onChange} />}
                  />
                }
              />
              {/* the page texts are only worth filling in once the pages exist */}
              {form.watch("share_links_enabled") && (
                <>
                  <Field label={t("share.settings.pageTitle")} htmlFor="s-share_page_title" error={err("share_page_title")}>
                    <Input
                      id="s-share_page_title"
                      maxLength={80}
                      placeholder={t("share.public.defaultTitle", { host: hostOf(q.data.public_url) })}
                      {...form.register("share_page_title")}
                    />
                  </Field>
                  <Field label={t("share.settings.description")} htmlFor="s-share_description" error={err("share_description")} hint={t("share.settings.descriptionHint")}>
                    <Textarea id="s-share_description" rows={3} maxLength={500} {...form.register("share_description")} />
                  </Field>
                </>
              )}
            </Section>
          </div>
        </TabsContent>

        <TabsContent value="security" className="grid grid-cols-1 gap-4 lg:grid-cols-2 lg:items-start">
          <Section title={t("settings.authentication")}>
            <SwitchRow
              id="s-password_login_enabled"
              label={t("settings.passwordLogin")}
              hint={t("settings.passwordLoginHint")}
              control={<Controller control={form.control} name="password_login_enabled" render={({ field }) => <Switch id="s-password_login_enabled" checked={field.value} onCheckedChange={field.onChange} />} />}
            />
            <SwitchRow
              id="s-require_admin_2fa"
              label={t("settings.requireAdmin2fa")}
              hint={t("settings.requireAdmin2faHint")}
              control={<Controller control={form.control} name="require_admin_2fa" render={({ field }) => <Switch id="s-require_admin_2fa" checked={field.value} onCheckedChange={field.onChange} />} />}
            />
            <SwitchRow
              id="s-require_email_2fa"
              label={t("settings.requireEmail2fa")}
              hint={t("settings.requireEmail2faHint")}
              control={<Controller control={form.control} name="require_email_2fa" render={({ field }) => <Switch id="s-require_email_2fa" checked={field.value} onCheckedChange={field.onChange} />} />}
            />
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              {num("session_idle_hours", t("settings.sessionIdle"), t("settings.hours"))}
              {num("session_absolute_days", t("settings.sessionAbsolute"), t("settings.days"))}
              {num("client_token_lifetime_hours", t("settings.clientToken"), t("settings.hours"))}
            </div>
          </Section>
          <Section title={t("settings.rateLimits")} description={t("settings.rateLimitsHint")}>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <ConfigValue label={t("settings.loginBackoff")} env={t("settings.serverConfig")}>
                {t("settings.loginBackoffValue", {
                  free: q.data.rate_limits.login_free_attempts,
                  base: q.data.rate_limits.login_base_delay_seconds,
                  max: Math.round(q.data.rate_limits.login_max_delay_seconds / 60),
                })}
              </ConfigValue>
              <ConfigValue label={t("settings.deviceRate")} env={t("settings.serverConfig")}>
                {t("settings.deviceRateValue", { rate: q.data.rate_limits.device_requests_per_second, burst: q.data.rate_limits.device_burst })}
              </ConfigValue>
            </div>
          </Section>
        </TabsContent>

        <TabsContent value="ldap" className="space-y-4">
          <LDAPSettingsCard />
        </TabsContent>

        <TabsContent value="email" className="space-y-4">
          <EmailSettingsCard />
        </TabsContent>

        <TabsContent value="retention" className="space-y-4">
          <Section title={t("settings.retention")} description={t("settings.retentionHint")}>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {RETENTION.map((k) => num(k, t(`settings.retentionKeys.${k}`), t("settings.daysZeroForever")))}
            </div>
          </Section>
        </TabsContent>

        <TabsContent value="backup" className="space-y-4">
          <BackupRestoreSection />
        </TabsContent>
      </Tabs>

      {form.formState.isDirty && (
        <div className="fixed inset-x-3 bottom-3 z-20 mx-auto flex max-w-3xl flex-wrap items-center gap-3 rounded-lg border bg-background/95 px-4 py-3 shadow-lg backdrop-blur md:left-64">
          <span className="text-sm">{t("settings.unsaved")}</span>
          <div className="ml-auto flex gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={() => form.reset(toValues(q.data))}>
              <RotateCcw />
              {t("common.discard")}
            </Button>
            <Button type="submit" size="sm" disabled={save.isPending}>
              <Save />
              {t("common.save")}
            </Button>
          </div>
        </div>
      )}
    </form>
  );
}
