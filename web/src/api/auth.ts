/**
 * /auth/* endpoints (api/openapi.yaml, tag `auth`).
 *
 *   GET  /auth/providers                  → {items: LoginProvider[]}
 *   POST /auth/login {username,password}  → LoginResponse {mfa_required, me?}
 *   POST /auth/mfa {code}                 → LoginResponse (pending session from the password step)
 *   POST /auth/logout                     → 204
 *   GET  /auth/me                         → Me
 *   POST /auth/oidc/{slug}/start {next}   → {url}: the SPA navigates there
 *   POST /auth/passkey/{begin,finish}     → usernameless passkey sign-in (LoginResponse)
 *   POST /auth/mfa/passkey/{begin,finish} → passkey as the second factor (LoginResponse)
 *   POST /auth/mfa/resend               → 204: new e-mailed code (mfa_methods [email])
 *   GET  /auth/options                   → {password_reset}
 *   POST /auth/password/forgot {login}   → 202 (enumeration-safe)
 *   POST /auth/password/reset {token,new_password} → 204 (all sessions revoked)
 */
import { api, type ApiClient, type Schemas } from "@/api/client";
import { getPasskey, type JsonObject } from "@/lib/webauthn";

export type Me = Schemas["Me"];
export type User = Schemas["User"];
export type LoginRequest = Schemas["LoginRequest"];
export type LoginResponse = Schemas["LoginResponse"];
export type AuthProvider = Schemas["LoginProvider"];

export type MfaMethod = NonNullable<LoginResponse["mfa_methods"]>[number] | "telegram";
export type LoginResponseWithTelegram = LoginResponse & { telegram_hint?: string };
export type LoginResult = { kind: "ok"; me: Me } | { kind: "mfa"; methods?: MfaMethod[]; emailHint?: string; telegramHint?: string };
export type AuthOptions = Schemas["AuthOptions"];
export type TelegramLoginOption = { enabled: boolean; bot_id: string; oidc_enabled?: boolean };
export type TelegramAuthInput = Schemas["TelegramAuthInput"];
export type TelegramBotStart = {
  challenge_id: string;
  bot_username: string;
  bot_url: string;
  tg_url: string;
  expires_in: number;
};
export type TelegramBotLoginPoll =
  | { status: "pending" | "expired" }
  | (LoginResponseWithTelegram & { status?: never });
export type LoginOptions = { providers: AuthProvider[]; passkey: boolean; telegram?: TelegramLoginOption };
export type PasskeyCeremony = Schemas["PasskeyCeremony"];

/** Maps a login/MFA response to the next UI step. */
export function loginResult(res: LoginResponseWithTelegram): LoginResult {
  if (res.mfa_required || !res.me) {
    return { kind: "mfa", methods: res.mfa_methods as MfaMethod[] | undefined, emailHint: res.email_hint, telegramHint: res.telegram_hint };
  }
  return { kind: "ok", me: res.me };
}

function okMe(res: LoginResponse): Me {
  const r = loginResult(res);
  if (r.kind !== "ok") throw new Error("unexpected login response");
  return r.me;
}

/** Typed wrappers for the /auth endpoints. */
export function authApi(client: ApiClient = api) {
  return {
    login: async (body: LoginRequest): Promise<LoginResult> =>
      loginResult(await client.request<LoginResponse>("/auth/login", { method: "POST", body })),
    async mfa(code: string): Promise<Me> {
      return okMe(await client.request<LoginResponse>("/auth/mfa", { method: "POST", body: { code } }));
    },
    /** Usernameless sign-in: the authenticator picks the account. */
    async passkeyLogin(): Promise<Me> {
      const c = await client.request<PasskeyCeremony>("/auth/passkey/begin", { method: "POST" });
      const credential = await getPasskey(c.options as JsonObject);
      return okMe(await client.request<LoginResponse>("/auth/passkey/finish", { method: "POST", body: { ceremony_id: c.ceremony_id, credential } }));
    },
    /** Completes a pending login (password/OIDC step done) with a passkey. */
    async passkeyMfa(): Promise<Me> {
      const c = await client.request<PasskeyCeremony>("/auth/mfa/passkey/begin", { method: "POST" });
      const credential = await getPasskey(c.options as JsonObject);
      return okMe(await client.request<LoginResponse>("/auth/mfa/passkey/finish", { method: "POST", body: { ceremony_id: c.ceremony_id, credential } }));
    },
    /** E-mails a new sign-in code for a pending e-mail login. */
    mfaResend: () => client.request<void>("/auth/mfa/resend", { method: "POST" }),
    /** Optional login-page features ("Forgot password?"). */
    options: () => client.request<AuthOptions>("/auth/options"),
    /** Requests a reset link; always resolves the same way whether or not the account exists. */
    forgotPassword: (login: string) => client.request<unknown>("/auth/password/forgot", { method: "POST", body: { login } }),
    resetPassword: (token: string, newPassword: string) =>
      client.request<void>("/auth/password/reset", { method: "POST", body: { token, new_password: newPassword } }),
    logout: () => client.request<void>("/auth/logout", { method: "POST" }),
    me: () => client.request<Me>("/auth/me"),
    providers: async (): Promise<AuthProvider[]> =>
      (await client.request<{ items: AuthProvider[] }>("/auth/providers")).items ?? [],
    /** Login page options: provider buttons and whether passkey sign-in is offered. */
    loginOptions: async (): Promise<LoginOptions> => {
      const r = await client.request<{ items: AuthProvider[]; passkey?: boolean; telegram?: TelegramLoginOption }>("/auth/providers");
      return { providers: r.items ?? [], passkey: !!r.passkey, telegram: r.telegram };
    },
    /** Sign in with a Telegram Login Widget payload. */
    telegramLogin: async (body: TelegramAuthInput): Promise<LoginResult> =>
      loginResult(await client.request<LoginResponseWithTelegram>("/auth/telegram", { method: "POST", body })),
    /** Starts a Telegram bot deep-link sign-in challenge. */
    telegramBotStart: () => client.request<TelegramBotStart>("/auth/telegram/bot/start", { method: "POST" }),
    /** Polls a Telegram bot deep-link sign-in challenge. */
    telegramBotPoll: (challenge_id: string) =>
      client.request<TelegramBotLoginPoll>("/auth/telegram/bot/poll", { method: "POST", body: { challenge_id } }),
    /** Starts a Telegram OIDC (oauth.telegram.org) login flow. */
    telegramOidcStart: async (): Promise<string> =>
      (await client.request<{ auth_url: string }>("/auth/telegram/oidc/start", { method: "POST" })).auth_url,
    /** Sends or resends a 6-digit 2FA code to the linked Telegram account. */
    mfaTelegramSend: () => client.request<{ telegram_hint: string }>("/auth/mfa/telegram/send", { method: "POST" }),
    /** Starts a panel OIDC login; resolves to the IdP URL to navigate to. */
    oidcStart: async (slug: string, next?: string): Promise<string> =>
      (
        await client.request<Schemas["UrlResponse"]>(`/auth/oidc/${encodeURIComponent(slug)}/start`, {
          method: "POST",
          body: next ? { next } : {},
        })
      ).url,
  };
}

export const auth = authApi();

/** Leaves the SPA for an IdP URL (separate function so tests can stub it). */
export function navigateExternal(url: string) {
  window.location.assign(url);
}

export const meQueryKey = ["auth", "me"] as const;
