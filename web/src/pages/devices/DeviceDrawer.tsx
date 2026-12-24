import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Apple, BookPlus, Cast, FolderOpen, Laptop, Monitor, Plug, Power, RotateCcw, Save, Smartphone, SquareTerminal, Sunrise, Terminal, Trash2 } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { addressBooksApi, bookKeys } from "@/api/addressBooks";
import type { Schemas } from "@/api/client";
import { deviceKeys, devicesApi, type DeviceDetail } from "@/api/devices";
import { relayKeys, relaysApi } from "@/api/relays";
import {
  BookTagInput,
  ConfirmDialog,
  CopyButton,
  ErrorState,
  Field,
  KeyValue,
  Mono,
  OnlineDot,
  RelativeTime,
  SectionTitle,
  useToastError,
} from "@/components";
import { BookPicker, DeviceGroupPicker, StrategyPicker, UserPicker } from "@/components/pickers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton, Textarea } from "@/components/ui/misc";
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { formatDuration, formatRustdeskId, userLabel } from "@/lib/format";
import { DeviceBulkDialog } from "@/pages/devices/dialogs";
import { DEVICE_IP_FRESHNESS_MS, formatElapsed, peerAddress, RelayPeer } from "@/pages/server/RelayPeer";
import { markConnectIntent } from "@/pages/webclient/connectIntent";

export function OsIcon({ family, className }: { family: Schemas["OsFamily"] | undefined; className?: string }) {
  const Icon =
    family === "windows" ? Monitor : family === "macos" || family === "ios" ? Apple : family === "linux" ? Terminal : family === "android" ? Smartphone : Laptop;
  return <Icon className={className ?? "h-3.5 w-3.5 text-muted-foreground"} aria-hidden />;
}

export function platformToOsFamily(platform: string | undefined): Schemas["OsFamily"] {
  const p = (platform ?? "").toLowerCase();
  if (p.includes("win")) return "windows";
  if (p.includes("mac") || p.includes("darwin") || p.includes("os x")) return "macos";
  if (p.includes("ios") || p.includes("iphone") || p.includes("ipad")) return "ios";
  if (p.includes("android")) return "android";
  if (p.includes("linux") || p.includes("ubuntu") || p.includes("debian") || p.includes("fedora") || p.includes("arch")) return "linux";
  return "other";
}

export function deviceName(d: Pick<Schemas["Device"], "alias" | "hostname" | "rustdesk_id">): string {
  return d.alias || d.hostname || d.rustdesk_id;
}

export function ConnTypeBadge({ type }: { type: Schemas["ConnType"] }) {
  const { t } = useTranslation();
  return (
    <Badge variant="outline" className="font-normal">
      {t(`audit.connType.${type}`)}
    </Badge>
  );
}

function EditForm({ device, isAdmin }: { device: DeviceDetail; isAdmin: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toastError = useToastError();
  const [alias, setAlias] = useState(device.alias ?? "");
  const [note, setNote] = useState(device.note ?? "");
  const [owner, setOwner] = useState<number | null>(device.owner_user_id ?? null);
  const [ownerLabel, setOwnerLabel] = useState<string | undefined>(device.owner ? userLabel(device.owner) : undefined);
  const [group, setGroup] = useState<number | null>(device.device_group_id ?? null);
  const [groupLabel, setGroupLabel] = useState<string | undefined>(device.device_group?.name);
  const [strategy, setStrategy] = useState<number | null>(device.strategy_id ?? null);
  const [strategyLabel, setStrategyLabel] = useState<string | undefined>(device.strategy?.name);

  useEffect(() => {
    setAlias(device.alias ?? "");
    setNote(device.note ?? "");
    setOwner(device.owner_user_id ?? null);
    setOwnerLabel(device.owner ? userLabel(device.owner) : undefined);
    setGroup(device.device_group_id ?? null);
    setGroupLabel(device.device_group?.name);
    setStrategy(device.strategy_id ?? null);
    setStrategyLabel(device.strategy?.name);
  }, [
    device.id,
    device.alias,
    device.note,
    device.owner_user_id,
    device.device_group_id,
    device.strategy_id,
    device.owner,
    device.device_group,
    device.strategy,
  ]);

  const dirty =
    alias !== (device.alias ?? "") ||
    note !== (device.note ?? "") ||
    owner !== (device.owner_user_id ?? null) ||
    group !== (device.device_group_id ?? null) ||
    strategy !== (device.strategy_id ?? null);

  const save = useMutation({
    mutationFn: () =>
      devicesApi.update(device.id, {
        alias,
        note,
        ...(isAdmin ? { owner_user_id: owner, device_group_id: group, strategy_id: strategy } : {}),
      }),
    onSuccess: () => {
      toast.success(t("common.saved"));
      void qc.invalidateQueries({ queryKey: deviceKeys.all });
    },
    onError: toastError,
  });

  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label={t("devices.alias")} htmlFor="dev-alias">
          <Input id="dev-alias" value={alias} maxLength={128} onChange={(e) => setAlias(e.target.value)} />
        </Field>
        {isAdmin && (
          <Field label={t("devices.owner")} htmlFor="dev-owner">
            <UserPicker
              id="dev-owner"
              value={owner}
              valueLabel={ownerLabel}
              allowNone
              onChange={(id, u) => {
                setOwner(id);
                setOwnerLabel(u?.display_name);
              }}
            />
          </Field>
        )}
        {isAdmin && (
          <Field label={t("devices.group")} htmlFor="dev-group">
            <DeviceGroupPicker
              id="dev-group"
              value={group}
              valueLabel={groupLabel}
              onChange={(id, g) => {
                setGroup(id);
                setGroupLabel(g?.name);
              }}
            />
          </Field>
        )}
        {isAdmin && (
          <Field label={t("devices.strategy")} htmlFor="dev-strategy" hint={t("strategies.deviceHint")}>
            <StrategyPicker
              id="dev-strategy"
              value={strategy}
              valueLabel={strategyLabel}
              noneLabel={t("strategies.inheritedOrDefault")}
              onChange={(id, s) => {
                setStrategy(id);
                setStrategyLabel(s?.name);
              }}
            />
          </Field>
        )}
      </div>
      <Field label={t("devices.note")} htmlFor="dev-note">
        <Textarea id="dev-note" value={note} maxLength={4096} rows={3} onChange={(e) => setNote(e.target.value)} />
      </Field>
      <div className="flex justify-end">
        <Button type="submit" size="sm" disabled={!dirty || save.isPending}>
          <Save />
          {t("common.save")}
        </Button>
      </div>
    </form>
  );
}

function DeviceBookTagsSection({
  deviceId,
  rustdeskId,
  addressBooks,
  isAdmin,
}: {
  deviceId: number;
  rustdeskId: string;
  addressBooks: { id: number; name: string }[];
  isAdmin: boolean;
}) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toastError = useToastError();
  const [bookId, setBookId] = useState<number | null>(() => addressBooks[0]?.id ?? null);
  const [bookLabel, setBookLabel] = useState<string | undefined>(() => addressBooks[0]?.name);
  const [tags, setTags] = useState<string[]>([]);

  useEffect(() => {
    const first = addressBooks[0];
    setBookId(first?.id ?? null);
    setBookLabel(first?.name);
    setTags([]);
  }, [deviceId, addressBooks]);

  const entryQuery = useQuery({
    queryKey: ["ab-device-entry", bookId, rustdeskId],
    queryFn: async () => {
      const res = await addressBooksApi.entries(bookId!, { q: rustdeskId, page_size: 50 });
      return res.items.find((e) => e.rustdesk_id === rustdeskId) ?? null;
    },
    enabled: bookId != null,
  });

  useEffect(() => {
    if (bookId == null) {
      setTags([]);
      return;
    }
    if (entryQuery.isSuccess) {
      setTags(entryQuery.data?.tags ?? []);
    }
  }, [bookId, entryQuery.isSuccess, entryQuery.data]);

  const apply = useMutation({
    mutationFn: async () => {
      if (bookId == null) throw new Error("no book");
      if (entryQuery.data) {
        await addressBooksApi.updateEntry(bookId, entryQuery.data.id, { tags });
        return { updated: true as const };
      }
      const res = await addressBooksApi.addFromDevices(bookId, { device_ids: [deviceId], tags });
      return { updated: false as const, res };
    },
    onSuccess: (out) => {
      if (out.updated) {
        toast.success(t("common.saved"));
      } else {
        toast.success(t("devices.addedToBook", { count: out.res.affected, skipped: out.res.skipped ?? 0 }));
      }
      void qc.invalidateQueries({ queryKey: bookKeys.all });
      void qc.invalidateQueries({ queryKey: deviceKeys.detail(deviceId) });
      void qc.invalidateQueries({ queryKey: ["ab-device-entry", bookId, rustdeskId] });
    },
    onError: toastError,
  });

  return (
    <div className="space-y-3">
      <Field label={t("books.book")} htmlFor="dev-book">
        <BookPicker
          id="dev-book"
          scope={isAdmin ? "all" : "accessible"}
          value={bookId}
          valueLabel={bookLabel}
          onChange={(id, label) => {
            setBookId(id);
            setBookLabel(label);
          }}
        />
      </Field>
      <Field label={t("books.tags")} htmlFor="dev-book-tags">
        <BookTagInput id="dev-book-tags" bookId={bookId} value={tags} onChange={setTags} disabled={bookId == null} />
      </Field>
      <div className="flex justify-end">
        <Button type="button" size="sm" disabled={bookId == null || apply.isPending} onClick={() => apply.mutate()}>
          <BookPlus />
          {t("common.apply")}
        </Button>
      </div>
    </div>
  );
}

/**
 * Relayed sessions whose peer IP matches the device's recent heartbeat address
 * (admin only: /relays/sessions). Matched on the device's own IP as well, since
 * the API names at most five devices per address. Direct connections never
 * pass a relay.
 */
function RelaySessionsSection({ device }: { device: Pick<DeviceDetail, "id" | "last_seen_ip" | "last_heartbeat_at"> }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: relayKeys.sessions, queryFn: relaysApi.sessions, refetchInterval: 10_000, retry: false });
  const fresh =
    !!device.last_seen_ip && !!device.last_heartbeat_at && Date.now() - Date.parse(device.last_heartbeat_at) <= DEVICE_IP_FRESHNESS_MS;
  const ownAddress = fresh ? peerAddress(device.last_seen_ip!) : null;
  const mine =
    q.data?.items.filter((s) => s.devices.some((d) => d.id === device.id) || (ownAddress !== null && peerAddress(s.peer) === ownAddress)) ?? [];
  const shared = mine.some((s) => s.devices_total > 1);
  // Relay management off (503) or not reachable: nothing to say here.
  if (q.isError) return null;
  return (
    <section>
      <SectionTitle>{t("devices.relaySessions")}</SectionTitle>
      {!q.data ? (
        <Skeleton className="h-10" />
      ) : mine.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("devices.relaySessionsEmpty")}</p>
      ) : (
        <>
          <ul className="divide-y rounded-md border text-sm">
            {mine.map((s) => (
              <li key={`${s.relay_id}/${s.peer}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
                <span className="font-medium">{s.relay_name}</span>
                <Mono className="text-xs text-muted-foreground">{s.relay_host}</Mono>
                <RelayPeer peer={s.peer} devices={s.devices} total={s.devices_total} />
                <span className="ml-auto text-xs text-muted-foreground">{formatElapsed(s.elapsed_s)}</span>
              </li>
            ))}
          </ul>
          {shared && <p className="mt-1.5 text-xs text-muted-foreground">{t("devices.relaySessionsShared")}</p>}
        </>
      )}
    </section>
  );
}

function DeviceWolSection({ device }: { device: DeviceDetail }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toastError = useToastError();
  const [mac, setMac] = useState(device.wol.mac ?? "");
  const [target, setTarget] = useState(device.wol.target ?? "");
  const [port, setPort] = useState(device.wol.port ? String(device.wol.port) : "");

  useEffect(() => {
    setMac(device.wol.mac ?? "");
    setTarget(device.wol.target ?? "");
    setPort(device.wol.port ? String(device.wol.port) : "");
  }, [device.id, device.wol.mac, device.wol.target, device.wol.port]);

  const save = useMutation({
    mutationFn: () => {
      const portNum = port.trim() === "" ? null : Number(port.trim());
      return devicesApi.update(device.id, {
        wol_mac: mac.trim() || null,
        wol_target: target.trim() || null,
        wol_port: portNum,
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: deviceKeys.detail(device.id) });
      void qc.invalidateQueries({ queryKey: deviceKeys.all });
      toast.success(t("common.saved"));
    },
    onError: toastError,
  });

  const resetAuto = useMutation({
    mutationFn: () =>
      devicesApi.update(device.id, {
        wol_mac: null,
        wol_target: null,
        wol_port: null,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: deviceKeys.detail(device.id) });
      toast.success(t("common.saved"));
    },
    onError: toastError,
  });

  const dirty =
    mac.trim() !== (device.wol.mac ?? "") ||
    target.trim() !== (device.wol.target ?? "") ||
    port.trim() !== (device.wol.port ? String(device.wol.port) : "");
  const hasOverride = device.wol.manual || !!device.wol.target || !!device.wol.port;

  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t("devices.wol.mac")} htmlFor="dwol-mac" hint={device.wol.manual ? t("devices.wol.manualHint") : t("devices.wol.autoHint")}>
          <Input
            id="dwol-mac"
            className="font-mono"
            placeholder="aa:bb:cc:dd:ee:ff"
            value={mac}
            onChange={(e) => setMac(e.target.value)}
          />
        </Field>
        <Field label={t("devices.wol.port")} htmlFor="dwol-port" hint={t("devices.wol.portHint")}>
          <Input
            id="dwol-port"
            className="font-mono"
            inputMode="numeric"
            placeholder="9"
            value={port}
            onChange={(e) => setPort(e.target.value)}
          />
        </Field>
      </div>
      <Field label={t("devices.wol.target")} htmlFor="dwol-target" hint={t("devices.wol.targetHint")}>
        <Input
          id="dwol-target"
          className="font-mono"
          placeholder="home.example.com"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
        />
      </Field>
      <div className="flex flex-wrap items-center justify-between gap-2">
        {hasOverride ? (
          <Button size="sm" variant="ghost" disabled={resetAuto.isPending || save.isPending} onClick={() => resetAuto.mutate()}>
            <RotateCcw className="h-3.5 w-3.5" />
            {t("devices.wol.resetAuto")}
          </Button>
        ) : (
          <span className="text-xs text-muted-foreground">{t("devices.wol.lanMode")}</span>
        )}
        <Button size="sm" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
          <Save className="h-3.5 w-3.5" />
          {t("common.save")}
        </Button>
      </div>
    </div>
  );
}

export function DeviceDrawer({
  deviceId,
  onClose,
  isAdmin,
}: {
  deviceId: number | undefined;
  onClose: () => void;
  isAdmin: boolean;
}) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toastError = useToastError();
  const open = deviceId !== undefined;
  const q = useQuery({
    queryKey: deviceKeys.detail(deviceId ?? 0),
    queryFn: () => devicesApi.get(deviceId!),
    enabled: open,
  });
  const [confirm, setConfirm] = useState<"delete" | "kick" | null>(null);
  const [bookOpen, setBookOpen] = useState(false);
  const d = q.data;

  const del = useMutation({
    mutationFn: () => devicesApi.remove(deviceId!),
    onSuccess: () => {
      toast.success(t("devices.deleted"));
      setConfirm(null);
      onClose();
      qc.removeQueries({ queryKey: deviceKeys.detail(deviceId!) });
      void qc.invalidateQueries({ queryKey: ["devices", "list"] });
      void qc.invalidateQueries({ queryKey: deviceKeys.facets });
    },
    onError: toastError,
  });
  const kick = useMutation({
    mutationFn: () => devicesApi.kick(deviceId!),
    onSuccess: () => {
      toast.success(t("devices.kickQueued"));
      setConfirm(null);
    },
    onError: toastError,
  });
  const wake = useMutation({
    mutationFn: () => devicesApi.wake(deviceId!),
    onSuccess: () => toast.success(t("devices.wol.sent")),
    onError: toastError,
  });
  // With Wake-on-LAN on, an offline device offers Wake instead of Connect.
  const wolOn = !!d && d.wol.reason !== "disabled";

  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent closeLabel={t("common.close")} aria-describedby={undefined}>
        <SheetHeader>
          {d ? (
            <>
              <SheetTitle className="flex items-center gap-2">
                <OnlineDot online={d.online} notRegistered={d.not_registered} />
                <span className="truncate">{deviceName(d)}</span>
              </SheetTitle>
              <SheetDescription className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="inline-flex items-center gap-1">
                  <Mono>{formatRustdeskId(d.rustdesk_id)}</Mono>
                  <CopyButton value={d.rustdesk_id} label={t("devices.copyId")} />
                </span>
                <span>
                  {d.online ? t("devices.onlineSince") : t("devices.lastSeen")} <RelativeTime iso={d.online ? d.online_since : d.last_seen_at} />
                </span>
              </SheetDescription>
            </>
          ) : (
            <>
              <SheetTitle>{t("devices.device")}</SheetTitle>
              <Skeleton className="h-4 w-40" />
            </>
          )}
        </SheetHeader>
        <SheetBody className="space-y-6">
          {q.isError ? (
            <ErrorState error={q.error} onRetry={() => void q.refetch()} />
          ) : !d ? (
            <div className="space-y-3">
              <Skeleton className="h-24" />
              <Skeleton className="h-40" />
            </div>
          ) : (
            <>
              {d.not_registered && (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-300">
                  <div className="font-medium">{t("devices.notRegistered")}</div>
                  <p className="mt-1 text-xs">{t("devices.notRegisteredHint")}</p>
                </div>
              )}
              <div className={wolOn ? "grid grid-cols-[1fr_auto_auto_auto] gap-1.5" : "grid grid-cols-[1fr_auto_auto] gap-1.5"}>
                {([undefined, "files", "terminal"] as const).map((mode) => (
                  <Button
                    key={mode ?? "desktop"}
                    size="sm"
                    variant={mode ? "outline" : "default"}
                    disabled={wolOn && !d.online}
                    title={mode ? t(mode === "files" ? "devices.webFiles" : "devices.webTerminal") : undefined}
                    aria-label={mode ? t(mode === "files" ? "devices.webFiles" : "devices.webTerminal") : undefined}
                    onClick={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      const url = `/connect?id=${encodeURIComponent(d.rustdesk_id)}${mode ? `&mode=${mode}` : ""}`;
                      markConnectIntent(d.rustdesk_id);
                      const win = window.open(url, "_blank");
                      if (!win) {
                        window.location.href = url;
                      }
                    }}
                  >
                    {mode === "files" ? (
                      <FolderOpen className="h-4 w-4" />
                    ) : mode === "terminal" ? (
                      <SquareTerminal className="h-4 w-4" />
                    ) : (
                      <>
                        <Cast className="mr-2 h-4 w-4" />
                        {t("devices.webConnect")}
                      </>
                    )}
                  </Button>
                ))}
                {wolOn && (
                  <Button
                    size="sm"
                    variant={d.wol.wakeable ? "default" : "outline"}
                    disabled={!d.wol.wakeable || wake.isPending}
                    title={d.wol.reason ? t(`devices.wol.reason.${d.wol.reason}`) : t("devices.wol.wakeHint")}
                    onClick={() => wake.mutate()}
                  >
                    <Sunrise className="mr-2 h-4 w-4" />
                    {t("devices.wol.wake")}
                  </Button>
                )}
              </div>
              <section>
                <SectionTitle>{t("devices.settings")}</SectionTitle>
                <EditForm device={d} isAdmin={isAdmin} />
              </section>
              <section>
                <SectionTitle>{t("books.tags")}</SectionTitle>
                <DeviceBookTagsSection
                  deviceId={d.id}
                  rustdeskId={d.rustdesk_id}
                  addressBooks={d.address_books}
                  isAdmin={isAdmin}
                />
              </section>
              {(wolOn || d.wol.mac || d.wol.target) && (
                <section>
                  <SectionTitle>{t("devices.wol.title")}</SectionTitle>
                  <DeviceWolSection device={d} />
                </section>
              )}
              <section>
                <SectionTitle>{t("devices.sysinfo")}</SectionTitle>
                <KeyValue
                  items={[
                    [t("devices.hostname"), d.hostname || "—"],
                    [
                      t("devices.os"),
                      <span key="os" className="inline-flex items-center gap-1.5">
                        <OsIcon family={d.os_family} />
                        {d.os || "—"}
                      </span>,
                    ],
                    [t("devices.version"), d.client_version || "—"],
                    [t("devices.osUser"), d.os_username || "—"],
                    [t("devices.cpu"), d.cpu || "—"],
                    [t("devices.memory"), d.memory || "—"],
                    [t("devices.ip"), d.last_seen_ip ? <Mono key="ip">{d.last_seen_ip}</Mono> : "—"],
                    ...(wolOn || d.wol.mac || d.wol.target
                      ? ([
                          [
                            t("devices.wol.mac"),
                            d.wol.mac ? (
                              <span key="mac" className="inline-flex flex-wrap items-center gap-x-2">
                                <Mono>{d.wol.mac}</Mono>
                                {d.wol.manual && <Badge variant="outline">{t("devices.wol.manual")}</Badge>}
                              </span>
                            ) : (
                              "—"
                            ),
                          ],
                          [
                            t("devices.wol.lanIp"),
                            d.wol.ip ? (
                              <span key="lan" className="inline-flex flex-wrap items-center gap-x-2">
                                <Mono>{d.wol.ip}</Mono>
                                <span className="text-muted-foreground">
                                  <RelativeTime iso={d.wol.seen_at} />
                                </span>
                              </span>
                            ) : (
                              "—"
                            ),
                          ],
                          ...(d.wol.target
                            ? ([
                                [
                                  t("devices.wol.target"),
                                  <Mono key="wtgt">
                                    {d.wol.target}:{d.wol.port ?? 9}
                                  </Mono>,
                                ],
                              ] satisfies [string, ReactNode][])
                            : []),
                        ] satisfies [string, ReactNode][])
                      : []),
                    [t("devices.owner"), userLabel(d.owner)],
                    [t("devices.group"), d.device_group?.name ?? "—"],
                    [
                      t("devices.strategy"),
                      d.strategy?.name ? (
                        d.strategy.name
                      ) : d.device_group?.name ? (
                        <span key="strat" className="text-muted-foreground">{t("strategies.inheritedFromGroup")}</span>
                      ) : (
                        <span key="strat" className="text-muted-foreground">{t("strategies.default")}</span>
                      ),
                    ],
                    [t("devices.uuid"), d.uuid ? <Mono key="uuid" className="break-all text-xs">{d.uuid}</Mono> : "—"],
                    [t("devices.lastHeartbeat"), <RelativeTime key="hb" iso={d.last_heartbeat_at} />],
                    [t("devices.sysinfoAt"), <RelativeTime key="si" iso={d.sysinfo_at} />],
                    [t("devices.created"), <RelativeTime key="cr" iso={d.created_at} />],
                  ]}
                />
              </section>
              <section>
                <SectionTitle>{t("devices.recentConnections")}</SectionTitle>
                {d.recent_connections.length === 0 ? (
                  <p className="text-sm text-muted-foreground">{t("devices.noConnections")}</p>
                ) : (
                  <ul className="divide-y rounded-md border text-sm">
                    {d.recent_connections.map((c) => (
                      <li key={c.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
                        <Plug className="h-3.5 w-3.5 text-muted-foreground" />
                        <span className="font-medium">{c.controller_name || c.controller_rustdesk_id || "—"}</span>
                        {c.controller_ip && <Mono className="text-muted-foreground">{c.controller_ip}</Mono>}
                        <ConnTypeBadge type={c.conn_type} />
                        <span className="ml-auto text-xs text-muted-foreground">
                          <RelativeTime iso={c.started_at} /> · {c.ended_at ? formatDuration(c.started_at, c.ended_at) : t("audit.active")}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
              {isAdmin && <RelaySessionsSection device={d} />}
              {d.address_books.length > 0 && (
                <section>
                  <SectionTitle>{t("devices.inBooks")}</SectionTitle>
                  <div className="flex flex-wrap gap-1.5">
                    {d.address_books.map((b) => (
                      <Badge key={b.id} variant="secondary">
                        {b.name}
                      </Badge>
                    ))}
                  </div>
                </section>
              )}
            </>
          )}
        </SheetBody>
        {d && (
          <SheetFooter className="justify-between">
            <Button variant="outline" size="sm" onClick={() => setBookOpen(true)}>
              <BookPlus />
              {t("devices.addToBook")}
            </Button>
            {isAdmin && (
              <div className="flex gap-2">
                <Button variant="outline" size="sm" onClick={() => setConfirm("kick")} disabled={!d.online}>
                  <Power />
                  {t("devices.kick")}
                </Button>
                <Button variant="destructive" size="sm" onClick={() => setConfirm("delete")}>
                  <Trash2 />
                  {t("common.delete")}
                </Button>
              </div>
            )}
          </SheetFooter>
        )}
      </SheetContent>
      {d && (
        <>
          <ConfirmDialog
            open={confirm === "delete"}
            onOpenChange={(o) => !o && setConfirm(null)}
            title={t("devices.deleteTitle", { name: deviceName(d) })}
            description={t("devices.deleteDescription")}
            confirmLabel={t("common.delete")}
            destructive
            pending={del.isPending}
            onConfirm={() => del.mutate()}
          />
          <ConfirmDialog
            open={confirm === "kick"}
            onOpenChange={(o) => !o && setConfirm(null)}
            title={t("devices.kickTitle", { name: deviceName(d) })}
            description={t("devices.kickDescription")}
            confirmLabel={t("devices.kick")}
            pending={kick.isPending}
            onConfirm={() => kick.mutate()}
          />
          <DeviceBulkDialog
            mode="book"
            deviceIds={[d.id]}
            open={bookOpen}
            onOpenChange={setBookOpen}
            bookScope={isAdmin ? "all" : "accessible"}
          />
        </>
      )}
    </Sheet>
  );
}
