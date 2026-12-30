import { useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import {
  Badge,
  Banner,
  Button,
  Checkbox,
  Input,
  InputArea,
  Link,
  Select,
  Switch,
  Tabs,
} from "@cloudflare/kumo";
import {
  ArrowsClockwise,
  Copy,
  GithubLogo,
  Key,
  Lightning,
  PencilSimple,
  Plus,
  ShieldCheck,
  Trash,
  Warning,
} from "@phosphor-icons/react";
import { authApi, dnsApi, settingsApi } from "../api";
import type {
  AuthStatus,
  DNSProviderMeta,
  DNSSyncConfig,
  PasskeyRecord,
  SavedDNSProvider,
  Settings,
} from "../types";
import { ChannelsPanel } from "./ChannelsPanel";
import { FormGrid, Modal, SectionCard } from "./ui";
import { toast } from "../toast";
import type { ThemeMode } from "../theme";
import {
  base64UrlToBuffer,
  bufferToBase64Url,
  formatDate,
  normalizeVersion,
} from "../utils";

export type SettingsTab =
  | "general"
  | "policy"
  | "notifications"
  | "dns"
  | "about";

interface SettingsModalProps {
  open: boolean;
  initialTab: SettingsTab;
  onClose: () => void;
  onTabChange?: (tab: SettingsTab) => void;
  settings: Settings;
  authStatus: AuthStatus;
  themeMode: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  passkeys: PasskeyRecord[];
  savedProviders: SavedDNSProvider[];
  syncConfigs: DNSSyncConfig[];
  dnsMeta: DNSProviderMeta[];
  pendingAggregated: number;
  onReloadSettings: () => Promise<void> | void;
  onReloadAuth: () => Promise<void> | void;
  onReloadPasskeys: () => Promise<void> | void;
  onReloadDomains: () => Promise<void> | void;
  onReloadDNS: () => Promise<void> | void;
  onFlushBatch: () => Promise<void> | void;
  onOpenPasswordModal: () => void;
  onOpenTotpSetup: () => void;
  onDisableTotp: () => void;
  onAddProvider: () => void;
  onEditProvider: (provider: SavedDNSProvider) => void;
  onEditDomainApi: (apex: string) => void;
  onSwitchToImportDns: () => void;
  requestConfirm: (options: {
    title?: string;
    message: string;
    okText?: string;
    cancelText?: string;
    danger?: boolean;
  }) => Promise<boolean>;
}

const STANDARD_TIERS = [30, 15, 10, 7, 5, 3, 1];
const HOURS = Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0"));
const MINUTES = Array.from({ length: 60 }, (_, i) => String(i).padStart(2, "0"));
const HOUR_ITEMS = Object.fromEntries(HOURS.map((h) => [h, `${h} 时`]));
const MINUTE_ITEMS = Object.fromEntries(MINUTES.map((m) => [m, `${m} 分`]));

function toLocalDateTimeInput(rfc?: string): string {
  if (!rfc) return "";
  const d = new Date(rfc);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(
    d.getHours(),
  )}:${pad(d.getMinutes())}`;
}

function fromLocalDateTimeInput(value: string): string {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "";
  return d.toISOString();
}

function parseThresholds(raw?: string): number[] {
  return (raw || "30,15,10,7,5,3,1")
    .split(/[,，\s]+/)
    .map((s) => parseInt(s.trim(), 10))
    .filter((n) => !Number.isNaN(n) && n > 0);
}

export function SettingsModal(props: SettingsModalProps) {
  const {
    open,
    initialTab,
    onClose,
    onTabChange,
    settings,
    authStatus,
    themeMode,
    onThemeChange,
    passkeys,
    savedProviders,
    syncConfigs,
    pendingAggregated,
    onReloadSettings,
    onReloadAuth,
    onReloadPasskeys,
    onReloadDomains,
    onReloadDNS,
    onFlushBatch,
    onOpenPasswordModal,
    onOpenTotpSetup,
    onDisableTotp,
    onAddProvider,
    onEditProvider,
    onEditDomainApi,
    onSwitchToImportDns,
    requestConfirm,
  } = props;

  const [tab, setTab] = useState<SettingsTab>(initialTab);

  // General
  const [defaultTheme, setDefaultTheme] = useState<ThemeMode>(themeMode);
  const [icp, setIcp] = useState("");
  const [mps, setMps] = useState("");
  const [turnstileEnabled, setTurnstileEnabled] = useState(false);
  const [turnstileSiteKey, setTurnstileSiteKey] = useState("");
  const [turnstileSecretKey, setTurnstileSecretKey] = useState("");

  // Policy
  const [interval, setIntervalValue] = useState("12h");
  const [timeout, setTimeoutValue] = useState("10s");
  const [selectedTiers, setSelectedTiers] = useState<number[]>(STANDARD_TIERS);
  const [customTierEnabled, setCustomTierEnabled] = useState(false);
  const [customTierText, setCustomTierText] = useState("");
  const [alertRuleMode, setAlertRuleMode] = useState("tier_once");
  const [panelUrl, setPanelUrl] = useState("");
  const [historyRetention, setHistoryRetention] = useState("30");
  const [notificationRetention, setNotificationRetention] = useState("90");
  const [autoMultiIp, setAutoMultiIp] = useState(false);
  const [sslHttpProbe, setSslHttpProbe] = useState(false);
  const [maintenanceStart, setMaintenanceStart] = useState("");
  const [maintenanceEnd, setMaintenanceEnd] = useState("");
  const [apiToken, setApiToken] = useState("");

  // Notifications
  const [channels, setChannels] = useState<string[]>([]);
  const [notificationMode, setNotificationMode] = useState("realtime");
  const [batchHour, setBatchHour] = useState("09");
  const [batchMinute, setBatchMinute] = useState("00");
  const [appriseEnabled, setAppriseEnabled] = useState(false);
  const [appriseApiUrl, setAppriseApiUrl] = useState("");
  const [appriseUrlsText, setAppriseUrlsText] = useState("");

  // Actions
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [flushing, setFlushing] = useState(false);
  const [syncingConfigId, setSyncingConfigId] = useState<number | null>(null);
  const [syncProviderFilter, setSyncProviderFilter] = useState("all");

  useEffect(() => {
    if (open) setTab(initialTab);
  }, [open, initialTab]);

  useEffect(() => {
    if (
      syncProviderFilter !== "all" &&
      syncProviderFilter !== "none" &&
      !savedProviders.some((p) => String(p.id) === syncProviderFilter)
    ) {
      setSyncProviderFilter("all");
    }
  }, [savedProviders, syncProviderFilter]);

  useEffect(() => {
    if (!open || !settings) return;
    setDefaultTheme(themeMode);
    setIcp(settings.icp || "");
    setMps(settings.mps || "");
    setTurnstileEnabled(!!settings.turnstile_enabled);
    setTurnstileSiteKey(settings.turnstile_site_key || "");
    setTurnstileSecretKey(settings.turnstile_secret_key || "");

    setIntervalValue(settings.interval || "12h");
    setTimeoutValue(settings.timeout || "10s");
    const currentTiers = parseThresholds(settings.alert_thresholds);
    setSelectedTiers(
      currentTiers.filter((n) => STANDARD_TIERS.includes(n)),
    );
    const customTiers = currentTiers.filter(
      (n) => !STANDARD_TIERS.includes(n),
    );
    setCustomTierEnabled(customTiers.length > 0);
    setCustomTierText(customTiers.join(", "));
    setAlertRuleMode(settings.alert_rule_mode || "tier_once");
    setPanelUrl(settings.panel_url || "");
    setHistoryRetention(String(settings.history_retention_days ?? 30));
    setNotificationRetention(
      String(settings.notification_retention_days ?? 90),
    );
    setAutoMultiIp(!!settings.auto_multi_ip);
    setSslHttpProbe(!!settings.ssl_http_probe);
    setMaintenanceStart(toLocalDateTimeInput(settings.maintenance_start));
    setMaintenanceEnd(toLocalDateTimeInput(settings.maintenance_end));
    setApiToken(settings.api_token || "");

    setChannels([...(settings.shoutrrr_urls || [])]);
    setNotificationMode(settings.notification_mode || "realtime");
    const rawBatchTime =
      settings.notification_batch_time ||
      settings.notification_batch_interval ||
      "09:00";
    let h = "09";
    let m = "00";
    if (rawBatchTime && rawBatchTime.includes(":")) {
      const parts = rawBatchTime.split(":");
      if (parts.length === 2) {
        h = parts[0].trim().padStart(2, "0");
        m = parts[1].trim().padStart(2, "0");
      }
    }
    setBatchHour(h);
    setBatchMinute(m);

    setAppriseEnabled(
      !!settings.apprise_available && !!settings.apprise_enabled,
    );
    setAppriseApiUrl(settings.apprise_api_url || "");
    setAppriseUrlsText((settings.apprise_urls || []).join("\n"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, settings]);

  const appriseAvailable = !!settings?.apprise_available;
  const tzText = useMemo(() => {
    const name = (settings?.timezone || "").trim();
    const offset = (settings?.timezone_offset || "").trim();
    if (!name) return "";
    return offset ? `时区: ${name} (${offset})` : `时区: ${name}`;
  }, [settings?.timezone, settings?.timezone_offset]);

  const toggleTier = (value: number, checked: boolean) => {
    setSelectedTiers((prev) => {
      if (checked) {
        if (prev.includes(value)) return prev;
        return [...prev, value];
      }
      return prev.filter((n) => n !== value);
    });
  };

  const filteredSyncConfigs = useMemo(() => {
    if (syncProviderFilter === "all") return syncConfigs;
    if (syncProviderFilter === "none") {
      return syncConfigs.filter((c) => !c.provider_id || c.provider_id <= 0);
    }
    return syncConfigs.filter((c) => String(c.provider_id) === syncProviderFilter);
  }, [syncConfigs, syncProviderFilter]);

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    const merged = new Set<number>(selectedTiers);
    if (customTierEnabled && customTierText.trim()) {
      customTierText
        .split(/[,，\s]+/)
        .forEach((s) => {
          const v = parseInt(s.trim(), 10);
          if (!Number.isNaN(v) && v > 0) merged.add(v);
        });
    }
    const finalTiers = Array.from(merged).sort((a, b) => b - a);
    if (finalTiers.length === 0) finalTiers.push(30, 15, 10, 7, 5, 3, 1);
    const alertThresholds = finalTiers.join(",");
    const batchTime = `${batchHour.padStart(2, "0")}:${batchMinute.padStart(
      2,
      "0",
    )}`;
    const payload = {
      interval,
      threshold_days: 15,
      alert_thresholds: alertThresholds,
      alert_rule_mode: alertRuleMode,
      timeout,
      notification_mode: notificationMode,
      notification_batch_time: batchTime,
      notification_batch_interval: batchTime,
      shoutrrr_urls: channels,
      apprise_enabled: appriseEnabled && appriseAvailable,
      apprise_api_url: appriseApiUrl.trim(),
      apprise_urls: appriseUrlsText
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean),
      turnstile_enabled: turnstileEnabled,
      turnstile_site_key: turnstileSiteKey.trim(),
      turnstile_secret_key: turnstileSecretKey.trim(),
      icp: icp.trim(),
      mps: mps.trim(),
      default_theme: defaultTheme,
      panel_url: panelUrl.trim(),
      history_retention_days:
        parseInt(historyRetention, 10) > 0
          ? parseInt(historyRetention, 10)
          : 30,
      notification_retention_days:
        parseInt(notificationRetention, 10) > 0
          ? parseInt(notificationRetention, 10)
          : 90,
      auto_multi_ip: autoMultiIp,
      ssl_http_probe: sslHttpProbe,
      maintenance_start: fromLocalDateTimeInput(maintenanceStart),
      maintenance_end: fromLocalDateTimeInput(maintenanceEnd),
    };
    setSaving(true);
    try {
      await settingsApi.update(payload);
      toast("系统与安全设置已更新", "success");
      onClose();
      await Promise.all([onReloadSettings(), onReloadAuth()]);
    } catch {
      // handled centrally
    } finally {
      setSaving(false);
    }
  };

  const handleTestNotification = async () => {
    setTesting(true);
    try {
      const res = await settingsApi.testNotification();
      toast(res.message || "测试告警通知已成功发送", "success");
    } catch {
      // handled centrally
    } finally {
      setTesting(false);
    }
  };

  const handleFlushBatch = async () => {
    setFlushing(true);
    try {
      await onFlushBatch();
    } finally {
      setFlushing(false);
    }
  };

  const handleDeletePasskey = async (id: number) => {
    const ok = await requestConfirm({
      message: "确定要删除此 Passkey 凭据吗？删除后将无法使用该密钥进行免密登录。",
      okText: "删除",
      danger: true,
    });
    if (!ok) return;
    try {
      await authApi.passkeyDelete(id);
      toast("Passkey 凭证已删除", "info");
      await onReloadPasskeys();
    } catch {
      // handled centrally
    }
  };

  const handleDeleteProvider = async (p: SavedDNSProvider) => {
    const ok = await requestConfirm({
      message: "确定要删除此 DNS 访问凭据吗？关联的同步规则将无法拉取数据。",
      okText: "删除",
      danger: true,
    });
    if (!ok) return;
    try {
      await dnsApi.deleteProvider(p.id);
      toast("凭据删除成功", "success");
      await onReloadDNS();
    } catch {
      // handled centrally
    }
  };

  const handleDeleteSyncConfig = async (config: DNSSyncConfig) => {
    const ok = await requestConfirm({
      message:
        "确定删除此主域名的动态同步规则与黑名单吗？已导入的监控目标不会被删除。",
      okText: "删除",
      danger: true,
    });
    if (!ok) return;
    try {
      await dnsApi.deleteSyncConfig(config.id);
      toast("规则删除成功", "success");
      await onReloadDNS();
    } catch {
      // handled centrally
    }
  };

  const handleTriggerSync = async (config: DNSSyncConfig) => {
    setSyncingConfigId(config.id);
    toast(`正在从 DNS API 同步 ${config.domain}...`, "info");
    try {
      const res = await dnsApi.syncNow({ sync_config_id: config.id });
      toast(res.message || "同步完成", "success");
      await Promise.all([onReloadDomains(), onReloadDNS()]);
    } catch {
      // handled centrally
    } finally {
      setSyncingConfigId(null);
    }
  };

  const copyToken = async () => {
    if (!apiToken) return;
    try {
      await navigator.clipboard.writeText(apiToken);
      toast("API Token 已复制到剪贴板", "success");
    } catch {
      toast("复制失败，请手动选中复制", "error");
    }
  };

  const version = normalizeVersion(settings?.version);

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="设置"
      className="max-w-3xl"
      bodyClassName="p-0"
      footer={
        <>
          <div>
            {tab === "notifications" && (
              <Button
                type="button"
                variant="secondary"
                size="sm"
                icon={<Lightning size={14} />}
                loading={testing}
                onClick={() => void handleTestNotification()}
              >
                发送测试通知
              </Button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Button type="button" variant="secondary" onClick={onClose}>
              取消
            </Button>
            <Button
              type="submit"
              form="settings-form"
              variant="primary"
              loading={saving}
            >
              保存设置
            </Button>
          </div>
        </>
      }
    >
      <form
        id="settings-form"
        onSubmit={handleSave}
        className="flex flex-col"
      >
        <div className="sticky top-0 z-10 border-b border-kumo-hairline bg-kumo-base px-5 py-3">
          <Tabs
            className="argus-tabs-h9"
            variant="segmented"
            size="base"
            value={tab}
            onValueChange={(v) => {
              const next = v as SettingsTab;
              setTab(next);
              onTabChange?.(next);
            }}
            tabs={[
              { value: "general", label: "常规" },
              { value: "policy", label: "策略" },
              { value: "notifications", label: "通知" },
              { value: "dns", label: "凭据" },
              { value: "about", label: "关于" },
            ]}
          />
        </div>

        <div className="flex flex-col gap-4 p-5">
          {tab === "general" && (
            <>
              <SectionCard
                title="默认配色"
                description="设置系统默认的显示配色外观，支持跟随系统、暗色模式与浅色模式。"
              >
                <Select
                  aria-label="默认配色"
                  className="w-full sm:max-w-xs"
                  value={defaultTheme}
                  onValueChange={(v) => {
                    const mode = (v ?? "auto") as ThemeMode;
                    setDefaultTheme(mode);
                    onThemeChange(mode);
                  }}
                  items={{
                    auto: "跟随系统 (System Auto)",
                    dark: "深色模式 (Dark Mode)",
                    light: "浅色模式 (Light Mode)",
                  }}
                />
              </SectionCard>

              <SectionCard
                title="修改密码"
                description="修改当前管理员账户的登录密码。"
                actions={
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    icon={<Key size={14} />}
                    onClick={onOpenPasswordModal}
                  >
                    修改密码
                  </Button>
                }
              />

              <SectionCard
                title="Passkey"
                description="支持 Bitwarden 密码管理器插件、Touch ID、Windows Hello、YubiKey 等硬件与生物识别凭据。"
                actions={
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    icon={<Plus size={14} />}
                    onClick={async () => {
                      try {
                        const options = await authApi.passkeyRegisterStart();
                        if (!options?.publicKey) throw new Error("无效的 Passkey 注册参数");
                        options.publicKey.challenge = base64UrlToBuffer(
                          options.publicKey.challenge,
                        );
                        if (options.publicKey.user?.id) {
                          options.publicKey.user.id = base64UrlToBuffer(
                            options.publicKey.user.id,
                          );
                        }
                        if (options.publicKey.excludeCredentials) {
                          options.publicKey.excludeCredentials.forEach(
                            (cred: any) => {
                              cred.id = base64UrlToBuffer(cred.id);
                            },
                          );
                        }
                        const credential = (await navigator.credentials.create({
                          publicKey: options.publicKey,
                        })) as PublicKeyCredential | null;
                        if (!credential) return;
                        const response =
                          credential.response as AuthenticatorAttestationResponse;
                        await authApi.passkeyRegisterFinish({
                          id: credential.id,
                          rawId: bufferToBase64Url(credential.rawId),
                          type: credential.type,
                          response: {
                            attestationObject: bufferToBase64Url(
                              response.attestationObject,
                            ),
                            clientDataJSON: bufferToBase64Url(
                              response.clientDataJSON,
                            ),
                          },
                        });
                        toast("Passkey 凭证添加成功", "success");
                        await onReloadPasskeys();
                      } catch (err: any) {
                        if (err?.name !== "NotAllowedError") {
                          toast(err?.message || "Passkey 注册失败", "error");
                        }
                      }
                    }}
                  >
                    添加 Passkey
                  </Button>
                }
              >
                {passkeys.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-kumo-line px-3 py-4 text-center text-xs text-kumo-subtle">
                    暂未绑定 Passkey 凭证
                  </div>
                ) : (
                  <div className="flex flex-col gap-2">
                    {passkeys.map((p) => (
                      <div
                        key={p.id}
                        className="flex items-center justify-between gap-2 rounded-lg border border-kumo-line px-3 py-2"
                      >
                        <div className="min-w-0">
                          <div className="text-sm font-medium text-kumo-strong">
                            {p.name}
                          </div>
                          <div className="text-xs text-kumo-subtle">
                            创建时间: {formatDate(p.created_at)}
                          </div>
                        </div>
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          icon={<Trash size={13} />}
                          className="text-kumo-danger"
                          onClick={() => void handleDeletePasskey(p.id)}
                        >
                          删除
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </SectionCard>

              <SectionCard
                title="两步验证 2FA"
                description="使用 Bitwarden、1Password 或 Google Authenticator 动态 6 位口令保护登录。"
                actions={
                  authStatus.totp_enabled ? (
                    <div className="flex items-center gap-2">
                      <Badge variant="success">已开启保护</Badge>
                      <Button
                        type="button"
                        variant="secondary-destructive"
                        size="sm"
                        onClick={onDisableTotp}
                      >
                        关闭 2FA
                      </Button>
                    </div>
                  ) : (
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={onOpenTotpSetup}
                    >
                      配置 2FA
                    </Button>
                  )
                }
              />

              <SectionCard
                title="Cloudflare Turnstile"
                description="在后台登录页启用智能人机安全验证。通过验证后若密码输错，不会重复触发验证。"
                actions={
                  <Checkbox
                    label="启用 Turnstile"
                    checked={turnstileEnabled}
                    onCheckedChange={(v) => setTurnstileEnabled(!!v)}
                  />
                }
              >
                {turnstileEnabled && (
                  <FormGrid>
                    <Input
                      label="Site Key (公钥)"
                      placeholder="0x4AAAAAA..."
                      value={turnstileSiteKey}
                      onChange={(e) => setTurnstileSiteKey(e.target.value)}
                    />
                    <Input
                      label="Secret Key (私钥)"
                      type="password"
                      placeholder="0x4AAAAAA..."
                      value={turnstileSecretKey}
                      onChange={(e) => setTurnstileSecretKey(e.target.value)}
                    />
                  </FormGrid>
                )}
              </SectionCard>

              <SectionCard
                title="备案信息"
                description="配置站点的 ICP 备案与公安公网安备号，将在未登录状态（登录页与初始化页）的底部显示。"
              >
                <FormGrid>
                  <Input
                    label="ICP 备案号"
                    placeholder="例如: 浙ICP备2023000000号-1"
                    description="未登录访问时自动链接至工信部备案系统 (beian.miit.gov.cn)"
                    value={icp}
                    onChange={(e) => setIcp(e.target.value)}
                  />
                  <Input
                    label="MPS 公网安备号"
                    placeholder="例如: 浙公网安备 33010602000000号"
                    description="未登录访问时自动链接至全国公安机关互联网站安全管理服务平台"
                    value={mps}
                    onChange={(e) => setMps(e.target.value)}
                  />
                </FormGrid>
              </SectionCard>
            </>
          )}

          {tab === "policy" && (
            <>
              <SectionCard
                title="巡检与连接参数"
                description="配置系统后台探测执行周期与单次网络连接超时时间。"
              >
                <FormGrid>
                  <Input
                    label="巡检执行周期"
                    placeholder="例如: 12h, 6h, 1h, 24h"
                    description="例如: 1h、6h、12h、24h"
                    value={interval}
                    onChange={(e) => setIntervalValue(e.target.value)}
                    required
                  />
                  <Input
                    label="单次网络超时时间"
                    placeholder="10s"
                    description="例如: 5s, 10s"
                    value={timeout}
                    onChange={(e) => setTimeoutValue(e.target.value)}
                    required
                  />
                </FormGrid>
              </SectionCard>

              <SectionCard
                title="监控与数据保留"
                description="配置面板公网地址、历史数据保留策略、自动多 IP 探测与全局维护窗口。"
              >
                <div className="flex flex-col gap-4">
                  <Input
                    label="面板公网地址 (Panel URL)"
                    placeholder="例如: https://argus.example.com（留空则使用环境变量 PANEL_URL）"
                    description="用于通知消息中的面板链接与跳转头；留空时回退到服务端环境变量 PANEL_URL。"
                    value={panelUrl}
                    onChange={(e) => setPanelUrl(e.target.value)}
                  />
                  <FormGrid>
                    <Input
                      label="检测历史保留天数"
                      type="number"
                      min={1}
                      placeholder="30"
                      description="默认 30 天，超出天数的历史巡检记录将被自动清理。"
                      value={historyRetention}
                      onChange={(e) => setHistoryRetention(e.target.value)}
                    />
                    <Input
                      label="站内通知保留天数"
                      type="number"
                      min={1}
                      placeholder="90"
                      description="默认 90 天，超出天数的站内通知记录将被自动清理。"
                      value={notificationRetention}
                      onChange={(e) => setNotificationRetention(e.target.value)}
                    />
                  </FormGrid>
                  <div>
                    <Switch
                      label="自动探测所有 A/AAAA 记录"
                      checked={autoMultiIp}
                      onCheckedChange={setAutoMultiIp}
                    />
                    <p className="mt-1 pl-[3.25rem] text-xs text-kumo-subtle">
                      开启后自动解析目标域名的全部 A/AAAA 记录，并分别探测各节点证书状态。
                    </p>
                  </div>
                  <div>
                    <Switch
                      label="HTTPS 应用层探测 (HSTS 检测)"
                      checked={sslHttpProbe}
                      onCheckedChange={setSslHttpProbe}
                    />
                    <p className="mt-1 pl-[3.25rem] text-xs text-kumo-subtle">
                      开启后额外发起 HTTPS 请求探测 HSTS 响应头，用于展示证书站点的 HSTS 安全策略。
                    </p>
                  </div>
                  <div>
                    <Switch
                      label="采集 HSTS 响应头"
                      checked={sslHttpProbe}
                      onCheckedChange={setSslHttpProbe}
                    />
                    <p className="mt-1 pl-[3.25rem] text-xs text-kumo-subtle">
                      开启后额外发起 HTTPS 请求读取 Strict-Transport-Security 头；会增加少量巡检耗时。
                    </p>
                  </div>
                  <FormGrid>
                    <Input
                      label="全局维护窗口开始时间 (RFC3339)"
                      type="datetime-local"
                      description="留空表示不启用维护窗口；窗口期间将抑制所有外部通知。"
                      value={maintenanceStart}
                      onChange={(e) => setMaintenanceStart(e.target.value)}
                    />
                    <Input
                      label="全局维护窗口结束时间 (RFC3339)"
                      type="datetime-local"
                      description="维护窗口结束后自动恢复外部通知推送。"
                      value={maintenanceEnd}
                      onChange={(e) => setMaintenanceEnd(e.target.value)}
                    />
                  </FormGrid>
                  <div>
                    <div className="flex items-end gap-2">
                      <Input
                        label="状态 API Bearer Token（只读）"
                        className="flex-1"
                        readOnly
                        value={apiToken}
                        placeholder="API Token 将在服务端生成后显示"
                        description="只读字段，用于状态查询 API 的 Authorization: Bearer 认证。"
                        onChange={() => undefined}
                      />
                      <Button
                        type="button"
                        variant="secondary"
                        icon={<Copy size={14} />}
                        disabled={!apiToken}
                        onClick={() => void copyToken()}
                        className="mb-6"
                      >
                        复制
                      </Button>
                    </div>
                  </div>
                </div>
              </SectionCard>

              <SectionCard
                title="告警天数阶梯"
                description="勾选需要触发告警通知的剩余天数档位，支持多选以及填写自定义天数。"
              >
                <div className="flex flex-wrap gap-x-5 gap-y-3">
                  {STANDARD_TIERS.map((tier) => (
                    <Checkbox
                      key={tier}
                      label={`${tier} 天`}
                      checked={selectedTiers.includes(tier)}
                      onCheckedChange={(checked) => toggleTier(tier, !!checked)}
                    />
                  ))}
                  <Checkbox
                    label="自定义"
                    checked={customTierEnabled}
                    onCheckedChange={(v) => setCustomTierEnabled(!!v)}
                  />
                </div>
                {customTierEnabled && (
                  <div className="mt-3">
                    <Input
                      label="自定义阶梯天数"
                      placeholder="输入其他天数，多个天数用英文逗号隔开，例如: 60, 45"
                      description="自定义天数将自动与标准阶梯合并并按降序生效"
                      value={customTierText}
                      onChange={(e) => setCustomTierText(e.target.value)}
                    />
                  </div>
                )}
              </SectionCard>

              <SectionCard
                title="通知触发规则"
                description="设置目标处于告警阶梯范围内的通知频次与去重策略。"
              >
                <Select
                  aria-label="通知触发规则"
                  className="w-full"
                  value={alertRuleMode}
                  onValueChange={(v) => setAlertRuleMode(v ?? "tier_once")}
                  items={{
                    tier_once:
                      "按阶梯单次通知 (第一档通知一次、第二档再通知一次，中间不通知；续期不通知)",
                    daily:
                      "每天通知 (处于设定的临期阶梯天数内时，每天巡检均发送一次通知)",
                  }}
                />
                <p className="mt-1.5 text-xs text-kumo-subtle">
                  推荐选择「按阶梯单次通知」，避免每天重复收到处于相同到期区间的冗余消息。
                </p>
              </SectionCard>
            </>
          )}

          {tab === "notifications" && (
            <>
              <SectionCard
                title="通知发送策略"
                description="可选择单条异常即时推送，或在指定频率内汇总合并后统一发送，避免告警风暴。"
                actions={
                  pendingAggregated > 0 ? (
                    <Badge variant="secondary">
                      待发合并队列: <strong>{pendingAggregated}</strong>
                    </Badge>
                  ) : undefined
                }
              >
                <FormGrid>
                  <Select
                    label="推送模式"
                    value={notificationMode}
                    onValueChange={(v) =>
                      setNotificationMode(v ?? "realtime")
                    }
                    items={{
                      realtime: "实时通知 (每次检测发现异常即刻推送)",
                      batch: "合并通知 (聚合周期内汇总合并后发送)",
                    }}
                    className="w-full"
                  />
                  {notificationMode === "batch" && (
                    <div>
                      <div className="mb-1.5 flex items-center justify-between gap-2">
                        <span className="text-sm font-medium text-kumo-strong">
                          合并发送时间
                        </span>
                        {tzText && (
                          <Badge variant="secondary">{tzText}</Badge>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Select
                          aria-label="小时"
                          className="flex-1"
                          value={batchHour}
                          onValueChange={(v) => setBatchHour(v ?? "09")}
                          items={HOUR_ITEMS}
                        />
                        <span className="font-bold text-kumo-subtle">:</span>
                        <Select
                          aria-label="分钟"
                          className="flex-1"
                          value={batchMinute}
                          onValueChange={(v) => setBatchMinute(v ?? "00")}
                          items={MINUTE_ITEMS}
                        />
                      </div>
                    </div>
                  )}
                </FormGrid>
                {notificationMode === "batch" && (
                  <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-dashed border-kumo-line pt-3">
                    <span className="text-xs text-kumo-subtle">
                      队列中的待处理告警将于每日设定时刻自动合并发出，亦可在此随时手动即刻合并推送。
                    </span>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      icon={<Lightning size={14} />}
                      loading={flushing}
                      onClick={() => void handleFlushBatch()}
                    >
                      立即发送待合并通知
                    </Button>
                  </div>
                )}
              </SectionCard>

              <ChannelsPanel
                channels={channels}
                onChange={setChannels}
                requestConfirm={requestConfirm}
              />

              <SectionCard
                title={
                  <span className="flex flex-wrap items-center gap-2">
                    Apprise 扩展通知网关
                    <Badge variant={appriseAvailable ? "purple" : "neutral"}>
                      {appriseAvailable
                        ? "支持 100+ 渠道 · 飞书/钉钉/企微"
                        : "compose.yml 未启用（不可设置）"}
                    </Badge>
                  </span>
                }
              >
                {!appriseAvailable && (
                  <Banner
                    variant="alert"
                    size="sm"
                    icon={<Warning weight="fill" />}
                    description="compose.yml 中未启用 Apprise 服务。如需启用飞书、钉钉、企微等扩展通知，请在 compose.yml 中取消 apprise 注释并重启容器。"
                  />
                )}
                <div className="mt-3">
                  <Checkbox
                    label="启用 Apprise 转发网关"
                    checked={appriseEnabled && appriseAvailable}
                    disabled={!appriseAvailable}
                    onCheckedChange={(v) => setAppriseEnabled(!!v)}
                  />
                </div>
                {appriseAvailable && appriseEnabled && (
                  <div className="mt-3 flex flex-col gap-4">
                    <Input
                      label="Apprise API 地址"
                      placeholder="http://apprise:8000/notify"
                      value={appriseApiUrl}
                      onChange={(e) => setAppriseApiUrl(e.target.value)}
                    />
                    <InputArea
                      label="Apprise 渠道 URLs (每行一条)"
                      rows={3}
                      className="font-mono text-xs"
                      placeholder={"lark://token\ndingtalk://token\nwecombot://bot_key"}
                      value={appriseUrlsText}
                      onChange={(e) => setAppriseUrlsText(e.target.value)}
                    />
                  </div>
                )}
              </SectionCard>
            </>
          )}

          {tab === "dns" && (
            <div className="flex flex-col gap-4">
              <SectionCard
                title="API 凭据"
                description="自动续期识别直接复用这里的凭据，同一平台可添加多个账号。Cloudflare 需 SSL and Certificates Read；阿里云 ESA 需 esa:ListCertificates；EdgeOne 需 QcloudTEOReadOnlyAccess。"
                actions={
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={onSwitchToImportDns}
                    >
                      切换为 API 导入
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      icon={<Plus size={14} />}
                      onClick={onAddProvider}
                    >
                      新增
                    </Button>
                  </div>
                }
              >
                {savedProviders.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-kumo-line px-3 py-4 text-center text-xs text-kumo-subtle">
                    暂无已保存的 DNS API 凭据，点击右上角 “+ 新增凭据” 添加。
                  </div>
                ) : (
                  <div className="flex flex-col gap-2">
                    {savedProviders.map((p) => (
                      <div
                        key={p.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-kumo-line px-3 py-2.5"
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-kumo-strong">
                              {p.name}
                            </span>
                            <Badge variant="blue">{p.provider_type}</Badge>
                          </div>
                          <div className="mt-0.5 text-xs text-kumo-subtle">
                            密钥: <code className="font-mono">{p.auth_key_mask}</code>{" "}
                            · 更新时间: {formatDate(p.updated_at)}
                          </div>
                        </div>
                        <div className="flex items-center gap-1">
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            icon={<PencilSimple size={13} />}
                            onClick={() => onEditProvider(p)}
                          >
                            编辑
                          </Button>
                          <Button
                            type="button"
                            variant="secondary-destructive"
                            size="sm"
                            icon={<Trash size={13} />}
                            onClick={() => void handleDeleteProvider(p)}
                          >
                            删除
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </SectionCard>

              <SectionCard
                title="同步规则与黑名单"
                description={`管理域名的自动同步状态与过滤黑名单（当前显示 ${filteredSyncConfigs.length} / ${syncConfigs.length} 条）`}
                actions={
                  <Select
                    aria-label="按 API 凭据筛选同步规则"
                    className="w-56"
                    value={syncProviderFilter}
                    onValueChange={(v) => setSyncProviderFilter(v ?? "all")}
                    items={[
                      { value: "all", label: `全部凭据 (${syncConfigs.length})` },
                      { value: "none", label: "未关联凭据" },
                      ...savedProviders.map((p) => ({
                        value: String(p.id),
                        label: `${p.name} · ${p.provider_type} (${syncConfigs.filter((c) => c.provider_id === p.id).length})`,
                      })),
                    ]}
                  />
                }
              >
                {syncConfigs.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-kumo-line px-3 py-4 text-center text-xs text-kumo-subtle">
                    暂无域名同步规则与黑名单。在“域名 API”中勾选自动同步即可在此管理。
                  </div>
                ) : filteredSyncConfigs.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-kumo-line px-3 py-4 text-center text-xs text-kumo-subtle">
                    当前筛选条件下暂无同步规则，请切换 API 凭据或选择“全部凭据”。
                  </div>
                ) : (
                  <div className="flex flex-col gap-2">
                    {filteredSyncConfigs.map((c) => (
                      <div
                        key={c.id}
                        className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-kumo-line px-3 py-2.5"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-sm font-semibold text-kumo-strong">
                              {c.domain}
                            </span>
                            <Badge variant="purple">
                              {c.provider_name ||
                                c.provider_type ||
                                "DNS 凭据"}
                            </Badge>
                            {c.cron_spec && (
                              <Badge variant="purple">
                                计划: {c.cron_spec}
                              </Badge>
                            )}
                            {c.auto_sync ? (
                              <Badge variant="success">自动巡检同步</Badge>
                            ) : (
                              <Badge variant="neutral">手动同步</Badge>
                            )}
                            {c.is_disabled && (
                              <Badge variant="neutral">已禁用 API 模式</Badge>
                            )}
                          </div>
                          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                            <span className="text-xs text-kumo-subtle">
                              过滤黑名单:
                            </span>
                            {c.blacklist && c.blacklist.length > 0 ? (
                              c.blacklist.map((b) => (
                                <Badge key={b} variant="warning">
                                  {b}
                                </Badge>
                              ))
                            ) : (
                              <span className="text-xs text-kumo-subtle">
                                无黑名单限制
                              </span>
                            )}
                          </div>
                          <div
                            className={`mt-1 text-xs ${
                              c.last_sync_status &&
                              c.last_sync_status.includes("失败")
                                ? "text-kumo-danger"
                                : "text-kumo-success"
                            }`}
                          >
                            {c.last_sync_at
                              ? `上次同步: ${formatDate(c.last_sync_at)}`
                              : "尚未执行同步"}
                            {c.last_sync_status
                              ? ` · ${c.last_sync_status}`
                              : ""}
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center gap-1">
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            onClick={() => onEditDomainApi(c.domain)}
                          >
                            编辑
                          </Button>
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            icon={<ArrowsClockwise size={13} />}
                            loading={syncingConfigId === c.id}
                            onClick={() => void handleTriggerSync(c)}
                          >
                            立即同步
                          </Button>
                          <Button
                            type="button"
                            variant="secondary-destructive"
                            size="sm"
                            icon={<Trash size={13} />}
                            onClick={() => void handleDeleteSyncConfig(c)}
                          >
                            删除
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </SectionCard>
                    </div>
          )}

          {tab === "about" && (
            <SectionCard>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="flex items-center gap-3">
                  <div className="flex size-12 items-center justify-center rounded-xl bg-kumo-brand text-white shadow-md">
                    <ShieldCheck size={26} weight="duotone" />
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-lg font-semibold text-kumo-strong">
                        Argus
                      </h3>
                      <Badge variant="secondary">{version}</Badge>
                    </div>
                    <p className="mt-0.5 text-sm text-kumo-subtle">
                      极简轻量级 SSL 证书与域名监控守护系统
                    </p>
                  </div>
                </div>
                <Link
                  href="https://github.com/eallion/argus"
                  target="_blank"
                  rel="noopener noreferrer"
                  variant="plain"
                >
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    icon={<GithubLogo size={15} />}
                  >
                    GitHub
                  </Button>
                </Link>
              </div>
              <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  { label: "开源协议", value: "MIT License" },
                  { label: "作者", value: "eallion" },
                  { label: "后端技术", value: "Go (Golang)" },
                  { label: "前端架构", value: "React + Kumo" },
                ].map((item) => (
                  <div
                    key={item.label}
                    className="rounded-lg border border-kumo-hairline bg-kumo-recessed px-3 py-2"
                  >
                    <div className="text-[11px] text-kumo-subtle">
                      {item.label}
                    </div>
                    <div className="mt-0.5 text-sm font-medium text-kumo-strong">
                      {item.value}
                    </div>
                  </div>
                ))}
              </div>
            </SectionCard>
          )}
        </div>
      </form>
    </Modal>
  );
}
