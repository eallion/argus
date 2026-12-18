import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  Banner,
  Button,
  Checkbox,
  Input,
  InputArea,
  Select,
} from "@cloudflare/kumo";
import { ShieldCheck } from "@phosphor-icons/react";
import { dnsApi } from "../api";
import type {
  DNSProviderMeta,
  DNSSyncConfig,
  SavedDNSProvider,
} from "../types";
import {
  DNS_PROVIDER_PERMISSIONS,
  DNS_PROVIDER_TYPE_LABELS,
} from "../channels";
import { toast } from "../toast";
import { Modal, ModalFooter } from "./ui";

const PROVIDER_TYPE_ITEMS = Object.fromEntries(
  DNS_PROVIDER_TYPE_LABELS.map((x) => [x.value, x.label]),
);

function getPermissionInfo(
  providerType: string,
  dnsMeta: DNSProviderMeta[],
) {
  const meta = dnsMeta.find((m) => m.type === providerType);
  const custom = DNS_PROVIDER_PERMISSIONS[providerType];
  if (custom) {
    return {
      title: custom.title,
      detail: meta?.required_permissions || custom.detail,
    };
  }
  if (meta?.required_permissions) {
    return {
      title: `${meta.name || providerType} 权限要求`,
      detail: meta.required_permissions,
    };
  }
  return null;
}

export function DNSProviderModal({
  open,
  provider,
  dnsMeta,
  onClose,
  onSaved,
}: {
  open: boolean;
  provider: SavedDNSProvider | null;
  dnsMeta: DNSProviderMeta[];
  onClose: () => void;
  onSaved: () => Promise<void> | void;
}) {
  const [name, setName] = useState("");
  const [providerType, setProviderType] = useState("cloudflare");
  const [authKey, setAuthKey] = useState("");
  const [authSecret, setAuthSecret] = useState("");
  const [saving, setSaving] = useState(false);
  const secretRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    if (provider) {
      setName(provider.name);
      setProviderType(provider.provider_type);
      setAuthKey(provider.auth_key_mask);
      setAuthSecret(provider.has_secret ? "********" : "");
    } else {
      setName("");
      setProviderType("cloudflare");
      setAuthKey("");
      setAuthSecret("");
    }
  }, [open, provider]);

  const meta = dnsMeta.find((m) => m.type === providerType);
  const showSecret = meta ? meta.auth_fields.includes("auth_secret") : true;
  const permissionInfo = getPermissionInfo(providerType, dnsMeta);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (
      providerType === "cloudflare" &&
      /^[0-9a-fA-F]{37}$/.test(authKey.trim()) &&
      !authSecret.trim()
    ) {
      toast(
        "检测到您输入的是 Cloudflare Global API Key (37位十六进制)，请务必填写绑定的账号邮箱！若使用 API Token 则无需邮箱。",
        "warning",
      );
      secretRef.current?.focus();
      return;
    }
    setSaving(true);
    try {
      await dnsApi.saveProvider({
        id: provider?.id || 0,
        name: name.trim(),
        provider_type: providerType,
        auth_key: authKey.trim(),
        auth_secret: authSecret.trim(),
      });
      toast("DNS 接口凭据保存成功", "success");
      onClose();
      await onSaved();
    } catch {
      // handled centrally
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={provider ? "编辑凭据" : "添加凭据"}
      className="max-w-lg"
    >
      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <Input
          label="凭据备注名称"
          placeholder="如：我的生产环境 Cloudflare 账号"
          value={name}
          onChange={(e) => setName(e.target.value)}
          required
        />
        <Select
          label="DNS 服务商类型"
          value={providerType}
          onValueChange={(v) => setProviderType(v ?? "cloudflare")}
          items={PROVIDER_TYPE_ITEMS}
          className="w-full"
        />
        {permissionInfo && (
          <Banner
            variant="secondary"
            size="sm"
            icon={<ShieldCheck size={15} />}
            title={permissionInfo.title}
            description={
              <span className="whitespace-pre-line">
                {permissionInfo.detail}
              </span>
            }
          />
        )}
        <Input
          label={
            <>
              {meta?.key_label || "API Token / AccessKey ID"}{" "}
              <span className="text-kumo-danger">*</span>
            </>
          }
          type="password"
          placeholder={`请输入 ${meta?.key_label || "密钥或 Token"}`}
          autoComplete="off"
          value={authKey}
          onChange={(e) => setAuthKey(e.target.value)}
          required
        />
        {showSecret && (
          <Input
            ref={secretRef}
            label={
              <>
                {meta?.secret_label || "AccessKey Secret / 邮箱"}{" "}
                <span className="text-kumo-subtle">(可选)</span>
              </>
            }
            type="password"
            placeholder={
              providerType === "cloudflare"
                ? "若使用 Global Key 必填 Cloudflare 登录邮箱，Token 请留空"
                : `请输入 ${meta?.secret_label || "Secret 或邮箱"}`
            }
            autoComplete="off"
            value={authSecret}
            onChange={(e) => setAuthSecret(e.target.value)}
          />
        )}
        <ModalFooter className="-mx-5 -mb-5 mt-1">
          <Button type="button" variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button type="submit" variant="primary" loading={saving}>
            保存凭据
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

export function DomainApiModal({
  open,
  apex,
  savedProviders,
  syncConfigs,
  onClose,
  onSavedDomains,
  onReloadDNS,
  onEditProvider,
  onAddProvider,
  requestConfirm,
}: {
  open: boolean;
  apex: string;
  savedProviders: SavedDNSProvider[];
  syncConfigs: DNSSyncConfig[];
  onClose: () => void;
  onSavedDomains: () => Promise<void> | void;
  onReloadDNS: () => Promise<void> | void;
  onEditProvider: (provider: SavedDNSProvider) => void;
  onAddProvider: () => void;
  requestConfirm: (options: {
    title?: string;
    message: string;
    okText?: string;
    cancelText?: string;
    danger?: boolean;
  }) => Promise<boolean>;
}) {
  const [configId, setConfigId] = useState(0);
  const [domain, setDomain] = useState("");
  const [hasConfig, setHasConfig] = useState(false);
  const [providerIdStr, setProviderIdStr] = useState("");
  const [zoneId, setZoneId] = useState("");
  const [defaultPort, setDefaultPort] = useState("443");
  const [blacklistText, setBlacklistText] = useState("");
  const [cronSpec, setCronSpec] = useState("");
  const [autoSync, setAutoSync] = useState(true);
  const [checkDomain, setCheckDomain] = useState(true);
  const [isDisabled, setIsDisabled] = useState(false);
  const [saving, setSaving] = useState(false);
  const [syncing, setSyncing] = useState(false);

  useEffect(() => {
    if (!open) return;
    const normApex = (apex || "").toLowerCase();
    const conf = syncConfigs.find(
      (c) => (c.domain || "").toLowerCase() === normApex,
    );
    setDomain(normApex);
    setConfigId(conf ? conf.id : 0);
    setHasConfig(!!conf);
    if (conf && conf.provider_id) {
      setProviderIdStr(String(conf.provider_id));
    } else if (savedProviders.length > 0) {
      setProviderIdStr(String(savedProviders[0].id));
    } else {
      setProviderIdStr("");
    }
    setZoneId(conf ? conf.zone_id || "" : "");
    setDefaultPort(conf ? conf.default_port || "443" : "443");
    setBlacklistText(
      conf && conf.blacklist && conf.blacklist.length > 0
        ? conf.blacklist.join("\n")
        : "",
    );
    setCronSpec(conf ? conf.cron_spec || "" : "");
    setAutoSync(conf ? !!conf.auto_sync : true);
    setCheckDomain(conf ? conf.check_domain !== false : true);
    setIsDisabled(!!(conf && conf.is_disabled));
  }, [open, apex, syncConfigs, savedProviders]);

  const providerItems = savedProviders.map((p) => ({
    label: `${p.name} · ${p.provider_type} (${p.auth_key_mask})`,
    value: String(p.id),
  }));

  const selectedProvider = savedProviders.find(
    (p) => String(p.id) === providerIdStr,
  );

  const saveConfig = async (triggerSyncNow: boolean) => {
    const dom = domain.trim();
    if (!dom) {
      toast("主域名不能为空", "error");
      return;
    }
    const providerId = parseInt(providerIdStr || "0", 10) || 0;
    if (autoSync && !providerId) {
      toast("开启后台自动同步时必须选择关联的 DNS 账号凭据", "error");
      return;
    }
    const blacklist = blacklistText
      .split(/[\r\n,]+/)
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length > 0);

    setSaving(true);
    if (triggerSyncNow) setSyncing(true);
    try {
      const res = await dnsApi.saveSyncConfig({
        id: configId,
        provider_id: providerId,
        domain: dom,
        zone_id: zoneId.trim(),
        blacklist,
        auto_sync: autoSync,
        check_domain: checkDomain,
        is_disabled: isDisabled,
        cron_spec: cronSpec.trim(),
        default_port: defaultPort.trim() || "443",
      });
      const savedId = res && res.id ? res.id : configId;
      toast("域名 API 配置已保存", "success");

      if (triggerSyncNow) {
        toast(`正在从 DNS API 动态同步 ${dom} 的子域名...`, "info");
        try {
          const syncRes = await dnsApi.syncNow(
            { sync_config_id: savedId },
            true,
          );
          toast(syncRes.message || "动态同步完成", "success");
        } catch (syncErr: any) {
          toast(`保存成功，但同步出错: ${syncErr.message || syncErr}`, "warning");
        }
      }

      onClose();
      await Promise.all([onSavedDomains(), onReloadDNS()]);
    } catch {
      // handled centrally
    } finally {
      setSaving(false);
      setSyncing(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    await saveConfig(false);
  };

  const handleUnbind = async () => {
    if (!configId) return;
    const ok = await requestConfirm({
      message: `确定要解绑 ${domain} 的 API 同步规则吗？解绑后将恢复为纯手动监控目标。`,
      okText: "解绑",
      danger: true,
    });
    if (!ok) return;
    try {
      await dnsApi.deleteSyncConfig(configId);
      toast("已解绑域名 API 同步规则", "success");
      onClose();
      await onReloadDNS();
    } catch {
      // handled centrally
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={hasConfig ? "编辑主域名 API 与凭据" : "配置域名 DNS API 模式"}
      className="max-w-2xl"
    >
      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Input
            label="目标主域名"
            value={domain}
            readOnly
            className="cursor-not-allowed font-mono font-semibold opacity-85"
          />
          <div>
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="text-sm font-medium text-kumo-default">
                关联 API 凭据 <span className="text-kumo-danger">*</span>
              </span>
              <button
                type="button"
                className="text-xs text-kumo-link underline underline-offset-2"
                onClick={() => {
                  if (selectedProvider) onEditProvider(selectedProvider);
                  else onAddProvider();
                }}
              >
                {savedProviders.length === 0 ? "+ 新建凭据" : "修改当前密钥"}
              </button>
            </div>
            <Select
              aria-label="关联 API 凭据"
              className="w-full"
              value={providerIdStr}
              onValueChange={(v) => setProviderIdStr(v ?? "")}
              items={providerItems}
              placeholder="-- 请选择凭据账号 --"
            >
              {savedProviders.length === 0 ? (
                <Select.Option value="" disabled>
                  -- 暂无可用的凭据账号，请先添加凭据 --
                </Select.Option>
              ) : (
                savedProviders.map((p) => (
                  <Select.Option key={p.id} value={String(p.id)}>
                    {`${p.name} · ${p.provider_type} (${p.auth_key_mask})`}
                  </Select.Option>
                ))
              )}
            </Select>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Input
            label="Zone ID / 区域代码 (可选)"
            placeholder="留空则自动按主域名匹配"
            value={zoneId}
            onChange={(e) => setZoneId(e.target.value)}
          />
          <Input
            label="默认探测端口"
            placeholder="443"
            value={defaultPort}
            onChange={(e) => setDefaultPort(e.target.value)}
          />
        </div>

        <InputArea
          label="子域名黑名单过滤规则 (每行一条或以逗号分隔)"
          rows={3}
          className="font-mono text-xs"
          placeholder={"dev.example.com\ninternal.*\ntest"}
          description="匹配黑名单规则的子域名不会被导入监控。"
          value={blacklistText}
          onChange={(e) => setBlacklistText(e.target.value)}
        />

        <Input
          label="主域名巡检任务计划 (可选)"
          placeholder="例如：12h、1d、0 */6 * * *（留空则使用系统默认间隔与打散机制）"
          description="支持自然语言周期（如 12h, 1d, 3d）或标准 5 位 Cron 表达式。触发巡检时将先自动同步 DNS 记录（遵守黑名单）再巡检所有子域名。"
          value={cronSpec}
          onChange={(e) => setCronSpec(e.target.value)}
        />

        <Checkbox
          label="开启后台定时自动拉取最新解析记录并过滤同步"
          checked={autoSync}
          onCheckedChange={(v) => setAutoSync(!!v)}
        />

        <Checkbox
          label="主域名检查域名过期 (RDAP)（子域名默认不检测）"
          checked={checkDomain}
          onCheckedChange={(v) => setCheckDomain(!!v)}
        />

        <div className="rounded-lg border border-dashed border-kumo-danger/30 bg-kumo-danger-tint p-3">
          <Checkbox
            label={
              <span className="font-medium text-kumo-danger">
                禁用 API 模式（停用 API 自动同步并恢复普通按钮样式，仅监控手动添加的子域名）
              </span>
            }
            checked={isDisabled}
            onCheckedChange={(v) => setIsDisabled(!!v)}
          />
        </div>

        <ModalFooter className="-mx-5 -mb-5 mt-1">
          <div>
            {hasConfig && (
              <Button
                type="button"
                variant="secondary-destructive"
                onClick={() => void handleUnbind()}
                title="解绑后此主域名将变为普通监控目标"
              >
                解绑 API
              </Button>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="secondary" onClick={onClose}>
              取消
            </Button>
            <Button
              type="button"
              variant="secondary"
              loading={syncing}
              disabled={saving && !syncing}
              onClick={() => void saveConfig(true)}
            >
              保存并立即同步
            </Button>
            <Button type="submit" variant="primary" loading={saving && !syncing}>
              保存配置
            </Button>
          </div>
        </ModalFooter>
      </form>
    </Modal>
  );
}
