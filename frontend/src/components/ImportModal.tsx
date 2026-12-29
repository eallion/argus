import { useEffect, useRef, useState } from "react";
import type { ChangeEvent, DragEvent, FormEvent } from "react";
import {
  Badge,
  Banner,
  Button,
  Checkbox,
  Input,
  InputArea,
  Loader,
  Select,
  Tabs,
} from "@cloudflare/kumo";
import {
  CloudArrowUp,
  DownloadSimple,
  Eye,
  FileText,
  FolderOpen,
  ShieldCheck,
  UploadSimple,
} from "@phosphor-icons/react";
import {
  dnsApi,
  domainsApi,
  downloadBackup,
  settingsApi,
} from "../api";
import type {
  DNSProviderMeta,
  DNSSyncConfig,
  FetchRecordsResponse,
  SavedDNSProvider,
} from "../types";
import {
  DNS_CUSTOM_PROVIDER_LABELS,
  DNS_PROVIDER_PERMISSIONS,
} from "../channels";
import { toast } from "../toast";
import { isApexDomain } from "../utils";
import { Modal } from "./ui";

export type ImportTab = "dns" | "file" | "export" | "restore";

interface ImportModalProps {
  open: boolean;
  initialTab: ImportTab;
  onClose: () => void;
  onBack?: () => void;
  backLabel?: string;
  dnsMeta: DNSProviderMeta[];
  savedProviders: SavedDNSProvider[];
  syncConfigs: DNSSyncConfig[];
  onReloadDomains: () => Promise<void> | void;
  onReloadDNS: () => Promise<void> | void;
  onReloadSettings: () => Promise<void> | void;
  requestConfirm: (options: {
    title?: string;
    message: string;
    okText?: string;
    cancelText?: string;
    danger?: boolean;
  }) => Promise<boolean>;
}

const RDAP_OPTIONS = {
  auto: "智能识别：根域名检查，子域名仅监控 SSL",
  all: "全量开启：所有子域名均开启 RDAP",
  "domain-only": "仅监控域名过期：不检查 SSL 证书",
  none: "全部关闭：仅监控 SSL 证书",
};

const BATCH_RDAP_OPTIONS = {
  auto: "智能识别：根域名自动开启，子域名（含 www）仅检测 SSL",
  all: "全量开启：所有导入目标均开启 RDAP 域名到期检查",
  "domain-only": "仅监控域名过期：所有目标均检查域名到期，不检查 SSL 证书",
  none: "全部关闭：仅检测 SSL 证书状态",
};

export function ImportModal({
  open,
  initialTab,
  onClose,
  onBack,
  backLabel,
  dnsMeta,
  savedProviders,
  syncConfigs,
  onReloadDomains,
  onReloadDNS,
  onReloadSettings,
  requestConfirm,
}: ImportModalProps) {
  const [tab, setTab] = useState<ImportTab>(initialTab);

  useEffect(() => {
    if (open) setTab(initialTab);
  }, [open, initialTab]);

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="导入与备份"
      className="max-w-3xl"
      bodyClassName="p-0"
    >
      <div className="flex flex-wrap items-center gap-3 border-b border-kumo-hairline px-5 py-3">
        {onBack && (
          <Button type="button" variant="ghost" size="sm" onClick={onBack}>
            {backLabel || "返回"}
          </Button>
        )}
        <Tabs
          variant="segmented"
          size="sm"
          value={tab}
          onValueChange={(v) => setTab(v as ImportTab)}
          tabs={[
            { value: "dns", label: "域名 API" },
            { value: "file", label: "文件导入" },
            { value: "export", label: "备份" },
            { value: "restore", label: "恢复" },
          ]}
        />
      </div>
      {tab === "dns" && (
        <DnsImportPanel
          dnsMeta={dnsMeta}
          savedProviders={savedProviders}
          syncConfigs={syncConfigs}
          onClose={onClose}
          onReloadDomains={onReloadDomains}
          onReloadDNS={onReloadDNS}
        />
      )}
      {tab === "file" && (
        <FileImportPanel
          onClose={onClose}
          onReloadDomains={onReloadDomains}
        />
      )}
      {tab === "export" && <ExportPanel />}
      {tab === "restore" && (
        <RestorePanel
          onClose={onClose}
          onReloadDomains={onReloadDomains}
          onReloadSettings={onReloadSettings}
          requestConfirm={requestConfirm}
        />
      )}
    </Modal>
  );
}

function DnsImportPanel({
  dnsMeta,
  savedProviders,
  syncConfigs,
  onClose,
  onReloadDomains,
  onReloadDNS,
}: {
  dnsMeta: DNSProviderMeta[];
  savedProviders: SavedDNSProvider[];
  syncConfigs: DNSSyncConfig[];
  onClose: () => void;
  onReloadDomains: () => Promise<void> | void;
  onReloadDNS: () => Promise<void> | void;
}) {
  const [providerVal, setProviderVal] = useState("");
  const [domain, setDomain] = useState("");
  const [authKey, setAuthKey] = useState("");
  const [authSecret, setAuthSecret] = useState("");
  const [zoneId, setZoneId] = useState("");
  const [saveCreds, setSaveCreds] = useState(false);
  const [blacklistText, setBlacklistText] = useState("");
  const [rdapMode, setRdapMode] = useState("auto");
  const [defaultPort, setDefaultPort] = useState("443");
  const [autoTask, setAutoTask] = useState(false);
  const [preview, setPreview] = useState<FetchRecordsResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const isCustom = providerVal.startsWith("custom_");
  const providerType = isCustom
    ? providerVal.replace("custom_", "")
    : (() => {
        if (!providerVal.startsWith("saved_")) return "";
        const id = parseInt(providerVal.replace("saved_", ""), 10);
        return savedProviders.find((p) => p.id === id)?.provider_type || "";
      })();

  const meta = dnsMeta.find((m) => m.type === providerType);
  const showSecret =
    isCustom &&
    (meta ? meta.auth_fields.includes("auth_secret") : true);

  const permissionInfo = (() => {
    if (!providerType) return null;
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
  })();

  const handleProviderChange = (value: string) => {
    setProviderVal(value);
  };

  const handleDomainBlur = () => {
    const dom = domain.trim().toLowerCase();
    if (!dom) return;
    const existing = syncConfigs.find(
      (c) => (c.domain || "").toLowerCase() === dom,
    );
    if (!existing) return;
    if (!blacklistText.trim()) {
      setBlacklistText((existing.blacklist || []).join("\n"));
      toast(`已自动载入 ${dom} 原有黑名单规则`, "info");
    }
    setDefaultPort(existing.default_port || "443");
    setAutoTask(!!existing.auto_sync);
  };

  const extractPayload = () => {
    if (!providerVal) {
      throw new Error("请先选择 DNS 服务商或已保存的凭据账号");
    }
    const dom = domain.trim().toLowerCase();
    if (!dom) {
      throw new Error("请输入目标主域名 (如 example.com)");
    }

    let provider_id = 0;
    let provider_type = "";
    let auth_key = "";
    let auth_secret = "";
    let zone_id = "";

    if (providerVal.startsWith("saved_")) {
      provider_id = parseInt(providerVal.replace("saved_", ""), 10);
    } else if (providerVal.startsWith("custom_")) {
      provider_type = providerVal.replace("custom_", "");
      auth_key = authKey.trim();
      auth_secret = authSecret.trim();
      zone_id = zoneId.trim();
      if (!auth_key) {
        throw new Error("请输入 API Key / Token 访问凭据");
      }
      if (
        provider_type === "cloudflare" &&
        /^[0-9a-fA-F]{37}$/.test(auth_key) &&
        !auth_secret
      ) {
        throw new Error(
          "检测到您输入的是 Cloudflare Global API Key (37位十六进制)，请务必填写绑定的账号邮箱 (Secret)！若使用 API Token 则无需邮箱。",
        );
      }
    }

    const blacklist: string[] = [];
    const seen: Record<string, boolean> = {};
    blacklistText.split("\n").forEach((line) => {
      const r = line.trim().toLowerCase();
      if (r && !r.startsWith("#") && !seen[r]) {
        seen[r] = true;
        blacklist.push(r);
      }
    });

    return {
      provider_id,
      provider_type,
      auth_key,
      auth_secret,
      zone_id,
      domain: dom,
      blacklist,
    };
  };

  const handlePreview = async () => {
    let payload: ReturnType<typeof extractPayload>;
    try {
      payload = extractPayload();
    } catch (err: any) {
      toast(err.message || "请检查表单", "warning");
      return;
    }
    setPreviewLoading(true);
    try {
      const res = await dnsApi.fetchRecords(payload);
      setPreview(res);
      const delMsg = (res.deleted_count || 0) > 0
        ? `，${res.deleted_count} 个失效目标将移除`
        : "";
      toast(
        `拉取成功：共获取 ${res.total_records} 条记录，${res.allowed_count} 个有效待导入${delMsg}，${res.blocked_count} 个命中黑名单跳过`,
        "info",
      );
    } catch {
      // handled centrally
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleExecute = async () => {
    let payload: ReturnType<typeof extractPayload>;
    try {
      payload = extractPayload();
    } catch (err: any) {
      toast(err.message || "请检查表单", "warning");
      return;
    }
    const port = defaultPort.trim() || "443";
    let checkSSL = true;
    let checkDomain = false;
    if (rdapMode === "domain-only") {
      checkSSL = false;
      checkDomain = true;
    } else if (rdapMode === "all") {
      checkSSL = true;
      checkDomain = true;
    } else if (rdapMode === "none") {
      checkSSL = true;
      checkDomain = false;
    } else {
      checkSSL = true;
      checkDomain = isApexDomain(payload.domain);
    }

    setSyncing(true);
    try {
      if (saveCreds && payload.provider_type && payload.auth_key) {
        const credRes = await dnsApi.saveProvider({
          name: `${meta?.name || payload.provider_type} (${payload.domain})`,
          provider_type: payload.provider_type,
          auth_key: payload.auth_key,
          auth_secret: payload.auth_secret,
        });
        if (credRes?.id) payload.provider_id = credRes.id;
      }

      let savedConfigId = 0;
      try {
        const savedConfig = await dnsApi.saveSyncConfig(
          {
            provider_id: payload.provider_id,
            domain: payload.domain,
            zone_id: payload.zone_id,
            blacklist: payload.blacklist,
            auto_sync: autoTask,
            check_domain: checkDomain,
            default_port: port,
          },
          true,
        );
        savedConfigId = savedConfig?.id || 0;
      } catch {
        // non-fatal: continue sync even if config save failed
      }

      const syncRes = await dnsApi.syncNow({
        sync_config_id: savedConfigId || undefined,
        fetch_params: payload,
        check_ssl: checkSSL,
        check_domain: checkDomain,
        default_port: port,
      });
      toast(
        syncRes.message || `同步完成：成功新增 ${syncRes.added} 个监控目标`,
        "success",
      );
      await Promise.all([onReloadDomains(), onReloadDNS()]);
      onClose();
    } catch {
      // handled centrally
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="flex flex-col gap-4 p-5">
      <p className="text-xs leading-relaxed text-kumo-subtle">
        选择云厂商凭据后可自动同步新增与已删除的子域名解析，并支持按规则排除无需监控的主机。
      </p>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Select
          label="选择 DNS 服务商 / 凭据"
          className="w-full"
          value={providerVal}
          onValueChange={(v) => handleProviderChange(v ?? "")}
          placeholder="-- 请选择 DNS 提供商或已保存账号 --"
          items={[
            ...savedProviders.map((p) => ({
              label: `${p.name} · ${p.provider_type} (${p.auth_key_mask})`,
              value: `saved_${p.id}`,
            })),
            ...DNS_CUSTOM_PROVIDER_LABELS.map((opt) => ({
              label: opt.label,
              value: opt.value,
            })),
          ]}
        >
          <Select.Group>
            <Select.GroupLabel>已保存的凭据账号</Select.GroupLabel>
            {savedProviders.length === 0 ? (
              <Select.Option value="" disabled>
                (暂无已保存账号，请使用下方直接输入或先添加凭据)
              </Select.Option>
            ) : (
              savedProviders.map((p) => (
                <Select.Option key={p.id} value={`saved_${p.id}`}>
                  {`${p.name} · ${p.provider_type} (${p.auth_key_mask})`}
                </Select.Option>
              ))
            )}
          </Select.Group>
          <Select.Group>
            <Select.GroupLabel>直接临时输入凭据</Select.GroupLabel>
            {DNS_CUSTOM_PROVIDER_LABELS.map((opt) => (
              <Select.Option key={opt.value} value={opt.value}>
                {opt.label}
              </Select.Option>
            ))}
          </Select.Group>
        </Select>

        <Input
          label="目标主域名"
          placeholder="如 example.com"
          description="将自动拉取该主域名下所有 A、AAAA、CNAME 等 Web 主机记录"
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          onBlur={handleDomainBlur}
        />
      </div>

      {permissionInfo && (
        <Banner
          variant="secondary"
          size="sm"
          icon={<ShieldCheck size={16} />}
          title={permissionInfo.title}
          description={
            <span className="whitespace-pre-line">{permissionInfo.detail}</span>
          }
        />
      )}

      {isCustom && (
        <div className="rounded-lg border border-kumo-line bg-kumo-recessed p-3.5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Input
              label={
                <>
                  {meta?.key_label || "API Token / Key"}{" "}
                  <span className="text-kumo-danger">*</span>
                </>
              }
              type="password"
              placeholder={`请输入 ${meta?.key_label || "API Token 或 AccessKey ID"}`}
              autoComplete="off"
              value={authKey}
              onChange={(e) => setAuthKey(e.target.value)}
            />
            {showSecret && (
              <Input
                label={meta?.secret_label || "SecretKey / 邮箱"}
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
            <Input
              label={meta?.zone_label || "Zone ID / Site ID (可选)"}
              placeholder="留空则系统自动根据域名查询"
              value={zoneId}
              onChange={(e) => setZoneId(e.target.value)}
            />
            <div className="flex items-end pb-1.5">
              <Checkbox
                label="同时保存此凭据，方便下次直接选用"
                checked={saveCreds}
                onCheckedChange={(v) => setSaveCreds(!!v)}
              />
            </div>
          </div>
        </div>
      )}

      <div>
        <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
          <span className="flex items-center gap-2 text-sm font-medium text-kumo-strong">
            子域名黑名单过滤规则
            <Badge variant="purple">命中即跳过不导入</Badge>
          </span>
          <span className="text-xs text-kumo-subtle">
            每行一条规则，不区分大小写
          </span>
        </div>
        <InputArea
          aria-label="子域名黑名单过滤规则"
          rows={3}
          className="font-mono text-xs"
          placeholder={"mail\nsmtp.example.com\ndev-*\n*.internal\ntest"}
          description="支持：① 子域名前缀（如输入 mail，将过滤 mail.example.com）；② 完整子域名（如 smtp.example.com）；③ 通配符（如 dev-* 或 *.internal）。"
          value={blacklistText}
          onChange={(e) => setBlacklistText(e.target.value)}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Select
          label="域名到期检查 (RDAP) 策略"
          value={rdapMode}
          onValueChange={(v) => setRdapMode(v ?? "auto")}
          items={RDAP_OPTIONS}
          className="w-full"
        />
        <Input
          label="默认探测端口"
          placeholder="443"
          value={defaultPort}
          onChange={(e) => setDefaultPort(e.target.value)}
        />
      </div>

      <Checkbox
        label="保存为后台自动定时同步任务（定时自动同步最新子域名并过滤黑名单）"
        checked={autoTask}
        onCheckedChange={(v) => setAutoTask(!!v)}
      />

      <div className="flex flex-wrap items-center justify-end gap-2 border-t border-kumo-hairline pt-4">
        <Button
          type="button"
          variant="secondary"
          icon={<Eye size={15} />}
          loading={previewLoading}
          onClick={() => void handlePreview()}
        >
          预览
        </Button>
        <Button type="button" variant="secondary" onClick={onClose}>
          取消
        </Button>
        <Button
          type="button"
          variant="primary"
          loading={syncing}
          onClick={() => void handleExecute()}
        >
          导入
        </Button>
      </div>

      {preview && (
        <div className="rounded-xl border border-kumo-line bg-kumo-elevated p-4">
          <div className="flex flex-wrap gap-2">
            <Badge variant="blue">
              API 总记录: <strong>{preview.total_records}</strong>
            </Badge>
            <Badge variant="success">
              符合待导入: <strong>{preview.allowed_count}</strong>
            </Badge>
            {(preview.deleted_count || 0) > 0 && (
              <Badge variant="error">
                失效将移除: <strong>{preview.deleted_count}</strong>
              </Badge>
            )}
            <Badge variant="warning">
              黑名单拦截: <strong>{preview.blocked_count}</strong>
            </Badge>
          </div>

          {(preview.deleted_domains?.length || 0) > 0 && (
            <div className="mt-3">
              <div className="text-xs font-medium text-kumo-danger">
                以下子域名在外部已删除或命中黑名单，同步时将从监控中移除：
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {preview.deleted_domains!.map((d) => (
                  <Badge key={d} variant="error">
                    {d} (将移除)
                  </Badge>
                ))}
              </div>
            </div>
          )}

          {(preview.blocked_domains?.length || 0) > 0 && (
            <div className="mt-3">
              <div className="text-xs font-medium text-kumo-warning">
                以下子域名命中黑名单，将被排除跳过：
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {preview.blocked_domains.map((d) => (
                  <Badge key={d} variant="warning">
                    {d} (已排除)
                  </Badge>
                ))}
              </div>
            </div>
          )}

          <div className="mt-3">
            <div className="text-xs font-medium text-kumo-success">
              即将导入监控的目标域名：
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {preview.allowed_domains && preview.allowed_domains.length > 0 ? (
                preview.allowed_domains.map((d) => (
                  <Badge key={d} variant="success">
                    {d}
                  </Badge>
                ))
              ) : (
                <span className="text-xs text-kumo-subtle">
                  没有匹配到待导入的有效子域名
                </span>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function FileImportPanel({
  onClose,
  onReloadDomains,
}: {
  onClose: () => void;
  onReloadDomains: () => Promise<void> | void;
}) {
  const [batchText, setBatchText] = useState("");
  const [rdapMode, setRdapMode] = useState("auto");
  const [defaultPort, setDefaultPort] = useState("443");
  const [parseStatus, setParseStatus] = useState<{
    tone: "neutral" | "success" | "error" | "info";
    badge: string;
    text: string;
  } | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [importing, setImporting] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const handleFile = async (file: File) => {
    setParseStatus({ tone: "info", badge: "解析中...", text: `正在解析 ${file.name} ...` });
    try {
      const res = await domainsApi.parseFile(file);
      setParseStatus({
        tone: "success",
        badge: "解析成功",
        text: `${res.format} · 提取到 ${res.domain_count} 个 Web 域名 (已自动过滤 ${res.filtered_records} 条非 Web 记录)`,
      });
      if (res.domains && res.domains.length > 0) {
        setBatchText((prev) => {
          const existing = prev.trim();
          const next = res.domains.join("\n");
          return existing ? `${existing}\n${next}` : next;
        });
      }
      toast(res.message || `成功提取 ${res.domain_count} 个有效域名`, "success");
    } catch (err: any) {
      setParseStatus({
        tone: "error",
        badge: "解析失败",
        text: err?.message || "文件解析遇到错误",
      });
    }
  };

  const onFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void handleFile(file);
    e.target.value = "";
  };

  const onDrop = (e: DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) void handleFile(file);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const content = batchText.trim();
    if (!content) {
      toast("请输入要导入的域名列表", "error");
      return;
    }
    setImporting(true);
    try {
      const res = await domainsApi.batchImport(
        content,
        rdapMode,
        defaultPort.trim() || "443",
      );
      toast(res.message || "批量导入成功", "success");
      onClose();
      setBatchText("");
      await onReloadDomains();
      window.setTimeout(() => void onReloadDomains(), 3000);
      window.setTimeout(() => void onReloadDomains(), 6000);
    } catch {
      // handled centrally
    } finally {
      setImporting(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="flex flex-col gap-4 p-5">
      <label
        onDragOver={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setDragActive(true);
        }}
        onDragLeave={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setDragActive(false);
        }}
        onDrop={onDrop}
        className={`flex cursor-pointer flex-col items-center justify-center gap-3 rounded-xl border border-dashed px-4 py-6 text-center transition-colors ${
          dragActive
            ? "border-kumo-brand bg-kumo-info-tint"
            : "border-kumo-line bg-kumo-recessed hover:bg-kumo-tint"
        }`}
      >
        <input
          type="file"
          className="sr-only"
          accept=".zone,.txt,.dns,.db,.csv,.tsv,.xlsx,.json"
          onChange={onFileChange}
        />
        <div className="flex size-10 items-center justify-center rounded-full bg-kumo-base text-kumo-brand ring-1 ring-kumo-line">
          <UploadSimple size={20} />
        </div>
        <div>
          <div className="text-sm font-medium text-kumo-strong">上传解析文件</div>
          <div className="mt-1 text-xs text-kumo-subtle">
            支持 Cloudflare、DNSPod、阿里云、AWS Route 53、华为云等导出的 .zone / .xlsx / .csv / .json / .txt
          </div>
        </div>
        <span className="inline-flex h-7 items-center rounded-md border border-kumo-line bg-kumo-base px-2.5 text-xs font-medium text-kumo-default">
          选择文件
        </span>
      </label>

      {parseStatus && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-kumo-hairline bg-kumo-recessed px-3 py-2">
          <Badge variant={parseStatus.tone}>{parseStatus.badge}</Badge>
          <span className="text-xs text-kumo-subtle">{parseStatus.text}</span>
        </div>
      )}

      <div className="flex items-center gap-3">
        <div className="h-px flex-1 bg-kumo-hairline" />
        <span className="text-xs text-kumo-subtle">或手动粘贴域名</span>
        <div className="h-px flex-1 bg-kumo-hairline" />
      </div>

      <InputArea
        ref={textareaRef}
        label="域名列表（一行一个）"
        rows={7}
        className="font-mono text-xs"
        placeholder={
          "example.com\nwww.example.com\nsub.example.com:8443\nhttps://my-domain.org\n# 支持以 # 开头的注释行\nanother-site.net"
        }
        description="支持直接粘贴 URL 或携带端口；自动忽略空白行与 # 注释行，重复域名自动跳过并给出统计。"
        value={batchText}
        onChange={(e) => setBatchText(e.target.value)}
        required
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Select
          label="域名到期检查 (RDAP) 策略"
          value={rdapMode}
          onValueChange={(v) => setRdapMode(v ?? "auto")}
          items={BATCH_RDAP_OPTIONS}
          className="w-full"
        />
        <Input
          label="默认端口"
          placeholder="443"
          value={defaultPort}
          onChange={(e) => setDefaultPort(e.target.value)}
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-kumo-hairline pt-4">
        <Button
          type="button"
          variant="secondary"
          onClick={() => {
            setBatchText("");
            setParseStatus(null);
            textareaRef.current?.focus();
          }}
        >
          清空
        </Button>
        <div className="flex items-center gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button type="submit" variant="primary" loading={importing}>
            导入
          </Button>
        </div>
      </div>
    </form>
  );
}

function ExportPanel() {
  const [exporting, setExporting] = useState<"json" | "txt" | null>(null);

  const handleExport = async (format: "json" | "txt") => {
    setExporting(format);
    try {
      await downloadBackup(
        format,
        format === "json" ? "argus-backup.json" : "argus-domains.txt",
      );
      toast(
        format === "json"
          ? "系统备份文件已成功导出"
          : "域名列表文本已成功导出",
        "success",
      );
    } catch {
      // downloadBackup already toasted
    } finally {
      setExporting(null);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-4 p-5 sm:grid-cols-2">
      <div className="flex flex-col gap-3 rounded-xl border border-kumo-line bg-kumo-base p-4">
        <div className="flex size-10 items-center justify-center rounded-lg bg-kumo-info-tint text-kumo-info">
          <DownloadSimple size={20} />
        </div>
        <div>
          <h4 className="text-sm font-semibold text-kumo-strong">
            完整备份 (JSON)
          </h4>
          <p className="mt-1 text-xs leading-relaxed text-kumo-subtle">
            导出全部监控目标、巡检阶梯、告警通知渠道（Shoutrrr / Apprise）与安全防护配置，可用于一键灾备恢复或整机实例迁移。
          </p>
        </div>
        <Button
          variant="primary"
          size="sm"
          icon={<DownloadSimple size={14} />}
          loading={exporting === "json"}
          onClick={() => void handleExport("json")}
          className="w-fit"
        >
          备份 (JSON)
        </Button>
      </div>
      <div className="flex flex-col gap-3 rounded-xl border border-kumo-line bg-kumo-base p-4">
        <div className="flex size-10 items-center justify-center rounded-lg bg-kumo-info-tint text-kumo-link">
          <FileText size={20} />
        </div>
        <div>
          <h4 className="text-sm font-semibold text-kumo-strong">
            纯域名 (TXT)
          </h4>
          <p className="mt-1 text-xs leading-relaxed text-kumo-subtle">
            导出干净的一行一个域名纯文本文件，格式与批量导入完全兼容，便于二次整理或同步至其他监控系统。
          </p>
        </div>
        <Button
          variant="secondary"
          size="sm"
          icon={<DownloadSimple size={14} />}
          loading={exporting === "txt"}
          onClick={() => void handleExport("txt")}
          className="w-fit"
        >
          导出 (TXT)
        </Button>
      </div>
    </div>
  );
}

function RestorePanel({
  onClose,
  onReloadDomains,
  onReloadSettings,
  requestConfirm,
}: {
  onClose: () => void;
  onReloadDomains: () => Promise<void> | void;
  onReloadSettings: () => Promise<void> | void;
  requestConfirm: (options: {
    title?: string;
    message: string;
    okText?: string;
    cancelText?: string;
    danger?: boolean;
  }) => Promise<boolean>;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [restoreDomains, setRestoreDomains] = useState(true);
  const [restoreSettings, setRestoreSettings] = useState(true);
  const [restoring, setRestoring] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) {
      toast("请选择有效的备份 JSON 文件", "error");
      return;
    }
    if (!restoreDomains && !restoreSettings) {
      toast("请至少勾选一项要恢复的内容（域名或配置）", "error");
      return;
    }
    const ok = await requestConfirm({
      title: "执行数据恢复",
      message: restoreSettings
        ? "确定要执行数据恢复吗？勾选的系统设置与通知渠道将被备份文件覆盖，且不可撤销。"
        : "确定要执行数据恢复吗？将按备份文件恢复监控域名，已存在的域名会被跳过。",
      okText: "确认恢复",
      danger: true,
    });
    if (!ok) return;
    setRestoring(true);
    try {
      const text = await file.text();
      let data: any;
      try {
        data = JSON.parse(text);
      } catch {
        toast("备份解析失败，请检查文件格式", "error");
        return;
      }
      const res = await settingsApi.importBackup(
        restoreDomains,
        restoreSettings,
        data,
      );
      toast(res.message || "备份恢复完成", "success");
      onClose();
      setFile(null);
      if (inputRef.current) inputRef.current.value = "";
      await Promise.all([onReloadDomains(), onReloadSettings()]);
      window.setTimeout(() => void onReloadDomains(), 3000);
    } catch {
      // handled centrally
    } finally {
      setRestoring(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="flex flex-col gap-4 p-5">
      <div>
        <label className="mb-1.5 block text-sm font-medium text-kumo-strong">
          选择 Argus 备份文件 (.json)
        </label>
        <input
          ref={inputRef}
          type="file"
          accept=".json,application/json"
          required
          onChange={(e) => setFile(e.target.files?.[0] || null)}
          className="block w-full cursor-pointer rounded-lg border border-kumo-line bg-kumo-control px-3 py-2 text-sm text-kumo-default file:mr-3 file:rounded-md file:border-0 file:bg-kumo-tint file:px-2.5 file:py-1 file:text-xs file:text-kumo-default"
        />
        <p className="mt-1.5 text-xs text-kumo-subtle">
          请选择此前由 Argus 导出的 JSON 备份文件
        </p>
      </div>

      <div className="flex flex-col gap-2.5">
        <span className="text-sm font-medium text-kumo-strong">恢复选项</span>
        <Checkbox
          label="恢复监控域名列表（自动合并，跳过已存在域名）"
          checked={restoreDomains}
          onCheckedChange={(v) => setRestoreDomains(!!v)}
        />
        <Checkbox
          label="恢复系统设置与通知渠道配置"
          checked={restoreSettings}
          onCheckedChange={(v) => setRestoreSettings(!!v)}
        />
      </div>

      <div className="flex flex-wrap items-center justify-end gap-2 border-t border-kumo-hairline pt-4">
        <Button type="button" variant="secondary" onClick={onClose}>
          取消
        </Button>
        <Button
          type="submit"
          variant="primary"
          icon={<CloudArrowUp size={15} />}
          loading={restoring}
        >
          执行数据恢复
        </Button>
      </div>
    </form>
  );
}
