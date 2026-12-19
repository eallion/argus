import { useEffect, useState } from "react";
import {
  Badge,
  Banner,
  Button,
  Input,
  Loader,
  Select,
  Table,
} from "@cloudflare/kumo";
import {
  ArrowSquareOut,
  Clock,
  Copy,
  Info,
  LinkSimple,
  ShieldCheck,
  Warning,
} from "@phosphor-icons/react";
import type { Domain, HistoryItem, SSLDetailNode } from "../types";
import {
  buildCertificateIndex,
  certStatusDisplay,
  classifyCertificate,
  formatDate,
  formatDateTime,
  formatFullDateTime,
  parseCertInfo,
  parseSSLDetails,
  type CertIndex,
} from "../utils";
import { historyApi, renewalApi } from "../api";
import { toast } from "../toast";
import { Modal } from "./ui";

export interface CertDialogTarget {
  fp: string;
  domainId: number;
  nodeName?: string;
}

interface CertDialogProps {
  target: CertDialogTarget | null;
  domains: Domain[];
  certIndex?: CertIndex;
  onClose: () => void;
  onJumpToDomain: (domainId: number) => void;
  onRenewalChange?: () => void;
}

interface MetaItemProps {
  label: string;
  children: React.ReactNode;
  className?: string;
}

function MetaItem({ label, children, className }: MetaItemProps) {
  return (
    <div
      className={`rounded-lg border border-kumo-hairline bg-kumo-recessed px-3 py-2 ${className ?? ""}`}
    >
      <dt className="text-[11px] font-medium uppercase tracking-wide text-kumo-subtle">
        {label}
      </dt>
      <dd className="mt-1 break-all text-sm text-kumo-default">{children}</dd>
    </div>
  );
}

export function CertDialog({
  target,
  domains,
  certIndex,
  onClose,
  onJumpToDomain,
  onRenewalChange,
}: CertDialogProps) {
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [policies, setPolicies] = useState<Array<{ platform: string; name: string; failure_alert_days: number }>>([]);
  const [renewalPlatform, setRenewalPlatform] = useState("");
  const [renewalMode, setRenewalMode] = useState("auto");
  const [failureDays, setFailureDays] = useState("7");
  const [renewalSaving, setRenewalSaving] = useState(false);

  const open = !!target;
  const sourceDom = target
    ? domains.find((d) => d.id === target.domainId) ?? null
    : null;

  const effectiveIndex = certIndex ?? buildCertificateIndex(domains);
  const bucket = target?.fp
    ? effectiveIndex.byFingerprint.get(target.fp) ?? null
    : null;

  let sourceNode: SSLDetailNode | null = null;
  if (sourceDom && target?.nodeName) {
    const nodes = parseSSLDetails(sourceDom);
    sourceNode =
      nodes.find((n) => n.node === target.nodeName) ?? null;
  }

  const certInfo =
    bucket?.certInfo || parseCertInfo(sourceDom, sourceNode) || null;
  const uniqueDomains =
    bucket?.uniqueDomains ||
    (sourceDom
      ? [
          {
            domainId: sourceDom.id,
            host: sourceDom.host,
            port: sourceDom.port || "443",
            status: sourceNode?.status || sourceDom.ssl_status,
            daysLeft:
              typeof sourceNode?.days_left === "number"
                ? sourceNode.days_left
                : sourceDom.ssl_days_left,
            expiresAt: sourceNode?.expires_at || sourceDom.ssl_expires_at,
            nodes: target?.nodeName ? [target.nodeName] : [],
          },
        ]
      : []);

  const classification =
    bucket?.classification ||
    classifyCertificate(certInfo, uniqueDomains.length);

  const subjectVal = certInfo?.subject || sourceDom?.host || "-";
  const issuerVal =
    certInfo?.issuer ||
    bucket?.issuer ||
    sourceNode?.issuer ||
    sourceDom?.ssl_issuer ||
    "-";
  const serialVal = certInfo?.serial_number || "-";
  const notBeforeVal = certInfo?.not_before
    ? formatDate(certInfo.not_before)
    : "-";
  const notAfterRaw =
    certInfo?.not_after ||
    bucket?.expiresAt ||
    sourceNode?.expires_at ||
    sourceDom?.ssl_expires_at;
  const notAfterVal = notAfterRaw ? formatDate(notAfterRaw) : "-";
  const activeFP = target?.fp || certInfo?.fingerprint || "";
  const dnsNames = classification.dnsNames || [];

  useEffect(() => {
    renewalApi.policies().then((res) => setPolicies(res.policies || [])).catch(() => setPolicies([]));
  }, []);

  useEffect(() => {
    if (!sourceDom) return;
    setRenewalPlatform(sourceDom.renewal_platform || "");
    setRenewalMode(sourceDom.renewal_mode === "manual" ? "manual" : "auto");
    setFailureDays(String(sourceDom.renewal_failure_alert_days || 7));
  }, [sourceDom?.id, sourceDom?.renewal_platform, sourceDom?.renewal_mode, sourceDom?.renewal_failure_alert_days]);

  useEffect(() => {
    if (!open || !sourceDom) {
      setHistory([]);
      return;
    }
    let cancelled = false;
    setHistoryLoading(true);
    historyApi
      .get(sourceDom.id, 15)
      .then((res) => {
        if (!cancelled) setHistory(res.list || []);
      })
      .finally(() => {
        if (!cancelled) setHistoryLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, sourceDom?.id]);

  const saveRenewal = async (reset = false) => {
    if (!sourceDom) return;
    setRenewalSaving(true);
    try {
      await renewalApi.setDomain(sourceDom.id, reset
        ? { reset: true, mode: "auto" }
        : {
            platform: renewalPlatform,
            mode: renewalMode as "auto" | "manual",
            failure_alert_days: Number(failureDays) || 0,
          });
      toast(reset ? "已恢复自动识别/普通监控" : "自动续期覆盖已保存", "success");
      onRenewalChange?.();
      onClose();
    } catch {
      // handled centrally
    } finally {
      setRenewalSaving(false);
    }
  };

  const copyFingerprint = async () => {
    if (!activeFP) return;
    try {
      await navigator.clipboard.writeText(activeFP);
      toast("已复制证书 SHA-256 指纹", "success");
    } catch {
      toast("复制失败，请手动选中复制", "error");
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="SSL 证书详情"
      titleExtra={
        <Badge variant="info">{classification.label}</Badge>
      }
      className="max-w-4xl"
      bodyClassName="p-5 flex flex-col gap-5"
      allowBackdropDismiss
    >
      {uniqueDomains.length > 1 && (
        <Banner
          variant="default"
          icon={<Info weight="fill" />}
          description={`发现共有 ${uniqueDomains.length} 个监控域名使用同一张 SSL 证书（${classification.label}）。证书续期、吊销或配置变更会同步影响以下所有域名。`}
        />
      )}

      {sourceDom?.ssl_cert_changed && (
        <Banner
          variant="alert"
          icon={<Warning weight="fill" />}
          title="检测到证书变更 / 续期"
          description={
            <div className="flex flex-col gap-1">
              <span>
                变更时间：
                {sourceDom.ssl_cert_changed_at
                  ? formatFullDateTime(sourceDom.ssl_cert_changed_at)
                  : "-"}
              </span>
              {sourceDom.ssl_prev_fingerprint && (
                <span className="break-all font-mono text-xs">
                  原指纹：{sourceDom.ssl_prev_fingerprint}
                </span>
              )}
              {sourceDom.ssl_prev_issuer && (
                <span>原颁发者：{sourceDom.ssl_prev_issuer}</span>
              )}
            </div>
          }
        />
      )}

      <dl className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <MetaItem label="主域名 / Subject (CN)">{subjectVal}</MetaItem>
        <MetaItem label="颁发者 (Issuer)">{issuerVal}</MetaItem>
        <MetaItem label="有效期区间">
          {notBeforeVal} ~ {notAfterVal}
        </MetaItem>
        <MetaItem label="序列号 (Serial)">
          <span className="font-mono text-xs">{serialVal}</span>
        </MetaItem>
        <MetaItem label="SHA-256 指纹" className="sm:col-span-2">
          {activeFP ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="min-w-0 flex-1 break-all font-mono text-xs">
                {activeFP}
              </span>
              <Button
                variant="secondary"
                size="sm"
                icon={<Copy size={14} />}
                onClick={() => void copyFingerprint()}
              >
                复制指纹
              </Button>
            </div>
          ) : (
            <span className="text-kumo-subtle">
              尚未采集指纹（点击列表「刷新」后将自动采集完整 X.509 信息）
            </span>
          )}
        </MetaItem>
      </dl>

      <section>
        <h3 className="mb-2.5 flex items-center gap-2 text-sm font-semibold text-kumo-strong">
          <ShieldCheck size={16} />
          TLS 连接与安全扩展
        </h3>
        <dl className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <MetaItem label="TLS 版本">
            {certInfo?.tls_version || "-"}
          </MetaItem>
          <MetaItem label="加密套件 (Cipher Suite)">
            <span className="font-mono text-xs">
              {certInfo?.cipher_suite || "-"}
            </span>
          </MetaItem>
          <MetaItem label="ALPN">{certInfo?.alpn || "-"}</MetaItem>
          <MetaItem label="OCSP 吊销状态">
            <div className="flex flex-wrap items-center gap-2">
              <span>{certInfo?.ocsp_status || "-"}</span>
              {certInfo?.revoked && (
                <Badge variant="error">已吊销</Badge>
              )}
            </div>
          </MetaItem>
          <MetaItem label="CAA 记录" className="sm:col-span-2">
            {certInfo?.caa && certInfo.caa.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {certInfo.caa.map((item, idx) => (
                  <Badge key={`${item}-${idx}`} variant="secondary">
                    <span className="font-mono">{item}</span>
                  </Badge>
                ))}
              </div>
            ) : (
              <span className="text-kumo-subtle">未配置 CAA 记录</span>
            )}
          </MetaItem>
          {certInfo?.hsts && (
            <MetaItem label="HSTS" className="sm:col-span-2">
              <span className="font-mono text-xs">{certInfo.hsts}</span>
            </MetaItem>
          )}
        </dl>
      </section>

      {certInfo?.chain && certInfo.chain.length > 0 && (
        <section>
          <h3 className="mb-2.5 flex items-center gap-2 text-sm font-semibold text-kumo-strong">
            <LinkSimple size={16} />
            证书链 ({certInfo.chain.length})
          </h3>
          <div className="overflow-hidden rounded-lg border border-kumo-line">
            <Table>
              <Table.Header>
                <Table.Row>
                  <Table.Head>主题 / Subject</Table.Head>
                  <Table.Head>颁发者 / Issuer</Table.Head>
                  <Table.Head>有效期</Table.Head>
                  <Table.Head>类型</Table.Head>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {certInfo.chain.map((cert, idx) => (
                  <Table.Row key={`${cert.fingerprint || idx}`}>
                    <Table.Cell>
                      <div className="text-xs text-kumo-default">
                        {cert.subject || "-"}
                      </div>
                      {cert.fingerprint && (
                        <div
                          className="mt-0.5 max-w-40 truncate font-mono text-[10px] text-kumo-subtle"
                          title={cert.fingerprint}
                        >
                          {cert.fingerprint}
                        </div>
                      )}
                    </Table.Cell>
                    <Table.Cell>
                      <span className="text-xs text-kumo-default">
                        {cert.issuer || "-"}
                      </span>
                    </Table.Cell>
                    <Table.Cell>
                      <span className="whitespace-nowrap text-xs text-kumo-default">
                        {cert.not_before ? formatDate(cert.not_before) : "-"} ~{" "}
                        {cert.not_after ? formatDate(cert.not_after) : "-"}
                      </span>
                    </Table.Cell>
                    <Table.Cell>
                      <Badge variant={cert.is_ca ? "purple" : "info"}>
                        {cert.is_ca ? "CA" : "叶证书"}
                      </Badge>
                    </Table.Cell>
                  </Table.Row>
                ))}
              </Table.Body>
            </Table>
          </div>
        </section>
      )}

      <section>
        <h3 className="mb-2.5 text-sm font-semibold text-kumo-strong">
          覆盖域名 (SAN / Subject Alternative Names)
        </h3>
        {dnsNames.length === 0 ? (
          <p className="text-sm text-kumo-subtle">
            {activeFP
              ? "证书未声明 DNS SAN 列表"
              : "刷新检测后将展示证书覆盖的泛域名与多域名 SAN 列表"}
          </p>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {dnsNames.map((san) => {
              const matched =
                effectiveIndex.monitoredHosts.has(san) ||
                (san.startsWith("*.") &&
                  Array.from(effectiveIndex.monitoredHosts).some((h) =>
                    h.endsWith(san.slice(1)),
                  ));
              return (
                <Badge
                  key={san}
                  variant={matched ? "success" : "secondary"}
                >
                  <span className="font-mono">{san}</span>
                </Badge>
              );
            })}
          </div>
        )}
      </section>

      <section>
        <div className="mb-2.5 flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-kumo-strong">
            正在使用此证书的监控域名
          </h3>
          <span className="text-xs text-kumo-subtle">
            共 {uniqueDomains.length} 个监控目标
          </span>
        </div>
        {uniqueDomains.length === 0 ? (
          <p className="text-sm text-kumo-subtle">暂无关联监控目标</p>
        ) : (
          <div className="flex flex-col gap-2">
            {uniqueDomains.map((entry) => {
              const isCurrent = entry.domainId === target?.domainId;
              const st = certStatusDisplay(entry.status, entry.daysLeft);
              return (
                <button
                  key={entry.domainId}
                  type="button"
                  onClick={() => {
                    onClose();
                    onJumpToDomain(entry.domainId);
                  }}
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-left transition-colors hover:bg-kumo-tint ${
                    isCurrent
                      ? "border-kumo-brand bg-kumo-info-tint"
                      : "border-kumo-line bg-kumo-base"
                  }`}
                >
                  <span className="flex min-w-0 flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-medium text-kumo-default">
                      {entry.host}
                      {entry.port && entry.port !== "443"
                        ? `:${entry.port}`
                        : ""}
                    </span>
                    {entry.nodes.length > 0 && (
                      <span className="text-xs text-kumo-subtle">
                        ({entry.nodes.join(", ")})
                      </span>
                    )}
                    {isCurrent && <Badge variant="info">当前</Badge>}
                  </span>
                  <span className="flex shrink-0 items-center gap-2">
                    <Badge variant={st.tone}>{st.text}</Badge>
                    <span className="inline-flex items-center gap-1 text-xs text-kumo-link">
                      定位
                      <ArrowSquareOut size={12} />
                    </span>
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </section>

      {sourceDom && (
        <section className="mt-5 rounded-lg border border-kumo-line bg-kumo-recessed p-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-kumo-strong">
              <ShieldCheck size={16} />
              自动续期平台
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {sourceDom.renewal_platform && (
                <Badge variant={sourceDom.renewal_mode === "auto" ? "success" : "secondary"}>
                  {policies.find((p) => p.platform === sourceDom.renewal_platform)?.name || sourceDom.renewal_platform}
                </Badge>
              )}
              {(sourceDom.renewal_mode === "auto" || sourceDom.renewal_mode === "manual") && (
                <Badge variant={sourceDom.renewal_mode === "auto" ? "success" : "neutral"}>
                  {sourceDom.renewal_mode === "auto" ? "自动续期" : "手动续期"}
                </Badge>
              )}
              <Badge variant="neutral">{sourceDom.renewal_source || "未识别"}</Badge>
            </div>
          </div>
          {sourceDom.renewal_error && (
            <div className="mb-2 rounded-md border border-kumo-danger/30 bg-kumo-danger/10 px-2.5 py-2 text-xs text-kumo-danger">
              {sourceDom.renewal_error}
            </div>
          )}
          <div className="flex flex-wrap items-end gap-2">
            <Select
              aria-label="自动续期平台"
              className="min-w-40 flex-1"
              value={renewalPlatform}
              onValueChange={(v) => setRenewalPlatform(v ?? "")}
              placeholder="选择平台"
              items={[
                { value: "", label: "未指定平台" },
                ...policies.map((p) => ({ value: p.platform, label: p.name })),
              ]}
            />
            <Select
              aria-label="续期模式"
              className="w-32"
              value={renewalMode}
              onValueChange={(v) => setRenewalMode(v ?? "auto")}
              items={[
                { value: "auto", label: "自动续期" },
                { value: "manual", label: "手动续期" },
              ]}
            />
            <Input
              aria-label="续期失败告警天数"
              className="w-32"
              type="number"
              min={0}
              max={365}
              value={failureDays}
              onChange={(e) => setFailureDays(e.target.value)}
            />
            <Button
              variant="secondary"
              size="sm"
              loading={renewalSaving}
              onClick={() => void saveRenewal(false)}
            >
              保存覆盖
            </Button>
            <Button
              variant="ghost"
              size="sm"
              disabled={renewalSaving || !sourceDom.renewal_manual}
              onClick={() => void saveRenewal(true)}
            >
              恢复自动识别
            </Button>
          </div>
          <p className="mt-2 text-xs text-kumo-subtle">
            仅当平台 API 权威确认后才启用自动续期识别；未确认时不显示平台标签。识别为自动续期后，仅在平台续期窗口过期仍未换证时告警。
          </p>
        </section>
      )}

      <section>
        <div className="mb-2.5 flex items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-kumo-strong">
            <Clock size={16} />
            最近检测历史
          </h3>
          {sourceDom && (
            <span className="font-mono text-xs text-kumo-subtle">
              {sourceDom.host}
            </span>
          )}
        </div>
        {historyLoading ? (
          <div className="flex items-center justify-center gap-2 py-4 text-xs text-kumo-subtle">
            <Loader size="sm" />
            加载历史记录...
          </div>
        ) : history.length === 0 ? (
          <p className="rounded-lg border border-dashed border-kumo-line px-3 py-4 text-center text-xs text-kumo-subtle">
            暂无历史检测记录
          </p>
        ) : (
          <div className="overflow-hidden rounded-lg border border-kumo-line">
            <Table>
              <Table.Header>
                <Table.Row>
                  <Table.Head>检测时间</Table.Head>
                  <Table.Head>SSL 状态</Table.Head>
                  <Table.Head>域名到期</Table.Head>
                  <Table.Head>耗时</Table.Head>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {history.map((item) => {
                  const sslTone: "error" | "warning" | "orange" | "info" | "success" | "neutral" =
                    item.ssl_status === "expired" || item.ssl_days_left < 0
                      ? "error"
                      : item.ssl_status === "error"
                        ? "error"
                        : item.ssl_days_left <= 7
                          ? "warning"
                          : item.ssl_days_left <= 30
                            ? "info"
                            : "success";
                  const domTone: "error" | "warning" | "orange" | "info" | "success" | "neutral" =
                    !sourceDom?.check_domain
                      ? "neutral"
                      : item.domain_status === "expired" ||
                          item.domain_days_left < 0 ||
                          item.domain_status === "error"
                        ? "error"
                        : item.domain_days_left <= 7
                          ? "warning"
                          : item.domain_days_left <= 30
                            ? "info"
                            : "success";
                  return (
                    <Table.Row key={item.id}>
                      <Table.Cell>
                        <span className="whitespace-nowrap text-xs text-kumo-default">
                          {formatDateTime(item.created_at)}
                        </span>
                      </Table.Cell>
                      <Table.Cell>
                        <Badge variant={sslTone}>
                          {sourceDom?.check_ssl === false
                            ? "未监控"
                            : `${item.ssl_days_left} 天`}
                        </Badge>
                      </Table.Cell>
                      <Table.Cell>
                        <Badge variant={domTone}>
                          {sourceDom?.check_domain
                            ? `${item.domain_days_left} 天`
                            : "未监控"}
                        </Badge>
                      </Table.Cell>
                      <Table.Cell>
                        <span className="text-xs text-kumo-subtle">
                          {typeof item.latency_ms === "number"
                            ? `${item.latency_ms} ms`
                            : "-"}
                        </span>
                      </Table.Cell>
                    </Table.Row>
                  );
                })}
              </Table.Body>
            </Table>
          </div>
        )}
      </section>
    </Modal>
  );
}
