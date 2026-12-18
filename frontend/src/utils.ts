import type { Domain, SSLCertInfo, SSLDetailNode } from "./types";

export function isApexDomain(input: string): boolean {
  if (!input) return false;
  const host = input
    .trim()
    .toLowerCase()
    .replace(/^(https?:\/\/)/, "")
    .split("/")[0]
    .split(":")[0];
  if (!host || /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host === "localhost") {
    return false;
  }
  if (host.startsWith("www.")) return false;
  const parts = host.split(".");
  if (parts.length < 2) return false;
  const compoundTLDs = [
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "co.uk",
    "org.uk",
    "me.uk",
    "ac.uk",
    "com.hk",
    "org.hk",
    "edu.hk",
    "com.tw",
    "org.tw",
    "idv.tw",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.au",
    "net.au",
    "org.au",
  ];
  const lastTwo = parts.slice(-2).join(".");
  if (compoundTLDs.includes(lastTwo)) return parts.length === 3;
  return parts.length === 2;
}

export function isRootOrWWW(input: string): boolean {
  if (!input) return false;
  const host = input
    .trim()
    .toLowerCase()
    .replace(/^(https?:\/\/)/, "")
    .split("/")[0]
    .split(":")[0];
  if (host.startsWith("www.")) return isApexDomain(host.slice(4));
  return isApexDomain(host);
}

export function getApexDomain(input: string): string {
  if (!input) return "";
  let host = input
    .trim()
    .toLowerCase()
    .replace(/^(https?:\/\/)/, "")
    .split("/")[0]
    .split(":")[0];
  if (!host || /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host === "localhost") {
    return host;
  }
  if (host.startsWith("www.")) host = host.slice(4);
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const compoundTLDs = [
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "co.uk",
    "org.uk",
    "me.uk",
    "ac.uk",
    "com.hk",
    "org.hk",
    "edu.hk",
    "com.tw",
    "org.tw",
    "idv.tw",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.au",
    "net.au",
    "org.au",
  ];
  const lastTwo = parts.slice(-2).join(".");
  if (compoundTLDs.includes(lastTwo)) {
    if (parts.length >= 3) return parts.slice(-3).join(".");
    return host;
  }
  return parts.slice(-2).join(".");
}

export function formatDate(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toISOString().split("T")[0];
}

export function formatTimeAgo(iso?: string | null): string {
  if (!iso) return "";
  const diff = (Date.now() - new Date(iso).getTime()) / 1000;
  if (diff < 60) return "刚刚";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return "尚未检测";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "尚未检测";
  return d.toLocaleString("zh-CN", { hour12: false });
}

export function formatFullDateTime(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function parseCertInfo(
  dom?: Domain | null,
  node?: SSLDetailNode | null,
): SSLCertInfo | null {
  if (node && node.cert_info && typeof node.cert_info === "object") {
    return node.cert_info;
  }
  if (!dom || !dom.ssl_cert_info) return null;
  try {
    const parsed = JSON.parse(dom.ssl_cert_info);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

export function parseSSLDetails(dom?: Domain | null): SSLDetailNode[] {
  if (!dom || !dom.ssl_details) return [];
  try {
    const parsed = JSON.parse(dom.ssl_details);
    if (Array.isArray(parsed)) return parsed as SSLDetailNode[];
  } catch {
    // ignore malformed details
  }
  return [];
}

export interface CertClassification {
  kind: "wildcard-merged" | "wildcard" | "san-merged" | "shared" | "single";
  label: string;
  shortLabel: string;
  dnsNames: string[];
}

export function classifyCertificate(
  certInfo: SSLCertInfo | null,
  sharedDomainCount: number,
): CertClassification {
  const rawNames = Array.isArray(certInfo?.dns_names) ? certInfo!.dns_names! : [];
  const dnsNames = rawNames
    .filter(Boolean)
    .map((n) => String(n).trim().toLowerCase());
  const hasWildcard = dnsNames.some((n) => n.startsWith("*."));
  const apexSet = new Set<string>();
  dnsNames.forEach((san) => {
    const bare = san.replace(/^\*\./, "");
    const apex = getApexDomain(bare) || bare;
    if (apex) apexSet.add(apex);
  });

  if (hasWildcard && apexSet.size > 1) {
    return {
      kind: "wildcard-merged",
      label: "泛域名 + 多域名合并证书",
      shortLabel: "泛域名 · 合并",
      dnsNames,
    };
  }
  if (hasWildcard) {
    return {
      kind: "wildcard",
      label: "泛域名证书",
      shortLabel: "泛域名",
      dnsNames,
    };
  }
  const isApexPlusWWW =
    dnsNames.length === 2 && dnsNames.some((n) => dnsNames.includes(`www.${n}`));
  if (apexSet.size > 1 || (dnsNames.length > 1 && !isApexPlusWWW)) {
    return {
      kind: "san-merged",
      label: "多域名合并证书 (SAN)",
      shortLabel: "合并证书",
      dnsNames,
    };
  }
  if (sharedDomainCount > 1) {
    return {
      kind: "shared",
      label: "多域名共用证书",
      shortLabel: "共用证书",
      dnsNames,
    };
  }
  return {
    kind: "single",
    label: "单域名证书",
    shortLabel: "单域名",
    dnsNames,
  };
}

export interface DomainUsage {
  domainId: number;
  host: string;
  port: string;
  status: string;
  daysLeft: number;
  expiresAt: string | null;
  nodes: string[];
}

export interface CertBucket {
  fingerprint: string;
  certInfo: SSLCertInfo | null;
  issuer: string;
  expiresAt: string | null;
  daysLeft: number;
  status: string;
  domainMap: Map<number, DomainUsage>;
  uniqueDomains: DomainUsage[];
  classification?: CertClassification;
}

export interface CertIndex {
  byFingerprint: Map<string, CertBucket>;
  monitoredHosts: Set<string>;
}

export function buildCertificateIndex(domains: Domain[]): CertIndex {
  const byFingerprint = new Map<string, CertBucket>();
  const monitoredHosts = new Set<string>();

  const ensureBucket = (
    fp: string,
    meta: {
      certInfo?: SSLCertInfo | null;
      issuer?: string;
      expiresAt?: string | null;
      daysLeft?: number;
      status?: string;
    },
  ): CertBucket => {
    if (!byFingerprint.has(fp)) {
      byFingerprint.set(fp, {
        fingerprint: fp,
        certInfo: meta.certInfo || null,
        issuer: meta.issuer || "",
        expiresAt: meta.expiresAt || null,
        daysLeft: typeof meta.daysLeft === "number" ? meta.daysLeft : 0,
        status: meta.status || "",
        domainMap: new Map(),
        uniqueDomains: [],
      });
    }
    const bucket = byFingerprint.get(fp)!;
    if (!bucket.certInfo && meta.certInfo) bucket.certInfo = meta.certInfo;
    if (!bucket.issuer && meta.issuer) bucket.issuer = meta.issuer;
    if (!bucket.expiresAt && meta.expiresAt) bucket.expiresAt = meta.expiresAt;
    return bucket;
  };

  const addDomainUsage = (
    bucket: CertBucket,
    dom: Domain,
    nodeLabel: string,
  ) => {
    if (!bucket.domainMap.has(dom.id)) {
      const record: DomainUsage = {
        domainId: dom.id,
        host: dom.host,
        port: dom.port || "443",
        status: dom.ssl_status,
        daysLeft: dom.ssl_days_left,
        expiresAt: dom.ssl_expires_at,
        nodes: [],
      };
      bucket.domainMap.set(dom.id, record);
      bucket.uniqueDomains.push(record);
    }
    if (nodeLabel) {
      const existing = bucket.domainMap.get(dom.id)!;
      if (!existing.nodes.includes(nodeLabel)) existing.nodes.push(nodeLabel);
    }
  };

  (domains || []).forEach((dom) => {
    if (dom.host) monitoredHosts.add(dom.host.toLowerCase());
    if (dom.check_ssl === false) return;

    const topCertInfo = parseCertInfo(dom);
    let recordedNodes = false;
    const nodes = parseSSLDetails(dom);
    if (nodes.length > 0) {
      nodes.forEach((n) => {
        const nodeCert = parseCertInfo(null, n);
        const nodeFP = n.fingerprint || nodeCert?.fingerprint || "";
        if (!nodeFP) return;
        recordedNodes = true;
        const bucket = ensureBucket(nodeFP, {
          certInfo: nodeCert || topCertInfo,
          issuer: n.issuer || dom.ssl_issuer,
          expiresAt: n.expires_at || dom.ssl_expires_at,
          daysLeft: n.days_left,
          status: n.status,
        });
        const nodeTitle = n.alias ? `${n.node} (${n.alias})` : n.node || "节点";
        addDomainUsage(bucket, dom, nodeTitle);
      });
    }

    const domFP = dom.ssl_cert_fingerprint || topCertInfo?.fingerprint || "";
    if (domFP && !recordedNodes) {
      const bucket = ensureBucket(domFP, {
        certInfo: topCertInfo,
        issuer: dom.ssl_issuer,
        expiresAt: dom.ssl_expires_at,
        daysLeft: dom.ssl_days_left,
        status: dom.ssl_status,
      });
      addDomainUsage(bucket, dom, "");
    }
  });

  byFingerprint.forEach((bucket) => {
    bucket.classification = classifyCertificate(
      bucket.certInfo,
      bucket.uniqueDomains.length,
    );
  });

  return { byFingerprint, monitoredHosts };
}

export function getMaxAlertThreshold(alertThresholds?: string): number {
  if (alertThresholds) {
    const list = alertThresholds
      .split(",")
      .map((s) => parseInt(s.trim(), 10))
      .filter((n) => !Number.isNaN(n) && n > 0);
    if (list.length > 0) return Math.max(...list);
  }
  return 30;
}

export function isTargetSSLWarning(
  d: Domain | null | undefined,
  maxDays: number,
): boolean {
  if (!d || d.check_ssl === false) return false;
  if (d.ssl_status === "pending") return false;
  if (
    d.ssl_status === "expired" ||
    d.ssl_status === "critical" ||
    d.ssl_status === "warning" ||
    d.ssl_status === "notice" ||
    d.ssl_status === "info" ||
    d.ssl_status === "error"
  ) {
    return true;
  }
  if (typeof d.ssl_days_left === "number" && d.ssl_days_left <= maxDays) {
    return true;
  }
  return false;
}

export function isTargetHealthy(d: Domain, maxDays: number): boolean {
  if (isTargetSSLWarning(d, maxDays)) return false;
  if (d.check_ssl === false) return false;
  return (
    d.ssl_status === "healthy" ||
    (typeof d.ssl_days_left === "number" && d.ssl_days_left > maxDays)
  );
}

export function getDomainRank(d: Domain): number {
  return d.is_pinned ? 1 : 0;
}

export function getUrgency(d: Domain): number {
  if (d.ssl_status === "expired" || (d.ssl_days_left ?? 0) < 0) return -999999;
  if (d.ssl_status === "error") return -999998;
  if (typeof d.ssl_days_left === "number") return d.ssl_days_left;
  return 999999;
}

export type BadgeTone =
  | "success"
  | "warning"
  | "error"
  | "info"
  | "neutral"
  | "secondary"
  | "purple"
  | "orange"
  | "blue"
  | "red"
  | "green";

export interface StatusInfo {
  tone: BadgeTone;
  text: string;
}

export function sslStatusInfo(dom: Domain): StatusInfo {
  if (dom.check_ssl === false) return { tone: "neutral", text: "不监控" };
  if (dom.ssl_status === "expired" || dom.ssl_days_left < 0) {
    return { tone: "error", text: "证书已过期" };
  }
  if (dom.ssl_status === "error") {
    return { tone: "error", text: "检测失败" };
  }
  if (dom.ssl_days_left <= 3) {
    return { tone: "error", text: `极危 · 仅剩 ${dom.ssl_days_left} 天` };
  }
  if (dom.ssl_days_left <= 7) {
    return { tone: "warning", text: `橙色警告 · 剩余 ${dom.ssl_days_left} 天` };
  }
  if (dom.ssl_days_left <= 15) {
    return { tone: "orange", text: `注意 · 剩余 ${dom.ssl_days_left} 天` };
  }
  if (dom.ssl_days_left <= 30) {
    return { tone: "info", text: `关注 · 剩余 ${dom.ssl_days_left} 天` };
  }
  if (dom.ssl_status === "healthy") {
    return { tone: "success", text: `正常 · 剩余 ${dom.ssl_days_left} 天` };
  }
  return { tone: "neutral", text: "等待巡检" };
}

export function nodeStatusInfo(
  status: string | undefined,
  daysLeft: number | undefined,
): StatusInfo {
  const days = typeof daysLeft === "number" ? daysLeft : 0;
  if (status === "expired" || days < 0) return { tone: "error", text: "已过期" };
  if (status === "error") return { tone: "error", text: "失败" };
  if (days <= 3) return { tone: "error", text: `${days} 天` };
  if (days <= 7) return { tone: "warning", text: `${days} 天` };
  if (days <= 15) return { tone: "orange", text: `${days} 天` };
  if (days <= 30) return { tone: "info", text: `${days} 天` };
  return { tone: "success", text: `${days} 天` };
}

export function domainExpiryInfo(dom: Domain | null | undefined): StatusInfo {
  if (!dom || !dom.check_domain) {
    return { tone: "neutral", text: "未监控" };
  }
  if (dom.domain_status === "expired" || dom.domain_days_left < 0) {
    return { tone: "error", text: "域名已过期" };
  }
  if (dom.domain_days_left <= 3) {
    return { tone: "error", text: `极危 · 剩余 ${dom.domain_days_left} 天` };
  }
  if (dom.domain_days_left <= 7) {
    return { tone: "warning", text: `橙色警告 · 剩余 ${dom.domain_days_left} 天` };
  }
  if (dom.domain_days_left <= 15) {
    return { tone: "orange", text: `注意 · 剩余 ${dom.domain_days_left} 天` };
  }
  if (dom.domain_days_left <= 30) {
    return { tone: "info", text: `关注 · 剩余 ${dom.domain_days_left} 天` };
  }
  if (dom.domain_status === "error") {
    return { tone: "error", text: "查询失败" };
  }
  if (dom.domain_status === "healthy") {
    return { tone: "success", text: `正常 · 剩余 ${dom.domain_days_left} 天` };
  }
  return { tone: "neutral", text: "等待巡检" };
}

export function certStatusDisplay(status: string, daysLeft: number): StatusInfo {
  if (status === "expired" || daysLeft < 0) return { tone: "error", text: "已过期" };
  if (status === "error") return { tone: "error", text: "检测失败" };
  if (status === "pending" || !status) {
    return { tone: "neutral", text: "等待巡检" };
  }
  if (daysLeft <= 3) return { tone: "error", text: `极危 · ${daysLeft} 天` };
  if (daysLeft <= 7) return { tone: "warning", text: `警告 · ${daysLeft} 天` };
  if (daysLeft <= 15) return { tone: "orange", text: `注意 · ${daysLeft} 天` };
  if (daysLeft <= 30) return { tone: "info", text: `关注 · ${daysLeft} 天` };
  return { tone: "success", text: `正常 · ${daysLeft} 天` };
}

export function normalizeVersion(version?: string): string {
  if (!version) return "v1.0.0";
  return version.startsWith("v") ? version : `v${version}`;
}

export function base64UrlToBuffer(value: string): ArrayBuffer {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(padded);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes.buffer;
}

export function bufferToBase64Url(value: ArrayBuffer): string {
  const bytes = new Uint8Array(value);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

export const PINNED_APEX_KEY = "argus_pinned_apex_domains";

export function getPinnedApexDomains(): string[] {
  try {
    const raw = localStorage.getItem(PINNED_APEX_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.map((x) => String(x)) : [];
  } catch {
    return [];
  }
}

export function setPinnedApexDomains(list: string[]): void {
  try {
    localStorage.setItem(PINNED_APEX_KEY, JSON.stringify([...new Set(list)]));
  } catch {
    // ignore storage errors
  }
}
