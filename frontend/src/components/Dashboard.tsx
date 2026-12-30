import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  Badge,
  Button,
  Checkbox,
  Empty,
  Input,
  Link,
  Loader,
  Pagination,
  Popover,
  Table,
  Tabs,
} from "@cloudflare/kumo";
import type { BadgeVariant } from "@cloudflare/kumo";
import {
  ArrowLeft,
  ArrowsClockwise,
  ArrowsDownUp,
  CaretDown,
  CaretUp,
  Bell,
  BellSlash,
  CaretRight,
  DownloadSimple,
  FunnelSimple,
  GearSix,
  GithubLogo,
  Globe,
  LinkSimple,
  MagnifyingGlass,
  Monitor,
  Moon,
  PencilSimple,
  Plus,
  ShieldCheck,
  Star,
  Sun,
  WarningCircle,
} from "@phosphor-icons/react";
import { domainsApi } from "../api";
import type {
  DNSSyncConfig,
  Domain,
  Settings,
} from "../types";
import type { CertDialogTarget } from "./CertDialog";
import {
  buildCertificateIndex,
  domainExpiryInfo,
  formatDate,
  formatDateTime,
  formatTimeAgo,
  getApexDomain,
  getPinnedApexDomains,
  getUrgency,
  isTargetHealthy,
  isTargetSSLWarning,
  nodeStatusInfo,
  parseCertInfo,
  parseSSLDetails,
  sslStatusInfo,
  setPinnedApexDomains,
  type BadgeTone,
  type CertBucket,
  type CertIndex,
} from "../utils";
import { toast } from "../toast";
import { themeLabel, type ThemeMode } from "../theme";

type ViewMode = "groups" | "subdomains" | "all";
type FilterName =
  | "all"
  | "warning"
  | "healthy"
  | "auto_renewal"
  | "non_auto_renewal";

interface DomainGroup {
  apex: string;
  targets: Domain[];
  hasPinned: boolean;
  isPinned: boolean;
  hasWarning: boolean;
  hasHealthy: boolean;
  latestCheckedAt: string | null;
  domainTarget: Domain | null;
  sslHealthy: number;
  sslWarning: number;
  minSslDaysLeft: number | null;
  sharedCertTargets: number;
  firstSharedFP: string;
  firstSharedDomainId: number;
}

function buildDomainGroups(
  domains: Domain[],
  maxDays: number,
  certIndex: CertIndex,
  pinnedApexList: string[],
): DomainGroup[] {
  const groupsMap = new Map<string, DomainGroup>();

  domains.forEach((d) => {
    const apex = (getApexDomain(d.host) || d.host).toLowerCase();
    if (!groupsMap.has(apex)) {
      groupsMap.set(apex, {
        apex,
        targets: [],
        hasPinned: false,
        isPinned: false,
        hasWarning: false,
        hasHealthy: false,
        latestCheckedAt: null,
        domainTarget: null,
        sslHealthy: 0,
        sslWarning: 0,
        minSslDaysLeft: null,
        sharedCertTargets: 0,
        firstSharedFP: "",
        firstSharedDomainId: 0,
      });
    }
    const group = groupsMap.get(apex)!;
    group.targets.push(d);
    if (d.is_pinned) group.hasPinned = true;
    if (isTargetSSLWarning(d, maxDays)) group.hasWarning = true;
    if (isTargetHealthy(d, maxDays)) group.hasHealthy = true;
    if (d.last_checked_at) {
      if (
        !group.latestCheckedAt ||
        new Date(d.last_checked_at) > new Date(group.latestCheckedAt)
      ) {
        group.latestCheckedAt = d.last_checked_at;
      }
    }
  });

  const groupList: DomainGroup[] = [];
  groupsMap.forEach((group) => {
    group.isPinned =
      pinnedApexList.includes(group.apex) || group.hasPinned;
    const apexTarget = group.targets.find(
      (t) => t.host.toLowerCase() === group.apex && t.check_domain,
    );
    const anyDomainCheckTarget = group.targets.find((t) => t.check_domain);
    group.domainTarget = apexTarget || anyDomainCheckTarget || null;

    let sslHealthy = 0;
    let sslWarning = 0;
    let minSslDaysLeft = Infinity;
    let sharedCertTargets = 0;
    let firstSharedFP = "";
    let firstSharedDomainId = 0;

    group.targets.forEach((t) => {
      if (t.check_ssl !== false) {
        if (isTargetSSLWarning(t, maxDays)) {
          sslWarning++;
        } else if (isTargetHealthy(t, maxDays)) {
          sslHealthy++;
        }
        if (
          typeof t.ssl_days_left === "number" &&
          t.ssl_days_left >= 0 &&
          t.ssl_days_left < minSslDaysLeft
        ) {
          minSslDaysLeft = t.ssl_days_left;
        }
        let sharedFP = "";
        const directFP =
          t.ssl_cert_fingerprint || parseCertInfo(t)?.fingerprint || "";
        const directBucket = directFP
          ? certIndex.byFingerprint.get(directFP)
          : null;
        if (directBucket && directBucket.uniqueDomains.length > 1) {
          sharedFP = directFP;
        } else if (parseSSLDetails(t).length > 0) {
          for (const n of parseSSLDetails(t)) {
            const nFP = n.fingerprint || n.cert_info?.fingerprint || "";
            const nBucket = nFP
              ? certIndex.byFingerprint.get(nFP)
              : null;
            if (nBucket && nBucket.uniqueDomains.length > 1) {
              sharedFP = nFP;
              break;
            }
          }
        }
        if (sharedFP) {
          sharedCertTargets++;
          if (!firstSharedFP) {
            firstSharedFP = sharedFP;
            firstSharedDomainId = t.id;
          }
        }
      }
    });

    group.sslHealthy = sslHealthy;
    group.sslWarning = sslWarning;
    group.hasWarning = sslWarning > 0;
    group.hasHealthy = sslHealthy > 0;
    group.minSslDaysLeft = minSslDaysLeft === Infinity ? null : minSslDaysLeft;
    group.sharedCertTargets = sharedCertTargets;
    group.firstSharedFP = firstSharedFP;
    group.firstSharedDomainId = firstSharedDomainId;
    groupList.push(group);
  });
  return groupList;
}

function badgeVariant(tone: BadgeTone): BadgeVariant {
  return tone as BadgeVariant;
}

function platformSourceLabel(source?: string): string {
  switch (source) {
    case "manual":
      return "手动指定";
    case "cname":
      return "CNAME 识别";
    case "asn":
      return "IP ASN 识别";
    case "dns_provider":
      return "DNS 同步凭据";
    case "ns":
      return "NS 解析厂商";
    case "private":
      return "内网地址";
    default:
      return "自动识别";
  }
}

interface HostBadgeSpec {
  key: string;
  label: ReactNode;
  title?: string;
  variant: BadgeVariant;
  icon?: ReactNode;
}

const HOST_CELL_GAP = 6; // gap-1.5
const HOST_DOMAIN_MAX = 288; // 18rem

function HostTargetCell({
  dom,
  targetUrl,
  multiNode,
  onTogglePin,
}: {
  dom: Domain;
  targetUrl: string;
  multiNode: boolean;
  onTogglePin: () => void;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const pinMeasureRef = useRef<HTMLSpanElement>(null);
  const portMeasureRef = useRef<HTMLSpanElement>(null);
  const platformMeasureRef = useRef<HTMLSpanElement>(null);
  const moreMeasureRef = useRef<HTMLSpanElement>(null);
  const domainMinMeasureRef = useRef<HTMLSpanElement>(null);
  const domainFullMeasureRef = useRef<HTMLSpanElement>(null);
  const badgeMeasureRefs = useRef<Array<HTMLSpanElement | null>>([]);
  const [visibleCount, setVisibleCount] = useState(0);
  const [domainMax, setDomainMax] = useState(HOST_DOMAIN_MAX);

  const badges: HostBadgeSpec[] = [];
  if (dom.check_ssl !== false && dom.multi_host) {
    badges.push({
      key: "multi_host",
      label: "多主机",
      title: "已启用多主机模式，按节点分别检测证书",
      variant: "purple",
    });
  }
  if (dom.check_ssl !== false && !dom.multi_host && multiNode) {
    badges.push({
      key: "multi_node",
      label: "多节点",
      title: "解析到多个节点，按节点分别检测证书",
      variant: "blue",
    });
  }
  if (dom.cron_spec) {
    badges.push({
      key: "cron",
      label: `计划: ${dom.cron_spec}`,
      title: `独立巡检计划: ${dom.cron_spec}`,
      variant: "purple",
    });
  }
  if (dom.notify_disabled) {
    badges.push({
      key: "notify_disabled",
      label: "免打扰",
      title: "已关闭此目标的告警通知",
      variant: "neutral",
      icon: <BellSlash size={11} />,
    });
  }
  if (dom.sync_pending_delete) {
    badges.push({
      key: "pending_delete",
      label: "待删除",
      title: "DNS 记录已缺失，等待下次同步确认或宽限期后删除；期间不发通知",
      variant: "error",
    });
  }
  if (dom.renewal_mode === "auto") {
    badges.push({
      key: "renewal_auto",
      label: `自动续期 · ${dom.renewal_platform || "平台"}`,
      title: `由 ${dom.renewal_platform || "平台"} 自动续期；仅在续期失败窗口告警`,
      variant: "success",
    });
  }
  if (dom.renewal_error) {
    badges.push({
      key: "renewal_error",
      label: "续期凭据无权限",
      title: dom.renewal_error,
      variant: "error",
    });
  }

  const badgeSignature = badges.map((b) => b.key).join("|");
  const platformVariant: BadgeVariant =
    dom.platform_source === "manual"
      ? "info"
      : dom.platform_source === "private"
        ? "warning"
        : "neutral";
  const platformTitle = `${platformSourceLabel(dom.platform_source)}${
    dom.platform_detail ? ` · ${dom.platform_detail}` : ""
  }`;
  const hasPort = !!dom.port && dom.port !== "443";

  useLayoutEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const measure = () => {
      const available = container.clientWidth;
      if (available <= 0) return;

      const pinW = pinMeasureRef.current?.offsetWidth ?? 0;
      const portW = portMeasureRef.current?.offsetWidth ?? 0;
      const platformW = platformMeasureRef.current?.offsetWidth ?? 0;
      const moreW = moreMeasureRef.current?.offsetWidth ?? 0;
      const minDomain = domainMinMeasureRef.current?.offsetWidth ?? 56;
      const fullDomain = domainFullMeasureRef.current?.offsetWidth ?? 0;
      const domainFloor = Math.min(minDomain, fullDomain || minDomain);
      const widths = badges.map(
        (_, i) => badgeMeasureRefs.current[i]?.offsetWidth ?? 0,
      );

      const baseItems = 1 + 1 + (hasPort ? 1 : 0) + (dom.platform_name ? 1 : 0);
      const baseWidth = pinW + portW + platformW;

      let chosen = 0;
      let chosenDomain = minDomain;
      for (let v = badges.length; v >= 0; v--) {
        const hidden = v < badges.length;
        const items = baseItems + v + (hidden ? 1 : 0);
        const gaps = Math.max(0, items - 1) * HOST_CELL_GAP;
        const used =
          baseWidth +
          gaps +
          (hidden ? moreW : 0) +
          widths.slice(0, v).reduce((sum, w) => sum + w, 0);
        const domain = available - used - 2;
        if (domain >= domainFloor) {
          chosen = v;
          chosenDomain = Math.min(HOST_DOMAIN_MAX, Math.max(domainFloor, domain));
          break;
        }
        chosen = 0;
        chosenDomain = Math.max(
          domainFloor,
          Math.min(HOST_DOMAIN_MAX, domain),
        );
      }

      setVisibleCount((prev) => (prev === chosen ? prev : chosen));
      setDomainMax((prev) =>
        Math.abs(prev - chosenDomain) < 1 ? prev : chosenDomain,
      );
    };

    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(container);
    return () => ro.disconnect();
  }, [
    dom.host,
    dom.port,
    dom.platform_name,
    dom.platform_source,
    dom.platform_detail,
    dom.is_pinned,
    dom.cron_spec,
    dom.renewal_platform,
    dom.renewal_error,
    dom.notify_disabled,
    dom.sync_pending_delete,
    dom.check_ssl,
    dom.multi_host,
    dom.renewal_mode,
    hasPort,
    multiNode,
    badgeSignature,
  ]);

  const hiddenBadges = badges.slice(visibleCount);
  const moreTitle = hiddenBadges
    .map((b) => b.title || String(b.label))
    .join("\n");

  return (
    <div
      ref={containerRef}
      className="relative flex flex-nowrap items-center gap-1.5 overflow-hidden whitespace-nowrap"
    >
      <Button
        variant="ghost"
        shape="square"
        size="xs"
        icon={
          <Star
            size={14}
            weight={dom.is_pinned ? "fill" : "regular"}
            className={dom.is_pinned ? "text-kumo-warning" : ""}
          />
        }
        aria-label={dom.is_pinned ? "取消置顶目标" : "置顶目标"}
        title={dom.is_pinned ? "已置顶（点击取消置顶）" : "点击置顶此监控目标"}
        onClick={onTogglePin}
      />
      <a
        href={targetUrl}
        target="_blank"
        rel="noopener noreferrer"
        title={dom.host}
        style={{ maxWidth: `${domainMax}px` }}
        className="min-w-0 shrink truncate font-mono text-base font-medium text-kumo-link hover:underline"
      >
        {dom.host}
      </a>
      {hasPort && <Badge variant="neutral">:{dom.port}</Badge>}
      {dom.platform_name && (
        <span title={platformTitle} className="inline-flex items-center">
          <Badge variant={platformVariant}>{dom.platform_name}</Badge>
        </span>
      )}
      {badges.slice(0, visibleCount).map((b) => (
        <span key={b.key} title={b.title} className="inline-flex items-center">
          <Badge variant={b.variant} icon={b.icon}>
            {b.label}
          </Badge>
        </span>
      ))}
      {hiddenBadges.length > 0 && (
        <span title={moreTitle} className="inline-flex items-center">
          <Badge variant="neutral">更多</Badge>
        </span>
      )}

      <div
        aria-hidden
        className="pointer-events-none invisible absolute left-0 top-0 flex w-max items-center gap-1.5 whitespace-nowrap"
      >
        <span ref={pinMeasureRef}>
          <Button
            variant="ghost"
            shape="square"
            size="xs"
            icon={<Star size={14} />}
            aria-label="置顶目标"
            title="置顶目标"
          />
        </span>
        {hasPort && (
          <span ref={portMeasureRef}>
            <Badge variant="neutral">:{dom.port}</Badge>
          </span>
        )}
        {dom.platform_name && (
          <span ref={platformMeasureRef}>
            <Badge variant={platformVariant}>{dom.platform_name}</Badge>
          </span>
        )}
        {badges.map((b, i) => (
          <span
            key={b.key}
            ref={(el) => {
              badgeMeasureRefs.current[i] = el;
            }}
          >
            <Badge variant={b.variant} icon={b.icon}>
              {b.label}
            </Badge>
          </span>
        ))}
        <span ref={moreMeasureRef}>
          <Badge variant="neutral">更多</Badge>
        </span>
        <span
          ref={domainFullMeasureRef}
          className="font-mono text-base font-medium"
        >
          {dom.host}
        </span>
        <span ref={domainMinMeasureRef} className="font-mono text-base font-medium">
          asdfs…
        </span>
      </div>
    </div>
  );
}

type SortDir = "asc" | "desc";
type GroupSortKey = "apex" | "rdap";
type DomainSortKey = "host" | "ssl";

interface SortState<K extends string> {
  key: K;
  dir: SortDir;
}

function nextSortState<K extends string>(
  current: SortState<K> | null,
  key: K,
): SortState<K> {
  if (!current || current.key !== key) return { key, dir: "asc" };
  return { key, dir: current.dir === "asc" ? "desc" : "asc" };
}

function SortIndicator({ active, dir }: { active: boolean; dir?: SortDir }) {
  if (!active) {
    return <ArrowsDownUp size={12} className="opacity-40" />;
  }
  return dir === "asc" ? <CaretUp size={12} /> : <CaretDown size={12} />;
}

interface FilterOption {
  value: string;
  label: string;
  count: number;
}

const SSL_FILTER_ORDER = [
  "证书已过期",
  "检测失败",
  "极危 (≤3天)",
  "橙色警告 (≤7天)",
  "注意 (≤15天)",
  "关注 (≤30天)",
  "正常 (>30天)",
  "等待巡检",
  "仅监控 RDAP",
  "不监控",
];

const RDAP_FILTER_ORDER = [
  "域名已过期",
  "极危 (≤3天)",
  "橙色警告 (≤7天)",
  "注意 (≤15天)",
  "关注 (≤30天)",
  "查询失败",
  "正常 (>30天)",
  "等待巡检",
  "未监控",
];

function sslFilterCategory(d: Domain): string {
  if (d.check_ssl === false) {
    return d.check_domain ? "仅监控 RDAP" : "不监控";
  }
  if (d.ssl_status === "expired" || d.ssl_days_left < 0) return "证书已过期";
  if (d.ssl_status === "error") return "检测失败";
  if (d.ssl_days_left <= 3) return "极危 (≤3天)";
  if (d.ssl_days_left <= 7) return "橙色警告 (≤7天)";
  if (d.ssl_days_left <= 15) return "注意 (≤15天)";
  if (d.ssl_days_left <= 30) return "关注 (≤30天)";
  if (d.ssl_status === "healthy") return "正常 (>30天)";
  return "等待巡检";
}

function rdapFilterCategory(d: Domain | null | undefined): string {
  if (!d || !d.check_domain) return "未监控";
  if (d.domain_status === "expired" || d.domain_days_left < 0) {
    return "域名已过期";
  }
  if (d.domain_days_left <= 3) return "极危 (≤3天)";
  if (d.domain_days_left <= 7) return "橙色警告 (≤7天)";
  if (d.domain_days_left <= 15) return "注意 (≤15天)";
  if (d.domain_days_left <= 30) return "关注 (≤30天)";
  if (d.domain_status === "error") return "查询失败";
  if (d.domain_status === "healthy") return "正常 (>30天)";
  return "等待巡检";
}

const GROUP_SUMMARY_FILTER_ORDER = ["需注意", "正常", "等待巡检", "共用证书"];

function groupApexBadgeLabels(
  g: DomainGroup,
  syncConfigs: DNSSyncConfig[],
): string[] {
  const labels: string[] = [];
  const apexTarget = g.targets.find((t) => t.host.toLowerCase() === g.apex);
  const nsTarget =
    (apexTarget?.ns_provider ? apexTarget : undefined) ||
    g.targets.find((t) => t.ns_provider);
  const nsName = nsTarget?.ns_provider || apexTarget?.platform_name || "";
  if (nsName) labels.push(nsName);
  const syncConf = syncConfigs.find(
    (c) => (c.domain || "").toLowerCase() === g.apex,
  );
  if (syncConf?.cron_spec) labels.push(`计划: ${syncConf.cron_spec}`);
  return labels;
}

function groupSummaryBadgeLabels(g: DomainGroup): string[] {
  const labels: string[] = [];
  if (g.sslWarning > 0) labels.push("需注意");
  if (g.sslHealthy > 0) labels.push("正常");
  if (g.sslHealthy === 0 && g.sslWarning === 0) labels.push("等待巡检");
  if (g.sharedCertTargets > 0) labels.push("共用证书");
  return labels;
}

function hostBadgeLabels(d: Domain): string[] {
  const labels: string[] = [];
  if (d.port && d.port !== "443") labels.push("非标端口");
  if (d.platform_name) labels.push(d.platform_name);
  if (d.check_ssl !== false && d.multi_host) labels.push("多主机");
  if (
    d.check_ssl !== false &&
    !d.multi_host &&
    parseSSLDetails(d).length > 1
  ) {
    labels.push("多节点");
  }
  if (d.cron_spec) labels.push(`计划: ${d.cron_spec}`);
  if (d.notify_disabled) labels.push("免打扰");
  if (d.sync_pending_delete) labels.push("待删除");
  if (d.renewal_mode === "auto") {
    labels.push(`自动续期 · ${d.renewal_platform || "平台"}`);
  }
  if (d.renewal_error) labels.push("续期凭据无权限");
  return labels;
}

function buildTextFilterOptions(values: string[]): FilterOption[] {
  const counts = new Map<string, number>();
  values.forEach((value) => counts.set(value, (counts.get(value) ?? 0) + 1));
  return Array.from(counts.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([value, count]) => ({ value, label: value, count }));
}

function buildOrderedFilterOptions(
  values: string[],
  order: string[],
): FilterOption[] {
  const counts = new Map<string, number>();
  values.forEach((value) => counts.set(value, (counts.get(value) ?? 0) + 1));
  return Array.from(counts.entries())
    .sort((a, b) => {
      const ai = order.indexOf(a[0]);
      const bi = order.indexOf(b[0]);
      const ar = ai === -1 ? 999 : ai;
      const br = bi === -1 ? 999 : bi;
      if (ar !== br) return ar - br;
      return a[0].localeCompare(b[0]);
    })
    .map(([value, count]) => ({ value, label: value, count }));
}

function ColumnFilter({
  label,
  options,
  selected,
  onChange,
  searchable = false,
}: {
  label: string;
  options: FilterOption[];
  selected: Set<string> | null;
  onChange: (next: Set<string> | null) => void;
  searchable?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const active = selected !== null && selected.size > 0;
  const keyword = search.trim().toLowerCase();
  const visibleOptions = keyword
    ? options.filter((o) => o.label.toLowerCase().includes(keyword))
    : options;
  const selectedSet = selected ?? new Set(options.map((o) => o.value));
  const allVisibleSelected =
    visibleOptions.length > 0 &&
    visibleOptions.every((o) => selectedSet.has(o.value));

  const commit = (next: Set<string>) => {
    const allSelected = options.every((o) => next.has(o.value));
    onChange(allSelected ? null : next);
  };

  const toggle = (value: string) => {
    const next = new Set(selectedSet);
    if (next.has(value)) next.delete(value);
    else next.add(value);
    commit(next);
  };

  const toggleAllVisible = () => {
    const next = new Set(selectedSet);
    if (allVisibleSelected) {
      visibleOptions.forEach((o) => next.delete(o.value));
    } else {
      visibleOptions.forEach((o) => next.add(o.value));
    }
    commit(next);
  };

  return (
    <Popover.Root
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) setSearch("");
      }}
    >
      <Popover.Trigger asChild>
        <button
          type="button"
          aria-label={`筛选 ${label}`}
          title={`筛选 ${label}`}
          className={`inline-flex size-5 shrink-0 items-center justify-center rounded hover:bg-kumo-tint ${
            active ? "text-kumo-brand" : "text-kumo-subtle"
          }`}
        >
          <FunnelSimple size={12} weight={active ? "fill" : "regular"} />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner side="bottom" align="start" sideOffset={6}>
          <Popover.Popup className="w-72">
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-kumo-strong">
                筛选：{label}
              </span>
              <button
                type="button"
                className="text-xs text-kumo-link hover:underline"
                onClick={() => onChange(null)}
              >
                清除
              </button>
            </div>
            {searchable && (
              <Input
                aria-label={`搜索 ${label}`}
                placeholder="搜索..."
                size="sm"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="mb-2 w-full"
              />
            )}
            <div className="max-h-64 overflow-y-auto">
              <div className="mb-1 flex items-center gap-2 rounded px-1 py-1 hover:bg-kumo-tint">
                <Checkbox
                  label="全选"
                  checked={allVisibleSelected}
                  onCheckedChange={toggleAllVisible}
                />
              </div>
              {visibleOptions.length === 0 ? (
                <div className="px-1 py-2 text-xs text-kumo-subtle">
                  无匹配项
                </div>
              ) : (
                visibleOptions.map((o) => (
                  <div
                    key={o.value}
                    className="flex items-center justify-between gap-2 overflow-hidden rounded px-1 py-1 hover:bg-kumo-tint"
                  >
                    <Checkbox
                      label={
                        <span
                          className="block max-w-[13rem] truncate"
                          title={o.label}
                        >
                          {o.label}
                        </span>
                      }
                      checked={selectedSet.has(o.value)}
                      onCheckedChange={() => toggle(o.value)}
                    />
                    <span className="shrink-0 text-[11px] tabular-nums text-kumo-subtle">
                      {o.count}
                    </span>
                  </div>
                ))
              )}
            </div>
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}

function isUnmonitoredTarget(d: Domain): boolean {
  return d.check_ssl === false && !d.check_domain;
}

function sslSortRank(d: Domain): number | null {
  if (d.check_ssl === false) return null;
  if (d.ssl_status === "expired" || (d.ssl_days_left ?? 0) < 0) {
    return -1000000;
  }
  if (d.ssl_status === "error") return -999999;
  if (d.ssl_status === "pending") return null;
  if (typeof d.ssl_days_left === "number") return d.ssl_days_left;
  return null;
}

function rdapSortRank(d: Domain | null | undefined): number | null {
  if (!d || !d.check_domain) return null;
  if (d.domain_status === "pending") return null;
  if (typeof d.domain_days_left === "number") return d.domain_days_left;
  return null;
}

function compareNullable(
  a: number | null,
  b: number | null,
  dir: SortDir,
): number {
  if (a === null && b === null) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  if (a === b) return 0;
  const cmp = a < b ? -1 : 1;
  return dir === "asc" ? cmp : -cmp;
}

function compareText(a: string, b: string, dir: SortDir): number {
  const cmp = a.localeCompare(b);
  return dir === "asc" ? cmp : -cmp;
}

function compareGroupRows(
  a: DomainGroup,
  b: DomainGroup,
  sort: SortState<GroupSortKey> | null,
  filter: FilterName,
): number {
  // Pinned groups always stay on top regardless of the active sort column.
  if (a.isPinned !== b.isPinned) return a.isPinned ? -1 : 1;
  if (sort) {
    if (sort.key === "apex") {
      const cmp = compareText(a.apex, b.apex, sort.dir);
      return cmp !== 0 ? cmp : a.apex.localeCompare(b.apex);
    }
    const cmp = compareNullable(
      rdapSortRank(a.domainTarget),
      rdapSortRank(b.domainTarget),
      sort.dir,
    );
    if (cmp !== 0) return cmp;
    return a.apex.localeCompare(b.apex);
  }
  if (filter === "warning") {
    const aMin =
      typeof a.minSslDaysLeft === "number" ? a.minSslDaysLeft : 999999;
    const bMin =
      typeof b.minSslDaysLeft === "number" ? b.minSslDaysLeft : 999999;
    if (aMin !== bMin) return aMin - bMin;
    return a.apex.localeCompare(b.apex);
  }
  if (a.hasWarning !== b.hasWarning) return a.hasWarning ? -1 : 1;
  return a.apex.localeCompare(b.apex);
}

function compareDomainRows(
  a: Domain,
  b: Domain,
  sort: SortState<DomainSortKey> | null,
  filter: FilterName,
): number {
  // Pinned targets always stay on top regardless of the active sort column.
  if (a.is_pinned !== b.is_pinned) return a.is_pinned ? -1 : 1;
  if (sort) {
    if (sort.key === "host") {
      const cmp = compareText(a.host, b.host, sort.dir);
      return cmp !== 0 ? cmp : a.id - b.id;
    }
    const cmp = compareNullable(sslSortRank(a), sslSortRank(b), sort.dir);
    if (cmp !== 0) return cmp;
    return a.host.localeCompare(b.host);
  }
  if (filter === "warning") {
    const diff = getUrgency(a) - getUrgency(b);
    if (diff !== 0) return diff;
    return a.host.localeCompare(b.host);
  }
  // Default: unmonitored targets (neither SSL nor RDAP) go last, then alphabetical.
  const aUnmon = isUnmonitoredTarget(a);
  const bUnmon = isUnmonitoredTarget(b);
  if (aUnmon !== bUnmon) return aUnmon ? 1 : -1;
  return a.host.localeCompare(b.host);
}

function SharedCertBadge({
  bucket,
  fp,
  currentDomainId,
  onClick,
}: {
  bucket: CertBucket | null | undefined;
  fp: string;
  currentDomainId?: number;
  onClick: () => void;
}) {
  if (!bucket || bucket.uniqueDomains.length <= 1) return null;
  const peers = bucket.uniqueDomains
    .filter((u) => u.domainId !== currentDomainId)
    .map((u) => u.host);
  const peerPreview =
    peers.length > 3
      ? `${peers.slice(0, 3).join("、")} 等 ${peers.length} 个域名`
      : peers.join("、");
  const cls = bucket.classification || {
    kind: "shared",
    shortLabel: "共用证书",
    label: "共用证书",
  };
  const labelText =
    cls.kind === "shared"
      ? `共用证书 · ${bucket.uniqueDomains.length}`
      : `${cls.shortLabel} · 共用 ${bucket.uniqueDomains.length}`;
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onClick();
      }}
      title={`当前证书同时用于 ${peerPreview}（${cls.label}），点击查看证书及全部关联域名`}
      className="inline-flex"
    >
      <Badge variant="purple" icon={<LinkSimple size={11} />}>
        {labelText}
      </Badge>
    </button>
  );
}

interface DashboardProps {
  domains: Domain[];
  loading: boolean;
  settings: Settings | null;
  dnsSyncConfigs: DNSSyncConfig[];
  themeMode: ThemeMode;
  unreadCount: number;
  jumpRequest: { domainId: number; nonce: number } | null;
  onCycleTheme: () => void;
  onRefreshDomains: () => Promise<void> | void;
  onReloadDNS: () => Promise<void> | void;
  onOpenAdd: () => void;
  onOpenImport: (tab: "dns" | "file") => void;
  onOpenSettings: (tab: "general" | "policy" | "notifications" | "dns" | "about") => void;
  onOpenNotifications: () => void;
  onLogout: () => void;
  onOpenCert: (target: CertDialogTarget) => void;
  onEditDomain: (domain: Domain) => void;
}

export function Dashboard(props: DashboardProps) {
  const {
    domains,
    loading,
    settings,
    dnsSyncConfigs,
    themeMode,
    unreadCount,
    jumpRequest,
    onCycleTheme,
    onRefreshDomains,
    onReloadDNS,
    onOpenAdd,
    onOpenImport,
    onOpenSettings,
    onOpenNotifications,
    onLogout,
    onOpenCert,
    onEditDomain,
  } = props;

  const [viewMode, setViewMode] = useState<ViewMode>("groups");
  const [groupSort, setGroupSort] = useState<SortState<GroupSortKey> | null>(
    null,
  );
  const [domainSort, setDomainSort] = useState<SortState<DomainSortKey> | null>(
    null,
  );
  const [groupFilters, setGroupFilters] = useState<{
    apexBadges: Set<string> | null;
    summary: Set<string> | null;
    rdap: Set<string> | null;
  }>({ apexBadges: null, summary: null, rdap: null });
  const [domainFilters, setDomainFilters] = useState<{
    hostBadges: Set<string> | null;
    ssl: Set<string> | null;
  }>({ hostBadges: null, ssl: null });
  const [currentApex, setCurrentApex] = useState("");
  const [activeFilter, setActiveFilter] = useState<FilterName>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [checkingId, setCheckingId] = useState<number | null>(null);
  const [checkingApex, setCheckingApex] = useState<string | null>(null);
  const [checkingAll, setCheckingAll] = useState(false);
  const [highlightId, setHighlightId] = useState<number | null>(null);
  const lastJumpNonce = useRef(0);
  const viewModeRef = useRef(viewMode);
  viewModeRef.current = viewMode;
  const pageSizeRef = useRef(pageSize);
  pageSizeRef.current = pageSize;

  const maxDays = useMemo(
    () => getMaxAlertThresholdFromSettings(settings),
    [settings],
  );
  const certIndex = useMemo(() => buildCertificateIndex(domains), [domains]);

  const warningCount = domains.filter((d) =>
    isTargetSSLWarning(d, maxDays),
  ).length;
  const healthyCount = domains.filter((d) =>
    isTargetHealthy(d, maxDays),
  ).length;
  const autoRenewalCount = useMemo(
    () => domains.filter((d) => d.renewal_mode === "auto").length,
    [domains],
  );
  const nonAutoRenewalCount = useMemo(
    () => domains.filter((d) => d.renewal_mode !== "auto").length,
    [domains],
  );

  const groups = useMemo(
    () =>
      buildDomainGroups(
        domains,
        maxDays,
        certIndex,
        getPinnedApexDomains(),
      ),
    [domains, maxDays, certIndex],
  );

  const domainBaseList = useMemo(
    () =>
      viewMode === "subdomains"
        ? domains.filter(
            (d) =>
              (getApexDomain(d.host) || d.host).toLowerCase() ===
              currentApex.toLowerCase(),
          )
        : domains,
    [domains, viewMode, currentApex],
  );

  const groupApexOptions = useMemo(
    () =>
      buildTextFilterOptions(
        groups.flatMap((g) => groupApexBadgeLabels(g, dnsSyncConfigs)),
      ),
    [groups, dnsSyncConfigs],
  );
  const groupSummaryOptions = useMemo(
    () =>
      buildOrderedFilterOptions(
        groups.flatMap(groupSummaryBadgeLabels),
        GROUP_SUMMARY_FILTER_ORDER,
      ),
    [groups],
  );
  const groupRdapOptions = useMemo(
    () =>
      buildOrderedFilterOptions(
        groups.map((g) => rdapFilterCategory(g.domainTarget)),
        RDAP_FILTER_ORDER,
      ),
    [groups],
  );
  const domainHostOptions = useMemo(
    () => buildTextFilterOptions(domainBaseList.flatMap(hostBadgeLabels)),
    [domainBaseList],
  );
  const domainSslOptions = useMemo(
    () =>
      buildOrderedFilterOptions(
        domainBaseList.map((d) => sslFilterCategory(d)),
        SSL_FILTER_ORDER,
      ),
    [domainBaseList],
  );

  useEffect(() => {
    setGroupFilters({ apexBadges: null, summary: null, rdap: null });
    setDomainFilters({ hostBadges: null, ssl: null });
  }, [viewMode, currentApex]);

  const query = searchQuery.toLowerCase().trim();

  let totalCount = 0;
  let pageItems: any[] = [];
  let currentGroups: DomainGroup[] = [];
  let currentDomains: Domain[] = [];

  if (viewMode === "groups") {
    currentGroups = groups.filter((g) => {
      if (query) {
        const matchApex = g.apex.includes(query);
        const matchTargets = g.targets.some((t) =>
          t.host.toLowerCase().includes(query),
        );
        if (!matchApex && !matchTargets) return false;
      }
      if (activeFilter === "warning") return g.hasWarning;
      if (activeFilter === "healthy") return !g.hasWarning && g.hasHealthy;
      if (activeFilter === "auto_renewal") {
        return g.targets.some((t) => t.renewal_mode === "auto");
      }
      if (activeFilter === "non_auto_renewal") {
        return g.targets.some((t) => t.renewal_mode !== "auto");
      }
      if (groupFilters.apexBadges && groupFilters.apexBadges.size > 0) {
        const tokens = groupApexBadgeLabels(g, dnsSyncConfigs);
        if (!tokens.some((t) => groupFilters.apexBadges!.has(t))) return false;
      }
      if (groupFilters.summary && groupFilters.summary.size > 0) {
        const tokens = groupSummaryBadgeLabels(g);
        if (!tokens.some((t) => groupFilters.summary!.has(t))) return false;
      }
      if (
        groupFilters.rdap &&
        !groupFilters.rdap.has(rdapFilterCategory(g.domainTarget))
      ) {
        return false;
      }
      return true;
    });
    currentGroups.sort((a, b) =>
      compareGroupRows(a, b, groupSort, activeFilter),
    );
    totalCount = currentGroups.length;
    const start = (page - 1) * pageSize;
    pageItems = currentGroups.slice(start, start + pageSize);
  } else {
    currentDomains = domainBaseList.filter((d) => {
      const hostLower = d.host.toLowerCase();
      if (query && !hostLower.includes(query)) return false;
      if (activeFilter === "warning") {
        return isTargetSSLWarning(d, maxDays);
      }
      if (activeFilter === "healthy") return isTargetHealthy(d, maxDays);
      if (activeFilter === "auto_renewal") {
        return d.renewal_mode === "auto";
      }
      if (activeFilter === "non_auto_renewal") {
        return d.renewal_mode !== "auto";
      }
      if (domainFilters.hostBadges && domainFilters.hostBadges.size > 0) {
        const tokens = hostBadgeLabels(d);
        if (!tokens.some((t) => domainFilters.hostBadges!.has(t))) return false;
      }
      if (
        domainFilters.ssl &&
        !domainFilters.ssl.has(sslFilterCategory(d))
      ) {
        return false;
      }
      return true;
    });

    currentDomains.sort((a, b) =>
      compareDomainRows(a, b, domainSort, activeFilter),
    );
    totalCount = currentDomains.length;
    const start = (page - 1) * pageSize;
    pageItems = currentDomains.slice(start, start + pageSize);
  }

  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, totalPages]);

  // Handle jump target from certificate dialog
  useEffect(() => {
    if (!jumpRequest || jumpRequest.nonce === lastJumpNonce.current) return;
    lastJumpNonce.current = jumpRequest.nonce;
    const target = domains.find((d) => d.id === jumpRequest.domainId);
    if (!target) return;
    const apex = (getApexDomain(target.host) || target.host).toLowerCase();
    setSearchQuery("");
    setActiveFilter("all");
    let mode = viewModeRef.current;
    if (mode !== "all") {
      setViewMode("subdomains");
      setCurrentApex(apex);
      mode = "subdomains";
    }
    let listForPage: Domain[];
    if (mode === "subdomains") {
      listForPage = domains.filter(
        (d) =>
          (getApexDomain(d.host) || d.host).toLowerCase() === apex,
      );
    } else {
      listForPage = [...domains];
    }
    listForPage.sort((a, b) => compareDomainRows(a, b, domainSort, "all"));
    const idx = listForPage.findIndex((d) => d.id === jumpRequest.domainId);
    setPage(
      idx >= 0 ? Math.floor(idx / pageSizeRef.current) + 1 : 1,
    );
    setHighlightId(target.id);
  }, [jumpRequest, domains, domainSort]);

  // Scroll to and flash highlighted row after render
  useEffect(() => {
    if (highlightId === null) return;
    const timer = window.setTimeout(() => {
      const row = document.querySelector(
        `tr[data-domain-id="${highlightId}"]`,
      ) as HTMLElement | null;
      if (row) {
        row.scrollIntoView({ behavior: "smooth", block: "center" });
        row.classList.remove("argus-row-flash");
        void row.offsetWidth;
        row.classList.add("argus-row-flash");
      }
    }, 80);
    const clearTimer = window.setTimeout(() => setHighlightId(null), 2200);
    return () => {
      window.clearTimeout(timer);
      window.clearTimeout(clearTimer);
    };
  }, [highlightId, page, viewMode, currentApex]);

  const navigateToSubdomains = (apex: string) => {
    setViewMode("subdomains");
    setCurrentApex(apex);
    setActiveFilter("all");
    setPage(1);
  };

  const backToGroups = () => {
    setViewMode("groups");
    setCurrentApex("");
    setActiveFilter("all");
    setPage(1);
  };

  const resetToHome = () => {
    setViewMode("groups");
    setCurrentApex("");
    setActiveFilter("all");
    setSearchQuery("");
    setPage(1);
    if (window.history?.pushState) window.history.pushState({}, "", "/");
  };

  const showAllTargets = () => {
    setViewMode("all");
    setCurrentApex("");
    setActiveFilter("all");
    setSearchQuery("");
    setPage(1);
  };

  const changeFilter = (name: FilterName) => {
    if (activeFilter === name && name !== "all") {
      setActiveFilter("all");
      setViewMode("groups");
      setCurrentApex("");
    } else {
      setActiveFilter(name || "all");
      if (
        name === "warning" ||
        name === "auto_renewal" ||
        name === "non_auto_renewal"
      ) {
        setViewMode("all");
        setCurrentApex("");
      } else if (name === "all" && viewMode === "all") {
        setViewMode("groups");
        setCurrentApex("");
      }
    }
    setPage(1);
  };

  const cycleAutoRenewalFilter = () => {
    if (activeFilter === "auto_renewal") {
      setActiveFilter("non_auto_renewal");
      setViewMode("all");
      setCurrentApex("");
    } else if (activeFilter === "non_auto_renewal") {
      setActiveFilter("all");
      setViewMode("groups");
      setCurrentApex("");
    } else {
      setActiveFilter("auto_renewal");
      setViewMode("all");
      setCurrentApex("");
    }
    setPage(1);
  };

  const handleViewModeChange = (next: string) => {
    setViewMode(next === "all" ? "all" : "groups");
    setCurrentApex("");
    setActiveFilter("all");
    setPage(1);
  };

  const handleSearchChange = (value: string) => {
    setSearchQuery(value);
    setPage(1);
  };

  const handleCheckAll = async () => {
    setCheckingAll(true);
    try {
      await domainsApi.checkAll();
      toast("已触发后台全量巡检，请稍候...", "info");
      window.setTimeout(() => void onRefreshDomains(), 3000);
      window.setTimeout(() => void onRefreshDomains(), 7000);
    } catch {
      // handled centrally
    } finally {
      window.setTimeout(() => setCheckingAll(false), 1500);
    }
  };

  const handleCheckApex = async (apex: string) => {
    setCheckingApex(apex);
    try {
      toast(`正在从 DNS 同步并巡检 ${apex} 下的监控目标...`, "info");
      const res = await domainsApi.checkApex(apex);
      await Promise.all([onRefreshDomains(), onReloadDNS()]);
      toast(res.message || `已完成 ${apex} 巡检`, "success");
    } catch {
      // handled centrally
    } finally {
      setCheckingApex(null);
    }
  };

  const handleCheckDomain = async (dom: Domain) => {
    setCheckingId(dom.id);
    try {
      const updated = await domainsApi.check(dom.id);
      toast(`已刷新 ${updated.host} 检测结果`, "success");
      await onRefreshDomains();
    } catch {
      // handled centrally
    } finally {
      setCheckingId(null);
    }
  };

  const handleTogglePinDomain = async (dom: Domain) => {
    try {
      const res = await domainsApi.pin(dom.id);
      toast(
        res.is_pinned ? `已手动置顶 ${dom.host}` : `已取消置顶 ${dom.host}`,
        "info",
      );
      await onRefreshDomains();
    } catch {
      // handled centrally
    }
  };

  const handleTogglePinApex = async (
    apex: string,
    targets: Domain[],
  ) => {
    let pinnedList = getPinnedApexDomains();
    const apexLower = apex.toLowerCase();
    const currentlyPinned =
      pinnedList.includes(apexLower) || targets.some((t) => t.is_pinned);
    try {
      if (currentlyPinned) {
        pinnedList = pinnedList.filter((item) => item !== apexLower);
        for (const t of targets) {
          if (t.is_pinned) {
            await domainsApi.pin(t.id, false).catch(() => undefined);
          }
        }
        toast(`已取消 ${apex} 的置顶`, "info");
      } else {
        pinnedList.push(apexLower);
        const targetToPin =
          targets.find((t) => t.host.toLowerCase() === apexLower) ||
          targets[0];
        if (targetToPin && !targetToPin.is_pinned) {
          await domainsApi.pin(targetToPin.id, true).catch(() => undefined);
        }
        toast(`已将 ${apex} 置顶`, "success");
      }
      setPinnedApexDomains(pinnedList);
      await onRefreshDomains();
    } catch {
      // handled centrally
    }
  };

  const toggleGroupSort = (key: GroupSortKey) => {
    setGroupSort((current) => nextSortState(current, key));
    setPage(1);
  };

  const toggleDomainSort = (key: DomainSortKey) => {
    setDomainSort((current) => nextSortState(current, key));
    setPage(1);
  };

  const themeIcon =
    themeMode === "light" ? (
      <Sun size={17} />
    ) : themeMode === "dark" ? (
      <Moon size={17} />
    ) : (
      <Monitor size={17} />
    );
  const themeNextHint =
    themeMode === "light"
      ? "点击切换为暗色模式"
      : themeMode === "dark"
        ? "点击切换为跟随系统"
        : "点击切换为浅色模式";
  const themeTitle = `当前外观: ${themeLabel(themeMode)} (${themeNextHint})`;

  const currentGroup =
    viewMode === "subdomains"
      ? groups.find((g) => g.apex === currentApex.toLowerCase())
      : null;
  const breadcrumbExpiry = currentGroup
    ? domainExpiryInfo(currentGroup.domainTarget)
    : null;

  const tableCols = viewMode === "groups" ? 5 : 4;

  return (
    <div className="min-h-screen bg-kumo-canvas text-kumo-default">
      <header className="sticky top-0 z-30 border-b border-kumo-hairline bg-kumo-base/85 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 py-2.5">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={resetToHome}
              className="flex items-center gap-2 rounded-lg px-1 py-0.5 text-kumo-strong hover:opacity-85"
              title="Argus - 返回首页"
            >
              <img
                src="/favicon.svg"
                alt=""
                aria-hidden="true"
                className="size-8 rounded-lg shadow-sm"
              />
              <span className="text-base font-semibold tracking-tight">
                Argus
              </span>
            </button>
            <span className="hidden text-xs text-kumo-subtle md:inline">
              SSL 证书与域名监控
            </span>
            <span
              className="hidden items-center gap-1.5 rounded-full border border-kumo-line bg-kumo-elevated px-2.5 py-1 text-[11px] text-kumo-subtle sm:inline-flex"
              title="当前运行版本"
            >
              <span className="size-1.5 rounded-full bg-kumo-success" />
              {settings?.version || "dev"}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <Button
              variant="secondary"
              size="sm"
              icon={<ArrowsClockwise size={14} />}
              loading={checkingAll}
              onClick={() => void handleCheckAll()}
              title="触发所有目标立即重检"
            >
              全量检测
            </Button>
            <Button
              variant="primary"
              size="sm"
              icon={<Plus size={14} />}
              onClick={onOpenAdd}
            >
              添加目标
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<DownloadSimple size={14} />}
              onClick={() => onOpenImport("dns")}
              title="批量导入域名与数据备份"
            >
              导入与备份
            </Button>
            <Button
              variant="ghost"
              shape="square"
              size="base"
              icon={themeIcon}
              aria-label="切换外观主题"
              title={themeTitle}
              onClick={onCycleTheme}
            />
            <span className="relative inline-flex">
              <Button
                variant="ghost"
                shape="square"
                size="base"
                icon={<Bell size={20} weight="fill" />}
                aria-label="系统消息中心"
                title="系统消息中心"
                onClick={onOpenNotifications}
              />
              {unreadCount > 0 && (
                <Badge
                  variant="error"
                  className="pointer-events-none absolute -right-1.5 -top-1.5 h-5 min-w-5 justify-center rounded-full bg-red-600 !text-white px-1 text-[11px] font-semibold leading-none ring-2 ring-kumo-base"
                >
                  {unreadCount > 99 ? "99+" : unreadCount}
                </Badge>
              )}
            </span>
            <Button
              variant="ghost"
              shape="square"
              size="base"
              icon={<GearSix size={20} />}
              aria-label="系统设置与安全"
              title="系统设置与安全"
              onClick={() => onOpenSettings("general")}
            />
            <a
              href="https://github.com/eallion/argus"
              target="_blank"
              rel="noopener noreferrer"
              title="GitHub 仓库"
              aria-label="GitHub 仓库"
              className="inline-flex size-9 items-center justify-center rounded-lg text-kumo-default hover:bg-kumo-tint"
            >
              <GithubLogo size={20} />
            </a>
            <Button
              variant="ghost"
              shape="square"
              size="base"
              icon={<ArrowLeft size={20} className="rotate-180" />}
              aria-label="退出登录"
              title="退出登录"
              onClick={onLogout}
            />
          </div>
        </div>
      </header>

      <main className="mx-auto flex max-w-7xl flex-col gap-4 px-4 py-5">
        <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <button
            type="button"
            onClick={resetToHome}
            title="点击跳转到主域名列表"
            className={`flex items-center gap-3 rounded-xl border bg-kumo-base p-4 text-left transition-colors hover:bg-kumo-tint ${
              viewMode === "groups" && activeFilter === "all" && !searchQuery
                ? "border-kumo-brand ring-1 ring-kumo-brand"
                : "border-kumo-line"
            }`}
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-kumo-brand/10 text-kumo-brand">
              <LinkSimple size={21} />
            </span>
            <span className="min-w-0">
              <span className="block text-sm text-kumo-subtle">
                监控域名总数
              </span>
              <span className="mt-0.5 block text-2xl font-semibold tabular-nums text-kumo-strong">
                {groups.length}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={showAllTargets}
            title="点击跳转到全部监控目标"
            className={`flex items-center gap-3 rounded-xl border bg-kumo-base p-4 text-left transition-colors hover:bg-kumo-tint ${
              viewMode === "all" && activeFilter === "all" && !searchQuery
                ? "border-kumo-brand ring-1 ring-kumo-brand"
                : "border-kumo-line"
            }`}
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-kumo-info-tint text-kumo-info">
              <Globe size={21} />
            </span>
            <span className="min-w-0">
              <span className="block text-sm text-kumo-subtle">
                监控目标总数
              </span>
              <span className="mt-0.5 block text-2xl font-semibold tabular-nums text-kumo-strong">
                {domains.length}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={() => changeFilter("healthy")}
            title="点击筛选：状态正常目标 (>30天)"
            className={`flex items-center gap-3 rounded-xl border bg-kumo-base p-4 text-left transition-colors hover:bg-kumo-tint ${
              activeFilter === "healthy"
                ? "border-kumo-brand ring-1 ring-kumo-brand"
                : "border-kumo-line"
            }`}
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-kumo-success-tint text-kumo-success">
              <Globe size={21} />
            </span>
            <span className="min-w-0">
              <span className="block text-sm text-kumo-subtle">
                状态正常 (&gt;30天)
              </span>
              <span className="mt-0.5 block text-2xl font-semibold tabular-nums text-kumo-success">
                {healthyCount}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={() => changeFilter("warning")}
            title="点击筛选：临期与告警目标"
            className={`flex items-center gap-3 rounded-xl border bg-kumo-base p-4 text-left transition-colors hover:bg-kumo-tint ${
              activeFilter === "warning"
                ? "border-kumo-brand ring-1 ring-kumo-brand"
                : "border-kumo-line"
            }`}
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-kumo-warning-tint text-kumo-warning">
              <WarningCircle size={21} />
            </span>
            <span className="min-w-0">
              <span className="block text-sm text-kumo-subtle">
                临期预警目标
              </span>
              <span className="mt-0.5 block text-2xl font-semibold tabular-nums text-kumo-warning">
                {warningCount}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={cycleAutoRenewalFilter}
            title="点击筛选：已由平台 API 确认自动续期的目标；再次点击反选非自动续期目标"
            className={`flex items-center gap-3 rounded-xl border bg-kumo-base p-4 text-left transition-colors hover:bg-kumo-tint ${
              activeFilter === "auto_renewal" ||
              activeFilter === "non_auto_renewal"
                ? "border-kumo-brand ring-1 ring-kumo-brand"
                : "border-kumo-line"
            }`}
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-kumo-brand/10 text-kumo-brand">
              <ShieldCheck size={21} />
            </span>
            <span className="min-w-0">
              <span className="block text-sm text-kumo-subtle">
                托管平台自动续期
                {activeFilter === "non_auto_renewal" ? " · 已反选" : ""}
              </span>
              <span className="mt-0.5 block text-2xl font-semibold tabular-nums text-kumo-brand">
                {activeFilter === "non_auto_renewal"
                  ? nonAutoRenewalCount
                  : autoRenewalCount}
              </span>
              <span className="block text-[11px] text-kumo-subtle">
                {activeFilter === "non_auto_renewal"
                  ? `非自动续期 · 自动续期 ${autoRenewalCount}`
                  : `点击反选非自动续期 (${nonAutoRenewalCount})`}
              </span>
            </span>
          </button>
        </section>

        {viewMode === "subdomains" && currentApex && (
          <section className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-kumo-line bg-kumo-base px-3.5 py-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <Button
                variant="secondary"
                size="sm"
                icon={<ArrowLeft size={14} />}
                onClick={backToGroups}
                title="返回主域名聚合列表"
              >
                返回主域名列表
              </Button>
              <div className="flex items-center gap-1.5 text-xs">
                <button
                  type="button"
                  onClick={backToGroups}
                  className="text-kumo-link hover:underline"
                >
                  主域名列表
                </button>
                <span className="text-kumo-subtle">/</span>
                <span className="font-mono font-medium text-kumo-strong">
                  {currentApex}
                </span>
              </div>
            </div>
            {breadcrumbExpiry && (
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-kumo-subtle">主域名到期：</span>
                <Badge variant={badgeVariant(breadcrumbExpiry.tone)}>
                  {breadcrumbExpiry.text}
                </Badge>
              </div>
            )}
          </section>
        )}

        <section className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Tabs
              className="argus-tabs-h9"
              variant="segmented"
              size="base"
              value={viewMode === "all" ? "all" : "groups"}
              onValueChange={handleViewModeChange}
              tabs={[
                { value: "groups", label: "主域名" },
                { value: "all", label: "全部目标" },
              ]}
              aria-label="视图模式"
            />
            <div className="relative w-full sm:w-64">
              <MagnifyingGlass
                size={15}
                className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-kumo-subtle"
              />
              <Input
                aria-label="搜索域名"
                placeholder="搜索域名..."
                value={searchQuery}
                onChange={(e) => handleSearchChange(e.target.value)}
                className="w-full pl-8"
              />
            </div>
          </div>
          <Tabs
            className="argus-tabs-h9"
            variant="segmented"
            size="base"
            value={activeFilter}
            onValueChange={(v) => changeFilter((v || "all") as FilterName)}
            tabs={[
              { value: "all", label: `全部 (${domains.length})` },
              { value: "warning", label: `告警 (${warningCount})` },
              { value: "healthy", label: `正常 (${healthyCount})` },
              { value: "auto_renewal", label: `自动续期 (${autoRenewalCount})` },
              {
                value: "non_auto_renewal",
                label: `非自动续期 (${nonAutoRenewalCount})`,
              },
            ]}
            aria-label="状态筛选"
          />
        </section>

        <section className="overflow-hidden rounded-xl border border-kumo-line bg-kumo-base">
          <div
            className="overflow-x-auto focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-kumo-brand"
            role="region"
            aria-label="监控目标列表"
            tabIndex={0}
          >
            <Table
              layout={viewMode === "groups" ? "auto" : "fixed"}
              className={viewMode === "groups" ? undefined : "min-w-[900px]"}
            >
              <Table.Header>
                <Table.Row>
                  {viewMode === "groups" ? (
                    <>
                      <Table.Head
                        aria-sort={
                          groupSort?.key === "apex"
                            ? groupSort.dir === "asc"
                              ? "ascending"
                              : "descending"
                            : "none"
                        }
                      >
                        <div className="flex items-center gap-1 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => toggleGroupSort("apex")}
                            title="点击按主域名排序"
                            className="inline-flex items-center gap-1 whitespace-nowrap hover:text-kumo-strong"
                          >
                            主域名 (Apex Domain)
                            <SortIndicator
                              active={groupSort?.key === "apex"}
                              dir={groupSort?.dir}
                            />
                          </button>
                          <ColumnFilter
                            label="主域名徽标"
                            options={groupApexOptions}
                            selected={groupFilters.apexBadges}
                            onChange={(next) => {
                              setGroupFilters((f) => ({
                                ...f,
                                apexBadges: next,
                              }));
                              setPage(1);
                            }}
                            searchable
                          />
                        </div>
                      </Table.Head>
                      <Table.Head
                        aria-sort={
                          groupSort?.key === "rdap"
                            ? groupSort.dir === "asc"
                              ? "ascending"
                              : "descending"
                            : "none"
                        }
                      >
                        <div className="flex items-center gap-1 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => toggleGroupSort("rdap")}
                            title="点击按域名注册到期时间排序"
                            className="inline-flex items-center gap-1 whitespace-nowrap hover:text-kumo-strong"
                          >
                            域名注册到期 (RDAP)
                            <SortIndicator
                              active={groupSort?.key === "rdap"}
                              dir={groupSort?.dir}
                            />
                          </button>
                          <ColumnFilter
                            label="域名注册到期"
                            options={groupRdapOptions}
                            selected={groupFilters.rdap}
                            onChange={(next) => {
                              setGroupFilters((f) => ({ ...f, rdap: next }));
                              setPage(1);
                            }}
                          />
                        </div>
                      </Table.Head>
                      <Table.Head>
                        <div className="flex items-center gap-1 whitespace-nowrap">
                          <span>子域名监控概况</span>
                          <ColumnFilter
                            label="子域名监控概况"
                            options={groupSummaryOptions}
                            selected={groupFilters.summary}
                            onChange={(next) => {
                              setGroupFilters((f) => ({ ...f, summary: next }));
                              setPage(1);
                            }}
                          />
                        </div>
                      </Table.Head>
                      <Table.Head>最近巡检时间</Table.Head>
                      <Table.Head className="text-right">操作</Table.Head>
                    </>
                  ) : (
                    <>
                      <Table.Head
                        className="w-[33%]"
                        aria-sort={
                          domainSort?.key === "host"
                            ? domainSort.dir === "asc"
                              ? "ascending"
                              : "descending"
                            : "none"
                        }
                      >
                        <div className="flex items-center gap-1 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => toggleDomainSort("host")}
                            title="点击按监控目标名称排序"
                            className="inline-flex items-center gap-1 whitespace-nowrap hover:text-kumo-strong"
                          >
                            {viewMode === "subdomains"
                              ? "监控目标 (子域名 / 根域名)"
                              : "监控目标 (Host)"}
                            <SortIndicator
                              active={domainSort?.key === "host"}
                              dir={domainSort?.dir}
                            />
                          </button>
                          <ColumnFilter
                            label="监控目标徽标"
                            options={domainHostOptions}
                            selected={domainFilters.hostBadges}
                            onChange={(next) => {
                              setDomainFilters((f) => ({
                                ...f,
                                hostBadges: next,
                              }));
                              setPage(1);
                            }}
                            searchable
                          />
                        </div>
                      </Table.Head>
                      <Table.Head
                        className="w-[39%]"
                        aria-sort={
                          domainSort?.key === "ssl"
                            ? domainSort.dir === "asc"
                              ? "ascending"
                              : "descending"
                            : "none"
                        }
                      >
                        <div className="flex items-center gap-1 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => toggleDomainSort("ssl")}
                            title="点击按 SSL 证书有效期排序"
                            className="inline-flex items-center gap-1 whitespace-nowrap hover:text-kumo-strong"
                          >
                            SSL 证书有效期
                            <SortIndicator
                              active={domainSort?.key === "ssl"}
                              dir={domainSort?.dir}
                            />
                          </button>
                          <ColumnFilter
                            label="SSL 证书有效期"
                            options={domainSslOptions}
                            selected={domainFilters.ssl}
                            onChange={(next) => {
                              setDomainFilters((f) => ({ ...f, ssl: next }));
                              setPage(1);
                            }}
                          />
                        </div>
                      </Table.Head>
                      <Table.Head className="w-[12%]">最近巡检时间</Table.Head>
                      <Table.Head className="w-[16%] text-right">操作</Table.Head>
                    </>
                  )}
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {loading ? (
                  <Table.Row>
                    <Table.Cell colSpan={tableCols}>
                      <div className="flex items-center justify-center gap-2 py-10 text-sm text-kumo-subtle">
                        <Loader size="base" />
                        正在加载监控数据...
                      </div>
                    </Table.Cell>
                  </Table.Row>
                ) : pageItems.length === 0 ? (
                  <Table.Row>
                    <Table.Cell colSpan={tableCols}>
                      <Empty
                        size="base"
                        icon={<Globe size={36} className="text-kumo-inactive" />}
                        title={
                          viewMode === "groups"
                            ? "暂无符合条件的主域名"
                            : viewMode === "subdomains"
                              ? "当前主域名下暂无符合条件的子域名监控目标"
                              : "暂无符合条件的监控目标"
                        }
                      />
                    </Table.Cell>
                  </Table.Row>
                ) : viewMode === "groups" ? (
                  (pageItems as DomainGroup[]).map((g) => {
                    const expiry = domainExpiryInfo(g.domainTarget);
                    const syncConf = dnsSyncConfigs.find(
                      (c) => (c.domain || "").toLowerCase() === g.apex,
                    );
                    const lastChecked = g.latestCheckedAt
                      ? formatTimeAgo(g.latestCheckedAt)
                      : "尚未检测";
                    const lastCheckedFull = g.latestCheckedAt
                      ? `最后检测: ${formatDateTime(g.latestCheckedAt)}`
                      : "尚未检测";
                    const expiryTitle = g.domainTarget
                      ? `${g.domainTarget.domain_error || ""}${
                          g.domainTarget.domain_expires_at
                            ? ` 到期: ${formatDate(g.domainTarget.domain_expires_at)}`
                            : ""
                        }`.trim()
                      : "未开启此主域名的注册到期监控";
                    return (
                      <Table.Row
                        key={g.apex}
                        className="cursor-pointer"
                        onClick={(e) => {
                          const el = e.target as HTMLElement;
                          if (el.closest("button") || el.closest("a")) return;
                          navigateToSubdomains(g.apex);
                        }}
                      >
                        <Table.Cell>
                          <div className="flex flex-nowrap items-center gap-1.5 whitespace-nowrap">
                            <Button
                              variant="ghost"
                              shape="square"
                              size="xs"
                              icon={
                                <Star
                                  size={14}
                                  weight={g.isPinned ? "fill" : "regular"}
                                  className={
                                    g.isPinned ? "text-kumo-warning" : ""
                                  }
                                />
                              }
                              aria-label={
                                g.isPinned ? "取消置顶主域名" : "置顶主域名"
                              }
                              title={
                                g.isPinned ? "已置顶（点击取消置顶）" : "置顶此主域名"
                              }
                              onClick={() =>
                                void handleTogglePinApex(g.apex, g.targets)
                              }
                            />
                            <button
                              type="button"
                              onClick={() => navigateToSubdomains(g.apex)}
                              title="点击进入二级页面查看子域名列表"
                              className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap font-mono text-base font-semibold text-kumo-link hover:underline"
                            >
                              <Globe size={14} />
                              <span>{g.apex}</span>
                            </button>
                            {(() => {
                              const apexTarget = g.targets.find(
                                (t) => t.host.toLowerCase() === g.apex,
                              );
                              const nsTarget =
                                (apexTarget?.ns_provider ? apexTarget : undefined) ||
                                g.targets.find((t) => t.ns_provider);
                              const nsName =
                                nsTarget?.ns_provider ||
                                apexTarget?.platform_name ||
                                "";
                              if (!nsName) return null;
                              const detail =
                                nsTarget?.ns_detail ||
                                apexTarget?.platform_detail ||
                                "";
                              const sourceLabel = nsTarget?.ns_provider
                                ? "NS 厂商"
                                : platformSourceLabel(apexTarget?.platform_source);
                              return (
                                <span
                                  title={`${sourceLabel}${detail ? ` · ${detail}` : ""}`}
                                  className="inline-flex items-center"
                                >
                                  <Badge variant="neutral">{nsName}</Badge>
                                </span>
                              );
                            })()}
                            {syncConf?.cron_spec && (
                              <Badge variant="purple">
                                计划: {syncConf.cron_spec}
                              </Badge>
                            )}
                          </div>
                        </Table.Cell>
                        <Table.Cell>
                          <span
                            title={expiryTitle || undefined}
                            className="inline-flex items-center"
                          >
                            <Badge variant={badgeVariant(expiry.tone)}>
                              {expiry.text}
                            </Badge>
                          </span>
                        </Table.Cell>
                        <Table.Cell>
                          <div className="flex flex-nowrap items-center gap-1.5 whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => navigateToSubdomains(g.apex)}
                              title="该主域名下包含的监控目标总数 · 点击查看子域名列表"
                            >
                              <Badge variant="info">
                                {g.targets.length} 个监控目标
                              </Badge>
                            </button>
                            {g.sslHealthy > 0 && (
                              <Badge variant="success">
                                {g.sslHealthy} 正常
                              </Badge>
                            )}
                            {g.sslWarning > 0 && (
                              <Badge variant="warning">
                                {g.sslWarning} 需注意
                              </Badge>
                            )}
                            {g.sslHealthy === 0 && g.sslWarning === 0 && (
                              <Badge variant="neutral">等待巡检</Badge>
                            )}
                            {g.sharedCertTargets > 0 && g.firstSharedFP && (
                              <button
                                type="button"
                                onClick={() =>
                                  onOpenCert({
                                    fp: g.firstSharedFP,
                                    domainId: g.firstSharedDomainId,
                                  })
                                }
                                title={`该组下有 ${g.sharedCertTargets} 个目标与其他域名共用 SSL 证书，点击查看详情`}
                              >
                                <Badge
                                  variant="purple"
                                  icon={<LinkSimple size={11} />}
                                >
                                  共用证书 ({g.sharedCertTargets})
                                </Badge>
                              </button>
                            )}
                          </div>
                        </Table.Cell>
                        <Table.Cell>
                          <span
                            className="whitespace-nowrap text-xs text-kumo-subtle"
                            title={lastCheckedFull}
                          >
                            {lastChecked}
                          </span>
                        </Table.Cell>
                        <Table.Cell className="text-right">
                          <div className="flex flex-wrap items-center justify-end gap-2">
                            <Button
                              variant="primary"
                              size="sm"
                              icon={<CaretRight size={14} />}
                              onClick={() => navigateToSubdomains(g.apex)}
                              title="查看该主域名下的所有子域名监控"
                            >
                              查看
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              icon={<ArrowsClockwise size={14} />}
                              loading={checkingApex === g.apex}
                              onClick={() => void handleCheckApex(g.apex)}
                              title="一键重检该主域名下全部子域名"
                            >
                              刷新
                            </Button>
                          </div>
                        </Table.Cell>
                      </Table.Row>
                    );
                  })
                ) : (
                  (pageItems as Domain[]).map((dom) => {
                    const sslInfo = sslStatusInfo(dom);
                    const nodes = parseSSLDetails(dom);
                    const topCertInfo = parseCertInfo(dom);
                    const fp =
                      dom.ssl_cert_fingerprint ||
                      topCertInfo?.fingerprint ||
                      "";
                    let bucket = fp
                      ? certIndex.byFingerprint.get(fp)
                      : null;
                    if (!bucket && nodes.length > 0) {
                      for (const n of nodes) {
                        const nFP = n.fingerprint || n.cert_info?.fingerprint || "";
                        const nBucket = nFP
                          ? certIndex.byFingerprint.get(nFP)
                          : null;
                        if (nBucket && nBucket.uniqueDomains.length > 1) {
                          bucket = nBucket;
                          break;
                        }
                        if (!bucket && nBucket) bucket = nBucket;
                      }
                    }
                    const targetUrl = `https://${dom.host}${
                      dom.port && dom.port !== "443" ? ":" + dom.port : ""
                    }`;
                    const lastChecked = dom.last_checked_at
                      ? formatTimeAgo(dom.last_checked_at)
                      : "尚未检测";
                    const lastCheckedFull = dom.last_checked_at
                      ? `最后检测: ${formatDateTime(dom.last_checked_at)}`
                      : "尚未检测";
                    const issuerText = dom.ssl_issuer || "查看证书";
                    const issuerTip = `点击查看证书详情与关联域名 · 颁发者: ${issuerText}${
                      dom.ssl_expires_at
                        ? ` · 到期: ${formatDate(dom.ssl_expires_at)}`
                        : ""
                    }`;
                    const sslErrorTip = dom.ssl_error
                      ? `失败原因: ${dom.ssl_error}`
                      : undefined;
                    return (
                      <Table.Row key={dom.id} data-domain-id={dom.id}>
                        <Table.Cell>
                          <HostTargetCell
                            dom={dom}
                            targetUrl={targetUrl}
                            multiNode={nodes.length > 1}
                            onTogglePin={() => void handleTogglePinDomain(dom)}
                          />
                        </Table.Cell>
                        <Table.Cell>
                          <div className="flex flex-col gap-1.5">
                            <div className="flex flex-nowrap items-center gap-2 whitespace-nowrap">
                              <span
                                title={sslErrorTip}
                                className="inline-flex items-center"
                              >
                                <Badge
                                  variant={badgeVariant(sslInfo.tone)}
                                  icon={
                                    dom.ssl_error ? (
                                      <WarningCircle size={11} />
                                    ) : undefined
                                  }
                                >
                                  {sslInfo.text}
                                </Badge>
                              </span>
                              {dom.ssl_cert_changed && (
                                <Badge
                                  variant="purple"
                                  icon={<ArrowsClockwise size={11} />}
                                >
                                  证书已变更
                                </Badge>
                              )}
                              {dom.check_ssl !== false &&
                                (dom.ssl_issuer || fp) && (
                                  <>
                                    <button
                                      type="button"
                                      onClick={() =>
                                        onOpenCert({
                                          fp,
                                          domainId: dom.id,
                                        })
                                      }
                                      title={issuerTip}
                                      className="max-w-56 truncate whitespace-nowrap text-left text-xs text-kumo-link underline decoration-dotted underline-offset-2 hover:decoration-solid"
                                    >
                                      {issuerText}
                                    </button>
                                    <SharedCertBadge
                                      bucket={bucket}
                                      fp={fp}
                                      currentDomainId={dom.id}
                                      onClick={() =>
                                        onOpenCert({ fp, domainId: dom.id })
                                      }
                                    />
                                  </>
                                )}
                            </div>

                            {dom.check_ssl !== false && nodes.length > 0 && (
                              <details className="group">
                                <summary className="cursor-pointer select-none text-xs font-medium text-kumo-link">
                                  分区节点明细 ({nodes.length} 个节点)
                                </summary>
                                <div className="mt-1.5 overflow-x-auto rounded-lg border border-kumo-line bg-kumo-recessed">
                                  <table className="w-full text-left text-xs">
                                    <thead className="border-b border-kumo-hairline text-kumo-subtle">
                                      <tr>
                                        <th className="px-2 py-1.5 font-medium">
                                          节点地址 / 备注
                                        </th>
                                        <th className="px-2 py-1.5 font-medium">
                                          状态
                                        </th>
                                        <th className="px-2 py-1.5 font-medium">
                                          到期时间
                                        </th>
                                        <th className="px-2 py-1.5 font-medium">
                                          颁发者
                                        </th>
                                      </tr>
                                    </thead>
                                    <tbody>
                                      {nodes.map((n, idx) => {
                                        const nInfo = nodeStatusInfo(
                                          n.status,
                                          n.days_left,
                                        );
                                        const nFP =
                                          n.fingerprint ||
                                          n.cert_info?.fingerprint ||
                                          "";
                                        const nBucket = nFP
                                          ? certIndex.byFingerprint.get(nFP)
                                          : null;
                                        return (
                                          <tr
                                            key={`${n.node}-${idx}`}
                                            className="border-b border-kumo-hairline last:border-b-0"
                                          >
                                            <td className="px-2 py-1.5">
                                              <div className="flex flex-wrap items-center gap-1.5">
                                                {n.type && (
                                                  <Badge variant="purple">
                                                    {n.type}
                                                  </Badge>
                                                )}
                                                <span className="font-mono font-medium text-kumo-default">
                                                  {n.node}
                                                </span>
                                                {n.alias && (
                                                  <span className="text-kumo-subtle">
                                                    ({n.alias})
                                                  </span>
                                                )}
                                              </div>
                                            </td>
                                            <td className="px-2 py-1.5">
                                              <span
                                                title={
                                                  n.error
                                                    ? `失败原因: ${n.error}`
                                                    : undefined
                                                }
                                              >
                                                <Badge
                                                  variant={badgeVariant(nInfo.tone)}
                                                >
                                                  {nInfo.text}
                                                </Badge>
                                              </span>
                                            </td>
                                            <td className="whitespace-nowrap px-2 py-1.5 text-kumo-subtle">
                                              {n.expires_at
                                                ? formatDate(n.expires_at)
                                                : "-"}
                                            </td>
                                            <td className="px-2 py-1.5">
                                              {n.issuer || nFP ? (
                                                <div className="flex flex-wrap items-center gap-1.5">
                                                  <button
                                                    type="button"
                                                    onClick={() =>
                                                      onOpenCert({
                                                        fp: nFP,
                                                        domainId: dom.id,
                                                        nodeName: n.node,
                                                      })
                                                    }
                                                    title="点击查看节点证书详情"
                                                    className="text-left text-kumo-link underline decoration-dotted underline-offset-2"
                                                  >
                                                    {n.issuer || "查看证书"}
                                                  </button>
                                                  <SharedCertBadge
                                                    bucket={nBucket}
                                                    fp={nFP}
                                                    currentDomainId={dom.id}
                                                    onClick={() =>
                                                      onOpenCert({
                                                        fp: nFP,
                                                        domainId: dom.id,
                                                        nodeName: n.node,
                                                      })
                                                    }
                                                  />
                                                </div>
                                              ) : (
                                                <span className="text-kumo-subtle">
                                                  -
                                                </span>
                                              )}
                                            </td>
                                          </tr>
                                        );
                                      })}
                                    </tbody>
                                  </table>
                                </div>
                              </details>
                            )}
                          </div>
                        </Table.Cell>
                        <Table.Cell>
                          <span
                            className="whitespace-nowrap text-xs text-kumo-subtle"
                            title={lastCheckedFull}
                          >
                            {lastChecked}
                          </span>
                        </Table.Cell>
                        <Table.Cell className="text-right">
                          <div className="flex flex-wrap items-center justify-end gap-2">
                            <Button
                              variant="secondary"
                              size="sm"
                              icon={<ArrowsClockwise size={14} />}
                              loading={checkingId === dom.id}
                              onClick={() => void handleCheckDomain(dom)}
                              title="即刻单次重检"
                            >
                              刷新
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              icon={<PencilSimple size={14} />}
                              onClick={() => onEditDomain(dom)}
                              title="编辑目标"
                            >
                              编辑
                            </Button>
                          </div>
                        </Table.Cell>
                      </Table.Row>
                    );
                  })
                )}
              </Table.Body>
            </Table>
          </div>

          {!loading && totalCount > 0 && (
            <div className="border-t border-kumo-hairline px-4 py-3">
              <Pagination
                page={Math.min(page, totalPages)}
                setPage={setPage}
                perPage={pageSize}
                totalCount={totalCount}
              >
                <Pagination.Info>
                  {({ page: currentPage }) =>
                    `共 ${totalCount} 条记录 · 第 ${currentPage} / ${totalPages} 页`
                  }
                </Pagination.Info>
                <div className="flex flex-wrap items-center gap-2">
                  <Pagination.Controls />
                  <Pagination.PageSize
                    value={pageSize}
                    options={[10, 20, 50, 100]}
                    label={
                      <span className="text-xs text-kumo-subtle">每页显示</span>
                    }
                    onChange={(size) => {
                      setPageSize(size);
                      setPage(1);
                    }}
                  />
                </div>
              </Pagination>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}

function getMaxAlertThresholdFromSettings(settings: Settings | null): number {
  if (settings?.alert_thresholds) {
    const list = settings.alert_thresholds
      .split(",")
      .map((s) => parseInt(s.trim(), 10))
      .filter((n) => !Number.isNaN(n) && n > 0);
    if (list.length > 0) return Math.max(...list);
  }
  return 30;
}
