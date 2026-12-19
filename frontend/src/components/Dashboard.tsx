import { useEffect, useMemo, useRef, useState } from "react";
import {
  Badge,
  Button,
  Empty,
  Input,
  Link,
  Loader,
  Pagination,
  Table,
  Tabs,
} from "@cloudflare/kumo";
import type { BadgeVariant } from "@cloudflare/kumo";
import {
  ArrowLeft,
  ArrowsClockwise,
  Bell,
  BellSlash,
  CaretRight,
  DownloadSimple,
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
  getDomainRank,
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
type FilterName = "all" | "warning" | "healthy";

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
      return true;
    });
    if (activeFilter === "warning") {
      currentGroups.sort((a, b) => {
        const aMin =
          typeof a.minSslDaysLeft === "number" ? a.minSslDaysLeft : 999999;
        const bMin =
          typeof b.minSslDaysLeft === "number" ? b.minSslDaysLeft : 999999;
        if (aMin !== bMin) return aMin - bMin;
        return a.apex.localeCompare(b.apex);
      });
    } else {
      currentGroups.sort((a, b) => {
        if (a.isPinned && !b.isPinned) return -1;
        if (!a.isPinned && b.isPinned) return 1;
        if (a.hasWarning && !b.hasWarning) return -1;
        if (!a.hasWarning && b.hasWarning) return 1;
        return a.apex.localeCompare(b.apex);
      });
    }
    totalCount = currentGroups.length;
    const start = (page - 1) * pageSize;
    pageItems = currentGroups.slice(start, start + pageSize);
  } else {
    const baseList =
      viewMode === "subdomains"
        ? domains.filter(
            (d) =>
              (getApexDomain(d.host) || d.host).toLowerCase() ===
              currentApex.toLowerCase(),
          )
        : [...domains];

    currentDomains = baseList.filter((d) => {
      const hostLower = d.host.toLowerCase();
      if (query && !hostLower.includes(query)) return false;
      if (activeFilter === "warning") {
        return isTargetSSLWarning(d, maxDays);
      }
      if (activeFilter === "healthy") return isTargetHealthy(d, maxDays);
      return true;
    });

    if (activeFilter === "warning") {
      currentDomains.sort((a, b) => {
        const diff = getUrgency(a) - getUrgency(b);
        if (diff !== 0) return diff;
        return a.host.localeCompare(b.host);
      });
    } else if (viewMode === "subdomains") {
      currentDomains.sort((a, b) => {
        const rankDiff = getDomainRank(b) - getDomainRank(a);
        if (rankDiff !== 0) return rankDiff;
        const isARoot = a.host.toLowerCase() === currentApex.toLowerCase() ? 1 : 0;
        const isBRoot = b.host.toLowerCase() === currentApex.toLowerCase() ? 1 : 0;
        if (isBRoot !== isARoot) return isBRoot - isARoot;
        return a.id - b.id;
      });
    } else {
      currentDomains.sort((a, b) => {
        const rankDiff = getDomainRank(b) - getDomainRank(a);
        if (rankDiff !== 0) return rankDiff;
        return a.id - b.id;
      });
    }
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
      listForPage.sort((a, b) => {
        const rankDiff = getDomainRank(b) - getDomainRank(a);
        if (rankDiff !== 0) return rankDiff;
        const isARoot = a.host.toLowerCase() === apex ? 1 : 0;
        const isBRoot = b.host.toLowerCase() === apex ? 1 : 0;
        if (isBRoot !== isARoot) return isBRoot - isARoot;
        return a.id - b.id;
      });
    } else {
      listForPage = [...domains].sort((a, b) => {
        const rankDiff = getDomainRank(b) - getDomainRank(a);
        if (rankDiff !== 0) return rankDiff;
        return a.id - b.id;
      });
    }
    const idx = listForPage.findIndex((d) => d.id === jumpRequest.domainId);
    setPage(
      idx >= 0 ? Math.floor(idx / pageSizeRef.current) + 1 : 1,
    );
    setHighlightId(target.id);
  }, [jumpRequest, domains]);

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

  const changeFilter = (name: FilterName) => {
    if (activeFilter === name && name !== "all") {
      setActiveFilter("all");
      setViewMode("groups");
      setCurrentApex("");
    } else {
      setActiveFilter(name || "all");
      if (name === "warning") {
        setViewMode("all");
        setCurrentApex("");
      } else if (name === "all" && viewMode === "all") {
        setViewMode("groups");
        setCurrentApex("");
      }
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
            onClick={() => changeFilter("all")}
            title="点击筛选：显示全部监控目标"
            className={`flex items-center gap-3 rounded-xl border bg-kumo-base p-4 text-left transition-colors hover:bg-kumo-tint ${
              activeFilter === "all"
                ? "border-kumo-brand ring-1 ring-kumo-brand"
                : "border-kumo-line"
            }`}
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-kumo-info-tint text-kumo-info">
              <Globe size={21} />
            </span>
            <span className="min-w-0">
              <span className="block text-xs text-kumo-subtle">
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
              <span className="block text-xs text-kumo-subtle">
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
              <span className="block text-xs text-kumo-subtle">
                临期预警目标
              </span>
              <span className="mt-0.5 block text-2xl font-semibold tabular-nums text-kumo-warning">
                {warningCount}
              </span>
            </span>
          </button>

          <div
            className="flex items-center gap-3 rounded-xl border border-kumo-line bg-kumo-base p-4 text-left"
            title="已由平台 API 确认自动续期的目标数量"
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-kumo-brand/10 text-kumo-brand">
              <ShieldCheck size={21} />
            </span>
            <span className="min-w-0">
              <span className="block text-xs text-kumo-subtle">
                托管平台自动续期
              </span>
              <span className="mt-0.5 block text-2xl font-semibold tabular-nums text-kumo-brand">
                {autoRenewalCount}
              </span>
            </span>
          </div>

          <button
            type="button"
            onClick={() => onOpenSettings("policy")}
            title="点击打开告警策略设置"
            className="flex items-center gap-3 rounded-xl border border-kumo-line bg-kumo-base p-4 text-left transition-colors hover:bg-kumo-tint"
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-kumo-brand/10 text-kumo-brand">
              <ArrowsClockwise size={21} />
            </span>
            <span className="min-w-0">
              <span className="block text-xs text-kumo-subtle">
                告警阶梯策略
              </span>
              <span className="mt-0.5 block text-sm font-semibold leading-snug text-kumo-strong">
                阶梯:{" "}
                {settings?.alert_thresholds || "30, 15, 10, 7, 5, 3, 1"} 天 (
                {settings?.alert_rule_mode === "daily" ? "每日" : "阶梯"})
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
              className={viewMode === "groups" ? undefined : "min-w-[860px]"}
            >
              <Table.Header>
                <Table.Row>
                  {viewMode === "groups" ? (
                    <>
                      <Table.Head>主域名 (Apex Domain)</Table.Head>
                      <Table.Head>域名注册到期 (RDAP)</Table.Head>
                      <Table.Head>子域名监控概况</Table.Head>
                      <Table.Head>最近巡检时间</Table.Head>
                      <Table.Head className="text-right">操作</Table.Head>
                    </>
                  ) : (
                    <>
                      <Table.Head className="w-[33%]">
                        {viewMode === "subdomains"
                          ? "监控目标 (子域名 / 根域名)"
                          : "监控目标 (Host)"}
                      </Table.Head>
                      <Table.Head className="w-[39%]">SSL 证书有效期</Table.Head>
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
                                <span title={`${sourceLabel}${detail ? ` · ${detail}` : ""}`}>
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
                          <span title={expiryTitle || undefined}>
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
                    const hasSecondaryBadges =
                      (dom.check_ssl !== false && dom.multi_host) ||
                      (dom.check_ssl !== false &&
                        !dom.multi_host &&
                        nodes.length > 1) ||
                      !!dom.cron_spec ||
                      dom.notify_disabled ||
                      dom.sync_pending_delete ||
                      dom.renewal_mode === "auto" ||
                      !!dom.renewal_error;
                    return (
                      <Table.Row key={dom.id} data-domain-id={dom.id}>
                        <Table.Cell>
                          <div className="flex flex-col gap-1.5">
                            <div className="flex flex-nowrap items-center gap-1.5 whitespace-nowrap">
                              <Button
                                variant="ghost"
                                shape="square"
                                size="xs"
                                icon={
                                  <Star
                                    size={14}
                                    weight={dom.is_pinned ? "fill" : "regular"}
                                    className={
                                      dom.is_pinned ? "text-kumo-warning" : ""
                                    }
                                  />
                                }
                                aria-label={
                                  dom.is_pinned ? "取消置顶目标" : "置顶目标"
                                }
                                title={
                                  dom.is_pinned
                                    ? "已置顶（点击取消置顶）"
                                    : "点击置顶此监控目标"
                                }
                                onClick={() => void handleTogglePinDomain(dom)}
                              />
                              <a
                                href={targetUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                title={dom.host}
                                className="min-w-0 max-w-[18rem] truncate font-mono text-base font-medium text-kumo-link hover:underline"
                              >
                                {dom.host}
                              </a>
                              {dom.port && dom.port !== "443" && (
                                <Badge variant="neutral">:{dom.port}</Badge>
                              )}
                              {dom.platform_name && (
                                <span title={`${platformSourceLabel(dom.platform_source)}${dom.platform_detail ? ` · ${dom.platform_detail}` : ""}`}>
                                  <Badge variant={dom.platform_source === "manual" ? "info" : dom.platform_source === "private" ? "warning" : "neutral"}>
                                    {dom.platform_name}
                                  </Badge>
                                </span>
                              )}
                            </div>
                            {hasSecondaryBadges && (
                              <div className="flex flex-wrap items-center gap-1.5">
                                {dom.check_ssl !== false && dom.multi_host && (
                                  <Badge variant="purple">
                                    多主机
                                  </Badge>
                                )}
                                {dom.check_ssl !== false &&
                                  !dom.multi_host &&
                                  nodes.length > 1 && (
                                    <Badge variant="blue">
                                      多节点
                                    </Badge>
                                  )}
                                {dom.cron_spec && (
                                  <Badge variant="purple">
                                    计划: {dom.cron_spec}
                                  </Badge>
                                )}
                                {dom.notify_disabled && (
                                  <Badge
                                    variant="neutral"
                                    icon={<BellSlash size={11} />}
                                  >
                                    免打扰
                                  </Badge>
                                )}
                                {dom.sync_pending_delete && (
                                  <span title="DNS 记录已缺失，等待下次同步确认或宽限期后删除；期间不发通知">
                                    <Badge variant="error">待删除</Badge>
                                  </span>
                                )}
                                {dom.renewal_mode === "auto" && (
                                  <span title={`由 ${dom.renewal_platform || "平台"} 自动续期；仅在续期失败窗口告警`}>
                                    <Badge variant="success">
                                      自动续期 · {dom.renewal_platform || "平台"}
                                    </Badge>
                                  </span>
                                )}
                                {dom.renewal_error && (
                                  <span title={dom.renewal_error}>
                                    <Badge variant="error">续期凭据无权限</Badge>
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        </Table.Cell>
                        <Table.Cell>
                          <div className="flex flex-col gap-1.5">
                            <div className="flex flex-nowrap items-center gap-2 whitespace-nowrap">
                              <span title={sslErrorTip}>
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
