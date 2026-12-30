import { useCallback, useEffect, useRef, useState } from "react";
import { Button, Loader } from "@cloudflare/kumo";
import { GithubLogo } from "@phosphor-icons/react";
import {
  authApi,
  dnsApi,
  domainsApi,
  notificationsApi,
  settingsApi,
} from "./api";
import type {
  AuthStatus,
  DNSProviderMeta,
  DNSSyncConfig,
  Domain,
  PasskeyRecord,
  SavedDNSProvider,
  Settings,
} from "./types";
import { AuthScreen } from "./components/AuthScreen";
import { Dashboard } from "./components/Dashboard";
import { DomainModal } from "./components/DomainModal";
import { ImportModal, type ImportTab } from "./components/ImportModal";
import { SettingsModal, type SettingsTab } from "./components/SettingsModal";
import { CertDialog, type CertDialogTarget } from "./components/CertDialog";
import { NotificationCenter } from "./components/NotificationCenter";
import { DNSProviderModal, DomainApiModal } from "./components/DnsModals";
import {
  ConfirmModal,
  InputPromptModal,
  PasswordModal,
  TotpSetupModal,
  type ConfirmOptions,
} from "./components/Modals";
import { toast } from "./toast";
import {
  applyThemeMode,
  getStoredTheme,
  hasStoredTheme,
  storeTheme,
  themeLabel,
  type ThemeMode,
} from "./theme";

export default function App() {
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [turnstilePassed, setTurnstilePassed] = useState(false);
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => getStoredTheme());

  const [domains, setDomains] = useState<Domain[]>([]);
  const [domainsLoading, setDomainsLoading] = useState(false);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [passkeys, setPasskeys] = useState<PasskeyRecord[]>([]);
  const [dnsMeta, setDnsMeta] = useState<DNSProviderMeta[]>([]);
  const [savedProviders, setSavedProviders] = useState<SavedDNSProvider[]>([]);
  const [syncConfigs, setSyncConfigs] = useState<DNSSyncConfig[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [pendingAggregated, setPendingAggregated] = useState(0);
  const [notificationRefreshSignal, setNotificationRefreshSignal] = useState(0);

  // Modals
  const [domainModalOpen, setDomainModalOpen] = useState(false);
  const [editingDomain, setEditingDomain] = useState<Domain | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [importTab, setImportTab] = useState<ImportTab>("dns");
  const [importReturnTo, setImportReturnTo] = useState<"settings" | "domain" | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("general");
  const [certTarget, setCertTarget] = useState<CertDialogTarget | null>(null);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [jumpRequest, setJumpRequest] = useState<{
    domainId: number;
    nonce: number;
  } | null>(null);
  const [passwordOpen, setPasswordOpen] = useState(false);
  const [totpOpen, setTotpOpen] = useState(false);
  const [providerModal, setProviderModal] = useState<{
    open: boolean;
    provider: SavedDNSProvider | null;
  }>({ open: false, provider: null });
  const [domainApiModal, setDomainApiModal] = useState<{
    open: boolean;
    apex: string;
  }>({ open: false, apex: "" });
  const [returnToSettings, setReturnToSettings] = useState(false);
  const [providerReturn, setProviderReturn] = useState<
    { type: "settings" } | { type: "domainApi"; apex: string } | null
  >(null);

  const [confirmState, setConfirmState] = useState<ConfirmOptions | null>(null);
  const confirmResolver = useRef<((ok: boolean) => void) | null>(null);
  const [promptOpen, setPromptOpen] = useState(false);

  const requestConfirm = useCallback((options: ConfirmOptions) => {
    return new Promise<boolean>((resolve) => {
      confirmResolver.current = resolve;
      setConfirmState(options);
    });
  }, []);

  const resolveConfirm = (ok: boolean) => {
    setConfirmState(null);
    const resolver = confirmResolver.current;
    confirmResolver.current = null;
    if (resolver) resolver(ok);
  };

  // Theme application and system preference listener
  useEffect(() => {
    applyThemeMode(themeMode);
    if (themeMode !== "auto") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const handler = () => applyThemeMode("auto");
    mq.addEventListener("change", handler);
    return () => mq.removeEventListener("change", handler);
  }, [themeMode]);

  const handleThemeChange = (mode: ThemeMode) => {
    setThemeMode(mode);
    storeTheme(mode);
    applyThemeMode(mode);
    toast(`外观已切换为: ${themeLabel(mode)}`, "info");
  };

  const handleCycleTheme = () => {
    const next: ThemeMode =
      themeMode === "auto"
        ? "light"
        : themeMode === "light"
          ? "dark"
          : "auto";
    handleThemeChange(next);
  };

  const refreshAuth = useCallback(async () => {
    try {
      const res = await authApi.status();
      setAuth(res);
      setTurnstilePassed(!!res.turnstile_passed);
      if (
        !hasStoredTheme() &&
        res.default_theme &&
        res.default_theme !== "auto"
      ) {
        setThemeMode(res.default_theme === "dark" ? "dark" : "light");
      }
    } catch {
      // ignore initial/status failures
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    setAuthLoading(true);
    refreshAuth().finally(() => {
      if (!cancelled) setAuthLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, [refreshAuth]);

  const refreshDomains = useCallback(async (showLoading = false) => {
    if (showLoading) setDomainsLoading(true);
    try {
      const list = await domainsApi.list();
      setDomains(list || []);
    } catch {
      // handled centrally
    } finally {
      if (showLoading) setDomainsLoading(false);
    }
  }, []);

  const refreshSettings = useCallback(async () => {
    try {
      const res = await settingsApi.get();
      setSettings(res);
    } catch {
      // handled centrally
    }
  }, []);

  const refreshPasskeys = useCallback(async () => {
    try {
      const list = await authApi.passkeyList();
      setPasskeys(list || []);
    } catch {
      // handled centrally
    }
  }, []);

  const refreshDNS = useCallback(async () => {
    const [meta, providers, configs] = await Promise.all([
      dnsApi.meta(),
      dnsApi.providers(),
      dnsApi.syncConfigs(),
    ]);
    setDnsMeta(meta || []);
    setSavedProviders(providers || []);
    setSyncConfigs(configs || []);
  }, []);

  const fetchUnreadCount = useCallback(async () => {
    try {
      const data = await notificationsApi.unreadCount();
      setUnreadCount(data.unread_count || 0);
      setPendingAggregated(data.pending_aggregated || 0);
    } catch {
      // silent
    }
  }, []);

  // Listen for 401 unauthorized events
  useEffect(() => {
    const handler = () => {
      setSettingsOpen(false);
      setImportOpen(false);
      setDomainModalOpen(false);
      setCertTarget(null);
      setNotificationsOpen(false);
      void refreshAuth();
    };
    window.addEventListener("argus:unauthorized", handler);
    return () => window.removeEventListener("argus:unauthorized", handler);
  }, [refreshAuth]);

  // Load data and connect SSE + polling fallback when authenticated
  useEffect(() => {
    if (!auth?.is_authenticated) return;
    void refreshDomains(true);
    void refreshSettings();
    void refreshPasskeys();
    void refreshDNS();
    void fetchUnreadCount();

    let es: EventSource | null = null;
    let domainTimer: number | undefined;
    let notifTimer: number | undefined;
    let settingsTimer: number | undefined;

    const scheduleDomains = () => {
      window.clearTimeout(domainTimer);
      domainTimer = window.setTimeout(() => {
        void refreshDomains(false);
      }, 350);
    };
    const scheduleNotifications = () => {
      window.clearTimeout(notifTimer);
      notifTimer = window.setTimeout(() => {
        void fetchUnreadCount();
        setNotificationRefreshSignal((n) => n + 1);
      }, 300);
    };
    const scheduleSettings = () => {
      window.clearTimeout(settingsTimer);
      settingsTimer = window.setTimeout(() => {
        void refreshSettings();
        void refreshAuth();
      }, 300);
    };

    try {
      es = new EventSource("/api/events");
      es.addEventListener("domain_updated", scheduleDomains);
      es.addEventListener("notification_updated", scheduleNotifications);
      es.addEventListener("settings_updated", scheduleSettings);
    } catch {
      es = null;
    }

    const pollTimer = window.setInterval(() => {
      void refreshDomains(false);
      void fetchUnreadCount();
    }, 60000);

    return () => {
      es?.close();
      window.clearInterval(pollTimer);
      window.clearTimeout(domainTimer);
      window.clearTimeout(notifTimer);
      window.clearTimeout(settingsTimer);
    };
  }, [
    auth?.is_authenticated,
    refreshDomains,
    refreshSettings,
    refreshPasskeys,
    refreshDNS,
    fetchUnreadCount,
    refreshAuth,
  ]);

  const handleLogout = async () => {
    try {
      await authApi.logout();
      toast("已安全退出", "info");
    } catch {
      // handled centrally
    } finally {
      setDomains([]);
      setSettings(null);
      setPasskeys([]);
      setDnsMeta([]);
      setSavedProviders([]);
      setSyncConfigs([]);
      setUnreadCount(0);
      setPendingAggregated(0);
      setSettingsOpen(false);
      setImportOpen(false);
      setDomainModalOpen(false);
      setCertTarget(null);
      setNotificationsOpen(false);
      await refreshAuth();
    }
  };

  const handleDeleteDomain = async (dom: Domain): Promise<boolean> => {
    const ok = await requestConfirm({
      message: `确定要移除监控目标 ${dom.host} 吗？移除后将停止该目标的证书与状态巡检。`,
      okText: "删除",
      cancelText: "取消",
      danger: true,
      title: "删除监控目标",
    });
    if (!ok) return false;
    try {
      await domainsApi.remove(dom.id);
      toast(`已成功移除 ${dom.host}`, "info");
      await refreshDomains(false);
      return true;
    } catch {
      // handled centrally
      return false;
    }
  };

  const handleFlushBatch = async () => {
    try {
      const res = await notificationsApi.flushBatch();
      toast(res.message || "已成功合并推送通知", "success");
      await fetchUnreadCount();
      setNotificationRefreshSignal((n) => n + 1);
    } catch {
      // handled centrally
    }
  };

  const handleJumpToDomain = (domainId: number) => {
    setJumpRequest((prev) => ({
      domainId,
      nonce: (prev?.nonce || 0) + 1,
    }));
  };

  // Modal open helpers with return-to-settings support
  const openSettings = (tab: SettingsTab) => {
    setSettingsTab(tab);
    setSettingsOpen(true);
  };

  const openPasswordFromSettings = () => {
    setReturnToSettings(true);
    setSettingsOpen(false);
    setPasswordOpen(true);
  };

  const closePasswordModal = () => {
    setPasswordOpen(false);
    if (returnToSettings) {
      setReturnToSettings(false);
      setSettingsOpen(true);
    }
  };

  const openTotpFromSettings = () => {
    setReturnToSettings(true);
    setSettingsOpen(false);
    setTotpOpen(true);
  };

  const closeTotpModal = () => {
    setTotpOpen(false);
    if (returnToSettings) {
      setReturnToSettings(false);
      setSettingsOpen(true);
    }
  };

  const openProviderFromSettings = (provider: SavedDNSProvider | null) => {
    setProviderReturn({ type: "settings" });
    setSettingsOpen(false);
    setProviderModal({ open: true, provider });
  };

  const openProviderFromDomainApi = (provider: SavedDNSProvider | null) => {
    const apex = domainApiModal.apex;
    setProviderReturn({ type: "domainApi", apex });
    setDomainApiModal({ open: false, apex: "" });
    setProviderModal({ open: true, provider });
  };

  const closeProviderModal = () => {
    setProviderModal({ open: false, provider: null });
    const ret = providerReturn;
    setProviderReturn(null);
    if (ret?.type === "settings") {
      setSettingsOpen(true);
    } else if (ret?.type === "domainApi") {
      setDomainApiModal({ open: true, apex: ret.apex });
    }
  };

  const openDomainApiFromSettings = (apex: string) => {
    setReturnToSettings(true);
    setSettingsOpen(false);
    setDomainApiModal({ open: true, apex });
  };

  const closeDomainApiModal = () => {
    setDomainApiModal({ open: false, apex: "" });
    if (returnToSettings) {
      setReturnToSettings(false);
      setSettingsOpen(true);
    }
  };

  const openImportFromSettings = () => {
    setSettingsOpen(false);
    setImportReturnTo("settings");
    setImportTab("dns");
    setImportOpen(true);
  };

  const closeImportModal = () => {
    setImportOpen(false);
    if (importReturnTo === "settings") {
      setImportReturnTo(null);
      setSettingsOpen(true);
    } else if (importReturnTo === "domain") {
      setImportReturnTo(null);
      setEditingDomain(null);
      setDomainModalOpen(true);
    }
  };

  const openPasswordPromptForTotpDisable = () => {
    setReturnToSettings(true);
    setSettingsOpen(false);
    setPromptOpen(true);
  };

  const closePromptModal = () => {
    setPromptOpen(false);
    if (returnToSettings) {
      setReturnToSettings(false);
      setSettingsOpen(true);
    }
  };

  if (authLoading) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-kumo-canvas text-kumo-subtle">
        <Loader size="lg" />
        <span className="text-sm">正在加载 Argus 控制台...</span>
      </div>
    );
  }

  if (!auth) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-4 bg-kumo-canvas">
        <div className="flex size-12 items-center justify-center rounded-xl bg-kumo-brand text-white">
          <GithubLogo size={24} />
        </div>
        <p className="text-sm text-kumo-subtle">无法连接至 Argus 服务</p>
        <Button
          variant="secondary"
          onClick={() => {
            setAuthLoading(true);
            void refreshAuth().finally(() => setAuthLoading(false));
          }}
        >
          重新加载
        </Button>
      </div>
    );
  }

  if (!auth.is_authenticated) {
    return (
      <AuthScreen
        status={auth}
        onRefresh={refreshAuth}
        turnstilePassed={turnstilePassed}
        onTurnstilePassed={() => setTurnstilePassed(true)}
      />
    );
  }

  return (
    <>
      <Dashboard
        domains={domains}
        loading={domainsLoading && domains.length === 0}
        settings={settings}
        dnsSyncConfigs={syncConfigs}
        themeMode={themeMode}
        unreadCount={unreadCount}
        jumpRequest={jumpRequest}
        onCycleTheme={handleCycleTheme}
        onRefreshDomains={() => refreshDomains(false)}
        onReloadDNS={refreshDNS}
        onOpenAdd={() => {
          setEditingDomain(null);
          setDomainModalOpen(true);
        }}
        onOpenImport={(tab) => {
          setImportReturnTo(null);
          setImportTab(tab);
          setImportOpen(true);
        }}
        onOpenSettings={(tab) => openSettings(tab as SettingsTab)}
        onOpenNotifications={() => setNotificationsOpen(true)}
        onLogout={() => void handleLogout()}
        onOpenCert={(target) => setCertTarget(target)}
        onEditDomain={(dom) => {
          setEditingDomain(dom);
          setDomainModalOpen(true);
        }}
      />

      <DomainModal
        open={domainModalOpen}
        domain={editingDomain}
        onClose={() => {
          setDomainModalOpen(false);
          setEditingDomain(null);
        }}
        onSaved={() => refreshDomains(false)}
        onReloadDNS={refreshDNS}
        onDelete={
          editingDomain
            ? async () => {
                const ok = await handleDeleteDomain(editingDomain);
                if (ok) {
                  setDomainModalOpen(false);
                  setEditingDomain(null);
                }
              }
            : undefined
        }
        onSwitchBatch={() => {
          setDomainModalOpen(false);
          setEditingDomain(null);
          setImportReturnTo("domain");
          setImportTab("file");
          setImportOpen(true);
        }}
        onSwitchApi={() => {
          setDomainModalOpen(false);
          setEditingDomain(null);
          setImportReturnTo("domain");
          setImportTab("dns");
          setImportOpen(true);
        }}
      />

      <ImportModal
        open={importOpen}
        initialTab={importTab}
        onClose={closeImportModal}
        onBack={importReturnTo ? closeImportModal : undefined}
        backLabel={importReturnTo === "settings" ? "返回设置" : "返回添加目标"}
        dnsMeta={dnsMeta}
        savedProviders={savedProviders}
        syncConfigs={syncConfigs}
        onReloadDomains={() => refreshDomains(false)}
        onReloadDNS={refreshDNS}
        onReloadSettings={refreshSettings}
        requestConfirm={requestConfirm}
      />

      {settings && (
        <SettingsModal
          open={settingsOpen}
          initialTab={settingsTab}
          onClose={() => setSettingsOpen(false)}
          onTabChange={setSettingsTab}
          settings={settings}
          authStatus={auth}
          themeMode={themeMode}
          onThemeChange={handleThemeChange}
          passkeys={passkeys}
          savedProviders={savedProviders}
          syncConfigs={syncConfigs}
          dnsMeta={dnsMeta}
          pendingAggregated={pendingAggregated}
          onReloadSettings={refreshSettings}
          onReloadAuth={refreshAuth}
          onReloadPasskeys={refreshPasskeys}
          onReloadDomains={() => refreshDomains(false)}
          onReloadDNS={refreshDNS}
          onFlushBatch={handleFlushBatch}
          onOpenPasswordModal={openPasswordFromSettings}
          onOpenTotpSetup={openTotpFromSettings}
          onDisableTotp={openPasswordPromptForTotpDisable}
          onAddProvider={() => openProviderFromSettings(null)}
          onEditProvider={(provider) => openProviderFromSettings(provider)}
          onEditDomainApi={openDomainApiFromSettings}
          onSwitchToImportDns={openImportFromSettings}
          requestConfirm={requestConfirm}
        />
      )}

      <CertDialog
        target={certTarget}
        domains={domains}
        onClose={() => setCertTarget(null)}
        onJumpToDomain={handleJumpToDomain}
        onRenewalChange={() => void refreshDomains(false)}
      />

      <NotificationCenter
        open={notificationsOpen}
        onClose={() => setNotificationsOpen(false)}
        unreadCount={unreadCount}
        refreshSignal={notificationRefreshSignal}
        onSetUnreadCount={setUnreadCount}
        onRefreshUnreadCount={fetchUnreadCount}
        requestConfirm={requestConfirm}
      />

      <PasswordModal open={passwordOpen} onClose={closePasswordModal} />

      <TotpSetupModal
        open={totpOpen}
        onClose={closeTotpModal}
        onEnabled={refreshAuth}
      />

      <DNSProviderModal
        open={providerModal.open}
        provider={providerModal.provider}
        dnsMeta={dnsMeta}
        onClose={closeProviderModal}
        onSaved={refreshDNS}
      />

      <DomainApiModal
        open={domainApiModal.open}
        apex={domainApiModal.apex}
        savedProviders={savedProviders}
        syncConfigs={syncConfigs}
        onClose={closeDomainApiModal}
        onSavedDomains={() => refreshDomains(false)}
        onReloadDNS={refreshDNS}
        onEditProvider={(provider) => openProviderFromDomainApi(provider)}
        onAddProvider={() => openProviderFromDomainApi(null)}
        requestConfirm={requestConfirm}
      />

      <InputPromptModal
        open={promptOpen}
        title="停用两步验证 (2FA)"
        message="为了系统安全，请输入当前管理员密码以确认停用 2FA："
        placeholder="请输入当前管理员密码"
        inputType="password"
        onClose={closePromptModal}
        onSubmit={async (value) => {
          if (!value) {
            toast("密码不能为空", "warning");
            return false;
          }
          try {
            await authApi.disable2FA(value);
            toast("2FA 两步验证已成功停用", "info");
            await refreshAuth();
            return true;
          } catch {
            return false;
          }
        }}
      />

      <ConfirmModal options={confirmState} onResolve={resolveConfirm} />
    </>
  );
}
