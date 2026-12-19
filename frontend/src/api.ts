import { toast } from "./toast";

export class ApiError extends Error {
  status: number;
  data: any;

  constructor(message: string, status: number, data: any) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}

export interface ApiOptions extends RequestInit {
  silent?: boolean;
  skipAuthRedirect?: boolean;
}

export async function api<T = any>(
  path: string,
  options: ApiOptions = {},
): Promise<T> {
  const { silent = false, skipAuthRedirect = false, ...fetchOptions } = options;
  const isFormData = fetchOptions.body instanceof FormData;
  const headers = new Headers(fetchOptions.headers || {});
  if (!isFormData && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  try {
    const res = await fetch(path, {
      credentials: "same-origin",
      ...fetchOptions,
      headers,
    });

    if (
      res.status === 401 &&
      !skipAuthRedirect &&
      !path.startsWith("/api/auth/status") &&
      !path.startsWith("/api/auth/login")
    ) {
      if (!silent) toast("登录已过期，请重新登录", "error");
      window.dispatchEvent(new CustomEvent("argus:unauthorized"));
      throw new ApiError("登录已过期，请重新登录", 401, null);
    }

    const contentType = (res.headers.get("content-type") || "").toLowerCase();
    let data: any = null;
    let rawText = "";

    if (contentType.includes("application/json")) {
      try {
        data = await res.json();
      } catch {
        rawText = await res.text().catch(() => "");
      }
    } else {
      rawText = await res.text().catch(() => "");
    }

    if (!res.ok) {
      let errMsg = `请求失败 (HTTP ${res.status})`;
      if (data && data.error) {
        errMsg = data.error;
      } else if (rawText) {
        const titleMatch = rawText.match(/<title[^>]*>([^<]+)<\/title>/i);
        if (titleMatch && titleMatch[1]) {
          errMsg = `服务器响应异常 (HTTP ${res.status}): ${titleMatch[1].trim()}`;
        } else {
          const stripped = rawText
            .replace(/<[^>]+>/g, " ")
            .replace(/\s+/g, " ")
            .trim();
          if (stripped.length > 0 && stripped.length < 150) {
            errMsg = `服务异常 (HTTP ${res.status}): ${stripped}`;
          } else {
            errMsg = `服务网关响应异常 (HTTP ${res.status})`;
          }
        }
      }
      const err = new ApiError(errMsg, res.status, data);
      if (!silent) toast(errMsg, "error");
      throw err;
    }

    return (data !== null ? data : {}) as T;
  } catch (err: any) {
    if (err instanceof ApiError) throw err;
    const message = err?.message || "网络请求失败";
    if (!silent) toast(message, "error");
    throw err;
  }
}

export function downloadBackup(
  format: "json" | "txt",
  fallbackName: string,
): Promise<void> {
  return fetch(`/api/backup/export?format=${format}`, {
    credentials: "same-origin",
  })
    .then(async (res) => {
      if (!res.ok) {
        throw new Error(
          format === "json" ? "导出备份失败" : "导出纯文本列表失败",
        );
      }
      const blob = await res.blob();
      const disposition = res.headers.get("Content-Disposition") || "";
      let filename = fallbackName;
      const match = disposition.match(/filename="?([^";]+)"?/);
      if (match && match[1]) filename = match[1];
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    })
    .catch((err) => {
      toast(err?.message || "导出失败", "error");
      throw err;
    });
}

export const authApi = {
  status: () =>
    api<import("./types").AuthStatus>("/api/auth/status", {
      silent: true,
      skipAuthRedirect: true,
    }),
  setup: (username: string, password: string) =>
    api("/api/auth/setup", {
      method: "POST",
      body: JSON.stringify({ username, password }),
      skipAuthRedirect: true,
    }),
  login: (username: string, password: string, turnstile_token: string) =>
    api<{ need_2fa?: boolean; temp_token?: string; turnstile_passed?: boolean }>(
      "/api/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ username, password, turnstile_token }),
        skipAuthRedirect: true,
      },
    ),
  verify2FA: (temp_token: string, code: string) =>
    api("/api/auth/2fa/verify", {
      method: "POST",
      body: JSON.stringify({ temp_token, code }),
      skipAuthRedirect: true,
    }),
  logout: () => api("/api/auth/logout", { method: "POST" }),
  updatePassword: (old_password: string, new_password: string) =>
    api("/api/auth/password", {
      method: "PUT",
      body: JSON.stringify({ old_password, new_password }),
    }),
  setup2FA: () =>
    api<{ secret: string; otpauth_uri?: string }>("/api/auth/2fa/setup", {
      method: "POST",
    }),
  enable2FA: (secret: string, code: string) =>
    api("/api/auth/2fa/enable", {
      method: "POST",
      body: JSON.stringify({ secret, code }),
    }),
  disable2FA: (password: string) =>
    api("/api/auth/2fa/disable", {
      method: "POST",
      body: JSON.stringify({ password }),
    }),
  passkeyLoginStart: () =>
    api<any>("/api/auth/passkey/login/start", {
      method: "POST",
      skipAuthRedirect: true,
    }),
  passkeyLoginFinish: (payload: any) =>
    api("/api/auth/passkey/login/finish", {
      method: "POST",
      body: JSON.stringify(payload),
      skipAuthRedirect: true,
    }),
  passkeyRegisterStart: () =>
    api<any>("/api/auth/passkey/register/start", { method: "POST" }),
  passkeyRegisterFinish: (payload: any) =>
    api("/api/auth/passkey/register/finish", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  passkeyList: () =>
    api<import("./types").PasskeyRecord[]>("/api/auth/passkey/list"),
  passkeyDelete: (id: number) =>
    api(`/api/auth/passkey/${id}`, { method: "DELETE" }),
};

export const domainsApi = {
  list: () => api<import("./types").Domain[]>("/api/domains"),
  add: (payload: any) =>
    api("/api/domains", { method: "POST", body: JSON.stringify(payload) }),
  update: (id: number, payload: any) =>
    api(`/api/domains/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  remove: (id: number) => api(`/api/domains/${id}`, { method: "DELETE" }),
  pin: (id: number, is_pinned?: boolean) =>
    api<{ is_pinned: boolean }>(`/api/domains/${id}/pin`, {
      method: "POST",
      body: is_pinned === undefined ? undefined : JSON.stringify({ is_pinned }),
    }),
  check: (id: number) =>
    api<import("./types").Domain>(`/api/domains/${id}/check`, {
      method: "POST",
    }),
  checkAll: () => api("/api/check-all", { method: "POST" }),
  parseFile: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return api<import("./types").ParseFileResponse>(
      "/api/domains/parse-file",
      { method: "POST", body: form },
    );
  },
  batchImport: (content: string, mode: string, default_port: string) =>
    api<import("./types").BatchImportResponse>("/api/domains/batch-import", {
      method: "POST",
      body: JSON.stringify({ content, mode, default_port }),
    }),
  checkApex: (apex: string) =>
    api<{ message?: string; total_target?: number }>(
      `/api/apex/${encodeURIComponent(apex)}/check`,
      { method: "POST" },
    ),
  setApexSchedule: (domain: string, cron_spec: string) =>
    api("/api/apex/schedule", {
      method: "POST",
      body: JSON.stringify({ domain, cron_spec }),
    }),
};

export const settingsApi = {
  get: () => api<import("./types").Settings>("/api/settings"),
  update: (payload: any) =>
    api("/api/settings", { method: "PUT", body: JSON.stringify(payload) }),
  testNotification: (url?: string) =>
    api<{ message?: string }>("/api/test-notification", {
      method: "POST",
      body: JSON.stringify(url ? { url } : {}),
    }),
  testNotificationSilent: (url?: string) =>
    api<{ message?: string }>("/api/test-notification", {
      method: "POST",
      body: JSON.stringify(url ? { url } : {}),
      silent: true,
    }),
  importBackup: (
    restore_domains: boolean,
    restore_settings: boolean,
    data: any,
  ) =>
    api<{ message?: string }>("/api/backup/import", {
      method: "POST",
      body: JSON.stringify({ restore_domains, restore_settings, data }),
    }),
};

export const notificationsApi = {
  list: (limit = 100, offset = 0, unreadOnly = false) =>
    api<{
      list: import("./types").NotificationItem[];
      total: number;
      unread_count: number;
    }>(
      `/api/notifications?limit=${limit}&offset=${offset}&unread_only=${
        unreadOnly ? "true" : "false"
      }`,
    ),
  unreadCount: () =>
    api<{ unread_count: number; pending_aggregated: number }>(
      "/api/notifications/unread-count",
      { silent: true },
    ),
  markRead: (id: number, all = false) =>
    api<{ success: boolean; unread_count: number }>("/api/notifications/read", {
      method: "POST",
      body: JSON.stringify(all ? { all: true } : { id }),
    }),
  remove: (id: number) =>
    api<{ unread_count?: number }>(`/api/notifications/${id}`, {
      method: "DELETE",
    }),
  clear: () => api("/api/notifications", { method: "DELETE" }),
  flushBatch: () =>
    api<{ message?: string }>("/api/notifications/flush-batch", {
      method: "POST",
    }),
};

export const dnsApi = {
  meta: () =>
    api<import("./types").DNSProviderMeta[]>("/api/dns/providers/meta", {
      silent: true,
    }).catch(() => []),
  providers: () =>
    api<import("./types").SavedDNSProvider[]>("/api/dns/providers", {
      silent: true,
    }).catch(() => []),
  saveProvider: (payload: any) =>
    api<{ id?: number }>("/api/dns/providers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteProvider: (id: number) =>
    api(`/api/dns/providers/${id}`, { method: "DELETE" }),
  syncConfigs: () =>
    api<import("./types").DNSSyncConfig[]>("/api/dns/sync-configs", {
      silent: true,
    }).catch(() => []),
  saveSyncConfig: (payload: any, silent = false) =>
    api<{ id?: number }>("/api/dns/sync-configs", {
      method: "POST",
      body: JSON.stringify(payload),
      silent,
    }),
  deleteSyncConfig: (id: number) =>
    api(`/api/dns/sync-configs/${id}`, { method: "DELETE" }),
  fetchRecords: (payload: any) =>
    api<import("./types").FetchRecordsResponse>("/api/dns/fetch-records", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  syncNow: (payload: any, silent = false) =>
    api<{ message?: string; added?: number }>("/api/dns/sync-now", {
      method: "POST",
      body: JSON.stringify(payload),
      silent,
    }),
};

export const historyApi = {
  get: (domainId: number, limit = 20) =>
    api<{ list: import("./types").HistoryItem[] }>(
      `/api/history?domain_id=${domainId}&limit=${limit}`,
      { silent: true },
    ).catch(() => ({ list: [] as import("./types").HistoryItem[] })),
};

export const renewalApi = {
  policies: () => api<{ policies: Array<{ platform: string; name: string; renew_before_days: number; failure_alert_days: number }> }>("/api/renewal/policies"),
  setDomain: (id: number, body: { platform?: string; mode: "auto" | "manual"; failure_alert_days?: number; reset?: boolean }) =>
    api<import("./types").Domain>(`/api/domains/${id}/renewal`, { method: "POST", body: JSON.stringify(body) }),
  syncRuns: (configId?: number, limit = 50) =>
    api<{ runs: Array<Record<string, unknown>> }>(`/api/dns/sync-runs?limit=${limit}${configId ? `&config_id=${configId}` : ""}`),
  syncRunChanges: (runId: number) => api<{ changes: Array<Record<string, unknown>> }>(`/api/dns/sync-runs/${runId}/changes`),
  platformCredentials: () => api<Array<{ id: number; name: string; platform: string; auth_key_mask: string; has_secret: boolean; created_at: string; updated_at: string }>>("/api/platform-credentials"),
  savePlatformCredential: (body: Record<string, unknown>) => api<{ success: boolean; id: number }>("/api/platform-credentials", { method: "POST", body: JSON.stringify(body) }),
  deletePlatformCredential: (id: number) => api<{ success: boolean }>(`/api/platform-credentials/${id}`, { method: "DELETE" }),
};
