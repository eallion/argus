export interface ChainCert {
  subject?: string;
  issuer?: string;
  fingerprint?: string;
  not_before?: string;
  not_after?: string;
  is_ca?: boolean;
}

export interface SSLCertInfo {
  fingerprint?: string;
  serial_number?: string;
  subject?: string;
  issuer?: string;
  not_before?: string | null;
  not_after?: string | null;
  dns_names?: string[];
  chain?: ChainCert[];
  tls_version?: string;
  cipher_suite?: string;
  alpn?: string;
  ocsp_status?: string;
  revoked?: boolean;
  caa?: string[];
  hsts?: string;
}

export interface SSLDetailNode {
  type?: string;
  node?: string;
  alias?: string;
  days_left?: number;
  expires_at?: string | null;
  issuer?: string;
  fingerprint?: string;
  cert_info?: SSLCertInfo | null;
  status?: string;
  error?: string;
}

export interface Domain {
  id: number;
  host: string;
  port: string;
  check_ssl: boolean;
  check_domain: boolean;
  multi_host: boolean;
  hosts_list: string;
  ssl_details: string;
  ssl_cert_fingerprint: string;
  ssl_cert_info: string;
  ssl_cert_changed?: boolean;
  ssl_cert_changed_at?: string | null;
  ssl_prev_fingerprint?: string;
  ssl_prev_issuer?: string;
  ssl_prev_serial?: string;
  ssl_days_left: number;
  ssl_expires_at: string | null;
  ssl_issuer: string;
  ssl_status: string;
  ssl_error: string;
  domain_days_left: number;
  domain_expires_at: string | null;
  domain_status: string;
  domain_error: string;
  last_alert_ssl_tier: number;
  last_alert_domain_tier: number;
  last_alert_ssl_at: string | null;
  last_alert_domain_at: string | null;
  last_checked_at: string | null;
  is_pinned: boolean;
  notify_disabled: boolean;
  cron_spec: string;
  source?: string;
  sync_config_id?: number;
  sync_pending_delete?: boolean;
  sync_missing_since?: string | null;
  sync_missing_count?: number;
  renewal_platform?: string;
  renewal_mode?: string;
  renewal_source?: string;
  renewal_manual?: boolean;
  renewal_failure_alert_days?: number;
  renewal_detected_at?: string | null;
  renewal_meta?: string;
  renewal_error?: string;
  platform_name?: string;
  platform_source?: string;
  platform_detail?: string;
  platform_manual?: boolean;
  platform_detected_at?: string | null;
  ns_provider?: string;
  ns_detail?: string;
  ns_detected_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AuthStatus {
  has_admin: boolean;
  is_authenticated: boolean;
  username: string;
  totp_enabled: boolean;
  has_passkeys?: boolean;
  turnstile_enabled: boolean;
  turnstile_site_key: string;
  turnstile_passed: boolean;
  icp: string;
  mps: string;
  default_theme?: string;
}

export interface Settings {
  version?: string;
  interval: string;
  threshold_days: number;
  alert_thresholds: string;
  alert_rule_mode: string;
  timeout: string;
  notification_mode?: string;
  notification_batch_time?: string;
  notification_batch_interval?: string;
  timezone?: string;
  timezone_offset?: string;
  pending_aggregated?: number;
  shoutrrr_urls: string[];
  apprise_available?: boolean;
  apprise_enabled: boolean;
  apprise_api_url: string;
  apprise_urls: string[];
  turnstile_enabled: boolean;
  turnstile_site_key: string;
  turnstile_secret_key?: string;
  icp?: string;
  mps?: string;
  default_theme?: string;
  panel_url?: string;
  history_retention_days?: number;
  notification_retention_days?: number;
  auto_multi_ip?: boolean;
  ssl_http_probe?: boolean;
  maintenance_start?: string;
  maintenance_end?: string;
  api_token?: string;
}

export interface NotificationItem {
  id: number;
  title: string;
  content: string;
  level: string;
  target_host?: string;
  target?: string;
  type?: string;
  is_read: boolean;
  created_at: string;
}

export interface PasskeyRecord {
  id: number;
  user_id?: number;
  name: string;
  credential_id?: string;
  created_at: string;
}

export interface DNSProviderMeta {
  type: string;
  name: string;
  description?: string;
  auth_fields: string[];
  key_label?: string;
  secret_label?: string;
  zone_label?: string;
  doc_url?: string;
  required_permissions?: string;
}

export interface SavedDNSProvider {
  id: number;
  name: string;
  provider_type: string;
  auth_key_mask: string;
  has_secret: boolean;
  extra?: string;
  created_at: string;
  updated_at: string;
}

export interface DNSSyncConfig {
  id: number;
  provider_id: number;
  provider_type?: string;
  provider_name?: string;
  domain: string;
  zone_id: string;
  blacklist: string[];
  auto_sync: boolean;
  check_domain: boolean;
  default_port: string;
  is_disabled: boolean;
  cron_spec: string;
  last_sync_at: string | null;
  last_sync_status: string;
  created_at: string;
  updated_at: string;
}

export interface HistoryItem {
  id: number;
  domain_id: number;
  ssl_status: string;
  ssl_days_left: number;
  domain_status: string;
  domain_days_left: number;
  latency_ms?: number;
  created_at: string;
}

export interface FetchRecordsResponse {
  total_records: number;
  allowed_count: number;
  blocked_count: number;
  deleted_count?: number;
  allowed_domains: string[];
  blocked_domains: string[];
  deleted_domains?: string[];
}

export interface ParseFileResponse {
  format: string;
  domain_count: number;
  filtered_records: number;
  domains: string[];
  message?: string;
}

export interface BatchImportResponse {
  total?: number;
  added?: number;
  skipped?: number;
  message?: string;
}

export interface HostNodeForm {
  type: string;
  value: string;
  alias: string;
}
