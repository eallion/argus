package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"argus/checker"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

type User struct {
	ID          int64     `json:"id"`
	Username    string    `json:"username"`
	TOTPEnabled bool      `json:"totp_enabled"`
	TOTPSecret  string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
}

type PasskeyRecord struct {
	ID             int64     `json:"id"`
	UserID         int64     `json:"user_id"`
	Name           string    `json:"name"`
	CredentialID   string    `json:"credential_id"`
	CredentialData string    `json:"credential_data"`
	CreatedAt      time.Time `json:"created_at"`
}

type Domain struct {
	ID                      int64      `json:"id"`
	Host                    string     `json:"host"`
	Port                    string     `json:"port"`
	CheckSSL                bool       `json:"check_ssl"`
	CheckDomain             bool       `json:"check_domain"`
	MultiHost               bool       `json:"multi_host"`
	HostsList               string     `json:"hosts_list"`
	SSLDetails              string     `json:"ssl_details"`
	SSLCertFingerprint      string     `json:"ssl_cert_fingerprint"`
	SSLCertInfo             string     `json:"ssl_cert_info"`
	SSLCertChanged          bool       `json:"ssl_cert_changed"`
	SSLCertChangedAt        *time.Time `json:"ssl_cert_changed_at"`
	SSLPrevFingerprint      string     `json:"ssl_prev_fingerprint"`
	SSLPrevIssuer           string     `json:"ssl_prev_issuer"`
	SSLPrevSerial           string     `json:"ssl_prev_serial"`
	LastAlertCertFP         string     `json:"-"`
	SSLDaysLeft             int        `json:"ssl_days_left"`
	SSLExpiresAt            *time.Time `json:"ssl_expires_at"`
	SSLIssuer               string     `json:"ssl_issuer"`
	SSLStatus               string     `json:"ssl_status"` // "healthy", "warning", "critical", "expired", "error", "pending"
	SSLError                string     `json:"ssl_error"`
	DomainDaysLeft          int        `json:"domain_days_left"`
	DomainExpiresAt         *time.Time `json:"domain_expires_at"`
	DomainStatus            string     `json:"domain_status"` // "healthy", "warning", "critical", "expired", "error", "skipped", "pending"
	DomainError             string     `json:"domain_error"`
	LastAlertSSLTier        int        `json:"last_alert_ssl_tier"`
	LastAlertDomainTier     int        `json:"last_alert_domain_tier"`
	LastAlertSSLAt          *time.Time `json:"last_alert_ssl_at"`
	LastAlertDomainAt       *time.Time `json:"last_alert_domain_at"`
	LastCheckedAt           *time.Time `json:"last_checked_at"`
	IsPinned                bool       `json:"is_pinned"`
	NotifyDisabled          bool       `json:"notify_disabled"`
	CronSpec                string     `json:"cron_spec"`
	Source                  string     `json:"source"`
	SyncConfigID            int64      `json:"sync_config_id"`
	SyncPendingDelete       bool       `json:"sync_pending_delete"`
	SyncMissingSince        *time.Time `json:"sync_missing_since"`
	SyncMissingCount        int        `json:"sync_missing_count"`
	RenewalPlatform         string     `json:"renewal_platform"`
	RenewalMode             string     `json:"renewal_mode"`
	RenewalSource           string     `json:"renewal_source"`
	RenewalManual           bool       `json:"renewal_manual"`
	RenewalFailureAlertDays int        `json:"renewal_failure_alert_days"`
	RenewalDetectedAt       *time.Time `json:"renewal_detected_at"`
	RenewalMeta             string     `json:"renewal_meta"`
	RenewalError            string     `json:"renewal_error"`
	PlatformName            string     `json:"platform_name"`
	PlatformSource          string     `json:"platform_source"`
	PlatformDetail          string     `json:"platform_detail"`
	PlatformManual          bool       `json:"platform_manual"`
	PlatformDetectedAt      *time.Time `json:"platform_detected_at"`
	NSProvider              string     `json:"ns_provider"`
	NSDetail                string     `json:"ns_detail"`
	NSDetectedAt            *time.Time `json:"ns_detected_at"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

// DNSProviderAccount stores DNS API credentials
type DNSProviderAccount struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`          // Friendly label e.g. "我的 Cloudflare"
	ProviderType string    `json:"provider_type"` // "cloudflare", "aliyun", etc.
	AuthKey      string    `json:"auth_key"`
	AuthSecret   string    `json:"auth_secret,omitempty"`
	Extra        string    `json:"extra,omitempty"` // JSON string
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// DNSSyncConfig stores dynamic sync configuration & blacklist for a root domain
type DNSSyncConfig struct {
	ID               int64      `json:"id"`
	ProviderID       int64      `json:"provider_id"`
	ProviderType     string     `json:"provider_type,omitempty"`
	ProviderName     string     `json:"provider_name,omitempty"`
	Domain           string     `json:"domain"`       // e.g. "example.com"
	ZoneID           string     `json:"zone_id"`      // Optional Zone ID
	Blacklist        []string   `json:"blacklist"`    // Subdomain blacklist rules
	AutoSync         bool       `json:"auto_sync"`    // Whether to auto sync in background
	CheckDomain      bool       `json:"check_domain"` // Whether imported domains check RDAP
	DefaultPort      string     `json:"default_port"` // Default 443
	IsDisabled       bool       `json:"is_disabled"`  // Whether API mode is disabled
	CronSpec         string     `json:"cron_spec"`    // Scheduled check cron or duration
	DeleteGraceHours int        `json:"delete_grace_hours"`
	MaxDeletePercent int        `json:"max_delete_percent"`
	LastSyncAt       *time.Time `json:"last_sync_at"`
	LastSyncStatus   string     `json:"last_sync_status"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

type Settings struct {
	Interval           string   `json:"interval"`         // e.g. "12h"
	ThresholdDays      int      `json:"threshold_days"`   // e.g. 15 (fallback)
	AlertThresholds    string   `json:"alert_thresholds"` // e.g. "30,15,10,7,5,3,1"
	AlertRuleMode      string   `json:"alert_rule_mode"`  // "tier_once" or "daily"
	Timeout            string   `json:"timeout"`          // e.g. "10s"
	ShoutrrrURLs       []string `json:"shoutrrr_urls"`    // URLs list
	AppriseEnabled     bool     `json:"apprise_enabled"`
	AppriseAPIURL      string   `json:"apprise_api_url"`
	AppriseURLs        []string `json:"apprise_urls"`
	TurnstileEnabled   bool     `json:"turnstile_enabled"`
	TurnstileSiteKey   string   `json:"turnstile_site_key"`
	TurnstileSecretKey string   `json:"turnstile_secret_key,omitempty"`
}

type DB struct {
	db *sql.DB
}

func InitDB(dbPath string) (*DB, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create db directory: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}
	// Serialize writers on a single connection to avoid SQLITE_BUSY under concurrent checks.
	db.SetMaxOpenConns(1)

	d := &DB{db: db}
	if err := d.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	return d, nil
}

func (d *DB) Close() error {
	return d.db.Close()
}

func (d *DB) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		totp_secret TEXT NOT NULL DEFAULT '',
		totp_enabled INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS passkeys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		credential_id TEXT UNIQUE NOT NULL,
		credential_data TEXT NOT NULL,
		created_at DATETIME NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS sessions (
		token TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		expires_at DATETIME NOT NULL,
		created_at DATETIME NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS domains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		host TEXT UNIQUE NOT NULL,
		port TEXT NOT NULL DEFAULT '443',
		check_ssl INTEGER NOT NULL DEFAULT 1,
		check_domain INTEGER NOT NULL DEFAULT 0,
		multi_host INTEGER NOT NULL DEFAULT 0,
		hosts_list TEXT NOT NULL DEFAULT '',
		ssl_details TEXT NOT NULL DEFAULT '',
		ssl_cert_fingerprint TEXT NOT NULL DEFAULT '',
		ssl_cert_info TEXT NOT NULL DEFAULT '',
		ssl_cert_changed INTEGER NOT NULL DEFAULT 0,
		ssl_cert_changed_at DATETIME,
		ssl_prev_fingerprint TEXT NOT NULL DEFAULT '',
		ssl_prev_issuer TEXT NOT NULL DEFAULT '',
		ssl_prev_serial TEXT NOT NULL DEFAULT '',
		last_alert_cert_fp TEXT NOT NULL DEFAULT '',
		ssl_days_left INTEGER NOT NULL DEFAULT 0,
		ssl_expires_at DATETIME,
		ssl_issuer TEXT NOT NULL DEFAULT '',
		ssl_status TEXT NOT NULL DEFAULT 'pending',
		ssl_error TEXT NOT NULL DEFAULT '',
		domain_days_left INTEGER NOT NULL DEFAULT 0,
		domain_expires_at DATETIME,
		domain_status TEXT NOT NULL DEFAULT 'pending',
		domain_error TEXT NOT NULL DEFAULT '',
		last_alert_ssl_tier INTEGER NOT NULL DEFAULT 0,
		last_alert_domain_tier INTEGER NOT NULL DEFAULT 0,
		last_alert_ssl_at DATETIME,
		last_alert_domain_at DATETIME,
		last_checked_at DATETIME,
		is_pinned INTEGER NOT NULL DEFAULT 0,
		notify_disabled INTEGER NOT NULL DEFAULT 0,
		cron_spec TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		sync_config_id INTEGER NOT NULL DEFAULT 0,
		sync_pending_delete INTEGER NOT NULL DEFAULT 0,
		sync_missing_since DATETIME,
		sync_missing_count INTEGER NOT NULL DEFAULT 0,
		renewal_platform TEXT NOT NULL DEFAULT '',
		renewal_mode TEXT NOT NULL DEFAULT '',
		renewal_source TEXT NOT NULL DEFAULT '',
		renewal_manual INTEGER NOT NULL DEFAULT 0,
		renewal_failure_alert_days INTEGER NOT NULL DEFAULT 0,
		renewal_detected_at DATETIME,
		renewal_meta TEXT NOT NULL DEFAULT '',
		renewal_error TEXT NOT NULL DEFAULT '',
		platform_name TEXT NOT NULL DEFAULT '',
		platform_source TEXT NOT NULL DEFAULT '',
		platform_detail TEXT NOT NULL DEFAULT '',
		platform_manual INTEGER NOT NULL DEFAULT 0,
		platform_detected_at DATETIME,
		ns_provider TEXT NOT NULL DEFAULT '',
		ns_detail TEXT NOT NULL DEFAULT '',
		ns_detected_at DATETIME,
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS dns_providers (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		provider_type TEXT NOT NULL,
		auth_key TEXT NOT NULL DEFAULT '',
		auth_secret TEXT NOT NULL DEFAULT '',
		extra TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS dns_sync_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		provider_id INTEGER NOT NULL DEFAULT 0,
		domain TEXT NOT NULL,
		zone_id TEXT NOT NULL DEFAULT '',
		blacklist TEXT NOT NULL DEFAULT '[]',
		auto_sync INTEGER NOT NULL DEFAULT 0,
		check_domain INTEGER NOT NULL DEFAULT 0,
		default_port TEXT NOT NULL DEFAULT '443',
		is_disabled INTEGER NOT NULL DEFAULT 0,
		cron_spec TEXT NOT NULL DEFAULT '',
		delete_grace_hours INTEGER NOT NULL DEFAULT 24,
		max_delete_percent INTEGER NOT NULL DEFAULT 50,
		last_sync_at DATETIME,
		last_sync_status TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		FOREIGN KEY (provider_id) REFERENCES dns_providers(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS notifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		title TEXT NOT NULL,
		content TEXT NOT NULL,
		level TEXT NOT NULL DEFAULT 'warning',
		target_host TEXT NOT NULL DEFAULT '',
		is_read INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS check_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id INTEGER NOT NULL,
		ssl_status TEXT NOT NULL DEFAULT '',
		ssl_days_left INTEGER NOT NULL DEFAULT 0,
		domain_status TEXT NOT NULL DEFAULT '',
		domain_days_left INTEGER NOT NULL DEFAULT 0,
		latency_ms INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS pending_alerts (
		host TEXT PRIMARY KEY,
		cert_fingerprint TEXT NOT NULL DEFAULT '',
		messages TEXT NOT NULL DEFAULT '[]',
		severity TEXT NOT NULL DEFAULT 'warning',
		updated_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS notification_outbox (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		title TEXT NOT NULL,
		content TEXT NOT NULL,
		severity TEXT NOT NULL DEFAULT 'warning',
		host TEXT NOT NULL DEFAULT '',
		attempts INTEGER NOT NULL DEFAULT 0,
		next_retry_at DATETIME NOT NULL,
		last_error TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ip TEXT NOT NULL DEFAULT '',
		method TEXT NOT NULL DEFAULT '',
		path TEXT NOT NULL DEFAULT '',
		status INTEGER NOT NULL DEFAULT 0,
		detail TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS dns_sync_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		config_id INTEGER NOT NULL DEFAULT 0,
		trigger_source TEXT NOT NULL DEFAULT '',
		started_at DATETIME NOT NULL,
		finished_at DATETIME,
		status TEXT NOT NULL DEFAULT 'running',
		fetched INTEGER NOT NULL DEFAULT 0,
		allowed INTEGER NOT NULL DEFAULT 0,
		blocked INTEGER NOT NULL DEFAULT 0,
		added INTEGER NOT NULL DEFAULT 0,
		pending_delete INTEGER NOT NULL DEFAULT 0,
		restored INTEGER NOT NULL DEFAULT 0,
		deleted INTEGER NOT NULL DEFAULT 0,
		message TEXT NOT NULL DEFAULT '',
		error TEXT NOT NULL DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS dns_sync_changes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		run_id INTEGER NOT NULL DEFAULT 0,
		config_id INTEGER NOT NULL DEFAULT 0,
		domain_id INTEGER NOT NULL DEFAULT 0,
		host TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL
	);
	`
	if _, err := d.db.Exec(schema); err != nil {
		return err
	}

	// Safe alter column migrations for existing databases
	_, _ = d.db.Exec("ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN check_ssl INTEGER NOT NULL DEFAULT 1")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN multi_host INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN hosts_list TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ssl_details TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ssl_cert_fingerprint TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ssl_cert_info TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ssl_cert_changed INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ssl_cert_changed_at DATETIME")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ssl_prev_fingerprint TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ssl_prev_issuer TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ssl_prev_serial TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN last_alert_cert_fp TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN source TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN sync_config_id INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN sync_pending_delete INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN sync_missing_since DATETIME")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN sync_missing_count INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN renewal_platform TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN renewal_mode TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN renewal_source TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN renewal_manual INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN renewal_failure_alert_days INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN renewal_detected_at DATETIME")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN renewal_meta TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN renewal_error TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN platform_name TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN platform_source TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN platform_detail TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN platform_manual INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN platform_detected_at DATETIME")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ns_provider TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ns_detail TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN ns_detected_at DATETIME")
	_, _ = d.db.Exec("ALTER TABLE dns_sync_configs ADD COLUMN delete_grace_hours INTEGER NOT NULL DEFAULT 24")
	_, _ = d.db.Exec("ALTER TABLE dns_sync_configs ADD COLUMN max_delete_percent INTEGER NOT NULL DEFAULT 50")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN is_pinned INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN notify_disabled INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN last_alert_ssl_tier INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN last_alert_domain_tier INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN last_alert_ssl_at DATETIME")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN last_alert_domain_at DATETIME")
	_, _ = d.db.Exec("ALTER TABLE domains ADD COLUMN cron_spec TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("ALTER TABLE dns_sync_configs ADD COLUMN is_disabled INTEGER NOT NULL DEFAULT 0")
	_, _ = d.db.Exec("ALTER TABLE dns_sync_configs ADD COLUMN cron_spec TEXT NOT NULL DEFAULT ''")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_dns_sync_configs_domain ON dns_sync_configs(domain)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_notifications_created_at ON notifications(created_at DESC)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_notifications_is_read ON notifications(is_read)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_check_history_domain_created ON check_history(domain_id, created_at DESC)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_check_history_created ON check_history(created_at)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_outbox_next_retry ON notification_outbox(next_retry_at)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_domains_sync_config ON domains(sync_config_id)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_domains_source ON domains(source)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_dns_sync_changes_run ON dns_sync_changes(run_id)")
	_, _ = d.db.Exec("CREATE INDEX IF NOT EXISTS idx_dns_sync_runs_config ON dns_sync_runs(config_id, started_at DESC)")

	return nil
}

// User & Auth operations

func (d *DB) HasAdmin() (bool, error) {
	var count int
	err := d.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
	return count > 0, err
}

func (d *DB) GetAdminUser() (*User, error) {
	var user User
	var totpEnabledInt int
	err := d.db.QueryRow("SELECT id, username, totp_secret, totp_enabled, created_at FROM users LIMIT 1").
		Scan(&user.ID, &user.Username, &user.TOTPSecret, &totpEnabledInt, &user.CreatedAt)
	if err != nil {
		return nil, err
	}
	user.TOTPEnabled = (totpEnabledInt == 1)
	return &user, nil
}

func (d *DB) CreateAdmin(username, password string) error {
	has, err := d.HasAdmin()
	if err != nil {
		return err
	}
	if has {
		return fmt.Errorf("admin user already exists")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	_, err = d.db.Exec("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
		username, string(hash), time.Now().UTC())
	return err
}

func (d *DB) VerifyUser(username, password string) (*User, error) {
	var user User
	var hash string
	var totpEnabledInt int
	err := d.db.QueryRow("SELECT id, username, password_hash, totp_secret, totp_enabled, created_at FROM users WHERE username = ?", username).
		Scan(&user.ID, &user.Username, &hash, &user.TOTPSecret, &totpEnabledInt, &user.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid username or password")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return nil, fmt.Errorf("invalid username or password")
	}

	user.TOTPEnabled = (totpEnabledInt == 1)
	return &user, nil
}

func (d *DB) UpdatePassword(userID int64, oldPassword, newPassword string) error {
	var hash string
	err := d.db.QueryRow("SELECT password_hash FROM users WHERE id = ?", userID).Scan(&hash)
	if err != nil {
		return fmt.Errorf("user not found")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(oldPassword)); err != nil {
		return fmt.Errorf("incorrect current password")
	}

	newHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash new password: %w", err)
	}

	_, err = d.db.Exec("UPDATE users SET password_hash = ? WHERE id = ?", string(newHash), userID)
	return err
}

func (d *DB) SetTOTP(userID int64, secret string, enabled bool) error {
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	_, err := d.db.Exec("UPDATE users SET totp_secret = ?, totp_enabled = ? WHERE id = ?", secret, enabledInt, userID)
	return err
}

func (d *DB) CreateSession(userID int64, duration time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	now := time.Now().UTC()
	expiresAt := now.Add(duration)

	_, err := d.db.Exec("INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
		token, userID, expiresAt, now)
	if err != nil {
		return "", err
	}
	return token, nil
}

func (d *DB) ValidateSession(token string) (*User, error) {
	var user User
	var totpEnabledInt int
	var expiresAt time.Time
	err := d.db.QueryRow(`
		SELECT u.id, u.username, u.totp_secret, u.totp_enabled, u.created_at, s.expires_at 
		FROM sessions s
		JOIN users u ON s.user_id = u.id
		WHERE s.token = ?
	`, token).Scan(&user.ID, &user.Username, &user.TOTPSecret, &totpEnabledInt, &user.CreatedAt, &expiresAt)
	if err != nil {
		return nil, fmt.Errorf("session not found")
	}

	user.TOTPEnabled = (totpEnabledInt == 1)

	if time.Now().UTC().After(expiresAt) {
		d.DeleteSession(token)
		return nil, fmt.Errorf("session expired")
	}

	return &user, nil
}

func (d *DB) DeleteSession(token string) error {
	_, err := d.db.Exec("DELETE FROM sessions WHERE token = ?", token)
	return err
}

func (d *DB) CleanExpiredSessions() {
	_, _ = d.db.Exec("DELETE FROM sessions WHERE expires_at < ?", time.Now().UTC())
}

// Passkey operations

func (d *DB) AddPasskey(userID int64, name, credID, credData string) (*PasskeyRecord, error) {
	now := time.Now().UTC()
	res, err := d.db.Exec(`
		INSERT INTO passkeys (user_id, name, credential_id, credential_data, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, userID, name, credID, credData, now)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &PasskeyRecord{
		ID:             id,
		UserID:         userID,
		Name:           name,
		CredentialID:   credID,
		CredentialData: credData,
		CreatedAt:      now,
	}, nil
}

func (d *DB) GetPasskeys(userID int64) ([]PasskeyRecord, error) {
	rows, err := d.db.Query("SELECT id, user_id, name, credential_id, credential_data, created_at FROM passkeys WHERE user_id = ? ORDER BY id DESC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []PasskeyRecord
	for rows.Next() {
		var r PasskeyRecord
		if err := rows.Scan(&r.ID, &r.UserID, &r.Name, &r.CredentialID, &r.CredentialData, &r.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

func (d *DB) GetAllPasskeys() ([]PasskeyRecord, error) {
	rows, err := d.db.Query("SELECT id, user_id, name, credential_id, credential_data, created_at FROM passkeys ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []PasskeyRecord
	for rows.Next() {
		var r PasskeyRecord
		if err := rows.Scan(&r.ID, &r.UserID, &r.Name, &r.CredentialID, &r.CredentialData, &r.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

func (d *DB) DeletePasskey(id, userID int64) error {
	_, err := d.db.Exec("DELETE FROM passkeys WHERE id = ? AND user_id = ?", id, userID)
	return err
}

// Domain operations

func (d *DB) GetAllDomains() ([]Domain, error) {
	rows, err := d.db.Query(`
		SELECT id, host, port, check_ssl, check_domain, multi_host, hosts_list, ssl_details,
		       ssl_cert_fingerprint, ssl_cert_info,
		       ssl_cert_changed, ssl_cert_changed_at, ssl_prev_fingerprint, ssl_prev_issuer, ssl_prev_serial, last_alert_cert_fp,
		       ssl_days_left, ssl_expires_at, ssl_issuer, ssl_status, ssl_error,
		       domain_days_left, domain_expires_at, domain_status, domain_error,
		       last_alert_ssl_tier, last_alert_domain_tier, last_alert_ssl_at, last_alert_domain_at,
		       last_checked_at, is_pinned, notify_disabled, cron_spec, created_at, updated_at,
		       source, sync_config_id, sync_pending_delete, sync_missing_since, sync_missing_count,
		       renewal_platform, renewal_mode, renewal_source, renewal_manual, renewal_failure_alert_days, renewal_detected_at, renewal_meta, renewal_error,
		       platform_name, platform_source, platform_detail, platform_manual, platform_detected_at,
		       ns_provider, ns_detail, ns_detected_at
		FROM domains
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var domains []Domain
	for rows.Next() {
		var dom Domain
		var checkSSLInt, checkDomInt, multiHostInt, isPinnedInt, notifyDisabledInt, certChangedInt int
		var syncPendingInt, renewalManualInt, platformManualInt int
		if err := rows.Scan(
			&dom.ID, &dom.Host, &dom.Port, &checkSSLInt, &checkDomInt, &multiHostInt, &dom.HostsList, &dom.SSLDetails,
			&dom.SSLCertFingerprint, &dom.SSLCertInfo,
			&certChangedInt, &dom.SSLCertChangedAt, &dom.SSLPrevFingerprint, &dom.SSLPrevIssuer, &dom.SSLPrevSerial, &dom.LastAlertCertFP,
			&dom.SSLDaysLeft, &dom.SSLExpiresAt, &dom.SSLIssuer, &dom.SSLStatus, &dom.SSLError,
			&dom.DomainDaysLeft, &dom.DomainExpiresAt, &dom.DomainStatus, &dom.DomainError,
			&dom.LastAlertSSLTier, &dom.LastAlertDomainTier, &dom.LastAlertSSLAt, &dom.LastAlertDomainAt,
			&dom.LastCheckedAt, &isPinnedInt, &notifyDisabledInt, &dom.CronSpec, &dom.CreatedAt, &dom.UpdatedAt,
			&dom.Source, &dom.SyncConfigID, &syncPendingInt, &dom.SyncMissingSince, &dom.SyncMissingCount,
			&dom.RenewalPlatform, &dom.RenewalMode, &dom.RenewalSource, &renewalManualInt, &dom.RenewalFailureAlertDays, &dom.RenewalDetectedAt, &dom.RenewalMeta, &dom.RenewalError,
			&dom.PlatformName, &dom.PlatformSource, &dom.PlatformDetail, &platformManualInt, &dom.PlatformDetectedAt,
			&dom.NSProvider, &dom.NSDetail, &dom.NSDetectedAt,
		); err != nil {
			return nil, err
		}
		dom.CheckSSL = (checkSSLInt == 1)
		dom.CheckDomain = (checkDomInt == 1)
		dom.MultiHost = (multiHostInt == 1)
		dom.IsPinned = (isPinnedInt == 1)
		dom.NotifyDisabled = (notifyDisabledInt == 1)
		dom.SSLCertChanged = (certChangedInt == 1)
		dom.SyncPendingDelete = (syncPendingInt == 1)
		dom.RenewalManual = (renewalManualInt == 1)
		dom.PlatformManual = (platformManualInt == 1)
		domains = append(domains, dom)
	}
	return domains, rows.Err()
}

func (d *DB) GetDomainByID(id int64) (*Domain, error) {
	var dom Domain
	var checkSSLInt, checkDomInt, multiHostInt, isPinnedInt, notifyDisabledInt, certChangedInt int
	var syncPendingInt, renewalManualInt, platformManualInt int
	err := d.db.QueryRow(`
		SELECT id, host, port, check_ssl, check_domain, multi_host, hosts_list, ssl_details,
		       ssl_cert_fingerprint, ssl_cert_info,
		       ssl_cert_changed, ssl_cert_changed_at, ssl_prev_fingerprint, ssl_prev_issuer, ssl_prev_serial, last_alert_cert_fp,
		       ssl_days_left, ssl_expires_at, ssl_issuer, ssl_status, ssl_error,
		       domain_days_left, domain_expires_at, domain_status, domain_error,
		       last_alert_ssl_tier, last_alert_domain_tier, last_alert_ssl_at, last_alert_domain_at,
		       last_checked_at, is_pinned, notify_disabled, cron_spec, created_at, updated_at,
		       source, sync_config_id, sync_pending_delete, sync_missing_since, sync_missing_count,
		       renewal_platform, renewal_mode, renewal_source, renewal_manual, renewal_failure_alert_days, renewal_detected_at, renewal_meta, renewal_error,
		       platform_name, platform_source, platform_detail, platform_manual, platform_detected_at,
		       ns_provider, ns_detail, ns_detected_at
		FROM domains
		WHERE id = ?
	`, id).Scan(
		&dom.ID, &dom.Host, &dom.Port, &checkSSLInt, &checkDomInt, &multiHostInt, &dom.HostsList, &dom.SSLDetails,
		&dom.SSLCertFingerprint, &dom.SSLCertInfo,
		&certChangedInt, &dom.SSLCertChangedAt, &dom.SSLPrevFingerprint, &dom.SSLPrevIssuer, &dom.SSLPrevSerial, &dom.LastAlertCertFP,
		&dom.SSLDaysLeft, &dom.SSLExpiresAt, &dom.SSLIssuer, &dom.SSLStatus, &dom.SSLError,
		&dom.DomainDaysLeft, &dom.DomainExpiresAt, &dom.DomainStatus, &dom.DomainError,
		&dom.LastAlertSSLTier, &dom.LastAlertDomainTier, &dom.LastAlertSSLAt, &dom.LastAlertDomainAt,
		&dom.LastCheckedAt, &isPinnedInt, &notifyDisabledInt, &dom.CronSpec, &dom.CreatedAt, &dom.UpdatedAt,
		&dom.Source, &dom.SyncConfigID, &syncPendingInt, &dom.SyncMissingSince, &dom.SyncMissingCount,
		&dom.RenewalPlatform, &dom.RenewalMode, &dom.RenewalSource, &renewalManualInt, &dom.RenewalFailureAlertDays, &dom.RenewalDetectedAt, &dom.RenewalMeta, &dom.RenewalError,
		&dom.PlatformName, &dom.PlatformSource, &dom.PlatformDetail, &platformManualInt, &dom.PlatformDetectedAt,
		&dom.NSProvider, &dom.NSDetail, &dom.NSDetectedAt,
	)
	if err != nil {
		return nil, err
	}
	dom.CheckSSL = (checkSSLInt == 1)
	dom.CheckDomain = (checkDomInt == 1)
	dom.MultiHost = (multiHostInt == 1)
	dom.IsPinned = (isPinnedInt == 1)
	dom.NotifyDisabled = (notifyDisabledInt == 1)
	dom.SSLCertChanged = (certChangedInt == 1)
	dom.SyncPendingDelete = (syncPendingInt == 1)
	dom.RenewalManual = (renewalManualInt == 1)
	dom.PlatformManual = (platformManualInt == 1)
	return &dom, nil
}

func (d *DB) AddDomain(host, port string, checkSSL, checkDomain, multiHost bool, hostsList string, isPinned, notifyDisabled bool, cronSpec string) (*Domain, error) {
	now := time.Now().UTC()
	checkSSLInt := 0
	if checkSSL {
		checkSSLInt = 1
	}
	checkDomInt := 0
	if checkDomain {
		checkDomInt = 1
	}
	multiHostInt := 0
	if multiHost {
		multiHostInt = 1
	}
	isPinnedInt := 0
	if isPinned {
		isPinnedInt = 1
	}
	notifyDisabledInt := 0
	if notifyDisabled {
		notifyDisabledInt = 1
	}
	if port == "" {
		port = "443"
	}

	res, err := d.db.Exec(`
		INSERT INTO domains (host, port, check_ssl, check_domain, multi_host, hosts_list, is_pinned, notify_disabled, cron_spec, source, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'manual', ?, ?)
	`, host, port, checkSSLInt, checkDomInt, multiHostInt, hostsList, isPinnedInt, notifyDisabledInt, strings.TrimSpace(cronSpec), now, now)
	if err != nil {
		return nil, err
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}

	return d.GetDomainByID(id)
}

func (d *DB) UpdateDomain(id int64, host, port string, checkSSL, checkDomain, multiHost bool, hostsList string, isPinned, notifyDisabled bool, cronSpec string) error {
	now := time.Now().UTC()
	checkSSLInt := 0
	if checkSSL {
		checkSSLInt = 1
	}
	checkDomInt := 0
	if checkDomain {
		checkDomInt = 1
	}
	multiHostInt := 0
	if multiHost {
		multiHostInt = 1
	}
	isPinnedInt := 0
	if isPinned {
		isPinnedInt = 1
	}
	notifyDisabledInt := 0
	if notifyDisabled {
		notifyDisabledInt = 1
	}
	if port == "" {
		port = "443"
	}

	_, err := d.db.Exec(`
		UPDATE domains
		SET host = ?, port = ?, check_ssl = ?, check_domain = ?, multi_host = ?, hosts_list = ?, is_pinned = ?, notify_disabled = ?, cron_spec = ?, updated_at = ?
		WHERE id = ?
	`, host, port, checkSSLInt, checkDomInt, multiHostInt, hostsList, isPinnedInt, notifyDisabledInt, strings.TrimSpace(cronSpec), now, id)
	return err
}

func (d *DB) UpdateDomainPin(id int64, pinned bool) error {
	val := 0
	if pinned {
		val = 1
	}
	_, err := d.db.Exec("UPDATE domains SET is_pinned = ?, updated_at = ? WHERE id = ?", val, time.Now().UTC(), id)
	return err
}

func (d *DB) UpdateDomainCheckDomain(id int64, checkDomain bool) error {
	val := 0
	if checkDomain {
		val = 1
	}
	_, err := d.db.Exec("UPDATE domains SET check_domain = ?, updated_at = ? WHERE id = ?", val, time.Now().UTC(), id)
	return err
}

// UpdateDomainCheckFlags updates both SSL and RDAP check toggles at once.
func (d *DB) UpdateDomainCheckFlags(id int64, checkSSL, checkDomain bool) error {
	sslVal, domVal := 0, 0
	if checkSSL {
		sslVal = 1
	}
	if checkDomain {
		domVal = 1
	}
	_, err := d.db.Exec("UPDATE domains SET check_ssl = ?, check_domain = ?, updated_at = ? WHERE id = ?", sslVal, domVal, time.Now().UTC(), id)
	return err
}

func (d *DB) ToggleDomainPin(id int64) (bool, error) {
	var current int
	err := d.db.QueryRow("SELECT is_pinned FROM domains WHERE id = ?", id).Scan(&current)
	if err != nil {
		return false, err
	}
	newVal := 1
	if current == 1 {
		newVal = 0
	}
	_, err = d.db.Exec("UPDATE domains SET is_pinned = ?, updated_at = ? WHERE id = ?", newVal, time.Now().UTC(), id)
	if err != nil {
		return false, err
	}
	return newVal == 1, nil
}

func (d *DB) DeleteDomain(id int64) error {
	_, err := d.db.Exec("DELETE FROM domains WHERE id = ?", id)
	return err
}

func (d *DB) BatchDeleteDomains(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare("DELETE FROM domains WHERE id = ?")
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, id := range ids {
		if _, err := stmt.Exec(id); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (d *DB) UpdateDomainCheckResult(
	id int64,
	sslDaysLeft int, sslExpiresAt *time.Time, sslIssuer, sslStatus, sslError, sslDetails, sslCertFingerprint, sslCertInfo string,
	domainDaysLeft int, domainExpiresAt *time.Time, domainStatus, domainError string,
) error {
	return d.UpdateDomainCheckResultWithCert(id, sslDaysLeft, sslExpiresAt, sslIssuer, sslStatus, sslError, sslDetails, sslCertFingerprint, sslCertInfo,
		false, nil, "", "", "",
		domainDaysLeft, domainExpiresAt, domainStatus, domainError)
}

// UpdateDomainCheckResultWithCert updates check results plus certificate change tracking metadata.
func (d *DB) UpdateDomainCheckResultWithCert(
	id int64,
	sslDaysLeft int, sslExpiresAt *time.Time, sslIssuer, sslStatus, sslError, sslDetails, sslCertFingerprint, sslCertInfo string,
	certChanged bool, certChangedAt *time.Time, prevFingerprint, prevIssuer, prevSerial string,
	domainDaysLeft int, domainExpiresAt *time.Time, domainStatus, domainError string,
) error {
	now := time.Now().UTC()
	changedInt := 0
	if certChanged {
		changedInt = 1
	}
	_, err := d.db.Exec(`
		UPDATE domains
		SET ssl_days_left = ?, ssl_expires_at = ?, ssl_issuer = ?, ssl_status = ?, ssl_error = ?, ssl_details = ?,
		    ssl_cert_fingerprint = ?, ssl_cert_info = ?,
		    ssl_cert_changed = ?, ssl_cert_changed_at = ?, ssl_prev_fingerprint = ?, ssl_prev_issuer = ?, ssl_prev_serial = ?,
		    domain_days_left = ?, domain_expires_at = ?, domain_status = ?, domain_error = ?,
		    last_checked_at = ?, updated_at = ?
		WHERE id = ?
	`, sslDaysLeft, sslExpiresAt, sslIssuer, sslStatus, sslError, sslDetails,
		sslCertFingerprint, sslCertInfo,
		changedInt, certChangedAt, prevFingerprint, prevIssuer, prevSerial,
		domainDaysLeft, domainExpiresAt, domainStatus, domainError,
		now, now, id)
	return err
}

// UpdateDomainAlertCertFP records the latest certificate fingerprint already alerted for a domain.
func (d *DB) UpdateDomainAlertCertFP(id int64, fp string) error {
	_, err := d.db.Exec("UPDATE domains SET last_alert_cert_fp = ? WHERE id = ?", fp, id)
	return err
}

// GetSharedCertHosts returns other monitored hosts using the same leaf certificate SHA-256 fingerprint
func (d *DB) GetSharedCertHosts(fingerprint string, excludeDomainID int64) ([]string, error) {
	if fingerprint == "" {
		return nil, nil
	}
	rows, err := d.db.Query(`
		SELECT id, host, multi_host, ssl_details, ssl_cert_fingerprint
		FROM domains
		WHERE id != ? AND check_ssl = 1 AND sync_pending_delete = 0 AND (ssl_cert_fingerprint = ? OR ssl_details != '')
		ORDER BY id ASC
	`, excludeDomainID, fingerprint)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []string
	seen := make(map[string]struct{})
	for rows.Next() {
		var id int64
		var host, sslDetails, rowFP string
		var multiHostInt int
		if err := rows.Scan(&id, &host, &multiHostInt, &sslDetails, &rowFP); err != nil {
			return nil, err
		}
		matched := rowFP == fingerprint
		if !matched && sslDetails != "" {
			var nodes []struct {
				Fingerprint string `json:"fingerprint"`
			}
			if json.Unmarshal([]byte(sslDetails), &nodes) == nil {
				for _, node := range nodes {
					if node.Fingerprint == fingerprint {
						matched = true
						break
					}
				}
			}
		}
		if matched {
			if _, ok := seen[host]; !ok {
				seen[host] = struct{}{}
				hosts = append(hosts, host)
			}
		}
	}
	return hosts, rows.Err()
}

func (d *DB) UpdateDomainAlertState(id int64, lastAlertSSLTier, lastAlertDomainTier int, lastAlertSSLAt, lastAlertDomainAt *time.Time) error {
	now := time.Now().UTC()
	_, err := d.db.Exec(`
		UPDATE domains
		SET last_alert_ssl_tier = ?, last_alert_domain_tier = ?,
		    last_alert_ssl_at = ?, last_alert_domain_at = ?,
		    updated_at = ?
		WHERE id = ?
	`, lastAlertSSLTier, lastAlertDomainTier, lastAlertSSLAt, lastAlertDomainAt, now, id)
	return err
}

func (d *DB) ResetDomainAlertSSLTier(id int64) error {
	_, err := d.db.Exec(`UPDATE domains SET last_alert_ssl_tier = 0 WHERE id = ?`, id)
	return err
}

func (d *DB) ResetDomainAlertDomainTier(id int64) error {
	_, err := d.db.Exec(`UPDATE domains SET last_alert_domain_tier = 0 WHERE id = ?`, id)
	return err
}

// Settings operations

func (d *DB) GetSetting(key, defaultVal string) string {
	var val string
	err := d.db.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&val)
	if err != nil {
		return defaultVal
	}
	return val
}

func (d *DB) SetSetting(key, val string) error {
	_, err := d.db.Exec(`
		INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, key, val)
	return err
}

func (d *DB) EnsureDefaultSettings() {
	defaults := map[string]string{
		"interval":                    "12h",
		"threshold_days":              "15",
		"alert_thresholds":            "30,15,10,7,5,3,1",
		"alert_rule_mode":             "tier_once",
		"timeout":                     "10s",
		"shoutrrr_urls":               "[]",
		"apprise_enabled":             "false",
		"apprise_api_url":             "http://apprise:8000/notify",
		"apprise_urls":                "[]",
		"turnstile_enabled":           "false",
		"turnstile_site_key":          "",
		"turnstile_secret_key":        "",
		"notification_mode":           "realtime",
		"notification_batch_time":     "09:00",
		"notification_batch_interval": "09:00",
		"panel_url":                   "",
		"history_retention_days":      "30",
		"notification_retention_days": "90",
		"auto_multi_ip":               "false",
		"ssl_http_probe":              "false",
		"maintenance_start":           "",
		"maintenance_end":             "",
	}
	for k, v := range defaults {
		var exists int
		_ = d.db.QueryRow("SELECT COUNT(*) FROM settings WHERE key = ?", k).Scan(&exists)
		if exists == 0 {
			_ = d.SetSetting(k, v)
		}
	}
	if strings.TrimSpace(d.GetSetting("api_token", "")) == "" {
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err == nil {
			_ = d.SetSetting("api_token", hex.EncodeToString(buf))
		}
	}
}

func (d *DB) GetAllSettings() (map[string]string, error) {
	rows, err := d.db.Query("SELECT key, value FROM settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		res[k] = v
	}
	return res, rows.Err()
}

type DomainImportItem struct {
	Host           string `json:"host"`
	Port           string `json:"port"`
	CheckSSL       *bool  `json:"check_ssl,omitempty"`
	CheckDomain    bool   `json:"check_domain"`
	MultiHost      bool   `json:"multi_host,omitempty"`
	HostsList      string `json:"hosts_list,omitempty"`
	IsPinned       bool   `json:"is_pinned,omitempty"`
	NotifyDisabled bool   `json:"notify_disabled,omitempty"`
	CronSpec       string `json:"cron_spec,omitempty"`
	Source         string `json:"-"`
	SyncConfigID   int64  `json:"-"`
}

type BatchImportResult struct {
	Total   int     `json:"total"`
	Added   int     `json:"added"`
	Skipped int     `json:"skipped"`
	NewIDs  []int64 `json:"new_ids,omitempty"`
}

func (d *DB) BatchAddDomains(items []DomainImportItem) (*BatchImportResult, error) {
	now := time.Now().UTC()
	res := &BatchImportResult{Total: len(items)}

	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	checkStmt, err := tx.Prepare("SELECT id FROM domains WHERE host = ?")
	if err != nil {
		return nil, err
	}
	defer checkStmt.Close()

	insertStmt, err := tx.Prepare(`
		INSERT INTO domains (host, port, check_ssl, check_domain, multi_host, hosts_list, is_pinned, notify_disabled, cron_spec, source, sync_config_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return nil, err
	}
	defer insertStmt.Close()

	for _, item := range items {
		host := strings.TrimSpace(item.Host)
		if host == "" {
			continue
		}
		port := strings.TrimSpace(item.Port)
		if port == "" {
			port = "443"
		}
		checkSSLInt := 1
		if item.CheckSSL != nil && !*item.CheckSSL {
			checkSSLInt = 0
		}
		checkDomInt := 0
		if item.CheckDomain {
			checkDomInt = 1
		}
		multiHostInt := 0
		if item.MultiHost {
			multiHostInt = 1
		}
		isPinnedInt := 0
		if item.IsPinned {
			isPinnedInt = 1
		}
		notifyDisabledInt := 0
		if item.NotifyDisabled {
			notifyDisabledInt = 1
		}

		var existingID int64
		err := checkStmt.QueryRow(host).Scan(&existingID)
		if err == nil {
			res.Skipped++
			continue
		}

		source := strings.TrimSpace(item.Source)
		if source == "" {
			source = "manual"
		}
		execRes, err := insertStmt.Exec(host, port, checkSSLInt, checkDomInt, multiHostInt, item.HostsList, isPinnedInt, notifyDisabledInt, strings.TrimSpace(item.CronSpec), source, item.SyncConfigID, now, now)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				res.Skipped++
				continue
			}
			return nil, err
		}

		newID, _ := execRes.LastInsertId()
		res.Added++
		res.NewIDs = append(res.NewIDs, newID)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return res, nil
}

// -------------------------------------------------------------
// DNS Providers & Dynamic Sync Configurations
// -------------------------------------------------------------

func (d *DB) ListDNSProviders() ([]DNSProviderAccount, error) {
	rows, err := d.db.Query(`SELECT id, name, provider_type, auth_key, auth_secret, extra, created_at, updated_at FROM dns_providers ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []DNSProviderAccount
	for rows.Next() {
		var p DNSProviderAccount
		if err := rows.Scan(&p.ID, &p.Name, &p.ProviderType, &p.AuthKey, &p.AuthSecret, &p.Extra, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	return list, nil
}

func (d *DB) GetDNSProviderByID(id int64) (*DNSProviderAccount, error) {
	var p DNSProviderAccount
	err := d.db.QueryRow(`SELECT id, name, provider_type, auth_key, auth_secret, extra, created_at, updated_at FROM dns_providers WHERE id = ?`, id).
		Scan(&p.ID, &p.Name, &p.ProviderType, &p.AuthKey, &p.AuthSecret, &p.Extra, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (d *DB) SaveDNSProvider(p *DNSProviderAccount) error {
	now := time.Now().UTC()
	if p.ID == 0 {
		res, err := d.db.Exec(`INSERT INTO dns_providers (name, provider_type, auth_key, auth_secret, extra, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			p.Name, p.ProviderType, p.AuthKey, p.AuthSecret, p.Extra, now, now)
		if err != nil {
			return err
		}
		p.ID, _ = res.LastInsertId()
		p.CreatedAt = now
		p.UpdatedAt = now
		return nil
	}

	_, err := d.db.Exec(`UPDATE dns_providers SET name = ?, provider_type = ?, auth_key = ?, auth_secret = ?, extra = ?, updated_at = ? WHERE id = ?`,
		p.Name, p.ProviderType, p.AuthKey, p.AuthSecret, p.Extra, now, p.ID)
	p.UpdatedAt = now
	return err
}

func (d *DB) DeleteDNSProvider(id int64) error {
	_, err := d.db.Exec(`DELETE FROM dns_providers WHERE id = ?`, id)
	return err
}

func (d *DB) ListDNSSyncConfigs() ([]DNSSyncConfig, error) {
	query := `
		SELECT c.id, c.provider_id, p.provider_type, p.name, c.domain, c.zone_id, c.blacklist, c.auto_sync, c.check_domain, c.default_port, c.is_disabled, c.cron_spec, c.delete_grace_hours, c.max_delete_percent, c.last_sync_at, c.last_sync_status, c.created_at, c.updated_at
		FROM dns_sync_configs c
		LEFT JOIN dns_providers p ON c.provider_id = p.id
		ORDER BY c.domain ASC`

	rows, err := d.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []DNSSyncConfig
	for rows.Next() {
		var item DNSSyncConfig
		var pType, pName sql.NullString
		var blacklistJSON string
		var autoSyncInt, checkDomInt, isDisabledInt int
		var lastSyncAt sql.NullTime

		if err := rows.Scan(&item.ID, &item.ProviderID, &pType, &pName, &item.Domain, &item.ZoneID, &blacklistJSON, &autoSyncInt, &checkDomInt, &item.DefaultPort, &isDisabledInt, &item.CronSpec, &item.DeleteGraceHours, &item.MaxDeletePercent, &lastSyncAt, &item.LastSyncStatus, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}

		item.ProviderType = pType.String
		item.ProviderName = pName.String
		item.AutoSync = autoSyncInt == 1
		item.CheckDomain = checkDomInt == 1
		item.IsDisabled = isDisabledInt == 1
		if lastSyncAt.Valid {
			item.LastSyncAt = &lastSyncAt.Time
		}

		_ = json.Unmarshal([]byte(blacklistJSON), &item.Blacklist)
		if item.Blacklist == nil {
			item.Blacklist = []string{}
		}

		list = append(list, item)
	}
	return list, nil
}

func (d *DB) GetDNSSyncConfigByID(id int64) (*DNSSyncConfig, error) {
	query := `
		SELECT c.id, c.provider_id, p.provider_type, p.name, c.domain, c.zone_id, c.blacklist, c.auto_sync, c.check_domain, c.default_port, c.is_disabled, c.cron_spec, c.delete_grace_hours, c.max_delete_percent, c.last_sync_at, c.last_sync_status, c.created_at, c.updated_at
		FROM dns_sync_configs c
		LEFT JOIN dns_providers p ON c.provider_id = p.id
		WHERE c.id = ?`

	var item DNSSyncConfig
	var pType, pName sql.NullString
	var blacklistJSON string
	var autoSyncInt, checkDomInt, isDisabledInt int
	var lastSyncAt sql.NullTime

	err := d.db.QueryRow(query, id).Scan(
		&item.ID, &item.ProviderID, &pType, &pName, &item.Domain, &item.ZoneID, &blacklistJSON, &autoSyncInt, &checkDomInt, &item.DefaultPort, &isDisabledInt, &item.CronSpec, &item.DeleteGraceHours, &item.MaxDeletePercent, &lastSyncAt, &item.LastSyncStatus, &item.CreatedAt, &item.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	item.ProviderType = pType.String
	item.ProviderName = pName.String
	item.AutoSync = autoSyncInt == 1
	item.CheckDomain = checkDomInt == 1
	item.IsDisabled = isDisabledInt == 1
	if lastSyncAt.Valid {
		item.LastSyncAt = &lastSyncAt.Time
	}

	_ = json.Unmarshal([]byte(blacklistJSON), &item.Blacklist)
	if item.Blacklist == nil {
		item.Blacklist = []string{}
	}

	return &item, nil
}

func (d *DB) GetDNSSyncConfigByDomain(domain string) (*DNSSyncConfig, error) {
	query := `
		SELECT c.id, c.provider_id, p.provider_type, p.name, c.domain, c.zone_id, c.blacklist, c.auto_sync, c.check_domain, c.default_port, c.is_disabled, c.cron_spec, c.delete_grace_hours, c.max_delete_percent, c.last_sync_at, c.last_sync_status, c.created_at, c.updated_at
		FROM dns_sync_configs c
		LEFT JOIN dns_providers p ON c.provider_id = p.id
		WHERE LOWER(c.domain) = LOWER(?) LIMIT 1`

	var item DNSSyncConfig
	var pType, pName sql.NullString
	var blacklistJSON string
	var autoSyncInt, checkDomInt, isDisabledInt int
	var lastSyncAt sql.NullTime

	err := d.db.QueryRow(query, strings.TrimSpace(domain)).Scan(
		&item.ID, &item.ProviderID, &pType, &pName, &item.Domain, &item.ZoneID, &blacklistJSON, &autoSyncInt, &checkDomInt, &item.DefaultPort, &isDisabledInt, &item.CronSpec, &item.DeleteGraceHours, &item.MaxDeletePercent, &lastSyncAt, &item.LastSyncStatus, &item.CreatedAt, &item.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	item.ProviderType = pType.String
	item.ProviderName = pName.String
	item.AutoSync = autoSyncInt == 1
	item.CheckDomain = checkDomInt == 1
	item.IsDisabled = isDisabledInt == 1
	if lastSyncAt.Valid {
		item.LastSyncAt = &lastSyncAt.Time
	}

	_ = json.Unmarshal([]byte(blacklistJSON), &item.Blacklist)
	if item.Blacklist == nil {
		item.Blacklist = []string{}
	}

	return &item, nil
}

func (d *DB) SaveDNSSyncConfig(c *DNSSyncConfig) error {
	now := time.Now().UTC()
	bBytes, _ := json.Marshal(c.Blacklist)
	if bBytes == nil {
		bBytes = []byte("[]")
	}
	autoSyncInt := 0
	if c.AutoSync {
		autoSyncInt = 1
	}
	checkDomInt := 0
	if c.CheckDomain {
		checkDomInt = 1
	}
	isDisabledInt := 0
	if c.IsDisabled {
		isDisabledInt = 1
	}
	if c.DefaultPort == "" {
		c.DefaultPort = "443"
	}
	if c.DeleteGraceHours <= 0 {
		c.DeleteGraceHours = 24
	}
	if c.MaxDeletePercent <= 0 {
		c.MaxDeletePercent = 50
	}

	normDom := strings.TrimRight(strings.ToLower(strings.TrimSpace(c.Domain)), ".")

	if c.ID == 0 {
		// Check existing domain
		var existingID int64
		err := d.db.QueryRow(`SELECT id FROM dns_sync_configs WHERE LOWER(domain) = LOWER(?)`, normDom).Scan(&existingID)
		if err == nil {
			c.ID = existingID
		}
	}

	if c.ID == 0 {
		res, err := d.db.Exec(`
			INSERT INTO dns_sync_configs (provider_id, domain, zone_id, blacklist, auto_sync, check_domain, default_port, is_disabled, cron_spec, delete_grace_hours, max_delete_percent, last_sync_status, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ProviderID, normDom, c.ZoneID, string(bBytes), autoSyncInt, checkDomInt, c.DefaultPort, isDisabledInt, strings.TrimSpace(c.CronSpec), c.DeleteGraceHours, c.MaxDeletePercent, c.LastSyncStatus, now, now)
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		c.CreatedAt = now
		c.UpdatedAt = now
		return d.AdoptOrphanDNSDomains(normDom, c.ID)
	}

	_, err := d.db.Exec(`
		UPDATE dns_sync_configs
		SET provider_id = ?, domain = ?, zone_id = ?, blacklist = ?, auto_sync = ?, check_domain = ?, default_port = ?, is_disabled = ?, cron_spec = ?, delete_grace_hours = ?, max_delete_percent = ?, updated_at = ?
		WHERE id = ?`,
		c.ProviderID, normDom, c.ZoneID, string(bBytes), autoSyncInt, checkDomInt, c.DefaultPort, isDisabledInt, strings.TrimSpace(c.CronSpec), c.DeleteGraceHours, c.MaxDeletePercent, now, c.ID)
	c.UpdatedAt = now
	if err != nil {
		return err
	}
	return d.AdoptOrphanDNSDomains(normDom, c.ID)
}

// AdoptOrphanDNSDomains reassigns sync-owned targets whose previous sync config was
// deleted. This avoids stale ownership when a domain is re-imported after migration.
func (d *DB) AdoptOrphanDNSDomains(apex string, configID int64) error {
	rows, err := d.db.Query(`SELECT id, host, sync_config_id FROM domains WHERE source = 'dns_sync'`)
	if err != nil {
		return err
	}
	type candidate struct {
		id           int64
		syncConfigID int64
	}
	var candidates []candidate
	for rows.Next() {
		var id, syncConfigID int64
		var host string
		if err := rows.Scan(&id, &host, &syncConfigID); err != nil {
			rows.Close()
			return err
		}
		if syncConfigID == configID || !strings.EqualFold(checker.GetApexDomain(host), apex) {
			continue
		}
		candidates = append(candidates, candidate{id: id, syncConfigID: syncConfigID})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, c := range candidates {
		var existing int64
		err := d.db.QueryRow(`SELECT id FROM dns_sync_configs WHERE id = ?`, c.syncConfigID).Scan(&existing)
		if err == sql.ErrNoRows {
			if _, err := d.db.Exec(`UPDATE domains SET sync_config_id = ?, updated_at = ? WHERE id = ?`, configID, time.Now().UTC(), c.id); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) SetApexCronSpec(domain, cronSpec string) error {
	normDom := strings.TrimRight(strings.ToLower(strings.TrimSpace(domain)), ".")
	if normDom == "" {
		return fmt.Errorf("domain cannot be empty")
	}
	cronSpec = strings.TrimSpace(cronSpec)
	now := time.Now().UTC()

	var existingID int64
	err := d.db.QueryRow(`SELECT id FROM dns_sync_configs WHERE LOWER(domain) = LOWER(?)`, normDom).Scan(&existingID)
	if err == sql.ErrNoRows {
		_, err = d.db.Exec(`
			INSERT INTO dns_sync_configs (provider_id, domain, zone_id, blacklist, auto_sync, check_domain, default_port, is_disabled, cron_spec, last_sync_status, created_at, updated_at)
			VALUES (0, ?, '', '[]', 0, 1, '443', 0, ?, '', ?, ?)`,
			normDom, cronSpec, now, now)
		return err
	}
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`UPDATE dns_sync_configs SET cron_spec = ?, updated_at = ? WHERE id = ?`, cronSpec, now, existingID)
	return err
}

func (d *DB) DeleteDNSSyncConfig(id int64) error {
	_, err := d.db.Exec(`DELETE FROM dns_sync_configs WHERE id = ?`, id)
	return err
}

func (d *DB) UpdateDNSSyncResult(id int64, status string, syncTime time.Time) error {
	_, err := d.db.Exec(`UPDATE dns_sync_configs SET last_sync_status = ?, last_sync_at = ?, updated_at = ? WHERE id = ?`,
		status, syncTime, time.Now().UTC(), id)
	return err
}

// In-app Notifications operations

type NotificationRecord struct {
	ID         int64     `json:"id"`
	Title      string    `json:"title"`
	Content    string    `json:"content"`
	Level      string    `json:"level"` // "critical", "warning", "notice", "info", "success"
	TargetHost string    `json:"target_host"`
	IsRead     bool      `json:"is_read"`
	CreatedAt  time.Time `json:"created_at"`
}

func (d *DB) AddNotification(title, content, level, targetHost string) (*NotificationRecord, error) {
	now := time.Now().UTC()
	if level == "" {
		level = "warning"
	}
	res, err := d.db.Exec(`
		INSERT INTO notifications (title, content, level, target_host, is_read, created_at)
		VALUES (?, ?, ?, ?, 0, ?)
	`, title, content, level, targetHost, now)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &NotificationRecord{
		ID:         id,
		Title:      title,
		Content:    content,
		Level:      level,
		TargetHost: targetHost,
		IsRead:     false,
		CreatedAt:  now,
	}, nil
}

func (d *DB) GetNotifications(limit, offset int, unreadOnly bool) ([]NotificationRecord, int, int, error) {
	var totalCount int
	var unreadCount int
	_ = d.db.QueryRow("SELECT COUNT(*) FROM notifications").Scan(&totalCount)
	_ = d.db.QueryRow("SELECT COUNT(*) FROM notifications WHERE is_read = 0").Scan(&unreadCount)

	query := "SELECT id, title, content, level, target_host, is_read, created_at FROM notifications"
	var args []interface{}
	if unreadOnly {
		query += " WHERE is_read = 0"
	}
	query += " ORDER BY created_at DESC"
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
		if offset > 0 {
			query += " OFFSET ?"
			args = append(args, offset)
		}
	}

	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()

	var list []NotificationRecord
	for rows.Next() {
		var n NotificationRecord
		var isReadInt int
		if err := rows.Scan(&n.ID, &n.Title, &n.Content, &n.Level, &n.TargetHost, &isReadInt, &n.CreatedAt); err != nil {
			return nil, 0, 0, err
		}
		n.IsRead = (isReadInt == 1)
		list = append(list, n)
	}
	return list, totalCount, unreadCount, rows.Err()
}

func (d *DB) MarkNotificationRead(id int64) error {
	_, err := d.db.Exec("UPDATE notifications SET is_read = 1 WHERE id = ?", id)
	return err
}

func (d *DB) MarkAllNotificationsRead() error {
	_, err := d.db.Exec("UPDATE notifications SET is_read = 1 WHERE is_read = 0")
	return err
}

func (d *DB) DeleteNotification(id int64) error {
	_, err := d.db.Exec("DELETE FROM notifications WHERE id = ?", id)
	return err
}

func (d *DB) ClearNotifications(readOnly bool) error {
	if readOnly {
		_, err := d.db.Exec("DELETE FROM notifications WHERE is_read = 1")
		return err
	}
	_, err := d.db.Exec("DELETE FROM notifications")
	return err
}

func (d *DB) GetUnreadNotificationCount() (int, error) {
	var count int
	err := d.db.QueryRow("SELECT COUNT(*) FROM notifications WHERE is_read = 0").Scan(&count)
	return count, err
}

// CheckHistory stores one check result row for trend and uptime history.
type CheckHistory struct {
	ID             int64     `json:"id"`
	DomainID       int64     `json:"domain_id"`
	SSLStatus      string    `json:"ssl_status"`
	SSLDaysLeft    int       `json:"ssl_days_left"`
	DomainStatus   string    `json:"domain_status"`
	DomainDaysLeft int       `json:"domain_days_left"`
	LatencyMs      int64     `json:"latency_ms"`
	CreatedAt      time.Time `json:"created_at"`
}

func (d *DB) AddCheckHistory(domainID int64, sslStatus string, sslDaysLeft int, domainStatus string, domainDaysLeft int, latencyMs int64) error {
	_, err := d.db.Exec(`
		INSERT INTO check_history (domain_id, ssl_status, ssl_days_left, domain_status, domain_days_left, latency_ms, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, domainID, sslStatus, sslDaysLeft, domainStatus, domainDaysLeft, latencyMs, time.Now().UTC())
	return err
}

func (d *DB) GetCheckHistory(domainID int64, limit int) ([]CheckHistory, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.db.Query(`
		SELECT id, domain_id, ssl_status, ssl_days_left, domain_status, domain_days_left, latency_ms, created_at
		FROM check_history
		WHERE domain_id = ?
		ORDER BY created_at DESC
		LIMIT ?
	`, domainID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []CheckHistory
	for rows.Next() {
		var h CheckHistory
		if err := rows.Scan(&h.ID, &h.DomainID, &h.SSLStatus, &h.SSLDaysLeft, &h.DomainStatus, &h.DomainDaysLeft, &h.LatencyMs, &h.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, h)
	}
	return list, rows.Err()
}

// PendingAlert is a persisted batch notification item.
type PendingAlert struct {
	Host            string    `json:"host"`
	CertFingerprint string    `json:"cert_fingerprint"`
	Messages        []string  `json:"messages"`
	Severity        string    `json:"severity"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (d *DB) UpsertPendingAlert(host, certFingerprint string, messages []string, severity string) error {
	raw, err := json.Marshal(messages)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	_, err = d.db.Exec(`
		INSERT INTO pending_alerts (host, cert_fingerprint, messages, severity, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(host) DO UPDATE SET
			cert_fingerprint = excluded.cert_fingerprint,
			messages = excluded.messages,
			severity = CASE
				WHEN ? IN ('critical','expired','error') THEN excluded.severity
				ELSE pending_alerts.severity
			END,
			updated_at = excluded.updated_at
	`, host, certFingerprint, string(raw), severity, now, severity)
	return err
}

func (d *DB) ListPendingAlerts() ([]PendingAlert, error) {
	rows, err := d.db.Query(`SELECT host, cert_fingerprint, messages, severity, updated_at FROM pending_alerts ORDER BY updated_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []PendingAlert
	for rows.Next() {
		var item PendingAlert
		var raw string
		if err := rows.Scan(&item.Host, &item.CertFingerprint, &raw, &item.Severity, &item.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(raw), &item.Messages)
		list = append(list, item)
	}
	return list, rows.Err()
}

func (d *DB) CountPendingAlerts() int {
	var count int
	_ = d.db.QueryRow("SELECT COUNT(*) FROM pending_alerts").Scan(&count)
	return count
}

func (d *DB) DeletePendingAlerts(hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare("DELETE FROM pending_alerts WHERE host = ?")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, host := range hosts {
		if _, err := stmt.Exec(host); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// OutboxNotification stores a failed external notification awaiting retry.
type OutboxNotification struct {
	ID          int64     `json:"id"`
	Title       string    `json:"title"`
	Content     string    `json:"content"`
	Severity    string    `json:"severity"`
	Host        string    `json:"host"`
	Attempts    int       `json:"attempts"`
	NextRetryAt time.Time `json:"next_retry_at"`
	LastError   string    `json:"last_error"`
	CreatedAt   time.Time `json:"created_at"`
}

func (d *DB) EnqueueOutbox(title, content, severity, host, lastError string) error {
	now := time.Now().UTC()
	_, err := d.db.Exec(`
		INSERT INTO notification_outbox (title, content, severity, host, attempts, next_retry_at, last_error, created_at)
		VALUES (?, ?, ?, ?, 1, ?, ?, ?)
	`, title, content, severity, host, now.Add(time.Minute), lastError, now)
	return err
}

func (d *DB) ListDueOutbox(now time.Time, limit int) ([]OutboxNotification, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.db.Query(`
		SELECT id, title, content, severity, host, attempts, next_retry_at, last_error, created_at
		FROM notification_outbox
		WHERE next_retry_at <= ?
		ORDER BY next_retry_at ASC
		LIMIT ?
	`, now.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []OutboxNotification
	for rows.Next() {
		var o OutboxNotification
		if err := rows.Scan(&o.ID, &o.Title, &o.Content, &o.Severity, &o.Host, &o.Attempts, &o.NextRetryAt, &o.LastError, &o.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, o)
	}
	return list, rows.Err()
}

func (d *DB) UpdateOutboxRetry(id int64, attempts int, nextRetry time.Time, lastError string) error {
	_, err := d.db.Exec(`UPDATE notification_outbox SET attempts = ?, next_retry_at = ?, last_error = ? WHERE id = ?`, attempts, nextRetry.UTC(), lastError, id)
	return err
}

func (d *DB) DeleteOutbox(id int64) error {
	_, err := d.db.Exec(`DELETE FROM notification_outbox WHERE id = ?`, id)
	return err
}

// AuditLog records mutating API operations for later traceability.
type AuditLog struct {
	ID        int64     `json:"id"`
	IP        string    `json:"ip"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Status    int       `json:"status"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

func (d *DB) AddAuditLog(ip, method, path string, status int, detail string) {
	_, _ = d.db.Exec(`
		INSERT INTO audit_logs (ip, method, path, status, detail, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, ip, method, path, status, detail, time.Now().UTC())
}

// PruneOldData removes history, notifications and audit rows older than the configured retention windows.
func (d *DB) PruneOldData(historyRetentionDays, notificationRetentionDays int) error {
	now := time.Now().UTC()
	if historyRetentionDays > 0 {
		_, _ = d.db.Exec("DELETE FROM check_history WHERE created_at < ?", now.AddDate(0, 0, -historyRetentionDays))
	}
	if notificationRetentionDays > 0 {
		_, _ = d.db.Exec("DELETE FROM notifications WHERE created_at < ?", now.AddDate(0, 0, -notificationRetentionDays))
	}
	_, _ = d.db.Exec("DELETE FROM audit_logs WHERE created_at < ?", now.AddDate(0, 0, -90))
	return nil
}

// Ping verifies database connectivity.
func (d *DB) Ping() error { return d.db.Ping() }

// UpdateDomainSyncOwner assigns sync ownership to a domain.
func (d *DB) UpdateDomainSyncOwner(id int64, source string, syncConfigID int64) error {
	_, err := d.db.Exec("UPDATE domains SET source = ?, sync_config_id = ?, updated_at = ? WHERE id = ?", source, syncConfigID, time.Now().UTC(), id)
	return err
}

// MarkDomainSyncPending marks a sync-owned domain as missing from DNS.
func (d *DB) MarkDomainSyncPending(id int64, missingSince time.Time, count int) error {
	_, err := d.db.Exec(`UPDATE domains SET sync_pending_delete = 1, sync_missing_since = ?, sync_missing_count = ?, updated_at = ? WHERE id = ?`,
		missingSince.UTC(), count, time.Now().UTC(), id)
	return err
}

// ClearDomainSyncPending restores a pending-delete domain.
func (d *DB) ClearDomainSyncPending(id int64) error {
	_, err := d.db.Exec(`UPDATE domains SET sync_pending_delete = 0, sync_missing_since = NULL, sync_missing_count = 0, updated_at = ? WHERE id = ?`,
		time.Now().UTC(), id)
	return err
}

// UpdateDomainRenewal stores platform renewal detection results.
func (d *DB) UpdateDomainRenewal(id int64, platform, mode, source string, manual bool, failureAlertDays int, detectedAt *time.Time, meta, renewalError string) error {
	manualInt := 0
	if manual {
		manualInt = 1
	}
	_, err := d.db.Exec(`
		UPDATE domains
		SET renewal_platform = ?, renewal_mode = ?, renewal_source = ?, renewal_manual = ?,
		    renewal_failure_alert_days = ?, renewal_detected_at = ?, renewal_meta = ?, renewal_error = ?, updated_at = ?
		WHERE id = ?
	`, platform, mode, source, manualInt, failureAlertDays, detectedAt, meta, renewalError, time.Now().UTC(), id)
	return err
}

// DNSSyncRun records one sync execution.
type DNSSyncRun struct {
	ID            int64      `json:"id"`
	ConfigID      int64      `json:"config_id"`
	TriggerSource string     `json:"trigger_source"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	Status        string     `json:"status"`
	Fetched       int        `json:"fetched"`
	Allowed       int        `json:"allowed"`
	Blocked       int        `json:"blocked"`
	Added         int        `json:"added"`
	PendingDelete int        `json:"pending_delete"`
	Restored      int        `json:"restored"`
	Deleted       int        `json:"deleted"`
	Message       string     `json:"message"`
	Error         string     `json:"error"`
}

type DNSSyncChange struct {
	ID        int64     `json:"id"`
	RunID     int64     `json:"run_id"`
	ConfigID  int64     `json:"config_id"`
	DomainID  int64     `json:"domain_id"`
	Host      string    `json:"host"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

func (d *DB) CreateDNSSyncRun(configID int64, trigger string) (int64, error) {
	res, err := d.db.Exec(`INSERT INTO dns_sync_runs (config_id, trigger_source, started_at, status) VALUES (?, ?, ?, 'running')`,
		configID, trigger, time.Now().UTC())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *DB) FinishDNSSyncRun(runID int64, status, message, errorMsg string, fetched, allowed, blocked, added, pendingDelete, restored, deleted int) error {
	if runID <= 0 {
		return nil
	}
	_, err := d.db.Exec(`
		UPDATE dns_sync_runs
		SET finished_at = ?, status = ?, message = ?, error = ?, fetched = ?, allowed = ?, blocked = ?, added = ?, pending_delete = ?, restored = ?, deleted = ?
		WHERE id = ?
	`, time.Now().UTC(), status, message, errorMsg, fetched, allowed, blocked, added, pendingDelete, restored, deleted, runID)
	return err
}

func (d *DB) AddDNSSyncChange(runID, configID, domainID int64, host, action, reason string) {
	_, _ = d.db.Exec(`INSERT INTO dns_sync_changes (run_id, config_id, domain_id, host, action, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		runID, configID, domainID, host, action, reason, time.Now().UTC())
}

func (d *DB) ListDNSSyncRuns(configID int64, limit int) ([]DNSSyncRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT id, config_id, trigger_source, started_at, finished_at, status, fetched, allowed, blocked, added, pending_delete, restored, deleted, message, error FROM dns_sync_runs`
	args := []interface{}{}
	if configID > 0 {
		query += ` WHERE config_id = ?`
		args = append(args, configID)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []DNSSyncRun
	for rows.Next() {
		var r DNSSyncRun
		var finishedAt sql.NullTime
		if err := rows.Scan(&r.ID, &r.ConfigID, &r.TriggerSource, &r.StartedAt, &finishedAt, &r.Status, &r.Fetched, &r.Allowed, &r.Blocked, &r.Added, &r.PendingDelete, &r.Restored, &r.Deleted, &r.Message, &r.Error); err != nil {
			return nil, err
		}
		if finishedAt.Valid {
			r.FinishedAt = &finishedAt.Time
		}
		list = append(list, r)
	}
	return list, rows.Err()
}

func (d *DB) ListDNSSyncChanges(runID int64) ([]DNSSyncChange, error) {
	rows, err := d.db.Query(`SELECT id, run_id, config_id, domain_id, host, action, reason, created_at FROM dns_sync_changes WHERE run_id = ? ORDER BY id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []DNSSyncChange
	for rows.Next() {
		var c DNSSyncChange
		if err := rows.Scan(&c.ID, &c.RunID, &c.ConfigID, &c.DomainID, &c.Host, &c.Action, &c.Reason, &c.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, c)
	}
	return list, rows.Err()
}

// UpdateDomainPlatform stores hosting/DNS platform detection or manual override.
func (d *DB) UpdateDomainPlatform(id int64, name, source, detail string, manual bool, detectedAt *time.Time) error {
	manualInt := 0
	if manual {
		manualInt = 1
	}
	_, err := d.db.Exec(`
		UPDATE domains
		SET platform_name = ?, platform_source = ?, platform_detail = ?, platform_manual = ?, platform_detected_at = ?, updated_at = ?
		WHERE id = ?
	`, name, source, detail, manualInt, detectedAt, time.Now().UTC(), id)
	return err
}

// UpdateDomainNS stores the NS provider detected for the target's apex domain.
func (d *DB) UpdateDomainNS(id int64, provider, detail string, detectedAt *time.Time) error {
	_, err := d.db.Exec(`
		UPDATE domains
		SET ns_provider = ?, ns_detail = ?, ns_detected_at = ?, updated_at = ?
		WHERE id = ?
	`, provider, detail, detectedAt, time.Now().UTC(), id)
	return err
}
