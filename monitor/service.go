package monitor

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"argus/checker"
	"argus/db"
	"argus/dns_provider"
	"argus/hostinfo"
	"argus/notifier"
	"argus/renewal"
)

const defaultCheckConcurrency = 10

// Metrics tracks lightweight runtime counters exposed via /metrics.
type Metrics struct {
	ChecksTotal          atomic.Int64
	ChecksFailed         atomic.Int64
	NotificationFailures atomic.Int64
	StartedAt            time.Time
}

type Service struct {
	db            *db.DB
	version       string
	getNotifier   func(panelURL string) *notifier.Notifier
	broadcast     func(event string, data interface{})
	checkSem      chan struct{}
	inflightMu    sync.Mutex
	inflight      map[string]chan struct{}
	wakeScheduler chan struct{}
	metrics       *Metrics
	wg            sync.WaitGroup
}

// Wait blocks until tracked background tasks exit after context cancellation.
func (s *Service) Wait() { s.wg.Wait() }

func NewService(database *db.DB, version string, getNotifier func(panelURL string) *notifier.Notifier, broadcast func(event string, data interface{})) *Service {
	if broadcast == nil {
		broadcast = func(string, interface{}) {}
	}
	return &Service{
		db:            database,
		version:       version,
		getNotifier:   getNotifier,
		broadcast:     broadcast,
		checkSem:      make(chan struct{}, defaultCheckConcurrency),
		inflight:      make(map[string]chan struct{}),
		wakeScheduler: make(chan struct{}, 1),
		metrics:       &Metrics{StartedAt: time.Now()},
	}
}

func (s *Service) Metrics() *Metrics { return s.metrics }

// WakeScheduler asks the scheduler to re-read configuration promptly.
func (s *Service) WakeScheduler() {
	select {
	case s.wakeScheduler <- struct{}{}:
	default:
	}
}

// CheckDomain checks one target with bounded concurrency and per-target singleflight.
func (s *Service) CheckDomain(ctx context.Context, dom *db.Domain) (*db.Domain, error) {
	if dom != nil && dom.SyncPendingDelete {
		return dom, nil
	}
	select {
	case s.checkSem <- struct{}{}:
		defer func() { <-s.checkSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	key := dom.Host + ":" + dom.Port
	s.inflightMu.Lock()
	if existing, busy := s.inflight[key]; busy {
		s.inflightMu.Unlock()
		select {
		case <-existing:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if dom.ID > 0 {
			return s.db.GetDomainByID(dom.ID)
		}
		return dom, nil
	}
	done := make(chan struct{})
	s.inflight[key] = done
	s.inflightMu.Unlock()
	defer func() {
		close(done)
		s.inflightMu.Lock()
		delete(s.inflight, key)
		s.inflightMu.Unlock()
	}()

	return s.checkDomain(ctx, dom)
}

func (s *Service) checkDomain(ctx context.Context, dom *db.Domain) (*db.Domain, error) {
	started := time.Now()
	s.metrics.ChecksTotal.Add(1)

	// Record-only / non-web targets (private resolution, auth/verification records,
	// SMTP/mail hosts and non-web CNAME links) are skipped without probing.
	if skip, reason := classifySkippedTarget(ctx, dom); skip {
		err := s.db.UpdateDomainCheckResultWithCert(
			dom.ID, 0, nil, "", "skipped", "", "", "", "",
			false, nil, "", "", "",
			0, nil, "skipped", "",
		)
		if err != nil {
			s.metrics.ChecksFailed.Add(1)
			return nil, err
		}
		_ = s.db.AddCheckHistory(dom.ID, "skipped", 0, "skipped", 0, time.Since(started).Milliseconds())
		_ = s.db.DeletePendingAlerts([]string{dom.Host})
		log.Printf("[Argus] 目标 %s %s", dom.Host, reason)
		updated, _ := s.db.GetDomainByID(dom.ID)
		s.broadcast("domain_updated", map[string]interface{}{"id": dom.ID, "host": dom.Host})
		return updated, nil
	}

	timeoutStr := s.db.GetSetting("timeout", "10s")
	timeout, err := time.ParseDuration(timeoutStr)
	if err != nil || timeout <= 0 {
		timeout = 10 * time.Second
	}

	tiersList := parseAlertThresholds(s.db.GetSetting("alert_thresholds", "30,15,10,7,5,3,1"))
	maxTier := 30
	if len(tiersList) > 0 {
		maxTier = tiersList[0]
	}

	sslStatus := "skipped"
	sslError := ""
	sslDaysLeft := 0
	sslIssuer := ""
	sslDetails := ""
	sslCertFingerprint := ""
	sslCertInfo := ""
	var sslExpiresAt *time.Time

	if dom.CheckSSL {
		sslStatus = "healthy"
		var nodes []checker.HostNodeConfig

		if dom.MultiHost && strings.TrimSpace(dom.HostsList) != "" {
			nodes = checker.ParseHostsList(dom.HostsList)
		} else if s.db.GetSetting("auto_multi_ip", "false") == "true" {
			if resolved := resolveHostNodes(ctx, dom.Host); len(resolved) > 1 {
				nodes = resolved
			}
		}

		if len(nodes) > 0 {
			agg := s.checkNodes(ctx, dom, nodes, timeout, maxTier)
			sslDaysLeft = agg.DaysLeft
			sslExpiresAt = agg.ExpiresAt
			sslIssuer = agg.Issuer
			sslStatus = agg.Status
			sslError = agg.Error
			sslDetails = agg.Details
			sslCertFingerprint = agg.Fingerprint
			sslCertInfo = agg.CertInfo
		} else {
			res := s.checkSSL(ctx, dom.Host, dom.Host, dom.Port, timeout, maxTier)
			sslDaysLeft = res.DaysLeft
			sslIssuer = res.Issuer
			sslCertFingerprint = res.Fingerprint
			if certInfo := res.ToCertInfo(); certInfo != nil {
				if b, err := json.Marshal(certInfo); err == nil {
					sslCertInfo = string(b)
				}
			}
			if res.Error != nil {
				sslStatus = "error"
				sslError = res.Error.Error()
			} else {
				sslExpiresAt = &res.ExpiresAt
				sslStatus = statusForDays(res.IsExpired, res.DaysLeft, maxTier)
			}
		}

		// Preserve last known certificate metadata on transient errors.
		if sslStatus == "error" {
			if sslCertFingerprint == "" && dom.SSLCertFingerprint != "" {
				sslCertFingerprint = dom.SSLCertFingerprint
			}
			if sslCertInfo == "" && dom.SSLCertInfo != "" {
				sslCertInfo = dom.SSLCertInfo
			}
			if sslDaysLeft == 0 && dom.SSLDaysLeft != 0 {
				sslDaysLeft = dom.SSLDaysLeft
			}
			if sslExpiresAt == nil && dom.SSLExpiresAt != nil {
				sslExpiresAt = dom.SSLExpiresAt
			}
			if sslIssuer == "" && dom.SSLIssuer != "" {
				sslIssuer = dom.SSLIssuer
			}
		} else if sslCertFingerprint == "" && dom.SSLCertFingerprint != "" {
			sslCertFingerprint = dom.SSLCertFingerprint
			if sslCertInfo == "" {
				sslCertInfo = dom.SSLCertInfo
			}
		}
	}

	// Domain expiration check
	var domainExpiresAt *time.Time
	domainStatus := "skipped"
	domainError := ""
	domainDaysLeft := 0

	if dom.CheckDomain {
		dRes := checker.CheckDomain(dom.Host, timeout)
		for attempt := 1; attempt <= maxTransientRetries && dRes.Error != nil && ctx.Err() == nil && isTransientCheckError(dRes.Error); attempt++ {
			timer := time.NewTimer(transientRetryDelay(attempt))
			select {
			case <-ctx.Done():
				timer.Stop()
				attempt = maxTransientRetries
			case <-timer.C:
			}
			if ctx.Err() != nil {
				break
			}
			dRes = checker.CheckDomain(dom.Host, timeout)
		}
		if dRes.Error != nil {
			if dom.DomainExpiresAt != nil && !dom.DomainExpiresAt.IsZero() {
				domainExpiresAt = dom.DomainExpiresAt
				domainDaysLeft, domainStatus = checker.EvaluateDomainStatus(*dom.DomainExpiresAt, maxTier)
				domainError = dom.DomainError
				log.Printf("[Argus] 目标 %s 域名过期检测失败: %v, 保留原到期时间 %s (剩余 %d 天, 状态: %s)",
					dom.Host, dRes.Error, dom.DomainExpiresAt.Format("2006-01-02"), domainDaysLeft, domainStatus)
			} else {
				domainStatus = "error"
				domainError = dRes.Error.Error()
			}
		} else {
			domainExpiresAt = &dRes.ExpiresAt
			domainDaysLeft, domainStatus = checker.EvaluateDomainStatus(dRes.ExpiresAt, maxTier)
			domainError = ""
		}
	}

	// Certificate change detection
	certChanged := false
	certChangedAt := dom.SSLCertChangedAt
	prevFP := dom.SSLPrevFingerprint
	prevIssuer := dom.SSLPrevIssuer
	prevSerial := dom.SSLPrevSerial
	nearRenewalWindow := dom.SSLDaysLeft <= maxTier && dom.SSLDaysLeft >= -1
	if sslStatus != "error" && !nearRenewalWindow && dom.SSLCertFingerprint != "" && sslCertFingerprint != "" && dom.SSLCertFingerprint != sslCertFingerprint {
		certChanged = true
		now := time.Now().UTC()
		certChangedAt = &now
		prevFP = dom.SSLCertFingerprint
		prevIssuer = dom.SSLIssuer
		prevSerial = extractSerial(dom.SSLCertInfo)
	}

	err = s.db.UpdateDomainCheckResultWithCert(
		dom.ID,
		sslDaysLeft, sslExpiresAt, sslIssuer, sslStatus, sslError, sslDetails, sslCertFingerprint, sslCertInfo,
		certChanged, certChangedAt, prevFP, prevIssuer, prevSerial,
		domainDaysLeft, domainExpiresAt, domainStatus, domainError,
	)
	if err != nil {
		s.metrics.ChecksFailed.Add(1)
		return nil, err
	}

	latency := time.Since(started).Milliseconds()
	_ = s.db.AddCheckHistory(dom.ID, sslStatus, sslDaysLeft, domainStatus, domainDaysLeft, latency)

	updated, err := s.db.GetDomainByID(dom.ID)
	if err == nil && updated != nil {
		// Detect the hosting platform first so renewal inspection can pick the matching provider credential.
		s.detectPlatformIfNeeded(ctx, updated)
		if refreshed, rerr := s.db.GetDomainByID(dom.ID); rerr == nil && refreshed != nil {
			updated = refreshed
		}
		s.detectRenewalIfNeeded(ctx, updated)
		if refreshed, rerr := s.db.GetDomainByID(dom.ID); rerr == nil && refreshed != nil {
			updated = refreshed
		}
		s.broadcast("domain_updated", map[string]interface{}{"id": updated.ID, "host": updated.Host})
	}
	return updated, err
}

func (s *Service) detectRenewalIfNeeded(ctx context.Context, dom *db.Domain) {
	if dom == nil || dom.RenewalManual {
		return
	}
	// Cache only successful detections for 24h; empty or failed attempts retry on every check.
	if dom.RenewalMode != "" && dom.RenewalDetectedAt != nil && time.Since(*dom.RenewalDetectedAt) < 24*time.Hour {
		return
	}
	apex := strings.ToLower(checker.GetApexDomain(dom.Host))
	if apex == "" {
		apex = strings.ToLower(dom.Host)
	}
	hint := renewalHintForDomain(dom)
	var creds []renewal.Credential
	seen := make(map[string]bool)
	addCred := func(providerType, key, secret, zoneID string) {
		pt := strings.ToLower(strings.TrimSpace(providerType))
		if pt == "" || strings.TrimSpace(key) == "" {
			return
		}
		sig := pt + "|" + key + "|" + secret + "|" + zoneID
		if seen[sig] {
			return
		}
		seen[sig] = true
		creds = append(creds, renewal.Credential{ProviderType: pt, AuthKey: key, AuthSecret: secret, ZoneID: zoneID})
	}
	// addProvider reuses DNS provider credentials. Explicit credentials for a supported
	// renewal platform are always tried; DNS-only credentials (tencent/aliyun) are only
	// cross-mapped when the detected platform matches, and their DNS zone ID is not reused.
	addProvider := func(providerType, key, secret, zoneID string) {
		pt := strings.ToLower(strings.TrimSpace(providerType))
		switch pt {
		case "cloudflare":
			addCred("cloudflare", key, secret, zoneID)
		case "aliyun_esa":
			addCred("aliyun_esa", key, secret, zoneID)
		case "edgeone":
			addCred("edgeone", key, secret, zoneID)
		case "aliyun":
			if hint == "aliyun_esa" {
				addCred("aliyun_esa", key, secret, "")
			}
		case "tencent":
			if hint == "edgeone" {
				addCred("edgeone", key, secret, "")
			}
		}
	}
	if configs, err := s.db.ListDNSSyncConfigs(); err == nil {
		for _, c := range configs {
			if c.ProviderID <= 0 || !strings.EqualFold(strings.TrimRight(strings.ToLower(c.Domain), "."), apex) {
				continue
			}
			if p, perr := s.db.GetDNSProviderByID(c.ProviderID); perr == nil && p != nil {
				addProvider(p.ProviderType, p.AuthKey, p.AuthSecret, c.ZoneID)
			}
		}
	}
	if providers, err := s.db.ListDNSProviders(); err == nil {
		for _, p := range providers {
			addProvider(p.ProviderType, p.AuthKey, p.AuthSecret, "")
		}
	}

	creds = prioritizeRenewalCreds(creds, hint)
	det, detectErr := renewal.Detect(ctx, dom.Host, dom.Port, creds)
	now := time.Now().UTC()
	if detectErr != nil && renewal.IsPermissionError(detectErr) {
		errPlatform := renewal.PermissionErrorPlatform(detectErr)
		// Ignore permission errors from a platform unrelated to the detected hosting platform.
		if hint == "" || errPlatform == "" || hint == errPlatform {
			_ = s.db.UpdateDomainRenewal(dom.ID, "", "", renewal.SourceAPI, false, 0, &now, "", detectErr.Error())
			return
		}
	}
	if det.Mode != "" {
		_ = s.db.UpdateDomainRenewal(dom.ID, det.Platform, det.Mode, det.Source, false, det.FailureAlertDays, &now, det.MetaJSON(), "")
		return
	}
	// Cache empty detection attempt and clear stale platform labels.
	_ = s.db.UpdateDomainRenewal(dom.ID, "", "", "", false, 0, &now, "", "")
}

func renewalHintForDomain(dom *db.Domain) string {
	if dom == nil {
		return ""
	}
	if hint := renewalPlatformHint(dom.PlatformName); hint != "" {
		return hint
	}
	return renewalPlatformHint(dom.NSProvider)
}

// prioritizeRenewalCreds puts credentials matching the authoritative platform first,
// so a host served by one platform is not misdetected via another platform's certificate.
func prioritizeRenewalCreds(creds []renewal.Credential, hint string) []renewal.Credential {
	if hint == "" {
		return creds
	}
	preferred := make([]renewal.Credential, 0, len(creds))
	others := make([]renewal.Credential, 0, len(creds))
	for _, cred := range creds {
		if strings.EqualFold(cred.ProviderType, hint) {
			preferred = append(preferred, cred)
		} else {
			others = append(others, cred)
		}
	}
	return append(preferred, others...)
}

func renewalPlatformHint(platformName string) string {
	name := strings.ToLower(strings.TrimSpace(platformName))
	switch {
	case strings.Contains(name, "edgeone"):
		return "edgeone"
	case strings.Contains(name, "esa"):
		return "aliyun_esa"
	case strings.Contains(name, "cloudflare"):
		return "cloudflare"
	default:
		return ""
	}
}

func (s *Service) detectPlatformIfNeeded(ctx context.Context, dom *db.Domain) {
	// Detection follows the target's own inspection cadence. A manual platform lock
	// only protects the hosting platform value; NS detection keeps running.
	if dom == nil {
		return
	}
	now := time.Now().UTC()
	if !dom.PlatformManual {
		apex := strings.ToLower(checker.GetApexDomain(dom.Host))
		if apex == "" {
			apex = strings.ToLower(dom.Host)
		}
		providerName := ""
		if configs, err := s.db.ListDNSSyncConfigs(); err == nil {
			for _, c := range configs {
				if c.ProviderID <= 0 || !strings.EqualFold(strings.TrimRight(strings.ToLower(c.Domain), "."), apex) {
					continue
				}
				if p, perr := s.db.GetDNSProviderByID(c.ProviderID); perr == nil && p != nil {
					providerName = providerTypeDisplayName(p.ProviderType)
					break
				}
			}
		}
		res := hostinfo.Detect(ctx, dom.Host, dom.Port, providerName)
		_ = s.db.UpdateDomainPlatform(dom.ID, res.Name, res.Source, res.Detail, false, &now)
	}
	nsRes := hostinfo.DetectNS(ctx, dom.Host)
	_ = s.db.UpdateDomainNS(dom.ID, nsRes.Name, nsRes.Detail, &now)
}

func providerTypeDisplayName(providerType string) string {
	for _, meta := range dns_provider.ListProviders() {
		if strings.EqualFold(meta.Type, providerType) {
			return meta.Name
		}
	}
	return providerType
}

func statusForDays(expired bool, daysLeft, maxTier int) string {
	if expired || daysLeft < 0 {
		return "expired"
	}
	switch {
	case daysLeft <= 3:
		return "critical"
	case daysLeft <= 7:
		return "warning"
	case daysLeft <= 15:
		return "notice"
	case daysLeft <= maxTier:
		return "info"
	default:
		return "healthy"
	}
}

func extractSerial(certInfo string) string {
	var info checker.SSLCertInfo
	if json.Unmarshal([]byte(certInfo), &info) == nil {
		return info.SerialNumber
	}
	return ""
}

func resolveHostNodes(ctx context.Context, host string) []checker.HostNodeConfig {
	if net.ParseIP(host) != nil {
		return nil
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lctx, host)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(addrs))
	var nodes []checker.HostNodeConfig
	for _, addr := range addrs {
		ip := addr.IP.String()
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		typ := "A"
		if addr.IP.To4() == nil {
			typ = "AAAA"
		}
		nodes = append(nodes, checker.HostNodeConfig{Type: typ, Address: ip})
	}
	return nodes
}

// WaitIdle waits until all in-flight checks finish or the context expires.
func (s *Service) WaitIdle(ctx context.Context) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.inflightMu.Lock()
		n := len(s.inflight)
		s.inflightMu.Unlock()
		if n == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
