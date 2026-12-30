package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"argus/checker"
	"argus/db"
	"argus/hostinfo"
	"argus/notifier"
	"argus/renewal"
)

func parseAlertThresholds(raw string) []int {
	parts := strings.Split(raw, ",")
	seen := make(map[int]bool)
	var list []int
	for _, p := range parts {
		val, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil && val > 0 && !seen[val] {
			seen[val] = true
			list = append(list, val)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i] > list[j] })
	if len(list) == 0 {
		return []int{30, 15, 10, 7, 5, 3, 1}
	}
	return list
}

func matchAlertTier(daysLeft int, tiers []int) int {
	if len(tiers) == 0 {
		return 0
	}
	if daysLeft <= 0 {
		return -1
	}
	matched := 0
	for _, t := range tiers {
		if daysLeft <= t {
			matched = t
		}
	}
	return matched
}

func evaluateTargetAlert(status string, daysLeft int, lastTier int, lastAlertAt *time.Time, ruleMode string, tiers []int, now time.Time) (bool, int, *time.Time, string) {
	if status == "healthy" || status == "skipped" {
		return false, 0, nil, ""
	}
	if status == "error" {
		if ruleMode == "daily" {
			if lastAlertAt == nil || now.Sub(*lastAlertAt) >= 20*time.Hour || now.Format("2006-01-02") != lastAlertAt.Format("2006-01-02") {
				return true, -99, &now, "检测失败"
			}
			return false, -99, lastAlertAt, ""
		}
		if lastTier != -99 {
			return true, -99, &now, "检测失败"
		}
		return false, -99, lastAlertAt, ""
	}
	if status == "expired" || daysLeft <= 0 {
		if ruleMode == "daily" {
			if lastAlertAt == nil || now.Sub(*lastAlertAt) >= 20*time.Hour || now.Format("2006-01-02") != lastAlertAt.Format("2006-01-02") {
				return true, -1, &now, "已失效过期"
			}
			return false, -1, lastAlertAt, ""
		}
		if lastTier != -1 {
			return true, -1, &now, "已失效过期"
		}
		return false, -1, lastAlertAt, ""
	}
	currTier := matchAlertTier(daysLeft, tiers)
	if currTier == 0 {
		return false, 0, nil, ""
	}
	var tierLabel string
	if currTier <= 3 {
		tierLabel = fmt.Sprintf("红色紧急告警 (<=%d天)", currTier)
	} else if currTier <= 7 {
		tierLabel = fmt.Sprintf("橙色警告 (<=%d天)", currTier)
	} else {
		tierLabel = fmt.Sprintf("%d天临期提醒", currTier)
	}
	if lastTier > 0 && currTier > lastTier {
		return false, currTier, lastAlertAt, ""
	}
	if ruleMode != "daily" {
		if lastTier == 0 || currTier < lastTier {
			return true, currTier, &now, tierLabel
		}
		return false, currTier, lastAlertAt, ""
	}
	if lastAlertAt == nil || now.Sub(*lastAlertAt) >= 20*time.Hour || now.Format("2006-01-02") != lastAlertAt.Format("2006-01-02") {
		return true, currTier, &now, tierLabel
	}
	return false, currTier, lastAlertAt, ""
}

func (s *Service) extractTargetAlertMessages(updated *db.Domain, includeSSL bool, sslLabel string, includeDomain bool, domainLabel string) (string, []string) {
	levelWeight := map[string]int{
		"expired":  100,
		"critical": 90,
		"warning":  80,
		"error":    70,
		"notice":   60,
		"info":     50,
		"healthy":  10,
	}
	currentWeight := 0
	worstLevel := ""
	updateLevel := func(lvl string) {
		w := levelWeight[lvl]
		if w > currentWeight {
			currentWeight = w
			if lvl == "expired" || lvl == "critical" || lvl == "error" {
				worstLevel = "critical"
			} else {
				worstLevel = lvl
			}
		}
	}
	var messages []string

	if includeSSL && updated.CheckSSL {
		alertedFingerprints := make([]string, 0, 2)
		addAlertFP := func(fp string) {
			if fp == "" {
				return
			}
			for _, existing := range alertedFingerprints {
				if existing == fp {
					return
				}
			}
			alertedFingerprints = append(alertedFingerprints, fp)
		}

		if updated.SSLDetails != "" {
			var nodes []checker.NodeResult
			_ = json.Unmarshal([]byte(updated.SSLDetails), &nodes)
			for _, n := range nodes {
				if n.Status != "healthy" {
					updateLevel(n.Status)
					addAlertFP(n.Fingerprint)
					label := n.Node
					if n.Alias != "" {
						label = fmt.Sprintf("%s (%s)", n.Node, n.Alias)
					}
					expStr := ""
					if n.ExpiresAt != nil {
						expStr = n.ExpiresAt.Format("2006-01-02")
					}
					if n.Status == "error" {
						messages = append(messages, fmt.Sprintf("- SSL 节点 [%s] 检测失败: %s", label, n.Error))
					} else if n.Status == "expired" {
						messages = append(messages, fmt.Sprintf("- SSL 节点 [%s] 严重过期: 证书已失效！", label))
					} else {
						messages = append(messages, fmt.Sprintf("- SSL 节点 [%s] %s: 剩余 %d 天 (到期: %s, 颁发者: %s)",
							label, sslLabel, n.DaysLeft, expStr, n.Issuer))
					}
				}
			}
		} else {
			if updated.SSLStatus != "healthy" && updated.SSLStatus != "skipped" {
				updateLevel(updated.SSLStatus)
				addAlertFP(updated.SSLCertFingerprint)
				expStr := ""
				if updated.SSLExpiresAt != nil {
					expStr = updated.SSLExpiresAt.Format("2006-01-02")
				}
				if updated.SSLStatus == "error" {
					messages = append(messages, fmt.Sprintf("- SSL 证书 [检测失败]: %s", updated.SSLError))
				} else if updated.SSLStatus == "expired" {
					messages = append(messages, "- SSL 证书 [严重过期]: 证书已失效！")
				} else {
					messages = append(messages, fmt.Sprintf("- SSL 证书 [%s]: 剩余 %d 天 (到期: %s, 颁发者: %s)",
						sslLabel, updated.SSLDaysLeft, expStr, updated.SSLIssuer))
				}
			}
		}

		if updated.SSLCertChanged && updated.SSLCertFingerprint != "" && updated.LastAlertCertFP != updated.SSLCertFingerprint {
			updateLevel("warning")
			oldFP := updated.SSLPrevFingerprint
			if len(oldFP) > 12 {
				oldFP = oldFP[:12]
			}
			newFP := updated.SSLCertFingerprint
			if len(newFP) > 12 {
				newFP = newFP[:12]
			}
			messages = append(messages, fmt.Sprintf("- SSL 证书指纹变更: %s → %s (原颁发者: %s)", oldFP, newFP, updated.SSLPrevIssuer))
			addAlertFP(updated.SSLCertFingerprint)
		}

		if len(alertedFingerprints) > 0 {
			var sharedHosts []string
			seenHost := make(map[string]struct{})
			for _, fp := range alertedFingerprints {
				hosts, err := s.db.GetSharedCertHosts(fp, updated.ID)
				if err != nil {
					continue
				}
				for _, h := range hosts {
					if _, ok := seenHost[h]; !ok {
						seenHost[h] = struct{}{}
						sharedHosts = append(sharedHosts, h)
					}
				}
			}
			if len(sharedHosts) > 0 {
				summary := strings.Join(sharedHosts, ", ")
				if len(sharedHosts) > 5 {
					summary = fmt.Sprintf("%s 等共 %d 个关联域名", strings.Join(sharedHosts[:5], ", "), len(sharedHosts))
				}
				messages = append(messages, fmt.Sprintf("- 共用证书提醒: 当前证书同时用于 %s（同为泛域名或合并 SAN 证书，请一并排查）", summary))
			}
		}
	}

	if includeDomain && updated.CheckDomain {
		if updated.DomainStatus != "healthy" && updated.DomainStatus != "skipped" {
			updateLevel(updated.DomainStatus)
			expStr := ""
			if updated.DomainExpiresAt != nil {
				expStr = updated.DomainExpiresAt.Format("2006-01-02")
			}
			if updated.DomainStatus == "error" {
				messages = append(messages, fmt.Sprintf("- 域名注册 [RDAP查询失败]: %s", updated.DomainError))
			} else if updated.DomainStatus == "expired" {
				messages = append(messages, "- 域名注册 [已超过注册期]: 域名已过期！")
			} else {
				messages = append(messages, fmt.Sprintf("- 域名注册 [%s]: 剩余 %d 天 (到期: %s)", domainLabel, updated.DomainDaysLeft, expStr))
			}
		}
	}

	if worstLevel == "" {
		worstLevel = "warning"
	}
	return worstLevel, messages
}

func (s *Service) dispatchTargetAlert(updated *db.Domain, level string, messages []string) {
	if len(messages) == 0 {
		return
	}
	title := fmt.Sprintf("[Argus 告警] 监控目标 %s 状态异常", updated.Host)
	content := fmt.Sprintf("目标: %s\n%s", updated.Host, strings.Join(messages, "\n"))

	// 1. Internal notification center always records history.
	_, _ = s.db.AddNotification(title, content, level, updated.Host)
	s.broadcast("notification_updated", map[string]interface{}{"host": updated.Host})

	// 2. External push (respect mute and maintenance window).
	if updated.NotifyDisabled {
		log.Printf("[Argus] 目标 %s 发生异常但已设置关闭通知，已静音外部推送", updated.Host)
		return
	}
	if s.inMaintenanceWindow(time.Now()) {
		log.Printf("[Argus] 当前处于维护窗口，跳过目标 %s 的外部推送", updated.Host)
		return
	}
	mode := s.db.GetSetting("notification_mode", "realtime")
	if mode == "batch" {
		fp := ""
		if len(updated.SSLDetails) == 0 {
			fp = updated.SSLCertFingerprint
		}
		if err := s.db.UpsertPendingAlert(updated.Host, fp, messages, level); err != nil {
			log.Printf("[Argus] 写入待合并告警失败 (%s): %v", updated.Host, err)
		}
		log.Printf("[Argus] 目标 %s 异常已加入合并通知队列 (待发送队列: %d 项)", updated.Host, s.db.CountPendingAlerts())
		return
	}

	n := s.getNotifier("")
	if n == nil {
		return
	}
	if err := n.Send(title, content); err != nil {
		s.metrics.NotificationFailures.Add(1)
		log.Printf("[Argus] 实时通知发送失败 (%s): %v，已加入重试队列", updated.Host, err)
		_ = s.db.EnqueueOutbox(title, content, level, updated.Host, err.Error())
		return
	}
	log.Printf("[Argus] 目标 %s 实时告警已发送", updated.Host)
}

func (s *Service) inMaintenanceWindow(now time.Time) bool {
	startStr := strings.TrimSpace(s.db.GetSetting("maintenance_start", ""))
	endStr := strings.TrimSpace(s.db.GetSetting("maintenance_end", ""))
	if startStr == "" || endStr == "" {
		return false
	}
	start, err1 := time.Parse(time.RFC3339, startStr)
	end, err2 := time.Parse(time.RFC3339, endStr)
	if err1 != nil || err2 != nil || !end.After(start) {
		return false
	}
	return !now.Before(start) && now.Before(end)
}

func isInternalTarget(ctx context.Context, dom *db.Domain) bool {
	if dom == nil {
		return false
	}
	if dom.PlatformSource == "private" || strings.TrimSpace(dom.PlatformName) == "内网" {
		return true
	}
	if hostinfo.ContainsPrivateIP(dom.SSLError) || hostinfo.ContainsPrivateIP(dom.SSLDetails) {
		return true
	}
	return hostinfo.IsPrivateHost(ctx, dom.Host)
}

func (s *Service) processDomainAlert(ctx context.Context, updated *db.Domain) {
	// Targets that only resolve to private addresses are not actionable for external
	// notifications; skip them entirely without changing alert state.
	if updated != nil && isInternalTarget(ctx, updated) {
		log.Printf("[Argus] 目标 %s 解析为内网地址，跳过告警通知", updated.Host)
		return
	}
	ruleMode := s.db.GetSetting("alert_rule_mode", "tier_once")
	tiers := parseAlertThresholds(s.db.GetSetting("alert_thresholds", "30,15,10,7,5,3,1"))
	now := time.Now().UTC()

	shouldNotifySSL := false
	newSSLTier := updated.LastAlertSSLTier
	newSSLAt := updated.LastAlertSSLAt
	var sslTierLabel string
	if updated.CheckSSL {
		if updated.RenewalMode == renewal.ModeAuto {
			failureDays := renewal.FailureAlertDays(updated.RenewalPlatform, updated.RenewalFailureAlertDays)
			switch updated.SSLStatus {
			case "error", "expired", "skipped":
				shouldNotifySSL, newSSLTier, newSSLAt, sslTierLabel = evaluateTargetAlert(
					updated.SSLStatus, updated.SSLDaysLeft, updated.LastAlertSSLTier, updated.LastAlertSSLAt, ruleMode, tiers, now,
				)
			default:
				if updated.SSLDaysLeft <= failureDays {
					// Delayed renewal-failure alert: only fire after the platform's expected renewal window has passed.
					needNotify := false
					switch ruleMode {
					case "daily":
						needNotify = updated.LastAlertSSLAt == nil || now.Sub(*updated.LastAlertSSLAt) >= 20*time.Hour || now.Format("2006-01-02") != updated.LastAlertSSLAt.Format("2006-01-02")
					default:
						needNotify = updated.LastAlertSSLTier != failureDays || updated.LastAlertSSLAt == nil
					}
					if needNotify {
						shouldNotifySSL = true
						newSSLTier = failureDays
						newSSLAt = &now
						sslTierLabel = fmt.Sprintf("平台自动续期未完成 (剩余≤%d天)", failureDays)
					} else {
						newSSLTier = failureDays
						newSSLAt = updated.LastAlertSSLAt
					}
				} else {
					newSSLTier = 0
					newSSLAt = nil
				}
			}
		} else {
			shouldNotifySSL, newSSLTier, newSSLAt, sslTierLabel = evaluateTargetAlert(
				updated.SSLStatus, updated.SSLDaysLeft, updated.LastAlertSSLTier, updated.LastAlertSSLAt, ruleMode, tiers, now,
			)
		}
	} else {
		newSSLTier = 0
		newSSLAt = nil
	}

	shouldNotifyDomain := false
	newDomainTier := updated.LastAlertDomainTier
	newDomainAt := updated.LastAlertDomainAt
	var domainTierLabel string
	if updated.CheckDomain {
		shouldNotifyDomain, newDomainTier, newDomainAt, domainTierLabel = evaluateTargetAlert(
			updated.DomainStatus, updated.DomainDaysLeft, updated.LastAlertDomainTier, updated.LastAlertDomainAt, ruleMode, tiers, now,
		)
	} else {
		newDomainTier = 0
		newDomainAt = nil
	}

	certChangedAlert := updated.CheckSSL && updated.RenewalMode != renewal.ModeAuto && updated.SSLCertChanged && updated.SSLCertFingerprint != "" && updated.LastAlertCertFP != updated.SSLCertFingerprint
	if certChangedAlert {
		shouldNotifySSL = true
		sslTierLabel = "证书变更"
		_ = s.db.UpdateDomainAlertCertFP(updated.ID, updated.SSLCertFingerprint)
		updated.LastAlertCertFP = updated.SSLCertFingerprint
	}

	stateChanged := (newSSLTier != updated.LastAlertSSLTier) ||
		(newDomainTier != updated.LastAlertDomainTier) ||
		(shouldNotifySSL && newSSLAt != updated.LastAlertSSLAt) ||
		(shouldNotifyDomain && newDomainAt != updated.LastAlertDomainAt)
	if stateChanged && !certChangedAlert {
		_ = s.db.UpdateDomainAlertState(updated.ID, newSSLTier, newDomainTier, newSSLAt, newDomainAt)
		updated.LastAlertSSLTier = newSSLTier
		updated.LastAlertDomainTier = newDomainTier
		updated.LastAlertSSLAt = newSSLAt
		updated.LastAlertDomainAt = newDomainAt
	} else if certChangedAlert {
		// Keep tier state untouched for cert-change-only alerts; persist SSL timestamp if tier alert also fired.
		_ = s.db.UpdateDomainAlertState(updated.ID, newSSLTier, newDomainTier, newSSLAt, newDomainAt)
		updated.LastAlertSSLTier = newSSLTier
		updated.LastAlertDomainTier = newDomainTier
		updated.LastAlertSSLAt = newSSLAt
		updated.LastAlertDomainAt = newDomainAt
	}

	if !shouldNotifySSL && !shouldNotifyDomain {
		// A target that recovered back to healthy/skipped should not remain in the
		// batch outbox; otherwise stale failures are emailed at the next batch time.
		if targetRecoveredForPending(updated) {
			_ = s.db.DeletePendingAlerts([]string{updated.Host})
		}
		return
	}
	level, messages := s.extractTargetAlertMessages(updated, shouldNotifySSL, sslTierLabel, shouldNotifyDomain, domainTierLabel)
	if len(messages) > 0 {
		s.dispatchTargetAlert(updated, level, messages)
	}
}

// targetRecoveredForPending reports whether all enabled checks are back to a
// non-alerting healthy/skipped state, meaning queued failure notices are stale.
func targetRecoveredForPending(d *db.Domain) bool {
	if d == nil {
		return false
	}
	if d.CheckSSL && d.SSLStatus != "healthy" && d.SSLStatus != "skipped" {
		return false
	}
	if d.CheckDomain && d.DomainStatus != "healthy" && d.DomainStatus != "skipped" {
		return false
	}
	return true
}

// pendingAlertNeedsRecheck reports whether a queued item contains a check failure
// that should be revalidated before the batch email is sent.
func pendingAlertNeedsRecheck(item db.PendingAlert) bool {
	for _, msg := range item.Messages {
		if strings.Contains(msg, "检测失败") || strings.Contains(msg, "查询失败") {
			return true
		}
	}
	return false
}

// revalidatePendingErrorAlerts rechecks queued failure alerts with bounded
// concurrency and a short per-target timeout. Recovered targets are removed from
// the pending queue by processDomainAlert; still-failing targets keep their queue
// item (updated with fresh details when the daily rule allows a new alert).
func (s *Service) revalidatePendingErrorAlerts(items []db.PendingAlert, byHost map[string]*db.Domain) {
	if s.db.GetSetting("notification_mode", "realtime") != "batch" {
		return
	}
	seen := make(map[int64]bool)
	var targets []*db.Domain
	for _, item := range items {
		if !pendingAlertNeedsRecheck(item) {
			continue
		}
		dom := byHost[strings.ToLower(item.Host)]
		if dom == nil || dom.SyncPendingDelete || seen[dom.ID] {
			continue
		}
		if isInternalTarget(context.Background(), dom) {
			continue
		}
		seen[dom.ID] = true
		targets = append(targets, dom)
	}
	if len(targets) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, dom := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(d *db.Domain) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			// Spread rechecks slightly instead of issuing a simultaneous burst.
			delay := time.Duration(hashHost(d.Host)%600) * time.Millisecond
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			checkCtx, checkCancel := context.WithTimeout(ctx, 4*time.Second)
			defer checkCancel()
			target := *d
			updated, err := s.CheckDomain(checkCtx, &target)
			if err != nil || updated == nil {
				return
			}
			s.processDomainAlert(checkCtx, updated)
		}(dom)
	}
	wg.Wait()
}

// CheckAndAlert checks one domain and runs the alert pipeline.
func (s *Service) CheckAndAlert(ctx context.Context, d *db.Domain) (*db.Domain, error) {
	if d != nil && d.SyncPendingDelete {
		return d, nil
	}
	updated, err := s.CheckDomain(ctx, d)
	if err != nil {
		return nil, err
	}
	if updated != nil && !updated.SyncPendingDelete {
		s.processDomainAlert(ctx, updated)
	}
	return updated, nil
}

// PendingAggregatedCount returns persisted batch alert item count.
func (s *Service) PendingAggregatedCount() int {
	return s.db.CountPendingAlerts()
}

// FlushAggregated sends all persisted batch alerts, grouping by shared certificate fingerprint.
func (s *Service) FlushAggregated() (int, error) {
	items, err := s.db.ListPendingAlerts()
	if err != nil {
		return 0, err
	}
	if len(items) == 0 {
		return 0, nil
	}
	allDomains, _ := s.db.GetAllDomains()
	byHost := make(map[string]*db.Domain, len(allDomains))
	for i := range allDomains {
		byHost[strings.ToLower(allDomains[i].Host)] = &allDomains[i]
	}
	filterPending := func(list []db.PendingAlert, domainMap map[string]*db.Domain) ([]db.PendingAlert, []string) {
		valid := make([]db.PendingAlert, 0, len(list))
		var skipped []string
		for _, item := range list {
			dom := domainMap[strings.ToLower(item.Host)]
			hasPrivateMessage := false
			for _, msg := range item.Messages {
				if hostinfo.ContainsPrivateIP(msg) {
					hasPrivateMessage = true
					break
				}
			}
			if hasPrivateMessage || isInternalTarget(context.Background(), dom) || hostinfo.IsPrivateHost(context.Background(), item.Host) {
				log.Printf("[Argus] 待合并告警 %s 解析为内网地址，已跳过", item.Host)
				skipped = append(skipped, item.Host)
				continue
			}
			valid = append(valid, item)
		}
		return valid, skipped
	}
	items, skippedHosts := filterPending(items, byHost)

	// Before sending a batch summary, recheck queued "detection failed" items so
	// transient failures that already recovered are dropped instead of emailed.
	if len(items) > 0 {
		s.revalidatePendingErrorAlerts(items, byHost)
		reloaded, loadErr := s.db.ListPendingAlerts()
		if loadErr == nil {
			allDomains, _ = s.db.GetAllDomains()
			byHost = make(map[string]*db.Domain, len(allDomains))
			for i := range allDomains {
				byHost[strings.ToLower(allDomains[i].Host)] = &allDomains[i]
			}
			var extraSkipped []string
			items, extraSkipped = filterPending(reloaded, byHost)
			skippedHosts = append(skippedHosts, extraSkipped...)
		}
	}

	hosts := make([]string, 0, len(items)+len(skippedHosts))
	for _, item := range items {
		hosts = append(hosts, item.Host)
	}
	hosts = append(hosts, skippedHosts...)
	if len(items) == 0 {
		_ = s.db.DeletePendingAlerts(hosts)
		return 0, nil
	}

	// Group alerts that share a certificate fingerprint.
	groups := make(map[string]*notifier.AggregatedAlertItem)
	groupHosts := make(map[string][]string)
	order := make([]string, 0, len(items))
	for _, item := range items {
		key := "host:" + item.Host
		if item.CertFingerprint != "" {
			key = "cert:" + item.CertFingerprint
		}
		g, ok := groups[key]
		if !ok {
			label := item.Host
			if item.CertFingerprint != "" {
				label = fmt.Sprintf("共用证书目标 (%s)", item.Host)
			}
			g = &notifier.AggregatedAlertItem{Host: label, Severity: item.Severity, Timestamp: item.UpdatedAt}
			groups[key] = g
			order = append(order, key)
		}
		if item.CertFingerprint != "" {
			groupHosts[key] = append(groupHosts[key], item.Host)
		}
		for _, msg := range item.Messages {
			if item.CertFingerprint != "" {
				g.Messages = append(g.Messages, fmt.Sprintf("- [%s] %s", item.Host, strings.TrimPrefix(msg, "- ")))
			} else {
				g.Messages = append(g.Messages, msg)
			}
		}
	}
	aggItems := make([]notifier.AggregatedAlertItem, 0, len(order))
	for _, key := range order {
		g := groups[key]
		if hosts := groupHosts[key]; len(hosts) > 1 {
			g.Host = fmt.Sprintf("共用证书 (%d 个域名: %s)", len(hosts), strings.Join(hosts, ", "))
		}
		aggItems = append(aggItems, *g)
	}

	batchTimeStr := s.db.GetSetting("notification_batch_time", "")
	if batchTimeStr == "" {
		batchTimeStr = s.db.GetSetting("notification_batch_interval", "09:00")
	}
	loc := notifier.GetServerLocation()
	title, body, severity := notifier.FormatSummary(aggItems, batchTimeStr, loc)
	n := s.getNotifier("")
	if n == nil {
		return len(items), fmt.Errorf("通知组件未初始化")
	}
	_, _ = s.db.AddNotification(title, body, severity, "合并通知汇总")
	log.Printf("[Argus] Flushing %d aggregated alerts: %s", len(items), title)
	if err := n.Send(title, body); err != nil {
		s.metrics.NotificationFailures.Add(1)
		return len(items), err
	}
	_ = s.db.DeletePendingAlerts(hosts)
	s.broadcast("notification_updated", map[string]interface{}{"flushed": len(items)})
	return len(items), nil
}

// StartBackground runs retention cleanup and notification retry loops until ctx is cancelled.
func (s *Service) StartBackground(ctx context.Context) {
	s.wg.Add(1)
	defer s.wg.Done()
	// Prune once on boot and hourly afterwards.
	prune := func() {
		historyDays := getIntSetting(s.db, "history_retention_days", 30)
		notifDays := getIntSetting(s.db, "notification_retention_days", 90)
		_ = s.db.PruneOldData(historyDays, notifDays)
	}
	prune()

	retryTicker := time.NewTicker(30 * time.Second)
	pruneTicker := time.NewTicker(time.Hour)
	defer retryTicker.Stop()
	defer pruneTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-pruneTicker.C:
			prune()
		case <-retryTicker.C:
			s.retryOutbox(ctx)
		}
	}
}

func (s *Service) retryOutbox(ctx context.Context) {
	if s.inMaintenanceWindow(time.Now()) {
		return
	}
	due, err := s.db.ListDueOutbox(time.Now().UTC(), 20)
	if err != nil {
		return
	}
	n := s.getNotifier("")
	if n == nil {
		return
	}
	for _, item := range due {
		if ctx.Err() != nil {
			return
		}
		if err := n.Send(item.Title, item.Content); err != nil {
			attempts := item.Attempts + 1
			if attempts >= 8 {
				log.Printf("[Argus] 通知重试 %d 次仍失败，放弃队列项 %d (%s): %v", attempts, item.ID, item.Host, err)
				_ = s.db.DeleteOutbox(item.ID)
				continue
			}
			backoff := time.Duration(1<<minInt(attempts, 6)) * time.Minute
			_ = s.db.UpdateOutboxRetry(item.ID, attempts, time.Now().UTC().Add(backoff), err.Error())
			continue
		}
		_ = s.db.DeleteOutbox(item.ID)
	}
}

func getIntSetting(database *db.DB, key string, fallback int) int {
	if v := strings.TrimSpace(database.GetSetting(key, "")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
